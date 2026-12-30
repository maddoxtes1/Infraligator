// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Canaux : Web Push (chiffré de bout en bout), Discord, ntfy, courriel.
use crate::app::App;
use infra_common::http::{BoxError, Call, Io, Trust, split_url, tls_connect};
use infra_common::util::{nonce, now, random};
use infra_common::{tls, warn};
use infra_proto::{b64, unb64};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use ring::{aead, hkdf};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

pub async fn send(app: &App, channel: &Value, msg: &Value) -> Result<(), BoxError> {
    let cfg: Value = serde_json::from_str(s(&channel["config"])).unwrap_or_default();
    let secret = match channel["secret_ref"].as_str() {
        Some(r) => app.secrets.text(r)?,
        None => String::new(),
    };
    let origin = app.db.setting_str("origin").unwrap_or_default();
    let link = format!("{origin}{}", s(&msg["link"]));
    let sev = msg["severity"].as_i64().unwrap_or(0);
    match s(&channel["type"]) {
        "webpush" => webpush_all(app, msg).await,
        "discord" => {
            let color = [0x3b82f6, 0xeab308, 0xf97316, 0xdc2626][usize::try_from(sev).unwrap_or(0).min(3)];
            let b = json!({"allowed_mentions": {"parse": []}, "embeds": [{"title": cut(s(&msg["title"]), 250), "description": cut(s(&msg["body"]), 3000), "url": link, "color": color}]});
            Call::post(&secret, b.to_string()).header("content-type", "application/json").send(&Trust::Public).await?.ok().map(|_| ())
        }
        "ntfy" => {
            let b = json!({"topic": cfg["topic"], "title": msg["title"], "message": if s(&msg["body"]).is_empty() { &msg["title"] } else { &msg["body"] }, "priority": ([2, 3, 4, 5][usize::try_from(sev).unwrap_or(0).min(3)]), "click": link});
            let mut c = Call::post(s(&cfg["url"]), b.to_string()).header("content-type", "application/json");
            if !secret.is_empty() {
                c = c.header("authorization", format!("Bearer {secret}"));
            }
            c.send(&Trust::Public).await?.ok().map(|_| ())
        }
        "email" => tokio::time::timeout(Duration::from_secs(30), email(&cfg, &secret, s(&msg["title"]), &format!("{}\n\n{link}\n", s(&msg["body"]))))
            .await
            .map_err(|_| "délai dépassé")?,
        _ => Err("canal inconnu".into()),
    }
}

fn cut(t: &str, n: usize) -> String {
    t.chars().take(n).collect()
}

/// Contrôle à la création ; renvoie (réglages publics, secret).
pub fn check(kind: &str, c: &Value) -> Result<(Value, Option<String>), BoxError> {
    let sec = c["secret"].as_str().filter(|x| !x.is_empty()).map(str::to_owned);
    if sec.as_deref().is_some_and(|x| x.len() > 1000 || !x.bytes().all(|b| b.is_ascii_graphic())) {
        return Err("bad_secret".into());
    }
    match kind {
        "webpush" => Ok((json!({}), None)),
        "discord" => {
            let u = sec.ok_or("bad_url")?;
            let (https, host, _, path) = split_url(&u).map_err(|_| "bad_url")?;
            if !https || !(host == "discord.com" || host == "discordapp.com") || !path.starts_with("/api/webhooks/") {
                return Err("bad_url".into());
            }
            Ok((json!({}), Some(u)))
        }
        "ntfy" => {
            split_url(s(&c["url"])).map_err(|_| "bad_url")?;
            if !infra_proto::action::valid_container(s(&c["topic"])) {
                return Err("bad_topic".into());
            }
            Ok((json!({"url": c["url"], "topic": c["topic"]}), sec))
        }
        "email" => {
            let host = s(&c["host"]);
            let addr = |a: &str| {
                a.len() < 250
                    && a.split_once('@').is_some_and(|(l, d)| !l.is_empty() && !d.is_empty())
                    && a.bytes().all(|b| b.is_ascii_graphic() && !b"<>,;\"".contains(&b))
            };
            if host.is_empty()
                || host.len() > 253
                || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
                || !(1..=65535).contains(&c["port"].as_i64().unwrap_or(0))
            {
                return Err("bad_address".into());
            }
            if !addr(s(&c["from"])) || !addr(s(&c["to"])) {
                return Err("bad_email".into());
            }
            if !["none", "starttls", "tls"].contains(&s(&c["security"])) || (sec.is_some() && c["security"] == "none") {
                return Err("tls_required".into());
            }
            Ok((json!({"host": host, "port": c["port"], "from": c["from"], "to": c["to"], "user": c["user"], "security": c["security"]}), sec))
        }
        _ => Err("bad_type".into()),
    }
}

// --- Web Push (RFC 8030, 8291, 8292) ----------------------------------------

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand<const N: usize>(prk: &hkdf::Prk, info: &[&[u8]]) -> Result<[u8; N], BoxError> {
    let mut o = [0; N];
    prk.expand(info, Len(N)).and_then(|k| k.fill(&mut o)).map_err(|_| "HKDF")?;
    Ok(o)
}

/// Chiffrement aes128gcm du message, à partir du secret ECDH.
fn seal(ecdh: &[u8], ours: &[u8], theirs: &[u8], auth: &[u8], salt: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>, BoxError> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, auth).extract(ecdh);
    let ikm: [u8; 32] = expand(&prk, &[b"WebPush: info\0", theirs, ours])?;
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(&ikm);
    let cek: [u8; 16] = expand(&prk, &[b"Content-Encoding: aes128gcm\0"])?;
    let iv: [u8; 12] = expand(&prk, &[b"Content-Encoding: nonce\0"])?;
    let mut buf = plain.to_vec();
    buf.push(2); // dernier (et seul) enregistrement
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &cek).map_err(|_| "clé")?);
    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(iv), aead::Aad::empty(), &mut buf).map_err(|_| "chiffrement")?;
    let mut out = salt.to_vec();
    out.extend_from_slice(&4096u32.to_be_bytes());
    out.push(u8::try_from(ours.len())?);
    out.extend_from_slice(ours);
    out.extend_from_slice(&buf);
    Ok(out)
}

fn vapid(app: &App) -> Result<EcdsaKeyPair, BoxError> {
    let r = SystemRandom::new();
    let der = match app.secrets.get("vapid.key") {
        Ok(d) => d,
        Err(_) => {
            let d = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &r).map_err(|_| "clé VAPID")?.as_ref().to_vec();
            app.secrets.put("vapid.key", &d)?;
            d
        }
    };
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &r).map_err(|_| "clé VAPID".into())
}

pub fn vapid_public(app: &App) -> Result<String, BoxError> {
    Ok(b64(vapid(app)?.public_key().as_ref()))
}

pub fn check_subscription(b: &Value) -> Result<(), BoxError> {
    let (https, host, _, _) = split_url(s(&b["endpoint"])).map_err(|_| "bad_url")?;
    // Un service de push est toujours un nom public en https.
    if !https || host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') || s(&b["endpoint"]).len() > 1000 {
        return Err("bad_url".into());
    }
    if unb64(s(&b["p256dh"])).is_none_or(|k| k.len() != 65) || unb64(s(&b["auth"])).is_none_or(|k| k.len() != 16) {
        return Err("bad_key".into());
    }
    Ok(())
}

async fn webpush_all(app: &App, msg: &Value) -> Result<(), BoxError> {
    let subs = app.db.all("SELECT * FROM push_subs", [])?;
    if subs.is_empty() {
        return Err("aucun appareil inscrit".into());
    }
    let key = vapid(app)?;
    let mut last = Ok(());
    for x in subs {
        match webpush(app, &key, &x, msg).await {
            // 404/410 : l'appareil s'est désinscrit.
            Ok(404 | 410) => {
                app.db.run("DELETE FROM push_subs WHERE id=?1", [x["id"].as_i64()])?;
            }
            Ok(200..=299) => {}
            Ok(c) => last = Err(format!("service de push : HTTP {c}").into()),
            Err(e) => last = Err(e),
        }
    }
    last
}

async fn webpush(app: &App, key: &EcdsaKeyPair, sub: &Value, msg: &Value) -> Result<u16, BoxError> {
    let r = SystemRandom::new();
    let ep = s(&sub["endpoint"]);
    let (_, host, port, _) = split_url(ep)?;
    let (theirs, auth) = (unb64(s(&sub["p256dh"])).ok_or("clé")?, unb64(s(&sub["auth"])).ok_or("clé")?);
    let eph = EphemeralPrivateKey::generate(&ECDH_P256, &r).map_err(|_| "ECDH")?;
    let ours = eph.compute_public_key().map_err(|_| "ECDH")?;
    let plain = json!({"title": cut(s(&msg["title"]), 200), "body": cut(s(&msg["body"]), 1500), "link": msg["link"], "severity": msg["severity"]}).to_string();
    let body = agree_ephemeral(eph, &UnparsedPublicKey::new(&ECDH_P256, &theirs), |z| seal(z, ours.as_ref(), &theirs, &auth, &random(), plain.as_bytes()))
        .map_err(|_| "clé d'appareil invalide")??;
    let aud = if port == 443 { format!("https://{host}") } else { format!("https://{host}:{port}") };
    let sub = app.db.setting_str("origin").filter(|o| o.starts_with("https://")).unwrap_or_else(|| "https://example.com".into());
    let claims =
        format!("{}.{}", b64(br#"{"typ":"JWT","alg":"ES256"}"#), b64(json!({"aud": aud, "exp": now() + 12 * 3600, "sub": sub}).to_string().as_bytes()));
    let sig = key.sign(&r, claims.as_bytes()).map_err(|_| "signature")?;
    let urgency = if msg["severity"].as_i64().unwrap_or(0) >= 2 { "high" } else { "normal" };
    let res = Call::post(ep, body)
        .header("content-encoding", "aes128gcm")
        .header("content-type", "application/octet-stream")
        .header("ttl", "86400")
        .header("urgency", urgency)
        .header("authorization", format!("vapid t={claims}.{}, k={}", b64(sig.as_ref()), b64(key.public_key().as_ref())))
        .send(&Trust::Public)
        .await?;
    Ok(res.status.as_u16())
}

// --- Courriel : client SMTP minimal -----------------------------------------

struct Smtp<T>(BufReader<T>);

impl<T: Io> Smtp<T> {
    async fn expect(&mut self, code: &str) -> Result<String, BoxError> {
        let mut all = String::new();
        loop {
            let mut l = String::new();
            // Une ligne SMTP est courte ; on borne quand même.
            let n = tokio::io::AsyncReadExt::take(&mut self.0, 4096).read_line(&mut l).await?;
            if n == 0 || all.len() > 65536 {
                return Err("SMTP : connexion fermée".into());
            }
            all += &l;
            if l.as_bytes().get(3) != Some(&b'-') {
                return if l.starts_with(code) { Ok(all) } else { Err(format!("SMTP : {}", l.trim()).into()) };
            }
        }
    }
    async fn cmd(&mut self, c: &str, code: &str) -> Result<String, BoxError> {
        self.0.get_mut().write_all(format!("{c}\r\n").as_bytes()).await?;
        self.0.get_mut().flush().await?;
        self.expect(code).await
    }
}

fn std64(b: &[u8]) -> String {
    let t = b64(b).replace('-', "+").replace('_', "/");
    format!("{t}{}", "=".repeat((4 - t.len() % 4) % 4))
}

async fn email(c: &Value, secret: &str, subject: &str, text: &str) -> Result<(), BoxError> {
    let (host, sec) = (s(&c["host"]), s(&c["security"]));
    let tcp = tokio::net::TcpStream::connect((host, u16::try_from(c["port"].as_i64().unwrap_or(25))?)).await?;
    let mut m: Smtp<Box<dyn Io>> =
        if sec == "tls" { Smtp(BufReader::new(Box::new(tls_connect(tcp, tls::public_client()?, host).await?))) } else { Smtp(BufReader::new(Box::new(tcp))) };
    m.expect("220").await?;
    m.cmd("EHLO infraligator", "250").await?;
    if sec == "starttls" {
        m.cmd("STARTTLS", "220").await?;
        // Rien ne doit rester en attente avant TLS (injection de commandes).
        if !m.0.buffer().is_empty() {
            return Err("SMTP : données inattendues avant TLS".into());
        }
        m = Smtp(BufReader::new(Box::new(tls_connect(m.0.into_inner(), tls::public_client()?, host).await?)));
        m.cmd("EHLO infraligator", "250").await?;
    }
    if !secret.is_empty() && sec != "none" {
        m.cmd(&format!("AUTH PLAIN {}", std64(format!("\0{}\0{secret}", s(&c["user"])).as_bytes())), "235").await?;
    }
    m.cmd(&format!("MAIL FROM:<{}>", s(&c["from"])), "250").await?;
    m.cmd(&format!("RCPT TO:<{}>", s(&c["to"])), "25").await?;
    m.cmd("DATA", "354").await?;
    m.cmd(&format!("{}\r\n.", message(s(&c["from"]), s(&c["to"]), subject, text)), "250").await?;
    if let Err(e) = m.cmd("QUIT", "221").await {
        warn!("SMTP QUIT", "error": e.to_string());
    }
    Ok(())
}

/// Sujet et corps en base64 : aucun texte ne peut ajouter d'en-tête.
fn message(from: &str, to: &str, subject: &str, text: &str) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let t = now();
    let (y, m, d) = infra_common::util::civil(t);
    let x = t.rem_euclid(86400);
    let date = format!(
        "{}, {d:02} {} {y} {:02}:{:02}:{:02} +0000",
        DAYS[usize::try_from(t / 86400 % 7).unwrap_or(0)],
        MONTHS[m as usize - 1],
        x / 3600,
        x / 60 % 60,
        x % 60
    );
    let body = std64(text.as_bytes()).as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("\r\n");
    // Un « encoded-word » est limité à 75 caractères : morceaux de 36 octets.
    let mut words = vec![String::new()];
    for c in subject.chars() {
        if words.last().is_some_and(|w| w.len() + c.len_utf8() > 36) {
            words.push(String::new());
        }
        if let Some(w) = words.last_mut() {
            w.push(c);
        }
    }
    let subj = words.iter().map(|w| format!("=?UTF-8?B?{}?=", std64(w.as_bytes()))).collect::<Vec<_>>().join("\r\n ");
    format!(
        "From: <{from}>\r\nTo: <{to}>\r\nSubject: {subj}\r\nDate: {date}\r\nMessage-ID: <{}@infraligator>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}",
        nonce()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exemple complet de la RFC 8291, annexe A.
    #[test]
    fn rfc8291_vector() {
        let d = |x: &str| unb64(x).unwrap();
        let out = seal(
            &d("kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs"),
            &d("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"),
            &d("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
            &d("BTBZMqHH6r4Tts7J_aSIgg"),
            &d("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap(),
            b"When I grow up, I want to be a watermelon",
        )
        .unwrap();
        assert_eq!(
            b64(&out),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn mail_cannot_inject() {
        let m = message("a@example.com", "b@example.com", "x\r\nBcc: evil@example.com", "corps\r\n.\r\nQUIT");
        assert!(!m.contains("Bcc") && !m.contains("QUIT"));
        for bad in ["a@b>\r\nRCPT TO:<x@y", "a b@c", "pas-une-adresse"] {
            assert!(check("email", &json!({"host": "h", "port": 25, "from": bad, "to": "a@b", "security": "none"})).is_err());
        }
        assert!(
            check("email", &json!({"host": "h", "port": 25, "from": "a@b", "to": "a@b", "security": "none", "secret": "x"})).is_err(),
            "mot de passe en clair"
        );
        assert!(check("discord", &json!({"secret": "https://evil.example.com/api/webhooks/1/x"})).is_err());
    }
}
