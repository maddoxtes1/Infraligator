// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Accès par adresse IP ou certificat maison : les navigateurs y refusent les
//! passkeys. Connexion = mot de passe **et** code à 6 chiffres (RFC 6238).
//! Actions = phrase secrète, différente du mot de passe.
//!
//! Ni l'un ni l'autre ne quitte le navigateur. PBKDF2 tire de la phrase deux
//! moitiés : l'une prouve qu'on la connaît, l'autre ouvre la clé qui signe les
//! actions. Le serveur garde cette clé chiffrée : volée avec la base, elle ne
//! sert à rien sans la phrase. Pour les machines, rien ne change : la clé signe
//! au même format qu'une passkey.
use super::*;
use crate::keys::{self, Outcome, Who};
use infra_common::http::split_url;
use ring::hmac;

pub const SIGNER: &str = "cle-signature-1";
const STEP: i64 = 30;

/// Étape en cours : clé des codes et défi (installation ou code perdu).
#[derive(Default)]
pub struct Pending {
    password: String,
    salt: String,
    phrase: String,
    phrase_salt: String,
    origin: String,
    rp_id: String,
    lang: String,
    challenge: String,
    secret: Vec<u8>,
}

fn otp(secret: &[u8], step: i64) -> String {
    let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let h = hmac::sign(&k, &step.to_be_bytes());
    let h = h.as_ref();
    let i = usize::from(h[19] & 15);
    let n = u32::from_be_bytes([h[i] & 0x7f, h[i + 1], h[i + 2], h[i + 3]]);
    format!("{:06}", n % 1_000_000)
}

/// Période du code, avec une tolérance de 30 secondes de chaque côté.
fn matching(secret: &[u8], code: &str, now: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let s = now / STEP;
    [s, s - 1, s + 1].into_iter().find(|s| ct_eq(otp(secret, *s).as_bytes(), code.as_bytes()))
}

fn base32(b: &[u8]) -> String {
    let bits: Vec<u8> = b.iter().flat_map(|x| (0..8).rev().map(move |i| x >> i & 1)).collect();
    bits.chunks(5)
        .map(|c| char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[usize::from((0..5).fold(0, |a, i| a << 1 | c.get(i).copied().unwrap_or(0)))]))
        .collect()
}

/// HTTPS, par adresse IP ou par nom. Renvoie l'hôte.
pub fn code_origin(origin: &str) -> Result<String, BoxError> {
    let (https, host, _, path) = split_url(origin)?;
    if path != "/" || origin.ends_with('/') {
        return Err("origin_invalid".into());
    }
    if https { Ok(host) } else { Err("https_required".into()) }
}

/// Moitié « preuve » d'un mot de passe : 32 octets, jamais le mot de passe.
fn proof(v: &Value) -> Result<&str, BoxError> {
    v.as_str().filter(|s| unb64(s).is_some_and(|b| b.len() == 32)).ok_or_else(|| "bad_login".into())
}

fn sealed(b: &Value) -> Result<Value, BoxError> {
    let f = |k: &str, max: usize| b[k].as_str().filter(|s| s.len() <= max && unb64(s).is_some_and(|b| b.len() >= 12)).ok_or("bad_value");
    Ok(json!({"iv": f("iv", 32)?, "data": f("data", 1024)?}))
}

/// Un nouveau mot de passe : sa preuve et son sel, faits par la page.
pub fn fresh(b: &Value) -> Result<(String, String), BoxError> {
    Ok((proof(&b["new"])?.to_owned(), salt(&b["salt"])?.to_owned()))
}

fn salt(v: &Value) -> Result<&str, BoxError> {
    v.as_str().filter(|s| unb64(s).is_some_and(|b| b.len() == 16)).ok_or_else(|| "bad_value".into())
}

fn show(secret: &[u8], host: &str) -> Value {
    let s = base32(secret);
    let host = host.replace(':', "%3A");
    let uri = format!("otpauth://totp/Infraligator:{host}?secret={s}&issuer=Infraligator");
    let qr: Option<Vec<String>> = crate::qr::encode(&uri).map(|g| g.iter().map(|l| l.iter().map(|b| if *b { '1' } else { '0' }).collect()).collect());
    json!({"secret": s, "qr": qr})
}

/// Clés de signature gardées chiffrées : `{clé: {phrase, salt, key}}`. La
/// première installation n'en avait qu'une, rangée autrement.
pub fn sealed_keys(app: &App) -> Value {
    if let Some(l) = app.db.setting("sign_keys") {
        return l;
    }
    match app.db.setting("sign_key") {
        Some(k) => json!({SIGNER: {"phrase": app.db.setting("phrase"), "salt": app.db.setting("phrase_salt"), "key": k}}),
        None => json!({}),
    }
}

/// Tout ensemble, sinon une clé pourrait se perdre.
fn store(app: &App, all: &Value) -> Result<(), BoxError> {
    app.db.tx(|t| {
        t.execute("INSERT INTO settings VALUES('sign_keys',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [all.to_string()])?;
        t.execute("DELETE FROM settings WHERE key IN ('phrase','phrase_salt','sign_key')", [])
    })?;
    Ok(())
}

/// Une phrase et la clé qu'elle ouvre, telles que la page les envoie.
async fn seal(b: &Value) -> Result<Value, BoxError> {
    let (new, salt, key) = (proof(&b["new"])?.to_owned(), salt(&b["salt"])?, sealed(&b["key"])?);
    let h = tokio::task::spawn_blocking(move || hash_password(&new)).await?;
    Ok(json!({"phrase": h, "salt": salt, "key": key}))
}

/// Clés chiffrées après un changement de liste : celles qui restent, et les
/// nouvelles, dont la page prouve qu'elle les a vraiment.
pub async fn reseal(app: &App, new: &Signers, same: &(dyn Fn(&str) -> bool + Sync), given: &Value) -> Result<Value, BoxError> {
    let mut all = sealed_keys(app).as_object().cloned().unwrap_or_default();
    all.retain(|k, _| same(k));
    for (k, x) in given.as_object().into_iter().flatten().take(8) {
        let s = new.get(k).filter(|s| s.kind == KeyType::Webauthn).ok_or("bad_value")?;
        let f = |k: &str| x[k].as_str().unwrap_or("");
        let (cose, ch) = (unb64(&s.public_key).ok_or("bad_value")?, unb64(f("challenge")).ok_or("bad_value")?);
        let want = Expected { rp_id: &new.rp_id, origin: &new.origin, challenge: &ch };
        verify_assertion_b64(&cose, f("authenticator_data"), f("client_data_json"), f("signature"), &want).map_err(|_| "bad_value")?;
        all.insert(k.clone(), seal(x).await?);
    }
    if new.signers.iter().any(|s| s.kind == KeyType::Webauthn && !all.contains_key(&s.id)) {
        return Err("bad_value".into());
    }
    Ok(Value::Object(all))
}

impl Auth {
    fn step(&self) -> std::sync::MutexGuard<'_, Option<Pending>> {
        self.code_setup.lock().unwrap_or_else(|e| e.into_inner())
    }

    // --- premier démarrage --------------------------------------------------

    pub fn code_setup_start(&self, ip: &str, origin: &str, b: &Value) -> Result<Value, BoxError> {
        self.check_code(ip, b["code"].as_str().unwrap_or(""))?;
        let rp_id = code_origin(origin)?;
        let secret = random::<20>().to_vec();
        let challenge = token();
        let mut r = show(&secret, &rp_id);
        (r["challenge"], r["rp_id"]) = (json!(challenge), json!(rp_id));
        let p = Pending {
            password: hash_password(proof(&b["password"])?),
            salt: salt(&b["salt"])?.into(),
            phrase: hash_password(proof(&b["phrase"])?),
            phrase_salt: salt(&b["phrase_salt"])?.into(),
            origin: origin.into(),
            rp_id,
            lang: if b["lang"] == "en" { "en" } else { "fr" }.into(),
            challenge,
            secret,
        };
        *self.step() = Some(p);
        Ok(r)
    }

    pub fn code_setup_finish(&self, app: &App, ip: &str, b: &Value) -> Result<(), BoxError> {
        self.check_code(ip, b["code"].as_str().unwrap_or(""))?;
        let mut g = self.step();
        let s = g.as_ref().ok_or("setup_restart")?;
        let step = matching(&s.secret, b["otp"].as_str().unwrap_or(""), now()).ok_or("bad_otp")?;
        let f = |k: &str| b[k].as_str().unwrap_or("");
        let (cose, cred) = (unb64(f("cose")).ok_or("bad_value")?, unb64(f("credential")).filter(|c| c.len() == 16).ok_or("bad_value")?);
        let ch = unb64(&s.challenge).ok_or("bad_value")?;
        // La page doit prouver qu'elle a bien la clé qu'elle annonce.
        verify_assertion_b64(
            &cose,
            f("authenticator_data"),
            f("client_data_json"),
            f("signature"),
            &Expected { rp_id: &s.rp_id, origin: &s.origin, challenge: &ch },
        )
        .map_err(|_| "bad_value")?;
        let key = sealed(&b["key"])?;
        let signers = Signers {
            rp_id: s.rp_id.clone(),
            origin: s.origin.clone(),
            signers: vec![Signer {
                id: SIGNER.into(),
                kind: KeyType::Webauthn,
                public_key: b64(&cose),
                max_level: Level::Critique,
                allow: None,
                until: None,
                blocked: false,
            }],
            policy: Policy::default(),
        };
        signers.validate()?;
        app.secrets.put("totp", &s.secret)?;
        app.db.tx(|t| {
            t.execute("DELETE FROM users", [])?;
            t.execute("INSERT INTO users(id,name,password,created) VALUES(1,'admin',?1,?2)", (&s.password, now()))?;
            for (k, v) in [
                ("login_mode", json!("code")),
                ("rp_id", json!(s.rp_id)),
                ("origin", json!(s.origin)),
                ("lang", json!(s.lang)),
                ("signers", json!(signers)),
                ("signer_credentials", json!({SIGNER: b64(&cred)})),
                ("password_salt", json!(s.salt)),
                ("phrase", json!(s.phrase)),
                ("phrase_salt", json!(s.phrase_salt)),
                ("sign_key", key),
                ("otp_step", json!(step)),
            ] {
                t.execute("INSERT INTO settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v.to_string()))?;
            }
            Ok(())
        })?;
        *g = None;
        drop(g);
        *self.code.lock().unwrap_or_else(|e| e.into_inner()) = None;
        app.log("setup", "", "admin", "done", json!({"ip": ip}))?;
        Ok(())
    }

    // --- connexion ----------------------------------------------------------

    /// Vérifie les deux ensemble, sans dire lequel est faux. Un code ne sert
    /// qu'une fois.
    async fn both(&self, app: &App, ip: &str, b: &Value) -> Result<(), BoxError> {
        let _gate = self.gate.lock().await;
        self.allowed(ip, "admin")?;
        let stored = app.db.one("SELECT password FROM users WHERE id=1", [])?.and_then(|u| u["password"].as_str().map(str::to_owned)).ok_or("not_setup")?;
        let given = proof(&b["password"]).unwrap_or("").to_owned();
        let pw = tokio::task::spawn_blocking(move || verify_password(&given, &stored)).await?;
        let step = matching(&app.secrets.get("totp")?, b["otp"].as_str().unwrap_or(""), now());
        let (true, Some(step)) = (pw, step) else {
            // Pour le journal seulement : la réponse ne dit pas lequel est faux.
            self.fail(app, ip, if pw { "code" } else { "password" });
            return Err("bad_login".into());
        };
        if app.db.setting("otp_step").and_then(|v| v.as_i64()).is_some_and(|last| step <= last) {
            return Err("otp_used".into());
        }
        app.db.set("otp_step", &json!(step))?;
        self.succeeded(ip, "admin");
        Ok(())
    }

    pub async fn login_code(&self, app: &App, ip: &str, ua: &str, device: Option<&str>, b: &Value) -> Result<NewSession, BoxError> {
        self.both(app, ip, b).await?;
        self.open_session(app, ip, ua, device)
    }

    /// Rend la clé de signature, toujours chiffrée, contre la phrase secrète. La
    /// session prouve déjà le mot de passe et le code.
    pub async fn sign_key(&self, app: &App, who: &Who, b: &Value) -> Result<Value, BoxError> {
        let (ip, session) = (who.ip.as_str(), who.session);
        let _gate = self.gate.lock().await;
        self.allowed(ip, "sign")?;
        let id = b["key"].as_str().unwrap_or(SIGNER).to_owned();
        if app.signers()?.get(&id).ok_or("not_found")?.closed(now()) {
            return Err("key_closed".into());
        }
        let own = sealed_keys(app)[&id].take();
        let stored = own["phrase"].as_str().ok_or("not_setup")?.to_owned();
        let given = proof(&b["phrase"]).unwrap_or("").to_owned();
        if !tokio::task::spawn_blocking(move || verify_password(&given, &stored)).await? {
            let _ = app.log("sign.unlock", "", "admin", "failed", json!({"ip": ip, "key": id}));
            keys::used(app, who, &id, "", "sign.unlock", "", Outcome::Refused);
            if self.failed(ip, "sign") {
                let (t, b) = (
                    app.tr("5 phrases secrètes fausses", "5 wrong passphrases"),
                    app.tr(format!("Quelqu'un de connecté depuis {ip} a essayé d'agir."), format!("Someone logged in from {ip} tried to act.")),
                );
                crate::alerts::event(app, "dashboard", crate::alerts::HIGH, &t, &b, "/settings");
            }
            return Err("bad_phrase".into());
        }
        self.succeeded(ip, "sign");
        let mut f = self.fresh.lock().unwrap_or_else(|e| e.into_inner());
        f.retain(|_, t| now() - t.0 < 60);
        f.insert(session, (now(), id.clone()));
        drop(f);
        app.log("sign.unlock", "", "admin", "done", json!({"ip": ip, "key": id}))?;
        Ok(own["key"].clone())
    }

    pub async fn change_password_code(&self, app: &App, ip: &str, b: &Value) -> Result<(), BoxError> {
        let (new, salt) = (proof(&b["new"])?.to_owned(), json!(salt(&b["salt"])?));
        self.both(app, ip, b).await?;
        let h = tokio::task::spawn_blocking(move || hash_password(&new)).await?;
        app.db.tx(|t| {
            t.execute("UPDATE users SET password=?1 WHERE id=1", [h])?;
            t.execute("UPDATE settings SET value=?1 WHERE key='password_salt'", [salt.to_string()])?;
            t.execute("DELETE FROM sessions", [])
        })?;
        app.log("password.change", "", "admin", "done", json!({"ip": ip}))?;
        Ok(())
    }

    /// Nouvelle phrase : la page vient d'ouvrir la clé (il y a moins d'une
    /// minute) et la rend chiffrée autrement.
    pub async fn change_phrase(&self, app: &App, ip: &str, session: i64, b: &Value) -> Result<(), BoxError> {
        let at = self.fresh.lock().unwrap_or_else(|e| e.into_inner()).remove(&session);
        let id = at.filter(|t| now() - t.0 <= 60).ok_or("expired")?.1;
        let one = seal(b).await?;
        let mut all = sealed_keys(app);
        all[&id] = one;
        store(app, &all)?;
        app.log("phrase.change", "", "admin", "done", json!({"ip": ip, "key": id}))?;
        Ok(())
    }

    // --- téléphone perdu : code créé sur la console, jamais par le web --------

    pub fn code_recover_start(&self, app: &App, ip: &str, b: &Value) -> Result<Value, BoxError> {
        self.check_reset(app, ip, b, "login")?;
        let secret = random::<20>().to_vec();
        let host = app.db.setting_str("rp_id").ok_or("not_setup")?;
        let r = show(&secret, &host);
        *self.step() = Some(Pending { rp_id: host, secret, ..Default::default() });
        Ok(r)
    }

    pub fn code_recover_finish(&self, app: &App, ip: &str, b: &Value) -> Result<(), BoxError> {
        self.check_reset(app, ip, b, "login")?;
        let mut g = self.step();
        let s = g.as_ref().ok_or("expired")?;
        matching(&s.secret, b["otp"].as_str().unwrap_or(""), now()).ok_or("bad_otp")?;
        app.secrets.put("totp", &s.secret)?;
        app.db.tx(|t| {
            t.execute("DELETE FROM sessions", [])?;
            t.execute("DELETE FROM settings WHERE key IN ('reset','otp_step')", [])
        })?;
        *g = None;
        app.log("login.reset", "", "admin", "done", json!({"ip": ip}))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        // RFC 6238, annexe B (les 6 derniers chiffres).
        let k = b"12345678901234567890";
        for (t, c) in [(59, "287082"), (1_111_111_109, "081804"), (1_234_567_890, "005924"), (20_000_000_000, "353130")] {
            assert_eq!(otp(k, t / 30), c);
            assert_eq!(matching(k, c, t), Some(t / 30));
            assert_eq!(matching(k, c, t + 30), Some(t / 30));
            assert_eq!(matching(k, c, t + 90), None);
        }
        assert_eq!(matching(k, "287 082", 59), Some(1));
        assert_eq!(matching(k, "", 59), None);
        // RFC 4648.
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn origins() {
        assert_eq!(code_origin("https://192.0.2.1").unwrap(), "192.0.2.1");
        assert_eq!(code_origin("https://192.0.2.1:8140").unwrap(), "192.0.2.1");
        assert_eq!(code_origin("https://[2001:db8::1]").unwrap(), "2001:db8::1");
        for bad in ["http://192.0.2.1", "https://192.0.2.1/", "https://192.0.2.1/x", "null", ""] {
            assert!(code_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn password_is_never_accepted_in_clear() {
        assert!(proof(&json!("un bon mot de passe")).is_err());
        assert!(proof(&json!(b64(&[7; 32]))).is_ok());
        assert!(sealed(&json!({"iv": "", "data": ""})).is_err());
    }
}
