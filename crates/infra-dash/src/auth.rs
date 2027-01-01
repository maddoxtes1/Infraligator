// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Premier démarrage, connexion (mot de passe **et** passkey n° 1), sessions.
use crate::app::App;
use infra_common::http::BoxError;
use infra_common::util::{ct_eq, now, random, token, write_atomic};
use infra_common::{info, warn};
use infra_proto::action::Level;
use infra_proto::signers::{KeyType, Policy, Signer, Signers};
use infra_proto::webauthn::{Expected, sha256, verify_assertion_b64, verify_registration};
use infra_proto::{b64, hex, unb64};
use ring::pbkdf2;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Mutex;

pub mod code;

const ITER: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
const IDLE: i64 = 30 * 60;
const MAX_SESSION: i64 = 12 * 3600;
const CHALLENGE_TTL: i64 = 300;

pub fn hash_password(p: &str) -> String {
    let salt = random::<16>();
    let mut out = [0u8; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, ITER, &salt, p.as_bytes(), &mut out);
    format!("pbkdf2-sha256${ITER}${}${}", b64(&salt), b64(&out))
}

pub fn verify_password(p: &str, stored: &str) -> bool {
    let f: Vec<&str> = stored.split('$').collect();
    let ["pbkdf2-sha256", it, salt, h] = f.as_slice() else { return false };
    let (Some(it), Some(salt), Some(h)) = (it.parse().ok().and_then(NonZeroU32::new), unb64(salt), unb64(h)) else { return false };
    pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, it, &salt, p.as_bytes(), &h).is_ok()
}

#[derive(Default)]
struct Setup {
    password: String,
    origin: String,
    rp_id: String,
    lang: String,
    challenge: String,
    login: Option<(String, String)>,
}

#[derive(Default)]
struct Failures {
    count: u32,
    until: i64,
    last: i64,
}

#[derive(Default)]
pub struct Auth {
    /// Code d'installation, présent seulement tant qu'aucun compte n'existe.
    code: Mutex<Option<String>>,
    setup: Mutex<Option<Setup>>,
    /// Mot de passe déjà vérifié, en attente de la passkey : jeton → (défi, fin).
    pending: Mutex<HashMap<String, (String, i64)>>,
    /// Inscription d'une nouvelle passkey depuis les réglages.
    register: Mutex<HashMap<i64, (String, i64)>>,
    code_setup: Mutex<Option<code::Pending>>,
    /// Sessions qui viennent d'ouvrir la clé de signature → quand.
    fresh: Mutex<HashMap<i64, (i64, String)>>,
    failures: Mutex<HashMap<String, Failures>>,
    /// Un seul mot de passe vérifié à la fois : sinon, des essais envoyés
    /// ensemble passeraient tous avant que le premier échec soit compté.
    gate: tokio::sync::Mutex<()>,
}

pub struct Session {
    pub id: i64,
    pub csrf: String,
}

pub struct NewSession {
    pub token: String,
    pub csrf: String,
    pub device: Option<String>,
}

/// Domaine et origine tels que vus par le navigateur. HTTPS exigé, sauf pour un
/// essai sur localhost.
pub fn rp_from_origin(origin: &str) -> Result<String, BoxError> {
    let (https, host, _, path) = infra_common::http::split_url(origin)?;
    if path != "/" || origin.ends_with('/') || host.parse::<std::net::IpAddr>().is_ok() {
        return Err("origin_invalid".into());
    }
    if !https && host != "localhost" {
        return Err("https_required".into());
    }
    Ok(host)
}

/// L'identifiant d'utilisateur est neuf à chaque fois : un gestionnaire de mots de
/// passe remplacerait une passkey par une autre du même utilisateur. `exclude` :
/// seulement les clés du même rôle, pour que connexion et signature puissent être
/// gardées au même endroit. Deux vraies clés restent exigées (`same_passkey`).
fn creation(rp: &str, challenge: &str, name: &str, exclude: Vec<String>) -> Value {
    json!({"challenge": challenge, "rp_id": rp, "user_id": b64(&random::<16>()), "user_name": name, "exclude": exclude})
}

/// Le code d'installation, dans le dossier de données.
pub const SETUP_CODE: &str = "setup-code";

impl Auth {
    /// Affiche un code à usage unique dans les journaux : sans lui, personne ne
    /// peut s'approprier un dashboard neuf.
    /// Aussi dans un fichier que le dashboard et root seuls peuvent lire : sans
    /// journal (certains conteneurs), il serait introuvable.
    pub fn arm(&self, why: &str, file: &Path) {
        let c = hex(&random::<8>()).to_uppercase();
        let pretty = format!("{}-{}-{}-{}", &c[..4], &c[4..8], &c[8..12], &c[12..]);
        info!(why, "code": pretty);
        if let Err(e) = write_atomic(file, pretty.as_bytes(), 0o600) {
            warn!("code d'installation non écrit", "error": e.to_string());
        }
        *self.code.lock().unwrap_or_else(|e| e.into_inner()) = Some(pretty);
    }

    /// Le compte existe : le code ne sert plus à rien.
    fn disarm(&self, app: &App) {
        *self.code.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let _ = std::fs::remove_file(app.cfg.data.join(SETUP_CODE));
    }

    pub fn needs_setup(&self) -> bool {
        self.code.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    fn check_code(&self, ip: &str, code: &str) -> Result<(), BoxError> {
        self.allowed(ip, "setup")?;
        let good = self.code.lock().unwrap_or_else(|e| e.into_inner()).clone().ok_or("already_setup")?;
        if ct_eq(good.as_bytes(), code.trim().to_uppercase().as_bytes()) {
            return Ok(());
        }
        self.failed(ip, "setup");
        Err("bad_code".into())
    }

    // --- limites contre la force brute --------------------------------------

    fn allowed(&self, ip: &str, account: &str) -> Result<(), BoxError> {
        let f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let wait = [format!("ip:{ip}"), format!("ac:{account}")].iter().filter_map(|k| f.get(k)).map(|f| f.until - now()).max().unwrap_or(0);
        if wait > 0 { Err(format!("wait:{wait}").into()) } else { Ok(()) }
    }

    /// 5 essais, puis 1, 5 et 30 minutes. Renvoie vrai au 5e échec.
    fn failed(&self, ip: &str, account: &str) -> bool {
        let mut f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        f.retain(|_, x| now() - x.last < 24 * 3600);
        let mut alarm = false;
        for k in [format!("ip:{ip}"), format!("ac:{account}")] {
            let e = f.entry(k).or_default();
            e.count += 1;
            e.last = now();
            e.until = now()
                + match e.count {
                    0..5 => 0,
                    5 => 60,
                    6 => 300,
                    _ => 1800,
                };
            alarm |= e.count == 5;
        }
        alarm
    }

    fn succeeded(&self, ip: &str, account: &str) {
        let mut f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        f.remove(&format!("ip:{ip}"));
        f.remove(&format!("ac:{account}"));
    }

    // --- premier démarrage --------------------------------------------------

    pub fn setup_start(&self, ip: &str, origin: &str, b: &Value) -> Result<Value, BoxError> {
        self.check_code(ip, b["code"].as_str().unwrap_or(""))?;
        let pw = b["password"].as_str().unwrap_or("");
        if pw.chars().count() < 12 || pw.len() > 1024 {
            return Err("password_short".into());
        }
        let rp_id = rp_from_origin(origin)?;
        let challenge = token();
        let r = creation(&rp_id, &challenge, "admin (connexion)", vec![]);
        let lang = if b["lang"] == "en" { "en" } else { "fr" };
        *self.setup.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Setup { password: hash_password(pw), origin: origin.into(), rp_id, lang: lang.into(), challenge, login: None });
        Ok(r)
    }

    /// Première passkey = connexion, seconde = signature. Les deux doivent être
    /// différentes. Renvoie `None` quand tout est créé.
    pub fn setup_passkey(&self, app: &App, ip: &str, b: &Value) -> Result<Option<Value>, BoxError> {
        self.check_code(ip, b["code"].as_str().unwrap_or(""))?;
        let mut g = self.setup.lock().unwrap_or_else(|e| e.into_inner());
        let s = g.as_mut().ok_or("setup_restart")?;
        let (cred, cose) = parse_registration(b, &s.rp_id, &s.origin, &s.challenge)?;
        let Some(login) = &s.login else {
            s.challenge = token();
            let r = creation(&s.rp_id, &s.challenge, "admin (signature)", vec![]);
            s.login = Some((cred, cose));
            return Ok(Some(r));
        };
        if login.0 == cred || login.1 == cose {
            return Err("same_passkey".into());
        }
        let signers = Signers {
            rp_id: s.rp_id.clone(),
            origin: s.origin.clone(),
            signers: vec![Signer {
                id: "passkey-signature-1".into(),
                kind: KeyType::Webauthn,
                public_key: cose,
                max_level: Level::Critique,
                allow: None,
                until: None,
                blocked: false,
            }],
            policy: Policy::default(),
        };
        signers.validate()?;
        app.db.tx(|t| {
            let up = "INSERT INTO settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value";
            t.execute("DELETE FROM users", [])?;
            t.execute("INSERT INTO users(id,name,password,created) VALUES(1,'admin',?1,?2)", (&s.password, now()))?;
            t.execute("INSERT INTO passkeys(user_id,credential,cose,label,created) VALUES(1,?1,?2,'connexion-1',?3)", (&login.0, &login.1, now()))?;
            for (k, v) in [
                ("rp_id", json!(s.rp_id)),
                ("origin", json!(s.origin)),
                ("lang", json!(s.lang)),
                ("signers", json!(signers)),
                ("signer_credentials", json!({"passkey-signature-1": cred})),
            ] {
                t.execute(up, (k, v.to_string()))?;
            }
            Ok(())
        })?;
        *g = None;
        drop(g);
        self.disarm(app);
        app.log("setup", "", "admin", "done", json!({"ip": ip}))?;
        Ok(None)
    }

    // --- connexion ----------------------------------------------------------

    pub async fn login_password(&self, app: &App, ip: &str, password: &str) -> Result<Value, BoxError> {
        let _gate = self.gate.lock().await;
        self.allowed(ip, "admin")?;
        if password.len() > 1024 {
            return Err("bad_password".into());
        }
        let stored = app.db.one("SELECT password FROM users WHERE id=1", [])?.and_then(|u| u["password"].as_str().map(str::to_owned)).ok_or("not_setup")?;
        let pw = password.to_owned();
        if !tokio::task::spawn_blocking(move || verify_password(&pw, &stored)).await? {
            self.fail(app, ip, "password");
            return Err("bad_password".into());
        }
        let (id, challenge) = (token(), token());
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|_, v| v.1 > now());
        if p.len() > 100 {
            return Err("busy".into());
        }
        p.insert(id.clone(), (challenge.clone(), now() + CHALLENGE_TTL));
        let allow: Vec<Value> = app.db.all("SELECT credential FROM passkeys WHERE user_id=1", [])?.into_iter().map(|r| r["credential"].clone()).collect();
        Ok(json!({"pending": id, "challenge": challenge, "rp_id": app.db.setting_str("rp_id"), "allow": allow}))
    }

    fn fail(&self, app: &App, ip: &str, what: &str) {
        warn!("échec de connexion", "ip": ip, "what": what);
        let _ = app.log("login", "", "admin", "failed", json!({"ip": ip, "step": what}));
        if self.failed(ip, "admin") {
            let (t, b) = (
                app.tr("5 échecs de connexion au dashboard", "5 failed dashboard logins"),
                app.tr(format!("Dernière adresse : {ip}"), format!("Last address: {ip}")),
            );
            crate::alerts::event(app, "dashboard", 2, &t, &b, "/settings");
        }
    }

    pub fn login_passkey(&self, app: &App, ip: &str, ua: &str, device: Option<&str>, b: &Value) -> Result<NewSession, BoxError> {
        self.allowed(ip, "admin")?;
        // Le défi est retiré tout de suite : un seul essai par défi.
        let (challenge, until) = self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(b["pending"].as_str().unwrap_or("")).ok_or("expired")?;
        if until < now() {
            return Err("expired".into());
        }
        let r = (|| -> Result<(), BoxError> {
            let k =
                app.db.one("SELECT cose FROM passkeys WHERE credential=?1 AND user_id=1", [b["credential"].as_str().unwrap_or("")])?.ok_or("bad_passkey")?;
            let cose = k["cose"].as_str().and_then(unb64).ok_or("bad_passkey")?;
            let (rp, origin) = (app.db.setting_str("rp_id").ok_or("not_setup")?, app.db.setting_str("origin").ok_or("not_setup")?);
            let ch = unb64(&challenge).ok_or("bad_passkey")?;
            let f = |k: &str| b[k].as_str().unwrap_or("");
            verify_assertion_b64(
                &cose,
                f("authenticator_data"),
                f("client_data_json"),
                f("signature"),
                &Expected { rp_id: &rp, origin: &origin, challenge: &ch },
            )
            .map_err(|_| "bad_passkey")?;
            Ok(())
        })();
        if let Err(e) = r {
            self.fail(app, ip, "passkey");
            return Err(e);
        }
        self.succeeded(ip, "admin");
        self.open_session(app, ip, ua, device)
    }

    pub fn open_session(&self, app: &App, ip: &str, ua: &str, device: Option<&str>) -> Result<NewSession, BoxError> {
        let (t, csrf) = (token(), token());
        let ua: String = ua.chars().filter(|c| !c.is_control()).take(200).collect();
        app.db.insert("INSERT INTO sessions(hash,csrf,user_id,ip,agent,created,seen) VALUES(?1,?2,1,?3,?4,?5,?5)", (hash(&t), &csrf, ip, &ua, now()))?;
        app.log("login", "", "admin", "done", json!({"ip": ip}))?;
        let known = device.is_some_and(|d| app.db.one("SELECT 1 AS x FROM devices WHERE hash=?1", [hash(d)]).ok().flatten().is_some());
        let device = if known {
            None
        } else {
            let d = token();
            app.db.run("INSERT INTO devices VALUES(?1,1,?2)", (hash(&d), now()))?;
            let (ti, bo) = (app.tr("Connexion depuis un nouvel appareil", "Login from a new device"), format!("{ip} — {ua}"));
            crate::alerts::event(app, "dashboard", 2, &ti, &bo, "/settings");
            Some(d)
        };
        Ok(NewSession { token: t, csrf, device })
    }

    /// `active` : l'utilisateur a vraiment fait quelque chose. Les
    /// rafraîchissements automatiques ne prolongent pas la session.
    pub fn session(&self, app: &App, token: &str, active: bool) -> Option<Session> {
        let h = hash(token);
        let s = app.db.one("SELECT id,csrf,created,seen FROM sessions WHERE hash=?1", [&h]).ok()??;
        let n = now();
        if n - s["seen"].as_i64()? > IDLE || n - s["created"].as_i64()? > MAX_SESSION {
            let _ = app.db.run("DELETE FROM sessions WHERE hash=?1", [&h]);
            return None;
        }
        if active && n - s["seen"].as_i64()? > 30 {
            let _ = app.db.run("UPDATE sessions SET seen=?2 WHERE hash=?1", (&h, n));
        }
        Some(Session { id: s["id"].as_i64()?, csrf: s["csrf"].as_str()?.into() })
    }

    /// Pour un terminal ouvert : faux dès que la session est fermée ou trop
    /// vieille. `active` : quelqu'un a tapé au clavier.
    #[cfg(feature = "ssh-terminal")]
    pub fn alive(&self, app: &App, id: i64, active: bool) -> bool {
        let n = now();
        if active {
            let _ = app.db.run("UPDATE sessions SET seen=?2 WHERE id=?1", (id, n));
        }
        app.db.one("SELECT 1 AS x FROM sessions WHERE id=?1 AND created>?2 AND seen>?3", (id, n - MAX_SESSION, n - IDLE)).ok().flatten().is_some()
    }

    pub async fn change_password(&self, app: &App, ip: &str, b: &Value) -> Result<(), BoxError> {
        let _gate = self.gate.lock().await;
        self.allowed(ip, "admin")?;
        let (cur, new) = (b["current"].as_str().unwrap_or("").to_owned(), b["new"].as_str().unwrap_or("").to_owned());
        if new.chars().count() < 12 || new.len() > 1024 || cur.len() > 1024 {
            return Err("password_short".into());
        }
        let stored = app.db.one("SELECT password FROM users WHERE id=1", [])?.and_then(|u| u["password"].as_str().map(str::to_owned)).ok_or("not_setup")?;
        let h = tokio::task::spawn_blocking(move || verify_password(&cur, &stored).then(|| hash_password(&new))).await?;
        let Some(h) = h else {
            self.fail(app, ip, "password");
            return Err("bad_password".into());
        };
        app.db.tx(|t| {
            t.execute("UPDATE users SET password=?1 WHERE id=1", [h])?;
            t.execute("DELETE FROM sessions", [])
        })?;
        app.log("password.change", "", "admin", "done", json!({"ip": ip}))?;
        Ok(())
    }

    // --- passkey n° 1 perdue : code créé sur la console, jamais par le web ----

    pub fn recover_start(&self, app: &App, ip: &str, b: &Value) -> Result<Value, BoxError> {
        self.check_reset(app, ip, b, "login")?;
        let c = token();
        self.register.lock().unwrap_or_else(|e| e.into_inner()).insert(-1, (c.clone(), now() + CHALLENGE_TTL));
        Ok(creation(&app.db.setting_str("rp_id").ok_or("not_setup")?, &c, "admin (connexion)", vec![]))
    }

    pub fn recover_finish(&self, app: &App, ip: &str, b: &Value) -> Result<(), BoxError> {
        self.check_reset(app, ip, b, "login")?;
        let (cred, cose) = self.register_finish(app, -1, b)?;
        app.db.tx(|t| {
            t.execute("DELETE FROM passkeys", [])?;
            t.execute("DELETE FROM sessions", [])?;
            t.execute("DELETE FROM settings WHERE key='reset'", [])?;
            t.execute("INSERT INTO passkeys(user_id,credential,cose,label,created) VALUES(1,?1,?2,'connexion-1',?3)", (&cred, &cose, now()))
        })?;
        app.log("login.reset", "", "admin", "done", json!({"ip": ip}))?;
        Ok(())
    }

    /// Mot de passe oublié. La passkey ou les codes à 6 chiffres restent les
    /// mêmes et seront demandés juste après : ce code seul n'ouvre rien.
    pub async fn recover_password(&self, app: &App, ip: &str, by_code: bool, b: &Value) -> Result<(), BoxError> {
        let _gate = self.gate.lock().await;
        self.check_reset(app, ip, b, "password")?;
        let (new, salt) = if by_code {
            let (p, s) = code::fresh(b)?;
            (p, Some(json!(s).to_string()))
        } else {
            let p = b["new"].as_str().unwrap_or("");
            if p.chars().count() < 12 || p.len() > 1024 {
                return Err("password_short".into());
            }
            (p.to_owned(), None)
        };
        let h = tokio::task::spawn_blocking(move || hash_password(&new)).await?;
        app.db.tx(|t| {
            t.execute("UPDATE users SET password=?1 WHERE id=1", [h])?;
            if let Some(s) = salt {
                t.execute("UPDATE settings SET value=?1 WHERE key='password_salt'", [s])?;
            }
            t.execute("DELETE FROM sessions", [])?;
            t.execute("DELETE FROM settings WHERE key='reset'", [])
        })?;
        self.succeeded(ip, "admin");
        app.log("password.reset", "", "admin", "done", json!({"ip": ip}))?;
        Ok(())
    }

    /// `what` : ce que ce code de la console permet de refaire, et rien d'autre.
    fn check_reset(&self, app: &App, ip: &str, b: &Value, what: &str) -> Result<(), BoxError> {
        self.allowed(ip, "reset")?;
        let r = app.db.setting("reset").unwrap_or_default();
        let good = r["exp"].as_i64().is_some_and(|e| now() < e)
            && r["what"].as_str().unwrap_or("login") == what
            && ct_eq(r["hash"].as_str().unwrap_or("").as_bytes(), hash(b["code"].as_str().unwrap_or("").trim()).as_bytes());
        if good {
            return Ok(());
        }
        self.failed(ip, "reset");
        Err("bad_code".into())
    }

    // --- nouvelle passkey depuis les réglages -------------------------------

    pub fn register_start(&self, app: &App, session: i64, signature: bool) -> Result<Value, BoxError> {
        let c = token();
        let (logins, signers) = known(app)?;
        let exclude = if signature { signers } else { logins };
        self.register.lock().unwrap_or_else(|e| e.into_inner()).insert(session, (c.clone(), now() + CHALLENGE_TTL));
        Ok(creation(&app.db.setting_str("rp_id").ok_or("not_setup")?, &c, if signature { "admin (signature)" } else { "admin (connexion)" }, exclude))
    }

    pub fn register_finish(&self, app: &App, session: i64, b: &Value) -> Result<(String, String), BoxError> {
        let (c, until) = self.register.lock().unwrap_or_else(|e| e.into_inner()).remove(&session).ok_or("expired")?;
        if until < now() {
            return Err("expired".into());
        }
        let (cred, cose) = parse_registration(b, &app.db.setting_str("rp_id").ok_or("not_setup")?, &app.db.setting_str("origin").ok_or("not_setup")?, &c)?;
        // Le navigateur n'écarte plus les clés de l'autre rôle : c'est vérifié ici.
        let (logins, signers) = known(app)?;
        let signs = app.db.setting("signers").is_some_and(|s| s["signers"].as_array().into_iter().flatten().any(|k| k["public_key"] == cose.as_str()));
        if signs || logins.contains(&cred) || signers.contains(&cred) || is_login(app, &cose)? {
            return Err("same_passkey".into());
        }
        Ok((cred, cose))
    }
}

/// Passkeys déjà enregistrées : (connexion, signature).
fn known(app: &App) -> Result<(Vec<String>, Vec<String>), BoxError> {
    let logins = app.db.all("SELECT credential FROM passkeys", [])?.iter().filter_map(|r| r["credential"].as_str().map(str::to_owned)).collect();
    let signers = app.db.setting("signer_credentials").unwrap_or_default();
    Ok((logins, signers.as_object().into_iter().flatten().filter_map(|(_, v)| v.as_str().map(str::to_owned)).collect()))
}

/// Cette clé publique sert-elle à se connecter ? Elle ne doit alors jamais signer.
pub fn is_login(app: &App, cose: &str) -> Result<bool, BoxError> {
    Ok(app.db.one("SELECT 1 AS x FROM passkeys WHERE cose=?1", [cose])?.is_some())
}

/// Renvoie (identifiant, clé COSE), en base64url.
fn parse_registration(b: &Value, rp_id: &str, origin: &str, challenge: &str) -> Result<(String, String), BoxError> {
    let f = |k: &str| b[k].as_str().and_then(unb64).ok_or("bad_passkey");
    let ch = unb64(challenge).ok_or("bad_passkey")?;
    let r = verify_registration(&f("attestation")?, &f("client_data_json")?, &Expected { rp_id, origin, challenge: &ch }).map_err(|e| {
        warn!("inscription de passkey refusée", "error": format!("{e:?}"));
        "bad_passkey"
    })?;
    Ok((b64(&r.credential_id), b64(&r.cose_key)))
}

pub fn hash(t: &str) -> String {
    hex(&sha256(t.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let h = hash_password("un bon mot de passe");
        assert!(verify_password("un bon mot de passe", &h));
        assert!(!verify_password("un bon mot de passe ", &h));
        assert!(!verify_password("x", "n'importe quoi"));
    }

    #[test]
    fn origins() {
        assert_eq!(rp_from_origin("https://infra.example.com").unwrap(), "infra.example.com");
        assert_eq!(rp_from_origin("http://localhost:8140").unwrap(), "localhost");
        for bad in ["http://infra.example.com", "https://192.0.2.1", "https://a.example.com/x", "https://a.example.com/", "null", ""] {
            assert!(rp_from_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn brute_force() {
        let a = Auth::default();
        for i in 1..=5 {
            assert!(a.allowed("192.0.2.1", "admin").is_ok());
            assert_eq!(a.failed("192.0.2.1", "admin"), i == 5);
        }
        assert!(a.allowed("192.0.2.1", "admin").is_err());
        assert!(a.allowed("192.0.2.2", "admin").is_err(), "le compte est aussi protégé");
        let f = std::env::temp_dir().join(format!("code-{}", token()));
        a.arm("test", &f);
        assert!(a.check_code("192.0.2.9", "FAUX").is_err());
        assert!(a.check_code("192.0.2.8", &std::fs::read_to_string(&f).unwrap()).is_ok());
        let mode = std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&f).unwrap());
        assert_eq!(mode & 0o777, 0o600, "lisible par d'autres comptes");
        std::fs::remove_file(f).unwrap();
    }
}
