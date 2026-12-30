// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le compte créé à la première connexion : empreinte du mot de passe et clés
//! publiques des passkeys, gardées à côté du programme pour ne pas recommencer
//! à chaque lancement. Aucun secret : les clés privées restent dans le
//! gestionnaire de passkeys.
//!
//! Seule différence avec le vrai dashboard : les deux passkeys peuvent être au
//! même endroit, pour essayer avec un seul appareil.
use crate::{ORIGIN, now};
use infra_proto::webauthn::{Expected, verify_assertion_b64, verify_registration};
use infra_proto::{b64, unb64};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::num::NonZeroU32;
use std::path::PathBuf;

pub const CODE: &str = "TEST";
pub const SIGNER: &str = "passkey-signature-1";
const RP: &str = "localhost";
const ITER: NonZeroU32 = NonZeroU32::new(600_000).unwrap();

type Res = Result<Value, String>;

/// 16 octets au hasard, en base64url.
pub fn random() -> String {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).expect("hasard du système");
    b64(&b)
}

fn hash(p: &str, salt: &str) -> String {
    let mut out = [0u8; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, ITER, salt.as_bytes(), p.as_bytes(), &mut out);
    b64(&out)
}

/// `.0` est enregistré ; `.1` est l'étape en cours (défi, installation).
pub struct Account(pub Value, Value);

fn file() -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.with_file_name("apercu-dashboard.json"))
}

impl Account {
    pub fn load() -> Self {
        let v = file().and_then(|f| std::fs::read(f).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(json!({}));
        Self(v, json!({}))
    }

    pub fn save(&self) {
        // Un dossier protégé n'empêche pas l'essai : on recommencera au prochain lancement.
        if let Some(f) = file()
            && let Err(e) = std::fs::write(&f, self.0.to_string())
        {
            println!("Compte non enregistre : {e}");
        }
    }

    pub fn ready(&self) -> bool {
        self.0["signers"].is_object()
    }

    pub fn creation(&mut self, name: &str) -> Value {
        self.1["challenge"] = json!(random());
        json!({"challenge": self.1["challenge"], "rp_id": RP, "user_id": random(), "user_name": name, "exclude": []})
    }

    /// Le défi ne sert qu'une fois.
    fn challenge(&mut self) -> Result<Vec<u8>, String> {
        self.1["challenge"].take().as_str().and_then(unb64).ok_or_else(|| "expired".into())
    }

    /// (identifiant, clé publique COSE), en base64url.
    fn register(&mut self, b: &Value) -> Result<(String, String), String> {
        let ch = self.challenge()?;
        let f = |k: &str| b[k].as_str().and_then(unb64).ok_or("bad_passkey");
        let r = verify_registration(&f("attestation")?, &f("client_data_json")?, &Expected { rp_id: RP, origin: ORIGIN, challenge: &ch })
            .map_err(|_| "bad_passkey")?;
        Ok((b64(&r.credential_id), b64(&r.cose_key)))
    }

    pub fn setup_start(&mut self, b: &Value) -> Res {
        if self.ready() {
            return Err("already_setup".into());
        }
        if b["code"].as_str().unwrap_or("").trim().to_uppercase() != CODE {
            return Err("bad_code".into());
        }
        let p = b["password"].as_str().unwrap_or("");
        if p.chars().count() < 12 || p.len() > 1024 {
            return Err("password_short".into());
        }
        let salt = random();
        self.1 = json!({"password": hash(p, &salt), "salt": salt, "lang": if b["lang"] == "en" { "en" } else { "fr" }});
        Ok(self.creation("admin (connexion)"))
    }

    pub fn setup_passkey(&mut self, b: &Value) -> Res {
        if self.ready() || !self.1["password"].is_string() {
            return Err("setup_restart".into());
        }
        let (cred, cose) = self.register(b)?;
        if self.1["login"].is_null() {
            self.1["login"] = json!({"id": 1, "label": "connexion-1", "created": now(), "credential": cred, "cose": cose});
            return Ok(json!({"next": self.creation("admin (signature)")}));
        }
        if self.1["login"]["credential"] == cred.as_str() {
            return Err("same_passkey".into());
        }
        self.0 = json!({
            "password": self.1["password"], "salt": self.1["salt"], "lang": self.1["lang"], "passkeys": [self.1["login"]], "credentials": {SIGNER: cred},
            "signers": {"rp_id": RP, "origin": ORIGIN, "signers": [{"id": SIGNER, "type": "webauthn", "public_key": cose, "max_level": "critique"}],
                "policy": infra_proto::signers::Policy::default()},
        });
        self.1 = json!({});
        self.save();
        Ok(json!({"recovery_key": "APERCU-RIEN-A-RANGER-ICI"}))
    }

    fn check(&self, p: &str) -> Result<(), String> {
        let good = p.len() <= 1024 && self.0["password"] == hash(p, self.0["salt"].as_str().unwrap_or("")).as_str();
        if good { Ok(()) } else { Err("bad_password".into()) }
    }

    pub fn login_password(&mut self, p: &str) -> Res {
        if !self.ready() {
            return Err("not_setup".into());
        }
        self.check(p)?;
        let c = random();
        self.1 = json!({"challenge": c, "pending": random()});
        let allow: Vec<&Value> = self.0["passkeys"].as_array().into_iter().flatten().map(|k| &k["credential"]).collect();
        Ok(json!({"pending": self.1["pending"], "challenge": c, "rp_id": RP, "allow": allow}))
    }

    pub fn login_passkey(&mut self, b: &Value) -> Result<(), String> {
        let pending = self.1["pending"].take();
        let ch = self.challenge()?;
        if !pending.is_string() || pending != b["pending"] {
            return Err("expired".into());
        }
        let k = self.0["passkeys"].as_array().into_iter().flatten().find(|k| k["credential"] == b["credential"]).ok_or("bad_passkey")?;
        let cose = k["cose"].as_str().and_then(unb64).ok_or("bad_passkey")?;
        let f = |k: &str| b[k].as_str().unwrap_or("");
        verify_assertion_b64(&cose, f("authenticator_data"), f("client_data_json"), f("signature"), &Expected { rp_id: RP, origin: ORIGIN, challenge: &ch })
            .map_err(|_| "bad_passkey".into())
    }

    pub fn change_password(&mut self, current: &str, new: &str) -> Result<(), String> {
        if new.chars().count() < 12 || new.len() > 1024 {
            return Err("password_short".into());
        }
        self.check(current)?;
        let salt = random();
        self.0["password"] = json!(hash(new, &salt));
        self.0["salt"] = json!(salt);
        self.save();
        Ok(())
    }

    /// Passkey ajoutée depuis les réglages.
    pub fn passkey_finish(&mut self, b: &Value, id: i64) -> Res {
        let (cred, cose) = self.register(b)?;
        if b["signature"] != true
            && let Some(l) = self.0["passkeys"].as_array_mut()
        {
            l.push(json!({"id": id, "label": b["name"], "created": now(), "credential": cred, "cose": cose}));
            self.save();
        }
        Ok(json!({"credential": cred, "public_key": cose}))
    }
}
