// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Clés SSH éphémères : une connexion, 60 s, depuis le dashboard seulement.
//! `sshd` les demande avec `AuthorizedKeysCommand infra-agent keys %u %f`.
use crate::config::Config;
use infra_common::http::BoxError;
use infra_common::util::{mkdir, now, write_atomic};
use infra_proto::webauthn::sha256;
use serde_json::{Value, json};

const TTL: i64 = 60;
/// Un écran et le shell du compte, rien d'autre : ni tunnel, ni transfert de
/// fichiers, ni autre commande. Écrit avec la clé : aucun réglage de `sshd`
/// n'est à refaire après une mise à jour.
const ONLY: &str = r#"restrict,pty,command="exec \"$SHELL\" -l""#;

/// N'accepte que `ssh-ed25519 <base64>`, sans option ni commentaire.
/// Renvoie l'empreinte au format OpenSSH.
fn fingerprint(key: &str) -> Option<String> {
    let blob = infra_proto::unb64(&key.strip_prefix("ssh-ed25519 ")?.trim_end_matches('=').replace('+', "-").replace('/', "_"))?;
    let head = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
    if blob.len() != head.len() + 32 || !blob.starts_with(head) {
        return None;
    }
    Some(format!("SHA256:{}", infra_proto::b64(&sha256(&blob)).replace('-', "+").replace('_', "/")))
}

pub fn authorize(cfg: &Config, params: &Value) -> Result<Value, BoxError> {
    let user = cfg.tunable.ssh_user.as_deref().ok_or("terminal SSH désactivé sur cette machine")?;
    if params["user"] != user {
        return Err("utilisateur SSH non autorisé".into());
    }
    let key = params["pubkey"].as_str().unwrap_or("");
    let fp = fingerprint(key).ok_or("clé ed25519 attendue")?;
    let from = cfg.allowed_ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    let line = format!("from=\"{from}\",{ONLY} {key}");
    let dir = cfg.state_dir.join("ssh");
    mkdir(&dir, 0o700)?;
    let v = json!({"user": user, "fp": fp, "exp": now() + TTL, "line": line});
    write_atomic(&dir.join(format!("{}.json", infra_common::util::nonce())), v.to_string().as_bytes(), 0o600)?;
    Ok(json!({"fingerprint": fp, "expires_in": TTL}))
}

/// Rend la clé une seule fois : le fichier est retiré **avant** la réponse, et
/// une seule suppression peut réussir.
pub fn take(cfg: &Config, user: &str, fp: &str) -> Option<String> {
    let mut found = None;
    for e in std::fs::read_dir(cfg.state_dir.join("ssh")).ok()?.flatten() {
        let v: Value = std::fs::read(e.path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let alive = v["exp"].as_i64().is_some_and(|x| now() <= x);
        let mine = v["user"] == user && v["fp"] == fp;
        if (!alive || mine) && std::fs::remove_file(e.path()).is_ok() && alive && mine {
            found = v["line"].as_str().map(str::to_owned);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_use() {
        let mut c = crate::config::sample();
        c.state_dir = std::env::temp_dir().join(infra_common::util::nonce());
        c.tunable.ssh_user = Some("admin".into());
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let r = authorize(&c, &json!({"user": "admin", "pubkey": key})).unwrap();
        let fp = r["fingerprint"].as_str().unwrap();
        assert!(take(&c, "root", fp).is_none());
        assert!(take(&c, "admin", "SHA256:x").is_none());
        assert_eq!(take(&c, "admin", fp).unwrap(), format!("from=\"127.0.0.1\",{ONLY} {key}"));
        assert!(take(&c, "admin", fp).is_none(), "usage unique");
        for bad in [format!("command=\"x\" {key}"), format!("{key} commentaire"), format!("{key}\n{key}"), "ssh-rsa AAAA".into(), String::new()] {
            assert!(authorize(&c, &json!({"user": "admin", "pubkey": bad})).is_err(), "{bad}");
        }
        assert!(authorize(&c, &json!({"user": "root", "pubkey": key})).is_err());
        std::fs::remove_dir_all(&c.state_dir).unwrap();
    }
}
