// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Liste fermée des actions, leurs niveaux et leur forme.
use crate::canon::{self, CanonError};
use crate::signers::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Lecture,
    Courant,
    Sensible,
    Critique,
}

pub const MAX_LIFETIME: i64 = 120;
pub const MAX_DELEGATION: i64 = 15 * 60;
pub const CLOCK_SKEW: i64 = 30;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub v: u32,
    pub agent: String,
    pub action: String,
    pub target: String,
    pub params: Value,
    pub nonce: String,
    pub iat: i64,
    pub exp: i64,
}

impl Action {
    pub fn new(agent: &str, action: &str, target: &str, params: Value, nonce: &str, now: i64) -> Self {
        Self {
            v: crate::PROTOCOL_VERSION,
            agent: agent.into(),
            action: action.into(),
            target: target.into(),
            params,
            nonce: nonce.into(),
            iat: now,
            exp: now + MAX_LIFETIME,
        }
    }

    pub fn canonical(&self) -> Result<String, CanonError> {
        canon::to_canonical(&json!({
            "v": self.v, "agent": self.agent, "action": self.action, "target": self.target,
            "params": self.params, "nonce": self.nonce, "iat": self.iat, "exp": self.exp,
        }))
    }

    pub fn parse(s: &str) -> Result<Self, CanonError> {
        let v = canon::parse_canonical(s)?;
        serde_json::from_value(v).map_err(|_| CanonError::Json)
    }
}

/// Actions connues, avec leur niveau fixe. Les exceptions (politique,
/// paramètres dangereux) sont traitées dans [`required_level`].
pub const ACTIONS: &[(&str, Level)] = &[
    ("read", Level::Lecture),
    ("container.restart", Level::Courant),
    ("container.start", Level::Courant),
    ("container.stop", Level::Courant),
    ("container.limits", Level::Sensible),
    ("container.remove", Level::Sensible),
    // Un docker créé par Unraid, avec la commande d'Unraid.
    ("container.update", Level::Sensible),
    // Le modèle d'un docker d'Unraid : le changer, ou en ajouter un.
    ("unraid.docker", Level::Sensible),
    ("stack.pull", Level::Sensible),
    ("stack.up", Level::Sensible),
    ("stack.update", Level::Sensible),
    // Seulement le numéro de version d'une image déjà dans le compose.
    ("stack.version", Level::Sensible),
    ("stack.down", Level::Sensible),
    ("stack.remove", Level::Sensible),
    ("image.prune", Level::Sensible),
    ("image.load", Level::Sensible),
    ("template.deploy", Level::Sensible),
    ("apt.upgrade", Level::Sensible),
    ("agent.config", Level::Sensible),
    ("system.reboot", Level::Critique),
    // Unraid : parité sans correction, jamais « avec correction ».
    ("parity.check", Level::Critique),
    ("parity.pause", Level::Critique),
    ("parity.resume", Level::Critique),
    ("agent.update", Level::Critique),
    ("signers.update", Level::Critique),
    ("ssh.open", Level::Critique),
    // Un terminal dans un docker : jamais assoupli par la politique.
    ("container.shell", Level::Critique),
    // Le terminal d'Unraid : il finit en root, après son mot de passe.
    ("host.shell", Level::Critique),
    // Réglages du dashboard lui-même (agent = "dashboard") : un cookie volé ne
    // suffit pas, il faut aussi la clé de session déléguée par la passkey n° 2.
    ("dash.config", Level::Courant),
    // Allumer ou éteindre une VM par Proxmox (agent = "dashboard") : jamais avec
    // la clé de session, la phrase ou la passkey est demandée à chaque fois.
    ("guest.power", Level::Sensible),
];

/// Identifiant réservé : le dashboard comme destinataire d'une action.
pub const DASHBOARD: &str = "dashboard";

/// Réglages de l'agent qui élargissent ce que les actions *sensibles* peuvent
/// toucher : les changer demande donc le niveau critique, sinon une clé
/// « sensible » pourrait se donner elle-même plus de droits.
pub const CRITICAL_CONFIG_KEYS: &[&str] = &["bind_roots", "stack_roots", "templates_enabled", "ssh_user"];

pub fn required_level(action: &str, params: &Value, policy: &Policy) -> Option<Level> {
    let base = ACTIONS.iter().find(|(n, _)| *n == action)?.1;
    let level = match action {
        "ssh.open" => policy.ssh_open_min_level.max(Level::Sensible),
        "template.deploy" | "unraid.docker" if params.get("allow_dangerous") == Some(&Value::Bool(true)) => Level::Critique,
        // Effacer aussi les données ne se rattrape pas.
        "container.remove" | "stack.remove" if params.get("data") != Some(&Value::Bool(false)) => Level::Critique,
        "agent.config" => match params.as_object() {
            Some(m) if !m.keys().any(|k| CRITICAL_CONFIG_KEYS.contains(&k.as_str())) => base,
            _ => Level::Critique,
        },
        _ => base,
    };
    // La politique de la machine peut durcir, jamais assouplir.
    Some(policy.min_levels.get(action).map_or(level, |m| level.max(*m)))
}

/// Actions dont le niveau peut être relevé. Pas les lectures ni les réglages du
/// dashboard : ils passent par la clé de session, faite pour ça.
pub fn can_raise(action: &str) -> bool {
    ACTIONS.iter().any(|(n, l)| *n == action && *l > Level::Lecture) && !matches!(action, "dash.config" | "guest.power")
}

/// Nom DNS privé d'un agent dans son certificat.
pub fn agent_dns(id: &str) -> String {
    format!("{id}.agent.infra")
}

/// Règle fixe, non configurable : ces actions veulent une signature directe,
/// jamais une clé de session déléguée.
pub fn requires_direct(action: &str, level: Level) -> bool {
    level >= Level::Sensible || action == "ssh.open"
}

/// Lectures que l'agent accepte avec le seul mTLS si la politique le permet.
pub fn is_monitoring_path(path: &str) -> bool {
    matches!(path, "/v1/health" | "/v1/system" | "/v1/mounts" | "/v1/stacks") || path.starts_with("/v1/unraid/")
}

/// `^[a-z0-9][a-z0-9_.-]{0,62}$`
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-'))
}

/// Les conteneurs Docker acceptent aussi les majuscules.
pub fn valid_container(s: &str) -> bool {
    s.len() <= 128
        && valid_name(&s.to_ascii_lowercase().chars().take(63).collect::<String>())
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// Identifiant d'agent : aussi une étiquette DNS dans son certificat.
pub fn valid_agent_id(s: &str) -> bool {
    valid_name(s) && !s.ends_with('-') && s.bytes().all(|c| c != b'_' && c != b'.')
}

/// 128 bits au moins, en base64url.
pub fn valid_nonce(s: &str) -> bool {
    (22..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["medias", "a", "pad-server_2.0", "0x"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "-a", "../x", "a b", "a;b", "$(id)", "A", "é", "a/b", "a\n", &"a".repeat(64)] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert!(valid_container("Emby"));
        assert!(!valid_container("--help"));
        assert!(!valid_container("a b"));
    }

    #[test]
    fn levels() {
        let p = Policy::default();
        assert_eq!(required_level("nope", &json!({}), &p), None);
        assert_eq!(required_level("stack.update", &json!({}), &p), Some(Level::Sensible));
        assert_eq!(required_level("template.deploy", &json!({"allow_dangerous": true}), &p), Some(Level::Critique));
        assert_eq!(required_level("stack.remove", &json!({"data": false}), &p), Some(Level::Sensible));
        assert_eq!(required_level("stack.remove", &json!({"data": true}), &p), Some(Level::Critique));
        assert_eq!(required_level("container.remove", &json!({}), &p), Some(Level::Critique));
        assert_eq!(required_level("agent.config", &json!({"mounts": []}), &p), Some(Level::Sensible));
        assert_eq!(required_level("agent.config", &json!({"bind_roots": ["/"]}), &p), Some(Level::Critique));
        assert_eq!(required_level("agent.config", &json!("x"), &p), Some(Level::Critique));
        // Une politique trop laxiste ne peut pas rendre le shell « courant ».
        let lax = Policy { ssh_open_min_level: Level::Lecture, min_levels: [("system.reboot".into(), Level::Lecture)].into(), ..Policy::default() };
        assert_eq!(required_level("system.reboot", &json!({}), &lax), Some(Level::Critique));
        let hard = Policy { min_levels: [("stack.down".into(), Level::Critique)].into(), ..Policy::default() };
        assert_eq!(required_level("stack.down", &json!({}), &hard), Some(Level::Critique));
        assert_eq!(required_level("stack.up", &json!({}), &hard), Some(Level::Sensible));
        assert!(!can_raise("read") && !can_raise("dash.config") && !can_raise("x") && can_raise("stack.up"));
        assert_eq!(required_level("ssh.open", &json!({}), &lax), Some(Level::Sensible));
        // Les terminaux qui passent par l'agent ne s'assouplissent pas.
        for shell in ["container.shell", "host.shell"] {
            assert_eq!(required_level(shell, &json!({}), &lax), Some(Level::Critique));
            assert!(requires_direct(shell, Level::Critique));
        }
    }

    #[test]
    fn canonical_vector() {
        let a = Action {
            v: 1,
            agent: "medias".into(),
            action: "stack.update".into(),
            target: "medias".into(),
            params: json!({}),
            nonce: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            iat: 1766270000,
            exp: 1766270120,
        };
        let c = a.canonical().unwrap();
        assert_eq!(
            c,
            r#"{"action":"stack.update","agent":"medias","exp":1766270120,"iat":1766270000,"nonce":"AAAAAAAAAAAAAAAAAAAAAA","params":{},"target":"medias","v":1}"#
        );
        assert_eq!(Action::parse(&c).unwrap(), a);
        assert!(Action::parse(&c.replace("\"v\":1", "\"v\":1,\"x\":2")).is_err());
    }
}
