// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Ce qu'une clé a le droit de signer, case par case. La machine vérifie
//! elle-même ces droits ; le dashboard fait de même pour les siens.
//!
//! Une clé sans liste garde son niveau, comme avant. Une clé **avec** une liste
//! ne peut signer que ce qui y est : jamais une nouvelle liste de clés, ni ce
//! qui reviendrait à prendre le contrôle de la machine.
use crate::action::{CRITICAL_CONFIG_KEYS, DASHBOARD, Level, valid_name};
use crate::signers::Signer;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Pour chaque machine (ou `*` pour toutes les autres), les droits accordés.
pub type Rights = BTreeMap<String, BTreeSet<String>>;

/// Toutes les machines qui n'ont pas leur propre ligne.
pub const ANY: &str = "*";

/// Droits qui se donnent par machine : ceux des dockers, puis ceux de la machine.
pub const DOCKER: &[&str] = &["start", "stop", "restart", "logs", "update", "install", "limits", "remove", "erase", "clean"];
pub const MACHINE: &[&str] = &["vm-start", "vm-stop", "vm-restart", "reboot", "upgrade", "terminal", "config", "agent", "parity"];
/// Réglages du dashboard lui-même : rangé sous [`DASHBOARD`].
pub const SETTINGS: &str = "settings";

/// Droit demandé par une action. Rien : seule une clé qui peut tout faire.
pub fn needed(action: &str, params: &Value) -> Option<&'static str> {
    let kept = params.get("data") == Some(&Value::Bool(false));
    Some(match action {
        "read" => "logs",
        "container.start" | "stack.up" => "start",
        "container.stop" | "stack.down" => "stop",
        "container.restart" => "restart",
        "container.limits" => "limits",
        "stack.pull" | "stack.update" | "stack.version" | "container.update" => "update",
        // Le « risque accepté » donne la machine entière à un conteneur.
        "template.deploy" | "unraid.docker" if params.get("allow_dangerous").is_some_and(|v| *v != Value::Bool(false)) => return None,
        "template.deploy" | "image.load" | "unraid.docker" => "install",
        "container.remove" | "stack.remove" => {
            if kept {
                "remove"
            } else {
                "erase"
            }
        }
        "image.prune" => "clean",
        "apt.upgrade" => "upgrade",
        "system.reboot" => "reboot",
        "parity.check" | "parity.pause" | "parity.resume" => "parity",
        "agent.update" => "agent",
        "ssh.open" => "terminal",
        // Un terminal dans un docker, ou sur Unraid, peut tout y faire.
        "container.shell" | "host.shell" => return None,
        // Élargir les dossiers permis reviendrait à se donner plus de droits.
        "agent.config" => match params.as_object() {
            Some(m) if !m.keys().any(|k| CRITICAL_CONFIG_KEYS.contains(&k.as_str())) => "config",
            _ => return None,
        },
        "dash.config" => SETTINGS,
        "guest.power" => match params.get("do").and_then(Value::as_str) {
            Some("start") => "vm-start",
            Some("shutdown") => "vm-stop",
            Some("reboot") => "vm-restart",
            _ => return None,
        },
        _ => return None,
    })
}

impl Signer {
    /// Peut tout faire, y compris gérer les autres clés.
    pub fn full(&self) -> bool {
        self.allow.is_none() && self.max_level == Level::Critique
    }

    /// Bloquée, ou sa date de fin est passée.
    pub fn closed(&self, now: i64) -> bool {
        self.blocked || self.until.is_some_and(|t| now >= t)
    }

    /// Ce droit, sur cette machine. Une ligne propre à la machine remplace
    /// celle de toutes les machines, elle ne s'y ajoute pas.
    pub fn granted(&self, machine: &str, right: &str) -> bool {
        self.allow.as_ref().is_none_or(|a| a.get(machine).or_else(|| if machine == DASHBOARD { None } else { a.get(ANY) }).is_some_and(|r| r.contains(right)))
    }

    /// Cette clé peut-elle signer cette action, pour ce destinataire ?
    pub fn may(&self, agent: &str, action: &str, params: &Value, level: Level) -> bool {
        let Some(all) = &self.allow else { return self.max_level >= level };
        let Some(right) = needed(action, params) else { return false };
        if action == "guest.power" {
            // Le dashboard regarde ensuite chaque VM, une par une.
            return agent == DASHBOARD && all.values().any(|r| r.contains(right));
        }
        self.granted(agent, right)
    }
}

/// Une liste bien formée : machines nommées, droits connus et à leur place.
pub fn valid(r: &Rights) -> bool {
    r.len() <= 200
        && r.iter().all(|(m, l)| {
            let known = |x: &String| if m == DASHBOARD { x == SETTINGS } else { DOCKER.contains(&x.as_str()) || MACHINE.contains(&x.as_str()) };
            (m == ANY || valid_name(m)) && l.iter().all(known)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::{ACTIONS, required_level};
    use crate::signers::{KeyType, Policy};
    use serde_json::json;

    fn key(allow: Value) -> Signer {
        let allow = serde_json::from_value(allow).unwrap();
        Signer { id: "k".into(), kind: KeyType::Ed25519, public_key: String::new(), max_level: Level::Lecture, allow, until: None, blocked: false }
    }

    fn may(k: &Signer, agent: &str, action: &str, p: &Value) -> bool {
        k.may(agent, action, p, required_level(action, p, &Policy::default()).unwrap())
    }

    #[test]
    fn start_but_not_stop() {
        let k = key(json!({"*": ["start", "vm-start"]}));
        let p = json!({});
        assert!(may(&k, "a", "container.start", &p) && may(&k, "a", "stack.up", &p));
        for a in ["container.stop", "container.restart", "stack.down", "read", "system.reboot", "ssh.open", "signers.update", "template.deploy", "image.load"] {
            assert!(!may(&k, "a", a, &p), "{a}");
        }
        assert!(may(&k, DASHBOARD, "guest.power", &json!({"do": "start"})));
        assert!(!may(&k, DASHBOARD, "guest.power", &json!({"do": "shutdown"})));
        assert!(!may(&k, DASHBOARD, "guest.power", &json!({"do": "autre"})));
        assert!(!may(&k, DASHBOARD, "dash.config", &p) && !may(&k, "a", "guest.power", &json!({"do": "start"})));
    }

    #[test]
    fn one_machine_replaces_all() {
        let k = key(json!({"*": ["start"], "a": ["stop"], "b": []}));
        let p = json!({});
        assert!(may(&k, "c", "container.start", &p) && may(&k, "a", "container.stop", &p));
        assert!(!may(&k, "a", "container.start", &p) && !may(&k, "b", "container.start", &p) && !may(&k, "c", "container.stop", &p));
    }

    /// Même avec toutes les cases, une clé limitée ne prend pas le contrôle.
    #[test]
    fn every_box_is_not_everything() {
        let all: Vec<&str> = DOCKER.iter().chain(MACHINE).copied().collect();
        let k = key(json!({"*": all, "dashboard": [SETTINGS]}));
        assert!(valid(k.allow.as_ref().unwrap()) && !k.full());
        assert!(!may(&k, "a", "signers.update", &json!({})) && !may(&k, DASHBOARD, "signers.update", &json!({})));
        assert!(!may(&k, "a", "template.deploy", &json!({"allow_dangerous": true})));
        assert!(!may(&k, "a", "template.deploy", &json!({"allow_dangerous": 1})));
        assert!(!may(&k, "a", "unraid.docker", &json!({"allow_dangerous": true})));
        for c in CRITICAL_CONFIG_KEYS {
            assert!(!may(&k, "a", "agent.config", &json!({*c: []})), "{c}");
        }
        assert!(may(&k, "a", "agent.config", &json!({"prune_keep": 2})) && may(&k, "a", "container.remove", &json!({})));
        let r = key(json!({"*": ["remove"]}));
        assert!(
            may(&r, "a", "stack.remove", &json!({"data": false}))
                && !may(&r, "a", "stack.remove", &json!({"data": ["volume:x"]}))
                && !may(&r, "a", "stack.remove", &json!({}))
        );
        // Aucune action connue n'est oubliée par hasard.
        let none: Vec<&str> = ACTIONS.iter().map(|a| a.0).filter(|a| needed(a, &json!({"do": "start"})).is_none()).collect();
        assert_eq!(none, ["signers.update", "container.shell", "host.shell"]);
    }

    #[test]
    fn shapes() {
        let v = |x: Value| valid(&serde_json::from_value(x).unwrap());
        assert!(v(json!({})) && v(json!({"*": ["start"], "m-1": []})));
        assert!(!v(json!({"*": ["tout"]})) && !v(json!({"*": ["settings"]})) && !v(json!({"dashboard": ["start"]})) && !v(json!({"../x": []})));
    }

    #[test]
    fn closing() {
        let mut k = key(json!(null));
        assert!(!k.closed(5));
        k.until = Some(5);
        assert!(k.closed(5) && !k.closed(4));
        k.blocked = true;
        assert!(k.closed(4));
    }
}
