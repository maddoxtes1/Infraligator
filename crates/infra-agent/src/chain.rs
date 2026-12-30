// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Unraid garde `/var/log` en mémoire vive : à chaque démarrage, le journal
//! d'audit y est vide. Le numéro et l'empreinte de sa dernière entrée restent
//! sur la clé USB pour que la chaîne continue. Un journal vidé **sans**
//! redémarrage repart, lui, de 1 : le dashboard le signale.
use crate::config::{Config, Mode};
use infra_common::audit::Audit;
use infra_common::util::write_atomic;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct Chain {
    /// Absent ailleurs que sur Unraid.
    file: Option<PathBuf>,
    boot: String,
    saved: Mutex<u64>,
}

pub fn open(cfg: &Config, etc: &Path) -> std::io::Result<(Audit, Chain)> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_owned();
    at(cfg, etc, boot)
}

fn at(cfg: &Config, etc: &Path, boot: String) -> std::io::Result<(Audit, Chain)> {
    let audit = Audit::open(&cfg.log_dir)?;
    let c = Chain { file: (cfg.mode == Mode::Unraid).then(|| etc.join("audit-head.json")), boot, saved: Mutex::new(0) };
    if let Some(f) = &c.file {
        let v: Value = std::fs::read(f).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let rebooted = v["boot"].as_str().is_some_and(|b| !b.is_empty() && !c.boot.is_empty() && b != c.boot);
        if rebooted && audit.resume(v["seq"].as_u64().unwrap_or(0), v["hash"].as_str().unwrap_or("")) {
            audit.append(json!({"action": "audit.resume", "result": "reboot"}))?;
        }
    }
    Ok((audit, c))
}

impl Chain {
    /// Écrit seulement si le journal a grandi : appelé chaque minute et à
    /// l'arrêt, pour ménager la clé USB.
    pub fn save(&self, audit: &Audit) {
        let Some(f) = &self.file else { return };
        let (seq, hash) = audit.head();
        let mut old = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        if *old != seq && write_atomic(f, json!({"seq": seq, "hash": hash, "boot": self.boot}).to_string().as_bytes(), 0o600).is_ok() {
            *old = seq;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_a_reboot_but_not_a_wipe() {
        let d = std::env::temp_dir().join(infra_common::util::nonce());
        std::fs::create_dir_all(&d).unwrap();
        let mut cfg = crate::config::sample();
        cfg.mode = Mode::Unraid;
        cfg.log_dir = d.join("log");
        let run = |cfg: &Config, boot: &str| {
            let (a, c) = at(cfg, &d, boot.into()).unwrap();
            a.append(json!({"action": "agent.start"})).unwrap();
            c.save(&a);
            a.head().0
        };
        let wipe = || std::fs::remove_dir_all(d.join("log")).unwrap();
        assert_eq!((run(&cfg, "a"), run(&cfg, "a")), (1, 2));
        wipe();
        assert_eq!(run(&cfg, "b"), 4, "redémarrage : la suite");
        assert_eq!(Audit::verify(&cfg.log_dir), Ok(4));
        wipe();
        assert_eq!(run(&cfg, "b"), 1, "vidé sans redémarrage : se voit");
        cfg.mode = Mode::Debian;
        wipe();
        assert_eq!(run(&cfg, "c"), 1);
        std::fs::remove_dir_all(d).unwrap();
    }
}
