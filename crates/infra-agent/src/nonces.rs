// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Nonces déjà vus, gardés 24 h sur disque : un redémarrage n'ouvre pas de
//! fenêtre de rejeu.
use infra_common::util::{now, write_atomic};
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const KEEP: i64 = 24 * 3600;

pub struct Nonces {
    path: PathBuf,
    seen: Mutex<(HashMap<String, i64>, i64)>,
}

impl Nonces {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let mut m = HashMap::new();
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            // Illisible : refuser de démarrer plutôt que d'oublier des nonces.
            Err(e) => return Err(e),
        };
        for l in text.lines() {
            if let Some((t, n)) = l.split_once(' ') {
                m.insert(n.to_owned(), t.parse().unwrap_or(now()));
            }
        }
        let s = Self { path: path.into(), seen: Mutex::new((m, 0)) };
        s.purge(&mut s.seen.lock().unwrap_or_else(|e| e.into_inner()))?;
        Ok(s)
    }

    fn purge(&self, g: &mut (HashMap<String, i64>, i64)) -> std::io::Result<()> {
        let t = now();
        g.0.retain(|_, at| *at > t - KEEP);
        g.1 = t;
        let text: String = g.0.iter().map(|(n, at)| format!("{at} {n}\n")).collect();
        write_atomic(&self.path, text.as_bytes(), 0o600)
    }

    /// Vrai si le nonce est neuf ; il est alors écrit sur disque **avant** de
    /// répondre. Toute erreur compte comme un refus.
    pub fn consume(&self, nonce: &str) -> bool {
        let mut g = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.contains_key(nonce) {
            return false;
        }
        let t = now();
        if t - g.1 > 3600 && self.purge(&mut g).is_err() {
            return false;
        }
        let ok = std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(&self.path).and_then(|mut f| {
            f.write_all(format!("{t} {nonce}\n").as_bytes())?;
            f.sync_data()
        });
        if ok.is_err() {
            return false;
        }
        g.0.insert(nonce.into(), t);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_survives_restart() {
        let p = std::env::temp_dir().join(infra_common::util::nonce());
        let n = Nonces::open(&p).unwrap();
        assert!(n.consume("a"));
        assert!(!n.consume("a"));
        drop(n);
        let n = Nonces::open(&p).unwrap();
        assert!(!n.consume("a"));
        assert!(n.consume("b"));
        std::fs::write(&p, format!("{} vieux\n{} neuf\n", now() - KEEP - 1, now())).unwrap();
        let n = Nonces::open(&p).unwrap();
        assert!(n.consume("vieux"));
        assert!(!n.consume("neuf"));
        std::fs::remove_file(p).unwrap();
    }
}
