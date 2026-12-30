// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Journal d'audit en ajout seulement, chaîné par SHA-256, un fichier par mois.
use crate::util::{civil, now};
use infra_proto::canon::to_canonical;
use infra_proto::hex;
use infra_proto::webauthn::sha256;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct Audit {
    dir: PathBuf,
    head: Mutex<(u64, String)>,
}

fn entry_hash(entry: &Value) -> Option<String> {
    let mut e = entry.clone();
    e.as_object_mut()?.remove("hash");
    Some(hex(&sha256(to_canonical(&e).ok()?.as_bytes())))
}

pub fn files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl")))
        .collect();
    v.sort();
    v
}

/// Parcourt les entrées sans charger tout le journal en mémoire.
fn entries(dir: &Path) -> impl Iterator<Item = Option<Value>> {
    files(dir).into_iter().filter_map(|f| std::fs::File::open(f).ok()).flat_map(|f| BufReader::new(f).lines()).map(|l| serde_json::from_str(&l.ok()?).ok())
}

impl Audit {
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        crate::util::mkdir(dir, 0o700)?;
        let last = entries(dir).flatten().last();
        let head = last.and_then(|e| Some((e["seq"].as_u64()?, e["hash"].as_str()?.to_owned()))).unwrap_or((0, GENESIS.into()));
        Ok(Self { dir: dir.into(), head: Mutex::new(head) })
    }

    /// Rien sur le disque, mais la suite d'une chaîne connue : son numéro et son
    /// empreinte sont repris, la première entrée nouvelle s'y rattache.
    pub fn resume(&self, seq: u64, hash: &str) -> bool {
        let mut head = self.head.lock().unwrap_or_else(|e| e.into_inner());
        let good = head.0 == 0 && seq > 0 && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        if good {
            *head = (seq, hash.into());
        }
        good
    }

    /// Ajoute une entrée. L'erreur doit empêcher l'action : pas de trace, pas
    /// d'exécution.
    pub fn append(&self, fields: Value) -> std::io::Result<()> {
        let mut head = self.head.lock().unwrap_or_else(|e| e.into_inner());
        let ts = now();
        let mut e = fields;
        let bad = || std::io::Error::other("entrée d'audit invalide");
        let m = e.as_object_mut().ok_or_else(bad)?;
        m.insert("seq".into(), json!(head.0 + 1));
        m.insert("ts".into(), json!(ts));
        m.insert("prev".into(), json!(head.1));
        let hash = entry_hash(&e).ok_or_else(bad)?;
        e["hash"] = json!(hash);
        let (y, mo, _) = civil(ts);
        let path = self.dir.join(format!("audit-{y:04}-{mo:02}.jsonl"));
        let fresh = !path.exists();
        let mut f = std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(&path)?;
        f.write_all(format!("{e}\n").as_bytes())?;
        f.sync_data()?;
        *head = (head.0 + 1, hash);
        if fresh {
            // Conservation : 12 mois en plus du mois courant.
            let all = files(&self.dir);
            for old in all.iter().take(all.len().saturating_sub(13)) {
                let _ = std::fs::remove_file(old);
            }
        }
        Ok(())
    }

    pub fn head(&self) -> (u64, String) {
        self.head.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Taille totale du journal, en octets.
    pub fn size(&self) -> u64 {
        files(&self.dir).iter().filter_map(|f| f.metadata().ok()).map(|m| m.len()).sum()
    }

    pub fn since(&self, seq: u64, limit: usize) -> Vec<Value> {
        entries(&self.dir).flatten().filter(|e| e["seq"].as_u64().is_some_and(|s| s > seq)).take(limit).collect()
    }

    /// Les plus récentes d'abord.
    pub fn tail(&self, n: usize) -> Vec<Value> {
        let from = self.head().0.saturating_sub(n as u64);
        let mut v = self.since(from, n);
        v.reverse();
        v
    }

    /// Vérifie toute la chaîne ; renvoie le numéro de la première entrée fautive.
    pub fn verify(dir: &Path) -> Result<u64, u64> {
        let mut last: Option<(u64, String)> = None;
        for e in entries(dir) {
            let at = last.as_ref().map_or(1, |l| l.0 + 1);
            let e = e.ok_or(at)?;
            let (Some(seq), Some(prev), Some(hash)) = (e["seq"].as_u64(), e["prev"].as_str(), e["hash"].as_str()) else { return Err(at) };
            if entry_hash(&e).as_deref() != Some(hash)
                || last.as_ref().is_some_and(|(s, h)| seq != s + 1 || prev != h)
                || (last.is_none() && seq == 1 && prev != GENESIS)
            {
                return Err(seq);
            }
            last = Some((seq, hash.into()));
        }
        Ok(last.map_or(0, |l| l.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_changes() {
        let dir = std::env::temp_dir().join(format!("audit-{}", crate::util::nonce()));
        let a = Audit::open(&dir).unwrap();
        for i in 0..5 {
            a.append(json!({"action": "x", "n": i})).unwrap();
        }
        drop(a);
        let a = Audit::open(&dir).unwrap(); // reprise après redémarrage
        a.append(json!({"action": "y"})).unwrap();
        assert_eq!(Audit::verify(&dir), Ok(6));
        assert_eq!(a.size(), files(&dir)[0].metadata().unwrap().len());
        assert_eq!(a.tail(2).len(), 2);
        assert_eq!(a.tail(2)[0]["seq"], 6);
        let f = &files(&dir)[0];
        let good = std::fs::read_to_string(f).unwrap();
        std::fs::write(f, good.replace("\"n\":2", "\"n\":9")).unwrap();
        assert_eq!(Audit::verify(&dir), Err(3));
        let cut: String = good.lines().filter(|l| !l.contains("\"seq\":4")).map(|l| format!("{l}\n")).collect();
        std::fs::write(f, cut).unwrap();
        assert_eq!(Audit::verify(&dir), Err(5));
        std::fs::remove_dir_all(&dir).unwrap();
        // Un journal gardé en mémoire vive repart après un redémarrage, à sa place.
        let a = Audit::open(&dir).unwrap();
        let known = "a".repeat(64);
        assert!(!a.resume(3, "x") && a.resume(41, &known) && !a.resume(50, &known));
        a.append(json!({"action": "z"})).unwrap();
        assert_eq!((a.head().0, a.tail(1)[0]["prev"].as_str(), Audit::verify(&dir)), (42, Some(known.as_str()), Ok(42)));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
