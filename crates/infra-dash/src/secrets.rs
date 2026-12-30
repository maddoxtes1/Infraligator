// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Secrets au repos : un fichier chiffré par secret, clé maîtresse à part.
use infra_common::http::BoxError;
use infra_common::util::{mkdir, random, write_atomic};
use infra_common::{crypt, info};
use std::path::{Path, PathBuf};

pub struct Secrets {
    dir: PathBuf,
    master: [u8; 32],
}

impl Secrets {
    /// `key_file` permet de garder la clé maîtresse hors du dossier de données
    /// (et donc hors d'une copie brute de celui-ci).
    pub fn open(dir: &Path, key_file: Option<&Path>) -> Result<Self, BoxError> {
        mkdir(dir, 0o700)?;
        let path = key_file.map_or_else(|| dir.join("master.key"), Path::to_path_buf);
        let master = match std::fs::read(&path) {
            Ok(k) => k.try_into().map_err(|_| "clé maîtresse : 32 octets attendus")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::read_dir(dir)?.next().is_some() {
                    return Err("clé maîtresse absente alors que des secrets existent".into());
                }
                let k = random::<32>();
                write_atomic(&path, &k, 0o600)?;
                info!("clé maîtresse créée", "path": path.display().to_string());
                k
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Self { dir: dir.into(), master })
    }

    fn path(&self, name: &str) -> Result<PathBuf, BoxError> {
        if infra_proto::action::valid_name(name) { Ok(self.dir.join(format!("{name}.enc"))) } else { Err("nom de secret invalide".into()) }
    }

    pub fn put(&self, name: &str, data: &[u8]) -> Result<(), BoxError> {
        Ok(write_atomic(&self.path(name)?, &crypt::seal(&self.master, name, data), 0o600)?)
    }

    pub fn get(&self, name: &str) -> Result<Vec<u8>, BoxError> {
        let raw = std::fs::read(self.path(name)?).map_err(|_| format!("secret {name} absent"))?;
        crypt::open(&self.master, name, &raw).ok_or_else(|| format!("secret {name} illisible").into())
    }

    pub fn text(&self, name: &str) -> Result<String, BoxError> {
        Ok(String::from_utf8(self.get(name)?)?)
    }

    pub fn delete(&self, name: &str) {
        if let Ok(p) = self.path(name) {
            let _ = std::fs::remove_file(p);
        }
    }

    /// Efface les secrets de canaux et d'intégrations que plus rien n'utilise
    /// (arrêt entre deux écritures). Aucun autre secret n'est regardé.
    pub fn sweep(&self, used: &[String]) -> Result<usize, BoxError> {
        let mut n = 0;
        for e in std::fs::read_dir(&self.dir)?.flatten() {
            let file = e.file_name().to_string_lossy().into_owned();
            let Some(name) = file.strip_suffix(".enc").filter(|n| n.starts_with("chan-") || n.starts_with("inst-")) else { continue };
            if !used.iter().any(|u| u == name.strip_suffix("-power").unwrap_or(name)) {
                std::fs::remove_file(e.path())?;
                n += 1;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orphans_only() {
        let d = std::env::temp_dir().join(format!("infra-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let s = Secrets::open(&d, None).unwrap();
        for n in ["chan-a", "chan-b", "inst-a", "inst-a-power", "inst-b", "inst-b-power", "totp", "vapid.key", "backup.key"] {
            s.put(n, b"x").unwrap();
        }
        assert_eq!(s.sweep(&["chan-a".into(), "inst-a".into()]).unwrap(), 3);
        for n in ["chan-a", "inst-a", "inst-a-power", "totp", "vapid.key", "backup.key"] {
            assert!(s.get(n).is_ok(), "{n}");
        }
        for n in ["chan-b", "inst-b", "inst-b-power"] {
            assert!(s.get(n).is_err(), "{n}");
        }
        assert!(Secrets::open(&d, None).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
