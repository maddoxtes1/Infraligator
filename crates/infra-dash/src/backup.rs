// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Sauvegarde chiffrée : base + secrets dans un seul fichier. La clé de
//! récupération est montrée une fois, à l'installation.
use crate::app::{App, Shared};
use infra_common::http::BoxError;
use infra_common::util::{mkdir, now, stamp, write_atomic};
use infra_common::{crypt, info};
use infra_proto::{b64, unb64};
use serde_json::json;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const KEEP: usize = 14;
const MAGIC: &[u8] = b"INFRADASH-BACKUP-1\n";

/// La clé de récupération, créée au premier appel.
pub fn key(app: &App) -> Result<String, BoxError> {
    if app.secrets.get("backup.key").is_err() {
        app.secrets.put("backup.key", &infra_common::util::random::<32>())?;
    }
    Ok(b64(&app.secrets.get("backup.key")?))
}

fn push(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    out.extend_from_slice(&(name.len() as u32).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    out.extend_from_slice(data);
}

pub fn run(app: &App) -> Result<PathBuf, BoxError> {
    let dir = app.cfg.backup_dir.clone().unwrap_or_else(|| app.cfg.data.join("backups"));
    mkdir(&dir, 0o700)?;
    let tmp = app.cfg.data.join(format!(".snap-{}", infra_common::util::nonce()));
    app.db.snapshot(&tmp)?;
    let snap = std::fs::read(&tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut plain = Vec::new();
    push(&mut plain, "db.sqlite", &snap?);
    for e in std::fs::read_dir(app.cfg.data.join("secrets"))?.flatten() {
        if let Some(n) = e.file_name().to_str().filter(|n| n.ends_with(".enc")) {
            push(&mut plain, &format!("secrets/{n}"), &std::fs::read(e.path())?);
        }
    }
    let master = app.cfg.master_key.clone().unwrap_or_else(|| app.cfg.data.join("secrets/master.key"));
    push(&mut plain, "secrets/master.key", &std::fs::read(master)?);
    let k = app.secrets.get("backup.key").or_else(|_| key(app).and_then(|_| app.secrets.get("backup.key")))?;
    let path = dir.join(format!("infra-dash-{}.bak", stamp(now())));
    write_atomic(&path, &[MAGIC, &crypt::seal(&k, "backup", &plain)].concat(), 0o600)?;
    prune(&dir)?;
    info!("sauvegarde écrite", "path": path.display().to_string());
    Ok(path)
}

fn prune(dir: &Path) -> std::io::Result<()> {
    let mut old: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("infra-dash-") && n.ends_with(".bak")))
        .collect();
    old.sort();
    for p in old.iter().take(old.len().saturating_sub(KEEP)) {
        let _ = std::fs::remove_file(p);
    }
    Ok(())
}

/// Deuxième copie, sur un partage monté. Un partage démonté laisse un dossier
/// vide sur le même disque : la copie n'aurait servi à rien, donc c'est refusé.
fn copy(file: &Path, to: &Path, data: &Path) -> Result<(), BoxError> {
    let dev = |p: &Path| std::fs::metadata(p).map(|m| m.dev()).map_err(|e| format!("{} : {e}", p.display()));
    if dev(to)? == dev(data)? {
        return Err(format!("{} : le partage n'est pas monté", to.display()).into());
    }
    let sealed = std::fs::read(file)?;
    let dest = to.join(file.file_name().ok_or("nom de fichier")?);
    write_atomic(&dest, &sealed, 0o600).map_err(|e| format!("{} : {e}", to.display()))?;
    if std::fs::read(&dest)? != sealed {
        return Err(format!("{} : la copie relue est différente", to.display()).into());
    }
    Ok(prune(to)?)
}

/// Sauvegarde, puis deuxième copie si elle est réglée. Le résultat reste dans la
/// base pour l'écran. Un partage réseau mort peut bloquer sans fin : il a deux
/// minutes, et tant qu'un essai est bloqué on n'en lance pas d'autre.
pub async fn full(app: &Shared) -> Result<PathBuf, BoxError> {
    static BUSY: AtomicBool = AtomicBool::new(false);
    let a = app.clone();
    let path = tokio::task::spawn_blocking(move || run(&a)).await??;
    let mut state = json!({"at": now()});
    let mut end = Ok(path.clone());
    if let Some(to) = app.cfg.backup_copy.clone() {
        let r = if BUSY.swap(true, Ordering::SeqCst) {
            Err(format!("{} : le partage ne répond pas", to.display()))
        } else {
            let (data, dir) = (app.cfg.data.clone(), to.clone());
            let (tx, rx) = tokio::sync::oneshot::channel();
            // Un fil à part, et non `spawn_blocking` : bloqué, il empêcherait
            // aussi le dashboard de s'arrêter.
            std::thread::spawn(move || {
                let r = copy(&path, &dir, &data).map_err(|e| e.to_string());
                BUSY.store(false, Ordering::SeqCst);
                let _ = tx.send(r);
            });
            match tokio::time::timeout(Duration::from_secs(120), rx).await {
                Ok(Ok(r)) => r,
                _ => Err(format!("{} : le partage ne répond pas", to.display())),
            }
        };
        state["copy"] = json!(r.as_ref().err());
        state["to"] = json!(to);
        if let Err(e) = r {
            end = Err(e.into());
        }
    }
    app.db.set("backup_state", &state)?;
    end
}

/// Restaure dans un dossier de données **vide**.
pub fn restore(file: &Path, key: &str, data: &Path) -> Result<(), BoxError> {
    if data.join("db.sqlite").exists() {
        return Err("le dossier de données n'est pas vide".into());
    }
    let raw = std::fs::read(file)?;
    let k = unb64(key.trim()).ok_or("clé de récupération illisible")?;
    let plain = crypt::open(&k, "backup", raw.strip_prefix(MAGIC).ok_or("ce n'est pas une sauvegarde")?).ok_or("clé incorrecte ou fichier abîmé")?;
    mkdir(data, 0o700)?;
    mkdir(&data.join("secrets"), 0o700)?;
    let mut r = &plain[..];
    let mut take = |n: usize| -> Result<&[u8], BoxError> {
        let (a, b) = r.split_at_checked(n).ok_or("sauvegarde tronquée")?;
        r = b;
        Ok(a)
    };
    let total = plain.len();
    let mut used = 0;
    while used < total {
        let n = u32::from_be_bytes(take(4)?.try_into()?) as usize;
        let name = std::str::from_utf8(take(n)?)?.to_owned();
        let len = usize::try_from(u64::from_be_bytes(take(8)?.try_into()?))?;
        let body = take(len)?;
        used += 12 + n + len;
        let good = name == "db.sqlite" || name.strip_prefix("secrets/").is_some_and(infra_proto::action::valid_name);
        if !good {
            return Err("nom de fichier inattendu".into());
        }
        write_atomic(&data.join(&name), body, 0o600)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_copy_needs_another_disk() {
        let d = std::env::temp_dir().join(format!("infra-bak-{}", infra_common::util::nonce()));
        let same = d.join("partage");
        mkdir(&same, 0o700).unwrap();
        let f = d.join("infra-dash-20260101-000000.bak");
        std::fs::write(&f, b"x").unwrap();
        assert!(copy(&f, &same, &d).unwrap_err().to_string().contains("pas monté"));
        assert!(copy(&f, &d.join("absent"), &d).is_err());
        let other = Path::new("/dev/shm").join(d.file_name().unwrap());
        if mkdir(&other, 0o700).is_ok() && other.metadata().unwrap().dev() != d.metadata().unwrap().dev() {
            for i in 10..30 {
                std::fs::write(other.join(format!("infra-dash-202501{i}-000000.bak")), b"").unwrap();
            }
            std::fs::write(other.join("a-moi.txt"), b"").unwrap();
            copy(&f, &other, &d).unwrap();
            assert_eq!(std::fs::read(other.join(f.file_name().unwrap())).unwrap(), b"x");
            assert_eq!(std::fs::read_dir(&other).unwrap().count(), KEEP + 1);
            assert!(other.join("a-moi.txt").exists());
        }
        let _ = std::fs::remove_dir_all(&other);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
