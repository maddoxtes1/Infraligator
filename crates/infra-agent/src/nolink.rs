// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Dossiers touchés en root là où un docker peut écrire. Entre deux étapes, il
//! peut remplacer un dossier par un lien vers le système. On descend donc depuis
//! `/` un dossier ouvert à la fois, sans jamais suivre de lien, et on agit sur
//! ce qui est ouvert, jamais sur un chemin relu.
use std::ffi::OsStr;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{Error, Result};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Component, Path, PathBuf};

/// Le dossier ouvert lui-même, même s'il a été déplacé ou remplacé depuis.
pub fn inside(d: &File) -> PathBuf {
    format!("/proc/self/fd/{}", d.as_raw_fd()).into()
}

fn step(d: &File, name: &OsStr) -> Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(inside(d).join(name))
}

/// Ouvre ce dossier. Un lien, où qu'il soit dans le chemin, est une erreur.
pub fn open(p: &Path) -> Result<File> {
    let mut d = File::open("/")?;
    for c in p.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => d = step(&d, n)?,
            _ => return Err(Error::other("chemin refusé")),
        }
    }
    Ok(d)
}

fn above(p: &Path) -> Result<(File, &OsStr)> {
    let (Some(up), Some(name)) = (p.parent(), p.file_name()) else { return Err(Error::other("chemin refusé")) };
    Ok((open(up)?, name))
}

/// Crée un dossier neuf : refusé s'il existe. Fermé jusqu'à ce que son
/// propriétaire et ses droits soient posés.
pub fn create(p: &Path, mode: u32, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
    let (up, name) = above(p)?;
    std::fs::DirBuilder::new().mode(0o700).create(inside(&up).join(name))?;
    let d = step(&up, name)?;
    fchown(&d, uid, gid)?;
    d.set_permissions(Permissions::from_mode(mode))
}

/// Seulement s'il est vide.
pub fn remove_empty(p: &Path) -> Result<()> {
    let (up, name) = above(p)?;
    std::fs::remove_dir(inside(&up).join(name))
}

/// Un fichier, ou un dossier et tout ce qu'il contient. Un lien est enlevé, pas suivi.
pub fn remove(p: &Path) -> Result<()> {
    let (up, name) = above(p)?;
    let at = inside(&up).join(name);
    if at.symlink_metadata()?.is_dir() { std::fs::remove_dir_all(at) } else { std::fs::remove_file(at) }
}

/// Droits d'un vrai fichier ; rien si c'est un lien ou autre chose.
pub fn restrict(p: &Path, mode: u32) -> Result<()> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p)?;
    if f.metadata()?.is_file() { f.set_permissions(Permissions::from_mode(mode)) } else { Err(Error::other("pas un fichier")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn mode(p: &Path) -> u32 {
        p.metadata().unwrap().permissions().mode() & 0o777
    }

    fn place() -> PathBuf {
        let t = std::env::temp_dir().canonicalize().unwrap().join(format!("lien-{}", infra_common::util::nonce()));
        std::fs::create_dir_all(t.join("hote/garde")).unwrap();
        std::fs::set_permissions(t.join("hote"), Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(t.join("app")).unwrap();
        std::fs::write(t.join("hote/f"), "x").unwrap();
        t
    }

    #[test]
    fn a_link_is_never_followed() {
        let t = place();
        symlink(t.join("hote"), t.join("lien")).unwrap();
        assert!(open(&t.join("lien")).is_err() && open(&t.join("lien/garde")).is_err() && open(&t.join("app/../hote")).is_err());
        assert!(create(&t.join("lien"), 0o777, None, None).is_err());
        assert!(create(&t.join("lien/neuf"), 0o777, None, None).is_err() && !t.join("hote/neuf").exists());
        assert!(remove_empty(&t.join("lien/garde")).is_err() && remove(&t.join("lien/garde")).is_err() && t.join("hote/garde").exists());
        symlink(t.join("hote/f"), t.join("app/f")).unwrap();
        std::fs::set_permissions(t.join("hote/f"), Permissions::from_mode(0o644)).unwrap();
        assert!(restrict(&t.join("app/f"), 0o600).is_err());
        assert_eq!((mode(&t.join("hote")), mode(&t.join("hote/f"))), (0o700, 0o644));

        create(&t.join("app/neuf"), 0o777, None, None).unwrap();
        assert_eq!(mode(&t.join("app/neuf")), 0o777);
        assert!(create(&t.join("app/neuf"), 0o777, None, None).is_err());
        symlink(t.join("hote"), t.join("app/neuf/dehors")).unwrap();
        remove(&t.join("app/neuf")).unwrap();
        remove(&t.join("lien")).unwrap();
        assert!(!t.join("app/neuf").exists() && t.join("hote/f").exists());
        std::fs::remove_dir_all(&t).unwrap();
    }

    /// Un autre programme échange sans arrêt le dossier neuf, puis son parent,
    /// contre un lien : le vrai dossier de la machine ne change jamais.
    #[test]
    fn swapping_the_folder_for_a_link_gains_nothing() {
        let t = place();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let (new, app, side) = (t.join("app/neuf"), t.join("app"), t.join("cote"));
                while !stop.load(Ordering::Relaxed) {
                    if std::fs::remove_dir(&new).is_ok() {
                        let _ = symlink(t.join("hote"), &new);
                        let _ = std::fs::remove_file(&new);
                    }
                    if std::fs::rename(&app, &side).is_ok() {
                        let _ = symlink(t.join("hote"), &app);
                        let _ = std::fs::remove_file(&app);
                        std::fs::rename(&side, &app).unwrap();
                    }
                }
            });
            let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < until {
                let _ = create(&t.join("app/neuf"), 0o777, None, None);
                let _ = remove(&t.join("app/neuf"));
                let _ = remove(&t.join("app/garde"));
            }
            stop.store(true, Ordering::Relaxed);
        });
        assert_eq!(mode(&t.join("hote")), 0o700);
        assert!(t.join("hote/garde").exists() && !t.join("hote/neuf").exists());
        std::fs::remove_dir_all(&t).unwrap();
    }
}
