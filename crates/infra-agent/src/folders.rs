// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Les dossiers d'Unraid, pour choisir celui d'un docker. Seulement des noms de
//! dossiers, seulement dans `/mnt` : jamais un fichier ni son contenu.
use crate::compose_check::resolve;
use infra_common::util::{nonce, now};
use serde_json::{Value, json};
use std::os::unix::fs::{PermissionsExt, lchown};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Le stockage d'Unraid. Le reste est en mémoire vive : perdu au redémarrage.
pub const TOP: &str = "/mnt";
const MOST: usize = 500;
/// Le temps de remplir les cases d'un docker.
const LASTS: i64 = 30 * 60;

/// Une signature ouvre les cases d'un docker ; son laissez-passer évite d'en
/// demander une à chaque dossier ouvert. Il ne sert qu'à lire ces noms.
#[derive(Default)]
pub struct Passes(Mutex<Vec<(String, i64)>>);

impl Passes {
    pub fn give(&self) -> String {
        let (mut l, id) = (self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner), nonce());
        l.retain(|p| p.1 > now());
        if l.len() >= 16 {
            l.remove(0);
        }
        l.push((id.clone(), now() + LASTS));
        id
    }

    pub fn good(&self, id: &str) -> bool {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().any(|p| p.0 == id && p.1 > now())
    }
}

/// Un nom qu'on peut donner à Docker et montrer à l'écran.
fn plain(n: &str) -> bool {
    !n.starts_with('.') && !n.contains([':', '\\']) && !n.chars().any(char::is_control)
}

/// Les dossiers de celui-ci. Un lien symbolique n'est ni montré ni suivi.
pub fn list(top: &Path, at: &str) -> Result<Value, String> {
    let p = resolve(Path::new(at)).ok_or("chemin refusé")?;
    // Même chemin après les liens : aucun ne mène ailleurs.
    if !p.starts_with(top) || p != Path::new(at).components().collect::<PathBuf>() {
        return Err("seulement les dossiers de /mnt".into());
    }
    if p.symlink_metadata().is_err() {
        return Ok(json!({"missing": true, "dirs": []}));
    }
    if !p.is_dir() {
        return Err("ce n'est pas un dossier".into());
    }
    let mut l: Vec<String> = std::fs::read_dir(&p)
        .map_err(|e| e.to_string())?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| plain(n))
        .collect();
    l.sort_by_cached_key(|n| n.to_lowercase());
    let cut = l.len() > MOST;
    l.truncate(MOST);
    Ok(json!({"dirs": l, "cut": cut}))
}

/// Ceux qui n'existent pas encore, avec leurs liens suivis. Hors de `/mnt`, ou sur
/// un disque absent, Docker les créerait en mémoire vive : c'est refusé.
pub fn missing(top: &Path, l: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut out = vec![];
    for at in l {
        let p = resolve(Path::new(at)).ok_or_else(|| format!("chemin refusé : {at}"))?;
        if p.symlink_metadata().is_ok() {
            continue;
        }
        let disk = p.strip_prefix(top).ok().and_then(|x| x.components().next()).map(|d| top.join(d));
        if !disk.is_some_and(|d| d != p && d.is_dir()) {
            return Err(format!("le dossier {at} n'existe pas sur Unraid, et ne peut pas y être créé : choisis-en un dans /mnt/user"));
        }
        out.push(p);
    }
    Ok(out)
}

/// Les crée comme la page Docker d'Unraid : à « nobody », pour que le programme du
/// docker puisse y écrire. Rend ceux qui sont neufs, du plus haut au plus bas.
/// Tout est revérifié ici : télécharger l'image a pu prendre du temps.
pub fn make(top: &Path, l: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut new = vec![];
    for p in missing(top, l)? {
        let mut todo: Vec<&Path> = p.ancestors().take_while(|a| a.symlink_metadata().is_err()).collect();
        todo.reverse();
        for d in todo {
            // `create_dir` refuse ce qui existe : on ne change que les droits d'un dossier neuf.
            let r = std::fs::create_dir(d)
                .and_then(|()| std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o777)))
                .and_then(|()| lchown(d, Some(99), Some(100)));
            if let Err(e) = r {
                undo(&new);
                return Err(format!("dossier {} impossible à créer : {e}", d.display()));
            }
            new.push(d.to_path_buf());
        }
    }
    Ok(new)
}

/// Rien n'a été installé : les dossiers neufs repartent, s'ils sont restés vides.
pub fn undo(new: &[PathBuf]) {
    for d in new.iter().rev() {
        let _ = std::fs::remove_dir(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_folder_names_below_the_top() {
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("mnt-{}", nonce()));
        for d in ["user/appdata/Tv", "user/appdata/.cache", "user/appdata/a:b", "user/films"] {
            std::fs::create_dir_all(top.join(d)).unwrap();
        }
        std::fs::write(top.join("user/appdata/secret.txt"), "x").unwrap();
        std::os::unix::fs::symlink("/etc", top.join("user/appdata/lien")).unwrap();
        let at = |s: &str| format!("{}{s}", top.display());
        assert_eq!(list(&top, &at("/user/appdata/")).unwrap()["dirs"], json!(["Tv"]));
        assert_eq!(list(&top, &at("/user/nouveau")).unwrap()["missing"], true);
        for bad in ["/", "/etc", "/boot", "mnt/user", "", "/mnt/../etc"] {
            assert!(list(&top, bad).is_err(), "{bad}");
        }
        for bad in ["/user/appdata/lien", "/user/appdata/lien/ssl", "/user/../../etc", "/user/appdata/secret.txt", "x"] {
            assert!(list(&top, &at(bad)).is_err(), "{bad}");
        }

        let miss = |s: &str| missing(&top, &[at(s)]);
        assert_eq!(miss("/user/films").unwrap(), Vec::<PathBuf>::new());
        assert_eq!(miss("/user/appdata/a/b").unwrap(), [top.join("user/appdata/a/b")]);
        for bad in ["/absent/a", "/neuf", "/user/appdata/lien/neuf", "/user/../user/x"] {
            assert!(miss(bad).is_err(), "{bad}");
        }
        assert!(missing(&top, &["/appdata/tv".into()]).is_err());
        assert_eq!(missing(&top, &["/etc".into()]).unwrap(), Vec::<PathBuf>::new());
        // Défaire n'enlève que ce qui est neuf et vide.
        let new = [top.join("user/appdata/a"), top.join("user/appdata/a/b")];
        std::fs::create_dir_all(&new[1]).unwrap();
        std::fs::write(new[1].join("gardé"), "x").unwrap();
        undo(&new);
        assert!(new[1].is_dir());
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn a_pass_is_known_or_refused() {
        let p = Passes::default();
        let id = p.give();
        assert!(p.good(&id) && !p.good("") && !p.good("autre"));
        for _ in 0..16 {
            p.give();
        }
        assert!(!p.good(&id));
    }
}
