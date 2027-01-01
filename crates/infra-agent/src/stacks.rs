// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Découverte des stacks : `<racine>/<nom>/compose.yml` et variantes.
use crate::config::{Config, Mode};
use crate::{docker, exec};
use infra_proto::action::valid_name;
use serde_json::{Value, json};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const FILES: [&str; 4] = ["compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"];

#[derive(Debug, Clone)]
pub struct Stack {
    pub name: String,
    pub dir: PathBuf,
    pub file: PathBuf,
}

pub fn discover(cfg: &Config) -> Vec<Stack> {
    let mut out: Vec<Stack> = Vec::new();
    for root in &cfg.tunable.stack_roots {
        for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
            let Some(name) = e.file_name().to_str().map(str::to_owned) else { continue };
            // Un lien symbolique pourrait mener hors de la racine : ignoré.
            if !valid_name(&name) || !e.file_type().is_ok_and(|t| t.is_dir()) || out.iter().any(|s| s.name == name) {
                continue;
            }
            let dir = root.join(&name);
            if let Some(file) = FILES.iter().map(|f| dir.join(f)).find(|f| f.is_file()) {
                out.push(Stack { name, dir, file });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn find(cfg: &Config, name: &str) -> Option<Stack> {
    if !valid_name(name) {
        return None;
    }
    discover(cfg).into_iter().find(|s| s.name == name)
}

/// Dossiers de stacks où le compte du terminal peut entrer : les applis y
/// laissent souvent des clés dans des fichiers ouverts à tous.
pub fn open_to_terminal(cfg: &Config) -> Vec<PathBuf> {
    let Some(user) = &cfg.tunable.ssh_user else { return vec![] };
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let Some((uid, gids)) = account(user, &read("/etc/passwd"), &read("/etc/group")) else { return vec![] };
    let enters = |p: &Path| std::fs::metadata(p).is_ok_and(|m| can_enter(m.mode(), m.uid(), m.gid(), uid, &gids));
    discover(cfg).into_iter().filter(|s| s.dir.parent().is_some_and(enters) && enters(&s.dir)).map(|s| s.dir).take(30).collect()
}

/// Numéros d'un compte et de tous ses groupes.
fn account(user: &str, passwd: &str, group: &str) -> Option<(u32, Vec<u32>)> {
    let (uid, gid) = passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&user)).then(|| Some((f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?)))?
    })?;
    let more = group.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        f.get(3)?.split(',').any(|m| m == user).then(|| f.get(2)?.parse().ok())?
    });
    Some((uid, std::iter::once(gid).chain(more).collect()))
}

/// Comme le noyau : la première catégorie qui convient décide seule.
fn can_enter(mode: u32, owner: u32, group: u32, uid: u32, gids: &[u32]) -> bool {
    let bits = if owner == uid {
        mode >> 6
    } else if gids.contains(&group) {
        mode >> 3
    } else {
        mode
    };
    bits & 1 != 0
}

/// Le conteneur vient du compose de ce dossier, même par un lien symbolique.
pub fn same_dir(c: &Value, dir: &Path) -> bool {
    c["working_dir"].as_str().is_some_and(|w| Path::new(w) == dir || dir.canonicalize().is_ok_and(|d| Path::new(w).canonicalize().is_ok_and(|w| w == d)))
}

pub fn installed() -> bool {
    ["/usr/bin/docker", "/usr/local/bin/docker"].iter().any(|p| Path::new(p).exists())
}

/// Docker ne répond pas : absent, désactivé par choix, ou en panne ?
/// `on` veut dire « devrait marcher » : là, son silence est une alerte.
pub async fn docker_state(cfg: &Config) -> &'static str {
    if cfg.mode == Mode::Unraid {
        // Settings, Docker, « Enable Docker ». Sans fichier, Unraid ne le lance pas.
        return unraid_docker(&std::fs::read_to_string(cfg.boot_config_dir.join("docker.cfg")).unwrap_or_default());
    }
    if !cfg.docker_socket.exists() && !installed() {
        return "absent";
    }
    let o = exec::run("systemctl", &["is-enabled", "docker.service", "docker.socket"], 5).await;
    service_docker(&o.stdout)
}

fn unraid_docker(file: &str) -> &'static str {
    let on = file.lines().filter_map(|l| l.trim().strip_prefix("DOCKER_ENABLED=")).next_back();
    if on.is_some_and(|v| v.trim_matches(['"', '\'', ' ']) == "yes") { "on" } else { "off" }
}

/// Une réponse par unité. Désactivé seulement si aucune des deux ne le lance.
fn service_docker(said: &str) -> &'static str {
    let l: Vec<&str> = said.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if !l.is_empty() && l.iter().all(|x| matches!(*x, "disabled" | "masked" | "masked-runtime" | "not-found")) { "off" } else { "on" }
}

/// Actions qui n'ont pas de sens quand Docker est désactivé ou absent.
pub fn needs_docker(action: &str) -> bool {
    ["container.", "stack.", "image.", "template.", "unraid."].iter().any(|p| action.starts_with(p))
}

/// `docker compose` est un module à part : Unraid ne le fournit pas. Présent, on
/// ne redemande qu'après dix minutes ; absent, après une minute.
async fn compose() -> bool {
    static SEEN: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
    let old = SEEN.lock().ok().and_then(|s| *s);
    if let Some((_, yes)) = old.filter(|(at, yes)| at.elapsed() < Duration::from_secs(if *yes { 600 } else { 60 })) {
        return yes;
    }
    // Les dossiers où Docker cherche ses modules. La partie réseau de l'agent est
    // trop enfermée pour lancer Compose : son échec seul ne prouve rien.
    let mut here = ["/usr/libexec", "/usr/lib", "/usr/local/libexec", "/usr/local/lib"].iter();
    let yes = here.any(|d| Path::new(d).join("docker/cli-plugins/docker-compose").exists()) || exec::run("docker", &["compose", "version"], 10).await.ok;
    if let Ok(mut s) = SEEN.lock() {
        *s = Some((Instant::now(), yes));
    }
    yes
}

/// Pourquoi une action de Docker est refusée ici, s'il y a une raison.
pub async fn no_docker(cfg: &Config, action: &str) -> Option<&'static str> {
    if !needs_docker(action) {
        return None;
    }
    if docker::answers(&cfg.docker_socket).await {
        let stack = action.starts_with("stack.") || action.starts_with("template.");
        return (stack && !compose().await).then_some("Docker Compose n'est pas installé sur cette machine");
    }
    match docker_state(cfg).await {
        "off" => Some("Docker est désactivé sur cette machine"),
        "absent" => Some("Docker n'est pas installé sur cette machine"),
        _ => None,
    }
}

pub async fn report(cfg: &Config) -> Value {
    let (mut list, err) = match docker::containers(&cfg.docker_socket).await {
        Ok(l) => (l, None),
        Err(e) => match docker_state(cfg).await {
            // Voulu : rien à montrer, et rien à signaler.
            s @ ("off" | "absent") => return json!({"stacks": [], "other": [], "docker_error": null, "docker": s}),
            _ => (vec![], Some(e.to_string())),
        },
    };
    let stacks = discover(cfg);
    docker::usage(&cfg.docker_socket, &mut list).await;
    for c in &mut list {
        let img = c["image"].as_str().unwrap_or("").to_owned();
        c["local_image"] = json!(cfg.is_local_image(&img));
    }
    let mut out = Vec::new();
    for s in &stacks {
        let (mine, rest): (Vec<_>, Vec<_>) = list.into_iter().partition(|c| same_dir(c, &s.dir));
        list = rest;
        out.push(json!({"name": s.name, "file": s.file, "containers": mine}));
    }
    json!({"stacks": out, "other": list, "docker_error": err, "docker": "on", "compose": compose().await})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_off_by_choice_is_not_a_failure() {
        assert_eq!(unraid_docker("DOCKER_ENABLED=\"yes\"\nDOCKER_OPTS=\"\"\n"), "on");
        for off in ["", "DOCKER_ENABLED=\"no\"\n", "#DOCKER_ENABLED=\"yes\"\n"] {
            assert_eq!(unraid_docker(off), "off", "{off}");
        }
        assert_eq!(service_docker("disabled\ndisabled\n"), "off");
        assert_eq!(service_docker("masked\nmasked\n"), "off");
        assert_eq!(service_docker("disabled\nenabled\n"), "on");
        // systemctl muet : on ne sait pas, donc on ne cache rien.
        assert_eq!(service_docker(""), "on");
        assert!(needs_docker("stack.up") && needs_docker("template.deploy") && !needs_docker("apt.upgrade") && !needs_docker("ssh.open"));
    }

    #[test]
    fn terminal_access() {
        let (p, g) = ("root:x:0:0::/root:/bin/sh\nana:x:1000:1000::/home/ana:/bin/bash\n", "root:x:0:\nana:x:1000:\nmedia:x:50:bob,ana\nx:x:51:anabel\n");
        let (uid, gids) = account("ana", p, g).unwrap();
        assert_eq!((uid, gids.as_slice()), (1000, [1000, 50].as_slice()));
        assert!(account("bob", p, g).is_none());
        assert!(can_enter(0o755, 0, 0, uid, &gids));
        assert!(can_enter(0o750, 0, 50, uid, &gids));
        assert!(can_enter(0o711, 0, 0, uid, &gids));
        assert!(!can_enter(0o750, 0, 60, uid, &gids));
        // Le groupe décide avant « les autres ».
        assert!(!can_enter(0o705, 0, 1000, uid, &gids));
    }

    #[test]
    fn discovery_ignores_traps() {
        let root = std::env::temp_dir().join(format!("st{}", infra_common::util::now())).join("opt");
        for d in ["bon", "autre", "Mauvais Nom", "vide", "$(id)"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("bon/compose.yml"), "").unwrap();
        std::fs::write(root.join("autre/docker-compose.yml"), "").unwrap();
        std::fs::write(root.join("Mauvais Nom/compose.yml"), "").unwrap();
        std::fs::write(root.join("$(id)/compose.yml"), "").unwrap();
        std::os::unix::fs::symlink(root.join("bon"), root.join("lien")).unwrap();
        let mut c = crate::config::sample();
        c.tunable.stack_roots = vec![root.clone()];
        assert_eq!(discover(&c).iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["autre", "bon"]);
        for bad in ["../bon", "lien", "vide", "$(id)", "", "bon/", "bon;ls"] {
            assert!(find(&c, bad).is_none(), "{bad}");
        }
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }
}
