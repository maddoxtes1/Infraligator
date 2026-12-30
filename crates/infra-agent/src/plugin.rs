// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le plugin Unraid. L'agent l'écrit lui-même sur la clé USB : le même résultat,
//! qu'il arrive par le fichier .plg, par la commande du dashboard ou par une
//! mise à jour. Format vérifié avec le code public d'Unraid (unraid/webgui).
use crate::config::Config;
use crate::{exec, install};
use infra_common::http::BoxError;
use infra_common::util::{mkdir, write_atomic};
use infra_proto::hex;
use infra_proto::version::{name, split, tag};
use infra_proto::webauthn::sha256;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Stdio;

const PLG: &str = "/boot/config/plugins/infraligator.plg";
const DIR: &str = "/boot/config/plugins/infraligator";
/// Ce qu'Unraid lit pour l'onglet Plugins.
const LINK: &str = "/var/log/plugins/infraligator.plg";
const WEB: &str = "/usr/local/emhttp/plugins/infraligator";
const STOPPED: &str = "/boot/config/infra-agent/stopped";
const JOIN_LOG: &str = "/var/log/infra-agent/join.log";
const HERE: &str = env!("CARGO_PKG_VERSION");

/// « beta-0.10.12.build-02 » : seul le dashboard sait si elle est vérifiée.
fn known() -> String {
    name::<&str>(HERE, None)
}

/// Unraid compare les versions lettre à lettre : 0.10.12.02.
fn shown() -> String {
    split(HERE).map_or_else(|| HERE.into(), |(n, b)| format!("{n}.{b:02}"))
}

const FILES: &[(&str, &[u8])] = &[
    ("Infraligator.page", include_bytes!("../plugin/Infraligator.page")),
    ("README.md", include_bytes!("../plugin/README.md")),
    ("include/action.php", include_bytes!("../plugin/action.php")),
    ("images/infraligator.png", include_bytes!("../plugin/infraligator.png")),
    ("start.sh", include_bytes!("../plugin/start.sh")),
];

/// Le fichier .plg de cette version. `url` : où Unraid prend le programme s'il
/// n'est pas déjà sur la clé USB ; dans les deux cas il vérifie l'empreinte.
fn plg(sha: &str, url: &str) -> String {
    let url = if url.is_empty() { String::new() } else { format!("<URL>{url}/download/{}/infra-agent-x86_64</URL>\n", tag(HERE)) };
    include_str!("../plugin/infraligator.plg").replace("@VERSION@", HERE).replace("@SHOWN@", &shown()).replace("@SHA256@", sha).replace("@URL@", &url)
}

fn home() -> &'static str {
    infra_common::release::URL.unwrap_or("").trim_end_matches('/')
}

/// N'use pas la clé USB pour rien.
fn put(p: &Path, data: &[u8], mode: u32) -> Result<(), BoxError> {
    if std::fs::read(p).is_ok_and(|old| old == data) {
        return Ok(());
    }
    if let Some(d) = p.parent() {
        // Pas de chmod : la clé USB (FAT32) le refuse.
        std::fs::create_dir_all(d)?;
    }
    Ok(write_atomic(p, data, mode)?)
}

/// Les pages, en mémoire : Unraid les oublie à chaque démarrage.
pub fn web() -> Result<(), BoxError> {
    for (n, d) in FILES {
        put(&Path::new(WEB).join(n), d, 0o644)?;
    }
    Ok(())
}

/// Garde cette version sur la clé USB et l'inscrit dans l'onglet Plugins.
/// Le programme d'abord, le .plg ensuite : une coupure laisse l'ancienne version.
pub fn persist() -> Result<(), BoxError> {
    web()?;
    let data = std::fs::read(std::env::current_exe()?)?;
    let name = format!("infra-agent-{HERE}");
    put(&Path::new(DIR).join(&name), &data, 0o755)?;
    put(Path::new(PLG), plg(&hex(&sha256(&data)), home()).as_bytes(), 0o644)?;
    if std::fs::read_link(LINK).is_err() {
        std::fs::create_dir_all("/var/log/plugins")?;
        std::os::unix::fs::symlink(PLG, LINK)?;
    }
    for e in std::fs::read_dir(DIR)?.flatten() {
        let n = e.file_name();
        let n = n.to_string_lossy();
        if n.starts_with("infra-agent-") && *n != *name {
            let _ = std::fs::remove_file(e.path());
        }
    }
    install::leave_go()?;
    // La copie d'avant le plugin.
    let _ = std::fs::remove_file(install::etc_dir(crate::config::Mode::Unraid).join("infra-agent"));
    Ok(())
}

/// Retire tout. `by_unraid` : l'onglet Plugins range lui-même le .plg et son lien.
pub fn remove(by_unraid: bool) {
    if !by_unraid {
        let _ = std::fs::remove_file(LINK);
        let _ = std::fs::remove_file(PLG);
    }
    let _ = std::fs::remove_dir_all(DIR);
    let _ = std::fs::remove_dir_all(WEB);
}

pub fn stopped() -> bool {
    Path::new(STOPPED).exists()
}

/// Lance un programme qui survit à celui-ci.
pub fn detach(program: &str, args: &[&str], log: Option<&str>) -> Result<(), BoxError> {
    let (out, err) = match log.map(std::fs::File::create).transpose()? {
        Some(f) => (Stdio::from(f.try_clone()?), Stdio::from(f)),
        None => (Stdio::null(), Stdio::null()),
    };
    let mut c = std::process::Command::new("setsid");
    // « --fork » : init l'adopte, il ne dépend plus de nous.
    c.arg("--fork").arg(program).args(args).env_clear().env("PATH", exec::PATH).env("LC_ALL", "C").env("HOME", "/root");
    let st = c.stdin(Stdio::null()).stdout(out).stderr(err).status()?;
    if st.success() { Ok(()) } else { Err(format!("{program} : lancement impossible").into()) }
}

pub async fn start() -> Result<(), BoxError> {
    web()?;
    let _ = std::fs::remove_file(STOPPED);
    // S'il tourne déjà, sa boucle le relance avec les nouveaux réglages.
    install::stop_unraid().await;
    detach("bash", &[&format!("{WEB}/start.sh")], None)
}

async fn alive(what: &str) -> bool {
    exec::run("pgrep", &["-f", &format!("^{} {what} ", crate::privileged::BINARY)], 10).await.ok
}

/// La route vers le dashboard, si Unraid va l'oublier au redémarrage. Il ne garde
/// que ses réseaux directs et sa passerelle ; le reste se met dans « go ».
pub async fn lost_route(cfg: &Config) -> Option<String> {
    for ip in &cfg.allowed_ips {
        let o = exec::run("ip", &["route", "show", "match", &ip.to_string()], 10).await;
        let go = std::fs::read_to_string(install::GO).unwrap_or_default();
        if let Some(l) = o.stdout.lines().find_map(|l| forgotten(l, &go)) {
            return Some(l);
        }
    }
    None
}

fn forgotten(line: &str, go: &str) -> Option<String> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let [to, "via", gw, ..] = f.as_slice() else { return None };
    let kept = go.lines().any(|l| !l.trim_start().starts_with('#') && l.split_whitespace().any(|w| w == *to));
    (*to != "default" && !kept).then(|| format!("ip route add {to} via {gw}"))
}

async fn status(cfg: Option<&Config>) -> serde_json::Value {
    let join = std::fs::read_to_string(JOIN_LOG).unwrap_or_default();
    let route = match cfg {
        Some(c) => lost_route(c).await,
        None => None,
    };
    json!({
        "version": known(), "linked": cfg.is_some(), "running": alive("run").await, "stopped": stopped(),
        "joining": alive("join").await, "join_log": join.trim(), "route": route,
        "listen": cfg.map(|c| c.listen), "dashboard": cfg.map(|c| c.allowed_ips.clone()).unwrap_or_default(),
        "actions": cfg.is_some_and(|c| c.actions_enabled), "terminal": cfg.is_some_and(|c| c.terminal),
    })
}

/// `infra-agent plugin …` : appelé par le .plg et par la page du plugin.
pub async fn command(path: &Path, args: &[String]) -> Result<(), BoxError> {
    let arg = |i: usize| args.get(i).map_or("", String::as_str);
    let cfg = || Config::load(path);
    match (arg(0), arg(1)) {
        // Pour publier : écrit le .plg, avec l'empreinte de ce programme.
        ("file", url) => {
            print!("{}", plg(&hex(&sha256(&std::fs::read(std::env::current_exe()?)?)), url.trim_end_matches('/')));
            return Ok(());
        }
        _ if !crate::config::is_root() => return Err("à lancer en root".into()),
        ("boot", _) => {
            web()?;
            install::leave_go()?;
            if !path.exists() {
                println!("Infraligator {} est installé. Ouvre Réglages, Infraligator (Settings, Infraligator) pour le relier à ton dashboard.", known());
            } else if stopped() {
                println!("Infraligator {} est installé. L'agent reste arrêté, comme tu l'as demandé.", known());
            } else {
                start().await?;
                println!("Infraligator {} est installé, l'agent démarre.", known());
            }
        }
        ("status", _) => println!("{}", status(cfg().ok().as_ref()).await),
        ("start", _) => {
            let c = cfg().map_err(|_| "relie d'abord ce serveur au dashboard")?;
            start().await?;
            if !install::answers(c.listen).await {
                return Err("l'agent ne répond pas : regarde le journal".into());
            }
            println!("Agent démarré.");
        }
        ("stop", _) => {
            write_atomic(Path::new(STOPPED), b"", 0o644)?;
            install::stop_unraid().await;
            println!("Agent arrêté. Il le reste au prochain démarrage d'Unraid.");
        }
        ("actions", on @ ("on" | "off")) => {
            let mut c = cfg()?;
            c.actions_enabled = on == "on";
            c.save(path)?;
            if !stopped() {
                start().await?;
            }
            println!("{}", if c.actions_enabled { "Actions signées permises." } else { "Lecture seule." });
        }
        ("terminal", on @ ("on" | "off")) => {
            let mut c = cfg()?;
            c.terminal = on == "on";
            if c.terminal {
                crate::shell::host_ready().map_err(|e| {
                    if e.to_string() == "no_password" {
                        "root n'a pas de mot de passe sur ce serveur : mets-en un d'abord (Utilisateurs, root)".into()
                    } else {
                        e
                    }
                })?;
            }
            c.save(path)?;
            if !stopped() {
                start().await?;
            }
            println!("{}", if c.terminal { "Terminal permis : chaque ouverture demandera ta clé, puis le mot de passe root." } else { "Terminal fermé." });
        }
        ("join", code) => {
            infra_common::enroll::join_token(code).ok_or("code illisible : 16 signes, comme ABCD-EFGH-JKMN-PQRS")?;
            if alive("join").await {
                return Err("une liaison attend déjà le dashboard".into());
            }
            mkdir(Path::new("/var/log/infra-agent"), 0o700)?;
            let mut a = vec!["join", code];
            a.extend((arg(2) == "--force").then_some("--force"));
            detach(crate::privileged::BINARY, &a, Some(JOIN_LOG))?;
            println!("Le dashboard va se connecter tout seul.");
        }
        ("cancel", _) => {
            exec::run("pkill", &["-f", &format!("^{} join ", crate::privileged::BINARY)], 10).await;
            let _ = std::fs::remove_file(JOIN_LOG);
            println!("Liaison annulée.");
        }
        ("log", _) => {
            let l = std::fs::read_to_string(PathBuf::from("/var/log/infra-agent/agent.log")).unwrap_or_default();
            let l: Vec<&str> = l.lines().collect();
            println!("{}", if l.is_empty() { "(vide)".to_owned() } else { l[l.len().saturating_sub(60)..].join("\n") });
        }
        _ => return Err("plugin boot | status | start | stop | actions on|off | terminal on|off | join CODE | cancel | log | file ADRESSE".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_file() {
        let with = plg("ab12", "https://example.com/releases");
        assert!(with.contains(&format!("<URL>https://example.com/releases/download/{}/infra-agent-x86_64</URL>\n<SHA256>ab12</SHA256>", tag(HERE))));
        let without = plg("ab12", "");
        assert!(!without.contains("<URL>") && !without.contains('@') && without.contains(&format!("version=\"{}\"", shown())));
        // Unraid doit pouvoir le lire : pas de « & » ni de « < » dans les scripts.
        assert!(!without.contains('&') && without.matches("<INLINE>").count() == 2);
    }

    #[test]
    fn routes_unraid_forgets() {
        let l = "203.0.113.0/24 via 192.0.2.1 dev br0 proto static";
        assert_eq!(forgotten(l, "").unwrap(), "ip route add 203.0.113.0/24 via 192.0.2.1");
        assert_eq!(forgotten(l, "ip route add 203.0.113.0/24 via 192.0.2.1\n"), None);
        assert!(forgotten(l, "# ip route add 203.0.113.0/24 via 192.0.2.1\n").is_some());
        assert_eq!(forgotten("default via 192.0.2.1 dev br0", ""), None);
        assert_eq!(forgotten("192.0.2.0/24 dev br0 proto kernel scope link", ""), None);
    }
}
