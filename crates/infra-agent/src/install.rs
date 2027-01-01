// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Installation, désinstallation et réglages locaux. Tout ce qui est ici se
//! lance en root, à la main, sur la machine.
use crate::config::{Config, Mode};
use crate::exec;
use infra_common::http::BoxError;
use infra_common::util::{mkdir, mkdir_guarded, write_atomic};
use std::path::{Path, PathBuf};

const UNITS: &[(&str, &str)] = &[
    ("infra-agent.service", include_str!("../units/infra-agent.service")),
    ("infra-agent-action.path", include_str!("../units/infra-agent-action.path")),
    ("infra-agent-action.service", include_str!("../units/infra-agent-action.service")),
    ("infra-agent-docker.path", include_str!("../units/infra-agent-docker.path")),
    ("infra-agent-docker.service", include_str!("../units/infra-agent-docker.service")),
    ("infra-agent-apt.service", include_str!("../units/infra-agent-apt.service")),
    ("infra-agent-apt.timer", include_str!("../units/infra-agent-apt.timer")),
];
const UNIT_DIR: &str = "/etc/systemd/system";
const SSHD: &str = "/etc/ssh/sshd_config.d/infra.conf";
pub const GO: &str = "/boot/config/go";
const GO_START: &str = "# >>> infra-agent >>>";
const GO_END: &str = "# <<< infra-agent <<<";
pub fn detect() -> Mode {
    if Path::new("/etc/unraid-version").exists() {
        Mode::Unraid
    } else if Path::new("/usr/bin/pveversion").exists() && Path::new("/run/systemd/system").exists() {
        Mode::Proxmox
    } else if !Path::new("/run/systemd/system").exists() {
        Mode::Other
    } else if Path::new("/usr/bin/apt-get").exists() {
        Mode::Debian
    } else {
        Mode::Linux
    }
}

/// Le type choisi dans le dashboard n'est qu'un nom : entre Linux ordinaires, c'est
/// ce que la machine a vraiment qui compte. Unraid et Proxmox restent à part.
pub fn settle(asked: Mode, found: Mode) -> Mode {
    let plain = |m: Mode| m.two_parts() || m == Mode::Other;
    if plain(asked) && plain(found) { found } else { asked }
}

/// Les unités à poser. Sur Proxmox, seulement le service réseau, sans droits : pas
/// de partie root, donc aucune action possible.
fn units(mode: Mode) -> Vec<(&'static str, &'static str)> {
    let wanted = |n: &str| match mode {
        Mode::Proxmox => n == "infra-agent.service",
        Mode::Debian => true,
        _ => !n.contains("-apt."),
    };
    UNITS.iter().copied().filter(|u| wanted(u.0)).collect()
}

/// Docker, par les paquets signés de la distribution : aucun dépôt ajouté, aucun
/// script d'Internet. Déjà là, rien n'est touché.
pub async fn docker_install(mode: Mode) -> Result<(), BoxError> {
    if !mode.two_parts() {
        return Err("pas de Docker à installer ici".into());
    }
    if crate::stacks::installed() {
        println!("Docker est déjà installé.");
        return Ok(());
    }
    let has = |p: &str| Path::new("/usr/bin").join(p).exists();
    println!("Installation de Docker (quelques minutes)…");
    let r = if has("apt-get") {
        exec::run("apt-get", &["update"], 300).await;
        let r = apt_add("docker.io").await;
        // Ubuntu a son propre nom ; Debian 12 n'a que l'ancien Compose, inutile ici.
        if r.ok && !apt_add("docker-compose-v2").await.ok && candidate(&exec::run("apt-cache", &["policy", "docker-compose"], 30).await.stdout) >= 2 {
            apt_add("docker-compose").await;
        }
        r
    } else if has("pacman") {
        exec::run("pacman", &["-S", "--noconfirm", "--needed", "docker", "docker-compose"], 900).await
    } else if has("zypper") {
        exec::run("zypper", &["--non-interactive", "install", "docker", "docker-compose"], 900).await
    } else if has("dnf") && exec::run("dnf", &["-q", "info", "moby-engine"], 300).await.ok {
        exec::run("dnf", &["-y", "install", "moby-engine", "docker-compose"], 900).await
    } else {
        return Err("cette distribution ne fournit pas Docker : suis docs.docker.com/engine/install, le dashboard le verra tout seul".into());
    };
    if !r.ok {
        return Err(format!("il ne s'installe pas : {}", r.text()).into());
    }
    must("systemctl", &["enable", "--now", "docker.service"]).await?;
    let compose = exec::run("docker", &["compose", "version"], 20).await.ok;
    println!("Docker installé{}.", if compose { "" } else { ", mais sans Docker Compose : cette distribution ne fournit pas la version 2" });
    Ok(())
}

async fn apt_add(package: &str) -> exec::Output {
    let mut c = exec::command("apt-get", &["-y", "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=120", "install", package]);
    c.env("DEBIAN_FRONTEND", "noninteractive");
    exec::run_cmd(c, "apt-get", 900).await
}

/// Numéro majeur proposé par `apt-cache policy`, 0 si aucun.
fn candidate(policy: &str) -> u32 {
    let v = policy.lines().find_map(|l| l.trim().strip_prefix("Candidate: ")).unwrap_or("");
    let v = v.split_once(':').map_or(v, |x| x.1);
    v.split('.').next().and_then(|n| n.parse().ok()).unwrap_or(0)
}

const WITH_DOCKER: &str = "SupplementaryGroups=docker";

/// Docker installé après l'agent : le service rejoint son groupe, comme il l'aurait
/// fait à l'installation. Une unité changée à la main n'est jamais touchée.
pub async fn docker_join(mode: Mode) -> Result<(), BoxError> {
    if !mode.two_parts() || group_id("docker").is_none() {
        return Ok(());
    }
    let (name, text) = UNITS[0];
    let at = Path::new(UNIT_DIR).join(name);
    if std::fs::read_to_string(&at)? != text.replace("@DOCKER@", "") {
        return Ok(());
    }
    write_atomic(&at, text.replace("@DOCKER@", WITH_DOCKER).as_bytes(), 0o644)?;
    must("systemctl", &["daemon-reload"]).await?;
    must("systemctl", &["restart", name]).await
}

/// En plus sur Proxmox : ni les réglages et clés du cluster, ni les disques des
/// VM, ni les autres programmes. Et peu de ressources, quoi qu'il arrive.
const PVE_LIMITS: &str =
    "ProtectProc=invisible\nInaccessiblePaths=-/etc/pve -/var/lib/vz -/var/lib/pve-cluster -/etc/ssh\nMemoryMax=128M\nCPUQuota=25%\nTasksMax=64";

pub fn etc_dir(mode: Mode) -> PathBuf {
    if mode == Mode::Unraid { "/boot/config/infra-agent".into() } else { "/etc/infra-agent".into() }
}

pub async fn must(program: &str, args: &[&str]) -> Result<(), BoxError> {
    let o = exec::run(program, args, 60).await;
    if o.ok { Ok(()) } else { Err(format!("{program} {} : {}", args.join(" "), o.text()).into()) }
}

pub fn group_id(name: &str) -> Option<u32> {
    std::fs::read_to_string("/etc/group").ok()?.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&name)).then(|| f.get(2)?.parse().ok())?
    })
}

/// Rend les fichiers TLS lisibles par le service (root:infra-agent 640).
pub fn own_tls(etc: &Path) -> Result<(), BoxError> {
    let Some(gid) = group_id("infra-agent") else { return Ok(()) };
    use std::os::unix::fs::{PermissionsExt, chown};
    let d = etc.join("tls");
    for (p, m) in [(d.clone(), 0o750), (d.join("ca.der"), 0o640), (d.join("agent.der"), 0o640), (d.join("agent.key"), 0o640)] {
        chown(&p, Some(0), Some(gid))?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m))?;
    }
    Ok(())
}

/// Idempotent : peut être relancé après une mise à jour manuelle.
pub async fn install(mode: Mode) -> Result<(), BoxError> {
    let bin = Path::new(crate::privileged::BINARY);
    let me = std::env::current_exe()?;
    let copy = |to: &Path| -> Result<(), BoxError> {
        if me.as_path() != to {
            write_atomic(to, &std::fs::read(&me)?, 0o755)?;
        }
        Ok(())
    };
    copy(bin)?;
    let etc = etc_dir(mode);
    mkdir_guarded(&etc)?;
    mkdir_guarded(&etc.join("tls"))?;
    match mode {
        Mode::Unraid => {
            crate::plugin::persist()?;
        }
        Mode::Debian | Mode::Linux | Mode::Proxmox => {
            if group_id("infra-agent").is_none() {
                must("useradd", &["--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "infra-agent"])
                    .await?;
            }
            let docker = if mode == Mode::Proxmox {
                PVE_LIMITS
            } else if group_id("docker").is_some() {
                WITH_DOCKER
            } else {
                ""
            };
            for (n, t) in units(mode) {
                write_atomic(&Path::new(UNIT_DIR).join(n), t.replace("@DOCKER@", docker).as_bytes(), 0o644)?;
            }
            must("systemctl", &["daemon-reload"]).await?;
        }
        Mode::Other => println!("Pas de systemd ici : lance toi-même « {} run » au démarrage.", bin.display()),
    }
    Ok(())
}

/// Pose un nouveau binaire et relance le service. Unraid repart de sa clé USB à
/// chaque démarrage : la copie de `/boot` est changée aussi.
pub async fn put_binary(mode: Mode, data: &[u8]) -> Result<(), BoxError> {
    write_atomic(Path::new(crate::privileged::BINARY), data, 0o755)?;
    if mode == Mode::Unraid {
        // Sur la clé USB seulement une fois que la nouvelle version répond : c'est
        // elle qui s'y inscrit (plugin::persist).
        crate::plugin::start().await?;
    } else {
        exec::run("systemctl", &["restart", "infra-agent.service"], 60).await;
    }
    Ok(())
}

/// Avant la 0.8.0, l'agent démarrait depuis « go ». Le plugin s'en charge : seules
/// nos lignes partent, le reste du fichier ne bouge pas.
pub fn leave_go() -> Result<(), BoxError> {
    let Ok(go) = std::fs::read_to_string(GO) else { return Ok(()) };
    let new = without_block(&go);
    if go.contains(GO_START) && new != go {
        write_atomic(Path::new(GO), new.as_bytes(), 0o755)?;
    }
    Ok(())
}

/// Arrête l'agent ; sa boucle, si elle tourne, le relance quelques secondes après.
pub async fn stop_unraid() {
    exec::run("pkill", &["-f", "^/usr/local/bin/infra-agent run "], 10).await;
}

/// Attend que l'agent réponde vraiment sur son port.
pub async fn answers(at: std::net::SocketAddr) -> bool {
    for _ in 0..30 {
        if tokio::net::TcpStream::connect(at).await.is_ok() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    false
}

pub async fn start(mode: Mode) -> Result<(), BoxError> {
    match mode {
        Mode::Debian | Mode::Linux | Mode::Proxmox => {
            // Les autres services sont lancés par ceux-ci.
            let l: Vec<&str> = units(mode).iter().map(|u| u.0).filter(|n| *n == "infra-agent.service" || !n.ends_with(".service")).collect();
            must("systemctl", &[&["enable"], l.as_slice()].concat()).await?;
            must("systemctl", &[&["restart"], l.as_slice()].concat()).await
        }
        Mode::Unraid => {
            // Ne jamais relancer « go » : il redémarre aussi le site d'Unraid.
            crate::plugin::start().await
        }
        Mode::Other => Ok(()),
    }
}

fn without_block(go: &str) -> String {
    match (go.find(GO_START), go.find(GO_END)) {
        (Some(a), Some(b)) if a < b => format!("{}{}", &go[..a], go[b + GO_END.len()..].trim_start_matches('\n')),
        _ if go.is_empty() || go.ends_with('\n') => go.to_owned(),
        _ => format!("{go}\n"),
    }
}

pub async fn uninstall(mode: Mode, by_unraid: bool) -> Result<(), BoxError> {
    if mode == Mode::Unraid {
        leave_go()?;
        crate::plugin::remove(by_unraid);
        // Sans programme, la boucle s'arrête d'elle-même.
        let _ = std::fs::remove_file(crate::privileged::BINARY);
        stop_unraid().await;
    } else {
        for (n, _) in UNITS {
            exec::run("systemctl", &["disable", "--now", n], 60).await;
            let _ = std::fs::remove_file(Path::new(UNIT_DIR).join(n));
        }
        exec::run("systemctl", &["daemon-reload"], 60).await;
        if std::fs::read_to_string(SSHD).is_ok_and(|t| t.starts_with(LOCK)) {
            // Retirer ce réglage ouvrirait aux mots de passe un serveur que nous
            // avons installé : il est arrêté, et reste fermé.
            stop_ssh().await;
            println!("Le serveur SSH installé avec le terminal est arrêté. Ses règles restent dans {SSHD}.");
        } else if std::fs::remove_file(SSHD).is_ok() {
            exec::run("systemctl", &["reload", ssh_unit()], 30).await;
        }
        exec::run("userdel", &["infra-agent"], 30).await;
    }
    for d in ["/var/lib/infra-agent", "/var/lib/infra-agent-root", "/var/log/infra-agent", "/run/infra-agent"] {
        let _ = std::fs::remove_dir_all(d);
    }
    let _ = std::fs::remove_dir_all(etc_dir(mode));
    for b in [PathBuf::from(crate::privileged::BINARY), Path::new(crate::privileged::BINARY).with_extension("prev")] {
        let _ = std::fs::remove_file(b);
    }
    println!("infra-agent désinstallé.");
    Ok(())
}

const LOCK: &str = "# Serveur SSH installé par infra-agent : aucun mot de passe, pas de root.\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n";

/// Le réglage de `sshd`. `alone` : c'est nous qui l'avons installé, personne
/// d'autre n'y entre.
fn sshd_text(user: &str, from: &[String], alone: bool) -> String {
    let mut out = String::new();
    if alone {
        let who = if from.is_empty() { user.to_owned() } else { from.iter().map(|f| format!("{user}@{f}")).collect::<Vec<_>>().join(" ") };
        out = format!("{LOCK}AllowUsers {who}\n");
    }
    if !from.is_empty() {
        out += &format!(
            "# Écrit par infra-agent. Clés éphémères signées, une connexion chacune.\nMatch User {user} Address {}\n    PubkeyAuthentication yes\n    AuthenticationMethods publickey\n    DisableForwarding yes\n    PermitTunnel no\n    PermitUserRC no\n    AuthorizedKeysCommand {} keys %u %f\n    AuthorizedKeysCommandUser infra-agent\nMatch all\n",
            from.join(","),
            crate::privileged::BINARY
        );
    }
    out
}

/// Écrit notre réglage. S'il est refusé, l'ancien revient.
async fn put_sshd(text: &str) -> Result<(), BoxError> {
    mkdir(Path::new("/etc/ssh/sshd_config.d"), 0o755)?;
    let old = std::fs::read(SSHD).ok();
    write_atomic(Path::new(SSHD), text.as_bytes(), 0o644)?;
    if !sshd_here() {
        return Ok(());
    }
    // Là où `sshd` n'est lancé qu'à la première connexion, ce dossier manque encore.
    mkdir(Path::new("/run/sshd"), 0o755)?;
    let t = exec::run("sshd", &["-t"], 10).await;
    if !t.ok {
        match old {
            Some(o) => write_atomic(Path::new(SSHD), &o, 0o644)?,
            None => std::fs::remove_file(SSHD)?,
        }
        return Err(format!("sshd refuse la configuration : {}", t.text()).into());
    }
    Ok(())
}

async fn stop_ssh() {
    exec::run("systemctl", &["disable", "--now", "ssh.socket", "ssh.service", "sshd.socket", "sshd.service"], 30).await;
}

/// « ssh » sur Debian et Ubuntu, « sshd » ailleurs.
fn ssh_unit() -> &'static str {
    if ["/usr/lib/systemd/system", "/lib/systemd/system"].iter().any(|d| Path::new(d).join("ssh.service").exists()) { "ssh" } else { "sshd" }
}

/// Installe un serveur SSH avec l'outil de la distribution.
async fn get_sshd() -> Result<(), BoxError> {
    // `--force-confold` : ne pose pas de question si une vieille config est restée.
    let apt = ["-y", "--no-install-recommends", "-o", "Dpkg::Options::=--force-confold", "install", "openssh-server"];
    let all: [(&str, &[&str]); 4] = [
        ("apt-get", &apt),
        ("dnf", &["-y", "install", "openssh-server"]),
        ("zypper", &["--non-interactive", "install", "--no-recommends", "openssh-server"]),
        ("pacman", &["-S", "--noconfirm", "--needed", "openssh"]),
    ];
    let here = all.iter().find(|(p, _)| Path::new("/usr/bin").join(p).exists());
    let (tool, args) = here.ok_or("installe d'abord le serveur SSH de ta distribution")?;
    let mut r = exec::run(tool, args, 600).await;
    if !r.ok && *tool == "apt-get" {
        exec::run("apt-get", &["update"], 300).await;
        r = exec::run("apt-get", args, 600).await;
    }
    if r.ok && *tool != "apt-get" {
        // Ailleurs, ses clés ne sont créées qu'au premier démarrage.
        r = exec::run("ssh-keygen", &["-A"], 60).await;
    }
    if r.ok { Ok(()) } else { Err(format!("le serveur SSH ne s'installe pas : {}", r.text()).into()) }
}

fn sshd_here() -> bool {
    Path::new("/usr/sbin/sshd").exists()
}

fn has_user(user: &str) -> Result<bool, BoxError> {
    Ok(std::fs::read_to_string("/etc/passwd")?.lines().any(|l| l.split(':').next() == Some(user)))
}

/// Le compte et le serveur SSH du terminal, s'ils manquent. Le réglage est écrit
/// **avant** l'installation : `sshd` ne démarre jamais ouvert au réseau.
pub async fn sshd_install(mode: Mode, user: &str) -> Result<(), BoxError> {
    if matches!(mode, Mode::Proxmox | Mode::Unraid) {
        return Err("pas de SSH à installer ici".into());
    }
    if user == "root" || !infra_proto::action::valid_name(user) {
        return Err("compte refusé pour le terminal".into());
    }
    if !has_user(user)? {
        must("useradd", &["--create-home", "--shell", "/bin/bash", user]).await?;
        println!("Compte « {user} » créé, sans mot de passe : il sert au terminal du dashboard.");
    }
    if sshd_here() {
        return Ok(());
    }
    println!("Installation du serveur SSH…");
    put_sshd(&sshd_text(user, &[], true)).await?;
    let r = get_sshd().await;
    if r.is_err() {
        // Arrivé à moitié, il peut déjà tourner : il garde notre réglage, et s'arrête.
        if sshd_here() {
            stop_ssh().await;
        } else {
            std::fs::remove_file(SSHD)?;
        }
    }
    r
}

/// Branche `sshd` sur l'agent pour un seul utilisateur, depuis le dashboard
/// seulement. La configuration est testée, et retirée si elle est refusée.
pub async fn sshd_setup(cfg: &Config, config_path: &Path, user: &str) -> Result<(), BoxError> {
    if matches!(cfg.mode, Mode::Proxmox | Mode::Unraid) {
        return Err(if cfg.mode == Mode::Proxmox {
            "pas de terminal web vers un hôte Proxmox"
        } else {
            "sur Unraid : Réglages, Infraligator, « Permettre le terminal »"
        }
        .into());
    }
    let mut c = cfg.clone();
    c.tunable.ssh_user = Some(user.to_owned());
    c.check()?;
    if !has_user(user)? {
        return Err("cet utilisateur n'existe pas (ajoute --create pour le créer)".into());
    }
    if !sshd_here() {
        return Err("aucun serveur SSH ici (ajoute --create pour l'installer)".into());
    }
    let from: Vec<String> = cfg.allowed_ips.iter().map(ToString::to_string).collect();
    let alone = std::fs::read_to_string(SSHD).is_ok_and(|t| t.starts_with(LOCK));
    put_sshd(&sshd_text(user, &from, alone)).await?;
    // Certaines distributions ne lisent pas ce dossier : autant le dire ici.
    let real = exec::run("sshd", &["-T", "-C", &format!("user={user},host=x,addr={}", from[0])], 10).await;
    let real = real.text().to_lowercase();
    // Un autre réglage lu avant le nôtre pourrait rouvrir les mots de passe.
    if alone && !real.contains("passwordauthentication no") {
        stop_ssh().await;
        return Err("un autre réglage de sshd permet les mots de passe : serveur SSH arrêté".into());
    }
    if !real.contains(&format!("authorizedkeyscommand {} keys", crate::privileged::BINARY)) {
        if alone {
            stop_ssh().await;
        } else {
            std::fs::remove_file(SSHD)?;
        }
        return Err("ce serveur SSH ne lit pas /etc/ssh/sshd_config.d : ajoute « Include /etc/ssh/sshd_config.d/*.conf » au début de sshd_config".into());
    }
    c.save(config_path)?;
    if alone {
        must("systemctl", &["enable", ssh_unit()]).await?;
    }
    must("systemctl", &["reload-or-restart", ssh_unit()]).await?;
    println!("Terminal web activé pour « {user} », depuis {} seulement.", from.join(","));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_as_root_on_proxmox() {
        let l = units(Mode::Proxmox);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].0, "infra-agent.service");
        assert!(l[0].1.contains("User=infra-agent") && l[0].1.contains("CapabilityBoundingSet=\n"));
    }

    #[test]
    fn apt_only_where_it_exists() {
        let names = |m| units(m).iter().map(|u| u.0).collect::<Vec<_>>();
        assert_eq!(names(Mode::Debian).len(), UNITS.len());
        let l = names(Mode::Linux);
        assert!(l.contains(&"infra-agent-action.path") && l.contains(&"infra-agent-docker.path") && !l.iter().any(|n| n.contains("apt")));
    }

    #[test]
    fn the_machine_says_which_linux_it_is() {
        assert!(settle(Mode::Other, Mode::Linux) == Mode::Linux && settle(Mode::Debian, Mode::Linux) == Mode::Linux);
        assert!(settle(Mode::Linux, Mode::Debian) == Mode::Debian && settle(Mode::Linux, Mode::Other) == Mode::Other);
        // Jamais d'un Linux ordinaire vers Unraid ou Proxmox, ni l'inverse.
        for m in [Mode::Unraid, Mode::Proxmox] {
            assert!(settle(m, Mode::Debian) == m && settle(Mode::Debian, m) == Mode::Debian);
        }
    }

    #[test]
    fn only_the_compose_docker_understands() {
        for (v, n) in [("2.26.1-4", 2), ("1.29.2-3", 0), ("1:2.1", 2), ("(none)", 0)] {
            assert_eq!(candidate(&format!("docker-compose:\n  Installed: (none)\n  Candidate: {v}\n")) >= 2, n == 2, "{v}");
        }
    }

    #[test]
    fn go_file_block() {
        let base = "#!/bin/bash\n/usr/local/sbin/emhttp\n";
        let old = format!("{base}{GO_START}\n(while true; do x; done) &\n{GO_END}\nip route add x\n");
        assert_eq!(without_block(&old), format!("{base}ip route add x\n"));
        assert_eq!(without_block(base), base);
    }

    #[test]
    fn a_fresh_ssh_server_is_closed_to_the_network() {
        let first = sshd_text("infra", &[], true);
        assert!(first.starts_with(LOCK) && first.contains("AllowUsers infra\n") && !first.contains("Match"));
        let then = sshd_text("infra", &["192.0.2.1".into()], true);
        assert!(then.starts_with(LOCK) && then.contains("AllowUsers infra@192.0.2.1\nMatch") || then.contains("AllowUsers infra@192.0.2.1\n#"));
        // Un serveur SSH déjà là garde ses propres règles pour les autres.
        let old = sshd_text("lea", &["192.0.2.1".into()], false);
        assert!(!old.contains("AllowUsers") && !old.contains("PasswordAuthentication") && old.contains("Match User lea Address 192.0.2.1\n"));
    }
}
