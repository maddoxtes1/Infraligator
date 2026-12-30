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
    } else if Path::new("/run/systemd/system").exists() && Path::new("/usr/bin/apt-get").exists() {
        Mode::Debian
    } else {
        Mode::Other
    }
}

/// Les unités à poser. Sur Proxmox, seulement le service réseau, sans droits : pas
/// de partie root, donc aucune action possible.
fn units(mode: Mode) -> &'static [(&'static str, &'static str)] {
    if mode == Mode::Proxmox { &UNITS[..1] } else { UNITS }
}

/// En plus sur Proxmox : ni les réglages et clés du cluster, ni les disques des
/// VM, ni les autres programmes. Et peu de ressources, quoi qu'il arrive.
const PVE_LIMITS: &str =
    "ProtectProc=invisible\nInaccessiblePaths=-/etc/pve -/var/lib/vz -/var/lib/pve-cluster -/etc/ssh\nMemoryMax=128M\nCPUQuota=25%\nTasksMax=64";

pub fn etc_dir(mode: Mode) -> PathBuf {
    if mode == Mode::Unraid { "/boot/config/infra-agent".into() } else { "/etc/infra-agent".into() }
}

async fn must(program: &str, args: &[&str]) -> Result<(), BoxError> {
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
        Mode::Debian | Mode::Proxmox => {
            if group_id("infra-agent").is_none() {
                must("useradd", &["--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "infra-agent"])
                    .await?;
            }
            let docker = if mode == Mode::Proxmox {
                PVE_LIMITS
            } else if group_id("docker").is_some() {
                "SupplementaryGroups=docker"
            } else {
                ""
            };
            for (n, t) in units(mode) {
                write_atomic(&Path::new(UNIT_DIR).join(n), t.replace("@DOCKER@", docker).as_bytes(), 0o644)?;
            }
            must("systemctl", &["daemon-reload"]).await?;
        }
        Mode::Other => println!("Pas de systemd/apt reconnus : lance toi-même « {} run » au démarrage.", bin.display()),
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
        Mode::Debian => {
            must("systemctl", &["enable", "infra-agent.service", "infra-agent-action.path", "infra-agent-apt.timer"]).await?;
            must("systemctl", &["restart", "infra-agent.service", "infra-agent-action.path", "infra-agent-apt.timer"]).await
        }
        Mode::Proxmox => {
            must("systemctl", &["enable", "infra-agent.service"]).await?;
            must("systemctl", &["restart", "infra-agent.service"]).await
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
        if std::fs::remove_file(SSHD).is_ok() {
            exec::run("systemctl", &["reload", "ssh"], 30).await;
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

/// Branche `sshd` sur l'agent pour un seul utilisateur, depuis le dashboard
/// seulement. La configuration est testée, et retirée si elle est refusée.
pub async fn sshd_setup(cfg: &Config, config_path: &Path, user: &str) -> Result<(), BoxError> {
    if cfg.mode == Mode::Proxmox {
        return Err("pas de terminal web vers un hôte Proxmox".into());
    }
    let mut c = cfg.clone();
    c.tunable.ssh_user = Some(user.to_owned());
    c.check()?;
    if !std::fs::read_to_string("/etc/passwd")?.lines().any(|l| l.split(':').next() == Some(user)) {
        return Err("cet utilisateur n'existe pas".into());
    }
    let from = cfg.allowed_ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    let text = format!(
        "# Écrit par infra-agent. Clés éphémères signées, une connexion chacune.\nMatch User {user} Address {from}\n    PubkeyAuthentication yes\n    AuthenticationMethods publickey\n    DisableForwarding yes\n    PermitTunnel no\n    PermitUserRC no\n    AuthorizedKeysCommand {} keys %u %f\n    AuthorizedKeysCommandUser infra-agent\nMatch all\n",
        crate::privileged::BINARY
    );
    mkdir(Path::new("/etc/ssh/sshd_config.d"), 0o755)?;
    write_atomic(Path::new(SSHD), text.as_bytes(), 0o644)?;
    let t = exec::run("sshd", &["-t"], 10).await;
    if !t.ok {
        std::fs::remove_file(SSHD)?;
        return Err(format!("sshd refuse la configuration : {}", t.text()).into());
    }
    c.save(config_path)?;
    must("systemctl", &["reload", "ssh"]).await?;
    must("systemctl", &["restart", "infra-agent"]).await?;
    println!("Terminal web activé pour « {user} », depuis {from} seulement.");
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
    fn go_file_block() {
        let base = "#!/bin/bash\n/usr/local/sbin/emhttp\n";
        let old = format!("{base}{GO_START}\n(while true; do x; done) &\n{GO_END}\nip route add x\n");
        assert_eq!(without_block(&old), format!("{base}ip route add x\n"));
        assert_eq!(without_block(base), base);
    }
}
