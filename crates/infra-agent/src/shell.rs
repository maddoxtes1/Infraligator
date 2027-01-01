// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Terminal d'Unraid, et **dans** un docker : une signature critique par session, un ticket
//! qui ne sert qu'une fois, et jamais dans un docker qui commande la machine.
//! Le contenu n'est jamais journalisé.
use crate::config::{Config, Mode, is_root};
use crate::docker::get_json;
use infra_common::http::{BoxError, Io, dial_upgrade, exchange};
use infra_common::hyper::Method;
use infra_common::util::{ct_eq, nonce, now};
use infra_proto::action::valid_container;
use infra_proto::hex;
use infra_proto::webauthn::sha256;
use serde_json::{Value, json};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Child;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout};

const TTL: i64 = 60;
const IDLE: Duration = Duration::from_secs(15 * 60);
const MAX: Duration = Duration::from_secs(2 * 3600);
/// Un côté qui ne lit plus ne garde pas la session ouverte pour toujours.
const STUCK: Duration = Duration::from_secs(20);
/// Bash s'il y est, sinon le shell du docker.
const SHELL: &str = "command -v bash >/dev/null 2>&1 && exec bash; exec sh";
/// Docker laisse tourner ce qu'on a lancé quand la connexion se ferme : on le
/// retrouve par sa variable, et on le ferme.
const END: &str = r#"for p in /proc/[0-9]*; do grep -qs "INFRA_SHELL=$1" "$p/environ" && kill -HUP "${p#/proc/}"; done"#;

/// Ce qui permettrait de sortir du docker : `(genre, détail)`. Vide : rien.
pub fn powers(i: &Value) -> Vec<String> {
    powers_on(i, Path::new("/etc/unraid-version").exists())
}

fn powers_on(i: &Value, unraid: bool) -> Vec<String> {
    // Unraid démarre sur une clé USB : là, même un seul appareil peut être elle.
    let one_usb = |p: &str| !unraid && one_usb(p);
    let h = &i["HostConfig"];
    let mut out = Vec::new();
    let list = |v: &Value| v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_owned)).collect::<Vec<_>>();
    // Sans réponse complète, on ne sait pas : refusé.
    if !h.is_object() {
        out.push("unknown".into());
    }
    if h["Privileged"] != false {
        out.push("privileged".into());
    }
    if h["PidMode"] == "host" {
        out.push("pid".into());
    }
    if list(&h["SecurityOpt"]).iter().any(|o| o.contains("unconfined") || o.contains("disable")) {
        out.push("unconfined".into());
    }
    let shared = h["NetworkMode"] == "host";
    for c in list(&h["CapAdd"]) {
        let c = c.to_ascii_uppercase();
        let c = c.trim_start_matches("CAP_");
        if !CAPS.contains(&c) && (shared || c != "NET_ADMIN") {
            out.push(format!("cap {c}"));
        }
    }
    if !list(&h["DeviceCgroupRules"]).is_empty() {
        out.push("device *".into());
    }
    for d in h["Devices"].as_array().into_iter().flatten() {
        let d = d["PathOnHost"].as_str().unwrap_or("?");
        if !(DEVICES.iter().any(|x| d.starts_with(x)) || one_usb(d)) || d.contains("..") {
            out.push(format!("device {d}"));
        }
    }
    for m in i["Mounts"].as_array().into_iter().flatten().filter(|m| !matches!(m["Type"].as_str(), Some("volume" | "tmpfs"))) {
        let p = m["Source"].as_str().unwrap_or("?");
        if commands(p) && !one_usb(p) {
            out.push(format!("path {p}"));
        }
    }
    out
}

/// Droits que Docker donne déjà, ou qui restent dans le docker.
const CAPS: &[&str] = &[
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "NET_BIND_SERVICE",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "SETFCAP",
    "NET_RAW",
    "SYS_CHROOT",
    "MKNOD",
    "AUDIT_WRITE",
    "SYS_NICE",
    "IPC_LOCK",
    "SYS_RESOURCE",
];
const DEVICES: &[&str] =
    &["/dev/dri", "/dev/net/tun", "/dev/snd", "/dev/ttyUSB", "/dev/ttyACM", "/dev/serial/", "/dev/nvidia", "/dev/kfd", "/dev/fuse", "/dev/video"];
/// Dossiers de la machine d'où on la commande, ou qui gardent ses secrets.
const HOST: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/opt/containerd",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var/run",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/infra-agent",
    "/var/lib/infra-agent-root",
    "/var/lib/systemd",
    "/var/lib/dpkg",
    "/var/spool/cron",
    "/var/log/infra-agent",
];
/// Dedans, mais sans danger : l'heure, les certificats publics, la carte graphique…
const HARMLESS: &[&str] = &[
    "/dev/dri",
    "/dev/shm",
    "/dev/snd",
    "/dev/net/tun",
    "/dev/serial",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/ssl/certs",
    "/etc/ca-certificates",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/machine-id",
    "/etc/os-release",
    "/usr/lib/os-release",
    "/usr/share/zoneinfo",
    "/usr/share/ca-certificates",
    "/usr/share/fonts",
    "/run/udev",
];

/// Un seul appareil USB, `/dev/bus/usb/001/004`. Le dossier entier donnerait aussi
/// les disques USB de la machine, à écrire sans passer par leurs fichiers.
fn one_usb(p: &str) -> bool {
    p.strip_prefix("/dev/bus/usb/")
        .and_then(|x| x.split_once('/'))
        .is_some_and(|(a, b)| [a, b].iter().all(|x| x.len() == 3 && x.bytes().all(|c| c.is_ascii_digit())))
}

fn commands(p: &str) -> bool {
    let p = Path::new(p);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return true;
    }
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if name.ends_with(".sock") && ["docker", "containerd", "podman", "crio"].iter().any(|x| name.contains(x)) {
        return true;
    }
    if HARMLESS.iter().any(|x| p.starts_with(x)) {
        return false;
    }
    // Un compte entier : ses clés SSH y sont.
    let home = p.starts_with("/home") && p.components().count() <= 3;
    home || p.components().any(|c| c.as_os_str() == ".ssh") || HOST.iter().any(|x| p.starts_with(x) || Path::new(x).starts_with(p))
}

struct Ready {
    /// SHA-256 du ticket : lui n'est connu que du dashboard.
    ticket: String,
    id: String,
    name: String,
    key: String,
    until: i64,
}

pub struct Shells {
    ready: Mutex<Vec<Ready>>,
    slots: Arc<Semaphore>,
}

impl Default for Shells {
    fn default() -> Self {
        Self { ready: Mutex::default(), slots: Arc::new(Semaphore::new(8)) }
    }
}

async fn post(sock: &Path, path: &str, body: Value) -> Result<Value, BoxError> {
    let f = async {
        let s = tokio::net::UnixStream::connect(sock).await?;
        exchange(s, "docker", path, Method::POST, vec![("content-type", "application/json".into())], body.to_string().into(), 1 << 20).await
    };
    let r = timeout(Duration::from_secs(15), f).await.map_err(|_| "Docker : délai dépassé")??;
    let v = r.json().unwrap_or_default();
    if r.status.is_success() { Ok(v) } else { Err(v["message"].as_str().unwrap_or("Docker a refusé").to_owned().into()) }
}

/// Lance une commande sans écran et attend son code de sortie.
async fn quiet(sock: &Path, id: &str, cmd: &[&str]) -> Result<i64, BoxError> {
    let e = post(sock, &format!("/containers/{id}/exec"), json!({"Cmd": cmd, "AttachStdout": false, "AttachStderr": false})).await?;
    let e = e["Id"].as_str().filter(|e| valid_container(e)).ok_or("exec")?;
    post(sock, &format!("/exec/{e}/start"), json!({"Detach": true, "Tty": false})).await?;
    for _ in 0..50 {
        let v = get_json(sock, &format!("/exec/{e}/json")).await?;
        if v["Running"] == false && v["ExitCode"].is_i64() {
            return Ok(v["ExitCode"].as_i64().unwrap_or(-1));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("le docker ne répond pas".into())
}

/// Docker dit que le programme demandé n'est pas dans l'image.
fn no_program(e: &str) -> bool {
    e.contains("exec failed") && (e.contains("no such file or directory") || e.contains("executable file not found"))
}

/// Trois essais, puis il faut signer de nouveau. `su` est lancé sans droits : c'est
/// lui qui demande le mot de passe root d'Unraid.
const LOGIN: &str = r#"tty >"$INFRA_TTY"; stty sane; n=0; while [ $n -lt 3 ]; do setpriv --reuid "$INFRA_UID" --regid "$INFRA_GID" --clear-groups su -; [ $? -eq 1 ] || break; n=$((n+1)); done"#;

/// Ce qui manque pour ouvrir un terminal sur cet Unraid.
pub fn host_ready() -> Result<(String, String), BoxError> {
    let here = |p: &&str| ["/bin", "/usr/bin", "/sbin", "/usr/sbin"].iter().any(|d| Path::new(d).join(p).exists());
    if let Some(p) = ["script", "setpriv", "su", "stty", "tty"].iter().find(|p| !here(p)) {
        return Err(format!("il manque le programme « {p} » sur cette machine").into());
    }
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    // Sans mot de passe, une signature volée suffirait.
    if !read("/etc/shadow").lines().any(|l| l.strip_prefix("root:").is_some_and(|h| h.starts_with('$'))) {
        return Err("no_password".into());
    }
    let users = read("/etc/passwd");
    let f: Vec<&str> = users.lines().find(|l| l.starts_with("nobody:")).ok_or("compte « nobody » absent")?.split(':').collect();
    match f.as_slice() {
        [_, _, u, g, ..] if *u != "0" => Ok(((*u).into(), (*g).into())),
        _ => Err("compte « nobody » inattendu".into()),
    }
}

fn ticket(params: &Value) -> Result<String, BoxError> {
    Ok(params["ticket"].as_str().filter(|t| t.len() == 64 && t.bytes().all(|c| c.is_ascii_hexdigit())).ok_or("ticket attendu")?.to_ascii_lowercase())
}

impl Shells {
    /// Le terminal d'Unraid. La signature est déjà vérifiée.
    pub fn authorize_host(&self, cfg: &Config, params: &Value, key: &str) -> Result<Value, BoxError> {
        if cfg.mode != Mode::Unraid || !is_root() || !cfg.terminal {
            return Err("ssh_disabled".into());
        }
        host_ready()?;
        self.keep(Ready { ticket: ticket(params)?, id: String::new(), name: cfg.agent_id.clone(), key: key.into(), until: now() + TTL })
    }

    fn keep(&self, r: Ready) -> Result<Value, BoxError> {
        let mut l = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
        l.retain(|r| r.until > now());
        if l.len() >= 16 {
            return Err("busy".into());
        }
        l.push(r);
        Ok(json!({"expires_in": TTL}))
    }

    async fn host(&self, cfg: &Config, r: Ready, slot: OwnedSemaphorePermit) -> Result<Open, BoxError> {
        let (uid, gid) = host_ready()?;
        let at = cfg.state_dir.join("shells").join(format!("{}.tty", nonce()));
        let mut c = tokio::process::Command::new("setpriv");
        c.args(["--pdeathsig", "KILL", "script", "-qfec", LOGIN, "/dev/null"]).env_clear().current_dir("/");
        c.env("PATH", crate::exec::PATH).env("SHELL", "/bin/sh").env("TERM", "xterm-256color").env("HOME", "/");
        c.env("INFRA_TTY", &at).env("INFRA_UID", uid).env("INFRA_GID", gid);
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
        let mut child = c.spawn()?;
        let (Some(i), Some(o)) = (child.stdin.take(), child.stdout.take()) else { return Err("terminal".into()) };
        let mut tty = String::new();
        for _ in 0..50 {
            tty = std::fs::read_to_string(&at).unwrap_or_default();
            if tty.ends_with('\n') {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = std::fs::remove_file(&at);
        let tty = tty.trim().to_owned();
        if !tty.strip_prefix("/dev/pts/").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
            return Err("terminal impossible sur cette machine".into());
        }
        let live = Live { place: Place::Host { child: tokio::sync::Mutex::new(child), tty }, _slot: slot };
        Ok(Open { read: Box::new(o), write: Box::new(i), live, name: r.name, key: r.key, host: true })
    }

    /// La signature est déjà vérifiée. Regarde le docker, puis attend le ticket.
    pub async fn authorize(&self, cfg: &Config, name: &str, params: &Value, key: &str) -> Result<Value, BoxError> {
        let ticket = ticket(params)?;
        let sock = &cfg.docker_socket;
        let i = get_json(sock, &format!("/containers/{name}/json")).await?;
        let id = i["Id"].as_str().filter(|x| valid_container(x)).ok_or("conteneur inconnu")?.to_owned();
        if i["State"]["Running"] != true || i["State"]["Paused"] == true {
            return Err("ce docker est arrêté".into());
        }
        let mut why = powers(&i);
        // Les dossiers propres à cette machine, qu'une liste fixe ne connaît pas.
        let own = [&cfg.state_dir, &cfg.root_dir, &cfg.log_dir, &cfg.boot_config_dir, &cfg.docker_socket].into_iter().chain(&cfg.tunable.stack_roots);
        let own: Vec<PathBuf> = own.cloned().collect();
        for m in i["Mounts"].as_array().into_iter().flatten() {
            if m["Type"] == "volume" {
                // Un volume peut cacher un dossier ou un disque de la machine.
                let v = get_json(sock, &format!("/volumes/{}", m["Name"].as_str().filter(|n| valid_container(n)).ok_or("volume")?)).await?;
                let o = &v["Options"];
                let net = matches!(o["type"].as_str(), Some("nfs" | "nfs4" | "cifs" | "tmpfs"));
                if let Some(d) = o["device"].as_str().filter(|_| !net)
                    && (o["type"] != "none" || commands(d) || own.iter().any(|x| x.starts_with(d)))
                {
                    why.push(format!("path {d}"));
                }
            } else if let Some(p) = m["Source"].as_str().filter(|p| own.iter().any(|x| x.starts_with(p))) {
                why.push(format!("path {p}"));
            }
        }
        if let Some(w) = why.first() {
            return Err(format!("box_powers: {w}").into());
        }
        match quiet(sock, &id, &["/bin/sh", "-c", ":"]).await {
            Ok(0) => {}
            // Selon sa version, Docker rend un code de sortie ou refuse tout de suite.
            Ok(_) => return Err("no_shell".into()),
            Err(e) if no_program(&e.to_string()) => return Err("no_shell".into()),
            Err(e) => return Err(e),
        }
        self.keep(Ready { ticket, id, name: name.into(), key: key.into(), until: now() + TTL })
    }

    /// Le ticket ne sert qu'une fois : retiré avant d'ouvrir quoi que ce soit.
    fn take(&self, secret: &str) -> Option<Ready> {
        let h = hex(&sha256(secret.as_bytes()));
        let mut l = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
        l.retain(|r| r.until > now());
        let n = l.iter().position(|r| ct_eq(r.ticket.as_bytes(), h.as_bytes()))?;
        Some(l.remove(n))
    }

    pub async fn open(&self, cfg: &Config, secret: &str) -> Result<Open, BoxError> {
        let r = self.take(secret).ok_or("expired")?;
        let slot = self.slots.clone().try_acquire_owned().map_err(|_| "busy")?;
        if r.id.is_empty() {
            return self.host(cfg, r, slot).await;
        }
        let sock = cfg.docker_socket.clone();
        let mark = nonce();
        let body = json!({"AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Tty": true, "Privileged": false,
            "Env": ["TERM=xterm-256color", format!("INFRA_SHELL={mark}")], "Cmd": ["/bin/sh", "-c", SHELL]});
        let e = post(&sock, &format!("/containers/{}/exec", r.id), body).await?;
        let exec = e["Id"].as_str().filter(|e| valid_container(e)).ok_or("exec")?.to_owned();
        // Gardé sur le disque : un agent relancé ferme ce qui est resté ouvert.
        let left = cfg.state_dir.join("shells").join(&mark);
        infra_common::util::write_atomic(&left, r.id.as_bytes(), 0o600)?;
        let o = Inside { sock, id: r.id, exec, mark, left };
        let go = async {
            let s = tokio::net::UnixStream::connect(&o.sock).await?;
            dial_upgrade(
                s,
                "docker",
                &format!("/exec/{}/start", o.exec),
                Method::POST,
                vec![("upgrade", "tcp".into())],
                json!({"Detach": false, "Tty": true}).to_string(),
            )
            .await
        };
        match timeout(Duration::from_secs(15), go).await {
            Ok(Ok(io)) => {
                let (read, write) = tokio::io::split(infra_common::http::io(io));
                let live = Live { place: Place::Docker(o), _slot: slot };
                Ok(Open { read: Box::new(read), write: Box::new(write), live, name: r.name, key: r.key, host: false })
            }
            Ok(Err(e)) => {
                o.end().await;
                Err(e)
            }
            Err(_) => {
                o.end().await;
                Err("Docker : délai dépassé".into())
            }
        }
    }
}

pub struct Open {
    read: Box<dyn AsyncRead + Send + Unpin>,
    write: Box<dyn AsyncWrite + Send + Unpin>,
    live: Live,
    pub name: String,
    pub key: String,
    /// La machine elle-même, et non un docker.
    pub host: bool,
}

struct Live {
    place: Place,
    _slot: OwnedSemaphorePermit,
}

enum Place {
    Docker(Inside),
    Host { child: tokio::sync::Mutex<Child>, tty: String },
}

struct Inside {
    sock: PathBuf,
    id: String,
    exec: String,
    mark: String,
    left: PathBuf,
}

/// Ferme les shells d'un agent arrêté sans prévenir.
pub async fn sweep(cfg: &Config) {
    for e in std::fs::read_dir(cfg.state_dir.join("shells")).into_iter().flatten().flatten() {
        let mark = e.file_name().to_string_lossy().into_owned();
        if let Some(id) = std::fs::read_to_string(e.path()).ok().filter(|i| valid_container(i) && valid_container(&mark)) {
            let _ = quiet(&cfg.docker_socket, &id, &["/bin/sh", "-c", END, "sh", &mark]).await;
        }
        let _ = std::fs::remove_file(e.path());
    }
}

impl Live {
    async fn end(&self) {
        match &self.place {
            Place::Docker(d) => d.end().await,
            // Son écran se ferme avec lui : le noyau prévient tout ce qui y tourne.
            Place::Host { child, .. } => {
                let _ = child.lock().await.kill().await;
            }
        }
    }

    async fn resize(&self, w: u16, h: u16) {
        match &self.place {
            Place::Docker(d) => {
                let _ = post(&d.sock, &format!("/exec/{}/resize?h={h}&w={w}", d.exec), json!({})).await;
            }
            Place::Host { tty, .. } => {
                crate::exec::run("stty", &["-F", tty, "cols", &w.to_string(), "rows", &h.to_string()], 5).await;
            }
        }
    }
}

impl Inside {
    /// Ferme tout ce qui a été lancé dans cette session.
    async fn end(&self) {
        let _ = quiet(&self.sock, &self.id, &["/bin/sh", "-c", END, "sh", &self.mark]).await;
        let _ = std::fs::remove_file(&self.left);
    }
}

impl Open {
    pub async fn give_up(self) {
        let Self { live, .. } = self;
        live.end().await;
    }

    /// Du dashboard : `0` + taille + frappe, ou `1` + 4 + colonnes et lignes.
    /// Vers lui : la sortie telle quelle. `alive` : actions toujours permises ici.
    pub async fn relay(self, peer: impl Io + 'static, alive: impl Fn() -> bool + Send + Sync) -> &'static str {
        let Self { read: mut from_box, write: mut to_box, live, .. } = self;
        let (mut from_dash, mut to_dash) = tokio::io::split(peer);
        let last = Arc::new(Mutex::new(Instant::now()));
        let out = async {
            let mut b = vec![0u8; 16 * 1024];
            loop {
                match from_box.read(&mut b).await {
                    Ok(n) if n > 0 => {
                        if !matches!(
                            timeout(STUCK, async {
                                to_dash.write_all(&b[..n]).await?;
                                to_dash.flush().await
                            })
                            .await,
                            Ok(Ok(()))
                        ) {
                            return "closed";
                        }
                    }
                    _ => return "exited",
                }
            }
        };
        let typed = async {
            loop {
                let mut h = [0u8; 5];
                if from_dash.read_exact(&mut h).await.is_err() {
                    return "closed";
                }
                let n = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
                if n > 1 << 20 {
                    return "failed";
                }
                let mut b = vec![0u8; n];
                if from_dash.read_exact(&mut b).await.is_err() {
                    return "closed";
                }
                match (h[0], b.as_slice()) {
                    (0, b) => {
                        *last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
                        if !matches!(
                            timeout(STUCK, async {
                                to_box.write_all(b).await?;
                                to_box.flush().await
                            })
                            .await,
                            Ok(Ok(()))
                        ) {
                            return "closed";
                        }
                    }
                    (1, [a, b, c, d]) => {
                        let (w, h) = (u16::from_be_bytes([*a, *b]).clamp(2, 1000), u16::from_be_bytes([*c, *d]).clamp(2, 1000));
                        live.resize(w, h).await;
                    }
                    _ => return "failed",
                }
            }
        };
        let end = Instant::now() + MAX;
        let watch = async {
            loop {
                tokio::time::sleep(Duration::from_secs(3)).await;
                if !alive() {
                    return "disabled";
                }
                if Instant::now() > end || last.lock().unwrap_or_else(PoisonError::into_inner).elapsed() > IDLE {
                    return "timeout";
                }
            }
        };
        let why = tokio::select! { w = out => w, w = typed => w, w = watch => w };
        live.end().await;
        why
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boxed(h: Value, m: Value) -> Value {
        let mut b =
            json!({"Privileged": false, "PidMode": "", "NetworkMode": "bridge", "CapAdd": null, "SecurityOpt": null, "Devices": [], "DeviceCgroupRules": null});
        for (k, v) in h.as_object().unwrap() {
            b[k] = v.clone();
        }
        json!({"HostConfig": b, "Mounts": m})
    }

    #[test]
    fn ordinary_containers_are_fine() {
        let bind = |s: &str| json!([{"Type": "bind", "Source": s}]);
        for m in [
            json!([]),
            json!([{"Type": "volume", "Name": "x", "Source": "/var/lib/docker/volumes/x/_data"}]),
            bind("/srv/films"),
            bind("/mnt/user/appdata/plex"),
            bind("/home/moi/docker/app"),
            bind("/etc/localtime"),
            bind("/dev/dri"),
            bind("/dev/bus/usb/001/004"),
        ] {
            assert!(powers(&boxed(json!({}), m.clone())).is_empty(), "{m}");
        }
        for h in [
            json!({"CapAdd": ["NET_ADMIN", "CAP_SYS_NICE"], "Devices": [{"PathOnHost": "/dev/net/tun"}]}),
            json!({"Devices": [{"PathOnHost": "/dev/bus/usb/001/004"}]}),
            json!({"NetworkMode": "host"}),
            json!({"SecurityOpt": ["no-new-privileges:true"]}),
        ] {
            assert!(powers(&boxed(h.clone(), json!([]))).is_empty(), "{h}");
        }
    }

    #[test]
    fn a_container_that_commands_the_machine_is_refused() {
        for h in [
            json!({"Privileged": true}),
            json!({"Privileged": null}),
            json!({"PidMode": "host"}),
            json!({"CapAdd": ["SYS_ADMIN"]}),
            json!({"CapAdd": ["cap_sys_ptrace"]}),
            json!({"CapAdd": ["ALL"]}),
            json!({"CapAdd": ["NET_ADMIN"], "NetworkMode": "host"}),
            json!({"SecurityOpt": ["apparmor=unconfined"]}),
            json!({"SecurityOpt": ["label=disable"]}),
            json!({"Devices": [{"PathOnHost": "/dev/sda"}]}),
            json!({"Devices": [{"PathOnHost": "/dev/dri/../sda"}]}),
            json!({"Devices": [{"PathOnHost": "/dev/bus/usb"}]}),
            json!({"Devices": [{"PathOnHost": "/dev/bus/usb/001"}]}),
            json!({"DeviceCgroupRules": ["b 8:* rwm"]}),
        ] {
            assert!(!powers(&boxed(h.clone(), json!([]))).is_empty(), "{h}");
        }
        for s in [
            "/",
            "/etc",
            "/etc/cron.d",
            "/root/x",
            "/var",
            "/var/lib",
            "/var/lib/docker",
            "/run",
            "/var/run/docker.sock",
            "/srv/docker.sock",
            "/srv/docker-proxy.sock",
            "/run/containerd/containerd.sock",
            "/home",
            "/home/moi",
            "/home/moi/.ssh",
            "/srv/../etc",
            "/boot/config",
            "/dev",
            "/dev/bus/usb",
            "/dev/bus/usb/001",
            "/dev/bus/usb/001/../002",
            "/proc",
            "/sys/fs/cgroup",
            "relatif",
            "",
        ] {
            assert!(!powers(&boxed(json!({}), json!([{"Type": "bind", "Source": s}]))).is_empty(), "{s}");
        }
        assert!(!powers(&json!({})).is_empty());
        // Sur Unraid, l'appareil peut être la clé de démarrage.
        let key = "/dev/bus/usb/001/004";
        assert!(!powers_on(&boxed(json!({"Devices": [{"PathOnHost": key}]}), json!([])), true).is_empty());
        assert!(!powers_on(&boxed(json!({}), json!([{"Type": "bind", "Source": key}])), true).is_empty());
    }

    #[test]
    fn an_image_without_a_shell_is_recognised() {
        assert!(no_program(
            "OCI runtime exec failed: exec failed: unable to start container process: exec: \"/bin/sh\": stat /bin/sh: no such file or directory"
        ));
        assert!(no_program("OCI runtime exec failed: exec failed: unable to start container process: exec: \"/bin/sh\": executable file not found in $PATH"));
        assert!(!no_program("No such container: a") && !no_program("OCI runtime exec failed: permission denied") && !no_program("Docker : délai dépassé"));
    }

    #[test]
    fn ticket_works_once() {
        let s = Shells::default();
        let put = |until| {
            s.ready.lock().unwrap().push(Ready { ticket: hex(&sha256(b"secret")), id: "a".into(), name: "a".into(), key: "k".into(), until });
        };
        put(now() + 60);
        assert!(s.take("autre").is_none());
        assert!(s.take("secret").is_some());
        assert!(s.take("secret").is_none(), "usage unique");
        put(now() - 1);
        assert!(s.take("secret").is_none(), "expiré");
    }

    /// Dans une machine jetable, en root : `tests/e2e/tower.sh`.
    #[tokio::test]
    #[ignore = "change le mot de passe root de la machine"]
    async fn with_the_real_su() {
        let sh = |c: &str| std::process::Command::new("sh").args(["-c", c]).output().unwrap();
        let mut cfg = crate::config::sample();
        cfg.mode = Mode::Unraid;
        cfg.state_dir = std::env::temp_dir().join(nonce());
        std::fs::create_dir_all(cfg.state_dir.join("shells")).unwrap();
        let s = Shells::default();
        let (secret, p) = ("s".repeat(43), json!({"ticket": hex(&sha256("s".repeat(43).as_bytes()))}));
        assert_eq!(s.authorize_host(&cfg, &p, "k").unwrap_err().to_string(), "ssh_disabled", "fermé au départ");
        cfg.terminal = true;
        sh("passwd -d root");
        assert_eq!(s.authorize_host(&cfg, &p, "k").unwrap_err().to_string(), "no_password");
        sh("echo root:essai-$((40+2)) | chpasswd");
        assert!(s.open(&cfg, &secret).await.is_err(), "sans signature");
        s.authorize_host(&cfg, &p, "k").unwrap();
        let o = s.open(&cfg, &secret).await.unwrap();
        assert!(o.host && s.open(&cfg, &secret).await.is_err(), "ticket rejoué");
        let (mine, theirs) = tokio::io::duplex(1 << 16);
        let on = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let on2 = on.clone();
        let end = tokio::spawn(o.relay(theirs, move || on2.load(std::sync::atomic::Ordering::Relaxed)));
        let (mut r, mut w) = tokio::io::split(mine);
        let mut seen = String::new();
        let mut wait = async |r: &mut tokio::io::ReadHalf<_>, what: &str, n: usize| {
            let mut b = [0u8; 4096];
            while seen.matches(what).count() < n {
                let k = timeout(Duration::from_secs(10), r.read(&mut b)).await.unwrap_or_else(|_| panic!("attendu : {what}, vu : {seen}")).unwrap();
                assert!(k > 0, "coupé, vu : {seen}");
                seen += &String::from_utf8_lossy(&b[..k]);
            }
        };
        let mut say = async |k: u8, d: &[u8]| {
            let mut m = vec![k];
            m.extend(u32::try_from(d.len()).unwrap().to_be_bytes());
            m.extend(d);
            w.write_all(&m).await.unwrap();
        };
        wait(&mut r, "assword", 1).await;
        say(1, &[0, 91, 0, 33]).await;
        say(0, b"mauvais\r").await;
        wait(&mut r, "assword:", 2).await;
        say(0, b"essai-42\r").await;
        wait(&mut r, "#", 1).await;
        say(0, b"id -u; stty size; echo fin-$((1+1)); sleep 4242\r").await;
        wait(&mut r, "fin-2", 1).await;
        wait(&mut r, "33 91", 1).await;
        assert!(sh("pgrep -f 'sleep 4242'").status.success());
        // Interdit pendant la session : tout se ferme, avec ce qui y tournait.
        on.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(end.await.unwrap(), "disabled");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let left = String::from_utf8(sh("ps -eo stat=,args= | grep -v '^Z' | grep -E ' (sleep 4242|su -|script |-bash|-sh)' | grep -v grep").stdout).unwrap();
        assert!(left.is_empty(), "encore là : {left}");
        std::fs::remove_dir_all(&cfg.state_dir).unwrap();
    }
}
