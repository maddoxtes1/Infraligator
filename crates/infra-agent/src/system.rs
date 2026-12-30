// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! État du système et des montages.
use crate::config::{Config, Mode, Reach};
use crate::exec;
use infra_common::util::now;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::process::Child;

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default().trim().to_owned()
}

#[derive(Clone, Copy, PartialEq)]
pub enum Clock {
    Synced,
    Unsynced,
    Unknown,
}

pub async fn clock() -> Clock {
    let o = exec::run("timedatectl", &["show", "-p", "NTPSynchronized", "--value"], 5).await;
    match o.stdout.trim() {
        "yes" => Clock::Synced,
        "no" => Clock::Unsynced,
        _ => Clock::Unknown,
    }
}

impl Clock {
    pub fn name(self) -> &'static str {
        match self {
            Self::Synced => "synced",
            Self::Unsynced => "unsynced",
            Self::Unknown => "unknown",
        }
    }
    /// Sur Debian l'état doit être connu ; ailleurs « inconnu » est toléré
    /// (pas de timedatectl), et le dashboard compare aussi les heures.
    pub fn allows_signatures(self, mode: Mode) -> bool {
        self == Self::Synced || (self == Self::Unknown && mode != Mode::Debian)
    }
}

/// (occupé, total) depuis le démarrage, en tics.
fn cpu_ticks() -> Option<(u64, u64)> {
    let s = read("/proc/stat");
    let v: Vec<u64> = s.lines().next()?.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    let total: u64 = v.iter().take(8).sum();
    Some((total - v.get(3)? - v.get(4)?, total))
}

/// Même chose pour chaque cœur.
fn core_ticks(stat: &str) -> Vec<(u64, u64)> {
    let one = |l: &str| {
        let v: Vec<u64> = l.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
        let total: u64 = v.iter().take(8).sum();
        Some((total - v.get(3)? - v.get(4)?, total))
    };
    stat.lines().filter(|l| l.strip_prefix("cpu").is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))).filter_map(one).take(512).collect()
}

/// Carte → octets reçus, envoyés, et l'heure du relevé.
type Counters = HashMap<String, (u64, u64, Instant)>;

#[derive(Default)]
pub struct Sampler {
    cpu: Mutex<Option<(u64, u64)>>,
    cores: Mutex<Vec<(u64, u64)>>,
    ports: Mutex<Counters>,
    net: Mutex<Option<(u64, Instant)>>,
    mounts: tokio::sync::Mutex<HashMap<PathBuf, Child>>,
    reach: tokio::sync::Mutex<Option<Reached>>,
}

/// Règles essayées, résultats et heure du dernier essai.
type Reached = (Vec<Reach>, Vec<Value>, Instant);

impl Sampler {
    fn cpu_permille(&self) -> Option<u64> {
        let cur = cpu_ticks()?;
        let old = self.cpu.lock().ok()?.replace(cur).unwrap_or((0, 0));
        let dt = cur.1.saturating_sub(old.1);
        (dt > 0).then(|| cur.0.saturating_sub(old.0) * 1000 / dt)
    }

    /// Pour mille par cœur, depuis le relevé d'avant.
    pub fn cores(&self) -> Vec<u64> {
        let cur = core_ticks(&read("/proc/stat"));
        let Ok(mut g) = self.cores.lock() else { return vec![] };
        let old = std::mem::replace(&mut *g, cur.clone());
        cur.iter()
            .enumerate()
            .map(|(i, c)| {
                let o = old.get(i).copied().unwrap_or_default();
                c.0.saturating_sub(o.0) * 1000 / c.1.saturating_sub(o.1).max(1)
            })
            .collect()
    }

    /// Cartes réseau : débit depuis le relevé d'avant, mode et erreurs.
    pub fn ports(&self) -> Vec<Value> {
        let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| ["bond", "eth", "wlan"].iter().any(|p| n.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.bytes().all(|c| c.is_ascii_digit()))))
            .collect();
        names.sort();
        names.truncate(32);
        let Ok(mut g) = self.ports.lock() else { return vec![] };
        let mut next = Counters::new();
        let out = names
            .iter()
            .map(|n| {
                let f = |k: &str| read(&format!("/sys/class/net/{n}/{k}"));
                let c = |k: &str| f(&format!("statistics/{k}")).parse::<u64>().unwrap_or(0);
                let (rx, tx, at) = (c("rx_bytes"), c("tx_bytes"), Instant::now());
                let rate = g.get(n).and_then(|o| {
                    let s = (at - o.2).as_secs();
                    (s > 0).then(|| (rx.saturating_sub(o.0) / s, tx.saturating_sub(o.1) / s))
                });
                next.insert(n.clone(), (rx, tx, at));
                let bond = read(&format!("/proc/net/bonding/{n}")).lines().find_map(|l| l.strip_prefix("Bonding Mode: ").map(str::to_owned));
                json!({"name": n, "up": f("carrier") == "1", "speed": f("speed").parse::<i64>().ok().filter(|s| *s > 0), "duplex": f("duplex"), "mtu": f("mtu").parse::<u64>().ok(),
                    "bond": bond, "rx": rate.map(|r| r.0), "tx": rate.map(|r| r.1), "rx_total": rx, "tx_total": tx,
                    "errors": c("rx_errors") + c("tx_errors"), "drops": c("rx_dropped") + c("tx_dropped")})
            })
            .collect();
        *g = next;
        out
    }

    /// Octets par seconde, reçus et envoyés, depuis le relevé d'avant.
    fn net_rate(&self) -> Option<u64> {
        let (cur, at) = (net_bytes(&read("/proc/net/dev")), Instant::now());
        let (old, then) = self.net.lock().ok()?.replace((cur, at))?;
        let secs = (at - then).as_secs();
        (secs > 0).then(|| cur.checked_sub(old).map(|d| d / secs))?
    }

    pub async fn system(&self, cfg: &Config) -> Value {
        let os = read("/etc/os-release");
        let os = os.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("Linux").trim_matches('"').to_owned();
        let mem = read("/proc/meminfo");
        let kb = |k: &str| mem.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(':')?.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) * 1024;
        let load: Vec<String> = read("/proc/loadavg").split_whitespace().take(3).map(str::to_owned).collect();
        let uptime = read("/proc/uptime").split('.').next().and_then(|s| s.parse::<u64>().ok());
        let apt: Option<Value> = std::fs::read(cfg.run_dir.join("apt.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
        json!({
            "hostname": read("/proc/sys/kernel/hostname"),
            "os": os,
            "kernel": read("/proc/sys/kernel/osrelease"),
            "uptime": uptime,
            "load": load,
            "cpus": std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            "cpu_permille": self.cpu_permille(),
            // Unraid les donne déjà avec le reste de son tableau de bord.
            "cores": if cfg.mode == Mode::Unraid { vec![] } else { self.cores() },
            "net": self.net_rate(),
            "mem_total": kb("MemTotal"), "mem_available": kb("MemAvailable"),
            "swap_total": kb("SwapTotal"), "swap_free": kb("SwapFree"),
            "disks": disks().await,
            "macs": macs(),
            "reboot_required": Path::new("/var/run/reboot-required").exists(),
            "apt": apt,
            "clock": clock().await.name(),
            "time": now(),
        })
    }

    /// `stat` lancé à part avec 3 s maximum. Un montage NFS mort laisse un
    /// processus impossible à tuer : tant qu'il existe, on n'en relance pas.
    pub async fn mounts(&self, cfg: &Config) -> Value {
        let mounted: Vec<PathBuf> = mount_points();
        let mut stuck = self.mounts.lock().await;
        let mut out = Vec::new();
        for p in &cfg.tunable.mounts {
            let mut ms = None;
            let state = if !mounted.contains(p) {
                "absent"
            } else if stuck.get_mut(p).is_some_and(|c| matches!(c.try_wait(), Ok(None))) {
                "frozen"
            } else {
                stuck.remove(p);
                let t = Instant::now();
                let mut c = exec::command("stat", &["-f", "--"]);
                c.arg(p).stdout(Stdio::null()).stderr(Stdio::null());
                match c.spawn() {
                    Err(_) => "error",
                    Ok(mut child) => match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
                        Ok(Ok(s)) => {
                            ms = Some(u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX));
                            match (s.success(), ms) {
                                (false, _) => "error", // ex. « Stale file handle »
                                (true, Some(1000..)) => "slow",
                                _ => "ok",
                            }
                        }
                        _ => {
                            let _ = child.start_kill();
                            stuck.insert(p.clone(), child);
                            "frozen"
                        }
                    },
                }
            };
            out.push(json!({"path": p, "state": state, "ms": ms}));
        }
        json!({"mounts": out, "reach": self.reach(&cfg.tunable.reach).await})
    }

    /// Une connexion TCP par règle, aussitôt refermée, sans rien envoyer. Toutes
    /// les 10 minutes, ou chaque minute tant qu'il y a un écart.
    async fn reach(&self, rules: &[Reach]) -> Vec<Value> {
        let mut last = self.reach.lock().await;
        if let Some((r, v, at)) = &*last {
            let wait = if v.iter().all(|x| x["open"] == x["got"]) { 600 } else { 55 };
            if r == rules && at.elapsed().as_secs() < wait {
                return v.clone();
            }
        }
        let tries: Vec<_> = rules.iter().map(|r| tokio::spawn(connects(r.to))).collect();
        let mut out = Vec::new();
        for (r, t) in rules.iter().zip(tries) {
            out.push(json!({"to": r.to, "name": r.name, "open": r.open, "got": t.await.unwrap_or(false)}));
        }
        *last = Some((rules.to_vec(), out.clone(), Instant::now()));
        out
    }
}

async fn connects(to: SocketAddr) -> bool {
    matches!(tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(to)).await, Ok(Ok(_)))
}

/// Les interfaces de Docker et les ponts recomptent le même trafic.
fn virtual_if(n: &str) -> bool {
    n == "lo" || ["docker", "br-", "veth", "virbr", "tap", "tun", "wg"].iter().any(|p| n.starts_with(p))
}

fn net_bytes(dev: &str) -> u64 {
    dev.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| !virtual_if(n.trim()))
        .map(|(_, v)| {
            let f: Vec<u64> = v.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            f.first().unwrap_or(&0) + f.get(8).unwrap_or(&0)
        })
        .sum()
}

/// Adresses MAC, pour proposer la bonne machine virtuelle dans le dashboard.
/// Les interfaces créées par Docker ne disent rien d'utile.
fn macs() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| !virtual_if(n)))
        .filter_map(|e| std::fs::read_to_string(e.path().join("address")).ok())
        .map(|a| a.trim().to_uppercase())
        .filter(|a| a.len() == 17 && a != "00:00:00:00:00:00")
        .collect();
    v.sort();
    v.dedup();
    v.truncate(16);
    v
}

fn mount_points() -> Vec<PathBuf> {
    read("/proc/self/mountinfo")
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(|p| PathBuf::from(p.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")))
        .collect()
}

/// Systèmes de fichiers locaux (jamais les partages réseau, qui peuvent geler).
async fn disks() -> Vec<Value> {
    let o = exec::run("df", &["-l", "-B1", "--output=source,fstype,size,used,avail,target"], 10).await;
    let mut seen = Vec::new();
    let mut v = Vec::new();
    for l in o.stdout.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        let [src, fs, size, used, avail, target @ ..] = f.as_slice() else { continue };
        let target = target.join(" ");
        if ["tmpfs", "devtmpfs", "overlay", "squashfs", "efivarfs", "rootfs", "ramfs"].contains(fs) && target != "/"
            || target.starts_with("/var/lib/docker")
            || seen.contains(src)
            // Un simple fichier monté par-dessus (conteneurs) n'est pas un disque.
            || Path::new(&target).is_file()
        {
            continue;
        }
        seen.push(src);
        let n = |s: &str| s.parse::<u64>().unwrap_or(0);
        v.push(json!({"source": src, "fs": fs, "size": n(size), "used": n(used), "avail": n(avail), "mount": target}));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_per_core() {
        let s = "cpu  9 9 9 9 9 9 9 9\ncpu0 10 0 10 70 10 0 0 0 0 0\ncpu1 0 0 0 100 0 0 0 0\nintr 5\n";
        assert_eq!(core_ticks(s), [(20, 100), (0, 100)]);
    }

    #[tokio::test]
    async fn reach_tells_open_from_closed() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = l.local_addr().unwrap();
        let s = Sampler::default();
        let r = vec![Reach { to, open: false, name: "x".into() }];
        assert_eq!(s.reach(&r).await, [json!({"to": to, "name": "x", "open": false, "got": true})]);
        drop(l);
        // Gardé en mémoire, sauf si la règle change.
        assert_eq!(s.reach(&r).await[0]["got"], true);
        assert_eq!(s.reach(&[Reach { open: true, ..r[0].clone() }]).await[0]["got"], false);
        assert!(s.reach(&[]).await.is_empty());
    }
}
