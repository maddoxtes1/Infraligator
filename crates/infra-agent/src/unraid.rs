// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Lecture d'Unraid : fichiers `.ini` d'emhttp, historique de parité, SMART.
//! Formats vérifiés avec le code public de l'interface d'Unraid (unraid/webgui).
use crate::config::{Config, Mode};
use crate::{docker, exec};
use infra_common::http::BoxError;
use infra_common::util::now;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

type Ini = BTreeMap<String, BTreeMap<String, String>>;

/// `["disk1"]` puis `clé="valeur"`. Les clés avant toute section vont dans "".
fn parse_ini(text: &str) -> Ini {
    let mut out = Ini::new();
    let mut sec = String::new();
    for l in text.lines().map(str::trim) {
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            sec = s.trim_matches('"').to_owned();
            out.entry(sec.clone()).or_default();
        } else if let Some((k, v)) = l.split_once('=') {
            out.entry(sec.clone()).or_default().insert(k.trim().into(), v.trim().trim_matches('"').into());
        }
    }
    out
}

fn ini(p: &Path) -> Option<Ini> {
    Some(parse_ini(&std::fs::read_to_string(p).ok()?))
}

fn num(m: &BTreeMap<String, String>, k: &str) -> Option<i64> {
    m.get(k)?.parse().ok()
}

/// Un emplacement de parité jamais utilisé a le même état qu'un disque perdu.
/// Unraid garde dans `idSb` le disque enregistré : vide, il n'y en a jamais eu.
/// Champ absent : on garde l'alerte.
fn unused(m: &BTreeMap<String, String>) -> bool {
    let empty = |k: &str| m.get(k).is_some_and(String::is_empty);
    m.get("status").is_some_and(|s| s == "DISK_NP_DSBL") && empty("idSb") && m.get("id").is_none_or(String::is_empty)
}

pub fn array(cfg: &Config) -> Option<Value> {
    let i = ini(&cfg.emhttp_dir.join("var.ini"))?;
    let v = i.get("")?;
    let free = ini(&cfg.emhttp_dir.join("disks.ini")).map_or(0, |d| d.values().filter(|m| unused(m)).count());
    // Unraid compte ces emplacements parmi les disques désactivés, invalides ou
    // absents. Un vrai disque en panne reste compté, et a aussi son propre état.
    let count = |k: &str| num(v, k).map(|n| (n - i64::try_from(free).unwrap_or(0)).max(0));
    Some(json!({
        "name": v.get("NAME"), "version": v.get("version"),
        "state": v.get("mdState"), "fs_state": v.get("fsState"),
        "started": v.get("mdState").map(|s| s == "STARTED"),
        "disabled": count("mdNumDisabled"), "missing": count("mdNumMissing"), "invalid": count("mdNumInvalid"),
    }))
}

pub fn parity(cfg: &Config) -> Option<Value> {
    let i = ini(&cfg.emhttp_dir.join("var.ini"))?;
    let v = i.get("")?;
    let n = |k: &str| num(v, k).unwrap_or(0);
    let (pos, size, dt, db) = (n("mdResyncPos"), n("mdResyncSize"), n("mdResyncDt"), n("mdResyncDb"));
    let running = pos > 0;
    let paused = running && num(v, "mdResync").map_or(dt == 0, |r| r == 0);
    // Positions en Kio ; vitesse = Kio transférés pendant le dernier intervalle.
    let speed = if dt > 0 { db * 1024 / dt } else { 0 };
    let log = std::fs::read_to_string(cfg.boot_config_dir.join("parity-checks.log")).unwrap_or_default();
    let mut history: Vec<Value> = log
        .lines()
        .filter_map(|l| {
            // date|durée|vitesse|code de sortie|erreurs|action|taille
            let f: Vec<&str> = l.split('|').collect();
            let g = |i: usize| f.get(i).copied().unwrap_or("");
            (f.len() >= 5).then(|| json!({"date": g(0), "duration": g(1).parse::<i64>().ok(), "speed": g(2), "exit": g(3).parse::<i64>().ok(), "errors": g(4).parse::<i64>().ok(), "action": g(5)}))
        })
        .collect();
    history.reverse();
    history.truncate(24);
    Some(json!({
        "running": running, "paused": paused, "paused_at": paused.then(|| num(v, "sbUpdated")).flatten(),
        "since": running.then(|| num(v, "sbSynced")).flatten(), "size": size.max(0).saturating_mul(1024),
        "action": v.get("mdResyncAction"), "correcting": n("mdResyncCorr") != 0,
        "permille": if running && size > 0 { pos.saturating_mul(1000) / size } else { 0 },
        "speed": speed,
        "eta": if running && speed > 0 { Some((size - pos).max(0).saturating_mul(1024) / speed) } else { None },
        "errors": n("sbSyncErrs"), "last_exit": n("sbSyncExit"),
        "last_start": n("sbSynced"), "last_end": n("sbSynced2"),
        "history": history,
    }))
}

/// Vérification de parité. Toujours sans correction : corriger une parité peut
/// abîmer des données saines quand c'est un disque qui ment. Les commandes sont
/// celles de l'interface d'Unraid (`parity_control`, `update.parity.php`).
pub async fn parity_action(cfg: &Config, action: &str) -> Result<String, BoxError> {
    let a = array(cfg).ok_or("état de l'array illisible")?;
    let p = parity(cfg).ok_or("état de la parité illisible")?;
    let (running, paused) = (p["running"] == true, p["paused"] == true);
    let args: &[&str] = match action {
        "parity.check" if a["started"] != true => return Err("l'array n'est pas démarré".into()),
        "parity.check" if running => return Err("une parité est déjà en cours".into()),
        "parity.check" => &["check", "NOCORRECT"],
        // Une reconstruction de disque ne se met pas en pause d'ici.
        _ if !running || !p["action"].as_str().is_some_and(|x| x.starts_with("check P")) => return Err("aucune vérification de parité en cours".into()),
        "parity.pause" if !paused => &["nocheck", "pause"],
        "parity.resume" if paused => &["check", "resume"],
        "parity.pause" => return Err("déjà en pause".into()),
        _ => return Err("elle n'est pas en pause".into()),
    };
    let o = exec::run(cfg.mdcmd.to_str().ok_or("chemin")?, args, 30).await;
    if o.ok { Ok(format!("mdcmd {}\n{}", args.join(" "), o.text())) } else { Err(o.text().into()) }
}

/// Met à jour un docker créé par Unraid, avec la commande de sa page Docker : elle
/// retire le conteneur et le refait depuis son modèle, gardé sur la clé USB. Elle
/// ne dit pas toujours qu'elle a échoué : on compare donc avant et après.
pub async fn update_container(cfg: &Config, name: &str) -> Result<(Value, String), BoxError> {
    if cfg.mode != Mode::Unraid {
        return Err("action réservée à Unraid".into());
    }
    let find = async || Ok::<_, BoxError>(docker::containers(&cfg.docker_socket).await?.into_iter().find(|c| c["name"] == name));
    let old = find().await?.ok_or("conteneur inconnu")?;
    if old["unraid"] != true {
        return Err("ce docker n'a pas été créé par la page Docker d'Unraid : mets-le à jour là où il a été lancé".into());
    }
    let o = exec::run(cfg.dockerman.to_str().ok_or("chemin")?, &[name], 1800).await;
    let ran = old["state"] == "running";
    if ran {
        // Un programme qui s'arrête aussitôt paraît d'abord en marche.
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    }
    let new = find().await?.ok_or_else(|| {
        format!("ATTENTION : Unraid a retiré ce docker sans pouvoir le refaire. Son modèle est gardé : page Docker d'Unraid, « Add Container », puis choisis « {name} ».\n{}", o.text())
    })?;
    if new["id"] == old["id"] {
        return Err(format!("Unraid n'a rien changé : image impossible à télécharger, ou modèle de ce docker introuvable.\n{}", o.text()).into());
    }
    if ran && new["state"] != "running" {
        let log = docker::logs(&cfg.docker_socket, name, 15, 0).await.unwrap_or_default();
        return Err(format!("{name} est à jour mais ne démarre pas :\n{log}").into());
    }
    let pick = |c: &Value| json!({"image": c["image"], "id": c["image_id"], "digests": c["digests"]});
    Ok((json!({"before": pick(&old), "after": pick(&new)}), format!("{name} : refait par Unraid avec la nouvelle image\n")))
}

/// Le disque lui-même plutôt que sa place : `dev1` peut en désigner un autre
/// après un changement.
fn serial<'a>(name: &'a str, m: &'a BTreeMap<String, String>) -> &'a str {
    m.get("id").filter(|i| !i.is_empty()).map_or(name, String::as_str)
}

#[derive(Default)]
pub struct Smart(Mutex<Map<String, Value>>);

impl Smart {
    /// Relevé SMART, sans réveiller un disque endormi (`-n standby`).
    pub async fn refresh(&self, cfg: &Config) {
        // Les disques non assignés sont à part, dans `devs.ini`.
        let mut all: Vec<_> = ini(&cfg.emhttp_dir.join("disks.ini")).into_iter().flatten().collect();
        all.extend(ini(&cfg.emhttp_dir.join("devs.ini")).into_iter().flatten());
        for (name, m) in all {
            let Some(dev) = m.get("device").filter(|d| (3..=16).contains(&d.len()) && d.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())) else {
                continue;
            };
            let o = exec::run("smartctl", &["-n", "standby", "-j", "-a", &format!("/dev/{dev}")], 30).await;
            let Ok(j) = serde_json::from_str::<Value>(&o.stdout) else { continue };
            if let Some(v) = summarize(&j, &cfg.tunable.smart_ids)
                && let Ok(mut g) = self.0.lock()
            {
                g.insert(serial(&name, &m).to_owned(), v);
            }
        }
    }
}

fn summarize(j: &Value, ids: &[u8]) -> Option<Value> {
    let nvme = &j["nvme_smart_health_information_log"];
    let table = j["ata_smart_attributes"]["table"].as_array();
    if table.is_none() && nvme.is_null() && !j["smart_status"]["passed"].is_boolean() {
        return None; // endormi ou illisible : garder l'ancien relevé
    }
    let attrs: Map<String, Value> = table
        .into_iter()
        .flatten()
        .filter(|a| a["id"].as_u64().is_some_and(|i| ids.iter().any(|x| u64::from(*x) == i)))
        .map(|a| (a["id"].to_string(), a["raw"]["value"].clone()))
        .collect();
    Some(json!({
        "at": now(), "passed": j["smart_status"]["passed"], "temp": j["temperature"]["current"],
        "hours": j["power_on_time"]["hours"], "model": j["model_name"], "attrs": attrs,
        "nvme_used": nvme["percentage_used"], "media_errors": nvme["media_errors"],
    }))
}

const POOL_FS: [&str; 2] = ["btrfs", "zfs"];

fn fs(m: &BTreeMap<String, String>) -> &str {
    m.get("fsType").map_or("", |f| f.trim_start_matches("luks:"))
}

/// Place d'un disque ou d'un pool, en octets. En btrfs, Unraid annonce la
/// taille brute : l'utile est ce qui est pris plus ce qui reste.
fn space(m: &BTreeMap<String, String>) -> [Option<i64>; 3] {
    let kib = |k: &str| num(m, k).map(|v| v.max(0).saturating_mul(1024));
    let (mut size, free) = (kib("fsSize"), kib("fsFree"));
    let used = kib("fsUsed").or_else(|| Some((size? - free?).max(0)));
    if fs(m) == "btrfs"
        && let (Some(u), Some(f)) = (used, free)
    {
        size = Some(u.saturating_add(f));
    }
    [size, used, free]
}

fn device(n: &str, m: &BTreeMap<String, String>, sm: &Map<String, Value>) -> Value {
    let [size, used, free] = space(m);
    let mut v = json!({
        "name": n, "device": m.get("device"), "id": m.get("id"), "type": m.get("type"), "status": m.get("status"),
        "color": m.get("color"), "temp": num(m, "temp"), "errors": num(m, "numErrors"),
        "spun_down": m.get("spundown").map(|s| s == "1"), "rotational": m.get("rotational").map(|r| r == "1"),
        "capacity": num(m, "size").filter(|s| *s > 0).map(|s| s.saturating_mul(1024))
            .or_else(|| num(m, "sectors")?.checked_mul(num(m, "sector_size")?)),
        "size": size, "used": used, "free": free, "fs": m.get("fsType"), "mounted": m.get("fsStatus").map(|s| s == "Mounted"),
        "smart": sm.get(serial(n, m)),
    });
    // Seuils propres à ce disque, quand Unraid en a.
    for (k, f) in [("hot", "hotTemp"), ("max", "maxTemp")] {
        if let Some(t) = num(m, f).filter(|t| *t > 0) {
            v[k] = json!(t);
        }
    }
    v
}

/// Nom du pool d'un disque : `cache2` fait partie de `cache`.
fn pool_of(n: &str) -> &str {
    n.split('~').next().unwrap_or(n).trim_end_matches(|c: char| c.is_ascii_digit())
}

/// Membres absents et erreurs d'un pool btrfs, lus dans le noyau.
fn btrfs(sys: &Path, uuid: &str) -> Option<(u64, u64)> {
    if uuid.is_empty() || !uuid.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
        return None;
    }
    let (mut missing, mut errors) = (0, 0);
    for d in std::fs::read_dir(sys.join(uuid).join("devinfo")).ok()?.flatten() {
        let read = |f: &str| std::fs::read_to_string(d.path().join(f)).unwrap_or_default();
        missing += u64::from(read("missing").trim() == "1");
        errors += read("error_stats").lines().filter_map(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok()).sum::<u64>();
    }
    Some((missing, errors))
}

pub async fn disks(cfg: &Config, smart: &Smart) -> Option<Value> {
    let d = ini(&cfg.emhttp_dir.join("disks.ini"))?;
    let sm = smart.0.lock().map(|g| g.clone()).unwrap_or_default();
    let here =
        |m: &BTreeMap<String, String>| !unused(m) && m.get("status").is_none_or(|s| !s.starts_with("DISK_NP") || s == "DISK_NP_DSBL" || s == "DISK_NP_MISSING");
    let out: Vec<Value> = d.iter().filter(|(_, m)| here(m)).map(|(n, m)| device(n, m, &sm)).collect();
    let extra: Vec<Value> = ini(&cfg.emhttp_dir.join("devs.ini")).unwrap_or_default().iter().map(|(n, m)| device(n, m, &sm)).collect();
    let z = exec::run("zpool", &["list", "-H", "-p", "-o", "name,health,size,alloc,free"], 10).await;
    let zpools: Vec<Value> = z
        .stdout
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let [name, health, size, alloc, free] = f.as_slice() else { return None };
            Some(json!({"name": name, "health": health, "size": size.parse::<u64>().ok(), "used": alloc.parse::<u64>().ok(), "free": free.parse::<u64>().ok()}))
        })
        .collect();
    let cache = |m: &BTreeMap<String, String>| m.get("type").is_some_and(|t| t == "Cache");
    let pools: Vec<Value> = d
        .iter()
        .filter(|(n, m)| cache(m) && here(m) && (pool_of(n) == *n || !d.contains_key(pool_of(n))))
        .map(|(n, m)| {
            let [size, used, free] = space(m);
            let on = m.get("fsStatus").is_none_or(|s| s == "Mounted");
            let (mut health, mut errors) = (None, None);
            if on && fs(m) == "zfs" {
                health = zpools.iter().find(|z| z["name"] == n.as_str()).and_then(|z| z["health"].as_str());
            } else if on
                && fs(m) == "btrfs"
                && let Some((missing, e)) = btrfs(Path::new("/sys/fs/btrfs"), m.get("uuid").map_or("", String::as_str))
            {
                health = Some(if missing > 0 { "DEGRADED" } else { "ONLINE" });
                errors = Some(e);
            }
            let members: Vec<&String> = d.iter().filter(|(k, x)| cache(x) && here(x) && pool_of(k) == pool_of(n)).map(|(k, _)| k).collect();
            json!({"name": n, "fs": fs(m), "mounted": on, "health": health, "errors": errors, "size": size, "used": used, "free": free,
                "redundant": POOL_FS.contains(&fs(m)) && members.len() > 1, "members": members})
        })
        .collect();
    Some(json!({"disks": out, "unassigned": extra, "pools": pools, "zpools": zpools}))
}

type Section = BTreeMap<String, String>;

/// `public`, `secure`, `private`, ou rien si le partage n'est pas exporté.
/// `hidden` : exporté sans apparaître dans la liste du réseau.
fn export(on: bool, s: Option<&Section>) -> Value {
    let Some(s) = s.filter(|s| on && s.get("export").is_some_and(|e| !e.is_empty() && e != "-")) else { return Value::Null };
    json!({"security": s.get("security"), "hidden": s.get("export").is_some_and(|e| e.contains('h'))})
}

/// Les réglages de partage : celui du serveur, puis celui de chaque partage.
struct Exports {
    smb: bool,
    nfs: bool,
    smb_of: Ini,
    nfs_of: Ini,
}

impl Exports {
    fn read(cfg: &Config) -> Self {
        let v = ini(&cfg.emhttp_dir.join("var.ini")).and_then(|mut i| i.remove("")).unwrap_or_default();
        // Une ancienne version sans ce champ : on montre ce qui est réglé.
        let on = |k: &str| v.get(k).is_none_or(|x| x != "no");
        let f = |n: &str| ini(&cfg.emhttp_dir.join(n)).unwrap_or_default();
        Self { smb: on("shareSMBEnabled"), nfs: on("shareNFSEnabled"), smb_of: f("sec.ini"), nfs_of: f("sec_nfs.ini") }
    }
}

pub fn shares(cfg: &Config) -> Option<Value> {
    let s = ini(&cfg.emhttp_dir.join("shares.ini"))?;
    let x = Exports::read(cfg);
    let mut open = open_files(cfg);
    let mut one = |n: &String, m: &Section| {
        let kib = |k: &str| num(m, k).map(|v| v.max(0).saturating_mul(1024));
        json!({"name": n, "comment": m.get("comment"), "free": kib("free"), "used": kib("used"), "include": m.get("include"),
            "cache": m.get("useCache"), "pool": m.get("cachePool"), "streams": open.remove(n).unwrap_or(0),
            "smb": export(x.smb, x.smb_of.get(n)), "nfs": x.nfs && x.nfs_of.get(n).and_then(|e| e.get("export")).is_some_and(|e| e.starts_with('e')),
            "nfs_security": export(x.nfs, x.nfs_of.get(n))["security"]})
    };
    let mut out: Vec<Value> = s.iter().map(|(n, m)| one(n, m)).collect();
    // La clé USB porte toute la configuration : partagée, elle doit se voir.
    let flash = "flash".to_owned();
    if !s.contains_key(&flash) && !(export(x.smb, x.smb_of.get(&flash)).is_null() && export(x.nfs, x.nfs_of.get(&flash)).is_null()) {
        out.push(one(&flash, &Section::new()));
    }
    Some(json!({"shares": out, "smb": x.smb, "nfs": x.nfs}))
}

/// Fichiers ouverts par partage, comptés comme le tableau de bord d'Unraid
/// (`lsof` sur chaque disque). On ne garde que le nombre, jamais les noms.
fn open_files(cfg: &Config) -> BTreeMap<String, usize> {
    let disks = ini(&cfg.emhttp_dir.join("disks.ini")).unwrap_or_default();
    let mut seen = BTreeSet::new();
    let pids = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter(|p| p.file_name().to_str().is_some_and(|n| n.parse::<u32>().is_ok()));
    for l in pids.flat_map(|p| std::fs::read_dir(p.path().join("fd")).into_iter().flatten().flatten()) {
        if let Ok(p) = std::fs::read_link(l.path()) {
            seen.extend(p.to_str().and_then(|p| share_file(p, &disks)));
        }
    }
    let mut out = BTreeMap::new();
    for (share, _) in seen {
        *out.entry(share).or_default() += 1;
    }
    out
}

fn share_file(path: &str, disks: &Ini) -> Option<(String, String)> {
    let mut f = path.strip_prefix("/mnt/")?.splitn(3, '/');
    let (disk, share, rest) = (f.next()?, f.next()?, f.next()?);
    let rest: Vec<&str> = rest.split('/').take(3).collect();
    (disks.contains_key(disk) && !rest[0].is_empty()).then(|| (share.to_owned(), rest.join("/")))
}

/// Comptes d'Unraid : jamais le mot de passe, seulement s'il y en a un.
fn users(cfg: &Config) -> Vec<Value> {
    let x = Exports::read(cfg);
    let shares = ini(&cfg.emhttp_dir.join("shares.ini")).unwrap_or_default();
    ini(&cfg.emhttp_dir.join("users.ini"))
        .unwrap_or_default()
        .iter()
        .map(|(k, u)| {
            let name = u.get("name").unwrap_or(k);
            let (mut write, mut read) = (0, 0);
            for s in shares.keys().filter_map(|n| x.smb_of.get(n)).filter(|s| x.smb && s.get("export").is_some_and(|e| !e.is_empty() && e != "-")) {
                let on = |k: &str| s.get(k).is_some_and(|l| l.split(',').any(|u| u.trim() == name));
                let (w, r) = match s.get("security").map_or("", String::as_str) {
                    "public" => (true, true),
                    "secure" => (on("writeList"), true),
                    "private" => (on("writeList"), on("writeList") || on("readList")),
                    _ => (false, false),
                };
                write += u32::from(w);
                read += u32::from(r);
            }
            let root = name == "root";
            json!({"name": name, "desc": u.get("desc"), "password": u.get("passwd").map(|p| p == "yes"), "write": (!root).then_some(write), "read": (!root).then_some(read)})
        })
        .collect()
}

/// Le reste du tableau de bord d'Unraid : modèle, licence, processeur, place de
/// la clé USB, du journal et de Docker, comptes et cartes réseau.
pub async fn server(cfg: &Config, sampler: &crate::system::Sampler) -> Option<Value> {
    let i = ini(&cfg.emhttp_dir.join("var.ini"))?;
    let v = i.get("")?;
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let dmi = |f: &str| read(&format!("/sys/class/dmi/id/{f}")).trim().to_owned();
    let cpu = read("/proc/cpuinfo").lines().find_map(|l| Some(l.strip_prefix("model name")?.split_once(':')?.1.trim().to_owned()));
    let arc = read("/proc/spl/kstat/zfs/arcstats").lines().find_map(|l| l.strip_prefix("size ")?.split_whitespace().nth(1)?.parse::<u64>().ok());
    let docker_folder = read(&cfg.boot_config_dir.join("docker.cfg").to_string_lossy()).lines().any(|l| l.trim() == "DOCKER_IMAGE_TYPE=\"folder\"");
    let df = exec::run("df", &["-B1", "--output=target,size,used", "/boot", "/var/log", "/var/lib/docker"], 5).await;
    // Un dossier sans système de fichiers à lui (Docker arrêté) répond pour la racine.
    let place = |t: &str| {
        df.stdout.lines().find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() == 3 && f[0] == t).then(|| json!({"size": f[1].parse::<u64>().ok(), "used": f[2].parse::<u64>().ok()}))
        })
    };
    Some(json!({
        "name": v.get("NAME"), "comment": v.get("COMMENT"), "model": v.get("SYS_MODEL"), "license": v.get("regTy"), "version": v.get("version"),
        "cpu": cpu, "cores": sampler.cores(), "zfs_cache": arc,
        "board": format!("{} {}", dmi("board_vendor"), dmi("board_name")).trim(),
        "bios": format!("{} {}", dmi("bios_vendor"), dmi("bios_version")).trim(), "bios_date": dmi("bios_date"),
        "flash": place("/boot"), "log": place("/var/log"), "docker": place("/var/lib/docker"), "docker_folder": docker_folder,
        "mover": Path::new("/var/run/mover.pid").exists(),
        "users": users(cfg), "ports": sampler.ports(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_fixtures() {
        let mut c = crate::config::sample();
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/unraid");
        c.emhttp_dir = base.join("emhttp");
        c.boot_config_dir = base.join("boot");
        assert_eq!(array(&c).unwrap()["started"], true);
        let p = parity(&c).unwrap();
        assert_eq!((p["running"].clone(), p["permille"].clone(), p["speed"].clone()), (json!(true), json!(250), json!(157_286_400)));
        assert_eq!(p["history"][0]["errors"], 0);
        assert_eq!(p["history"].as_array().unwrap().len(), 2);
        let d = disks(&c, &Smart::default()).await.unwrap();
        let d = d["disks"].as_array().unwrap();
        assert_eq!(d.len(), 5, "les emplacements vides sont ignorés");
        assert_eq!(d[3]["temp"], Value::Null, "disque endormi : température « * »");
        let s = shares(&c).unwrap();
        assert_eq!(s["shares"][0]["nfs"], true);
        assert_eq!((s["shares"][0]["smb"]["security"].clone(), s["shares"][0]["comment"].clone()), (json!("public"), json!("Films et séries")));
        assert!(s["shares"][1]["smb"].is_null(), "pas exporté");
        assert_eq!(s["shares"][2]["name"], "flash", "la clé USB partagée se voit");
        let all = disks(&c, &Smart::default()).await.unwrap();
        assert_eq!(all["unassigned"][0]["capacity"], 512_000_000);
        // btrfs : la taille utile, pas la taille brute.
        assert_eq!((all["pools"][0]["size"].clone(), all["pools"][0]["members"].clone()), (json!(500 * 1024), json!(["cache", "cache2"])));
        assert_eq!(all["pools"].as_array().unwrap().len(), 1);
        let v = server(&c, &crate::system::Sampler::default()).await.unwrap();
        assert_eq!((v["license"].clone(), v["users"][0]["write"].clone()), (json!("Plus"), json!(1)));
        assert_eq!(
            (v["users"][1]["name"].clone(), v["users"][1]["write"].clone(), v["users"][1]["password"].clone()),
            (json!("root"), Value::Null, json!(true))
        );
        assert!(!v.to_string().contains("GUID"), "l'identifiant de la licence ne sort pas");
    }

    #[test]
    fn open_file_of_a_share() {
        let d = parse_ini("[\"disk1\"]\n[\"cache\"]\n");
        let f = |p: &str| share_file(p, &d);
        assert_eq!(f("/mnt/disk1/films/a/b/c/d.mkv"), Some(("films".into(), "a/b/c".into())));
        assert_eq!(f("/mnt/cache/films/x"), Some(("films".into(), "x".into())));
        for p in ["/mnt/user/films/x", "/mnt/disk1/films", "/mnt/disk1", "/etc/passwd", "pipe:[1]"] {
            assert_eq!(f(p), None, "{p}");
        }
    }

    #[test]
    fn btrfs_from_the_kernel() {
        let d = std::env::temp_dir().join(format!("btrfs-{}", infra_common::util::nonce()));
        for (n, missing, e) in [("1", "0", "write_errs 2\nread_errs 1\n"), ("2", "1", "")] {
            let p = d.join("ab-12/devinfo").join(n);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("missing"), missing).unwrap();
            std::fs::write(p.join("error_stats"), e).unwrap();
        }
        assert_eq!(btrfs(&d, "ab-12"), Some((1, 3)));
        assert_eq!(btrfs(&d, "../etc"), None);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn empty_parity_slot() {
        let i = |id: &str, sb: &str| parse_ini(&format!("[\"parity2\"]\nstatus=\"DISK_NP_DSBL\"\nid=\"{id}\"\n{sb}"))["parity2"].clone();
        assert!(unused(&i("", "idSb=\"\"")), "jamais assigné");
        assert!(!unused(&i("", "idSb=\"DISQUE_X\"")), "disque enregistré, disparu");
        assert!(!unused(&i("", "")), "champ inconnu : on alerte");
    }

    #[tokio::test]
    async fn parity_commands() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("mdcmd-{}", infra_common::util::nonce()));
        std::fs::create_dir_all(&d).unwrap();
        let mut c = crate::config::sample();
        (c.emhttp_dir, c.boot_config_dir, c.mdcmd) = (d.clone(), d.clone(), d.join("mdcmd"));
        std::fs::write(&c.mdcmd, format!("#!/bin/sh\necho \"$@\" >> {}/log\n", d.display())).unwrap();
        std::fs::set_permissions(&c.mdcmd, std::fs::Permissions::from_mode(0o755)).unwrap();
        let state = |md: &str, action: &str, resync: i64, pos: i64| {
            std::fs::write(
                d.join("var.ini"),
                format!("mdState=\"{md}\"\nmdResyncAction=\"{action}\"\nmdResync=\"{resync}\"\nmdResyncPos=\"{pos}\"\nmdResyncSize=\"9\"\nmdResyncDt=\"1\"\n"),
            )
            .unwrap()
        };
        let all = async || {
            let mut ok = vec![];
            for a in ["parity.check", "parity.pause", "parity.resume"] {
                if parity_action(&c, a).await.is_ok() {
                    ok.push(a);
                }
            }
            ok
        };
        state("STOPPED", "", 0, 0);
        assert!(all().await.is_empty());
        state("STARTED", "", 0, 0);
        assert_eq!(all().await, ["parity.check"]);
        state("STARTED", "check P", 9, 3);
        assert_eq!(all().await, ["parity.pause"]);
        state("STARTED", "check P", 0, 3);
        assert_eq!(all().await, ["parity.resume"]);
        state("STARTED", "recon D1", 9, 3);
        assert!(all().await.is_empty(), "jamais pendant une reconstruction");
        assert_eq!(std::fs::read_to_string(d.join("log")).unwrap(), "check NOCORRECT\nnocheck pause\ncheck resume\n");
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Faux Docker : `state` est relu à chaque question, la fausse commande le change.
    #[tokio::test]
    async fn container_update() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = std::env::temp_dir().join(format!("dm-{}", infra_common::util::nonce()));
        std::fs::create_dir_all(&d).unwrap();
        let mut c = crate::config::sample();
        (c.docker_socket, c.dockerman) = (d.join("sock"), d.join("update"));
        let put = |id: &str, by: &str, run: &str| std::fs::write(d.join("state"), format!("{id} {by} {run}")).unwrap();
        let l = tokio::net::UnixListener::bind(&c.docker_socket).unwrap();
        let from = d.join("state");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let from = from.clone();
                tokio::spawn(async move {
                    let mut b = vec![0; 4096];
                    let n = s.read(&mut b).await.unwrap_or(0);
                    let q = String::from_utf8_lossy(&b[..n]).into_owned();
                    let t = std::fs::read_to_string(from).unwrap_or_default();
                    let f: Vec<&str> = t.split(' ').collect();
                    let v = match f.as_slice() {
                        [id, by, run] if q.contains("/containers/json") => {
                            json!([{"Id": id, "ImageID": id, "Labels": {"net.unraid.docker.managed": by}, "State": run}])
                        }
                        [_, _, run] if q.contains("/containers/") => json!({"Name": "/Sear", "Config": {"Image": "x/y"}, "State": {"Status": run}}),
                        _ => json!([]),
                    };
                    let v = v.to_string();
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{v}", v.len()).as_bytes()).await;
                });
            }
        });
        let script = |t: &str| {
            std::fs::write(
                &c.dockerman,
                format!("#!/bin/sh\necho \"$@\" >> {0}/log\n{1}\n", d.display(), t.replace("STATE", &d.join("state").display().to_string())),
            )
            .unwrap();
            std::fs::set_permissions(&c.dockerman, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        put("aa", "dockerman", "exited");
        script("printf 'bb dockerman exited' > STATE");
        assert!(update_container(&c, "Sear").await.is_err(), "pas sur Debian");
        c.mode = Mode::Unraid;
        assert!(update_container(&c, "autre").await.is_err());
        assert_eq!(update_container(&c, "Sear").await.unwrap().0["after"]["id"], "bb");
        script("exit 0");
        assert!(update_container(&c, "Sear").await.unwrap_err().to_string().contains("rien changé"), "un code 0 ne suffit pas");
        script("printf '' > STATE");
        assert!(update_container(&c, "Sear").await.unwrap_err().to_string().contains("ATTENTION"));
        put("aa", "autre", "running");
        assert!(update_container(&c, "Sear").await.is_err(), "pas créé par Unraid");
        put("aa", "dockerman", "running");
        script("printf 'bb dockerman exited' > STATE");
        assert!(update_container(&c, "Sear").await.unwrap_err().to_string().contains("ne démarre pas"));
        assert_eq!(std::fs::read_to_string(d.join("log")).unwrap(), "Sear\n".repeat(4));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn smart_summary() {
        let j = json!({"smart_status": {"passed": true}, "temperature": {"current": 31}, "ata_smart_attributes": {"table": [{"id": 199, "raw": {"value": 8}}, {"id": 1, "raw": {"value": 5}}]}});
        assert_eq!(summarize(&j, &[5, 199]).unwrap()["attrs"], json!({"199": 8}));
        assert!(summarize(&json!({"smartctl": {"exit_status": 2}}), &[5]).is_none());
        assert_eq!(summarize(&json!({"smart_status": {"passed": false}}), &[5]).unwrap()["passed"], false, "SAS : pas de tableau");
    }
}
