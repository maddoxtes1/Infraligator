// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Moteur d'alertes : conditions qui durent, évènements ponctuels, envois.
use crate::app::{App, Shared, Source};
use crate::integrations::Instance;
use infra_common::util::now;
use infra_common::warn;
use infra_proto::state::limit;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet, VecDeque};

pub const INFO: i64 = 0;
pub const MEDIUM: i64 = 1;
pub const HIGH: i64 = 2;
pub const CRITICAL: i64 = 3;

const REPEAT: i64 = 6 * 3600;
const DOWN: i64 = 120;

/// Une chose anormale **en ce moment**. Elle devient une alerte après `hold`
/// secondes, et se résout quand elle disparaît.
struct Cond {
    key: String,
    source: String,
    severity: i64,
    title: String,
    body: String,
    link: String,
    hold: i64,
}

#[derive(Default)]
pub struct Memory {
    first: HashMap<String, i64>,
    restarts: HashMap<String, VecDeque<(i64, i64)>>,
}

/// Évènement ponctuel : envoyé une fois, déjà « résolu ».
pub fn event(app: &App, source: &str, severity: i64, title: &str, body: &str, link: &str) {
    let r = app.db.insert(
        "INSERT INTO alerts(key,source,severity,title,body,link,event,opened,resolved) VALUES(?1,?1,?2,?3,?4,?5,1,?6,?6)",
        (source, severity, title, body, link, now()),
    );
    if let Err(e) = r {
        warn!("évènement non enregistré", "error": e.to_string());
    }
    let _ = app.events.send("alerts");
}

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

struct Eval<'a> {
    app: &'a App,
    out: Vec<Cond>,
    source: String,
    name: String,
    link: String,
}

impl Eval<'_> {
    fn add(&mut self, id: &str, severity: i64, hold: i64, fr: String, en: String, body: String) {
        let t = self.app.tr(fr, en);
        self.out.push(Cond {
            key: format!("{}:{id}", self.source),
            source: self.source.clone(),
            severity,
            title: format!("{} : {t}", self.name),
            body,
            link: self.link.clone(),
            hold,
        });
    }

    fn unreachable(&mut self, src: &Source, severity: i64) {
        if src.down_since.is_some() {
            self.add("down", severity, DOWN, "injoignable".into(), "unreachable".into(), src.error.clone().unwrap_or_default());
        }
    }
}

/// Sa version d'Infraligator a été retirée par le projet.
fn recalled(e: &mut Eval) {
    let what =
        e.app.tr("Une faille a été trouvée dans cette version. Regarde la page Versions.", "A vulnerability was found in this version. See the Versions page.");
    e.add("recalled", CRITICAL, 0, "version d'Infraligator retirée".into(), "Infraligator version withdrawn".into(), what);
}

fn agent(e: &mut Eval, m: &Value, d: &Map<String, Value>, r: &Value, mem: &mut Memory) {
    let g = |k: &str| d.get(k).cloned().unwrap_or_default();
    let limits: Value = serde_json::from_str(s(&m["thresholds"])).unwrap_or_default();
    let limit = |k: &str| limit(&limits, "*disk", k, r);
    let id = s(&m["id"]).to_owned();

    for x in arr(&g("mounts")["mounts"]) {
        let p = s(&x["path"]);
        match s(&x["state"]) {
            "frozen" => e.add(&format!("mount:{p}"), HIGH, 30, format!("montage figé : {p}"), format!("frozen mount: {p}"), String::new()),
            "absent" | "error" => {
                e.add(&format!("mount:{p}"), HIGH, 30, format!("montage absent ou en erreur : {p}"), format!("missing or failing mount: {p}"), String::new())
            }
            "slow" => e.add(&format!("mount:{p}"), MEDIUM, 120, format!("montage lent : {p}"), format!("slow mount: {p}"), format!("{} ms", x["ms"])),
            _ => {}
        }
    }
    for x in arr(&g("mounts")["reach"]).filter(|x| x["open"] != x["got"]) {
        let (to, what) = (s(&x["to"]), s(&x["name"]).to_owned());
        if x["open"] == false {
            let (fr, en) = (format!("connexion interdite qui passe : {to}"), format!("forbidden connection gets through: {to}"));
            e.add(&format!("reach:{to}"), CRITICAL, 0, fr, en, what);
        } else {
            e.add(&format!("reach:{to}"), MEDIUM, 120, format!("connexion bloquée : {to}"), format!("connection blocked: {to}"), what);
        }
    }
    let health = g("health");
    if let Some(x) = health["audit"]["size"].as_i64().filter(|x| *x >= health["config"]["audit_max_mb"].as_i64().unwrap_or(i64::MAX >> 20) << 20) {
        let why = e.app.tr(
            "Rien n'est effacé. Relève la limite ou archive les vieux mois sur la machine.",
            "Nothing is deleted. Raise the limit or archive old months on the machine.",
        );
        e.add("audit-size", MEDIUM, 0, "journal d'audit volumineux".into(), "audit log is large".into(), format!("{} Mo. {why}", x >> 20));
    }
    if crate::releases::withdrawn(e.app).iter().any(|v| health["version"] == json!(v)) {
        recalled(e);
    }
    if health["protocols"].as_array().is_some_and(|p| !p.contains(&json!(infra_proto::PROTOCOL_VERSION))) {
        e.add(
            "protocol",
            HIGH,
            0,
            "version de l'agent incompatible avec ce dashboard".into(),
            "agent version incompatible with this dashboard".into(),
            s(&health["version"]).into(),
        );
    }
    let sys = g("system");
    let mut full = |e: &mut Eval, name: &str, used: &Value, size: &Value| {
        let (Some(u), Some(t)) = (used.as_f64(), size.as_f64()) else { return };
        let p = if t > 0.0 { u * 100.0 / t } else { 0.0 };
        if p > limit(name) {
            e.add(
                &format!("disk:{name}"),
                MEDIUM,
                0,
                format!("disque {name} plein à plus de {:.0} %", limit(name)),
                format!("disk {name} above {:.0}%", limit(name)),
                format!("{p:.1} %"),
            );
        }
    };
    // Le disque d'un Proxmox est déjà surveillé par sa clé, avec son propre seuil.
    for k in arr(&sys["disks"]).filter(|_| m["mode"] != "proxmox") {
        full(e, s(&k["mount"]), &k["used"], &k["size"]);
    }
    if sys["clock"] == "unsynced" {
        e.add(
            "clock",
            MEDIUM,
            300,
            "horloge non synchronisée".into(),
            "clock not synchronized".into(),
            e.app.tr("Les actions signées sont refusées.", "Signed actions are refused."),
        );
    }
    // Certains systèmes n'ont pas timedatectl : on compare aussi les heures.
    if let Some(t) = sys["time"].as_i64() {
        let src = e.app.source(&e.source);
        if (t - src.last_ok).abs() > 30 {
            e.add("drift", MEDIUM, 60, "heure décalée".into(), "clock drift".into(), format!("{} s", t - src.last_ok));
        }
    }
    let st = g("stacks");
    if !st["docker_error"].is_null() {
        e.add("docker", HIGH, 120, "Docker ne répond pas".into(), "Docker is not responding".into(), s(&st["docker_error"]).into());
    }
    let all = arr(&st["stacks"]).flat_map(|x| arr(&x["containers"])).chain(arr(&st["other"]));
    for c in all {
        let n = s(&c["name"]);
        if c["health"] == "unhealthy" {
            e.add(&format!("health:{n}"), HIGH, 60, format!("{n} en mauvaise santé"), format!("{n} is unhealthy"), String::new());
        }
        let h = mem.restarts.entry(format!("{id}/{n}")).or_default();
        let count = c["restarts"].as_i64().unwrap_or(0);
        // Un conteneur recréé repart de zéro.
        if h.back().is_some_and(|b| b.1 > count) {
            h.clear();
        }
        h.push_back((now(), count));
        while h.front().is_some_and(|f| now() - f.0 > 600) {
            h.pop_front();
        }
        let delta = count - h.front().map_or(count, |f| f.1);
        if delta > 3 {
            e.add(&format!("loop:{n}"), HIGH, 0, format!("{n} redémarre en boucle"), format!("{n} is restarting in a loop"), format!("{delta} / 10 min"));
        }
    }
    if m["mode"] == "unraid" {
        unraid(e, &g("array"), &g("disks"), infra_proto::state::limit(&limits, "*temp", "", r) as i64, &mut full);
        parity(e, &g("parity"));
    }
}

/// Sans attendre la fin : une parité qui trouve des erreurs dit déjà qu'un
/// disque, un câble ou un arrêt brutal est à regarder.
fn parity(e: &mut Eval, p: &Value) {
    if let Some(n) = p["errors"].as_i64().filter(|n| *n > 0 && p["running"] == true) {
        e.add("parity-errors", HIGH, 0, "la parité trouve des erreurs".into(), "parity is finding errors".into(), n.to_string());
    }
}

fn unraid(e: &mut Eval, a: &Value, disks: &Value, hot: i64, full: &mut impl FnMut(&mut Eval, &str, &Value, &Value)) {
    if a["started"] == false {
        e.add("array", CRITICAL, 60, "array arrêté".into(), "array stopped".into(), s(&a["state"]).into());
    }
    if a["disabled"].as_i64().unwrap_or(0) + a["missing"].as_i64().unwrap_or(0) + a["invalid"].as_i64().unwrap_or(0) > 0 {
        e.add("array-disks", CRITICAL, 0, "disque désactivé ou manquant".into(), "disabled or missing disk".into(), String::new());
    }
    for d in arr(&disks["disks"]) {
        let n = s(&d["name"]);
        if !matches!(s(&d["status"]), "DISK_OK" | "" | "DISK_NEW") {
            e.add(&format!("status:{n}"), CRITICAL, 0, format!("{n} : état {}", s(&d["status"])), format!("{n}: state {}", s(&d["status"])), String::new());
        }
        if let Some(x) = d["errors"].as_i64().filter(|x| *x > 0) {
            e.add(&format!("errors:{n}"), CRITICAL, 0, format!("erreurs de lecture sur {n}"), format!("read errors on {n}"), x.to_string());
        }
        if let Some(t) = d["temp"].as_i64().filter(|t| *t > hot) {
            e.add(&format!("temp:{n}"), MEDIUM, 300, format!("{n} trop chaud"), format!("{n} is too hot"), format!("{t} °C"));
        }
        full(e, n, &d["used"], &d["size"]);
        for (i, v) in d["smart"]["attrs"].as_object().into_iter().flatten().filter(|(i, _)| *i != "199") {
            if let Some(v) = v.as_i64().filter(|v| *v > 0) {
                // La valeur fait partie de la clé : une hausse rouvre l'alerte.
                e.add(&format!("smart:{n}:{i}:{v}"), HIGH, 0, format!("SMART {i} sur {n}"), format!("SMART {i} on {n}"), v.to_string());
            }
        }
        if d["smart"]["passed"] == false {
            e.add(&format!("smart:{n}:fail"), CRITICAL, 0, format!("{n} : test SMART en échec"), format!("{n}: SMART self-assessment failed"), String::new());
        }
        // 199 (câble) : seule une **hausse** compte.
        if let Some(v) = d["smart"]["attrs"]["199"].as_i64() {
            let k = format!("smart199:{}:{n}", e.source);
            match e.app.db.setting(&k).and_then(|v| v.as_i64()) {
                Some(old) if v > old => {
                    let _ = e.app.db.set(&k, &json!(v));
                    let t =
                        format!("{} : {}", e.name, e.app.tr(format!("erreurs de câble (199) en hausse sur {n}"), format!("cable errors (199) rising on {n}")));
                    event(e.app, &e.source, HIGH, &t, &format!("{old} → {v}"), &e.link);
                }
                Some(_) => {}
                None => {
                    let _ = e.app.db.set(&k, &json!(v));
                }
            }
        }
    }
    for z in arr(&disks["unassigned"]) {
        if z["smart"]["passed"] == false {
            let n = s(&z["name"]);
            e.add(&format!("smart:{n}:fail"), CRITICAL, 0, format!("{n} : test SMART en échec"), format!("{n}: SMART self-assessment failed"), String::new());
        }
    }
    // Les pools ZFS ont leurs propres lignes, plus bas.
    for z in arr(&disks["pools"]).filter(|z| z["fs"] == "btrfs") {
        let (n, k) = (s(&z["name"]), z["errors"].as_i64().unwrap_or(0));
        if z["health"] == "DEGRADED" {
            e.add(&format!("pool:{n}"), CRITICAL, 0, format!("pool {n} : un disque manque"), format!("pool {n}: a disk is missing"), String::new());
        } else if k > 0 {
            e.add(&format!("pool:{n}:{k}"), HIGH, 0, format!("erreurs sur le pool {n}"), format!("errors on pool {n}"), k.to_string());
        }
    }
    for z in arr(&disks["zpools"]) {
        if s(&z["health"]) != "ONLINE" {
            e.add(
                &format!("zpool:{}", s(&z["name"])),
                CRITICAL,
                0,
                format!("pool ZFS {} : {}", s(&z["name"]), s(&z["health"])),
                format!("ZFS pool {}: {}", s(&z["name"]), s(&z["health"])),
                String::new(),
            );
        }
        full(e, s(&z["name"]), &z["used"], &z["size"]);
    }
}

/// Arrêts voulus, d'ici ou depuis Proxmox : gardés tant que la VM reste arrêtée.
pub fn on_purpose(app: &App, at: &str, yes: bool) -> rusqlite::Result<bool> {
    let mut l = app.db.setting("stopped").unwrap_or(json!({}));
    let was = l[at] == true;
    if was != yes {
        if yes {
            l[at] = json!(true);
        } else if let Some(o) = l.as_object_mut() {
            o.remove(at);
        }
        app.db.set("stopped", &l)?;
    }
    Ok(was)
}

const STOPS: [&str; 4] = ["qmshutdown", "qmstop", "vzshutdown", "vzstop"];

/// Quelqu'un l'a-t-il arrêtée, au lieu d'une panne ? Sa dernière tâche le dit.
fn stopped_by_hand(tasks: &Value, vmid: &Value) -> bool {
    let id = vmid.to_string();
    let last = arr(tasks).filter(|t| t["id"] == id.as_str() && t["status"] == "OK").max_by_key(|t| t["start"].as_i64());
    last.is_some_and(|t| STOPS.contains(&s(&t["type"])))
}

fn instance(e: &mut Eval, row: &Value, d: &Map<String, Value>, r: &Value) {
    let g = |k: &str| d.get(k).cloned().unwrap_or_default();
    let cfg: Value = serde_json::from_str(s(&row["config"])).unwrap_or_default();
    if row["type"] == "proxmox" {
        for n in arr(&g("nodes")) {
            if n["status"] != "online" {
                let x = s(&n["node"]);
                e.add(&format!("node:{x}"), CRITICAL, 60, format!("nœud {x} hors ligne"), format!("node {x} offline"), String::new());
            }
        }
        for v in arr(&g("guests")) {
            let at = format!("{}/{}", row["id"], v["vmid"]);
            let off = v["status"] == "stopped";
            let meant = off && stopped_by_hand(&g("tasks"), &v["vmid"]);
            let known =
                if off && !meant { e.app.db.setting("stopped").is_some_and(|l| l[&at] == true) } else { on_purpose(e.app, &at, meant).is_ok() && meant };
            if v["onboot"] == true && v["status"] != "running" && !known {
                let x = format!("{} ({})", s(&v["name"]), v["vmid"]);
                e.add(&format!("vm:{}", v["vmid"]), CRITICAL, 60, format!("VM {x} arrêtée"), format!("VM {x} stopped"), String::new());
            }
        }
        for v in arr(&g("storages")) {
            let x = format!("{}@{}", s(&v["storage"]), s(&v["node"]));
            let most = limit(&cfg["limits"], "*storage", &x, r);
            if let (Some(u), Some(m)) = (v["disk"].as_f64(), v["maxdisk"].as_f64())
                && m > 0.0
                && u * 100.0 / m > most
            {
                e.add(
                    &format!("storage:{x}"),
                    MEDIUM,
                    0,
                    format!("stockage {x} plein à plus de {:.0} %", most),
                    format!("storage {x} above {:.0}%", most),
                    format!("{:.1} %", u * 100.0 / m),
                );
            }
        }
        return;
    }
    if row["type"] == "truenas" {
        return truenas(e, &cfg["limits"], &g, r);
    }
    let watch: Vec<&str> = arr(&cfg["watch"]).filter_map(Value::as_str).collect();
    let gws = g("gateways");
    let watched: Vec<&Value> = arr(&gws).filter(|x| watch.is_empty() || watch.contains(&s(&x["name"]))).collect();
    for x in &watched {
        if x["up"] == false {
            let n = s(&x["name"]);
            e.add(&format!("gw:{n}"), CRITICAL, DOWN, format!("passerelle {n} tombée"), format!("gateway {n} down"), s(&x["label"]).into());
        }
    }
    if watched.len() > 1 && watched.iter().all(|x| x["up"] == false) {
        e.add("gw-all", CRITICAL, 60, "aucune passerelle surveillée ne fonctionne".into(), "no watched gateway is up".into(), String::new());
    }
}

fn truenas(e: &mut Eval, limits: &Value, g: &impl Fn(&str) -> Value, r: &Value) {
    for p in arr(&g("pools")) {
        let (n, st) = (s(&p["name"]), s(&p["status"]));
        let why = || s(&p["detail"]).to_owned();
        if st != "ONLINE" {
            e.add(&format!("pool:{n}"), CRITICAL, 0, format!("pool {n} : état {st}"), format!("pool {n}: state {st}"), why());
        } else if p["healthy"] == false || p["warning"] == true {
            e.add(&format!("pool:{n}"), HIGH, 0, format!("pool {n} à regarder"), format!("pool {n} needs a look"), why());
        }
        let most = limit(limits, "*storage", n, r);
        if let (Some(u), Some(m)) = (p["used"].as_f64(), p["size"].as_f64())
            && m > 0.0
            && u * 100.0 / m > most
        {
            let (fr, en) = (format!("pool {n} plein à plus de {most:.0} %"), format!("pool {n} above {most:.0}%"));
            e.add(&format!("storage:{n}"), MEDIUM, 0, fr, en, format!("{:.1} %", u * 100.0 / m));
        }
    }
    for d in arr(&g("disks")) {
        let n = s(&d["name"]);
        if let Some(t) = d["temp"].as_f64().filter(|t| *t > limit(limits, "*temp", "", r)) {
            e.add(&format!("temp:{n}"), MEDIUM, 300, format!("{n} trop chaud"), format!("{n} is too hot"), format!("{t:.0} °C"));
        }
    }
    for a in arr(&g("apps")).filter(|a| a["state"] == "CRASHED") {
        let n = s(&a["name"]);
        e.add(&format!("app:{n}"), HIGH, 60, format!("application {n} plantée"), format!("app {n} crashed"), String::new());
    }
    // Ses propres alertes. L'état et le remplissage des pools sont déjà dits plus haut.
    for a in arr(&g("alerts")).filter(|a| !["VolumeStatus", "ZpoolCapacity"].iter().any(|k| s(&a["kind"]).starts_with(k))) {
        let sev = match a["rank"].as_i64() {
            Some(..=2) | None => MEDIUM,
            Some(3) => HIGH,
            _ => CRITICAL,
        };
        let text = s(&a["text"]);
        e.add(&format!("own:{}", s(&a["id"])), sev, 0, text.into(), text.into(), String::new());
    }
}

/// Demandé et signé ici, il y a peu : pas de nouvelle à annoncer.
fn asked_here(app: &App, i: i64, vmid: &str) -> bool {
    app.moves.lock().unwrap_or_else(|e| e.into_inner()).get(&format!("vm:{i}/{vmid}")).is_some_and(|m| m.op != "start" && now() - m.at < 600)
}

/// Changements visibles seulement en comparant avec la collecte précédente.
pub fn instance_events(app: &App, i: &Instance, new: &Map<String, Value>) {
    let old = app.source(&i.key()).data;
    if old.is_empty() {
        return;
    }
    let list = |m: &Map<String, Value>, k: &str| m.get(k).and_then(Value::as_array).cloned().unwrap_or_default();
    let ev = |sev, fr: String, en: String, body: String| event(app, &i.key(), sev, &format!("{} : {}", i.name, app.tr(fr, en)), &body, "/integrations");
    for n in list(new, "nodes") {
        let prev = list(&old, "nodes").into_iter().find(|o| o["node"] == n["node"]);
        if let (Some(a), Some(b)) = (prev.and_then(|p| p["uptime"].as_i64()), n["uptime"].as_i64())
            && b < a
            && b > 0
        {
            ev(CRITICAL, format!("l'hôte {} a redémarré", s(&n["node"])), format!("host {} rebooted", s(&n["node"])), format!("uptime {b} s"));
        }
    }
    if i.kind == "truenas" {
        let up = |m: &Map<String, Value>| m.get("system").and_then(|s| s["uptime"].as_i64());
        if let (Some(a), Some(b)) = (up(&old), up(new))
            && b < a
        {
            ev(HIGH, "a redémarré".into(), "rebooted".into(), format!("uptime {b} s"));
        }
    }
    let seen: HashSet<String> = list(&old, "tasks").iter().map(|t| s(&t["upid"]).to_owned()).collect();
    for t in list(new, "tasks") {
        if !seen.is_empty()
            && !seen.contains(s(&t["upid"]))
            && !asked_here(app, i.id, s(&t["id"]))
            && matches!(s(&t["type"]), "qmshutdown" | "qmstop" | "qmreboot" | "vzshutdown" | "vzstop" | "stopall" | "qmdestroy")
        {
            ev(HIGH, format!("tâche {} sur {}", s(&t["type"]), s(&t["id"])), format!("task {} on {}", s(&t["type"]), s(&t["id"])), s(&t["user"]).into());
        }
    }
    for p in list(new, "wireguard") {
        let was = list(&old, "wireguard").into_iter().find(|o| o["name"] == p["name"] && o["if"] == p["if"]);
        if p["status"] == "online" && was.is_some_and(|w| w["status"] != "online") {
            ev(INFO, format!("VPN : {} s'est connecté", s(&p["name"])), format!("VPN: {} connected", s(&p["name"])), String::new());
        }
    }
}

/// Parité : l'évènement est le passage « en cours » → « terminée ».
pub fn parity_event(app: &App, m: &Value, new: &Map<String, Value>) {
    let key = format!("agent:{}", s(&m["id"]));
    let was = app.source(&key).data.get("parity").cloned().unwrap_or_default();
    let Some(p) = new.get("parity") else { return };
    if was["running"] == true && p["running"] == false {
        let (err, exit) = (p["errors"].as_i64().unwrap_or(0), p["last_exit"].as_i64().unwrap_or(0));
        let mins = (p["last_end"].as_i64().unwrap_or(0) - p["last_start"].as_i64().unwrap_or(0)).max(0) / 60;
        let name = s(&m["name"]);
        let t = if exit == 0 {
            app.tr(format!("{name} : parité terminée, {err} erreur(s)"), format!("{name}: parity finished, {err} error(s)"))
        } else {
            app.tr(format!("{name} : parité interrompue"), format!("{name}: parity interrupted"))
        };
        event(
            app,
            &key,
            if err > 0 || exit != 0 { HIGH } else { INFO },
            &t,
            &format!("{} h {:02}", mins / 60, mins % 60),
            &format!("/machines/{}", s(&m["id"])),
        );
    }
}

/// Conditions du moment, sources muettes, et machines arrêtées.
fn conditions(app: &App, mem: &mut Memory) -> rusqlite::Result<(Vec<Cond>, HashSet<String>, HashSet<String>)> {
    let r = app.db.setting("rules").unwrap_or_default();
    let mut out = Vec::new();
    // Sources muettes : leurs alertes ne doivent pas se « résoudre » pour rien.
    let mut silent = HashSet::new();
    let mut each = |key: String, name: &str, link: String, sev: i64, f: &mut dyn FnMut(&mut Eval, &Source)| {
        let src = app.source(&key);
        let mut e = Eval { app, out: vec![], source: key.clone(), name: name.into(), link };
        if src.ok {
            f(&mut e, &src);
        } else {
            silent.insert(key);
            e.unreachable(&src, sev);
        }
        out.append(&mut e.out);
    };
    let (board, servers) = app.board()?;
    let mut known = app.db.setting("vm_known").unwrap_or(json!({}));
    let before = known.clone();
    let (mut stopped, mut changing) = (HashSet::new(), HashSet::new());
    for m in app.db.all("SELECT * FROM machines WHERE state='active'", [])? {
        let Some(b) = arr(&board).find(|b| b["id"] == m["id"]) else { continue };
        if b["at"].is_string() && b["live"]["ok"] == true {
            known[s(&m["id"])] = b["at"].clone();
        }
        // Arrêtée, ou en train de changer : son silence est normal.
        if ["off", "starting", "stopping", "restarting", "wall"].contains(&s(&b["power"])) {
            if b["power"] == "off" { &mut stopped } else { &mut changing }.insert(format!("agent:{}", s(&m["id"])));
            continue;
        }
        each(format!("agent:{}", s(&m["id"])), s(&m["name"]), format!("/machines/{}", s(&m["id"])), CRITICAL, &mut |e, src| {
            agent(e, &m, &src.data, &r, mem);
            if m["cert_not_after"].as_i64().is_some_and(|t| t - now() < 25 * 86400) {
                e.add("cert", MEDIUM, 0, "certificat bientôt expiré".into(), "certificate expiring soon".into(), String::new());
            }
        });
    }
    let rows = app.db.all(
        "SELECT i.*, g.name AS group_name, g.type AS group_type FROM integration_instances i LEFT JOIN groups g ON g.id=i.group_id WHERE i.active=1",
        [],
    )?;
    for i in &rows {
        // Un pare-feu dont la VM est arrêtée : la VM le dit déjà.
        if let Some(b) = arr(&servers).find(|b| b["id"] == i["id"]) {
            if b["at"].is_string() && b["live"]["ok"] == true {
                known[format!("i:{}", i["id"])] = b["at"].clone();
            }
            if ["off", "starting", "stopping", "restarting", "wall"].contains(&s(&b["power"])) {
                if b["power"] == "off" { &mut stopped } else { &mut changing }.insert(format!("{}:{}", s(&i["type"]), i["id"]));
                continue;
            }
        }
        each(format!("{}:{}", s(&i["type"]), i["id"]), s(&i["name"]), "/integrations".into(), CRITICAL, &mut |e, src| instance(e, i, &src.data, &r));
    }
    if crate::releases::withdrawn(app).iter().any(|v| v == env!("CARGO_PKG_VERSION")) {
        let mut e = Eval { app, out: Vec::new(), source: "dashboard".into(), name: "Dashboard".into(), link: "/versions".into() };
        recalled(&mut e);
        out.append(&mut e.out);
    }
    // Paire haute disponibilité : l'alerte porte sur le groupe.
    let ha: HashSet<&str> = rows.iter().filter(|i| i["group_type"] == "ha").map(|i| s(&i["group_name"])).collect();
    for g in ha {
        let members: Vec<Source> =
            rows.iter().filter(|i| i["group_name"] == g && i["type"] == "opnsense").map(|i| app.source(&format!("opnsense:{}", i["id"]))).collect();
        let master = members.iter().filter(|m| m.ok).any(|m| m.data.get("carp").is_some_and(|c| arr(c).any(|v| v["status"] == "MASTER")));
        if members.len() > 1 && !master {
            out.push(Cond {
                key: format!("ha:{g}"),
                source: format!("ha:{g}"),
                severity: CRITICAL,
                title: format!("{g} : {}", app.tr("aucun pare-feu maître", "no master firewall")),
                body: String::new(),
                link: "/integrations".into(),
                hold: 60,
            });
        }
    }
    let wall = arr(&servers).any(|i| i["type"] == "opnsense" && ["starting", "stopping", "restarting"].contains(&s(&i["power"])));
    for p in app.db.all("SELECT * FROM probes WHERE active=1", [])? {
        let src = app.source(&format!("probe:{}", p["id"]));
        // Le pare-feu redémarre : on attend son retour pour juger.
        if wall && src.down_since.is_some() {
            silent.insert(format!("probe:{}", p["id"]));
        } else if src.down_since.is_some() {
            let k = format!("probe:{}", p["id"]);
            out.push(Cond {
                key: format!("{k}:down"),
                source: k,
                severity: HIGH,
                title: format!("{} : {}", s(&p["name"]), app.tr("ne répond pas", "not responding")),
                body: src.error.unwrap_or_default(),
                link: "/probes".into(),
                hold: DOWN,
            });
        }
    }
    if known != before {
        app.db.set("vm_known", &known)?;
    }
    silent.extend(changing);
    Ok((out, silent, stopped))
}

/// Le lien avec sa VM a changé : oublie celle qui avait été reconnue.
pub fn unlink(app: &App, machine: &str) -> rusqlite::Result<()> {
    let _turn = app.watch.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(Value::Object(mut l)) = app.db.setting("vm_known")
        && l.remove(machine).is_some()
    {
        app.db.set("vm_known", &Value::Object(l))?;
    }
    Ok(())
}

/// Un tour : ouvre, résout et met en file les envois.
pub fn tick(app: &App) -> rusqlite::Result<()> {
    let mut mem = app.watch.lock().unwrap_or_else(|e| e.into_inner());
    let (conds, silent, stopped) = conditions(app, &mut mem)?;
    let n = now();
    let open = app.db.all("SELECT * FROM alerts WHERE resolved IS NULL", [])?;
    let keys: HashSet<&str> = conds.iter().map(|c| c.key.as_str()).collect();
    mem.first.retain(|k, _| keys.contains(k.as_str()));
    let mut changed = false;
    for c in &conds {
        let since = *mem.first.entry(c.key.clone()).or_insert(n);
        if let Some(o) = open.iter().find(|o| o["key"] == c.key.as_str()) {
            if o["title"] != c.title.as_str() || o["body"] != c.body.as_str() {
                app.db.run("UPDATE alerts SET title=?2, body=?3, severity=?4 WHERE id=?1", (o["id"].as_i64(), &c.title, &c.body, c.severity))?;
            }
        } else if n - since >= c.hold {
            app.db.insert(
                "INSERT INTO alerts(key,source,severity,title,body,link,event,opened) VALUES(?1,?2,?3,?4,?5,?6,0,?7)",
                (&c.key, &c.source, c.severity, &c.title, &c.body, &c.link, n),
            )?;
            changed = true;
        }
    }
    for o in &open {
        if keys.contains(s(&o["key"])) || (silent.contains(s(&o["source"])) && !s(&o["key"]).ends_with(":down")) {
            continue;
        }
        app.db.run("UPDATE alerts SET resolved=?2 WHERE id=?1", (o["id"].as_i64(), n))?;
        // « Résolu » serait faux : la machine est seulement arrêtée.
        if !o["sent"].is_null() && (!stopped.contains(s(&o["source"])) || s(&o["key"]).ends_with(":down")) {
            queue(
                app,
                o["severity"].as_i64().unwrap_or(0),
                &json!({"severity": INFO, "title": format!("✓ {}", s(&o["title"])), "body": app.tr("Résolu", "Resolved"), "link": o["link"]}),
            )?;
        }
        changed = true;
    }
    drop(mem);
    send_due(app, n)?;
    if changed {
        let _ = app.events.send("alerts");
    }
    Ok(())
}

/// Heure locale de l'utilisateur (décalage donné par son navigateur).
fn local_minutes(app: &App, n: i64) -> i64 {
    let off = app.db.setting("utc_offset").and_then(|v| v.as_i64()).unwrap_or(0);
    (n / 60 + off).rem_euclid(1440)
}

fn quiet(app: &App, n: i64) -> bool {
    let q = app.db.setting("quiet").unwrap_or_default();
    let (Some(a), Some(b)) = (q["from"].as_i64(), q["to"].as_i64()) else { return false };
    let m = local_minutes(app, n);
    if a <= b { (a..b).contains(&m) } else { m >= a || m < b }
}

fn send_due(app: &App, n: i64) -> rusqlite::Result<()> {
    let q = quiet(app, n);
    let due = app.db.all("SELECT * FROM alerts WHERE (event=1 AND sent IS NULL) OR (event=0 AND resolved IS NULL AND acked IS NULL AND (sent IS NULL OR sent<=?1)) ORDER BY id LIMIT 100", [n - REPEAT])?;
    for a in due {
        let sev = a["severity"].as_i64().unwrap_or(0);
        // Heures calmes : le reste attend, il n'est pas perdu.
        if q && sev < CRITICAL {
            continue;
        }
        app.db.run("UPDATE alerts SET sent=?2 WHERE id=?1", (a["id"].as_i64(), n))?;
        queue(app, sev, &json!({"severity": sev, "title": a["title"], "body": a["body"], "link": a["link"]}))?;
    }
    Ok(())
}

fn queue(app: &App, severity: i64, msg: &Value) -> rusqlite::Result<()> {
    for c in app.db.all("SELECT id FROM channels WHERE active=1 AND min_severity<=?1", [severity])? {
        app.db.insert("INSERT INTO outbox(channel_id,message,next_at) VALUES(?1,?2,?3)", (c["id"].as_i64(), msg.to_string(), now()))?;
    }
    Ok(())
}

/// Vide la file d'envoi ; 5 essais avec un délai croissant.
pub async fn deliver(app: &Shared) -> rusqlite::Result<()> {
    for o in app.db.all(
        "SELECT o.id AS oid, o.message, o.tries, c.* FROM outbox o JOIN channels c ON c.id=o.channel_id WHERE o.next_at<=?1 ORDER BY o.id LIMIT 20",
        [now()],
    )? {
        let msg: Value = serde_json::from_str(s(&o["message"])).unwrap_or_default();
        let (oid, tries) = (o["oid"].as_i64(), o["tries"].as_i64().unwrap_or(0));
        let r = crate::notify::send(app, &o, &msg).await.map_err(|e| e.to_string());
        app.db.run("UPDATE channels SET last_error=?2 WHERE id=?1", (o["id"].as_i64(), r.as_ref().err()))?;
        match r {
            Err(e) if tries < 4 => {
                warn!("notification non envoyée", "channel": o["name"], "error": e);
                app.db.run("UPDATE outbox SET tries=tries+1, next_at=?2 WHERE id=?1", (oid, now() + 30 * (1 << (2 * tries))))?;
            }
            _ => {
                app.db.run("DELETE FROM outbox WHERE id=?1", [oid])?;
            }
        }
    }
    Ok(())
}

/// Résumé quotidien : mises à jour d'images, apt, OPNsense, actions signées.
pub fn daily(app: &App) -> rusqlite::Result<()> {
    let n = now();
    let hour = app.db.setting("daily_hour").and_then(|v| v.as_i64()).unwrap_or(7);
    let last = app.db.setting("daily_last").and_then(|v| v.as_i64()).unwrap_or(0);
    if local_minutes(app, n) / 60 != hour || n - last < 12 * 3600 {
        return Ok(());
    }
    app.db.set("daily_last", &json!(n))?;
    let mut lines = Vec::new();
    let up = crate::registry::report(app);
    let imgs: Vec<&str> = up.iter().filter(|u| u["status"] == "update").map(|u| s(&u["image"])).collect();
    if !imgs.is_empty() {
        lines.push(format!("{} : {}", app.tr("Images", "Images"), imgs.join(", ")));
    }
    for m in app.db.all("SELECT id,name FROM machines WHERE state='active'", [])? {
        let sys = app.source(&format!("agent:{}", s(&m["id"]))).data.get("system").cloned().unwrap_or_default();
        if let Some(c) = sys["apt"]["count"].as_i64().filter(|c| *c > 0) {
            lines.push(format!("{} : {c} {} ({} {})", s(&m["name"]), app.tr("paquets", "packages"), sys["apt"]["security"], app.tr("sécurité", "security")));
        }
    }
    for i in app.db.all("SELECT id,name FROM integration_instances WHERE type='opnsense' AND active=1", [])? {
        let f = app.source(&format!("opnsense:{}", i["id"])).data.get("firmware").cloned().unwrap_or_default();
        if f["updates"].as_i64().unwrap_or(0) > 0 {
            lines.push(format!("{} : {}", s(&i["name"]), app.tr("mise à jour disponible", "update available")));
        }
    }
    for i in app.db.all("SELECT id,name FROM integration_instances WHERE type='truenas' AND active=1", [])? {
        let d = app.source(&format!("truenas:{}", i["id"])).data;
        if let Some(v) = d.get("update").and_then(Value::as_str) {
            lines.push(format!("{} : TrueNAS {v}", s(&i["name"])));
        }
        let n = d.get("apps").map_or(0, |a| arr(a).filter(|a| a["update"] == true).count());
        if n > 0 {
            lines.push(format!("{} : {n} {}", s(&i["name"]), app.tr("application(s) à mettre à jour", "app(s) to update")));
        }
    }
    let signed = app.audit.tail(500).iter().filter(|e| e["action"] == "relay" && e["ts"].as_i64().unwrap_or(0) > n - 86400).count();
    if signed > 0 {
        lines.push(app.tr(format!("{signed} action(s) signée(s) en 24 h"), format!("{signed} signed action(s) in 24 h")));
    }
    if !lines.is_empty() {
        event(app, "daily", INFO, &app.tr("Résumé du jour", "Daily summary"), &lines.join("\n"), "/updates");
    }
    Ok(())
}
