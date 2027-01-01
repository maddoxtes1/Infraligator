// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Les morceaux tout faits de l'accueil (machines, docker, disques, graphique
//! commun…), avec leurs affichages, et ce qu'ouvre un clic.
use crate::core::{App, now, text_of};
use crate::docker::{self, state_word};
use crate::js;
use crate::pages::elsewhere;
use crate::text::{action_name, bytes, lang, power_word, t};
use crate::widgets::when;
use infra_proto::layout::{Click, Kind, Part};
use infra_proto::state::{limit, main_disk};
use leptos::prelude::*;
use serde_json::Value;

pub fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

pub fn kind_name(k: Kind) -> (&'static str, &'static str) {
    match k {
        Kind::Machines => ("Machines", t("Tes VM et serveurs, avec processeur, mémoire et disque", "Your VMs and servers, with CPU, memory and disk")),
        Kind::Docker => ("Docker", t("L'état et les stats de tes conteneurs", "The state and stats of your containers")),
        Kind::Disks => (t("Disques", "Disks"), t("La place utilisée sur chaque disque", "Space used on each disk")),
        Kind::Chart => (t("Graph", "Chart"), t("Tes machines dans un seul graphique", "Your machines in a single chart")),
        Kind::Alerts => (t("Alertes", "Alerts"), t("Ce qui demande ton attention", "What needs your attention")),
        Kind::Updates => (t("Mises à jour", "Updates"), t("Les images et les paquets à mettre à jour", "Images and packages to update")),
        Kind::Network => ("Internet", t("Les passerelles, le délai et le VPN", "Gateways, delay and VPN")),
        Kind::Sites => (t("Sites", "Sites"), t("Les sites que tu surveilles", "The sites you watch")),
        Kind::Unraid => ("Unraid", t("Le stockage, le cache et la parité", "Storage, cache and parity")),
        Kind::Apps => (t("Applis", "Apps"), t("Des raccourcis vers les sites de tes conteneurs", "Shortcuts to your containers' sites")),
        Kind::Log => (t("Journal", "Log"), t("Les dernières choses faites", "The latest things done")),
        Kind::Clock => (t("Horloge", "Clock"), t("L'heure et la date", "Time and date")),
        Kind::Note => ("Note", t("Un texte à toi, un rappel", "Your own text, a reminder")),
    }
}

pub fn stat_names(k: Kind) -> Vec<&'static str> {
    match k {
        Kind::Machines | Kind::Chart => vec![t("Processeur", "CPU"), t("Mémoire", "Memory"), t("Disque", "Disk")],
        Kind::Docker => vec![t("Processeur", "CPU"), t("Mémoire", "Memory")],
        Kind::Disks | Kind::Unraid => vec![t("Place utilisée", "Space used")],
        _ => vec![],
    }
}

pub fn hours_name(h: u16) -> &'static str {
    match h {
        1 => t("1 heure", "1 hour"),
        3 => t("3 heures", "3 hours"),
        168 => t("7 jours", "7 days"),
        720 => t("30 jours", "30 days"),
        8760 => t("1 an", "1 year"),
        _ => t("24 heures", "24 hours"),
    }
}

// --- ce que montre un morceau ----------------------------------------------------

/// Où mène un clic.
#[derive(Clone, PartialEq)]
pub enum Go {
    Page(String),
    Container(String, String),
}

#[derive(Clone)]
pub struct Stat {
    pct: Option<f64>,
    detail: String,
    series: String,
    /// À partir de là, la barre passe en rouge.
    over: f64,
}

#[derive(Clone)]
pub struct Item {
    pub key: String,
    pub name: String,
    note: String,
    bad: bool,
    /// En marche : ses chiffres sont ceux de maintenant.
    on: bool,
    stats: Vec<Stat>,
    go: Go,
}

fn stat(u: Option<f64>, max: Option<f64>, series: String, over: f64) -> Stat {
    let both = u.zip(max.filter(|m| *m > 0.0));
    Stat {
        pct: both.map(|(u, m)| (u * 100.0 / m).clamp(0.0, 100.0)),
        detail: both.map(|(u, m)| format!("{} / {}", bytes(u), bytes(m))).unwrap_or_default(),
        series,
        over,
    }
}

fn percent(p: Option<f64>, series: String) -> Stat {
    Stat { pct: p.map(|p| p.clamp(0.0, 100.0)), detail: String::new(), series, over: 101.0 }
}

fn machines(v: &Value) -> Vec<Item> {
    let mut out = Vec::new();
    // Un hôte Proxmox est montré par sa clé, pas une seconde fois par son agent.
    for m in arr(&v["machines"]).filter(|m| m["state"] == "active" && m["mode"] != "proxmox") {
        let id = text_of(&m["id"]);
        let p = m["power"].as_str().unwrap_or("wait");
        let up = p == "on";
        // Arrêtée ou muette : ses derniers chiffres ne sont plus vrais.
        let s = if up { &m["live"]["data"]["system"] } else { &Value::Null };
        let limit = |k: &Value| limit(&m["thresholds"], "*disk", &text_of(&k["mount"]), &Value::Null);
        // Un disque au-dessus de son seuil est toujours celui montré.
        let disk = main_disk(&s["disks"], &m["thresholds"]).map(|k| {
            let d = stat(k["used"].as_f64(), k["size"].as_f64(), format!("agent:{id}:disk:{}", text_of(&k["mount"])), limit(k));
            Stat { detail: d.detail.clone() + &elsewhere(k), ..d }
        });
        let full = disk.as_ref().is_some_and(|d| d.pct.is_some_and(|p| p >= d.over));
        let mem = s["mem_total"].as_f64();
        out.push(Item {
            name: text_of(&m["name"]),
            note: if up && full { t("à regarder", "needs a look") } else { power_word(p) }.to_owned(),
            bad: full || p == "mute",
            on: up,
            stats: vec![
                percent(s["cpu_permille"].as_f64().map(|c| c / 10.0), format!("agent:{id}:cpu")),
                stat(mem.zip(s["mem_available"].as_f64()).map(|(t, a)| t - a), mem, format!("agent:{id}:mem"), 101.0),
                disk.unwrap_or_else(|| percent(None, String::new())),
            ],
            go: Go::Page(format!("/machines/{id}")),
            key: id,
        });
    }
    for i in arr(&v["integrations"]).filter(|i| i["type"] == "proxmox") {
        for n in arr(&i["live"]["data"]["nodes"]) {
            let (node, id) = (text_of(&n["node"]), &i["id"]);
            let up = i["live"]["ok"] == true && n["status"] == "online";
            out.push(Item {
                key: format!("proxmox:{id}:{node}"),
                name: format!("{node} (Proxmox)"),
                note: if up { t("en ligne", "online") } else { t("injoignable", "unreachable") }.to_owned(),
                bad: !up,
                on: up,
                stats: vec![
                    percent(n["cpu"].as_f64().map(|c| c * 100.0), format!("proxmox:{id}:node:{node}:cpu")),
                    stat(n["mem"].as_f64(), n["maxmem"].as_f64(), format!("proxmox:{id}:node:{node}:mem"), 101.0),
                    stat(n["detail"]["rootfs"]["used"].as_f64(), n["detail"]["rootfs"]["total"].as_f64(), String::new(), 90.0),
                ],
                go: Go::Page(format!("/machines/i:{}", i["id"])),
            });
        }
    }
    out
}

fn boxes(v: &Value) -> Vec<Item> {
    docker::all(v)
        .into_iter()
        .map(|c| Item {
            key: format!("{}/{}", c.machine, c.name),
            note: if c.running && !c.bad && c.data["move"].is_null() { c.machine_name.clone() } else { state_word(&c) },
            bad: c.bad,
            on: c.running,
            stats: vec![
                percent(c.data["usage"]["cpu_permille"].as_f64().filter(|_| c.running).map(|p| p / 10.0), format!("agent:{}:box:{}:cpu", c.machine, c.name)),
                stat(
                    c.data["usage"]["mem"].as_f64().filter(|_| c.running),
                    c.data["usage"]["mem_limit"].as_f64(),
                    format!("agent:{}:box:{}:mem", c.machine, c.name),
                    101.0,
                ),
            ],
            go: Go::Container(c.machine, c.name.clone()),
            name: c.name,
        })
        .collect()
}

fn one_disk(key: String, name: String, s: Stat, go: String) -> Item {
    let bad = s.pct.is_some_and(|p| p >= s.over);
    Item { key, name, note: s.pct.map(|p| format!("{p:.0} %")).unwrap_or_default(), bad, on: true, stats: vec![s], go: Go::Page(go) }
}

/// Le seuil d'un stockage de Proxmox, le même que celui de l'alerte.
pub fn store_limit(i: &Value, s: &Value) -> f64 {
    limit(&i["config"]["limits"], "*storage", &format!("{}@{}", text_of(&s["storage"]), text_of(&s["node"])), &Value::Null)
}

fn disks(v: &Value) -> Vec<Item> {
    let mut out = Vec::new();
    // Un hôte Proxmox est montré par sa clé, pas une seconde fois par son agent.
    for m in arr(&v["machines"]).filter(|m| m["state"] == "active" && m["mode"] != "proxmox") {
        let (id, name, d) = (text_of(&m["id"]), text_of(&m["name"]), &m["live"]["data"]);
        let up = m["power"] == "on";
        for k in arr(&d["system"]["disks"]) {
            let mount = text_of(&k["mount"]);
            let s = stat(
                k["used"].as_f64().filter(|_| up),
                k["size"].as_f64(),
                format!("agent:{id}:disk:{mount}"),
                limit(&m["thresholds"], "*disk", &mount, &Value::Null),
            );
            let mut one = one_disk(format!("{id}:{mount}"), if mount == "/" { name.clone() } else { format!("{name} {mount}") }, s, format!("/machines/{id}"));
            if !up {
                one.note = power_word(m["power"].as_str().unwrap_or("wait")).to_owned();
            }
            out.push(one);
        }
        for k in arr(&d["disks"]["disks"]).filter(|k| up && k["used"].is_number()) {
            let n = text_of(&k["name"]);
            out.push(one_disk(
                format!("{id}:unraid:{n}"),
                format!("{name} {n}"),
                stat(k["used"].as_f64(), k["size"].as_f64(), String::new(), limit(&m["thresholds"], "*disk", &n, &Value::Null)),
                format!("/machines/{id}"),
            ));
        }
    }
    for i in arr(&v["integrations"]).filter(|i| i["type"] == "proxmox") {
        for s in arr(&i["live"]["data"]["storages"]) {
            let n = text_of(&s["storage"]);
            let st = stat(s["disk"].as_f64(), s["maxdisk"].as_f64(), String::new(), store_limit(i, s));
            out.push(one_disk(format!("proxmox:{}:{}:{n}", i["id"], text_of(&s["node"])), format!("Proxmox {n}"), st, format!("/machines/i:{}", i["id"])));
        }
    }
    out
}

fn unraid(v: &Value) -> Vec<Item> {
    let mut out = Vec::new();
    for m in arr(&v["machines"]).filter(|m| m["mode"] == "unraid" && m["power"] == "on") {
        let id = text_of(&m["id"]);
        let l = &m["live"]["data"]["disks"]["disks"];
        for (k, n) in [("data", t("Stockage", "Storage")), ("cache", "Cache")] {
            let sum = |f: &str| arr(l).filter(|d| text_of(&d["type"]).eq_ignore_ascii_case(k)).filter_map(|d| d[f].as_f64()).sum::<f64>();
            let total = sum("size");
            if total > 0.0 {
                out.push(one_disk(format!("{id}:{k}"), n.to_owned(), stat(Some(sum("used")), Some(total), String::new(), 95.0), format!("/machines/{id}")));
            }
        }
        let (a, p) = (&m["live"]["data"]["array"], &m["live"]["data"]["parity"]);
        if a.is_object() {
            let on = a["started"] == true;
            let run = p["running"] == true;
            let note = if !on {
                t("arrêté", "stopped").to_owned()
            } else if run {
                format!(
                    "{} {:.0} %{}",
                    t("parité", "parity"),
                    p["permille"].as_f64().unwrap_or(0.0) / 10.0,
                    if p["paused"] == true { t(", en pause", ", paused") } else { "" }
                )
            } else {
                t("démarré", "started").to_owned()
            };
            out.push(Item { key: format!("{id}:array"), name: "Array".into(), note, bad: !on, on, stats: vec![], go: Go::Page(format!("/machines/{id}")) });
            let d = &m["live"]["data"];
            let n = arr(&d["disks"]["disks"]).filter(|k| k["type"] != "Flash").count();
            let bad = crate::unraid::problems(d).len();
            let note = if bad > 0 { format!("{bad} {}", t("à regarder", "to look at")) } else { format!("{n}, {}", t("tout va bien", "all good")) };
            out.push(Item {
                key: format!("{id}:health"),
                name: t("Disques", "Disks").into(),
                note,
                bad: bad > 0,
                on: true,
                stats: vec![],
                go: Go::Page(format!("/machines/{id}")),
            });
        }
    }
    out
}

fn row(name: String, note: String, bad: bool, go: &str) -> Item {
    Item { key: name.clone(), name, note, on: !bad, bad, stats: vec![], go: Go::Page(go.into()) }
}

fn network(v: &Value) -> Vec<Item> {
    let mut out = Vec::new();
    for i in arr(&v["integrations"]).filter(|i| i["type"] == "opnsense" && i["active"] != 0) {
        let (up, d) = (i["live"]["ok"] == true, &i["live"]["data"]);
        let p = i["power"].as_str().unwrap_or("wait");
        let wall = format!("/machines/i:{}", i["id"]);
        let note = if up && p == "on" { t("en ligne", "online") } else { crate::text::power_word(p) };
        out.push(row(text_of(&i["name"]), note.into(), p == "mute", &wall));
        for g in arr(&d["gateways"]) {
            let on = g["up"] == true;
            let note = if on {
                g["delay"].as_f64().map_or_else(|| t("en ligne", "online").to_owned(), |x| format!("{x:.0} ms"))
            } else {
                t("hors ligne", "offline").to_owned()
            };
            out.push(row(text_of(&g["name"]), note, !on, &wall));
        }
        let n = arr(&d["wireguard"]).filter(|w| w["status"] == "online").count()
            + arr(&d["openvpn"]).filter(|w| w["status"] == "connected" || w["status"] == "ok").count();
        if arr(&d["wireguard"]).chain(arr(&d["openvpn"])).next().is_some() {
            out.push(row("VPN".into(), format!("{n} {}", if n > 1 { t("connectés", "connected") } else { t("connecté", "connected") }), false, &wall));
        }
    }
    out
}

fn sites(v: &Value) -> Vec<Item> {
    arr(&v["probes"])
        .filter(|p| p["active"] != 0)
        .map(|p| {
            let up = p["live"]["ok"] == true;
            let wait = !up && p["live"]["error"].is_null();
            let note = if up {
                p["live"]["data"]["ms"].as_i64().map_or_else(|| t("répond", "answers").to_owned(), |m| format!("{m} ms"))
            } else if wait {
                t("en attente", "waiting").to_owned()
            } else {
                t("ne répond pas", "no answer").to_owned()
            };
            row(text_of(&p["name"]), note, !up && !wait, "/settings/sites")
        })
        .collect()
}

pub fn log_line(e: &Value) -> (String, String) {
    let what = e["what"].as_str().or(e["action"].as_str()).unwrap_or("");
    let name = match what {
        "config" => t("Réglages du dashboard changés", "Dashboard settings changed"),
        "ssh.session" => "Terminal",
        "host.session" => t("Terminal d'Unraid", "Unraid terminal"),
        "docker.session" => t("Terminal d'un docker", "Container terminal"),
        "login" => t("Connexion au dashboard", "Dashboard login"),
        "restart" => action_name("container.restart"),
        w => action_name(w),
    };
    (name.to_owned(), text_of(&e["target"]))
}

pub fn listed(a: App, k: Kind, v: &Value) -> Vec<Item> {
    match k {
        Kind::Machines | Kind::Chart => machines(v),
        Kind::Docker => boxes(v),
        Kind::Disks => disks(v),
        Kind::Unraid => unraid(v),
        Kind::Network => network(v),
        Kind::Sites => sites(v),
        Kind::Apps => a
            .links()
            .into_iter()
            .filter(|l| !l.1.url.is_empty())
            .filter_map(|(k, _)| {
                let (m, c) = k.split_once('/')?;
                Some(Item {
                    name: c.to_owned(),
                    note: String::new(),
                    bad: false,
                    on: true,
                    stats: vec![],
                    go: Go::Container(m.into(), c.into()),
                    key: k.clone(),
                })
            })
            .collect(),
        _ => vec![],
    }
}

// --- clics --------------------------------------------------------------------------

/// Nom cliquable, ou simple texte.
fn target(a: App, p: &Part, i: &Item, class: &'static str) -> AnyView {
    let how = p.each.get(&i.key).copied().filter(|c| *c != Click::Auto).unwrap_or(p.click);
    let name = open(a, &i.go, &i.name, if how == Click::Auto && p.kind == Kind::Apps { Click::Site } else { how }, class);
    if p.bare || !matches!(p.kind, Kind::Machines | Kind::Docker | Kind::Apps) { name } else { pictured(a, &i.go, name) }
}

/// Ce que `go` ouvre a son image : la même que dans les pages Docker et Machines.
fn picture(a: App, go: &Go) -> Option<(String, String)> {
    use crate::images::{auto_for, for_machine};
    a.view.with_untracked(|v| match go {
        Go::Container(m, c) => {
            let image = arr(&v["machines"])
                .find(|x| x["id"] == m.as_str())
                .into_iter()
                .flat_map(|x| {
                    let s = &x["live"]["data"]["stacks"];
                    arr(&s["stacks"]).flat_map(|k| arr(&k["containers"])).chain(arr(&s["other"]))
                })
                .find(|x| x["name"] == c.as_str())
                .map(|x| text_of(&x["image"]));
            Some((format!("docker:{m}/{c}"), auto_for(&image.unwrap_or_default(), c)))
        }
        Go::Page(to) => {
            let id = to.strip_prefix("/machines/")?;
            if let Some(n) = id.strip_prefix("i:") {
                let kind = arr(&v["integrations"]).find(|i| i["id"].as_i64() == n.parse().ok()).map(|i| text_of(&i["type"]))?;
                return Some((format!("inst:{n}"), format!("l:{kind}")));
            }
            if let Some(at) = id.strip_prefix("g:") {
                return Some((
                    String::new(),
                    for_machine("", &infra_proto::state::vm(&v["integrations"], at).map(|x| crate::pages::os_of(x.1)).unwrap_or_default()),
                ));
            }
            let m = arr(&v["machines"]).find(|m| m["id"] == id)?;
            Some((format!("machine:{id}"), for_machine(m["mode"].as_str().unwrap_or(""), &text_of(&m["live"]["data"]["system"]["os"]))))
        }
    })
}

/// `name`, avec son image devant quand il en a une.
pub fn pictured(a: App, go: &Go, name: AnyView) -> AnyView {
    match picture(a, go) {
        Some((key, usual)) => view! { <span class="pic">{crate::images::icon(a, key, usual)}{name}</span> }.into_any(),
        None => name,
    }
}

/// Un vrai lien quand c'est possible : le clic du milieu et le clavier marchent
/// alors tout seuls.
pub fn open(a: App, go: &Go, name: &str, how: Click, class: &'static str) -> AnyView {
    let name = name.to_owned();
    if how == Click::None {
        return view! { <span class="name">{name}</span> }.into_any();
    }
    match go {
        Go::Page(to) => view! { <a class=class href=to.clone()>{name}</a> }.into_any(),
        Go::Container(m, c) => {
            let link = a.links().get(&format!("{m}/{c}")).cloned().unwrap_or_default();
            let how = if how == Click::Auto { link.click } else { how };
            let page = docker::path(m, c);
            match how {
                Click::Site if infra_proto::layout::web_url(&link.url) => {
                    view! { <a class=class href=link.url target="_blank" rel="noopener noreferrer">{name}</a> }.into_any()
                }
                Click::Ask => {
                    let (m, c) = (m.clone(), c.clone());
                    view! { <button type="button" class=class on:click=move |_| docker::ask(a, m.clone(), c.clone())>{name}</button> }.into_any()
                }
                Click::None => view! { <span class="name">{name}</span> }.into_any(),
                _ => view! { <a class=class href=page>{name}</a> }.into_any(),
            }
        }
    }
}

// --- dessins ----------------------------------------------------------------------------

pub type Points = Vec<(f64, f64)>;

pub fn points(a: App, series: &str, hours: u16) -> Points {
    all_points(a, &[series.to_owned()], hours, |next| next().unwrap_or_default())
}

/// Plusieurs courbes en peu de demandes. `f` les reçoit une par une, dans l'ordre.
pub fn all_points<T>(a: App, series: &[String], hours: u16, f: impl FnOnce(&mut dyn FnMut() -> Option<Points>) -> T) -> T {
    let code = |s: &String| {
        s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.".contains(&b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect::<String>()
    };
    let ask: Vec<&String> = series.iter().filter(|s| !s.is_empty()).collect();
    let mut got = ask.chunks(40).flat_map(|l| {
        let q: String = l.iter().map(|s| format!("&series={}", code(s))).collect();
        let read = |v: &Value| arr(&v["points"]).filter_map(|p| Some((p[0].as_f64()?, p[1].as_f64()?))).collect::<Points>();
        a.feed(&format!("/api/metrics?hours={hours}{q}"), 55.0)
            .with(|v| if l.len() == 1 { vec![read(v)] } else { (0..l.len()).map(|i| read(&v["all"][i])).collect() })
    });
    let mut each = series.iter();
    f(&mut || each.next().map(|s| if s.is_empty() { vec![] } else { got.next().unwrap_or_default() }))
}

/// Au-delà de cet écart entre deux points, la machine ne répondait pas.
pub fn hole(p: &[(f64, f64)]) -> f64 {
    let mut d: Vec<f64> = p.windows(2).map(|w| w[1].0 - w[0].0).collect();
    d.sort_by(f64::total_cmp);
    d.get(d.len() / 2).copied().unwrap_or(0.0).max(60.0) * 2.5
}

/// Tracé sur 300 × 100, de 0 à 100 %. Un trou dans les mesures reste un trou.
pub fn path(p: &Points, hours: u16) -> String {
    let end = now() as f64;
    let len = f64::from(hours) * 3600.0;
    let gap = hole(p);
    let mut d = String::new();
    for (i, q) in p.iter().enumerate() {
        let x = 300.0 - (end - q.0) * 300.0 / len;
        if x < 0.0 {
            continue;
        }
        let cmd = if d.is_empty() || q.0 - p[i - 1].0 > gap { 'M' } else { 'L' };
        d.push_str(&format!("{cmd}{x:.1} {:.1}", 98.0 - q.1.clamp(0.0, 100.0) * 0.96));
    }
    d
}

pub fn pct(p: Option<f64>) -> String {
    p.map_or_else(|| "–".to_owned(), |p| format!("{p:.0} %"))
}

fn ring(s: &Stat, label: &'static str) -> AnyView {
    let p = s.pct.unwrap_or(0.0);
    view! {
        <div class="ring"><svg viewBox="0 0 60 60" aria-hidden="true"><circle class="t" cx="30" cy="30" r="25" /><circle class="v" class:over={p >= s.over} cx="30" cy="30" r="25" stroke-dasharray=format!("{:.1} 158", p * 1.571) transform="rotate(-90 30 30)" /></svg><b>{pct(s.pct)}</b><span>{label}</span></div>
    }
    .into_any()
}

/// Un élément avec, pour chaque stat, tous les affichages choisis.
fn item_view(a: App, p: &Part, i: &Item, names: &[&'static str]) -> AnyView {
    let one = names.len() == 1;
    let with = |k: u8| i.stats.iter().enumerate().filter(move |(n, _)| p.show.get(*n).is_some_and(|s| s.contains(&k))).collect::<Vec<_>>();
    let label = |n: usize| if one { "" } else { names.get(n).copied().unwrap_or("") };
    let (bars, rings, lines, texts) = (with(0), with(1), with(2), with(3));
    let lines: Vec<(usize, String, String)> = lines.into_iter().map(|(n, s)| (n, path(&points(a, &s.series, p.hours), p.hours), pct(s.pct))).collect();
    let texts = texts
        .into_iter()
        .map(|(n, s)| format!("{} {}", names.get(n).copied().unwrap_or(""), if s.detail.is_empty() { pct(s.pct) } else { s.detail.clone() }))
        .collect::<Vec<_>>()
        .join(", ");
    let still = p.click == Click::None;
    view! {
        <div class="item" class:go=!still>
            <div class="line2">{target(a, p, i, "hit")}<span class="muted" class:alarm=i.bad>{i.note.clone()}</span></div>
            {bars.into_iter().map(|(n, s)| view! { <div class="bar" title=s.detail.clone()>{(!one).then(|| view! { <span>{label(n)}</span> })}<svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class:over=s.pct.is_some_and(|x| x >= s.over) width=format!("{:.1}", s.pct.unwrap_or(0.0)) height="6" /></svg>{(!one).then(|| view! { <span class="num">{pct(s.pct)}</span> })}</div> }).collect_view()}
            {(!rings.is_empty()).then(|| view! { <div class="rings">{rings.into_iter().map(|(n, s)| ring(s, label(n))).collect_view()}</div> })}
            {(!lines.is_empty()).then(|| view! {
                <svg class="spark" viewBox="0 0 300 100" preserveAspectRatio="none" aria-hidden="true">{lines.iter().map(|(n, d, _)| view! { <path class=format!("l{n}") vector-effect="non-scaling-stroke" d=d.clone() /> }).collect_view()}</svg>
                <div class="legend">{lines.iter().map(|(n, d, v)| view! { <span><i class=format!("l{n}")></i>{label(*n)}" "<b class="num">{v.clone()}</b>{d.is_empty().then(|| t(" (pas encore de courbe)", " (no history yet)"))}</span> }).collect_view()}</div>
            })}
            {(!texts.is_empty()).then(|| view! { <div class="small muted">{texts}</div> })}
        </div>
    }.into_any()
}

/// Couleurs distinctes : au-delà, il faut choisir ce qu'on montre.
const LINES: usize = 6;

/// Une stat, plusieurs machines, un seul graphique.
fn big_chart(a: App, p: &Part, items: &[Item], n: usize, title: &'static str) -> AnyView {
    let at = RwSignal::new(None::<f64>);
    let hours = p.hours;
    let data: Vec<(Item, Points)> = items.iter().take(LINES).map(|i| (i.clone(), points(a, &i.stats[n].series, hours))).collect();
    let more = items.len().saturating_sub(LINES);
    let empty = data.iter().all(|d| d.1.len() < 2);
    let label = format!(
        "{title}, {} : {}",
        hours_name(hours),
        data.iter().map(|(i, _)| format!("{} {}", i.name, if i.on { pct(i.stats[n].pct) } else { i.note.clone() })).collect::<Vec<_>>().join(", ")
    );
    let find = move |e: leptos::ev::PointerEvent| {
        let el = event_target::<leptos::web_sys::Element>(&e).closest("svg").ok().flatten()?;
        let (left, width) = js::span(&el)?;
        Some(((f64::from(e.client_x()) - left) / width).clamp(0.0, 1.0))
    };
    let legend = data
        .iter()
        .enumerate()
        .map(|(k, (i, pts))| {
            let (pts, live, hole) = (pts.clone(), i.stats[n].pct, hole(pts));
            let off = (!i.on).then(|| i.note.clone());
            let value = move || match at.get() {
                Some(x) => {
                    let when = now() as f64 - (1.0 - x) * f64::from(hours) * 3600.0;
                    pct(pts.iter().min_by(|a, b| (a.0 - when).abs().total_cmp(&(b.0 - when).abs())).filter(|q| (q.0 - when).abs() <= hole).map(|q| q.1))
                }
                None => off.clone().unwrap_or_else(|| pct(live)),
            };
            view! { <span><i class=format!("l{k}")></i>{target(a, p, i, "plain")}" "<b class="num">{value}</b></span> }
        })
        .collect_view();
    view! {
        <div class="big">
            <svg viewBox="0 0 300 100" preserveAspectRatio="none" role="img" aria-label=label on:pointermove=move |e| at.set(find(e)) on:pointerleave=move |_| at.set(None)>
                {[2.0, 50.0, 98.0].map(|y| view! { <line class="g" x1="0" x2="300" y1=y y2=y vector-effect="non-scaling-stroke" /> }).collect_view()}
                {data.iter().enumerate().map(|(k, d)| view! { <path class=format!("l{k}") vector-effect="non-scaling-stroke" d=path(&d.1, hours) /> }).collect_view()}
                {move || at.get().map(|x| view! { <line class="x" x1=x * 300.0 x2=x * 300.0 y1="0" y2="100" vector-effect="non-scaling-stroke" /> })}
            </svg>
            {empty.then(|| view! { <p class="muted small">{t("Les courbes se remplissent avec le temps.", "Charts fill in over time.")}</p> })}
            <div class="legend">{legend}
                {move || at.get().map(|x| view! { <span class="muted">{js::when(now() as f64 - (1.0 - x) * f64::from(hours) * 3600.0, lang())}</span> })}
                {(more > 0).then(|| view! { <span class="muted">{format!("+ {more} : {}", t("choisis lesquelles montrer", "pick which ones to show"))}</span> })}
            </div>
        </div>
    }.into_any()
}

fn headline(big: String, bad: bool, text: String, to: Option<&'static str>) -> AnyView {
    view! {
        <div class="headline item" class:go=to.is_some()>
            {match to { Some(h) => view! { <a class="hit" class:alarm=bad href=h>{big}</a> }.into_any(), None => view! { <span class="name">{big}</span> }.into_any() }}
            <div class="muted">{text}</div>
        </div>
    }.into_any()
}

/// Les lignes visibles d'un morceau, dans l'ordre choisi.
fn shown(a: App, p: &Part, v: &Value) -> Vec<Item> {
    let mut l = listed(a, p.kind, v);
    l.retain(|i| !p.off.contains(&i.key));
    match p.sort {
        1 => l.sort_by_key(|i| i.name.to_lowercase()),
        2 => l.sort_by(|a, b| {
            let k = |i: &Item| i.stats.first().and_then(|s| s.pct).unwrap_or(-1.0);
            k(b).total_cmp(&k(a))
        }),
        _ => {}
    }
    l
}

/// Une seule stat, montrée seulement en graph : un grand graphique commun.
pub fn only_chart(p: &Part) -> Option<usize> {
    let mut on = p.show.iter().enumerate().filter(|s| !s.1.is_empty());
    let (n, s) = on.next()?;
    (on.next().is_none() && s.as_slice() == [2] && p.kind != Kind::Unraid).then_some(n)
}

pub fn part_view(a: App, p: &Part, v: &Value) -> AnyView {
    let to = |s: &'static str| (p.click != Click::None).then_some(s);
    let names = stat_names(p.kind);
    match p.kind {
        Kind::Note => {
            view! { <div class="note-text">{if p.note.is_empty() { t("Note vide", "Empty note").to_owned() } else { p.note.clone() }}</div> }.into_any()
        }
        Kind::Clock => {
            let now = RwSignal::new(js::clock(lang()));
            if let Ok(h) = set_interval_with_handle(move || now.set(js::clock(lang())), std::time::Duration::from_secs(10)) {
                on_cleanup(move || h.clear());
            }
            view! { <div class="headline"><span class="name num">{move || now.with(|s| s.split('|').next().unwrap_or("").to_owned())}</span><div class="muted">{move || now.with(|s| s.split('|').nth(1).unwrap_or("").to_owned())}</div></div> }.into_any()
        }
        Kind::Alerts => {
            let l: Vec<String> = arr(&v["alerts"]).filter(|x| x["acked"].is_null()).map(|x| text_of(&x["title"])).collect();
            let n = l.len();
            if n == 0 {
                return headline(t("Aucune alerte", "No alerts").into(), false, t("Tout va bien", "All is well").into(), to("/alerts"));
            }
            headline(
                format!("{n} {}", if n > 1 { t("alertes", "alerts") } else { t("alerte", "alert") }),
                true,
                l.into_iter().take(4).collect::<Vec<_>>().join(" · "),
                to("/alerts"),
            )
        }
        Kind::Updates => {
            let u = a.feed("/api/updates", 60.0).get();
            let l: Vec<String> = arr(&u["images"])
                .filter(|x| x["status"] == "update")
                .map(|x| {
                    let s = text_of(&x["image"]);
                    s.rsplit('/').next().unwrap_or(&s).to_owned()
                })
                .collect();
            let apt = arr(&v["machines"]).filter(|m| m["live"]["data"]["system"]["apt"]["count"].as_i64().unwrap_or(0) > 0).count();
            let n = l.len();
            let mut text = l.into_iter().take(4).collect::<Vec<_>>().join(", ");
            if apt > 0 {
                if !text.is_empty() {
                    text.push_str(" · ");
                }
                text.push_str(&format!(
                    "{apt} {}",
                    if apt > 1 { t("systèmes à mettre à jour", "systems to update") } else { t("système à mettre à jour", "system to update") }
                ));
            }
            if n + apt == 0 {
                return headline(t("Tout est à jour", "All up to date").into(), false, String::new(), to("/updates"));
            }
            headline(format!("{n} {}", if n > 1 { "images" } else { "image" }), false, text, to("/updates"))
        }
        Kind::Log => {
            let l = a.feed("/api/audit?limit=30", 30.0).get();
            view! { <div class="list one">{arr(&l["entries"]).take(20).map(|e| { let (n, d) = log_line(e); view! { <div class="item"><div class="line2"><span class="name">{n}</span><span class="muted small">{when(&e["ts"])}</span></div><div class="small muted cut">{d}</div></div> } }).collect_view()}</div> }.into_any()
        }
        _ => {
            let l = shown(a, p, v);
            if l.is_empty() {
                let why = match p.kind {
                    Kind::Apps => t(
                        "Donne une adresse à un conteneur, sur sa page, et il apparaît ici.",
                        "Give a container an address, on its page, and it shows up here.",
                    ),
                    Kind::Network => t("Ajoute OPNsense dans Réglages, Serveurs reliés.", "Add OPNsense in Settings, Connected servers."),
                    Kind::Sites => t("Ajoute un site à surveiller sur la page Réseau.", "Add a site to watch on the Network page."),
                    Kind::Unraid => t("Ajoute ton serveur Unraid comme une machine.", "Add your Unraid server as a machine."),
                    _ => t("Rien à montrer ici pour l'instant.", "Nothing to show here yet."),
                };
                return view! { <p class="muted">{why}</p> }.into_any();
            }
            if p.kind == Kind::Apps {
                return view! { <div class="apps">{l.iter().enumerate().map(|(n, i)| view! { <div class="app item go" data-c=(n % 4 + 1).to_string()>{target(a, p, i, "hit")}</div> }).collect_view()}</div> }.into_any();
            }
            if let Some(n) = only_chart(p) {
                return big_chart(a, p, &l, n, names[n]);
            }
            view! { <div class="list">{l.iter().map(|i| item_view(a, p, i, &names)).collect_view()}</div> }.into_any()
        }
    }
}

/// Petit résumé à droite du titre.
pub fn summary(a: App, p: &Part, v: &Value) -> String {
    let n = || shown(a, p, v);
    if let Some(i) = only_chart(p) {
        return format!("{}, {}", stat_names(p.kind)[i], hours_name(p.hours));
    }
    match p.kind {
        Kind::Machines => format!("{} {}", n().iter().filter(|i| i.on).count(), t("en marche", "running")),
        Kind::Docker => {
            let on = docker::all(v).into_iter().filter(|c| c.running && !p.off.contains(&format!("{}/{}", c.machine, c.name))).count();
            format!("{on} {}", t("en marche", "running"))
        }
        _ if p.show.iter().any(|s| s.contains(&2)) => hours_name(p.hours).to_owned(),
        _ => String::new(),
    }
}

pub fn click_name(c: Click) -> &'static str {
    match c {
        Click::Auto => t("Comme sur sa page", "As on its page"),
        Click::Config => t("Sa config", "Its settings"),
        Click::Site => t("Son site", "Its site"),
        Click::Ask => t("Me demander", "Ask me"),
        Click::None => t("Rien", "Nothing"),
    }
}

pub const CLICKS: [Click; 5] = [Click::Auto, Click::Config, Click::Site, Click::Ask, Click::None];

/// Choix de clic d'un conteneur, sur sa page.
pub fn container_clicks() -> Vec<(Click, &'static str)> {
    CLICKS[1..].iter().map(|c| (*c, click_name(*c))).collect()
}

// --- sites surveillés --------------------------------------------------------------

const DAYS: i64 = 30;

/// Un trait par jour : bon, alerte ouverte ce jour-là, ou pas encore surveillé.
/// `alerts` : les 300 dernières, au plus.
pub fn past(p: &Value, alerts: &Value) -> Vec<Option<bool>> {
    let alerts: Vec<&Value> = arr(alerts).collect();
    let full = alerts.len() >= 300;
    let source = format!("probe:{}", p["id"]);
    let end = now();
    // Liste coupée : avant sa plus vieille alerte, on ne sait pas.
    let known = p["created"].as_i64().unwrap_or(0).max(if full { alerts.iter().filter_map(|x| x["opened"].as_i64()).min().unwrap_or(0) } else { 0 });
    let down: Vec<(i64, i64)> =
        alerts.iter().filter(|x| x["source"] == source.as_str()).filter_map(|x| Some((x["opened"].as_i64()?, x["resolved"].as_i64().unwrap_or(end)))).collect();
    (0..DAYS)
        .map(|i| {
            let from = end - (DAYS - i) * 86400;
            let to = from + 86400;
            (to > known).then(|| !down.iter().any(|d| d.0 < to && d.1 >= from))
        })
        .collect()
}

pub fn strip(days: &[Option<bool>]) -> AnyView {
    let bad = days.iter().filter(|d| **d == Some(false)).count();
    let label = if bad == 0 {
        t("Aucune coupure sur 30 jours", "No outage over 30 days").to_owned()
    } else {
        format!("{bad} {}", t("jours avec une coupure sur 30", "days with an outage out of 30"))
    };
    view! { <svg class="strip" viewBox="0 0 180 24" role="img" aria-label=label>{days.iter().copied().enumerate().map(|(i, d)| view! { <rect class=match d { Some(true) => "ok", Some(false) => "ko", None => "" } x=i * 6 y=if d == Some(false) { 2 } else { 6 } width="4" height=if d == Some(false) { 20 } else { 12 } rx="2" /> }).collect_view()}</svg> }.into_any()
}
