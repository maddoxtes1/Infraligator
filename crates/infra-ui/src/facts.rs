// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Toutes les données qu'un bloc de l'accueil peut montrer, machine par machine,
//! les façons de les dessiner, et les blocs tout prêts.
use crate::core::{App, now, text_of};
use crate::docker::{self, state_word};
use crate::js;
use crate::pages::wall_vm;
use crate::parts::{self, Go, arr, hours_name, path, pct};
use crate::text::{bytes, lang, power_word, span, t};
use crate::unraid::{
    array_space, asleep, disk_count, disk_name, health, heat, hottest, kept_on, memory_use, own_disks, parity_act, parity_state, parity_word, past_speed,
    pool_state, problems, size, state,
};
use crate::widgets::{act, badge, when};
use infra_proto::layout::{Block, Click, Datum, Kind, Part, View, ports_total, spot};
use infra_proto::state::{limit, main_disk};
use leptos::prelude::*;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Proxmox,
    Unraid,
    Opnsense,
    Truenas,
    Linux,
    /// Une VM vue seulement par Proxmox.
    Guest,
    /// Un seul docker.
    Box,
    All,
}

/// Une machine, ou tout le homelab.
#[derive(Clone, PartialEq)]
pub struct Source {
    pub id: String,
    pub sort: Sort,
    pub name: String,
    /// Un docker : la machine où il tourne.
    pub on: String,
    /// Sinon, le mot de son état.
    pub down: Option<&'static str>,
}

impl Source {
    pub fn kind(&self) -> &'static str {
        match self.sort {
            Sort::Proxmox => "Proxmox",
            Sort::Unraid => "Unraid",
            Sort::Opnsense => "OPNsense",
            Sort::Truenas => "TrueNAS",
            Sort::Linux => t("Machine", "Machine"),
            Sort::Guest => t("VM de Proxmox", "Proxmox guest"),
            Sort::Box => "Docker",
            Sort::All => t("Général", "General"),
        }
    }

    /// Son nom, et ce qui le distingue d'un autre du même nom.
    pub fn label(&self) -> String {
        format!("{} ({})", self.name, if self.on.is_empty() { self.kind() } else { &self.on })
    }
}

/// `box:machine/nom` : la machine, puis le docker.
pub fn box_id(src: &str) -> Option<(&str, &str)> {
    src.strip_prefix("box:")?.split_once('/')
}

pub fn sources(v: &Value) -> Vec<Source> {
    let mut out = Vec::new();
    let word = |x: &Value| Some(x["power"].as_str().unwrap_or("wait")).filter(|p| *p != "on").map(power_word);
    for i in arr(&v["integrations"]).filter(|i| i["type"] == "proxmox") {
        for n in arr(&i["live"]["data"]["nodes"]) {
            let up = i["live"]["ok"] == true && n["status"] == "online";
            let node = text_of(&n["node"]);
            out.push(Source {
                id: format!("proxmox:{}:{node}", i["id"]),
                sort: Sort::Proxmox,
                name: node,
                on: String::new(),
                down: (!up).then(|| t("injoignable", "unreachable")),
            });
        }
    }
    for m in arr(&v["machines"]).filter(|m| m["state"] == "active" && m["mode"] != "proxmox") {
        let sort = if m["mode"] == "unraid" { Sort::Unraid } else { Sort::Linux };
        out.push(Source { id: format!("agent:{}", text_of(&m["id"])), sort, name: text_of(&m["name"]), on: String::new(), down: word(m) });
    }
    for i in arr(&v["integrations"]).filter(|i| i["type"] == "truenas" && i["active"] != 0) {
        let down = if i["at"].is_string() {
            word(i)
        } else {
            (i["live"]["ok"] != true).then(|| power_word(if i["live"]["error"].is_null() { "wait" } else { "mute" }))
        };
        out.push(Source { id: format!("truenas:{}", i["id"]), sort: Sort::Truenas, name: text_of(&i["name"]), on: String::new(), down });
    }
    for i in arr(&v["integrations"]).filter(|i| i["type"] == "opnsense" && i["active"] != 0) {
        out.push(Source { id: format!("opnsense:{}", i["id"]), sort: Sort::Opnsense, name: text_of(&i["name"]), on: String::new(), down: word(i) });
    }
    // Les serveurs d'abord, les machines ordinaires ensuite, puis les VM sans agent.
    out.sort_by_key(|s| s.sort == Sort::Linux);
    for i in arr(&v["integrations"]).filter(|i| i["type"] == "proxmox") {
        for g in arr(&i["live"]["data"]["guests"]).filter(|g| machine_of(v, i, g).starts_with("g:")) {
            let down = if i["live"]["ok"] != true { Some("mute") } else { (g["status"] != "running").then_some("off") };
            out.push(Source {
                id: format!("vm:{}:{}", i["id"], g["vmid"]),
                sort: Sort::Guest,
                name: text_of(&g["name"]),
                on: String::new(),
                down: down.map(power_word),
            });
        }
    }
    out.extend(docker::all(v).into_iter().map(|c| Source {
        id: format!("box:{}/{}", c.machine, c.name),
        sort: Sort::Box,
        down: (!c.running).then(|| if c.host == "on" { t("arrêté", "stopped") } else { power_word(&c.host) }),
        name: c.name,
        on: c.machine_name,
    }));
    out.push(Source { id: "all".into(), sort: Sort::All, name: t("Tout le homelab", "The whole homelab").into(), on: String::new(), down: None });
    out
}

/// Une case d'une liste. `n` sert aux barres : en %, ou comparé aux autres.
#[derive(Clone, PartialEq, Default)]
pub struct Cell {
    text: String,
    n: Option<f64>,
    pct: bool,
    bad: bool,
    /// Un trait par jour, sur 30 jours.
    days: Vec<Option<bool>>,
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub key: String,
    pub name: String,
    /// 0 bien, 1 arrêté ou sans avis, 2 à regarder.
    tone: u8,
    word: String,
    cells: Vec<Cell>,
    go: Option<Go>,
    /// Ses courbes, dans la vue « Graph » : une par information mesurée.
    tracks: Vec<Track>,
}

/// La courbe d'une information (`col` : son numéro dans la liste).
#[derive(Clone, PartialEq)]
struct Track {
    col: usize,
    /// Plusieurs séries s'additionnent : ce qui entre et ce qui sort.
    series: Vec<String>,
    unit: Unit,
    /// Une série gardée en % de quelque chose, remise dans son unité.
    by: f64,
}

fn track(col: usize, series: String, unit: Unit) -> Track {
    Track { col, series: vec![series], unit, by: 1.0 }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Unit {
    Rate,
    Ms,
    Plain,
    Bytes,
    /// De 0 à 100.
    Pct,
}

#[derive(Clone, PartialEq)]
pub enum Val {
    Pct {
        p: Option<f64>,
        detail: String,
        series: String,
        over: f64,
    },
    Num {
        text: String,
        detail: String,
        unit: Unit,
        series: Vec<(String, &'static str)>,
    },
    Text(String),
    /// Un avis : tout va bien, ou une phrase par problème.
    Say {
        good: &'static str,
        bad: Vec<String>,
    },
    /// Un bouton : la machine, l'action signée.
    Act {
        id: String,
        action: &'static str,
    },
    List {
        cols: Vec<(&'static str, &'static str)>,
        def: usize,
        rows: Vec<Row>,
    },
    Clock,
    Note,
    /// Un morceau tout fait, avec ses propres réglages.
    Part(Kind),
}

#[derive(Clone, PartialEq)]
pub struct Fact {
    pub key: &'static str,
    pub name: &'static str,
    pub val: Val,
}

impl Fact {
    pub fn views(&self) -> &'static [View] {
        match &self.val {
            Val::Pct { series, .. } if series.is_empty() => &[View::Bar, View::Ring, View::Num, View::Text],
            Val::Pct { .. } => &[View::Bar, View::Ring, View::Chart, View::Num, View::Text],
            Val::Num { series, .. } if series.is_empty() => &[View::Num, View::Text, View::Tag],
            Val::Num { .. } => &[View::Num, View::Chart, View::Text, View::Tag],
            Val::Text(_) => &[View::Text, View::Num, View::Tag],
            Val::Clock => &[View::Num, View::Text, View::Tag],
            Val::Note => &[View::Text, View::Num, View::Tag],
            Val::List { rows, .. } if rows.iter().any(|r| !r.tracks.is_empty()) => {
                &[View::List, View::Rich, View::Cards, View::Bars, View::Chart, View::Waves, View::Sum]
            }
            Val::List { .. } => &[View::List, View::Rich, View::Cards, View::Bars, View::Sum],
            Val::Say { .. } => &[View::Text, View::Num, View::Tag],
            Val::Act { .. } => &[View::Text],
            Val::Part(_) => &[],
        }
    }

    /// Sa valeur en un mot, pour la liste des données.
    pub fn short(&self) -> String {
        match &self.val {
            Val::Pct { p, .. } => pct(*p),
            Val::Num { text, .. } | Val::Text(text) => text.clone(),
            Val::List { rows, .. } => rows.len().to_string(),
            Val::Say { bad, .. } => (if bad.is_empty() { t("Tout va bien", "All good") } else { t("À regarder", "Needs a look") }).into(),
            Val::Act { .. } => t("bouton", "button").into(),
            _ => String::new(),
        }
    }

    /// Une donnée neuve, avec sa première façon d'être montrée.
    pub fn datum(&self, src: &str, id: u32, b: &Block) -> Datum {
        let view = self.views().first().copied().unwrap_or(View::List);
        let (w, h) = match &self.val {
            Val::Part(_) => (12, 9),
            Val::Note => (8, 3),
            Val::Say { .. } => (8, 2),
            Val::Act { .. } => (6, 2),
            Val::List { rows, .. } => (8, u16::try_from(rows.len()).unwrap_or(9).clamp(2, 9) + 1),
            _ => view.size(),
        };
        let mut d = Datum::new(id, src, self.key, view, b.room(w, h));
        if let Val::Part(k) = self.val {
            d.part = Some(Part::new(k));
        }
        d
    }
}

pub fn view_name(v: View) -> (&'static str, &'static str) {
    match v {
        View::Bar => (t("Barre", "Bar"), "M2 9h20M2 9h11"),
        View::Ring => (t("Cercle", "Ring"), "M12 2a7 7 0 1 1-6 3"),
        View::Chart => (t("Graph", "Chart"), "M2 15l6-7 5 4 8-10"),
        View::Num => (t("Chiffre", "Number"), "M7 3v13M4 5l3-2M13 4h5l-3 5c4 0 4 7-2 6"),
        View::Text => (t("Texte", "Text"), "M4 4h16M4 9h12M4 14h8"),
        View::Tag => (t("Étiquette", "Tag"), "M3 5h12l6 4-6 4H3z"),
        View::List => (t("Liste", "List"), "M3 4h2M9 4h12M3 9h2M9 9h12M3 14h2M9 14h12"),
        View::Rich => (t("Détaillée", "Detailed"), "M3 3h18M3 7h10M3 12h18M3 16h10"),
        View::Cards => (t("Cartes", "Cards"), "M3 3h7v5H3zM14 3h7v5h-7zM3 12h7v4H3zM14 12h7v4h-7z"),
        View::Bars => (t("Barres", "Bars"), "M3 4h16M3 9h10M3 14h13"),
        View::Waves => (t("Petits graphs", "Small charts"), "M2 7l3-4 3 2 2-3M14 7l3-4 3 2 2-3M2 16l3-4 3 2 2-3M14 16l3-4 3 2 2-3"),
        View::Sum => (t("Résumé", "Summary"), "M4 10l5 5L20 4"),
    }
}

// --- petites fabriques -------------------------------------------------------------

fn per(v: f64) -> String {
    format!("{}/s", bytes(v))
}

/// Un délai : assez de chiffres pour qu'un petit délai ne devienne pas « 0 ms ».
fn ms(v: f64) -> String {
    let n = if v >= 10.0 || v <= 0.0 {
        0
    } else if v >= 1.0 {
        1
    } else {
        2
    };
    format!("{v:.n$} ms")
}

fn show(u: Unit, v: f64) -> String {
    match u {
        Unit::Rate => per(v),
        Unit::Ms => ms(v),
        Unit::Bytes => bytes(v),
        Unit::Plain => format!("{v:.2}"),
        Unit::Pct => pct(Some(v)),
    }
}

fn dash(s: Option<String>) -> String {
    s.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "–".into())
}

fn txt(s: impl Into<String>) -> Cell {
    Cell { text: dash(Some(s.into())), ..Cell::default() }
}

fn opt(s: Option<String>) -> Cell {
    Cell { text: dash(s), ..Cell::default() }
}

fn part(p: Option<f64>, over: f64) -> Cell {
    Cell { text: pct(p), n: p, pct: true, bad: p.is_some_and(|p| p >= over), ..Cell::default() }
}

fn amount(n: Option<f64>, f: impl Fn(f64) -> String) -> Cell {
    Cell { text: dash(n.map(f)), n, ..Cell::default() }
}

fn ratio(u: &Value, m: &Value) -> Option<f64> {
    Some((u.as_f64()? * 100.0 / m.as_f64().filter(|m| *m > 0.0)?).clamp(0.0, 100.0))
}

fn of(u: Option<String>, m: Option<String>) -> String {
    u.zip(m).map(|(u, m)| format!("{u} {} {m}", t("sur", "of"))).unwrap_or_default()
}

fn fact(key: &'static str, name: &'static str, val: Val) -> Fact {
    Fact { key, name, val }
}

fn text(key: &'static str, name: &'static str, v: impl Into<String>) -> Fact {
    fact(key, name, Val::Text(dash(Some(v.into()))))
}

fn full(key: &'static str, name: &'static str, u: &Value, m: &Value, f: fn(f64) -> String, series: String, over: f64) -> Fact {
    fact(key, name, Val::Pct { p: ratio(u, m), detail: of(u.as_f64().map(f), m.as_f64().map(f)), series, over })
}

fn list(key: &'static str, name: &'static str, cols: &[(&'static str, &'static str)], def: usize, rows: Vec<Row>) -> Fact {
    fact(key, name, Val::List { cols: cols.to_vec(), def, rows })
}

fn load(v: &Value, series: String) -> Fact {
    let l: Vec<String> = arr(v).map(text_of).collect();
    fact(
        "load",
        t("Charge", "Load"),
        Val::Num {
            text: dash(l.first().cloned()),
            detail: if l.len() > 1 { format!("{} ({})", l[1..].join(" · "), t("5 et 15 min", "5 and 15 min")) } else { String::new() },
            unit: Unit::Plain,
            series: vec![(series, "")],
        },
    )
}

/// Reçoit et envoie. Le grand chiffre est la réception.
fn net(name: &'static str, i: Option<f64>, o: Option<f64>, at: &str) -> Fact {
    let series = vec![(format!("{at}netin"), t("Reçoit", "In")), (format!("{at}netout"), t("Envoie", "Out"))];
    fact(
        "net",
        name,
        Val::Num { text: dash(i.map(per)), detail: o.map(|o| format!("{} {}", t("envoie", "sends"), per(o))).unwrap_or_default(), unit: Unit::Rate, series },
    )
}

fn uptime(v: &Value) -> Fact {
    text("up", t("En marche depuis", "Running for"), v.as_i64().map(span).unwrap_or_default())
}

// --- ce que donne chaque machine ------------------------------------------------------

/// Tout ce qu'une source peut montrer maintenant.
pub fn facts(a: App, v: &Value, src: &str) -> Vec<Fact> {
    if let Some((m, n)) = box_id(src) {
        return docker::all(v).into_iter().find(|c| c.machine == m && c.name == n).map(|c| one_box(&c)).unwrap_or_default();
    }
    let mut it = src.splitn(3, ':');
    let (kind, id, more) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
    let inst = |k: &str| arr(&v["integrations"]).find(|i| i["type"] == k && i["id"].as_i64() == id.parse().ok());
    let mut l = match kind {
        "proxmox" => inst("proxmox").and_then(|i| Some(proxmox(v, i, arr(&i["live"]["data"]["nodes"]).find(|n| n["node"] == more)?))),
        "vm" => inst("proxmox").and_then(|i| Some(guest(i, arr(&i["live"]["data"]["guests"]).find(|g| g["vmid"].as_i64() == more.parse().ok())?))),
        "opnsense" => inst("opnsense").map(|i| opnsense(v, i)),
        "truenas" => inst("truenas").map(truenas),
        "agent" => arr(&v["machines"]).find(|m| m["id"] == id).map(|m| agent(v, m)),
        "all" => Some(general(a, v)),
        _ => None,
    }
    .unwrap_or_default();
    // Arrêtée ou muette : ses derniers chiffres ne sont plus vrais.
    if kind != "all" && sources(v).iter().any(|s| s.id == src && s.down.is_some()) {
        for f in &mut l {
            match &mut f.val {
                Val::Pct { p, detail, .. } => {
                    *p = None;
                    detail.clear();
                }
                Val::Num { text, detail, .. } => {
                    *text = "–".into();
                    detail.clear();
                }
                Val::List { rows, .. } => rows.iter_mut().for_each(|r| r.tone = 1),
                _ => {}
            }
        }
    }
    l
}

/// Un seul docker. Arrêté, il n'a plus de chiffres.
fn one_box(c: &docker::Container) -> Vec<Fact> {
    let (d, u) = (&c.data, &c.data["usage"]);
    let at = format!("agent:{}:box:{}:", c.machine, c.name);
    let on = |k: &str| u[k].as_f64().filter(|_| c.running);
    let two = |key, name, i: Option<f64>, o: Option<f64>, series: [(&str, &'static str); 2], word| {
        fact(
            key,
            name,
            Val::Num {
                text: dash(i.map(per)),
                detail: o.map(|o| format!("{word} {}", per(o))).unwrap_or_default(),
                unit: Unit::Rate,
                series: series.map(|(s, n)| (format!("{at}{s}"), n)).to_vec(),
            },
        )
    };
    let limit = if c.running { &u["mem_limit"] } else { &Value::Null };
    let since = d["started_at"].as_str().filter(|_| c.running).map(js::stamp).filter(|s| s.is_finite() && *s > 0.0);
    let ports: Vec<String> = arr(&d["ports"]).filter_map(|p| p["public"].as_i64()).map(|p| p.to_string()).collect();
    let mut l = vec![
        fact(
            "cpu",
            t("Processeur", "CPU"),
            Val::Pct { p: on("cpu_permille").map(|p| p / 10.0), detail: String::new(), series: format!("{at}cpu"), over: 101.0 },
        ),
        full("mem", t("Mémoire", "Memory"), &on("mem").into(), limit, bytes, format!("{at}mem"), 95.0),
        text("memn", t("Mémoire utilisée", "Memory used"), on("mem").map(bytes).unwrap_or_default()),
        two("net", t("Réseau", "Network"), on("rx"), on("tx"), [("netin", t("Reçoit", "In")), ("netout", t("Envoie", "Out"))], t("envoie", "sends")),
        two(
            "io",
            t("Lecture et écriture", "Read and write"),
            on("read"),
            on("write"),
            [("read", t("Lit", "Read")), ("write", t("Écrit", "Write"))],
            t("écrit", "writes"),
        ),
        text("state", t("État", "State"), state_word(c)),
        #[allow(clippy::cast_possible_truncation)]
        text("up", t("En marche depuis", "Running for"), since.map(|s| span(now() - s as i64)).unwrap_or_default()),
        text("size", t("Place prise", "Space used"), d["size"].as_f64().map(bytes).unwrap_or_default()),
        text("ports", "Ports", ports.join(", ")),
        text("image", "Image", text_of(&d["image"])),
        text("machine", "Machine", c.machine_name.clone()),
    ];
    if let Some(s) = &c.stack {
        l.push(text("stack", "Stack", s.clone()));
    }
    l
}

/// Chaque cœur, avec son graphique.
fn each_core(l: &Value, at: &str) -> Option<Fact> {
    let rows: Vec<Row> = arr(l)
        .enumerate()
        .map(|(i, c)| Row {
            key: i.to_string(),
            name: format!("{} {i}", t("Cœur", "Core")),
            tone: 0,
            word: String::new(),
            cells: vec![part(c.as_f64().map(|c| c / 10.0), 95.0)],
            go: None,
            tracks: vec![track(0, format!("{at}core:{i}"), Unit::Pct)],
        })
        .collect();
    (!rows.is_empty()).then(|| list("cores", t("Cœurs du processeur", "CPU cores"), &[("p", t("Utilisé", "Used"))], 1, rows))
}

fn boxes(l: impl Iterator<Item = docker::Container>) -> Vec<Row> {
    l.map(|c| {
        let u = &c.data["usage"];
        let on = |v: &Value| v.as_f64().filter(|_| c.running);
        let ports: Vec<String> = arr(&c.data["ports"]).filter_map(|p| p["public"].as_i64()).map(|p| p.to_string()).collect();
        let since = c.data["started_at"].as_str().filter(|_| c.running).map(js::stamp).filter(|s| s.is_finite() && *s > 0.0);
        Row {
            key: format!("{}/{}", c.machine, c.name),
            tone: if c.bad { 2 } else { u8::from(!c.running) },
            word: state_word(&c),
            cells: vec![
                part(on(&u["cpu_permille"]).map(|p| p / 10.0), 101.0),
                amount(on(&u["mem"]), bytes),
                amount(on(&u["net"]), per),
                #[allow(clippy::cast_possible_truncation)]
                opt(since.map(|s| span(now() - s as i64))),
                txt(ports.join(", ")),
                txt(c.stack.clone().unwrap_or_default()),
                txt(c.data["image"].as_str().map(|i| i.rsplit('/').next().unwrap_or(i).to_owned()).unwrap_or_default()),
                txt(c.machine_name.clone()),
            ],
            tracks: {
                let s = |k: &str| format!("agent:{}:box:{}:{k}", c.machine, c.name);
                let mut l = vec![track(0, s("cpu"), Unit::Pct)];
                if let Some(m) = u["mem_limit"].as_f64().filter(|m| *m > 0.0) {
                    l.push(Track { by: m / 100.0, ..track(1, s("mem"), Unit::Bytes) });
                }
                l.push(Track { series: vec![s("netin"), s("netout")], ..track(2, String::new(), Unit::Rate) });
                l
            },
            go: Some(Go::Container(c.machine, c.name.clone())),
            name: c.name,
        }
    })
    .collect()
}

fn box_cols() -> Vec<(&'static str, &'static str)> {
    vec![
        ("cpu", t("Processeur", "CPU")),
        ("mem", t("Mémoire", "Memory")),
        ("net", t("Réseau", "Network")),
        ("up", t("Depuis", "For")),
        ("port", "Port"),
        ("stack", "Stack"),
        ("image", "Image"),
        ("machine", "Machine"),
    ]
}

/// L'agent posé sur ce nœud, s'il y en a un et qu'il répond.
fn host_agent<'a>(v: &'a Value, i: &Value, node: &str) -> Option<&'a Value> {
    let name = |m: &Value| m["live"]["data"]["system"]["hostname"].as_str().unwrap_or("").split('.').next().unwrap_or("").to_owned();
    arr(&v["machines"]).find(|m| m["mode"] == "proxmox" && m["host_instance"] == i["id"] && m["live"]["ok"] == true && name(m) == node)
}

fn proxmox(v: &Value, i: &Value, n: &Value) -> Vec<Fact> {
    let (node, d, r) = (text_of(&n["node"]), &n["detail"], &n["rrd"]);
    let at = format!("proxmox:{}:node:{node}:", i["id"]);
    let cores = &n["maxcpu"];
    let p = |x: &Value, m: f64| x.as_f64().map(|x| (x * m).clamp(0.0, 100.0));
    let wait = |key, name, k: &str| {
        let x = r[k].as_f64();
        fact(key, name, Val::Pct { p: x, detail: x.map(|x| format!("{x:.2} %")).unwrap_or_default(), series: format!("{at}{k}"), over: 101.0 })
    };
    let live = &i["live"]["data"];
    let vms = arr(&live["guests"])
        .filter(|g| g["node"] == n["node"])
        .map(|g| {
            let on = g["status"] == "running";
            let num = |k: &str| g[k].as_f64().filter(|_| on);
            Row {
                key: g["vmid"].to_string(),
                name: text_of(&g["name"]),
                tone: u8::from(!on),
                word: if on { t("En marche", "Running") } else { t("Arrêtée", "Off") }.into(),
                cells: vec![
                    part(num("cpu").map(|c| c * 100.0), 101.0),
                    part(num("mem").and_then(|m| Some(m * 100.0 / g["maxmem"].as_f64().filter(|x| *x > 0.0)?)), 101.0),
                    amount(num("net"), per),
                    opt(g["uptime"].as_i64().filter(|_| on).map(span)),
                    txt(g["vmid"].to_string()),
                    amount(g["maxdisk"].as_f64().filter(|d| *d > 0.0), bytes),
                    amount(g["maxmem"].as_f64(), bytes),
                    txt(if g["type"] == "lxc" { "LXC" } else { "VM" }),
                ],
                go: Some(Go::Page(format!("/machines/{}", machine_of(v, i, g)))),
                tracks: [(0, "cpu", Unit::Pct), (1, "mem", Unit::Pct), (2, "net", Unit::Rate)]
                    .map(|(c, k, u)| track(c, format!("proxmox:{}:vm:{}:{k}", i["id"], g["vmid"]), u))
                    .into(),
            }
        })
        .collect();
    let stores = arr(&live["storages"])
        .filter(|s| s["node"] == n["node"])
        .map(|s| {
            let ok = s["status"] == "available";
            let (u, m) = (s["disk"].as_f64(), s["maxdisk"].as_f64());
            Row {
                key: text_of(&s["storage"]),
                name: text_of(&s["storage"]),
                tone: if ok { 0 } else { 2 },
                word: if ok { t("En ligne", "Online") } else { t("Absent", "Missing") }.into(),
                cells: vec![
                    part(ratio(&s["disk"], &s["maxdisk"]), crate::parts::store_limit(i, s)),
                    amount(m, bytes),
                    amount(u.zip(m).map(|(u, m)| m - u), bytes),
                    amount(u, bytes),
                    txt(text_of(&s["type"])),
                ],
                go: None,
                tracks: vec![track(0, format!("proxmox:{}:store:{}:{}", i["id"], text_of(&s["node"]), text_of(&s["storage"])), Unit::Pct)],
            }
        })
        .collect();
    let disks = arr(&n["disks"])
        .map(|k| {
            let h = text_of(&k["health"]);
            let ok = matches!(h.as_str(), "PASSED" | "OK");
            Row {
                key: text_of(&k["dev"]),
                name: text_of(&k["dev"]).trim_start_matches("/dev/").to_owned(),
                tone: if ok {
                    0
                } else if h == "FAILED" {
                    2
                } else {
                    1
                },
                word: if ok {
                    t("Sain", "Healthy").into()
                } else if h == "FAILED" {
                    t("En panne", "Failing").into()
                } else {
                    t("Sans avis", "No verdict").into()
                },
                cells: vec![txt(text_of(&k["model"])), amount(k["size"].as_f64(), size), part(k["wearout"].as_f64().map(|w| 100.0 - w), 90.0)],
                go: None,
                tracks: vec![],
            }
        })
        .collect();
    let tasks = arr(&live["tasks"])
        .filter(|x| x["node"] == n["node"])
        .take(15)
        .map(|x| {
            let s = text_of(&x["status"]);
            let run = s.is_empty() || s == "RUNNING";
            Row {
                key: text_of(&x["upid"]),
                name: format!("{} {}", text_of(&x["type"]), text_of(&x["id"])).trim().to_owned(),
                tone: if run {
                    1
                } else if s == "OK" {
                    0
                } else {
                    2
                },
                word: if run {
                    t("En cours", "Running").into()
                } else if s == "OK" {
                    t("Réussie", "Done").into()
                } else {
                    t("Erreur", "Error").into()
                },
                cells: vec![txt(when(&x["start"])), opt(x["end"].as_i64().zip(x["start"].as_i64()).map(|(e, s)| span(e - s))), txt(text_of(&x["user"]))],
                go: None,
                tracks: vec![],
            }
        })
        .collect();
    let version = text_of(&d["pveversion"]);
    // Proxmox ne donne à distance que le total : chaque cœur vient de son agent.
    let by_core =
        host_agent(v, i, &text_of(&n["node"])).and_then(|m| each_core(&m["live"]["data"]["system"]["cores"], &format!("agent:{}:", text_of(&m["id"]))));
    let mut l = vec![
        used_cpu(&n["cpu"], cores, format!("{at}cpu")),
        full("mem", t("Mémoire", "Memory"), &n["mem"], &n["maxmem"], bytes, format!("{at}mem"), 95.0),
        fact(
            "wait",
            t("Attente du disque", "Disk wait"),
            Val::Pct {
                p: p(&d["wait"], 100.0),
                detail: d["wait"].as_f64().map(|w| format!("{:.2} %", w * 100.0)).unwrap_or_default(),
                series: format!("{at}wait"),
                over: 30.0,
            },
        ),
        load(&d["loadavg"], format!("{at}load")),
        full("root", t("Disque système", "System disk"), &d["rootfs"]["used"], &d["rootfs"]["total"], bytes, format!("{at}root"), 90.0),
        full("swap", "Swap", &d["swap"]["used"], &d["swap"]["total"], bytes, format!("{at}swap"), 90.0),
        net(t("Réseau", "Network"), r["netin"].as_f64(), r["netout"].as_f64(), &at),
        wait("pcpu", t("Pression du processeur", "CPU pressure"), "pressurecpusome"),
        wait("pio", t("Pression des disques", "Disk pressure"), "pressureiosome"),
        wait("pmem", t("Pression de la mémoire", "Memory pressure"), "pressurememorysome"),
        text("ksm", t("Partage KSM", "KSM sharing"), d["ksm"].as_f64().map(bytes).unwrap_or_default()),
        text(
            "model",
            t("Modèle", "Model"),
            match cores.as_i64() {
                Some(c) => format!("{c} × {}", text_of(&d["cpuinfo"])),
                None => text_of(&d["cpuinfo"]),
            },
        ),
        text("kernel", t("Noyau", "Kernel"), text_of(&d["kernel"])),
        text("version", "Version", version.split('/').nth(1).map(|v| format!("Proxmox VE {v}")).unwrap_or_default()),
        text("boot", t("Démarrage", "Boot mode"), text_of(&d["boot"]).to_uppercase()),
        uptime(&n["uptime"]),
        list(
            "vms",
            t("Machines virtuelles", "Guests"),
            &[
                ("cpu", t("Processeur", "CPU")),
                ("mem", t("Mémoire", "Memory")),
                ("net", t("Réseau", "Network")),
                ("up", t("Depuis", "For")),
                ("id", t("Numéro", "Number")),
                ("disk", t("Disque", "Disk")),
                ("ram", t("Mémoire donnée", "Memory given")),
                ("type", "Type"),
            ],
            2,
            vms,
        ),
        list(
            "stores",
            t("Stockages", "Storages"),
            &[("p", t("Rempli", "Full")), ("size", t("Taille", "Size")), ("free", t("Libre", "Free")), ("used", t("Utilisé", "Used")), ("type", "Type")],
            2,
            stores,
        ),
        list(
            "disks",
            t("Disques physiques", "Physical disks"),
            &[("model", t("Modèle", "Model")), ("size", t("Taille", "Size")), ("wear", t("Usure", "Wear"))],
            2,
            disks,
        ),
        list("tasks", t("Dernières tâches", "Latest tasks"), &[("at", t("Quand", "When")), ("for", t("Durée", "Duration")), ("who", t("Par", "By"))], 1, tasks),
    ];
    l.extend(by_core);
    l
}

/// Une VM sans agent : ce que Proxmox en sait.
fn guest(i: &Value, g: &Value) -> Vec<Fact> {
    let at = format!("proxmox:{}:vm:{}:", i["id"], g["vmid"]);
    let on = g["status"] == "running";
    let live = |k: &str| if on { g[k].clone() } else { Value::Null };
    vec![
        used_cpu(&live("cpu"), &g["maxcpu"], format!("{at}cpu")),
        full("mem", t("Mémoire", "Memory"), &live("mem"), &g["maxmem"], bytes, format!("{at}mem"), 95.0),
        fact(
            "net",
            t("Réseau", "Network"),
            Val::Num {
                text: dash(live("net").as_f64().map(per)),
                detail: t("reçoit et envoie", "in and out").into(),
                unit: Unit::Rate,
                series: vec![(format!("{at}net"), "")],
            },
        ),
        text("state", t("État", "State"), if on { t("En marche", "Running") } else { t("Arrêtée", "Off") }),
        uptime(&live("uptime")),
        text("size", t("Taille du disque", "Disk size"), g["maxdisk"].as_f64().filter(|d| *d > 0.0).map(bytes).unwrap_or_default()),
        text("id", t("Numéro", "Number"), g["vmid"].to_string()),
        text("host", t("Sur", "On"), text_of(&g["node"])),
    ]
}

/// Processeur donné de 0 à 1, comme Proxmox.
fn used_cpu(p: &Value, cores: &Value, series: String) -> Fact {
    let p = p.as_f64().map(|p| (p * 100.0).clamp(0.0, 100.0));
    let detail = p.zip(cores.as_i64()).map(|(p, c)| format!("{p:.0} % {} {c} {}", t("de", "of"), t("cœurs", "cores"))).unwrap_or_default();
    fact("cpu", t("Processeur", "CPU"), Val::Pct { p, detail, series, over: 95.0 })
}

/// Clé de la page d'une VM : sa machine reliée, sinon elle-même.
fn machine_of(v: &Value, i: &Value, g: &Value) -> String {
    let at = format!("{}/{}", i["id"], g["vmid"]);
    let mine = arr(&v["machines"]).find(|m| m["at"] == at.as_str()).map(|m| text_of(&m["id"]));
    let wall = || arr(&v["integrations"]).find(|x| x["at"] == at.as_str()).map(|x| format!("i:{}", x["id"]));
    mine.or_else(wall).unwrap_or(format!("g:{at}"))
}

/// Mot de l'état d'un pool ZFS.
pub fn pool_word(p: &Value) -> String {
    match p["status"].as_str() {
        Some("ONLINE") if p["healthy"] == false || p["warning"] == true => t("À regarder", "Needs a look").into(),
        Some("ONLINE") => t("En ligne", "Online").into(),
        Some("DEGRADED") => t("Dégradé", "Degraded").into(),
        Some("FAULTED" | "UNAVAIL" | "REMOVED" | "SUSPENDED") => t("En panne", "Failed").into(),
        Some("OFFLINE") => t("Hors ligne", "Offline").into(),
        _ => text_of(&p["status"]),
    }
}

pub fn pool_bad(p: &Value) -> bool {
    p["status"] != "ONLINE" || p["healthy"] == false || p["warning"] == true
}

/// Mot de l'état d'une application.
pub fn app_word(a: &Value) -> String {
    match a["state"].as_str() {
        Some("RUNNING") => t("En marche", "Running").into(),
        Some("STOPPED") => t("Arrêtée", "Stopped").into(),
        Some("CRASHED" | "ERROR") => t("Plantée", "Crashed").into(),
        Some("DEPLOYING") => t("Démarre…", "Starting…").into(),
        Some("STOPPING") => t("S'arrête…", "Stopping…").into(),
        _ => text_of(&a["state"]),
    }
}

fn truenas(i: &Value) -> Vec<Fact> {
    let d = &i["live"]["data"];
    let at = format!("truenas:{}:", i["id"]);
    let page = || Some(Go::Page(format!("/machines/i:{}", i["id"])));
    let limits = &i["config"]["limits"];
    let hot = infra_proto::state::limit(limits, "*temp", "", &Value::Null);
    let row = |key: String, tone: u8, word: String, cells: Vec<Cell>, tracks: Vec<Track>| Row { name: key.clone(), key, tone, word, cells, go: page(), tracks };
    let pools = arr(&d["pools"]).map(|p| {
        let n = text_of(&p["name"]);
        let over = infra_proto::state::limit(limits, "*storage", &n, &Value::Null);
        let busy = p["scan"]["state"] == "SCANNING";
        let scan = if busy {
            format!(
                "{} {:.0} %",
                if p["scan"]["what"] == "RESILVER" { t("Reconstruction", "Resilver") } else { t("Vérification", "Scrub") },
                p["scan"]["pct"].as_f64().unwrap_or(0.0)
            )
        } else {
            String::new()
        };
        let cells = vec![part(ratio(&p["used"], &p["size"]), over), amount(p["used"].as_f64(), bytes), amount(p["size"].as_f64(), bytes), txt(scan)];
        row(n.clone(), if pool_bad(p) { 2 } else { 0 }, pool_word(p), cells, vec![track(0, format!("{at}pool:{n}"), Unit::Pct)])
    });
    let mut l = vec![list(
        "pools",
        t("Pools", "Pools"),
        &[("used", t("Rempli", "Full")), ("taken", t("Utilisé", "Used")), ("size", t("Taille", "Size")), ("scan", t("Vérification", "Scrub"))],
        2,
        pools.collect(),
    )];
    if d["cpu"].is_number() {
        let c = serde_json::json!(d["cpu"].as_f64().map(|p| p / 100.0));
        l.push(used_cpu(&c, &d["system"]["cores"], format!("{at}cpu")));
    }
    if d["memory"].is_object() {
        l.push(full("mem", t("Mémoire", "Memory"), &d["memory"]["used"], &d["memory"]["total"], bytes, format!("{at}mem"), 95.0));
        l.push(text("arc", t("Cache ZFS", "ZFS cache"), d["memory"]["arc"].as_f64().map(bytes).unwrap_or_default()));
    }
    if d["net"]["in"].is_number() {
        l.push(net(t("Réseau", "Network"), d["net"]["in"].as_f64(), d["net"]["out"].as_f64(), &at));
    }
    let disks = arr(&d["disks"]).map(|k| {
        let n = text_of(&k["name"]);
        let too = k["temp"].as_f64().is_some_and(|t| t > hot);
        let cells =
            vec![amount(k["temp"].as_f64(), |t| format!("{t:.0} °C")), txt(text_of(&k["pool"])), amount(k["size"].as_f64(), bytes), txt(text_of(&k["model"]))];
        let word = if too { t("Trop chaud", "Too hot") } else { "" };
        row(
            n.clone(),
            if too { 2 } else { 0 },
            word.into(),
            cells,
            if k["temp"].is_number() { vec![track(0, format!("{at}temp:{n}"), Unit::Plain)] } else { vec![] },
        )
    });
    l.push(list(
        "disks",
        t("Disques", "Disks"),
        &[("temp", "°C"), ("pool", "Pool"), ("size", t("Taille", "Size")), ("model", t("Modèle", "Model"))],
        2,
        disks.collect(),
    ));
    // Sans application, rien n'en parle.
    if arr(&d["apps"]).next().is_some() {
        let apps = arr(&d["apps"]).map(|x| {
            let tone = match x["state"].as_str() {
                Some("CRASHED" | "ERROR") => 2,
                Some("STOPPED") => 1,
                _ => 0,
            };
            let new = if x["update"] == true { t("Mise à jour", "Update") } else { "" };
            row(text_of(&x["name"]), tone, app_word(x), vec![txt(text_of(&x["version"])), txt(new)], vec![])
        });
        l.push(list("apps", t("Applications", "Apps"), &[("version", "Version"), ("new", t("Nouveau", "New"))], 1, apps.collect()));
    }
    if d["alerts"].is_array() {
        l.push(fact(
            "bells",
            t("Alertes de TrueNAS", "TrueNAS alerts"),
            Val::Say { good: t("Aucune alerte", "No alerts"), bad: arr(&d["alerts"]).map(|x| text_of(&x["text"])).collect() },
        ));
    }
    if d["cpu_temp"].is_number() {
        l.push(text("hot", t("Température du processeur", "CPU temperature"), d["cpu_temp"].as_f64().map(|t| format!("{t:.0} °C")).unwrap_or_default()));
    }
    l.push(text("version", "Version", d["system"]["version"].as_str().map(|v| format!("TrueNAS {}", v.trim_start_matches("TrueNAS-"))).unwrap_or_default()));
    l.push(text("updates", t("Mises à jour", "Updates"), d["update"].as_str().unwrap_or(t("Aucune", "None"))));
    l.push(uptime(&d["system"]["uptime"]));
    l
}

fn opnsense(v: &Value, i: &Value) -> Vec<Fact> {
    let d = &i["live"]["data"];
    let at = format!("opnsense:{}:", i["id"]);
    let vm = wall_vm(v, i);
    let page = || Some(Go::Page(format!("/machines/i:{}", i["id"])));
    let gateways: Vec<Row> = arr(&d["gateways"])
        .map(|g| {
            let up = g["up"] == true;
            let label = text_of(&g["label"]);
            Row {
                key: text_of(&g["name"]),
                name: text_of(&g["name"]),
                tone: if up { 0 } else { 2 },
                word: if !up {
                    t("Hors ligne", "Offline").into()
                } else if g["status"] == "none" || label.is_empty() {
                    t("En ligne", "Online").into()
                } else {
                    label
                },
                cells: vec![
                    amount(g["delay"].as_f64(), ms),
                    part(g["loss"].as_f64(), 10.0),
                    amount(g["jitter"].as_f64(), ms),
                    txt(text_of(&g["address"]).replace('~', "")),
                    txt(text_of(&g["monitor"]).replace('~', "")),
                ],
                go: page(),
                // En ligne sans délai : OPNsense ne surveille pas cette passerelle.
                tracks: if !up || g["delay"].is_number() {
                    let s = |k: &str| format!("{at}gw:{}:{k}", text_of(&g["name"]));
                    vec![track(0, s("delay"), Unit::Ms), track(1, s("loss"), Unit::Pct)]
                } else {
                    vec![]
                },
            }
        })
        .collect();
    let main = arr(&d["gateways"]).find(|g| g["delay"].is_number());
    let mut vpn: Vec<Row> = arr(&d["wireguard"])
        .map(|w| {
            let on = w["status"] == "online";
            let seen = w["handshake"].as_i64().filter(|h| *h > 0);
            Row {
                key: text_of(&w["name"]),
                name: text_of(&w["name"]),
                tone: u8::from(!on),
                word: if on { t("En ligne", "Online") } else { t("Absent", "Away") }.into(),
                cells: vec![
                    opt(seen.map(|h| format!("{}{}{}", t("il y a ", ""), span(now() - h), t("", " ago")))),
                    amount(w["rx"].as_f64(), bytes),
                    amount(w["tx"].as_f64(), bytes),
                    txt("WireGuard"),
                    txt(text_of(&w["if"])),
                ],
                go: page(),
                tracks: vec![],
            }
        })
        .collect();
    vpn.extend(arr(&d["openvpn"]).map(|w| {
        let on = w["status"] == "connected" || w["status"] == "ok";
        let mut cells = vec![txt(text_of(&w["since"])), txt(""), txt(""), txt("OpenVPN"), txt("")];
        cells[0].text = dash(w["since"].as_str().filter(|_| on).map(|s| format!("{} {s}", t("depuis", "since"))));
        Row {
            key: format!("ovpn:{}", text_of(&w["id"])),
            name: text_of(&w["name"]),
            tone: u8::from(!on),
            word: if on { t("En ligne", "Online") } else { t("Absent", "Away") }.into(),
            cells,
            go: page(),
            tracks: vec![],
        }
    }));
    let ifs: Vec<&Value> = arr(&d["traffic"]["ifs"]).collect();
    let wan = ifs.iter().find(|x| x["id"] == "wan").or(ifs.first());
    let cards = ifs
        .iter()
        .map(|x| Row {
            key: text_of(&x["id"]),
            name: text_of(&x["name"]),
            tone: 0,
            word: String::new(),
            cells: vec![
                amount(x["in"].as_f64(), per),
                amount(x["out"].as_f64(), per),
                amount(x["rx"].as_f64(), bytes),
                amount(x["tx"].as_f64(), bytes),
                txt(text_of(&x["device"])),
            ],
            go: page(),
            tracks: [(0, "in"), (1, "out")].map(|(c, k)| track(c, format!("{at}if:{}:{k}", text_of(&x["id"])), Unit::Rate)).into(),
        })
        .collect();
    let carp: Vec<String> = arr(&d["carp"]).map(|c| text_of(if c["status_txt"].is_string() { &c["status_txt"] } else { &c["status"] })).collect();
    let (fw, mem, disk) = (&d["firmware"], &d["memory"], &d["disk"]);
    let updates = fw["updates"].as_i64().unwrap_or(0);
    let mut l = vec![list(
        "gw",
        t("Passerelles", "Gateways"),
        &[
            ("delay", t("Délai", "Delay")),
            ("loss", t("Perte", "Loss")),
            ("jitter", t("Écart", "Jitter")),
            ("addr", t("Adresse", "Address")),
            ("monitor", t("Surveillée par", "Checked with")),
        ],
        2,
        gateways,
    )];
    if let Some(g) = main {
        l.push(fact(
            "delay",
            t("Délai Internet", "Internet delay"),
            Val::Num {
                text: g["delay"].as_f64().map(ms).unwrap_or_default(),
                detail: g["loss"].as_f64().map(|p| format!("{p:.0} % {}", t("de perte", "loss"))).unwrap_or_default(),
                unit: Unit::Ms,
                series: vec![(format!("{at}gw:{}:delay", text_of(&g["name"])), "")],
            },
        ));
    }
    if let Some(w) = wan {
        l.push(net(t("Trafic Internet", "Internet traffic"), w["in"].as_f64(), w["out"].as_f64(), ""));
        if let Some(Fact { val: Val::Num { series, .. }, .. }) = l.last_mut() {
            *series = [("in", t("Reçoit", "In")), ("out", t("Envoie", "Out"))].map(|(k, n)| (format!("{at}if:{}:{k}", text_of(&w["id"])), n)).to_vec();
        }
        l.push(list(
            "ifs",
            t("Trafic par réseau", "Traffic per network"),
            &[
                ("in", t("Reçoit", "In")),
                ("out", t("Envoie", "Out")),
                ("rx", t("Reçu en tout", "Total in")),
                ("tx", t("Envoyé en tout", "Total out")),
                ("dev", t("Carte", "Device")),
            ],
            2,
            cards,
        ));
    }
    l.push(list(
        "vpn",
        t("VPN", "VPN"),
        &[("seen", t("Vu", "Seen")), ("rx", t("Reçu", "Received")), ("tx", t("Envoyé", "Sent")), ("type", "Type"), ("if", t("Carte", "Device"))],
        1,
        vpn,
    ));
    if let Some((p, g)) = &vm {
        let c = if g["status"] == "running" { &g["cpu"] } else { &Value::Null };
        l.push(used_cpu(c, &g["maxcpu"], format!("proxmox:{}:vm:{}:cpu", p["id"], g["vmid"])));
    }
    if mem.is_object() {
        l.push(full("mem", t("Mémoire", "Memory"), &mem["used"], &mem["total"], bytes, format!("{at}mem"), 95.0));
    }
    if let Some(p) = disk["pct"].as_f64() {
        l.push(fact(
            "disk",
            t("Disque", "Disk"),
            Val::Pct {
                p: Some(p),
                detail: of(disk["used"].as_str().map(str::to_owned), disk["size"].as_str().map(str::to_owned)),
                series: format!("{at}disk"),
                over: 90.0,
            },
        ));
    }
    if arr(&d["time"]["load"]).next().is_some() {
        l.push(load(&d["time"]["load"], format!("{at}load")));
    }
    if !carp.is_empty() {
        l.push(text("carp", t("Rôle CARP", "CARP role"), carp.join(", ")));
    }
    l.push(text("version", "Version", fw["version"].as_str().map(|v| format!("OPNsense {v}")).unwrap_or_default()));
    l.push(text(
        "updates",
        t("Mises à jour", "Updates"),
        if updates > 0 { format!("{updates} {}", t("en attente", "pending")) } else { t("Aucune", "None").into() },
    ));
    match (vm.as_ref().and_then(|(_, g)| g["uptime"].as_i64()), d["time"]["uptime"].as_str()) {
        (Some(_), _) => l.push(uptime(&vm.as_ref().map(|x| x.1["uptime"].clone()).unwrap_or_default())),
        (None, Some(s)) => l.push(text("up", t("En marche depuis", "Running for"), s)),
        _ => {}
    }
    l
}

fn agent(v: &Value, m: &Value) -> Vec<Fact> {
    let (id, d) = (text_of(&m["id"]), &m["live"]["data"]);
    let s = &d["system"];
    let at = format!("agent:{id}:");
    let unraid = m["mode"] == "unraid";
    let mine: Vec<docker::Container> = docker::all(v).into_iter().filter(|c| c.machine == id).collect();
    let on = mine.iter().filter(|c| c.running).count();
    let total = s["mem_total"].as_f64();
    let taken = total.zip(s["mem_available"].as_f64()).map(|(t, a)| (t - a).max(0.0));
    let cpu = s["cpu_permille"].as_f64().map(|c| c / 10.0);
    let mut l = Vec::new();
    if unraid {
        l.extend(tower(&id, &m["thresholds"], d, &at));
    }
    l.push(fact(
        "cpu",
        t("Processeur", "CPU"),
        Val::Pct {
            p: cpu,
            detail: cpu.zip(s["cpus"].as_i64()).map(|(p, n)| format!("{p:.0} % {} {n} {}", t("de", "of"), t("cœurs", "cores"))).unwrap_or_default(),
            series: format!("{at}cpu"),
            over: 95.0,
        },
    ));
    l.extend(each_core(&s["cores"], &at));
    l.push(full("mem", t("Mémoire", "Memory"), &taken.into(), &s["mem_total"], bytes, format!("{at}mem"), 95.0));
    l.push(load(&s["load"], format!("{at}load")));
    if s["swap_total"].as_f64().unwrap_or(0.0) > 0.0 {
        let u = s["swap_total"].as_f64().zip(s["swap_free"].as_f64()).map(|(t, f)| t - f);
        l.push(full("swap", "Swap", &u.into(), &s["swap_total"], bytes, format!("{at}swap"), 90.0));
    }
    if !unraid {
        let limit = |k: &Value| limit(&m["thresholds"], "*disk", &text_of(&k["mount"]), &Value::Null);
        if let Some(k) = main_disk(&s["disks"], &m["thresholds"]) {
            l.push(full("disk", t("Disque", "Disk"), &k["used"], &k["size"], bytes, format!("{at}disk:{}", text_of(&k["mount"])), limit(k)));
        }
        let rows = arr(&s["disks"])
            .map(|k| {
                let p = ratio(&k["used"], &k["size"]);
                let bad = p.is_some_and(|p| p >= limit(k));
                Row {
                    key: text_of(&k["mount"]),
                    name: text_of(&k["mount"]),
                    tone: if bad { 2 } else { 0 },
                    word: if bad { t("Presque plein", "Almost full") } else { t("Bien", "Fine") }.into(),
                    cells: vec![
                        part(p, limit(k)),
                        amount(k["avail"].as_f64(), bytes),
                        amount(k["size"].as_f64(), bytes),
                        amount(k["used"].as_f64(), bytes),
                        txt(text_of(&k["fs"])),
                        txt(text_of(&k["source"])),
                    ],
                    go: Some(Go::Page(format!("/machines/{id}"))),
                    tracks: vec![track(0, format!("{at}disk:{}", text_of(&k["mount"])), Unit::Pct)],
                }
            })
            .collect();
        l.push(list(
            "fill",
            t("Place par disque", "Space per disk"),
            &[
                ("p", t("Rempli", "Full")),
                ("free", t("Libre", "Free")),
                ("size", t("Taille", "Size")),
                ("used", t("Utilisé", "Used")),
                ("fs", t("Format", "Format")),
                ("dev", t("Appareil", "Device")),
            ],
            2,
            rows,
        ));
        l.push(fact(
            "net",
            t("Réseau", "Network"),
            Val::Num {
                text: dash(s["net"].as_f64().map(per)),
                detail: t("reçoit et envoie", "in and out").into(),
                unit: Unit::Rate,
                series: vec![(format!("{at}net"), "")],
            },
        ));
        if s["apt"].is_object() {
            let (n, sec) = (s["apt"]["count"].as_i64().unwrap_or(0), s["apt"]["security"].as_i64().unwrap_or(0));
            l.push(text(
                "apt",
                t("Mises à jour", "Updates"),
                match (n, sec) {
                    (0, _) => t("À jour", "Up to date").into(),
                    (n, 0) => format!("{n} {}", t("paquets", "packages")),
                    (n, s) => format!("{n} {}, {s} {}", t("paquets", "packages"), t("de sécurité", "security")),
                },
            ));
        }
        l.push(text(
            "reboot",
            t("Redémarrage", "Reboot"),
            if s["reboot_required"] == true { t("À faire", "Needed") } else { t("Pas nécessaire", "Not needed") },
        ));
    }
    if !docker::absent(m) {
        l.push(text(
            "docker",
            t("Conteneurs en marche", "Running containers"),
            match docker::off(m) {
                Some(_) => t("Docker désactivé", "Docker disabled").into(),
                None if mine.is_empty() => String::new(),
                None => format!("{on} {} {}", t("sur", "of"), mine.len()),
            },
        ));
    }
    if docker::off(m).is_none() {
        l.push(list("boxes", t("Conteneurs", "Containers"), &box_cols()[..7], 2, boxes(mine.into_iter())));
    }
    let mounts: Vec<Row> = arr(&d["mounts"]["mounts"])
        .map(|k| {
            let ok = k["state"] == "ok";
            Row {
                key: text_of(&k["path"]),
                name: text_of(&k["path"]),
                tone: if ok { 0 } else { 2 },
                word: if ok { t("Répond", "Answers") } else { t("Ne répond pas", "No answer") }.into(),
                cells: vec![amount(k["ms"].as_f64(), |m| format!("{m:.0} ms"))],
                go: None,
                tracks: vec![],
            }
        })
        .collect();
    if !mounts.is_empty() {
        l.push(list("mounts", t("Dossiers réseau", "Network folders"), &[("ms", t("Réponse", "Answer"))], 1, mounts));
    }
    l.push(uptime(&s["uptime"]));
    l.push(text("os", t("Système", "System"), text_of(&s["os"])));
    l.push(text("kernel", t("Noyau", "Kernel"), text_of(&s["kernel"])));
    l.push(text("host", t("Nom sur le réseau", "Host name"), text_of(&s["hostname"])));
    l
}

fn access(x: &Value) -> String {
    match x.as_str() {
        None => String::new(),
        Some("public") => t("public", "public").into(),
        Some("secure") => t("lecture pour tous", "secure").into(),
        Some("private") => t("privé", "private").into(),
        Some(o) => o.into(),
    }
}

/// Ce que seul Unraid donne.
fn tower(id: &str, own: &Value, d: &Value, at: &str) -> Vec<Fact> {
    let page = || Some(Go::Page(format!("/machines/{id}")));
    let (k, p, s) = (&d["disks"], &d["parity"], &d["server"]);
    let (used, total) = array_space(d);
    let one = |x: &Value| {
        let ((sk, sw), (hk, hw, why)) = (state(x), health(x));
        // L'état dans l'array passe avant SMART quand il est mauvais.
        let (kind, word) = if matches!(sk, "critical" | "warning") { (sk, sw) } else { (hk, hw.to_owned()) };
        let sw_all = state(x).1;
        let c = x["temp"].as_f64().filter(|_| !asleep(x));
        Row {
            key: text_of(&x["name"]),
            name: disk_name(&text_of(&x["name"])),
            tone: match kind {
                "critical" | "warning" => 2,
                "good" => 0,
                _ => 1,
            },
            word,
            cells: vec![
                Cell {
                    text: if asleep(x) { t("en veille", "asleep").into() } else { dash(c.map(|c| format!("{c:.0} °C"))) },
                    n: c,
                    bad: heat(x) > 0 && c.is_some(),
                    ..Cell::default()
                },
                part(ratio(&x["used"], &x["size"]), limit(own, "*disk", &text_of(&x["name"]), &Value::Null)),
                amount(x["free"].as_f64(), size),
                amount(x["used"].as_f64(), size),
                amount(x["capacity"].as_f64().or(x["size"].as_f64()), size),
                amount(x["smart"]["hours"].as_f64(), |h| format!("{h:.0} h")),
                Cell { bad: x["errors"].as_i64().unwrap_or(0) > 0, ..amount(x["errors"].as_f64(), |e| format!("{e:.0}")) },
                txt(why.join(", ")),
                txt(text_of(&x["fs"])),
                txt(text_of(&x["id"])),
                txt(sw_all),
            ],
            go: page(),
            tracks: vec![],
        }
    };
    let cols = [
        ("temp", t("Température", "Temperature")),
        ("p", t("Rempli", "Full")),
        ("free", t("Libre", "Free")),
        ("used", t("Utilisé", "Used")),
        ("size", t("Taille", "Size")),
        ("hours", t("Heures", "Hours")),
        ("errors", t("Erreurs", "Errors")),
        ("smart", "SMART"),
        ("fs", t("Format", "Format")),
        ("model", t("Modèle", "Model")),
        ("state", t("État", "State")),
    ];
    let mut own = own_disks(d);
    own.sort_by_key(|x| (x["type"] != "Parity", x["type"] != "Data"));
    let run = p["running"] == true;
    let done = p["permille"].as_f64().filter(|_| run).map(|p| p / 10.0);
    let errors = if run { &p["errors"] } else { &p["history"][0]["errors"] };
    let bad = problems(d);
    let mut l = vec![
        fact(
            "array",
            "Array",
            Val::Pct {
                p: (total > 0.0).then(|| used * 100.0 / total),
                detail: of(Some(size(used)), Some(size(total))),
                series: format!("{at}array"),
                over: 95.0,
            },
        ),
        text("state", t("État de l'array", "Array state"), if d["array"]["started"] == true { t("Démarré", "Started") } else { t("Arrêté", "Stopped") }),
        text(
            "health",
            t("Santé", "Health"),
            if bad.is_empty() { t("Tout va bien", "All good").into() } else { format!("{} {}", bad.len(), t("à regarder", "to look at")) },
        ),
        list("disks", t("Disques", "Disks"), &cols, 2, own.iter().map(|x| one(x)).collect()),
        list(
            "fill",
            t("Place par disque", "Space per disk"),
            &[&cols[1..5], &[cols[0], cols[8]]].concat(),
            1,
            own.iter()
                .filter(|x| x["size"].as_f64().unwrap_or(0.0) > 0.0)
                .map(|x| {
                    let mut r = one(x);
                    let temp = r.cells[0].clone();
                    let fs = r.cells[8].clone();
                    r.cells = r.cells[1..5].to_vec();
                    r.cells.extend([temp, fs]);
                    r
                })
                .collect(),
        ),
        fact(
            "parity",
            if run { parity_word(&text_of(&p["action"])) } else { t("Vérification de la parité", "Parity check") },
            Val::Pct {
                p: done,
                detail: match (done, p["paused"] == true) {
                    (None, _) => t("au repos", "idle").into(),
                    (Some(x), true) => format!("{x:.1} %, {}", t("en pause", "paused")),
                    (Some(x), _) => format!("{x:.1} %{}", p["eta"].as_i64().map(|e| format!(", {} {}", t("reste", "left:"), span(e))).unwrap_or_default()),
                },
                series: format!("{at}parity"),
                over: 101.0,
            },
        ),
        text("perr", t("Erreurs de parité", "Parity errors"), errors.as_i64().map(|e| e.to_string()).unwrap_or_default()),
        list(
            "past",
            t("Vérifications passées", "Past checks"),
            &[("for", t("Durée", "Duration")), ("speed", t("Vitesse", "Speed")), ("errors", t("Erreurs", "Errors"))],
            2,
            arr(&p["history"])
                .take(10)
                .map(|h| {
                    let e = h["errors"].as_i64().unwrap_or(0);
                    Row {
                        key: text_of(&h["date"]),
                        name: text_of(&h["date"]),
                        tone: if e > 0 { 2 } else { 0 },
                        word: if e > 0 { t("Erreurs", "Errors") } else { t("Sans erreur", "Clean") }.into(),
                        cells: vec![opt(h["duration"].as_i64().map(span)), txt(past_speed(h)), txt(e.to_string())],
                        go: page(),
                        tracks: vec![],
                    }
                })
                .collect(),
        ),
    ];
    l.push(fact(
        "look",
        t("Ce qui va, ce qui ne va pas", "What is fine, what is not"),
        Val::Say { good: t("Tous les disques répondent et rien n'est à signaler.", "All disks answer and there is nothing to report."), bad },
    ));
    let num = |key, name, text: String, detail: String| fact(key, name, Val::Num { text, detail, unit: Unit::Plain, series: vec![] });
    l.push(num("ndisks", t("Nombre de disques", "Number of disks"), own.len().to_string(), disk_count(d)));
    if let Some((c, n)) = hottest(d) {
        l.push(num("hot", t("Le plus chaud", "Hottest"), format!("{c} °C"), n));
    }
    l.push(list(
        "adisks",
        t("Disques de l'array", "Array disks"),
        &cols,
        2,
        own.iter().filter(|x| x["type"] == "Parity" || x["type"] == "Data").map(|x| one(x)).collect(),
    ));
    let inside: Vec<Row> = own.iter().filter(|x| x["type"] != "Parity" && x["type"] != "Data").map(|x| one(x)).collect();
    if !inside.is_empty() {
        l.push(list("pdisks", t("Disques du cache", "Cache disks"), &cols, 2, inside));
    }
    let pools: Vec<Row> = arr(&k["pools"])
        .map(|x| {
            let (kind, word) = pool_state(x);
            let e = x["errors"].as_i64().unwrap_or(0);
            Row {
                key: text_of(&x["name"]),
                name: disk_name(&text_of(&x["name"])),
                tone: if kind == "good" && e == 0 { 0 } else { 2 },
                word,
                cells: vec![
                    part(ratio(&x["used"], &x["size"]), 90.0),
                    amount(x["used"].as_f64(), size),
                    amount(x["size"].as_f64(), size),
                    Cell { bad: e > 0, ..txt(e.to_string()) },
                ],
                go: page(),
                tracks: vec![],
            }
        })
        .collect();
    if !pools.is_empty() {
        l.push(list(
            "pools",
            t("Cache et pools", "Cache and pools"),
            &[("p", t("Rempli", "Full")), ("used", t("Utilisé", "Used")), ("size", t("Taille", "Size")), ("errors", t("Erreurs", "Errors"))],
            3,
            pools,
        ));
    }
    // La parité, morceau par morceau.
    l.push(text("pstate", t("État de la parité", "Parity state"), parity_state(d).1));
    if run {
        l.push(text(
            "pspeed",
            t("Vitesse", "Speed"),
            p["speed"].as_f64().filter(|_| p["paused"] != true).map(|s| format!("{}/s", size(s))).unwrap_or_default(),
        ));
        l.push(text("psince", t("Commencée", "Started"), p["since"].as_i64().filter(|s| *s > 0).map(|s| when(&s.into())).unwrap_or_default()));
        l.push(text(
            "pend",
            t("Fin prévue", "Estimated end"),
            p["eta"].as_i64().filter(|_| p["paused"] != true).map(|e| when(&(now() + e).into())).unwrap_or_default(),
        ));
    } else {
        let h = &p["history"][0];
        l.push(text("pspeed", t("Vitesse", "Speed"), past_speed(h)));
        l.push(text("psince", t("Dernière vérification", "Last check"), text_of(&h["date"])));
        l.push(text("pend", t("Durée", "Duration"), h["duration"].as_i64().map(span).unwrap_or_default()));
    }
    if let Some((action, label)) = parity_act(d) {
        l.push(fact("pact", label, Val::Act { id: id.to_owned(), action }));
    }
    let cache: Vec<&Value> = arr(&k["disks"]).filter(|x| x["type"] == "Cache").collect();
    let sum = |f: &str| cache.iter().filter_map(|x| x[f].as_f64()).sum::<f64>();
    if sum("size") > 0.0 {
        l.push(full("cache", "Cache", &sum("used").into(), &sum("size").into(), size, format!("{at}cache"), 90.0));
    }
    l.push(list(
        "shares",
        t("Partages", "Shares"),
        &[
            ("free", t("Libre", "Free")),
            ("on", t("Rangé sur", "Stored on")),
            ("smb", "SMB"),
            ("nfs", "NFS"),
            ("open", t("Fichiers ouverts", "Open files")),
            ("note", "Description"),
        ],
        2,
        arr(&d["shares"]["shares"])
            .map(|x| {
                let (smb, nfs) = (access(&x["smb"]["security"]), access(&x["nfs_security"]));
                let open = x["smb"]["security"] == "public" || x["nfs_security"] == "public";
                let shut = smb.is_empty() && nfs.is_empty();
                Row {
                    key: text_of(&x["name"]),
                    name: text_of(&x["name"]),
                    tone: if open { 2 } else { u8::from(shut) },
                    word: if open {
                        t("Public", "Public")
                    } else if shut {
                        t("Pas partagé", "Not shared")
                    } else {
                        t("Protégé", "Protected")
                    }
                    .into(),
                    cells: vec![
                        amount(x["free"].as_f64(), size),
                        txt(kept_on(x)),
                        txt(smb),
                        txt(nfs),
                        amount(x["streams"].as_f64(), |n| format!("{n:.0}")),
                        txt(text_of(&x["comment"])),
                    ],
                    go: page(),
                    tracks: vec![],
                }
            })
            .collect(),
    ));
    let extra: Vec<Row> = arr(&k["unassigned"]).map(one).collect();
    if !extra.is_empty() {
        l.push(list("spare", t("Disques non assignés", "Unassigned devices"), &cols, 1, extra));
    }
    l.push(list(
        "users",
        t("Utilisateurs", "Users"),
        &[("write", t("Écrit dans", "Writes to")), ("read", t("Lit", "Reads")), ("note", "Description")],
        2,
        arr(&s["users"])
            .map(|u| {
                let open = u["password"] == false;
                let n = |k: &str| opt(u[k].as_i64().map(|n| format!("{n} {}", if n > 1 { t("partages", "shares") } else { t("partage", "share") })));
                Row {
                    key: text_of(&u["name"]),
                    name: text_of(&u["name"]),
                    tone: if open { 2 } else { 0 },
                    word: if open { t("Sans mot de passe", "No password") } else { t("Protégé", "Protected") }.into(),
                    cells: vec![n("write"), n("read"), txt(text_of(&u["desc"]))],
                    go: page(),
                    tracks: vec![],
                }
            })
            .collect(),
    ));
    let ports: Vec<Value> = arr(&s["ports"]).cloned().collect();
    if !ports.is_empty() {
        l.push(net(t("Réseau", "Network"), Some(ports_total(&ports, "rx")), Some(ports_total(&ports, "tx")), at));
        l.push(list(
            "ports",
            t("Cartes réseau", "Network cards"),
            &[("in", t("Reçoit", "In")), ("out", t("Envoie", "Out")), ("speed", t("Vitesse", "Speed")), ("errors", t("Erreurs", "Errors"))],
            2,
            ports
                .iter()
                .map(|x| {
                    let up = x["up"] == true;
                    Row {
                        key: text_of(&x["name"]),
                        name: text_of(&x["name"]),
                        tone: u8::from(!up),
                        word: if up { t("Branchée", "Up") } else { t("Débranchée", "Down") }.into(),
                        cells: vec![
                            amount(x["rx"].as_f64(), per),
                            amount(x["tx"].as_f64(), per),
                            opt(x["speed"].as_i64().map(|s| if s >= 1000 { format!("{} Gb/s", s as f64 / 1000.0) } else { format!("{s} Mb/s") })),
                            txt(text_of(&x["errors"])),
                        ],
                        go: page(),
                        tracks: vec![],
                    }
                })
                .collect(),
        ));
    }
    l.extend(each_core(&s["cores"], at));
    l.push(full("flash", t("Clé USB d'Unraid", "Unraid flash drive"), &s["flash"]["used"], &s["flash"]["size"], size, String::new(), 90.0));
    l.push(full("log", t("Journal", "Log"), &s["log"]["used"], &s["log"]["size"], bytes, String::new(), 80.0));
    if s["docker"].is_object() {
        l.push(full("image", t("Image disque de Docker", "Docker disk image"), &s["docker"]["used"], &s["docker"]["size"], bytes, String::new(), 85.0));
    }
    l.push(text(
        "version",
        "Version",
        format!("Unraid {} {}", text_of(if s["version"].is_string() { &s["version"] } else { &d["array"]["version"] }), text_of(&s["license"])),
    ));
    l.push(text("chip", t("Modèle du processeur", "CPU model"), text_of(&s["cpu"])));
    l.push(text("board", t("Carte mère", "Motherboard"), text_of(&s["board"])));
    l.push(text("bios", "BIOS", [text_of(&s["bios"]), text_of(&s["bios_date"])].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", ")));
    l.push(text("sname", t("Nom du serveur", "Server name"), text_of(&d["array"]["name"])));
    l.push(text("sdesc", "Description", text_of(&s["comment"])));
    l.push(text("smodel", t("Modèle", "Model"), text_of(&s["model"])));
    l.push(text("mover", t("Rangement du cache", "Mover"), if s["mover"] == true { t("En cours", "Running") } else { t("Au repos", "Idle") }));
    l.push(text("memuse", t("Dans la mémoire", "In memory"), memory_use(d).iter().map(|(n, w)| format!("{} {w}", bytes(*n))).collect::<Vec<_>>().join(" · ")));
    l
}

fn general(a: App, v: &Value) -> Vec<Fact> {
    let go = |s: &str| Some(Go::Page(s.to_owned()));
    let alerts: Vec<Row> = arr(&v["alerts"])
        .filter(|x| x["acked"].is_null())
        .map(|x| {
            let grave = x["severity"].as_i64().unwrap_or(0) >= 2;
            Row {
                key: x["id"].to_string(),
                name: text_of(&x["title"]),
                tone: 2,
                word: if grave { t("Grave", "Serious") } else { t("À voir", "To see") }.into(),
                cells: vec![opt(x["opened"].as_i64().map(|o| span(now() - o))), txt(text_of(&x["body"]))],
                go: go("/alerts"),
                tracks: vec![],
            }
        })
        .collect();
    let u = a.feed("/api/updates", 60.0).get();
    let mut updates: Vec<Row> = arr(&u["images"])
        .filter(|x| x["status"] == "update")
        .map(|x| {
            let s = text_of(&x["image"]);
            let used: Vec<String> = arr(&x["uses"]).map(|u| text_of(&u["container"])).collect();
            Row {
                key: s.clone(),
                name: s.rsplit('/').next().unwrap_or(&s).to_owned(),
                tone: 2,
                word: t("À mettre à jour", "Update available").into(),
                cells: vec![txt("Image"), txt(used.join(", "))],
                go: go("/updates"),
                tracks: vec![],
            }
        })
        .collect();
    updates.extend(arr(&v["machines"]).filter(|m| m["live"]["data"]["system"]["apt"]["count"].as_i64().unwrap_or(0) > 0).map(|m| Row {
        key: text_of(&m["id"]),
        name: text_of(&m["name"]),
        tone: 2,
        word: format!("{} {}", m["live"]["data"]["system"]["apt"]["count"], t("paquets", "packages")),
        cells: vec![txt(t("Système", "System")), txt("")],
        go: go("/updates"),
        tracks: vec![],
    }));
    let machines = arr(&v["machines"])
        .filter(|m| m["state"] == "active" && m["mode"] != "proxmox")
        .map(|m| {
            let p = m["power"].as_str().unwrap_or("wait");
            let s = if p == "on" { &m["live"]["data"]["system"] } else { &Value::Null };
            let disk = main_disk(&s["disks"], &m["thresholds"]);
            let over = disk.map_or(90.0, |k| limit(&m["thresholds"], "*disk", &text_of(&k["mount"]), &Value::Null));
            Row {
                key: text_of(&m["id"]),
                name: text_of(&m["name"]),
                tone: if p == "on" {
                    0
                } else if p == "mute" {
                    2
                } else {
                    1
                },
                word: power_word(p).into(),
                cells: vec![
                    part(s["cpu_permille"].as_f64().map(|c| c / 10.0), 95.0),
                    part(s["mem_total"].as_f64().filter(|t| *t > 0.0).zip(s["mem_available"].as_f64()).map(|(t, a)| (t - a) * 100.0 / t), 95.0),
                    part(disk.and_then(|k| ratio(&k["used"], &k["size"])), over),
                    amount(s["net"].as_f64(), per),
                    opt(s["uptime"].as_i64().map(span)),
                    txt(text_of(&m["live"]["data"]["system"]["os"])),
                ],
                go: Some(Go::Page(format!("/machines/{}", text_of(&m["id"])))),
                tracks: [(0, "cpu", Unit::Pct), (1, "mem", Unit::Pct), (3, "net", Unit::Rate)]
                    .map(|(c, k, u)| track(c, format!("agent:{}:{k}", text_of(&m["id"])), u))
                    .into(),
            }
        })
        .collect();
    let calls = if arr(&v["probes"]).next().is_some() { a.feed("/api/alerts?limit=300", 60.0).get() } else { Value::Null };
    let sites = arr(&v["probes"])
        .filter(|p| p["active"] != 0)
        .map(|p| {
            let up = p["live"]["ok"] == true;
            let wait = !up && p["live"]["error"].is_null();
            Row {
                key: p["id"].to_string(),
                name: text_of(&p["name"]),
                tone: if up {
                    0
                } else if wait {
                    1
                } else {
                    2
                },
                word: if up {
                    t("En ligne", "Online")
                } else if wait {
                    t("En attente", "Waiting")
                } else {
                    t("Ne répond pas", "No answer")
                }
                .into(),
                cells: vec![
                    amount(p["live"]["data"]["ms"].as_f64(), |m| format!("{m:.0} ms")),
                    txt(text_of(&p["url"])),
                    txt(p["status"].to_string().replace("null", "")),
                    opt(p["live"]["down_since"].as_i64().map(|d| span(now() - d))),
                    Cell { days: parts::past(p, &calls), ..Cell::default() },
                ],
                go: go("/settings/sites"),
                tracks: vec![track(0, format!("probe:{}:ms", p["id"]), Unit::Ms)],
            }
        })
        .collect();
    let apps = a
        .links()
        .into_iter()
        .filter(|l| !l.1.url.is_empty())
        .filter_map(|(k, l)| {
            let (m, c) = k.split_once('/')?;
            let on = docker::all(v).iter().any(|x| x.machine == m && x.name == c && x.running);
            Some(Row {
                key: k.clone(),
                name: c.to_owned(),
                tone: u8::from(!on),
                word: if on { t("En marche", "Running") } else { t("Arrêtée", "Off") }.into(),
                cells: vec![txt(l.url.split("//").nth(1).unwrap_or("").trim_end_matches('/').to_owned())],
                go: Some(Go::Container(m.into(), c.into())),
                tracks: vec![],
            })
        })
        .collect();
    let log = a.feed("/api/audit?limit=30", 30.0).get();
    let log = arr(&log["entries"])
        .take(20)
        .map(|e| {
            let (n, d) = parts::log_line(e);
            let ok = !matches!(e["result"].as_str(), Some("refused" | "failed" | "error"));
            Row {
                key: e["seq"].to_string(),
                name: n,
                tone: if ok { 0 } else { 2 },
                word: if ok { String::new() } else { t("Refusé", "Refused").into() },
                cells: vec![txt(when(&e["ts"])), txt(d)],
                go: go("/audit"),
                tracks: vec![],
            }
        })
        .collect();
    vec![
        list(
            "machines",
            t("Mes machines", "My machines"),
            &[
                ("cpu", t("Processeur", "CPU")),
                ("mem", t("Mémoire", "Memory")),
                ("disk", t("Disque", "Disk")),
                ("net", t("Réseau", "Network")),
                ("up", t("Depuis", "For")),
                ("os", t("Système", "System")),
            ],
            3,
            machines,
        ),
        fact("compare", t("Comparer mes machines", "Compare my machines"), Val::Part(Kind::Chart)),
        list("boxes", t("Tous les conteneurs", "All containers"), &box_cols(), 2, boxes(docker::all(v).into_iter())),
        list("alerts", t("Alertes", "Alerts"), &[("for", t("Depuis", "For")), ("body", t("Détail", "Detail"))], 1, alerts),
        list("updates", t("Mises à jour", "Updates"), &[("type", "Type"), ("used", t("Utilisée par", "Used by"))], 1, updates),
        list(
            "sites",
            t("Sites surveillés", "Watched sites"),
            &[
                ("ms", t("Réponse", "Answer")),
                ("url", t("Adresse", "Address")),
                ("code", t("Code attendu", "Expected code")),
                ("down", t("En panne depuis", "Down for")),
                ("past", t("Coupures sur 30 jours", "Outages over 30 days")),
            ],
            1,
            sites,
        ),
        list("apps", t("Applis", "Apps"), &[("url", t("Adresse", "Address"))], 1, apps),
        list("log", t("Journal", "Log"), &[("at", t("Quand", "When")), ("what", t("Sur quoi", "On what"))], 1, log),
        fact("clock", t("Heure", "Time"), Val::Clock),
        fact("note", "Note", Val::Note),
    ]
}

// --- dessins ------------------------------------------------------------------------------

const DOWN: &str = "…";

/// Dessine une donnée. `edit` : pas de lien, un clic ouvre ses réglages.
/// `rest` : la même donnée sur d'autres machines, pour un seul graphique.
pub fn draw(a: App, d: &Datum, f: &Fact, me: &str, rest: &[(String, Fact)], edit: bool) -> AnyView {
    let name = if d.name.is_empty() { f.name.to_owned() } else { d.name.clone() };
    let small = |s: String| (!s.is_empty()).then(|| view! { <div class="muted small cut">{s}</div> });
    let line = |n: String, v: String| view! { <div class="l"><span>{n}</span><b class="num">{v}</b></div> }.into_any();
    let tag = |n: String, v: String| view! { <div class="tag"><span>{n}</span><b class="num">{v}</b></div> }.into_any();
    if d.view == View::Chart && !rest.is_empty() {
        let unit = if let Val::Num { unit, .. } = &f.val { Some(*unit) } else { None };
        let l = std::iter::once((me, f)).chain(rest.iter().map(|(n, f)| (n.as_str(), f)));
        return curve(a, d, name, String::new(), l.flat_map(|(n, f)| lines_of(n, f)).take(12).collect(), unit);
    }
    match &f.val {
        Val::Pct { p, detail, over, .. } => {
            let hot = p.is_some_and(|p| p >= *over);
            let long = if detail.is_empty() { pct(*p) } else { detail.clone() };
            match d.view {
                View::Ring => view! { <div class="circle"><svg viewBox="0 0 60 60" aria-hidden="true"><circle class="t" cx="30" cy="30" r="25" /><circle class="v" class:over=hot cx="30" cy="30" r="25" stroke-dasharray=format!("{:.1} 158", p.unwrap_or(0.0) * 1.571) transform="rotate(-90 30 30)" /></svg><div><div class="huge num">{pct(*p)}</div>{small(name)}{small(if detail.contains('%') && !detail.contains(',') { String::new() } else { detail.clone() })}</div></div> }.into_any(),
                View::Chart => curve(a, d, name, pct(*p), lines_of("", f), None),
                View::Num => view! { <div class="huge num" class:alarm=hot>{pct(*p)}</div>{small(name)} }.into_any(),
                View::Text | View::Tag => line(name, long),
                _ => view! { <div class="l"><span>{name}</span><b class="num long">{long}</b><b class="num short">{pct(*p)}</b></div><svg class="fill" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class:over=hot width=format!("{:.1}", p.unwrap_or(0.0)) height="6" /></svg> }.into_any(),
            }
        }
        Val::Num { text, detail, unit, .. } => match d.view {
            View::Chart => curve(a, d, name, text.clone(), lines_of("", f), Some(*unit)),
            View::Text => line(name, text.clone()),
            View::Tag => tag(name, text.clone()),
            _ => view! { <div class="huge num">{text.clone()}</div>{small(if detail.is_empty() { name } else { format!("{name} · {detail}") })} }.into_any(),
        },
        Val::Text(s) => match d.view {
            View::Num => view! { <div class="huge num">{s.clone()}</div>{small(name)} }.into_any(),
            View::Tag => tag(name, s.clone()),
            _ => line(name, s.clone()),
        },
        Val::Say { good, bad } => match d.view {
            View::Num => view! { <div class="huge" class:alarm=!bad.is_empty()>{f.short()}</div>{small(name)} }.into_any(),
            View::Tag => tag(name, f.short()),
            _ if bad.is_empty() => view! { <div class="row">{badge("good", f.short())}<span>{*good}</span></div> }.into_any(),
            _ => view! { <div class="row">{badge("warning", f.short())}</div><ul class="says">{bad.iter().map(|b| view! { <li>{b.clone()}</li> }).collect_view()}</ul> }.into_any(),
        },
        Val::Act { id, action } => {
            let (id, action) = (id.clone(), *action);
            view! { <div><button type="button" class="chip" disabled=edit on:click=move |_| act(a, id.clone(), action, id.clone(), serde_json::json!({}))>{name}</button></div> }.into_any()
        }
        Val::Clock => {
            let now = RwSignal::new(js::clock(lang()));
            if let Ok(h) = set_interval_with_handle(move || now.set(js::clock(lang())), std::time::Duration::from_secs(10)) {
                on_cleanup(move || h.clear());
            }
            let get = move |i: usize| now.with(|s| s.split('|').nth(i).unwrap_or("").to_owned());
            match d.view {
                View::Text => view! { <div class="l"><span>{move || get(1)}</span><b class="num">{move || get(0)}</b></div> }.into_any(),
                View::Tag => view! { <div class="tag"><b class="num">{move || get(0)}</b></div> }.into_any(),
                _ => view! { <div class="huge num">{move || get(0)}</div><div class="muted small">{move || get(1)}</div> }.into_any(),
            }
        }
        Val::Note => {
            let s = if d.text.is_empty() { t("Clique ici pour écrire ta note.", "Click here to write your note.").to_owned() } else { d.text.clone() };
            match d.view {
                View::Num => view! { <div class="huge note-text">{s}</div> }.into_any(),
                View::Tag => view! { <div class="tag"><b>{s}</b></div> }.into_any(),
                _ => view! { <div class="note-text">{s}</div> }.into_any(),
            }
        }
        Val::List { cols, def, rows } => rows_view(a, d, name, cols, *def, rows, edit),
        Val::Part(_) => ().into_any(),
    }
}

/// Listes de dockers ou de machines : chacun y a son image.
pub fn pictures(key: &str) -> bool {
    matches!(key, "boxes" | "machines" | "vms" | "apps")
}

/// Numéros des informations montrées.
pub fn picked(d: &Datum, cols: &[(&'static str, &'static str)], def: usize) -> Vec<usize> {
    match &d.cols {
        None => (0..def.min(cols.len())).collect(),
        Some(l) => cols.iter().enumerate().filter(|(_, c)| l.iter().any(|k| k == c.0)).map(|x| x.0).collect(),
    }
}

/// Informations de cette liste qui ont une courbe.
pub fn tracked<'a>(rows: impl Iterator<Item = &'a Row>) -> Vec<usize> {
    let mut l: Vec<usize> = rows.flat_map(|r| r.tracks.iter().map(|t| t.col)).collect();
    l.sort_unstable();
    l.dedup();
    l
}

/// Celles que montre un graphique : les choisies. Sinon toutes pour un docker,
/// une VM ou une machine, et la première ailleurs.
pub fn charted(d: &Datum, cols: &[(&'static str, &'static str)], def: usize, can: &[usize]) -> Vec<usize> {
    let mut l: Vec<usize> = if d.cols.is_some() { picked(d, cols, def).into_iter().filter(|i| can.contains(i)).collect() } else { vec![] };
    if l.is_empty() {
        l.extend(can.iter().take(if d.cols.is_none() && pictures(&d.key) { 3 } else { 1 }));
    }
    l
}

fn rows_view(a: App, d: &Datum, name: String, cols: &[(&'static str, &'static str)], def: usize, rows: &[Row], edit: bool) -> AnyView {
    let pick = picked(d, cols, def);
    let rows: Vec<&Row> = rows.iter().filter(|r| !d.off.contains(&r.key)).collect();
    if rows.is_empty() {
        return view! { <div class="l"><span>{name}</span><b>{t("Rien à montrer", "Nothing to show")}</b></div> }.into_any();
    }
    let pics = !d.bare && pictures(&d.key);
    let who = |r: &Row| {
        let name = match &r.go {
            Some(g) if !edit => parts::open(a, g, &r.name, Click::Auto, "plain"),
            _ => view! { <span>{r.name.clone()}</span> }.into_any(),
        };
        match &r.go {
            Some(g) if pics => parts::pictured(a, g, name),
            _ => name,
        }
    };
    let tone = |r: &Row| view! { <b class=["ok", "idle", "ko"][usize::from(r.tone.min(2))]>{r.word.clone()}</b> };
    let say = |c: &Cell| if c.days.is_empty() { view! { <span class="num">{c.text.clone()}</span> }.into_any() } else { parts::strip(&c.days) };
    let pair = |r: &Row, i: usize| r.cells.get(i).map(|c| view! { <span class:alarm=c.bad><small>{cols[i].1}</small>" "{say(c)}</span> });
    match d.view {
        View::Rich => view! { <div class="rich">{rows.iter().map(|r| view! { <div><p><b>{who(r)}</b>{tone(r)}</p><p>{pick.iter().map(|i| pair(r, *i)).collect_view()}</p></div> }).collect_view()}</div> }.into_any(),
        View::Cards => view! { <div class="mini">{rows.iter().map(|r| view! { <div><b>{who(r)}</b>{tone(r)}{pick.iter().map(|i| pair(r, *i)).collect_view()}</div> }).collect_view()}</div> }.into_any(),
        View::Bars => {
            // Seulement ce qui se mesure. Sinon, la première chose qui se mesure.
            let can: Vec<usize> = (0..cols.len()).filter(|i| rows.iter().any(|r| r.cells.get(*i).is_some_and(|c| c.n.is_some()))).collect();
            let mut on: Vec<usize> = pick.iter().copied().filter(|i| can.contains(i)).collect();
            if on.is_empty() {
                on.extend(can.first());
            }
            let top: Vec<f64> = on.iter().map(|i| if rows.iter().any(|r| r.cells[*i].pct) { 100.0 } else { rows.iter().filter_map(|r| r.cells[*i].n).fold(0.0, f64::max).max(0.001) * 1.1 }).collect();
            let many = on.len() > 1;
            let bar = |c: &Cell, m: f64| view! { <svg class="fill" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class:over=c.bad width=format!("{:.1}", c.n.unwrap_or(0.0) * 100.0 / m) height="6" /></svg> };
            view! { <div class="rows">{rows.iter().map(|r| view! { <div>
                <div class="l">{who(r)}{if many || on.is_empty() { tone(r).into_any() } else { view! { <b class="num">{r.cells[on[0]].text.clone()}</b> }.into_any() }}</div>
                {on.iter().zip(&top).map(|(i, m)| { let c = &r.cells[*i]; if many { view! { <div class="part-bar"><small>{cols[*i].1}</small>{bar(c, *m)}<small class="num">{c.text.clone()}</small></div> }.into_any() } else { bar(c, *m).into_any() } }).collect_view()}
            </div> }).collect_view()}</div> }.into_any()
        }
        View::Chart | View::Waves => {
            let on = charted(d, cols, def, &tracked(rows.iter().copied()));
            // Une ligne sans courbe : on dit pourquoi, au lieu d'un cadre vide.
            let mute: Vec<&str> = rows.iter().filter(|r| r.tracks.is_empty()).map(|r| r.name.as_str()).collect();
            let why = if d.key == "gw" {
                t("pas mesurée. Sa surveillance est coupée dans OPNsense (Système, Passerelles).", "not measured. Its monitoring is off in OPNsense (System, Gateways).")
            } else {
                t("pas de mesure", "no measurement")
            };
            let mute = (!mute.is_empty()).then(|| view! { <span class="muted small">{format!("{} : {why}", mute.join(", "))}</span> });
            let line = |hue: usize, r: &Row, x: &Track, name: String| Line {
                hue,
                series: x.series.clone(),
                by: x.by,
                name,
                live: r.cells.get(x.col).map_or_else(|| "–".to_owned(), |c| if x.unit == Unit::Pct { c.n.map_or_else(|| "–".into(), fine) } else { c.text.clone() }),
            };
            let of = |r: &Row, i: usize| r.tracks.iter().find(|x| x.col == i).cloned();
            if d.view == View::Chart {
                // Un graphique par information : chacune a son échelle.
                let all = on.iter().map(|i| {
                    let l: Vec<(Line, Unit)> = rows.iter().enumerate().filter_map(|(n, r)| of(r, *i).map(|x| (line(n, r, &x, r.name.clone()), x.unit))).collect();
                    let unit = l.first().map_or(Unit::Pct, |x| x.1);
                    let title = if cols.len() > 1 { format!("{name} · {}", cols[*i].1) } else { name.clone() };
                    curve(a, d, title, String::new(), l.into_iter().map(|x| x.0).collect(), Some(unit))
                });
                return if on.len() > 1 {
                    view! { <div class="waves tall">{all.map(|c| view! { <div>{c}</div> }).collect_view()}</div>{mute} }.into_any()
                } else {
                    view! { {all.collect_view()}{mute} }.into_any()
                };
            }
            let l = rows.iter().flat_map(|r| {
                on.iter().filter_map(|i| {
                    let x = of(r, *i)?;
                    let l = line(0, r, &x, String::new());
                    let title = if on.len() > 1 { format!("{} · {}", r.name, cols[*i].1) } else { r.name.clone() };
                    Some(view! { <div>{curve(a, d, title, l.live.clone(), vec![l], (x.unit != Unit::Pct).then_some(x.unit))}</div> })
                })
                .collect::<Vec<_>>()
            });
            view! { <div class="waves">{l.collect_view()}</div>{mute} }.into_any()
        }
        View::Sum => {
            let ko: Vec<String> = rows.iter().filter(|r| r.tone == 2).map(|r| if r.word.is_empty() { r.name.clone() } else { format!("{} : {}", r.name, r.word.to_lowercase()) }).collect();
            let fine = rows.iter().filter(|r| r.tone == 0).count();
            view! { <div class="huge num">{format!("{fine} {} {}", t("sur", "of"), rows.len())}</div><div class="muted small cut">{name}</div>
                <div class="small" class:ok=ko.is_empty() class:ko=!ko.is_empty()>{if ko.is_empty() { t("Rien à signaler", "Nothing to report").to_owned() } else { ko.join(", ") }}</div> }.into_any()
        }
        _ => {
            let word = rows.iter().any(|r| !r.word.is_empty());
            view! { <table class="facts-t"><thead><tr><th>{name}</th>{pick.iter().map(|i| view! { <th>{cols[*i].1}</th> }).collect_view()}{word.then(|| view! { <th></th> })}</tr></thead><tbody>{rows.iter().map(|r| view! { <tr><td>{who(r)}</td>{pick.iter().map(|i| r.cells.get(*i).map(|c| view! { <td class="num" class:alarm=c.bad>{say(c)}</td> })).collect_view()}{word.then(|| view! { <td>{tone(r)}</td> })}</tr> }).collect_view()}</tbody></table> }.into_any()
        }
    }
}

/// Une ligne d'un graphique, et son dernier chiffre.
struct Line {
    series: Vec<String>,
    by: f64,
    name: String,
    live: String,
    /// Sa couleur : la même dans tous les graphiques d'une liste.
    hue: usize,
}

/// Les lignes d'une donnée ; `who` : sa machine, quand il y en a plusieurs.
fn lines_of(who: &str, f: &Fact) -> Vec<Line> {
    match &f.val {
        Val::Pct { p, series, .. } => vec![Line { series: vec![series.clone()], by: 1.0, name: who.to_owned(), live: pct(*p), hue: 0 }],
        Val::Num { series, text, .. } => {
            let one = series.len() == 1;
            let name = |n: &str| if who.is_empty() || n.is_empty() { format!("{who}{n}") } else { format!("{who}, {}", n.to_lowercase()) };
            series
                .iter()
                .map(|(s, n)| Line { series: vec![s.clone()], by: 1.0, name: name(n), live: if one { text.clone() } else { String::new() }, hue: 0 })
                .collect()
        }
        _ => vec![],
    }
}

/// Une couleur par ligne, douze au plus ; les six dernières sont aussi en pointillés,
/// pour qui distingue mal les couleurs.
fn line_class(i: usize, hue: usize, of: usize) -> String {
    match (of, i) {
        (1, _) | (2, 0) => "one".into(),
        (2, _) => "two".into(),
        _ => format!("l{hue}{}", if hue > 5 { " dash" } else { "" }),
    }
}

/// Un petit pourcentage garde un chiffre après la virgule.
fn fine(p: f64) -> String {
    if p > 0.0 && p < 10.0 { format!("{p:.1} %") } else { pct(Some(p)) }
}

/// Une ou plusieurs courbes dans un même cadre. Une seule en % va de 0 à 100 ;
/// plusieurs se comparent : le haut du cadre est la plus grande, écrite au-dessus.
fn curve(a: App, d: &Datum, name: String, live: String, series: Vec<Line>, unit: Option<Unit>) -> AnyView {
    let hours = d.hours;
    let mut data: Vec<(parts::Points, Line)> = parts::all_points(a, &series.iter().flat_map(|l| l.series.clone()).collect::<Vec<_>>(), hours, |next| {
        series.into_iter().map(|l| (sum(l.series.iter().filter_map(|_| next()).collect(), l.by), l)).collect()
    });
    let all = data.len();
    if all > 12 {
        // Les douze plus grandes sur la période, dans l'ordre de la liste.
        let peak = |p: &parts::Points| p.iter().map(|q| q.1).fold(0.0, f64::max);
        let mut l: Vec<f64> = data.iter().map(|x| peak(&x.0)).collect();
        l.sort_by(|a, b| b.total_cmp(a));
        let (least, mut left) = (l[11], 12);
        data.retain(|x| {
            let keep = left > 0 && peak(&x.0) >= least;
            left -= usize::from(keep);
            keep
        });
    }
    let more = (all > data.len()).then(|| {
        let n = data.len();
        let s = if lang() == "en" {
            format!("The {n} highest of {all}. Choose the rows in this data's settings.")
        } else {
            format!("Les {n} plus hautes sur {all}. Les lignes se choisissent dans la config de cette donnée.")
        };
        view! { <span class="muted small">{s}</span> }
    });
    let empty = data.iter().all(|d| d.0.len() < 2);
    let max = data.iter().flat_map(|d| d.0.iter().map(|p| p.1)).fold(0.0, f64::max);
    let share = matches!(unit, None | Some(Unit::Pct));
    let top = if share && data.len() < 2 { 100.0 } else { max.max(if share { 0.1 } else { 0.001 }) * 1.1 };
    // Sans place dans une liste, ou trop de lignes : une couleur chacune, dans l'ordre.
    if data.iter().all(|x| x.1.hue == 0) || data.iter().any(|x| x.1.hue > 11) {
        data.iter_mut().enumerate().for_each(|(i, x)| x.1.hue = i % 12);
    }
    let hues: Vec<usize> = data.iter().map(|x| x.1.hue).collect();
    let lines: Vec<String> = data.iter().map(|(p, _)| path(&p.iter().map(|q| (q.0, q.1 * 100.0 / top)).collect(), hours)).collect();
    let at = RwSignal::new(None::<f64>);
    let find = move |e: leptos::ev::PointerEvent| {
        let el = event_target::<leptos::web_sys::Element>(&e).closest("svg").ok().flatten()?;
        let (left, width) = js::span(&el)?;
        Some(((f64::from(e.client_x()) - left) / width).clamp(0.0, 1.0))
    };
    let label = format!("{name}, {} : {live}", hours_name(hours));
    let n = data.len();
    let many = n > 1;
    let say = move |v: f64| if share { fine(v) } else { unit.map_or_else(String::new, |u| show(u, v)) };
    let live = if many && live.is_empty() && !empty { format!("max {}", say(max)) } else { live };
    let data = StoredValue::new(data);
    let moment = move |x: f64| now() as f64 - (1.0 - x) * f64::from(hours) * 3600.0;
    // Sous la souris : la valeur de cette ligne à ce moment-là.
    let there = move |i: usize, x: f64| {
        let when = moment(x);
        data.with_value(|l| {
            let p = &l[i].0;
            let q = p.iter().min_by(|a, b| (a.0 - when).abs().total_cmp(&(b.0 - when).abs())).filter(|q| (q.0 - when).abs() <= parts::hole(p))?;
            Some(say(q.1))
        })
    };
    let value = move || match at.get() {
        None => live.clone(),
        Some(x) if many => js::when(moment(x), lang()),
        Some(x) => format!("{} · {}", js::when(moment(x), lang()), there(0, x).unwrap_or_else(|| "–".into())),
    };
    let fill = lines.first().filter(|l| !many && !l.is_empty() && l.matches('M').count() == 1).map(|l| {
        let x = l[1..].split(' ').next().unwrap_or("0").to_owned();
        format!("{l}L300 100L{x} 100Z")
    });
    let legend = (many && !empty).then(|| {
        let l = data.with_value(|l| l.iter().map(|(_, l)| (l.name.clone(), l.live.clone(), l.hue)).collect::<Vec<_>>());
        view! { <div class="legend">{l.into_iter().enumerate().map(|(i, (name, live, hue))| view! {
            <span><i class=line_class(i, hue, n)></i>{name}" "<b class="num">{move || at.get().map_or_else(|| live.clone(), |x| there(i, x).unwrap_or_else(|| "–".into()))}</b></span>
        }).collect_view()}</div> }
    });
    view! {
        <div class="l"><span>{name}", "{hours_name(hours)}</span><b class="num">{value}</b></div>
        <svg class="wave" viewBox="0 0 300 100" preserveAspectRatio="none" role="img" aria-label=label on:pointermove=move |e| at.set(find(e)) on:pointerleave=move |_| at.set(None)>
            <path class="guide" vector-effect="non-scaling-stroke" d="M0 0H300M0 50H300M0 100H300" />
            {fill.map(|l| view! { <path class="under" d=l /> })}
            {lines.into_iter().enumerate().map(|(i, l)| view! { <path class=line_class(i, hues[i], n) vector-effect="non-scaling-stroke" d=l /> }).collect_view()}
            {move || at.get().map(|x| view! { <line class="x" x1=x * 300.0 x2=x * 300.0 y1="0" y2="100" vector-effect="non-scaling-stroke" /> })}
        </svg>
        {empty.then(|| view! { <span class="muted small">{t("La courbe se remplit avec le temps.", "The chart fills in over time.")}</span> })}
        {legend}
        {more}
    }
    .into_any()
}

/// Plusieurs séries prises aux mêmes moments, additionnées.
fn sum(l: Vec<parts::Points>, by: f64) -> parts::Points {
    let mut l = l.into_iter();
    let mut out = l.next().unwrap_or_default();
    for p in l {
        let mut i = 0;
        for q in &mut out {
            while p.get(i).is_some_and(|x| x.0 < q.0) {
                i += 1;
            }
            q.1 += p.get(i).filter(|x| (x.0 - q.0).abs() < 1.0).map_or(0.0, |x| x.1);
        }
    }
    out.iter_mut().for_each(|q| q.1 *= by);
    out
}

/// Une donnée dont la machine n'est plus là, ou qui n'est plus donnée.
pub fn gone(d: &Datum, v: &Value) -> AnyView {
    // Docker désactivé là-bas : c'est voulu, un badge gris suffit.
    let m = d.src.strip_prefix("agent:").filter(|_| d.key == "boxes").and_then(|id| arr(&v["machines"]).find(|m| m["id"] == id));
    if let Some(w) = m.and_then(docker::off) {
        return view! { <div class="l">{badge("", w)}</div> }.into_any();
    }
    let s = if v.is_null() { DOWN } else { t("Cette donnée n'est plus disponible.", "This data is no longer available.") };
    view! { <div class="l"><span>{d.name.clone()}" "{s}</span></div> }.into_any()
}

// --- blocs tout prêts --------------------------------------------------------------------

/// (donnée, façon, x, y, largeur, hauteur)
type Spot = (&'static str, View, u16, u16, u16, u16);

pub struct Kit {
    pub name: &'static str,
    pub about: &'static str,
    pub color: u8,
    w: u16,
    data: &'static [Spot],
    /// Informations d'une liste, si ce ne sont pas les habituelles.
    cols: &'static [(&'static str, &'static [&'static str])],
    /// Il fait partie de « Tout Unraid », dans cet ordre.
    pub whole: bool,
}

fn kit(name: &'static str, about: &'static str, w: u16, color: u8, data: &'static [Spot]) -> Kit {
    Kit { name, about, color, w, data, cols: &[], whole: false }
}

impl Kit {
    /// Il a quelque chose à montrer ici.
    pub fn fits(&self, l: &[Fact]) -> bool {
        self.data.iter().any(|d| l.iter().any(|f| f.key == d.0 && !matches!(&f.val, Val::List { rows, .. } if rows.is_empty())))
    }

    pub fn block(&self, id: u32, next: u32, src: &str, l: &[Fact]) -> Block {
        let mut b = Block::blank(id, 0, 0, self.w, 2);
        b.title = self.name.into();
        b.color = self.color;
        for (i, (key, view, x, y, w, h)) in (0u32..).zip(self.data) {
            let Some(f) = l.iter().find(|f| f.key == *key) else { continue };
            // Une liste prend la place de ses lignes, dans une limite raisonnable.
            let h = match (&f.val, view) {
                (Val::List { rows, .. }, View::List) => u16::try_from(rows.len()).unwrap_or(12).clamp(2, 12) + 1,
                (Val::List { rows, .. }, View::Bars) => (u16::try_from(rows.len()).unwrap_or(8).clamp(1, 8) * 3).div_ceil(2),
                (Val::List { rows, .. }, View::Rich) => (u16::try_from(rows.len()).unwrap_or(4) * 3).clamp(3, 12),
                // De petites cartes d'une seule information, trois par ligne.
                (Val::List { rows, cols, .. }, View::Cards) if cols.len() == 1 => {
                    (u16::try_from(rows.len()).unwrap_or(12).div_ceil(3) * 5).div_ceil(2).clamp(3, 14)
                }
                _ => *h,
            };
            let mut d = Datum::new(next + i, src, key, *view, (*x, *y, *w, h));
            d.cols = self.cols.iter().find(|c| c.0 == *key).map(|c| c.1.iter().map(|s| (*s).to_owned()).collect());
            b.data.push(d);
        }
        // Une donnée absente de cette machine ne laisse pas de trou.
        for y in (0..30).rev() {
            if !b.data.iter().any(|d| d.y <= y && y < d.y + d.h) {
                b.data.iter_mut().filter(|d| d.y > y).for_each(|d| d.y -= 1);
            }
        }
        b.tidy(0);
        // Le bas du bloc sert à ce qui peut grandir.
        let (all, low) = (b.rows(), b.data.iter().map(|d| d.y + d.h).max().unwrap_or(0));
        for d in b.data.iter_mut().filter(|d| d.y + d.h == low && !matches!(d.view, View::Text | View::Bar | View::Tag)) {
            d.h = all - d.y;
        }
        b
    }
}

/// Tout ce qu'Unraid ou OPNsense montre, en blocs rangés dans les places libres.
pub fn whole(have: &[Block], src: &str, l: &[Fact]) -> Vec<Block> {
    let mut out = have.to_vec();
    let first = out.iter().map(|b| b.id).max().unwrap_or(0) + 1;
    let mut next = out.iter().flat_map(|b| &b.data).map(|d| d.id).max().unwrap_or(0) + 1;
    let top = out.iter().map(|b| b.y + b.h).max().unwrap_or(0);
    for (id, k) in (first..).zip(
        kits(match src.split(':').next() {
            Some("opnsense") => Sort::Opnsense,
            Some("truenas") => Sort::Truenas,
            _ => Sort::Unraid,
        })
        .iter()
        .filter(|k| k.whole && k.fits(l)),
    ) {
        let mut b = k.block(id, next, src, l);
        next += u32::try_from(k.data.len()).unwrap_or(60);
        let (x, y) = spot(&out[have.len()..].iter().map(|b| Block { y: b.y - top, ..b.clone() }).collect::<Vec<_>>(), b.w, b.h);
        (b.x, b.y) = (x, y + top);
        out.push(b);
    }
    out
}

pub fn kits(s: Sort) -> Vec<Kit> {
    use View::{Bar, Bars, Cards, Chart, List, Num, Rich, Ring, Sum, Text, Waves};
    let system = t("Processeur, mémoire, disque", "CPU, memory, disk");
    match s {
        Sort::Proxmox => vec![
            kit(
                t("Résumé", "Summary"),
                t("Comme le résumé de Proxmox", "Like the Proxmox summary"),
                6,
                0,
                &[
                    ("cpu", Bar, 0, 0, 6, 2),
                    ("wait", Bar, 6, 0, 6, 2),
                    ("mem", Bar, 0, 2, 6, 2),
                    ("swap", Bar, 6, 2, 6, 2),
                    ("root", Bar, 0, 4, 6, 2),
                    ("load", Num, 6, 4, 6, 2),
                    ("model", Text, 0, 6, 12, 1),
                    ("kernel", Text, 0, 7, 12, 1),
                    ("version", Text, 0, 8, 12, 1),
                    ("up", Text, 0, 9, 12, 1),
                ],
            ),
            kit(t("Cœurs du processeur", "CPU cores"), t("Un par un", "One by one"), 4, 1, &[("cores", Bars, 0, 0, 8, 8)]),
            kit(
                t("Graphique de chaque cœur", "Chart of each core"),
                t("Un petit graphique par cœur", "One small chart per core"),
                6,
                0,
                &[("cores", Chart, 0, 0, 12, 8)],
            ),
            Kit {
                cols: &[("vms", &["cpu"])],
                ..kit(
                    t("Processeur", "CPU"),
                    t("Le graphique, et chaque VM dessous", "The chart, and each guest below"),
                    4,
                    1,
                    &[("cpu", Chart, 0, 0, 8, 6), ("vms", Bars, 0, 6, 8, 8)],
                )
            },
            Kit {
                cols: &[("vms", &["mem"])],
                ..kit(
                    t("Mémoire", "Memory"),
                    t("Le graphique, et chaque VM dessous", "The chart, and each guest below"),
                    4,
                    4,
                    &[("mem", Chart, 0, 0, 8, 6), ("vms", Bars, 0, 6, 8, 8)],
                )
            },
            Kit {
                cols: &[("vms", &["net"])],
                ..kit(
                    t("Réseau", "Network"),
                    t("Le graphique, et chaque VM dessous", "The chart, and each guest below"),
                    4,
                    2,
                    &[("net", Chart, 0, 0, 8, 6), ("vms", Bars, 0, 6, 8, 8)],
                )
            },
            kit(t("Mémoire et swap", "Memory and swap"), t("Deux cercles", "Two rings"), 5, 4, &[("mem", Ring, 0, 0, 5, 4), ("swap", Ring, 5, 0, 5, 4)]),
            kit(
                t("Pressions", "Pressures"),
                t("Ce qui attend : processeur, disques, mémoire", "What is waiting: CPU, disks, memory"),
                4,
                3,
                &[("pcpu", Chart, 0, 0, 8, 4), ("pio", Chart, 0, 4, 8, 4), ("pmem", Chart, 0, 8, 8, 4)],
            ),
            kit(
                t("Machines virtuelles", "Guests"),
                t("Chacune, avec son processeur et sa mémoire", "Each one, with its CPU and memory"),
                5,
                0,
                &[("vms", List, 0, 0, 10, 6)],
            ),
            Kit {
                cols: &[("stores", &["p"])],
                ..kit(
                    t("Stockage", "Storage"),
                    t("Le disque système, et la place sur chacun", "The system disk, and the space on each"),
                    4,
                    3,
                    &[("root", Chart, 0, 0, 8, 6), ("stores", Bars, 0, 6, 8, 8)],
                )
            },
            kit(t("Disques physiques", "Physical disks"), t("Leur santé et leur usure", "Their health and wear"), 5, 0, &[("disks", List, 0, 0, 10, 5)]),
            kit(t("Dernières tâches", "Latest tasks"), t("Sauvegardes, démarrages…", "Backups, starts…"), 4, 0, &[("tasks", List, 0, 0, 8, 8)]),
        ],
        Sort::Unraid => vec![
            Kit {
                whole: true,
                ..kit(
                    t("Vue d'ensemble", "Overview"),
                    t("Ce qui va ou pas, l'array, les disques, la parité", "What is fine or not, the array, the disks, parity"),
                    12,
                    0,
                    &[
                        ("look", Text, 0, 0, 24, 2),
                        ("array", Ring, 0, 2, 7, 4),
                        ("ndisks", Num, 7, 2, 6, 4),
                        ("hot", Num, 13, 2, 4, 4),
                        ("parity", Ring, 17, 2, 7, 4),
                    ],
                )
            },
            Kit {
                whole: true,
                cols: &[("adisks", &["state", "temp", "p", "used", "size", "errors"])],
                ..kit(
                    t("Array et disques", "Array and disks"),
                    t("La place, puis chaque disque", "The space, then each disk"),
                    8,
                    1,
                    &[("array", Bar, 0, 0, 12, 2), ("state", Text, 12, 0, 4, 2), ("adisks", List, 0, 2, 16, 7)],
                )
            },
            Kit {
                whole: true,
                cols: &[("past", &["for", "speed", "errors"])],
                ..kit(
                    t("Parité", "Parity"),
                    t("Son état, la dernière fois, les fois d'avant, le bouton", "Its state, last time, past checks, the button"),
                    4,
                    4,
                    &[
                        ("pstate", Text, 0, 0, 8, 1),
                        ("parity", Bar, 0, 1, 8, 2),
                        ("psince", Text, 0, 3, 8, 1),
                        ("pend", Text, 0, 4, 8, 1),
                        ("pspeed", Text, 0, 5, 8, 1),
                        ("perr", Text, 0, 6, 8, 1),
                        ("pact", Text, 0, 7, 8, 2),
                        ("past", List, 0, 9, 8, 4),
                    ],
                )
            },
            Kit {
                whole: true,
                cols: &[("pdisks", &["state", "temp", "size", "errors"])],
                ..kit(
                    t("Cache et pools", "Cache and pools"),
                    t("La place, puis chaque disque", "The space, then each disk"),
                    8,
                    3,
                    &[("pools", List, 0, 0, 16, 2), ("pdisks", List, 0, 2, 16, 3)],
                )
            },
            Kit {
                whole: true,
                ..kit(
                    t("Serveur", "Server"),
                    t("Nom, version, processeur, carte mère, BIOS", "Name, version, CPU, motherboard, BIOS"),
                    4,
                    0,
                    &[
                        ("sname", Text, 0, 0, 8, 1),
                        ("sdesc", Text, 0, 1, 8, 1),
                        ("smodel", Text, 0, 2, 8, 1),
                        ("version", Text, 0, 3, 8, 1),
                        ("up", Text, 0, 4, 8, 1),
                        ("chip", Text, 0, 5, 8, 1),
                        ("board", Text, 0, 6, 8, 1),
                        ("bios", Text, 0, 7, 8, 1),
                        ("mover", Text, 0, 8, 8, 1),
                    ],
                )
            },
            Kit {
                whole: true,
                cols: &[("shares", &["on", "smb", "nfs", "free", "open", "note"])],
                ..kit(
                    t("Partages", "Shares"),
                    t("Le nom, où c'est rangé, l'accès et la place libre", "Name, where it is stored, access and free space"),
                    8,
                    2,
                    &[("shares", List, 0, 0, 16, 5)],
                )
            },
            Kit {
                whole: true,
                ..kit(
                    t("Système", "System"),
                    t("Processeur et ses cœurs, mémoire, clé USB, journal, Docker", "CPU and its cores, memory, flash drive, log, Docker"),
                    4,
                    0,
                    &[
                        ("cpu", Bar, 0, 0, 8, 2),
                        ("cores", Cards, 0, 2, 8, 5),
                        ("mem", Bar, 0, 7, 8, 2),
                        ("memuse", Text, 0, 9, 8, 1),
                        ("flash", Bar, 0, 10, 8, 2),
                        ("log", Bar, 0, 12, 8, 2),
                        ("image", Bar, 0, 14, 8, 2),
                        ("docker", Text, 0, 16, 8, 1),
                    ],
                )
            },
            Kit {
                whole: true,
                cols: &[("ports", &["in", "out", "speed"])],
                ..kit(
                    t("Cartes réseau", "Network cards"),
                    t("Le graphique, et chaque carte dessous", "The chart, and each card below"),
                    4,
                    2,
                    &[("net", Chart, 0, 0, 8, 6), ("ports", List, 0, 6, 8, 3)],
                )
            },
            Kit {
                whole: true,
                ..kit(t("Courbe du processeur", "CPU chart"), t("Les dernières 24 heures", "The last 24 hours"), 4, 1, &[("cpu", Chart, 0, 0, 8, 9)])
            },
            Kit {
                whole: true,
                ..kit(t("Utilisateurs", "Users"), t("Qui peut lire et écrire", "Who can read and write"), 4, 0, &[("users", List, 0, 0, 8, 3)])
            },
            Kit {
                whole: true,
                cols: &[("spare", &["state", "temp", "size"])],
                ..kit(t("Non assignés", "Unassigned"), t("Les disques branchés à part", "Disks plugged in on the side"), 8, 0, &[("spare", List, 0, 0, 16, 3)])
            },
            kit(
                t("Parité en cercle", "Parity ring"),
                t("L'avancée et les erreurs", "Progress and errors"),
                3,
                4,
                &[("parity", Ring, 0, 0, 6, 4), ("perr", Text, 0, 4, 6, 1)],
            ),
            kit(
                t("Place par disque", "Space per disk"),
                t("Chaque disque, avec son remplissage", "Each disk, and how full it is"),
                4,
                0,
                &[("fill", Bars, 0, 0, 8, 6)],
            ),
            kit("Cache", t("La place utilisée", "Space used"), 3, 3, &[("cache", Ring, 0, 0, 6, 4)]),
            kit(t("Cœurs du processeur", "CPU cores"), t("Un par un", "One by one"), 4, 1, &[("cores", Bars, 0, 0, 8, 8)]),
            Kit {
                cols: &[("boxes", &["cpu"])],
                ..kit(
                    t("Processeur", "CPU"),
                    t("Le graphique, et chaque conteneur dessous", "The chart, and each container below"),
                    4,
                    1,
                    &[("cpu", Chart, 0, 0, 8, 6), ("boxes", Bars, 0, 6, 8, 8)],
                )
            },
            Kit {
                cols: &[("boxes", &["mem"])],
                ..kit(
                    t("Mémoire", "Memory"),
                    t("Le graphique, et chaque conteneur dessous", "The chart, and each container below"),
                    4,
                    4,
                    &[("mem", Chart, 0, 0, 8, 6), ("boxes", Bars, 0, 6, 8, 8)],
                )
            },
            Kit {
                cols: &[("boxes", &["net"])],
                ..kit(
                    t("Réseau", "Network"),
                    t("Le graphique, et chaque conteneur dessous", "The chart, and each container below"),
                    4,
                    2,
                    &[("net", Chart, 0, 0, 8, 6), ("boxes", Bars, 0, 6, 8, 8)],
                )
            },
            Kit {
                cols: &[("fill", &["p"])],
                ..kit(
                    t("Remplissage de l'array", "Array usage"),
                    t("Le graphique, et chaque disque dessous", "The chart, and each disk below"),
                    4,
                    3,
                    &[("array", Chart, 0, 0, 8, 6), ("fill", Bars, 0, 6, 8, 8)],
                )
            },
            kit(t("Conteneurs", "Containers"), t("L'état de chacun", "The state of each"), 4, 2, &[("boxes", List, 0, 0, 8, 6)]),
        ],
        Sort::Opnsense => vec![
            Kit {
                whole: true,
                cols: &[("gw", &["delay", "loss", "jitter", "addr"])],
                ..kit(t("Passerelles", "Gateways"), t("En ligne ou non, délai et perte", "Online or not, delay and loss"), 4, 2, &[("gw", Rich, 0, 0, 8, 4)])
            },
            Kit {
                whole: true,
                cols: &[("ifs", &["in"])],
                ..kit(
                    t("Trafic Internet", "Internet traffic"),
                    t("Le graphique, et chaque réseau dessous", "The chart, and each network below"),
                    4,
                    1,
                    &[("net", Chart, 0, 0, 8, 6), ("ifs", Bars, 0, 6, 8, 8)],
                )
            },
            Kit {
                cols: &[("gw", &["delay"])],
                ..kit(
                    t("Délai Internet", "Internet delay"),
                    t("Le graphique, et chaque passerelle dessous", "The chart, and each gateway below"),
                    4,
                    3,
                    &[("delay", Chart, 0, 0, 8, 6), ("gw", Bars, 0, 6, 8, 8)],
                )
            },
            kit(
                t("Délai de chaque passerelle", "Delay of each gateway"),
                t("Toutes dans un graphique", "All in one chart"),
                6,
                3,
                &[("gw", Chart, 0, 0, 12, 8)],
            ),
            Kit {
                whole: true,
                ..kit(
                    t("Passerelles, une par une", "Gateways, one by one"),
                    t("Un petit graphique par passerelle", "One small chart per gateway"),
                    12,
                    3,
                    &[("gw", Waves, 0, 0, 24, 6)],
                )
            },
            Kit {
                whole: true,
                cols: &[("vpn", &["seen", "rx", "tx"])],
                ..kit("VPN", t("Qui est connecté", "Who is connected"), 4, 4, &[("vpn", Cards, 0, 0, 8, 6)])
            },
            Kit {
                whole: true,
                ..kit(
                    t("Système", "System"),
                    t("Processeur, mémoire, disque, version", "CPU, memory, disk, version"),
                    4,
                    0,
                    &[
                        ("cpu", Bar, 0, 0, 8, 2),
                        ("mem", Bar, 0, 2, 8, 2),
                        ("disk", Bar, 0, 4, 8, 2),
                        ("version", Text, 0, 6, 8, 1),
                        ("updates", Text, 0, 7, 8, 1),
                        ("up", Text, 0, 8, 8, 1),
                    ],
                )
            },
        ],
        Sort::Truenas => vec![
            Kit {
                whole: true,
                cols: &[("pools", &["used", "taken", "size"])],
                ..kit(t("Pools", "Pools"), t("L'état et le remplissage de chacun", "The state and fill of each"), 4, 2, &[("pools", Rich, 0, 0, 8, 4)])
            },
            Kit {
                whole: true,
                cols: &[("disks", &["temp", "pool", "size"])],
                ..kit(t("Disques", "Disks"), t("La température de chacun", "The temperature of each"), 4, 3, &[("disks", List, 0, 0, 8, 6)])
            },
            Kit {
                whole: true,
                ..kit(
                    t("Système", "System"),
                    t("Processeur, mémoire, alertes, version", "CPU, memory, alerts, version"),
                    4,
                    0,
                    &[
                        ("cpu", Bar, 0, 0, 8, 2),
                        ("mem", Bar, 0, 2, 8, 2),
                        ("bells", Text, 0, 4, 8, 2),
                        ("version", Text, 0, 6, 8, 1),
                        ("updates", Text, 0, 7, 8, 1),
                        ("up", Text, 0, 8, 8, 1),
                    ],
                )
            },
            Kit { whole: true, ..kit(t("Réseau", "Network"), t("Ce qui entre et sort", "What goes in and out"), 4, 1, &[("net", Chart, 0, 0, 8, 6)]) },
            Kit { whole: true, ..kit(t("Applications", "Apps"), t("L'état de chacune", "The state of each"), 4, 4, &[("apps", List, 0, 0, 8, 6)]) },
        ],
        Sort::Linux => vec![
            kit(
                t("Résumé", "Summary"),
                system,
                4,
                0,
                &[("cpu", Bar, 0, 0, 8, 2), ("mem", Bar, 0, 2, 8, 2), ("disk", Bar, 0, 4, 8, 2), ("up", Text, 0, 6, 8, 1), ("apt", Text, 0, 7, 8, 1)],
            ),
            kit(t("Trois cercles", "Three rings"), system, 6, 1, &[("cpu", Ring, 0, 0, 4, 4), ("mem", Ring, 4, 0, 4, 4), ("disk", Ring, 8, 0, 4, 4)]),
            Kit {
                cols: &[("boxes", &["cpu"])],
                ..kit(
                    t("Processeur", "CPU"),
                    t("Le graphique, et chaque conteneur dessous", "The chart, and each container below"),
                    4,
                    1,
                    &[("cpu", Chart, 0, 0, 8, 6), ("boxes", Bars, 0, 6, 8, 8)],
                )
            },
            Kit {
                cols: &[("boxes", &["mem"])],
                ..kit(
                    t("Mémoire", "Memory"),
                    t("Le graphique, et chaque conteneur dessous", "The chart, and each container below"),
                    4,
                    4,
                    &[("mem", Chart, 0, 0, 8, 6), ("boxes", Bars, 0, 6, 8, 8)],
                )
            },
            Kit {
                cols: &[("boxes", &["net"])],
                ..kit(
                    t("Réseau", "Network"),
                    t("Le graphique, et chaque conteneur dessous", "The chart, and each container below"),
                    4,
                    2,
                    &[("net", Chart, 0, 0, 8, 6), ("boxes", Bars, 0, 6, 8, 8)],
                )
            },
            kit(t("Cœurs du processeur", "CPU cores"), t("Un par un", "One by one"), 4, 1, &[("cores", Bars, 0, 0, 8, 8)]),
            kit(t("Graphique de chaque cœur", "Chart of each core"), t("Tous dans un graphique", "All in one chart"), 6, 0, &[("cores", Chart, 0, 0, 12, 8)]),
            kit(t("Conteneurs", "Containers"), t("L'état de chacun", "The state of each"), 4, 2, &[("boxes", List, 0, 0, 8, 6)]),
            kit(
                t("Graphique de chaque docker", "Chart of each container"),
                t("Le processeur de chacun, ensemble", "The CPU of each, together"),
                6,
                0,
                &[("boxes", Chart, 0, 0, 12, 8)],
            ),
            kit(
                t("Place par disque", "Space per disk"),
                t("Chaque disque, avec son remplissage", "Each disk, and how full it is"),
                4,
                0,
                &[("fill", Bars, 0, 0, 8, 5)],
            ),
        ],
        Sort::Guest => vec![
            kit(
                t("Résumé", "Summary"),
                t("Processeur, mémoire, réseau", "CPU, memory, network"),
                4,
                0,
                &[("cpu", Bar, 0, 0, 8, 2), ("mem", Bar, 0, 2, 8, 2), ("net", Text, 0, 4, 8, 1), ("state", Text, 0, 5, 8, 1), ("up", Text, 0, 6, 8, 1)],
            ),
            kit(
                t("Processeur et mémoire", "CPU and memory"),
                t("Les deux graphiques", "Both charts"),
                4,
                2,
                &[("cpu", Chart, 0, 0, 8, 5), ("mem", Chart, 0, 5, 8, 5)],
            ),
        ],
        Sort::Box => vec![
            kit(
                t("Résumé", "Summary"),
                t("Processeur, mémoire, réseau, disque", "CPU, memory, network, disk"),
                4,
                0,
                &[
                    ("cpu", Bar, 0, 0, 8, 2),
                    ("mem", Bar, 0, 2, 8, 2),
                    ("net", Num, 0, 4, 4, 2),
                    ("io", Num, 4, 4, 4, 2),
                    ("state", Text, 0, 6, 8, 1),
                    ("up", Text, 0, 7, 8, 1),
                ],
            ),
            kit(t("Deux cercles", "Two rings"), t("Processeur et mémoire", "CPU and memory"), 4, 1, &[("cpu", Ring, 0, 0, 4, 4), ("mem", Ring, 4, 0, 4, 4)]),
            kit(
                t("Processeur et mémoire", "CPU and memory"),
                t("Les deux graphiques", "Both charts"),
                4,
                2,
                &[("cpu", Chart, 0, 0, 8, 5), ("mem", Chart, 0, 5, 8, 5)],
            ),
            kit(
                t("Réseau et disque", "Network and disk"),
                t("Les deux graphiques", "Both charts"),
                4,
                4,
                &[("net", Chart, 0, 0, 8, 5), ("io", Chart, 0, 5, 8, 5)],
            ),
        ],
        Sort::All => vec![
            kit(
                t("Mes machines", "My machines"),
                t("Toutes, avec processeur, mémoire et disque", "All of them, with CPU, memory and disk"),
                6,
                0,
                &[("machines", List, 0, 0, 12, 6)],
            ),
            kit(t("Alertes", "Alerts"), t("Ce qui demande ton attention", "What needs your attention"), 4, 3, &[("alerts", List, 0, 0, 8, 5)]),
            kit(
                t("Mises à jour", "Updates"),
                t("Les images et les paquets à mettre à jour", "Images and packages to update"),
                4,
                4,
                &[("updates", List, 0, 0, 8, 5)],
            ),
            kit(t("Conteneurs", "Containers"), t("Ceux de toutes les machines", "Those of every machine"), 4, 2, &[("boxes", List, 0, 0, 8, 9)]),
            Kit {
                cols: &[("sites", &["ms", "url", "past"])],
                ..kit(
                    t("Sites surveillés", "Watched sites"),
                    t("En ligne ou non, et les coupures sur 30 jours", "Online or not, and outages over 30 days"),
                    6,
                    0,
                    &[("sites", List, 0, 0, 12, 5)],
                )
            },
            kit(t("Réponse des sites", "Site answer times"), t("Tous dans un graphique", "All in one chart"), 6, 0, &[("sites", Chart, 0, 0, 12, 6)]),
            Kit {
                cols: &[("apps", &[])],
                ..kit(
                    t("Applis", "Apps"),
                    t("Des raccourcis vers les sites de tes conteneurs", "Shortcuts to your containers' sites"),
                    4,
                    1,
                    &[("apps", Cards, 0, 0, 8, 4)],
                )
            },
            kit(t("Journal", "Log"), t("Les dernières choses faites", "The latest things done"), 4, 0, &[("log", List, 0, 0, 8, 8)]),
            kit(t("Horloge", "Clock"), t("L'heure et la date", "Time and date"), 3, 0, &[("clock", Num, 0, 0, 6, 3)]),
            kit(t("Note", "Note"), t("Un texte à toi, un rappel", "Your own text, a reminder"), 3, 4, &[("note", Text, 0, 0, 6, 3)]),
            kit(
                t("État général", "Overall state"),
                t("Machines et sites, en un coup d'œil", "Machines and sites, at a glance"),
                4,
                0,
                &[("machines", Sum, 0, 0, 4, 3), ("sites", Sum, 4, 0, 4, 3)],
            ),
        ],
    }
}
