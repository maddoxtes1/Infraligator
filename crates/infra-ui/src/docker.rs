// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Tous les conteneurs, rangés par stack, et le panneau de chacun : config,
//! journaux, courbes, suppression, et ce qu'ouvre un clic dessus.
use crate::core::{App, Res, Wanted, app, text_of};
use crate::list::{BIN, DOWNLOAD, Group, Kit, List, PENCIL, PLAY, Power, Row, SCREEN, Stat, State, add_menu, drawer_head, key_button};
use crate::parts::{arr, container_clicks};
use crate::text::{bytes, explain, host_word, move_word, power_word, t, word};
use crate::widgets::{act, badge, check, curves, field, finish, footer, free, meter, open_modal, panel, trends, used, x_head};
use crate::{editor, tower};
use infra_proto::layout::{Click, Link, web_url};
use leptos::prelude::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Clone, PartialEq)]
pub struct Container {
    pub machine: String,
    pub machine_name: String,
    pub name: String,
    pub stack: Option<String>,
    /// État de sa machine : ailleurs que `on`, celui du docker n'est pas connu.
    pub host: String,
    /// Cette stack est dans un dossier suivi par l'agent.
    pub managed: bool,
    pub running: bool,
    pub bad: bool,
    /// La machine accepte les actions.
    pub writable: bool,
    pub data: Value,
}

/// Les conteneurs de toutes les machines, dans l'ordre des machines.
pub fn all(v: &Value) -> Vec<Container> {
    let mut out = Vec::new();
    for m in arr(&v["machines"]).filter(|m| m["state"] == "active") {
        let d = &m["live"]["data"];
        let host = text_of(&m["power"]);
        let here = host == "on";
        let mut add = |stack: Option<String>, l: &Value| {
            let managed = stack.is_some();
            out.extend(arr(l).map(|c| Container {
                machine: text_of(&m["id"]),
                machine_name: text_of(&m["name"]),
                name: text_of(&c["name"]),
                // Lancée ailleurs, elle porte quand même le nom de sa stack.
                stack: stack.clone().or_else(|| c["project"].as_str().filter(|p| !p.is_empty()).map(str::to_owned)),
                managed,
                host: host.clone(),
                running: here && c["state"] == "running",
                bad: here && c["move"].is_null() && is_bad(c),
                writable: d["health"]["actions_enabled"] == true,
                data: c.clone(),
            }));
        };
        for s in arr(&d["stacks"]["stacks"]) {
            add(Some(text_of(&s["name"])), &s["containers"]);
        }
        add(None, &d["stacks"]["other"]);
    }
    out
}

/// Docker désactivé par choix, ou absent. Une panne n'en fait pas partie.
pub fn off(m: &Value) -> Option<&'static str> {
    if m["mode"] == "proxmox" {
        return Some(t("Pas de Docker sur un hôte Proxmox", "No Docker on a Proxmox host"));
    }
    match m["live"]["data"]["stacks"]["docker"].as_str() {
        Some("off") => Some(t("Docker désactivé sur cette machine", "Docker is disabled on this machine")),
        Some("absent") => Some(t("Pas de Docker sur cette machine", "No Docker on this machine")),
        _ => None,
    }
}

/// Docker n'est pas installé : rien ne doit en parler sur cette machine.
pub fn absent(m: &Value) -> bool {
    m["live"]["data"]["stacks"]["docker"] == "absent"
}

/// Docker est là, mais pas Compose : rien ne peut être installé ni réécrit d'ici.
pub fn no_compose(m: &Value) -> Option<&'static str> {
    (m["live"]["data"]["stacks"]["compose"] == false)
        .then(|| t("Docker Compose n'est pas installé sur cette machine", "Docker Compose is not installed on this machine"))
}

fn is_bad(c: &Value) -> bool {
    c["health"] == "unhealthy" || c["state"] == "restarting" || c["state"] == "dead"
}

/// Un seul mot, le même sur toutes les pages.
pub fn state_word(c: &Container) -> String {
    let d = &c.data;
    if c.host != "on" {
        return host_word(&c.host).into();
    }
    match d["move"].as_str() {
        Some(op) => move_word(op).into(),
        None => word(&text_of(if d["health"] == "unhealthy" { &d["health"] } else { &d["state"] })),
    }
}

pub fn path(machine: &str, name: &str) -> String {
    format!("/docker/{machine}/{name}")
}

/// Site enregistré, s'il est ouvrable. Le dashboard l'a déjà vérifié ; on revérifie
/// au moment d'en faire un lien.
fn site(a: App, machine: &str, name: &str) -> Option<String> {
    a.links().get(&format!("{machine}/{name}")).map(|l| l.url.clone()).filter(|u| web_url(u))
}

fn site_link(url: String, class: &'static str, label: &'static str) -> impl IntoView {
    view! { <a class=class href=url target="_blank" rel="noopener noreferrer">{label}</a> }
}

/// « Me demander » : sa config ou son site.
pub fn ask(a: App, machine: String, name: String) {
    open_modal(a, move || {
        let url = site(a, &machine, &name);
        let to = path(&machine, &name);
        view! {
            <h2>{name.clone()}</h2><p class="muted">{t("Où veux-tu aller ?", "Where do you want to go?")}</p>
            <div class="row"><button type="button" class="primary" on:click=move |_| { a.close(); a.go(&to); }>{t("Sa config", "Its settings")}</button>
            {url.map_or_else(|| view! { <span class="muted small">{t("Pas encore d'adresse de site : ajoute-la dans sa config.", "No site address yet: add it in its settings.")}</span> }.into_any(), |u| view! { <span on:click=move |_| a.close()>{site_link(u, "btn", t("Son site", "Its site"))}</span> }.into_any())}
            </div>
            <p></p><button type="button" on:click=move |_| a.close()>{t("Fermer", "Close")}</button>
        }
    });
}

fn cpu(c: &Value) -> Option<AnyView> {
    c["usage"]["cpu_permille"].as_f64().map(|p| meter(t("Processeur", "CPU"), p / 10.0, format!("{:.1} %", p / 10.0), false))
}

fn mem(c: &Value) -> Option<AnyView> {
    used(t("Mémoire", "Memory"), &c["usage"]["mem"], &c["usage"]["mem_limit"], 101.0)
}

/// L'agent sait démarrer, arrêter et limiter un conteneur (0.3.0 et plus).
fn recent(c: &Container) -> bool {
    !c.data["restart_policy"].is_null()
}

/// Un terminal peut s'y ouvrir : il tourne, il a un shell, et il ne commande pas
/// la machine. Un agent trop ancien ne dit rien du shell : le bouton reste, et la
/// fenêtre l'explique.
fn shell_ok(c: &Container) -> bool {
    c.host == "on" && c.running && c.writable && c.data["move"].is_null() && c.data["shell"] != false && c.data["powers"].as_array().is_some_and(Vec::is_empty)
}

/// Vu, mais arrêté.
pub fn stopped(v: &Value, machine: &str, name: &str) -> bool {
    all(v).iter().any(|c| c.machine == machine && c.name == name && c.host == "on" && !c.running)
}

/// Pourquoi pas, en clair.
fn why_no_shell(d: &Value) -> Option<String> {
    if d["shell"] == false {
        return Some(crate::text::explain("no_shell"));
    }
    let w = d["powers"].as_array()?.first()?.as_str()?.to_owned();
    let (k, x) = w.split_once(' ').unwrap_or((&w, ""));
    let what = match k {
        "privileged" => t("il tourne en mode privilégié", "it runs in privileged mode").to_owned(),
        "path" => format!("{} {x}", t("il a accès à", "it has access to")),
        "device" => format!("{} {x}", t("il a accès à l'appareil", "it has access to the device")),
        "cap" => format!("{} {x}", t("il a le droit", "it has the capability")),
        "pid" => t("il voit tous les programmes de la machine", "it sees every program of the machine").to_owned(),
        _ => t("ses protections sont retirées", "its protections are removed").to_owned(),
    };
    Some(format!(
        "{} : {what}.",
        t("Pas de terminal ici, ce docker peut commander toute la machine", "No terminal here, this container can control the whole machine")
    ))
}

fn key(c: &Container) -> String {
    format!("{}/{}", c.machine, c.name)
}

fn row(c: &Container) -> Row {
    let (d, u) = (&c.data, &c.data["usage"]);
    let num = |v: &Value| v.as_f64().filter(|n| *n > 0.0);
    let series = |k: &str| format!("agent:{}:box:{}:{k}", c.machine, c.name);
    let cpu = u["cpu_permille"].as_f64().map(|p| p / 10.0).filter(|_| c.running);
    let mem = num(&u["mem"]).filter(|_| c.running);
    let max = num(&u["mem_limit"]);
    let none = || "–".to_owned();
    let since = crate::js::stamp(&text_of(&d["started_at"]));
    let new = recent(c);
    let here = c.host == "on";
    let busy = !here || !d["move"].is_null();
    Row {
        key: key(c),
        name: c.name.clone(),
        sub: text_of(&d["image"]),
        state: if c.host == "off" {
            State::Off
        } else if busy {
            State::Wait
        } else if c.bad {
            State::Bad
        } else if c.running {
            State::On
        } else {
            State::Off
        },
        word: state_word(c),
        place: (c.machine_name.clone(), c.stack.as_ref().map(|s| format!("stack {s}")).unwrap_or_default()),
        // Par machine, un docker sans stack reste sous la sienne.
        group: std::array::from_fn(|way| match &c.stack {
            Some(s) => format!("{}/{s}", c.machine),
            None if way == 1 => format!("{}/", c.machine),
            None => String::new(),
        }),
        icon: (format!("docker:{}", key(c)), crate::images::auto_for(&text_of(&d["image"]), &c.name)),
        first: false,
        // Sa machine est arrêtée : il ne compte plus dans les totaux.
        pale: !here,
        sum: [cpu, mem, num(&d["size"]).filter(|_| here)],
        stats: [
            Stat { pct: cpu, text: cpu.map_or_else(none, |p| format!("{p:.1} %")), more: String::new(), series: series("cpu") },
            Stat {
                pct: mem.zip(max).map(|(m, x)| m * 100.0 / x),
                text: mem.map_or_else(none, bytes),
                more: mem.and(max).map(|x| format!("{} {}", t("sur", "of"), bytes(x))).unwrap_or_default(),
                series: series("mem"),
            },
            Stat { text: num(&d["size"]).map_or_else(none, bytes), ..Stat::default() },
        ],
        net: u["net"].as_f64().filter(|_| c.running),
        up: (c.running && since.is_finite()).then(|| crate::core::now() - since as i64),
        can: if c.writable && !busy { [new && !c.running, new && c.running, c.running || !new] } else { [false; 3] },
    }
}

/// Une phrase ou passkey débloque 15 minutes : tout le groupe part d'un coup.
fn power(a: App, l: List, keys: Vec<String>, op: &'static str) {
    let (action, busy, done) = match op {
        "start" => ("container.start", move_word(op), t("démarré", "started")),
        "stop" => ("container.stop", move_word(op), t("arrêté", "stopped")),
        _ => ("container.restart", move_word(op), t("redémarré", "restarted")),
    };
    // Rien à faire sur ce qui est déjà dans l'état voulu.
    let slot = match op {
        "start" => 0,
        "stop" => 1,
        _ => 2,
    };
    let keys: Vec<String> = keys.into_iter().filter(|k| l.row(k).is_some_and(|r| r.can[slot])).collect();
    if keys.is_empty() {
        return a.say(t("Rien à changer ici.", "Nothing to change here."));
    }
    a.run(async move {
        let mut sent = Vec::new();
        let mut stop = None;
        for k in keys {
            let Some((m, n)) = k.split_once('/') else { continue };
            match a.send(m, action, n, json!({})).await {
                Ok(j) => {
                    l.doing.update(|d| {
                        d.insert(k.clone(), busy);
                    });
                    sent.push((m.to_owned(), n.to_owned(), k.clone(), j));
                }
                Err(e) => {
                    stop = Some(e);
                    break;
                }
            }
        }
        if !sent.is_empty() {
            leptos::task::spawn_local(async move {
                let (mut good, mut bad) = (Vec::new(), Vec::new());
                for (m, n, k, j) in sent {
                    match finish(a, &m, j).await {
                        Ok(_) => good.push(n),
                        Err(e) => bad.push(format!("{n} : {}", crate::text::explain(&e))),
                    }
                    // Le relevé suit la fin de l'action de peu.
                    crate::widgets::sleep(900).await;
                    a.refresh().await;
                    l.doing.update(|d| {
                        d.remove(&k);
                    });
                }
                l.picked.update(std::collections::BTreeSet::clear);
                a.say(match (bad.is_empty(), good.as_slice()) {
                    (false, _) => bad.join(" · "),
                    (true, [one]) => format!("{one} : {done}"),
                    (true, all) => format!("{} : {done}", all.join(", ")),
                });
            });
        }
        stop.map_or(Ok(()), Err)
    });
}

/// Tous les conteneurs. `scope` : une seule machine ; `first` : celui à ouvrir.
pub fn list(scope: &str, first: &str) -> impl IntoView + use<> {
    let a = app();
    let rows = Memo::new(move |_| a.view.with(|v| all(v).iter().map(row).collect::<Vec<_>>()));
    let groups = Memo::new(move |_| a.view.with(|v| stacks(&all(v))));
    let l = List::new("docker", "Machine", rows, groups);
    if !first.is_empty() {
        l.open.set(Some(format!("{scope}/{first}")));
    } else if !scope.is_empty() {
        let id = scope.to_owned();
        let name = a.machine(&id).map_or_else(|| id.clone(), |m| text_of(&m["name"]));
        l.scope.set(Some((id, name)));
    }
    let go = Callback::new(move |(keys, op)| power(a, l, keys, op));
    let kit = Kit {
        title: "Docker",
        ways: ["Stack", "Machine"],
        none: false,
        many: true,
        alone: [t("Dockers seuls", "Single containers"); 2],
        tools: stack_tools,
        keys: |a, _, k| {
            let n = k.split_once('/').map(|x| x.1.to_owned()).unwrap_or_default();
            let host = {
                let k = k.clone();
                Memo::new(move |_| host_of(a, &k))
            };
            view! { {move || {
                let (k, n) = (k.clone(), n.clone());
                match host.get().as_str() {
                    "on" => {
                        let (k1, k2, n1) = (k.clone(), k.clone(), n.clone());
                        let ok = Memo::new(move |_| a.view.with(|v| all(v).iter().any(|c| key(c) == k1 && shell_ok(c))));
                        view! { {move || ok.get().then(|| { let k = k2.clone(); key_button(SCREEN, "Terminal", n1.clone(), "", move || if let Some((m, n)) = k.split_once('/') { crate::term::inside(a, m.to_owned(), n.to_owned()) }) })}
                            {key_button(BIN, t("Supprimer", "Delete"), n, "", move || erase(a, vec![k.clone()]))} }.into_any()
                    }
                    "off" => wake_button(a, &k),
                    _ => ().into_any(),
                }
            }} }
            .into_any()
        },
        erase: |a, _, k| erase(a, k),
        curve: |a, _, k, i| {
            if let Some((_, n)) = k.split_once('/') {
                let c = charts(&k);
                curves(a, n.to_owned(), c.into_iter().skip(i).take(1).collect());
            }
        },
        drawer,
    };
    // Ce qui sert à quelque chose ici, et sinon pourquoi rien n'est proposé.
    let ready = Memo::new(move |_| {
        a.view.with(|v| match l.scope.get() {
            Some((id, _)) => arr(&v["machines"])
                .find(|m| m["id"] == id.as_str())
                .map_or((false, false, None), |m| (editor::allows(m), tower::able(m), off(m).or_else(|| no_compose(m)))),
            None => {
                let any = |f: fn(&Value) -> bool| arr(&v["machines"]).any(|m| m["state"] == "active" && f(m));
                (any(editor::allows), any(tower::able), None)
            }
        })
    });
    let kinds = move |compose: bool, unraid: bool| {
        let mut l = vec![];
        if compose {
            l.push((
                "new",
                t("Un docker ou une stack", "A container or a stack"),
                t("Des cases à remplir, ou un compose à coller", "Boxes to fill in, or a compose file to paste"),
            ));
        }
        if unraid {
            l.push(("apps", t("Une app d'Unraid", "An Unraid app"), t("Le catalogue Community Applications", "The Community Applications catalogue")));
            l.push(("unraid", t("Un docker sur Unraid", "A container on Unraid"), t("Des cases vides, ou une image .tar", "Empty boxes, or a .tar image")));
            l.push(("kept", t("Un template d'Unraid", "An Unraid template"), t("Ceux que ton Unraid garde déjà", "Those your Unraid already keeps")));
        }
        if compose {
            l.push(("tpl", t("Depuis un template", "From a template"), t("Un des tiens, déjà préparé", "One of yours, already prepared")));
        }
        l
    };
    let add = view! { {move || {
        let here = move || l.scope.get_untracked().map(|s| s.0).unwrap_or_default();
        match ready.get() {
            (false, false, Some(w)) => badge("", w),
            (false, false, None) => ().into_any(),
            (compose, unraid, _) => add_menu(kinds(compose, unraid), move |k| match k {
                "tpl" => editor::shelf(a),
                "apps" => tower::apps(a, &here()),
                "kept" => tower::kept(a, &here()),
                "unraid" => tower::create(a, &here()),
                _ => editor::create(a, &here()),
            }),
        }
    }} }
    .into_any();
    crate::list::view(l, kit, go, add)
}

/// État de la machine qui porte ce docker (`MACHINE/DOCKER`).
fn host_of(a: App, k: &str) -> String {
    let id = k.split('/').next().unwrap_or("");
    a.view.with(|v| arr(&v["machines"]).find(|m| m["id"] == id).map(|m| text_of(&m["power"]))).unwrap_or_default()
}

/// Un docker d'une machine arrêtée n'a qu'un bouton utile.
fn wake_button(a: App, k: &str) -> AnyView {
    let id = k.split('/').next().unwrap_or("").to_owned();
    let name = untrack(|| a.machine(&id)).map(|m| text_of(&m["name"])).unwrap_or_default();
    key_button(PLAY, t("Démarrer la machine", "Start the machine"), name, "primary", move || crate::pages::start_machine(a, id.clone()))
}

/// Un groupe par stack et par machine.
fn stacks(l: &[Container]) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    for c in l {
        let Some(s) = &c.stack else {
            let key = format!("{}/", c.machine);
            if !out.iter().any(|g| g.key == key) {
                out.push(Group {
                    name: t("Dockers seuls", "Single containers").into(),
                    // Après les stacks de sa machine.
                    order: [String::new(), format!("{}\0\u{10ffff}", c.machine_name.to_lowercase())],
                    over: [String::new(), c.machine_name.clone()],
                    key,
                    ..Group::default()
                });
            }
            continue;
        };
        let key = format!("{}/{s}", c.machine);
        if out.iter().any(|g| g.key == key) {
            continue;
        }
        let first = crate::images::auto_for(&text_of(&c.data["image"]), &c.name);
        let (m, s2) = (c.machine_name.to_lowercase(), s.to_lowercase());
        out.push(Group {
            icon: (format!("stack:{key}"), if first.is_empty() { crate::images::drawn("layers") } else { first }),
            name: s.clone(),
            note: format!("{} {}{}", t("sur", "on"), c.machine_name, if c.host == "on" { String::new() } else { format!(" ({})", power_word(&c.host)) }),
            color: None,
            order: [format!("{s2}\0{m}"), format!("{m}\0{s2}")],
            over: [String::new(), c.machine_name.clone()],
            key,
        });
    }
    out
}

/// Un conteneur de la stack donnée par la clé d'un groupe.
fn member(a: App, key: &str) -> Option<Container> {
    let (m, s) = key.split_once('/')?;
    a.view.with_untracked(|v| all(v).into_iter().find(|c| c.machine == m && c.stack.as_deref() == Some(s)))
}

fn stack_tools(a: App, _: List, g: &Group) -> AnyView {
    let Some(c) = member(a, &g.key) else { return ().into_any() };
    match c.host.as_str() {
        "on" if c.writable => {}
        "off" => return wake_button(a, &g.key),
        _ => return ().into_any(),
    }
    let (k1, k2, n) = (g.key.clone(), g.key.clone(), g.name.clone());
    let (m, s, up) = (c.machine.clone(), g.name.clone(), c.managed);
    let (gk, n0) = (g.key.clone(), g.name.clone());
    let shells = Memo::new(move |_| {
        let (m, s) = gk.split_once('/').unwrap_or_default();
        a.view.with(|v| all(v).iter().filter(|c| c.machine == m && c.stack.as_deref() == Some(s) && shell_ok(c)).map(|c| c.name.clone()).collect::<Vec<_>>())
    });
    let m1 = m.clone();
    view! {
        {move || (!shells.with(Vec::is_empty)).then(|| { let (m, n) = (m1.clone(), n0.clone()); key_button(SCREEN, "Terminal", n.clone(), "", move || pick_shell(a, &m, &n, shells.get_untracked())) })}
        {up.then(|| key_button(DOWNLOAD, t("Mettre à jour la stack", "Update the stack"), n.clone(), "", move || act(a, m.clone(), "stack.update", s.clone(), json!({}))))}
        {key_button(PENCIL, t("Config de la stack", "Stack settings"), n.clone(), "", move || if let Some(c) = member(a, &k1) { config(a, &c, true) })}
        {key_button(BIN, t("Supprimer la stack", "Delete the stack"), n, "", move || {
            let l = k2.split_once('/').map(|(m, s)| a.view.with_untracked(|v| all(v).iter().filter(|c| c.machine == m && c.stack.as_deref() == Some(s)).map(key).collect::<Vec<_>>()));
            erase(a, l.unwrap_or_default());
        })}
    }
    .into_any()
}

/// Une stack a souvent plusieurs dockers : dans lequel ?
fn pick_shell(a: App, m: &str, stack: &str, l: Vec<String>) {
    if let [one] = l.as_slice() {
        return crate::term::inside(a, m.to_owned(), one.clone());
    }
    let (m, title) = (m.to_owned(), format!("Terminal · {stack}"));
    panel(a, title, move || {
        let m = m.clone();
        view! { <p class="muted">{t("Dans quel docker ?", "In which container?")}</p><div class="row">{l.iter().map(|n| { let (m, n1) = (m.clone(), n.clone()); view! { <button type="button" on:click=move |_| crate::term::inside(a, m.clone(), n1.clone())>{n.clone()}</button> } }).collect_view()}</div> }
    });
}

fn config(a: App, c: &Container, whole: bool) {
    match &c.stack {
        Some(s) if c.managed => editor::stack(a, c.machine.clone(), s.clone(), (!whole).then(|| text_of(&c.data["service"])).filter(|s| !s.is_empty())),
        _ if c.data["unraid"] == true && a.machine(&c.machine).is_some_and(|m| tower::able(&m)) => tower::edit(a, c.machine.clone(), c.name.clone()),
        _ => editor::container(a, c.machine.clone(), c.name.clone()),
    }
}

/// Ce qui sera supprimé : une stack entière ou un seul docker.
#[derive(Clone)]
struct Gone {
    machine: String,
    on: String,
    action: &'static str,
    name: String,
    count: usize,
}

/// Ce que la suppression emporte en plus des conteneurs.
#[derive(Clone, Copy)]
struct Rest {
    all: RwSignal<bool>,
    /// Une liste par suppression demandée, lue sur sa machine.
    found: RwSignal<Vec<Res<Vec<Value>>>>,
    picked: RwSignal<BTreeSet<(usize, String)>>,
    backup: RwSignal<bool>,
}

impl Rest {
    fn params(self, n: usize) -> Value {
        let l: Vec<String> = self.picked.with_untracked(|p| p.iter().filter(|x| x.0 == n).map(|x| x.1.clone()).collect());
        if !self.all.get_untracked() || l.is_empty() { json!({"data": false}) } else { json!({"data": l, "backup": self.backup.get_untracked()}) }
    }

    fn load(self, a: App, l: Vec<Gone>) {
        a.run(async move {
            let mut out = Vec::new();
            for g in &l {
                let kind = if g.action == "stack.remove" { "stacks" } else { "containers" };
                let r = a.read(&g.machine, &format!("/v1/{kind}/{}/data", g.name)).await;
                // Signature annulée : on revient au choix par défaut.
                if r.as_ref().is_err_and(|e| e == "cancelled") {
                    self.all.set(false);
                    return r.map(|_| ());
                }
                out.push(r.map(|v| arr(&v["items"]).cloned().collect::<Vec<_>>()));
            }
            // Coché d'avance : tout ce qui est permis, sauf ce qui demande de réfléchir.
            let free = |i: &&Value| text_of(&i["why"]).is_empty() && i["care"] != true;
            self.picked.set(out.iter().enumerate().flat_map(|(n, r)| r.iter().flatten().filter(free).map(move |i| (n, text_of(&i["key"])))).collect());
            self.found.set(out);
            Ok(())
        });
    }

    fn way(self, a: App, l: StoredValue<Vec<Gone>>, all: bool, title: &'static str, about: &'static str) -> impl IntoView {
        let pick = move |_| {
            self.all.set(all);
            if all && self.found.with_untracked(Vec::is_empty) {
                self.load(a, l.get_value());
            }
        };
        view! { <label class="way"><input type="radio" name="way" prop:checked=move || self.all.get() == all on:change=pick /><span><b>{title}</b><span class="muted small">{about}</span></span></label> }
    }

    fn line(self, n: usize, i: &Value) -> AnyView {
        let k = (n, text_of(&i["key"]));
        let (why, kind) = (text_of(&i["why"]), text_of(&i["kind"]));
        let (k1, k2, free) = (k.clone(), k, why.is_empty());
        let note = if !free {
            format!("{} {why}", t("Reste :", "Stays:"))
        } else if i["care"] != true {
            String::new()
        } else if kind == "image" {
            t("Pas sur Internet : garde-la si tu n'as plus le fichier.", "Not on the Internet: keep it if you no longer have the file.").into()
        } else {
            t("Hors des dossiers de stacks : vérifie qu'il ne sert à rien d'autre.", "Outside the stack folders: check nothing else needs it.").into()
        };
        let what = match kind.as_str() {
            "volume" => "Volume",
            "image" => "Image",
            _ => t("Dossier", "Folder"),
        };
        let size = match i["size"].as_f64() {
            Some(s) if i["more"] == true => format!("{} {}", t("au moins", "at least"), bytes(s)),
            Some(s) => bytes(s),
            None => t("taille inconnue", "unknown size").into(),
        };
        let flip = move |on: bool| {
            self.picked.update(|p| {
                if on {
                    p.insert(k2.clone());
                } else {
                    p.remove(&k2);
                }
            });
        };
        view! {
            <label class="check gone"><input type="checkbox" disabled=!free prop:checked=move || self.picked.with(|p| p.contains(&k1)) on:change:target=move |e| flip(e.target().checked()) />
                <span><span class="muted">{what}" "</span><b class="mono">{text_of(&i["name"])}</b>{(!note.is_empty()).then(|| view! { <span class="muted small">{note}</span> })}</span><span class="muted">{size}</span></label>
        }
        .into_any()
    }

    fn lists(self, names: &[String]) -> AnyView {
        self.found.with(|f| {
            if f.is_empty() {
                return view! { <p class="muted">{t("Lecture de ce que ça utilise…", "Reading what it uses…")}</p> }.into_any();
            }
            let one = |(n, r): (usize, &Res<Vec<Value>>)| {
                let inner = match r {
                    Ok(l) if l.is_empty() => view! { <p class="muted">{t("Rien d'autre à effacer.", "Nothing else to erase.")}</p> }.into_any(),
                    Ok(l) => l.iter().map(|i| self.line(n, i)).collect_view().into_any(),
                    // Un agent plus ancien ne connaît pas cette question.
                    Err(e) if e == "inconnu" => view! { <p class="note bad">{t("Mets d'abord infra-agent à jour sur cette machine (0.6.0 ou plus).", "First update infra-agent on this machine (0.6.0 or later).")}</p> }.into_any(),
                    Err(e) => view! { <p class="note bad">{explain(e)}</p> }.into_any(),
                };
                view! { {(names.len() > 1).then(|| view! { <h3>{names[n].clone()}</h3> })}{inner} }
            };
            f.iter().enumerate().map(one).collect_view().into_any()
        })
    }

    fn view(self, a: App, l: Vec<Gone>) -> impl IntoView {
        let names = StoredValue::new(l.iter().map(|g| format!("{} · {}", g.name, g.on)).collect::<Vec<_>>());
        let l = StoredValue::new(l);
        let total = move || {
            let picked = self.picked.get();
            let has = |n: usize, i: &Value| picked.contains(&(n, text_of(&i["key"])));
            let sum: f64 = self
                .found
                .with(|f| f.iter().enumerate().flat_map(|(n, r)| r.iter().flatten().filter(move |i| has(n, i)).filter_map(|i| i["size"].as_f64())).sum());
            (!picked.is_empty()).then(|| view! {
                <p class="note bad">{format!("{} {}. {}", t("Seront effacés :", "Will be erased:"), bytes(sum), t("Impossible à annuler.", "This cannot be undone."))}</p>
                {check(t("Garder avant une sauvegarde des volumes et dossiers cochés, sur la machine", "First keep a backup of the ticked volumes and folders, on the machine"), self.backup)}
            })
        };
        view! {
            <div class="ways">
                {self.way(a, l, false, t("Juste le conteneur", "Just the container"), t("Ses données et son image restent sur la machine.", "Its data and image stay on the machine."))}
                {self.way(a, l, true, t("Tout supprimer", "Delete everything"), t("Ses données et son image aussi. Tu choisis dans la liste.", "Its data and image too. You choose from the list."))}
            </div>
            {move || self.all.get().then(|| view! { <div class="gones">{move || names.with_value(|n| self.lists(n))}</div>{total} })}
        }
    }
}

fn erase(a: App, keys: Vec<String>) {
    let boxes = a.view.with_untracked(all);
    let mine: Vec<&Container> = boxes.iter().filter(|c| keys.contains(&key(c))).collect();
    if mine.is_empty() {
        return a.say(t("Ce docker n'existe plus.", "This container no longer exists."));
    }
    if let Some(c) = mine.iter().find(|c| !c.writable || !editor::able(a, &c.machine)) {
        return a.say(format!(
            "{} : {}",
            c.machine_name,
            if c.writable {
                t("mets d'abord infra-agent à jour (0.4.0 ou plus).", "first update infra-agent (0.4.0 or later).")
            } else {
                t("cette machine est en lecture seule.", "this machine is read-only.")
            }
        ));
    }
    // Tous les dockers d'une stack : c'est la stack qu'on supprime.
    let whole = |c: &Container| c.managed && boxes.iter().filter(|x| x.managed && x.machine == c.machine && x.stack == c.stack).all(|x| keys.contains(&key(x)));
    let mut l: Vec<Gone> = Vec::new();
    let mut torn = Vec::new();
    for c in &mine {
        let on = c.machine_name.clone();
        if whole(c) {
            let name = c.stack.clone().unwrap_or_default();
            match l.iter_mut().find(|g| g.action == "stack.remove" && g.machine == c.machine && g.name == name) {
                Some(g) => g.count += 1,
                None => l.push(Gone { machine: c.machine.clone(), on, action: "stack.remove", name, count: 1 }),
            }
        } else {
            if c.managed {
                torn.push(format!("{} ({})", c.name, c.stack.clone().unwrap_or_default()));
            }
            l.push(Gone { machine: c.machine.clone(), on, action: "container.remove", name: c.name.clone(), count: 1 });
        }
    }
    let n = mine.len();
    let typed = if l.len() == 1 { l[0].name.clone() } else { format!("{} {n} dockers", t("supprimer", "delete")) };
    let title = match l.as_slice() {
        [g] if g.action == "stack.remove" => format!("{} {} ?", t("Supprimer la stack", "Delete the stack"), g.name),
        [g] => format!("{} {} ?", t("Supprimer", "Delete"), g.name),
        _ => format!("{} {n} dockers ?", t("Supprimer", "Delete")),
    };
    let rest = free(|| Rest { all: RwSignal::new(false), found: RwSignal::default(), picked: RwSignal::default(), backup: RwSignal::new(false) });
    let shown = l.clone();
    let asked = l.clone();
    let body = move || {
        view! {
            <ul>{shown.iter().map(|g| view! { <li><b>{g.name.clone()}</b>{(g.action == "stack.remove").then(|| format!(" · {} {} {}", t("toute la stack,", "the whole stack,"), g.count, if g.count > 1 { "dockers" } else { "docker" }))}<span class="muted">{format!(" · {}", g.on)}</span></li> }).collect_view()}</ul>
            {(!torn.is_empty()).then(|| view! { <p class="note bad">{t("Ces dockers viennent d'une stack : elle les recréera à son prochain démarrage. Pour de bon, enlève-les dans la Config de la stack : ", "These containers come from a stack: it will recreate them the next time it starts. To remove them for good, do it in the stack's settings: ")}{torn.join(", ")}</p> })}
            {rest.view(a, asked.clone())}
        }
    };
    crate::widgets::erase(a, title, typed, body, move || {
        let l = l.clone();
        async move {
            if rest.all.get_untracked() && rest.found.with_untracked(|f| f.len() != l.len() || f.iter().any(Result::is_err)) {
                return Err(t("La liste de ce qui sera effacé n'est pas complète.", "The list of what will be erased is not complete.").into());
            }
            a.refresh().await;
            let want = l
                .iter()
                .enumerate()
                .map(|(n, g)| Wanted {
                    agent: g.machine.clone(),
                    action: g.action.into(),
                    target: g.name.clone(),
                    params: rest.params(n),
                    policy: a.policy(&g.machine),
                })
                .collect();
            let signed = a.sign_all(want).await?;
            let mut sent = Vec::new();
            let mut bad = Vec::new();
            for (g, e) in l.into_iter().zip(signed) {
                match a.post(&format!("/api/machines/{}/action", g.machine), json!(e)).await {
                    Ok(j) => sent.push((g, j)),
                    Err(e) => bad.push(format!("{} : {}", g.name, explain(&e))),
                }
            }
            a.close();
            a.say(t("Suppression en cours…", "Deleting…"));
            let (mut done, mut kept, mut saved) = (0, Vec::new(), Vec::new());
            for (g, j) in sent {
                match finish(a, &g.machine, j).await {
                    Ok(j) => {
                        done += 1;
                        kept.extend(arr(&j["result"]["kept"]).map(|k| format!("{} · {}", g.on, text_of(k))));
                        bad.extend(arr(&j["result"]["failed"]).map(|k| format!("{} · {}", g.on, text_of(k))));
                        let b = &j["result"]["backup"];
                        if let Some(f) = b["file"].as_str() {
                            saved.push((format!("{}, {}", g.on, bytes(b["size"].as_f64().unwrap_or(0.0))), format!("sudo tar -xzf {f} -C /")));
                        }
                    }
                    Err(e) => bad.push(format!("{} : {}", g.name, explain(&e))),
                }
            }
            crate::widgets::sleep(900).await;
            a.refresh().await;
            if bad.is_empty() && kept.is_empty() && saved.is_empty() {
                a.say(t("Supprimé", "Deleted"));
            } else {
                panel(a, if done > 0 { t("Supprimé", "Deleted") } else { t("Rien n'a été supprimé", "Nothing was deleted") }.into(), move || {
                    view! {
                        {bad.iter().map(|b| view! { <p class="note bad">{b.clone()}</p> }).collect_view()}
                        {saved.iter().map(|(on, c)| view! { <p>{format!("{} ({on}). {}", t("Sauvegarde faite", "Backup made"), t("Pour tout remettre à sa place, dans le terminal de cette machine :", "To put everything back, in this machine's terminal:"))}</p><div class="value mono">{c.clone()}</div> }).collect_view()}
                        {(!kept.is_empty()).then(|| view! { <p>{t("Ces données sont restées sur la machine :", "This data stayed on the machine:")}</p>{kept.iter().map(|k| view! { <div class="value mono">{k.clone()}</div> }).collect_view()} })}<p></p>
                    }
                });
            }
            Ok(())
        }
    });
}

fn charts(k: &str) -> Vec<(String, String, &'static str)> {
    let (m, n) = k.split_once('/').unwrap_or_default();
    let l = [
        (t("Processeur", "CPU"), "cpu", "%"),
        (t("Mémoire", "Memory"), "mem", "%"),
        (t("Réseau reçu", "Network received"), "netin", "B"),
        (t("Réseau envoyé", "Network sent"), "netout", "B"),
    ];
    l.map(|(l, s, u)| (l.to_owned(), format!("agent:{m}:box:{n}:{s}"), u)).into()
}

fn drawer(a: App, l: List, k: String, go: Power) -> AnyView {
    let k = StoredValue::new(k);
    let c = Memo::new(move |_| a.view.with(|v| k.with_value(|k| all(v).into_iter().find(|c| key(c) == *k))));
    let Some(c0) = c.get_untracked() else { return ().into_any() };
    let (m, n) = (c0.machine.clone(), c0.name.clone());
    let news = a.feed("/api/updates", 60.0);
    let (m1, n1) = (m.clone(), n.clone());
    let old = Memo::new(move |_| {
        news.with(|v| arr(&v["images"]).flat_map(|x| arr(&x["outdated"])).find(|u| u["machine"] == m1.as_str() && u["container"] == n1.as_str()).cloned())
    });
    // Ce qui ne bouge pas à chaque relevé : un détail déplié le reste.
    let fixed = Memo::new(move |_| {
        c.with(|c| {
            c.as_ref().map(|c| {
                let d = &c.data;
                let list = |v: &Value, f: &dyn Fn(&Value) -> String| arr(v).map(f).collect::<BTreeSet<_>>();
                let ports =
                    list(&d["ports"], &|p| if p["public"].is_null() { p["private"].to_string() } else { format!("{} → {}", p["public"], p["private"]) });
                let dirs = list(&d["mounts"], &|m| {
                    format!("{} → {}{}", text_of(&m["source"]), text_of(&m["destination"]), if m["rw"] == false { " (ro)" } else { "" })
                });
                let nets = list(&d["networks"], &|n| format!("{} {}", text_of(&n["name"]), text_of(&n["ip"])));
                (ports, dirs, nets, c.stack.clone(), c.managed, c.writable, text_of(&d["restarts"]))
            })
        })
    });
    let lines = |title: &'static str, l: BTreeSet<String>| {
        (!l.is_empty()).then(|| view! { <h3>{title}</h3>{l.into_iter().map(|x| view! { <div class="value mono">{x}</div> }).collect_view()} })
    };
    let at = move || c.get_untracked();
    let (m2, n2, m3, n3, m4, n4, m5, m6) = (m.clone(), n.clone(), m.clone(), n.clone(), m.clone(), n.clone(), m.clone(), m.clone());
    // Sa machine répond, il tourne, sa machine est arrêtée.
    let life = Memo::new(move |_| c.with(|c| c.as_ref().map_or((false, false, false), |c| (c.host == "on", c.running, c.host == "off"))));
    let shell = Memo::new(move |_| c.with(|c| c.as_ref().is_some_and(shell_ok)));
    let refused = Memo::new(move |_| c.with(|c| c.as_ref().filter(|c| c.running && c.writable).and_then(|c| why_no_shell(&c.data))));
    let (m7, n7) = (m.clone(), n.clone());
    let first = view! {
        {move || life.get().2.then(|| { let m = m6.clone(); view! { <button type="button" class="primary" disabled=a.busy on:click=move |_| crate::pages::start_machine(a, m.clone())>{t("Démarrer la machine", "Start the machine")}</button> } })}
        {move || shell.get().then(|| { let (m, n) = (m7.clone(), n7.clone()); view! { <button type="button" on:click=move |_| crate::term::inside(a, m.clone(), n.clone())>"Terminal"</button> } })}
    }
    .into_any();
    let more = view! {
        {move || {
            let (here, up, _) = life.get();
            if !here {
                return ().into_any();
            }
            let (m2, n2, m3, n3, m4, n4) = (m2.clone(), n2.clone(), m3.clone(), n3.clone(), m4.clone(), n4.clone());
            view! {
                <button type="button" on:click=move |_| if let Some(c) = at() { config(a, &c, false) }>"Config"</button>
                {up.then(|| view! {
                    {move || { let (m, n) = (m3.clone(), n3.clone()); match site(a, &m4, &n4) {
                        Some(u) => view! { <span class="row tight">{site_link(u, "btn", t("Son site ↗", "Its site ↗"))}{key_button(PENCIL, t("Changer l'adresse du site", "Change the site address"), n.clone(), "", move || clicks(a, m.clone(), n.clone()))}</span> }.into_any(),
                        None => view! { <button type="button" on:click=move |_| clicks(a, m.clone(), n.clone())>{t("Son site", "Its site")}</button> }.into_any(),
                    } }}
                })}
                <button type="button" on:click=move |_| crate::term::logs(a, m2.clone(), n2.clone())>{t("Journaux", "Logs")}</button>
                <button type="button" class="danger" on:click=move |_| erase(a, vec![k.get_value()])>{t("Supprimer", "Delete")}</button>
            }.into_any()
        }}
    }
    .into_any();
    view! {
        {k.with_value(|k| drawer_head(l, k, go, first, more))}
        {move || c.with(|c| c.as_ref().filter(|c| c.host != "on").map(|c| match c.host.as_str() {
            "off" => format!("{} {}.", c.machine_name, t("est arrêtée. Ce docker reviendra avec elle", "is off. This container comes back with it")),
            "mute" => format!("{} {}.", c.machine_name, t("ne répond pas : on ne sait pas dans quel état est ce docker", "does not answer: this container's state is unknown")),
            p => format!("{} : {}", c.machine_name, power_word(p)),
        })).map(|x| view! { <p class="note">{x}</p> })}
        {move || (life.get().0 && fixed.with(|f| f.as_ref().is_some_and(|f| !f.5))).then(|| view! { <p class="note">{t("Cette machine est en lecture seule.", "This machine is read-only.")}</p> })}
        {move || old.get().filter(|_| life.get().0).map(|u| view! { <div class="note"><b>{t("Mise à jour disponible. ", "Update available. ")}</b>{crate::pages::way(a, &u)}</div> })}
        <section class:off=move || !life.get().0>{move || c.with(|c| c.as_ref().map(|c| if c.data["usage"].is_object() { view! { {cpu(&c.data)}{mem(&c.data)} }.into_any() } else if c.running { view! { <p class="muted small">{t("Pas encore de chiffres.", "No numbers yet.")}</p> }.into_any() } else { view! { <p class="muted small">{t("Il est arrêté.", "It is stopped.")}</p> }.into_any() }))}</section>
        {trends(k.with_value(|k| charts(k)))}
        {move || refused.get().map(|w| view! { <p class="small muted">{w}</p> })}
        {move || fixed.get().map(|(ports, dirs, nets, stack, managed, _, again)| view! {
            <section><div class="recap-line"><span class="muted">"Machine"</span><a href=format!("/machines/{m5}")>{at().map(|c| c.machine_name)}</a></div>
                {stack.map(|s| view! { <div class="recap-line"><span class="muted">"Stack"</span><span>{s}{(!managed).then(|| view! { <span class="muted small">{t(" (lancée hors des dossiers suivis)", " (started outside the followed folders)")}</span> })}</span></div> })}
                <div class="recap-line"><span class="muted">{t("Relancé", "Restarted")}</span><span>{again}{t(" fois", " times")}</span></div></section>
            <section>{lines("Ports", ports)}{lines(t("Dossiers", "Folders"), dirs)}{lines(t("Réseaux", "Networks"), nets)}</section>
        })}
    }
    .into_any()
}

/// Ce qu'ouvre un clic sur ce conteneur, et l'adresse de son site.
fn clicks(a: App, machine: String, name: String) {
    let old = untrack(|| a.links().get(&format!("{machine}/{name}")).cloned()).unwrap_or_default();
    let (url, click) = free(|| (RwSignal::new(old.url), RwSignal::new(if old.click == Click::Auto { Click::Config } else { old.click })));
    // Une simple proposition : l'adresse de la machine et le premier port ouvert.
    let guess = a.view.with_untracked(all).into_iter().find(|c| c.machine == machine && c.name == name).and_then(|c| {
        let port = arr(&c.data["ports"]).find_map(|p| p["public"].as_i64())?;
        let ip = a.machine(&machine).map(|m| text_of(&m["address"])).filter(|s| !s.is_empty())?;
        Some(if ip.contains(':') { format!("http://[{ip}]:{port}") } else { format!("http://{ip}:{port}") })
    });
    open_modal(a, move || {
        let guess = guess.clone();
        let (m, n) = (machine.clone(), name.clone());
        view! {
            {x_head(format!("{} {name}", t("Site de", "Site of")), move || a.close())}
            {field(t("Adresse de son site", "Address of its site"), url, "url", "https://films.example.com")}
            {move || guess.clone().filter(|_| url.with(String::is_empty)).map(|g| { let g2 = g.clone(); view! { <p class="small"><button type="button" class="link" on:click=move |_| url.set(g2.clone())>{t("Essayer ", "Try ")}{g}</button></p> } })}
            <h3>{t("Quand je clique dessus dans l'accueil", "When I click it on the home page")}</h3>
            <div class="row" role="group" aria-label=t("Quand je clique dessus", "When I click it")>{container_clicks().into_iter().map(|(k, n)| view! { <button type="button" class="chip" aria-pressed=move || (click.get() == k).to_string() on:click=move |_| click.set(k)>{n}</button> }).collect_view()}</div>
            <p class="muted small">{t("L'adresse s'ouvre dans un nouvel onglet. La changer demande ta signature, pour que personne ne puisse t'envoyer vers une fausse page.", "The address opens in a new tab. Changing it asks for your signature, so nobody can send you to a fake page.")}</p>
            {footer(t("Enregistrer", "Save"), move || { let (m, n) = (m.clone(), n.clone()); async move {
                let l = Link { url: url.get_untracked().trim().to_owned(), click: click.get_untracked() };
                if !l.valid() { return Err("bad_url".into()); }
                a.config("PUT", &format!("/api/links/{m}/{n}"), json!(l)).await?;
                a.close();
                a.say(t("Enregistré", "Saved"));
                Ok(())
            } })}
        }
    });
}
