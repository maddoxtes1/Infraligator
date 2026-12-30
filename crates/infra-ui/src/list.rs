// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le tableau commun aux pages Machines et Docker : groupes repliables,
//! recherche, filtres, tri, colonnes au choix, cases et boutons d'alimentation.
use crate::core::{App, app};
use crate::js;
use crate::parts::{path, points};
use crate::text::{bytes, span, t};
use crate::widgets::Text;
use leptos::prelude::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Bad,
    On,
    Wait,
    Off,
}

#[derive(Clone, PartialEq, Default)]
pub struct Stat {
    pub pct: Option<f64>,
    pub text: String,
    pub more: String,
    /// Courbe gardée par le dashboard ; vide s'il n'y en a pas.
    pub series: String,
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub key: String,
    pub name: String,
    pub sub: String,
    pub state: State,
    pub word: String,
    pub place: (String, String),
    /// Processeur, mémoire, disque.
    pub stats: [Stat; 3],
    /// Ce qui s'additionne dans l'en-tête d'un groupe : %, octets, octets.
    pub sum: [Option<f64>; 3],
    /// Octets par seconde.
    pub net: Option<f64>,
    pub up: Option<i64>,
    /// Boutons à montrer : démarrer, arrêter, redémarrer.
    pub can: [bool; 3],
    /// Groupe de la ligne pour chacune des façons de grouper ; vide : à part.
    pub group: [String; 2],
    /// Image choisie, et celle à défaut.
    pub icon: (String, String),
    /// En tête de son groupe, quel que soit le tri (l'hôte Proxmox).
    pub first: bool,
    /// Pas encore suivie par un agent : montrée en gris.
    pub pale: bool,
}

/// Un bloc de lignes : une stack, un Proxmox, une catégorie.
#[derive(Clone, PartialEq, Default)]
pub struct Group {
    pub key: String,
    pub name: String,
    pub note: String,
    pub icon: (String, String),
    /// Couleur de catégorie, 0 à 5.
    pub color: Option<i64>,
    /// Clé de tri pour chacune des façons de grouper.
    pub order: [String; 2],
    /// Titre au-dessus de plusieurs groupes (la machine), s'il y en a un.
    pub over: [String; 2],
}

/// Démarrer, arrêter ou redémarrer ce qui est donné par ses clés.
pub type Power = Callback<(Vec<String>, &'static str)>;

/// Ce qui change entre la page Machines et la page Docker.
#[derive(Clone, Copy)]
pub struct Kit {
    pub title: &'static str,
    /// Les façons de grouper.
    pub ways: [&'static str; 2],
    /// On peut aussi ne pas grouper.
    pub none: bool,
    /// L'en-tête d'un groupe peut tout démarrer et tout arrêter.
    pub many: bool,
    /// Titre du bloc des lignes à part, tout en bas.
    pub alone: [&'static str; 2],
    /// Boutons d'un groupe, en plus de démarrer et arrêter.
    pub tools: fn(App, List, &Group) -> AnyView,
    /// Boutons d'une ligne, en plus de démarrer et arrêter.
    pub keys: fn(App, List, String) -> AnyView,
    /// Suppression de tout ce qui est coché.
    pub erase: fn(App, List, Vec<String>),
    /// Courbe d'une ligne : 0 processeur, 1 mémoire, 2 disque.
    pub curve: fn(App, List, String, usize),
    pub drawer: fn(App, List, String, Power) -> AnyView,
}

pub const COLS: u8 = 7;
const STATS: std::ops::RangeInclusive<u8> = 3..=6;

fn col_name(c: u8, place: &'static str) -> &'static str {
    match c {
        1 => t("État", "State"),
        2 => place,
        3 => t("Processeur", "CPU"),
        4 => t("Mémoire", "Memory"),
        5 => t("Disque", "Disk"),
        6 => t("Réseau", "Network"),
        7 => t("Allumé depuis", "Up for"),
        _ => t("Nom", "Name"),
    }
}

#[derive(Clone, Copy)]
pub struct List {
    id: &'static str,
    place: &'static str,
    pub rows: Memo<Vec<Row>>,
    pub groups: Memo<Vec<Group>>,
    /// Une seule machine montrée (son nom), sur la page Docker.
    pub scope: RwSignal<Option<(String, String)>>,
    /// Façon de grouper : 0, 1, ou 2 pour aucune.
    way: RwSignal<u8>,
    shut: RwSignal<BTreeSet<String>>,
    find: Text,
    only: RwSignal<Option<State>>,
    by: RwSignal<(u8, bool)>,
    pub picked: RwSignal<BTreeSet<String>>,
    pub open: RwSignal<Option<String>>,
    off: RwSignal<BTreeSet<u8>>,
    /// 0 barres, 1 graph, 2 chiffres.
    mode: RwSignal<u8>,
    /// Ce qui est en train de changer d'état.
    pub doing: RwSignal<BTreeMap<String, &'static str>>,
    pop: RwSignal<bool>,
}

impl List {
    /// Colonnes et affichage : un choix d'écran, gardé dans ce navigateur.
    pub fn new(id: &'static str, place: &'static str, rows: Memo<Vec<Row>>, groups: Memo<Vec<Group>>) -> Self {
        let v: Value = serde_json::from_str(&js::recall(&format!("list:{id}"))).unwrap_or_default();
        let off = v["off"].as_array().into_iter().flatten().filter_map(|c| u8::try_from(c.as_u64()?).ok()).filter(|c| (1..=COLS).contains(c)).collect();
        Self {
            id,
            place,
            rows,
            groups,
            scope: RwSignal::new(None),
            way: RwSignal::new(v["way"].as_u64().and_then(|m| u8::try_from(m).ok()).filter(|m| *m < 3).unwrap_or(0)),
            shut: RwSignal::new(v["shut"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(str::to_owned)).take(200).collect()),
            find: Text::default(),
            only: RwSignal::new(None),
            by: RwSignal::new((0, false)),
            picked: RwSignal::default(),
            open: RwSignal::new(None),
            off: RwSignal::new(off),
            mode: RwSignal::new(v["mode"].as_u64().and_then(|m| u8::try_from(m).ok()).filter(|m| *m < 3).unwrap_or(0)),
            doing: RwSignal::default(),
            pop: RwSignal::new(false),
        }
    }

    fn keep(self) {
        js::remember(
            &format!("list:{}", self.id),
            &json!({"off": self.off.get_untracked(), "mode": self.mode.get_untracked(), "way": self.way.get_untracked(), "shut": self.shut.get_untracked()})
                .to_string(),
        );
    }

    fn shown(self, c: u8) -> bool {
        self.off.with(|o| !o.contains(&c))
    }

    pub fn row(self, key: &str) -> Option<Row> {
        self.rows.with(|l| l.iter().find(|r| r.key == key).cloned())
    }
}

pub fn state_view(s: State, word: &str) -> AnyView {
    if word.ends_with('…') {
        return view! { <span class="badge"><i class="turn" aria-hidden="true">"↻"</i>{word.to_owned()}</span> }.into_any();
    }
    crate::widgets::badge(
        match s {
            State::On => "good",
            State::Bad => "critical",
            _ => "",
        },
        word.to_owned(),
    )
}

pub fn icon(d: &'static str) -> impl IntoView {
    view! { <svg viewBox="0 0 24 24" aria-hidden="true"><path d=d /></svg> }
}
pub const PLAY: &str = "M7 4l13 8-13 8z";
const STOP: &str = "M6 6h12v12H6z";
const AGAIN: &str = "M20 11a8 8 0 1 0-2 6M20 5v6h-6";
pub const BIN: &str = "M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13M10 11v5M14 11v5";
pub const DOWNLOAD: &str = "M12 4v11M7 11l5 5 5-5M4 20h16";
pub const PLUS: &str = "M12 5v14M5 12h14";
pub const PENCIL: &str = "M4 20l1-5L16 4l4 4L9 19zM14 6l4 4";
pub const SCREEN: &str = "M4 5h16v14H4zM8 10l3 2.5L8 15M13 15h3";
const DOWN: &str = "M6 9l6 6 6-6";
const GEAR: &str = "M4 7h10M18 7h2M4 17h2M10 17h10M14 4v6M8 14v6";
pub const CROSS: &str = "M6 6l12 12M18 6L6 18";

pub fn verbs() -> [(&'static str, &'static str); 3] {
    [("start", t("Démarrer", "Start")), ("stop", t("Arrêter", "Stop")), ("restart", t("Redémarrer", "Restart"))]
}

fn stat_cell(a: App, s: &Stat, mode: u8, open: impl Fn() + 'static) -> AnyView {
    let over = s.pct.is_some_and(|p| p >= 90.0);
    let p = s.pct.unwrap_or(0.0).clamp(0.0, 100.0);
    let line = if mode == 1 && !s.series.is_empty() { path(&points(a, &s.series, 24), 24) } else { String::new() };
    let label = format!("{} : {}", s.text, t("voir la courbe", "see the chart"));
    let body = view! {
        <div class="cellm" class:alarmed=over><div><b class="num">{s.text.clone()}</b><span class="muted">{s.more.clone()}</span></div>
        {if mode == 2 || s.pct.is_none() { ().into_any() }
        else if mode == 1 && !line.is_empty() { view! { <svg class="spark" viewBox="0 0 300 100" preserveAspectRatio="none" aria-hidden="true"><path vector-effect="non-scaling-stroke" d=line /></svg> }.into_any() }
        else { view! { <div class="bar"><svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class:over=over width=format!("{p:.1}") height="6" /></svg></div> }.into_any() }}</div>
    };
    if s.series.is_empty() {
        return body.into_any();
    }
    view! { <button type="button" class="stat" title=t("Voir la courbe", "See the chart") aria-label=label on:click=move |_| open()>{body}</button> }.into_any()
}

/// Un bloc à l'écran : son groupe (vide : les lignes à part) et ses lignes.
#[derive(Clone, PartialEq)]
struct Block {
    group: Group,
    over: String,
    rows: Vec<String>,
}

/// `add` : le bouton « Ajouter » et son menu. Le panneau de droite est construit
/// une fois par ouverture, pour ne pas perdre ce qu'on y fait.
pub fn view(l: List, kit: Kit, power: Power, add: AnyView) -> impl IntoView {
    let a = app();
    let mine = move |r: &Row| l.scope.with(|s| s.as_ref().is_none_or(|s| r.key.split_once('/').is_some_and(|k| k.0 == s.0)));
    let up = move || {
        l.rows.with(|r| {
            let r: Vec<&Row> = r.iter().filter(|r| mine(r) && !r.pale).collect();
            format!("{} {} {}", r.iter().filter(|r| up(r)).count(), t("en marche sur", "running out of"), r.len())
        })
    };
    let sorted = Memo::new(move |_| {
        let f = l.find.get().to_lowercase();
        let (only, (by, down)) = (l.only.get(), l.by.get());
        l.rows.with(|rows| {
            let mut v: Vec<&Row> = rows
                .iter()
                .filter(|r| mine(r) && only.is_none_or(|o| r.state == o || (o == State::On && r.state == State::Bad && r.can[1])))
                .filter(|r| [&r.name, &r.sub, &r.place.0, &r.place.1].iter().any(|s| s.to_lowercase().contains(&f)))
                .collect();
            let n = |x: Option<f64>| x.unwrap_or(-1.0);
            v.sort_by(|x, y| {
                let o = match by {
                    1 => x.state.cmp(&y.state),
                    2 => x.place.cmp(&y.place),
                    c @ 3..=5 => n(x.stats[usize::from(c) - 3].pct).total_cmp(&n(y.stats[usize::from(c) - 3].pct)),
                    6 => n(x.net).total_cmp(&n(y.net)),
                    7 => x.up.cmp(&y.up),
                    _ => std::cmp::Ordering::Equal,
                };
                y.first.cmp(&x.first).then(if down { o.reverse() } else { o }).then_with(|| {
                    let o = x.name.to_lowercase().cmp(&y.name.to_lowercase());
                    if by == 0 && down { o.reverse() } else { o }
                })
            });
            v.into_iter().map(|r| (r.key.clone(), r.group.clone())).collect::<Vec<_>>()
        })
    });
    let blocks = Memo::new(move |_| {
        let way = usize::from(l.way.get());
        let alone = Group { name: kit.alone.get(way).copied().unwrap_or("").into(), ..Group::default() };
        let all = |s: &[(String, [String; 2])]| s.iter().map(|r| r.0.clone()).collect::<Vec<_>>();
        if way >= kit.ways.len() {
            return vec![Block { group: Group::default(), over: String::new(), rows: sorted.with(|s| all(s)) }];
        }
        // Une catégorie encore vide reste visible, pour pouvoir la remplir ou la retirer.
        let whole = l.find.with(String::is_empty) && l.only.get().is_none() && l.scope.with(Option::is_none);
        let mut out: Vec<Block> = l.groups.with(|g| {
            let mut g: Vec<&Group> = g.iter().collect();
            g.sort_by(|x, y| x.order[way].cmp(&y.order[way]));
            sorted.with(|s| {
                g.into_iter()
                    .map(|g| Block { group: g.clone(), over: g.over[way].clone(), rows: s.iter().filter(|r| r.1[way] == g.key).map(|r| r.0.clone()).collect() })
                    .filter(|b| !b.rows.is_empty() || (whole && way == 1 && b.group.color.is_some()))
                    .collect()
            })
        });
        let known: BTreeSet<String> = out.iter().map(|b| b.group.key.clone()).collect();
        // Les lignes sans groupe viennent toujours en dernier.
        let left: Vec<String> = sorted.with(|s| s.iter().filter(|r| !known.contains(&r.1[way])).map(|r| r.0.clone()).collect());
        if !left.is_empty() {
            out.push(Block { group: alone, over: String::new(), rows: left });
        }
        out
    });
    // Une recherche ouvre tous les blocs : rien de trouvé ne reste caché.
    let closed = move |k: &str| l.find.with(String::is_empty) && l.shut.with(|s| s.contains(k));
    let lines = Memo::new(move |_| {
        let mut v = Vec::new();
        blocks.with(|b| {
            let heads = b.len() > 1 || b.first().is_some_and(|b| !b.group.key.is_empty());
            let mut over = "";
            for b in b {
                if b.over != over && !b.over.is_empty() {
                    over = &b.over;
                    v.push(('o', b.over.clone()));
                }
                if heads {
                    v.push(('h', b.group.key.clone()));
                }
                if !heads || !closed(&b.group.key) {
                    v.extend(b.rows.iter().map(|r| ('r', r.clone())));
                }
            }
        });
        v
    });
    let shown = move || sorted.with(|s| s.iter().map(|r| r.0.clone()).collect::<Vec<_>>());
    // Une ligne disparue ne doit pas rester cochée.
    let picked = Memo::new(move |_| l.picked.with(|p| l.rows.with(|r| r.iter().filter(|r| p.contains(&r.key)).map(|r| r.key.clone()).collect::<Vec<_>>())));
    // Un relevé ne doit pas reconstruire le panneau ouvert.
    let open = Memo::new(move |_| l.open.get().filter(|k| l.rows.with(|r| r.iter().any(|r| r.key == *k))));
    let stats_on = move || STATS.into_iter().any(|c| l.shown(c));
    let filters = [
        (None, t("Tous", "All")),
        (Some(State::On), t("En marche", "Running")),
        (Some(State::Off), t("Arrêtés", "Stopped")),
        (Some(State::Bad), t("À regarder", "Needs a look")),
    ];
    let modes = [t("Barres", "Bars"), "Graph", t("Chiffres", "Numbers")];
    let heading = move |c: u8| {
        let mark = move || match l.by.get() {
            (b, true) if b == c => " ↓",
            (b, false) if b == c => " ↑",
            _ => "",
        };
        let sort = move || match l.by.get() {
            (b, true) if b == c => "descending",
            (b, false) if b == c => "ascending",
            _ => "none",
        };
        view! { <th scope="col" aria-sort=sort><button type="button" on:click=move |_| l.by.update(|b| *b = if b.0 == c { (c, !b.1) } else { (c, (3..=6).contains(&c)) })>{col_name(c, l.place)}{mark}</button></th> }
    };
    let ways = kit.ways.into_iter().chain(kit.none.then(|| t("Rien", "Nothing"))).enumerate().map(|(i, n)| (u8::try_from(i).unwrap_or(0), n));
    view! {
        <div class="head"><h1>{kit.title}</h1><span class="muted first">{up}</span></div>
        <div class="row filters">
            <input type="search" placeholder=t("Chercher", "Search") aria-label=t("Chercher", "Search") prop:value=l.find on:input:target=move |e| l.find.set(e.target().value()) />
            {filters.map(|(k, n)| view! { <button type="button" class="chip" aria-pressed=move || (l.only.get() == k).to_string() on:click=move |_| l.only.set(k)>{n}</button> }).collect_view()}
            {move || l.scope.get().map(|s| view! { <button type="button" class="chip" aria-pressed="true" title=t("Montrer toutes les machines", "Show all machines") on:click=move |_| l.scope.set(None)>{format!("{} {} ✕", t("Sur", "On"), s.1)}</button> })}
            <span class="push row anchor">
                <label class="row nowrap by"><span class="muted small">{t("Grouper par", "Group by")}</span>
                    <select on:change:target=move |e| { l.way.set(e.target().value().parse().unwrap_or(0)); l.keep(); }>
                        {ways.map(|(i, n)| view! { <option value=i.to_string() selected=move || l.way.get() == i>{n}</option> }).collect_view()}
                    </select></label>
                <button type="button" aria-expanded=move || l.pop.get().to_string() on:click=move |_| l.pop.update(|p| *p = !*p)>{t("Affichage", "Display")}</button>
                {add}
                {move || l.pop.get().then(|| view! { <div class="behind" on:click=move |_| l.pop.set(false)></div><div class="pop"><h3>{t("Montrer", "Show")}</h3>
                    <button type="button" on:click=move |_| { let hide = stats_on(); l.off.update(|o| for c in STATS { if hide { o.insert(c); } else { o.remove(&c); } }); l.keep(); }>{move || if stats_on() { t("Cacher les stats", "Hide stats") } else { t("Montrer les stats", "Show stats") }}</button>
                    {(1..=COLS).map(|c| view! { <label class="check"><input type="checkbox" prop:checked=move || l.shown(c) on:change:target=move |e| { let on = e.target().checked(); l.off.update(|o| { if on { o.remove(&c); } else { o.insert(c); } }); l.keep(); } />{col_name(c, l.place)}</label> }).collect_view()}
                    <h3>{t("Les stats en", "Stats as")}</h3><div class="row">{modes.into_iter().enumerate().map(|(i, n)| { let i = u8::try_from(i).unwrap_or(0); view! { <button type="button" class="chip" aria-pressed=move || (l.mode.get() == i).to_string() on:click=move |_| { l.mode.set(i); l.keep(); }>{n}</button> } }).collect_view()}</div>
                </div> })}
            </span>
        </div>
        {move || (!picked.with(Vec::is_empty)).then(|| view! { <div class="row many"><b>{move || format!("{} {}", picked.with(Vec::len), t("choisis", "selected"))}</b>
            {verbs().map(|(op, n)| view! { <button type="button" disabled=a.busy class:danger=op == "stop" on:click=move |_| power.run((picked.get_untracked(), op))>{n}</button> }).collect_view()}
            <button type="button" class="danger" disabled=a.busy on:click=move |_| (kit.erase)(a, l, picked.get_untracked())>{t("Supprimer", "Delete")}</button>
            <button type="button" class="link" on:click=move |_| l.picked.set(BTreeSet::new())>{t("Annuler", "Cancel")}</button></div> })}
        <div class="with-drawer">
            <div class="card table"><table class="t">
                <thead><tr><th scope="col"><input type="checkbox" aria-label=t("Tout choisir", "Select all") prop:checked=move || { let s = shown(); !s.is_empty() && l.picked.with(|p| s.iter().all(|k| p.contains(k))) } on:change:target=move |e| { let on = e.target().checked(); l.picked.set(if on { untrack(shown).into_iter().collect() } else { BTreeSet::new() }); } /></th>
                    {heading(0)}{move || (1..=COLS).filter(|c| l.shown(*c)).map(heading).collect_view()}<th scope="col" class="end">"Actions"</th></tr></thead>
                <tbody><For each=move || lines.get() key=Clone::clone let(x)>{match x.0 {
                    'r' => line(a, l, kit, power, x.1).into_any(),
                    'h' => head_line(a, l, kit, power, blocks, x.1).into_any(),
                    _ => view! { <tr class="over"><td colspan="20"><h2>{x.1}</h2></td></tr> }.into_any(),
                }}</For></tbody>
            </table>{move || (a.view.with(Value::is_object) && sorted.with(Vec::is_empty)).then(|| view! { <p class="muted">{t("Rien ici.", "Nothing here.")}</p> })}</div>
            {move || open.get().map(|k| view! { <aside class="card drawer" aria-label=t("Détails", "Details")>{(kit.drawer)(a, l, k, power)}</aside> })}
        </div>
    }
}

fn up(r: &Row) -> bool {
    r.state == State::On || r.state == State::Bad && r.up.is_some()
}

/// En-tête d'un bloc : on le replie, et on agit sur tout son contenu.
fn head_line(a: App, l: List, kit: Kit, power: Power, blocks: Memo<Vec<Block>>, key: String) -> impl IntoView {
    let k = StoredValue::new(key);
    let me = Memo::new(move |_| blocks.with(|b| k.with_value(|k| b.iter().find(|b| b.group.key == *k).cloned())));
    let g = Memo::new(move |_| me.with(|b| b.as_ref().map(|b| b.group.clone())).unwrap_or_default());
    let keys = Memo::new(move |_| me.with(|b| b.as_ref().map(|b| b.rows.clone())).unwrap_or_default());
    let rows = move || keys.with(|k| l.rows.with(|r| r.iter().filter(|r| k.contains(&r.key)).cloned().collect::<Vec<_>>()));
    let closed = move || k.with_value(|k| l.shut.with(|s| s.contains(k)));
    let flip = move |_| {
        l.shut.update(|s| {
            let k = k.get_value();
            if !s.remove(&k) {
                s.insert(k);
            }
        });
        l.keep();
    };
    let count = Memo::new(move |_| {
        let r = rows();
        let r: Vec<&Row> = r.iter().filter(|r| !r.pale).collect();
        if r.is_empty() { String::new() } else { format!("{}/{} {}", r.iter().filter(|r| up(r)).count(), r.len(), t("en marche", "running")) }
    });
    let can = Memo::new(move |_| rows().iter().fold([false; 3], |c, r| [c[0] || r.can[0], c[1] || r.can[1], c[2] || r.can[2]]));
    let sum = move |c: u8| {
        let r = rows();
        let add = |f: &dyn Fn(&Row) -> Option<f64>| r.iter().filter_map(f).reduce(|a, b| a + b);
        let v = match c {
            3 => add(&|r| r.sum[0]).map(|x| format!("{x:.1} %")),
            4 => add(&|r| r.sum[1]).map(bytes),
            5 => add(&|r| r.sum[2]).map(bytes),
            6 => add(&|r| r.net.filter(|_| !r.first)).map(|n| format!("{}/s", bytes(n))),
            _ => None,
        };
        v.map(|v| view! { <span class="num small strong">{v}</span> })
    };
    let all = move || keys.with(|v| !v.is_empty() && l.picked.with(|p| v.iter().all(|k| p.contains(k))));
    let name = move || g.with(|g| g.name.clone());
    view! {
        <tr class="grp" data-k=move || g.with(|g| g.color.map(|c| c.to_string()))>
            <td><input type="checkbox" aria-label=move || format!("{} {}", t("Choisir tout", "Select all of"), name()) prop:checked=all on:change:target=move |e| { let on = e.target().checked(); l.picked.update(|p| for k in keys.get_untracked() { if on { p.insert(k); } else { p.remove(&k); } }) } /></td>
            <td><button type="button" class="hit fold" aria-expanded=move || (!closed()).to_string() on:click=flip>
                <span class="chev" class:shut=closed>{icon(DOWN)}</span>
                {move || g.with(|g| (!g.icon.0.is_empty()).then(|| crate::images::icon(a, g.icon.0.clone(), g.icon.1.clone())))}
                <span><b>{name}</b><span class="muted small">{move || [count.get(), g.with(|g| g.note.clone())].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ")}</span></span></button></td>
            {move || (1..=COLS).filter(|c| l.shown(*c)).map(|c| view! { <td class="tot">{move || sum(c)}</td> }).collect_view()}
            <td><div class="keys">
                {move || g.with(|g| (!g.key.is_empty()).then(|| (kit.tools)(a, l, g)))}
                {move || { let can = can.get(); verbs().into_iter().enumerate().filter(|(i, _)| kit.many && can[*i] && *i < 2).map(|(i, (op, _))| { let w = [t("Tout démarrer", "Start all"), t("Tout arrêter", "Stop all")][i]; view! {
                    <button type="button" class="key" disabled=a.busy title=w aria-label=move || format!("{w} : {}", name()) on:click=move |_| power.run((keys.get_untracked(), op))>{icon([PLAY, STOP][i])}</button>
                } }).collect_view() }}
            </div></td>
        </tr>
    }
}

fn line(a: App, l: List, kit: Kit, power: Power, key: String) -> impl IntoView {
    let k = StoredValue::new(key);
    let row = Memo::new(move |_| k.with_value(|k| l.row(k)));
    // Découpé : un chiffre qui bouge ne recrée pas les boutons de la ligne.
    let name = Memo::new(move |_| row.with(|r| r.as_ref().map(|r| (r.name.clone(), r.sub.clone()))).unwrap_or_default());
    let pic = Memo::new(move |_| row.with(|r| r.as_ref().map(|r| (r.icon.clone(), r.pale))).unwrap_or_default());
    let can = Memo::new(move |_| row.with(|r| r.as_ref().map_or([false; 3], |r| r.can)));
    let title = move || name.with(|n| n.0.clone());
    let pick = move || k.with_value(|k| l.picked.with(|p| p.contains(k)));
    let here = move || k.with_value(|k| l.open.with(|o| o.as_ref() == Some(k)));
    let toggle = move |_| {
        l.open.update(|o| {
            let k = k.get_value();
            *o = if o.as_ref() == Some(&k) { None } else { Some(k) }
        })
    };
    let cell = move |c: u8| {
        move || {
            row.with(|r| {
                let r = r.as_ref()?;
                Some(match c {
                    1 => match k.with_value(|k| l.doing.with(|d| d.get(k).copied())) {
                        Some(w) => state_view(State::Wait, w),
                        None => state_view(r.state, &r.word),
                    },
                    2 => view! { <div>{r.place.0.clone()}<div class="muted small">{r.place.1.clone()}</div></div> }.into_any(),
                    3..=5 => {
                        let i = usize::from(c) - 3;
                        stat_cell(a, &r.stats[i], l.mode.get(), move || (kit.curve)(a, l, k.get_value(), i))
                    }
                    6 => view! { <span class="muted small num">{r.net.map_or("–".into(), |n| format!("{}/s", bytes(n)))}</span> }.into_any(),
                    _ => view! { <span class="muted small num">{r.up.map_or("–".into(), span)}</span> }.into_any(),
                })
            })
        }
    };
    view! {
        <tr class:sel=move || pick() || here() class:pale=move || pic.with(|p| p.1)>
            <td><input type="checkbox" aria-label=move || format!("{} {}", t("Choisir", "Select"), title()) prop:checked=pick on:change:target=move |e| { let on = e.target().checked(); l.picked.update(|p| { let k = k.get_value(); if on { p.insert(k); } else { p.remove(&k); } }) } /></td>
            <td><div class="who">{move || pic.with(|p| crate::images::icon(a, p.0.0.clone(), p.0.1.clone()))}<div><button type="button" class="hit name" aria-expanded=move || here().to_string() on:click=toggle>{title}</button><div class="muted small cut">{move || name.with(|n| n.1.clone())}</div></div></div></td>
            {move || (1..=COLS).filter(|c| l.shown(*c)).map(|c| view! { <td data-l=col_name(c, l.place)>{cell(c)}</td> }).collect_view()}
            <td><div class="keys">
                {move || { let can = can.get(); let busy = k.with_value(|k| l.doing.with(|d| d.contains_key(k)));
                    verbs().into_iter().enumerate().filter(|(i, _)| can[*i]).map(|(i, (op, n))| view! {
                        <button type="button" class="key" class:primary=op == "start" disabled=busy title=n aria-label=move || format!("{n} {}", title()) on:click=move |_| power.run((vec![k.get_value()], op))>{icon([PLAY, STOP, AGAIN][i])}</button>
                    }).collect_view() }}
                {(kit.keys)(a, l, k.get_value())}
                <button type="button" class="key" title=t("Détails et réglages", "Details and settings") aria-label=move || format!("{} {}", t("Détails de", "Details of"), title()) aria-expanded=move || here().to_string() on:click=toggle>{icon(GEAR)}</button>
            </div></td>
        </tr>
    }
}

/// Petit bouton rond d'une ligne.
pub fn key_button(d: &'static str, title: &'static str, name: String, class: &'static str, f: impl Fn() + 'static) -> AnyView {
    view! { <button type="button" class=format!("key {class}") title=title aria-label=format!("{title} {name}") on:click=move |_| f()>{icon(d)}</button> }
        .into_any()
}

/// Haut du panneau de droite : allumer, éteindre et `first` ; dessous, `more`.
pub fn drawer_head(l: List, key: &str, power: Power, first: AnyView, more: AnyView) -> AnyView {
    let k = StoredValue::new(key.to_owned());
    let r = Memo::new(move |_| k.with_value(|k| l.row(k)));
    let a = app();
    view! {
        <div class="row between"><div class="who">{move || r.with(|r| r.as_ref().map(|r| crate::images::icon_button(a, r.icon.0.clone(), r.icon.1.clone(), r.name.clone(), |a| a.close())))}<h2>{move || r.with(|r| r.as_ref().map(|r| r.name.clone()))}</h2></div>
            <button type="button" class="key" aria-label=t("Fermer", "Close") title=t("Fermer", "Close") on:click=move |_| l.open.set(None)>{icon(CROSS)}</button></div>
        <div class="row"><span>{move || match k.with_value(|k| l.doing.with(|d| d.get(k).copied())) { Some(w) => Some(state_view(State::Wait, w)), None => r.with(|r| r.as_ref().map(|r| state_view(r.state, &r.word))) }}</span><span class="muted small cut">{move || r.with(|r| r.as_ref().map(|r| r.sub.clone()))}</span></div>
        <div class="row acts">{move || { let can = r.with(|r| r.as_ref().map_or([false; 3], |r| r.can)); let busy = k.with_value(|k| l.doing.with(|d| d.contains_key(k)));
            verbs().into_iter().enumerate().filter(|(i, _)| can[*i]).map(|(_, (op, n))| view! { <button type="button" class:primary=op == "start" class:danger=op == "stop" disabled=move || busy || a.busy.get() on:click=move |_| power.run((vec![k.get_value()], op))>{n}</button> }).collect_view() }}{first}</div>
        <div class="row tools">{more}</div>
    }.into_any()
}

/// Bouton « + Ajouter » : un menu, puis la fenêtre choisie.
pub fn add_menu(kinds: Vec<(&'static str, &'static str, &'static str)>, go: impl Fn(&'static str) + Copy + Send + Sync + 'static) -> AnyView {
    let open = RwSignal::new(false);
    let kinds = StoredValue::new(kinds);
    view! {
        <button type="button" class="primary" aria-expanded=move || open.get().to_string() on:click=move |_| open.update(|o| *o = !*o)>{t("+ Ajouter", "+ Add")}</button>
        {move || open.get().then(|| view! { <div class="behind" on:click=move |_| open.set(false)></div><div class="pop kinds">
            {kinds.get_value().into_iter().map(|(k, n, h)| view! { <button type="button" on:click=move |_| { open.set(false); go(k); }><b>{n}</b><span class="muted small">{h}</span></button> }).collect_view()}
        </div> })}
    }.into_any()
}
