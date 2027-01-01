// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Accueil : des blocs, et dans chacun des données posées où on veut, de
//! n'importe quelle machine. Rangement et formes : `infra_proto::layout`.
use crate::core::{App, app};
use crate::facts::{Fact, Kit, Sort, Source, Val, box_id, charted, draw, facts, gone, kits, picked, pictures, sources, tracked, view_name, whole};
use crate::js;
use crate::look::{choices, small};
use crate::parts::{CLICKS, arr, click_name, hours_name, kind_name, listed, only_chart, part_view, stat_names, summary};
use crate::text::t;
use infra_proto::layout::{Block, COLS, Click, Datum, HOURS, Home, Kind, MAX_H, Part, View, first_blocks, settle, spot};
use leptos::prelude::*;
use leptos::web_sys::Element;
use std::collections::BTreeMap;

type Known = BTreeMap<String, Vec<Fact>>;

/// Ce que la souris tient.
#[derive(Clone)]
enum Held {
    Block(u32),
    /// Une donnée déjà posée, ou une neuve prise dans la liste.
    Data(Box<Datum>, bool),
}

#[derive(Clone)]
struct Start {
    held: Held,
    side: Side,
    at: (f64, f64),
    /// Pas de la grille où ça bouge, en pixels.
    step: (f64, f64),
    /// Où la donnée est tenue, depuis son coin.
    grab: (f64, f64),
    base: Vec<Block>,
}

#[derive(Clone, Copy)]
struct Edit {
    a: App,
    on: RwSignal<bool>,
    /// Accueil affiché.
    home: RwSignal<usize>,
    /// Bloc choisi, et donnée choisie dedans (0 : le bloc lui-même).
    sel: RwSignal<u32>,
    dat: RwSignal<u32>,
    /// Le petit menu est ouvert.
    pop: RwSignal<bool>,
    adding: RwSignal<bool>,
    /// « Ajouter » : la machine, et l'onglet des données.
    src: RwSignal<String>,
    data: RwSignal<bool>,
    /// Blocs pendant un déplacement, pas encore enregistrés.
    moving: RwSignal<Option<Vec<Block>>>,
    held: RwSignal<u32>,
    dragged: RwSignal<bool>,
    start: StoredValue<Option<Start>>,
    past: RwSignal<Vec<Vec<Block>>>,
    first: Memo<Vec<Block>>,
}

/// Le bord tiré : -1 gauche ou haut, 1 droite ou bas. Aucun : on déplace.
type Side = (i8, i8);

const MOVE: Side = (0, 0);
/// Bords et coins, avec leur nom dans le style.
const SIDES: [(Side, &str); 7] = [((0, -1), "n"), ((0, 1), "s"), ((-1, 0), "w"), ((1, 0), "e"), ((-1, -1), "nw"), ((1, -1), "ne"), ((-1, 1), "sw")];

/// Une position et une taille, le bord `side` tiré de `d`.
fn pull(at: u16, len: u16, side: i8, d: i32, lo: u16, end: u16) -> (u16, u16) {
    match side {
        1 => (at, add(len, d, lo, end - at)),
        -1 => {
            let new = add(at, d, 0, (at + len).saturating_sub(lo));
            (new, at + len - new)
        }
        _ => (at, len),
    }
}

/// `v` déplacé de `d`, dans ses limites.
fn add(v: u16, d: i32, lo: u16, hi: u16) -> u16 {
    u16::try_from((i32::from(v) + d).clamp(i32::from(lo), i32::from(hi.max(lo)))).unwrap_or(lo)
}

/// Pixels en cases.
#[allow(clippy::cast_possible_truncation)]
fn cells(px: f64, step: f64) -> i32 {
    (px / step.max(1.0)).round().clamp(-2000.0, 2000.0) as i32
}

impl Edit {
    fn homes(self) -> Vec<Home> {
        let l = self.a.ui.with(|u| u.homes.clone());
        if l.is_empty() { vec![Home { name: t("Principal", "Main").into(), blocks: self.first.get() }] } else { l }
    }

    fn blocks(self) -> Vec<Block> {
        if let Some(l) = self.moving.get() {
            return l;
        }
        let mut l = self.homes();
        let i = self.home.get().min(l.len() - 1);
        l.swap_remove(i).blocks
    }

    fn write(self, mut l: Vec<Block>) {
        l.sort_by_key(|b| (b.y, b.x));
        let mut homes = untrack(move || self.homes());
        let i = self.home.get_untracked().min(homes.len() - 1);
        homes[i].blocks = l;
        self.a.change_ui(move |u| u.homes = homes);
    }

    /// Enregistre, en gardant de quoi annuler.
    fn save(self, l: Vec<Block>) {
        let old = untrack(move || self.blocks());
        self.moving.set(None);
        if l.iter().any(|b| b.h > MAX_H || b.data.len() > 60) || l.len() > 60 {
            self.a.say(t("C'est trop pour un seul bloc : fais-en un deuxième.", "That is too much for one block: make a second one."));
            return;
        }
        self.past.update(|p| {
            p.push(old);
            if p.len() > 40 {
                p.remove(0);
            }
        });
        self.write(l);
    }

    fn undo(self) {
        if let Some(l) = self.past.try_update(Vec::pop).flatten() {
            self.close();
            self.write(l);
        }
    }

    fn close(self) {
        self.sel.set(0);
        self.dat.set(0);
        self.pop.set(false);
    }

    /// Choisit un bloc ou une donnée, et ouvre ses réglages.
    fn pick(self, b: u32, d: u32) {
        self.a.looking.set(false);
        self.sel.set(b);
        self.dat.set(d);
        self.pop.set(true);
    }

    /// Change un bloc, puis range les autres autour.
    fn patch(self, id: u32, f: impl FnOnce(&mut Block)) {
        let mut l = untrack(move || self.blocks());
        if let Some(b) = l.iter_mut().find(|b| b.id == id) {
            b.edit(0, f);
        }
        settle(&mut l, id);
        self.save(l);
    }

    fn patch_data(self, id: u32, f: impl FnOnce(&mut Datum)) {
        let mut l = untrack(move || self.blocks());
        let mut of = 0;
        if let Some(b) = l.iter_mut().find(|b| b.data.iter().any(|d| d.id == id)) {
            let old = b.need() == b.h;
            b.edit(id, |b| {
                if let Some(d) = b.data.iter_mut().find(|d| d.id == id) {
                    f(d);
                }
            });
            // Un bloc juste assez haut le reste, même si la donnée rétrécit.
            if old {
                b.h = b.need();
            }
            of = b.id;
        }
        settle(&mut l, of);
        self.save(l);
    }

    fn next(l: &[Block]) -> (u32, u32) {
        (l.iter().map(|b| b.id).max().unwrap_or(0) + 1, l.iter().flat_map(|b| &b.data).map(|d| d.id).max().unwrap_or(0) + 1)
    }

    /// Pose un nouveau bloc à la première place libre, et le montre.
    fn put(self, make: impl FnOnce(u32, u32) -> Block) {
        let mut l = untrack(move || self.blocks());
        let (id, next) = Self::next(&l);
        let mut b = make(id, next);
        (b.x, b.y) = spot(&l, b.w, b.h);
        l.push(b);
        settle(&mut l, 0);
        self.save(l);
        self.sel.set(id);
        self.dat.set(0);
        self.pop.set(false);
        js::reveal(&format!("[data-b=\"{id}\"]"));
    }

    /// Ajoute une donnée au bloc choisi, ou dans un bloc neuf.
    fn put_data(self, src: String, f: &Fact) {
        let sel = self.sel.get_untracked();
        let mut l = untrack(move || self.blocks());
        let (_, next) = Self::next(&l);
        let Some(b) = l.iter_mut().find(|b| b.id == sel) else {
            let f = f.clone();
            return self.put(move |id, next| {
                let mut b = Block::blank(id, 0, 0, 4, 2);
                b.title = f.name.into();
                b.data.push(f.datum(&src, next, &b));
                b.tidy(0);
                b
            });
        };
        let d = f.datum(&src, next, b);
        b.edit(next, |b| b.data.push(d));
        settle(&mut l, sel);
        self.save(l);
        js::reveal(&format!("[data-d=\"{next}\"]"));
    }

    fn done(self) {
        self.on.set(false);
        self.close();
        self.adding.set(false);
        self.past.set(vec![]);
    }

    // --- souris -------------------------------------------------------------------------

    /// `on` : la grille des blocs. Elle garde la souris jusqu'au bout, même quand
    /// la donnée change de bloc et que son élément disparaît.
    fn down(self, ev: &leptos::ev::PointerEvent, held: Held, side: Side, on: &Element) {
        if ev.button() != 0 || js::narrow() || (ev.pointer_type() != "mouse" && matches!(held, Held::Data(_, true))) {
            return;
        }
        ev.stop_propagation();
        let el = event_target::<Element>(ev);
        // La barre de défilement reste utilisable.
        if el.client_width() > 0 && el.class_list().contains("see") && ev.offset_x() > el.client_width() {
            return;
        }
        let base = untrack(move || self.blocks());
        let (step, grab) = match &held {
            Held::Block(_) => (js::grid(on), (0.0, 0.0)),
            Held::Data(d, new) => {
                let b = base.iter().find(|b| b.data.iter().any(|x| x.id == d.id));
                let own = el
                    .closest(".facts")
                    .ok()
                    .flatten()
                    .and_then(|f| js::frame(&f))
                    .zip(b)
                    .map(|(f, b)| (f[2] / f64::from(b.cols()), f[3] / f64::from(b.lines())));
                let at = el
                    .closest(".fact")
                    .ok()
                    .flatten()
                    .and_then(|f| js::frame(&f))
                    .map_or((40.0, 14.0), |f| (f64::from(ev.client_x()) - f[0], f64::from(ev.client_y()) - f[1]));
                (if *new { Some((1.0, 1.0)) } else { own }, at)
            }
        };
        let Some(step) = step else { return };
        js::hold(on, ev.pointer_id());
        self.dragged.set(false);
        self.start.set_value(Some(Start { held, side, at: (f64::from(ev.client_x()), f64::from(ev.client_y())), step, grab, base }));
    }

    fn go(self, ev: &leptos::ev::PointerEvent) {
        let Some(s) = self.start.get_value() else { return };
        let (px, py) = (f64::from(ev.client_x()), f64::from(ev.client_y()));
        let (dx, dy) = (px - s.at.0, py - s.at.1);
        if !self.dragged.get_untracked() && dx.abs() + dy.abs() < 6.0 {
            return;
        }
        ev.prevent_default();
        self.dragged.set(true);
        let (dx, dy) = (cells(dx, s.step.0), cells(dy, s.step.1));
        let mut l = s.base;
        let first = match s.held {
            Held::Block(id) => {
                self.held.set(id);
                let Some(b) = l.iter_mut().find(|b| b.id == id) else { return };
                if s.side == MOVE {
                    (b.x, b.y) = (add(b.x, dx, 0, COLS - b.w), add(b.y, dy, 0, 900));
                } else {
                    let ((x, w), (y, h)) = (pull(b.x, b.w, s.side.0, dx, 2, COLS), pull(b.y, b.h, s.side.1, dy, 2, b.y + MAX_H));
                    (b.x, b.y) = (x, y);
                    b.size(w, h);
                }
                id
            }
            Held::Data(d, _) if s.side != MOVE => {
                let Some(b) = l.iter_mut().find(|b| b.data.iter().any(|x| x.id == d.id)) else { return };
                let cols = b.cols();
                b.edit(d.id, |b| {
                    if let Some(x) = b.data.iter_mut().find(|x| x.id == d.id) {
                        ((x.x, x.w), (x.y, x.h)) = (pull(x.x, x.w, s.side.0, dx, 1, cols), pull(x.y, x.h, s.side.1, dy, 1, x.y + 90));
                    }
                });
                b.id
            }
            Held::Data(mut d, _) => {
                self.held.set(0);
                // Le bloc sous la souris, tel qu'il est à l'écran maintenant.
                let shown = untrack(move || self.blocks());
                let Some((id, f)) = js::under(px, py) else { return };
                let (Some(now), Some(i)) = (shown.iter().find(|b| b.id == id), l.iter().position(|b| b.id == id)) else { return };
                let (w, h) = (f[2] / f64::from(now.cols()), f[3] / f64::from(now.lines()));
                l.iter_mut().filter(|b| b.id != id).for_each(|b| b.data.retain(|x| x.id != d.id));
                let b = &mut l[i];
                d.w = d.w.min(b.cols());
                d.x = add(0, cells(px - s.grab.0 - f[0], w), 0, b.cols() - d.w);
                d.y = add(0, cells(py - s.grab.1 - f[1], h), 0, now.lines());
                let n = d.id;
                b.edit(n, |b| {
                    b.data.retain(|x| x.id != n);
                    b.data.push(*d);
                });
                self.sel.set(id);
                self.dat.set(n);
                id
            }
        };
        settle(&mut l, first);
        if l.iter().all(|b| b.h <= MAX_H) && self.moving.with_untracked(|m| m.as_ref() != Some(&l)) {
            self.moving.set(Some(l));
        }
    }

    fn stop(self, ev: &leptos::ev::PointerEvent, keep: bool) {
        let Some(s) = self.start.try_update_value(Option::take).flatten() else { return };
        ev.prevent_default();
        self.held.set(0);
        let moved = self.moving.get_untracked();
        self.moving.set(None);
        if !self.dragged.get_untracked() {
            // Un simple clic : la grille tenait la souris, c'est donc ici qu'on le sait.
            if keep {
                match s.held {
                    Held::Block(id) => self.pick(id, 0),
                    Held::Data(d, false) => {
                        let b = s.base.iter().find(|b| b.data.iter().any(|x| x.id == d.id)).map_or(0, |b| b.id);
                        self.pick(b, d.id);
                    }
                    Held::Data(d, true) => {
                        let f =
                            untrack(move || self.a.view.with(|v| facts(self.a, v, &d.src).into_iter().find(|f| f.key == d.key).map(|f| (d.src.clone(), f))));
                        if let Some((src, f)) = f {
                            self.put_data(src, &f);
                        }
                    }
                }
            }
            return;
        }
        // Dans la même image, le clic qui suit ne doit rien ouvrir.
        set_timeout(move || self.dragged.set(false), std::time::Duration::from_millis(0));
        if let (true, Some(l)) = (keep, moved)
            && l != s.base
        {
            self.save(l);
            js::place(&self.anchor());
        }
    }

    /// Élément à côté duquel le petit menu s'ouvre.
    fn anchor(self) -> String {
        match (self.sel.get_untracked(), self.dat.get_untracked()) {
            (b, 0) => format!("[data-b=\"{b}\"]"),
            (_, d) => format!("[data-d=\"{d}\"]"),
        }
    }
}

pub fn page() -> impl IntoView {
    let a = app();
    let e = Edit {
        a,
        on: RwSignal::new(false),
        home: RwSignal::new(js::recall("home").parse().unwrap_or(0)),
        sel: RwSignal::new(0),
        dat: RwSignal::new(0),
        pop: RwSignal::new(false),
        src: RwSignal::new(String::new()),
        data: RwSignal::new(false),
        start: StoredValue::new(None),
        adding: RwSignal::new(false),
        moving: RwSignal::new(None),
        held: RwSignal::new(0),
        dragged: RwSignal::new(false),
        past: RwSignal::new(vec![]),
        first: Memo::new(move |_| default_blocks(a)),
    };
    let blocks = Memo::new(move |_| e.blocks());
    let from = Memo::new(move |_| a.view.with(sources));
    // Seulement les machines montrées, ou ouvertes dans « Ajouter ».
    let used = Memo::new(move |_| {
        let mut l: Vec<String> = blocks
            .with(|l| l.iter().flat_map(|b| &b.data).filter(|d| d.part.is_none()).flat_map(|d| std::iter::once(&d.src).chain(&d.with)).cloned().collect());
        l.push(e.src.get());
        l.sort();
        l.dedup();
        l
    });
    let known = Memo::new(move |_| a.view.with(|v| used.with(|l| l.iter().filter(|s| !s.is_empty()).map(|s| (s.clone(), facts(a, v, s))).collect::<Known>())));
    let ids = Memo::new(move |_| blocks.with(|l| l.iter().map(|b| b.id).collect::<Vec<_>>()));
    let open = move || a.view.with(|v| arr(&v["alerts"]).filter(|x| x["acked"].is_null()).count());
    let title = move || {
        if e.on.get() {
            return t("Arrange ton accueil", "Arrange your home page").to_owned();
        }
        match open() {
            0 => t("Bonjour, tout va bien", "Hello, all is well").to_owned(),
            1 => t("Bonjour, une chose à regarder", "Hello, one thing needs a look").to_owned(),
            n => format!("{} {n} {}", t("Bonjour,", "Hello,"), t("choses à regarder", "things need a look")),
        }
    };
    // Ouvrir « Apparence » ferme les réglages d'un bloc, et l'inverse.
    Effect::new(move |_| {
        if a.looking.get() {
            e.close();
            e.adding.set(false);
        }
    });
    // Les lignes grandissent pour remplir la hauteur de l'écran. Pendant un
    // glissement, leur nombre ne bouge pas : le bloc resterait sinon en retard.
    let rows =
        Memo::new(move |_| e.homes().get(e.home.get().min(e.homes().len().max(1) - 1)).map_or(1, |h| h.blocks.iter().map(|b| b.y + b.h).max().unwrap_or(1)));
    let root = NodeRef::<leptos::html::Div>::new();
    let names = move || e.homes().into_iter().map(|h| h.name).collect::<Vec<_>>();
    view! {
        <div class="head"><h1>{title}</h1>
            <Show when=move || e.on.get()>
                <button type="button" on:click=move |_| { a.looking.set(false); e.pop.set(false); e.adding.update(|v| *v = !*v) }>{t("Ajouter", "Add")}</button>
                <button type="button" disabled=move || e.past.with(Vec::is_empty) on:click=move |_| e.undo()>{t("Annuler", "Undo")}</button>
            </Show>
            <button type="button" class="primary" on:click=move |_| if e.on.get_untracked() { e.done() } else { e.on.set(true) }>{move || if e.on.get() { t("Terminé", "Done") } else { t("Modifier l'accueil", "Edit home page") }}</button>
        </div>
        <Show when=move || e.on.get()><p class="muted hint"><span class="wide-only">{t("Tire un bloc par son titre, ou une donnée où tu veux, même dans un autre bloc. Tire un bord ou un coin pour changer leur taille. ", "Drag a block by its title, or a data item anywhere, even into another block. Drag an edge or a corner to resize them. ")}</span>{t("Clique sur une donnée ou un titre pour le régler.", "Click a data item or a title to set it up.")}</p></Show>
        {move || (e.on.get() || e.homes().len() > 1).then(|| view! { <div class="row homes" role="group" aria-label=t("Mes accueils", "My home pages")>
            {names().into_iter().enumerate().map(|(i, n)| view! { <button type="button" class="chip" aria-pressed=move || (e.home.get().min(e.homes().len() - 1) == i).to_string() on:click=move |_| { e.home.set(i); e.close(); e.past.set(vec![]); js::remember("home", &i.to_string()); }>{n}</button> }).collect_view()}
            {move || e.on.get().then(|| home_tools(e))}
        </div> })}
        {move || a.view.with(|v| v.is_object() && arr(&v["machines"]).next().is_none()).then(|| view! { <div class="card"><h2>{t("Première machine", "First machine")}</h2><p>{t("Donne son nom et son adresse : le dashboard te donne une seule commande à lancer dessus.", "Give its name and address: the dashboard gives you a single command to run on it.")}</p><button type="button" class="primary" on:click=move |_| crate::add::machine(a, "new", None)>{t("Ajouter une machine", "Add a machine")}</button></div> })}
        {crate::versions::news(a)}
        <div class="with-panel">
            <div class="blocks" node_ref=root class:editing=move || e.on.get() style=("--rows", move || rows.get().to_string())
                on:pointermove=move |ev| e.go(&ev) on:pointerup=move |ev| e.stop(&ev, true) on:pointercancel=move |ev| e.stop(&ev, false)>
                <For each=move || ids.get() key=|i| *i let(id)>{block(e, blocks, known, from, id)}</For>
            </div>
            {move || (e.on.get() && e.adding.get() && !a.looking.get()).then(|| add_panel(e, known, from, root))}
            {move || { let (b, d) = (e.sel.get(), e.dat.get()); (e.on.get() && e.pop.get() && b != 0 && !a.looking.get()).then(|| tune(e, known, from, blocks, b, d)) }}
        </div>
        {move || (ids.with(Vec::is_empty) && !e.on.get()).then(|| view! { <p class="muted">{t("Cet accueil est vide. Clique sur « Modifier l'accueil » pour y mettre des blocs.", "This home page is empty. Click \"Edit home page\" to add blocks.")}</p> })}
    }
}

/// Ajouter, renommer ou retirer un accueil entier.
fn home_tools(e: Edit) -> impl IntoView {
    let a = e.a;
    let cur = move || untrack(move || e.home.get().min(e.homes().len() - 1));
    let name = move |new: bool| {
        let v = crate::widgets::free(|| RwSignal::new(if new { String::new() } else { untrack(move || e.homes())[cur()].name.clone() }));
        crate::widgets::open_modal(a, move || {
            view! {
                <h2>{if new { t("Nouvel accueil", "New home page") } else { t("Renommer cet accueil", "Rename this home page") }}</h2>
                {crate::widgets::field(t("Nom", "Name"), v, "text", t("Médias, Jeux…", "Media, Games…"))}
                {crate::widgets::footer(t("Enregistrer", "Save"), move || async move {
                    let n = v.get_untracked().trim().to_owned();
                    if n.is_empty() || n.len() > 80 { return Err("bad_name".into()); }
                    let mut l = untrack(move || e.homes());
                    if new {
                        if l.len() >= 12 { return Err(t("12 accueils au plus.", "12 home pages at most.").into()); }
                        l.push(Home { name: n, blocks: vec![] });
                        e.home.set(l.len() - 1);
                        e.past.set(vec![]);
                    } else {
                        let i = cur();
                        l[i].name = n;
                    }
                    a.change_ui(|u| u.homes = l);
                    a.close();
                    if new { e.close(); e.adding.set(true); }
                    Ok(())
                })}
            }
        });
    };
    view! {
        <button type="button" class="chip" on:click=move |_| name(true)>{t("+ Nouvel accueil", "+ New home page")}</button>
        <button type="button" class="link" on:click=move |_| name(false)>{t("Renommer", "Rename")}</button>
        {(e.homes().len() > 1).then(|| view! { <button type="button" class="link" on:click=move |_| crate::widgets::open_modal(a, move || view! {
            <h2>{t("Retirer cet accueil ?", "Remove this home page?")}</h2><p>{t("Ses blocs sont perdus. Tes machines ne changent pas.", "Its blocks are lost. Your machines do not change.")}</p>
            {crate::widgets::footer(t("Retirer", "Remove"), move || async move {
                let (mut l, i) = (untrack(move || e.homes()), cur());
                l.remove(i);
                e.home.set(0);
                e.close();
                e.past.set(vec![]);
                a.change_ui(|u| u.homes = l);
                a.close();
                Ok(())
            })}
        })>{t("Retirer", "Remove")}</button> })}
    }
}

/// Au clavier : les flèches déplacent, avec Maj elles changent la taille.
fn arrows(ev: &leptos::ev::KeyboardEvent) -> Option<(i32, i32, bool)> {
    let (x, y) = match ev.key().as_str() {
        "ArrowLeft" => (-1, 0),
        "ArrowRight" => (1, 0),
        "ArrowUp" => (0, -1),
        "ArrowDown" => (0, 1),
        _ => return None,
    };
    ev.prevent_default();
    ev.stop_propagation();
    Some((x, y, ev.shift_key()))
}

/// Ranger la liste déplace l'élément, et le navigateur lui retire le focus.
fn refocus(ev: &leptos::ev::KeyboardEvent) {
    let el = event_target::<leptos::web_sys::HtmlElement>(ev);
    set_timeout(
        move || {
            let _ = el.focus();
        },
        std::time::Duration::from_millis(30),
    );
}

fn enter(ev: &leptos::ev::KeyboardEvent) -> bool {
    let yes = matches!(ev.key().as_str(), "Enter" | " ");
    if yes {
        ev.prevent_default();
        ev.stop_propagation();
    }
    yes
}

/// La grille des blocs, depuis un élément dedans.
fn board(ev: &leptos::ev::PointerEvent) -> Option<Element> {
    event_target::<Element>(ev).closest(".blocks").ok().flatten()
}

fn corner_icon() -> impl IntoView {
    view! { <svg viewBox="0 0 18 18" aria-hidden="true"><path d="M16 5 A11 11 0 0 1 5 16" /></svg> }
}

fn block_name(b: &Block, known: &Known) -> String {
    if !b.title.is_empty() {
        return b.title.clone();
    }
    match b.data.first() {
        None => t("Bloc vide", "Empty block").into(),
        Some(d) => match &d.part {
            _ if !d.name.is_empty() => d.name.clone(),
            Some(p) => kind_name(p.kind).0.into(),
            None => find(known, d).map(|f| f.name.to_owned()).unwrap_or_default(),
        },
    }
}

fn find<'a>(known: &'a Known, d: &Datum) -> Option<&'a Fact> {
    known.get(&d.src)?.iter().find(|f| f.key == d.key)
}

/// Un bloc. Le déplacer ne redessine pas ce qu'il montre.
fn block(e: Edit, blocks: Memo<Vec<Block>>, known: Memo<Known>, from: Memo<Vec<Source>>, id: u32) -> impl IntoView {
    let a = e.a;
    let b = Memo::new(move |old: Option<&Option<Block>>| blocks.with(|l| l.iter().find(|b| b.id == id).cloned()).or_else(|| old.cloned().flatten()));
    let get = move |f: fn(&Block) -> u16| b.with(|b| b.as_ref().map_or(2, f));
    let title = Memo::new(move |_| known.with(|k| b.with(|b| b.as_ref().map(|b| block_name(b, k)).unwrap_or_default())));
    let ids = Memo::new(move |_| b.with(|b| b.as_ref().map(|b| b.data.iter().map(|d| d.id).collect::<Vec<_>>()).unwrap_or_default()));
    // À droite du titre : rien quand tout va, l'état de la machine sinon.
    let origin = Memo::new(move |_| {
        b.with(|b| {
            let l = b.as_ref().map(|b| b.data.as_slice()).unwrap_or_default();
            if let [Datum { part: Some(p), .. }] = l {
                return a.view.with(|v| summary(a, p, v));
            }
            let down: Vec<String> =
                from.with(|s| s.iter().filter(|s| l.iter().any(|d| d.src == s.id)).filter_map(|s| Some(format!("{} : {}", s.name, s.down?))).take(2).collect());
            down.join(", ")
        })
    });
    let bare = move || !e.on.get() && b.with(|b| b.as_ref().is_some_and(|b| b.bare));
    let keys = move |ev: leptos::ev::KeyboardEvent| {
        if enter(&ev) {
            return e.pick(id, 0);
        }
        let Some((dx, dy, size)) = arrows(&ev) else { return };
        e.patch(id, |b| {
            if size {
                b.size(add(b.w, dx, 2, COLS - b.x), add(b.h, dy, 2, MAX_H));
            } else {
                (b.x, b.y) = (add(b.x, dx, 0, COLS - b.w), add(b.y, dy, 0, 900));
            }
        });
        refocus(&ev);
    };
    let down = move |side: Side| {
        move |ev: leptos::ev::PointerEvent| {
            if let Some(on) = board(&ev) {
                e.down(&ev, Held::Block(id), side, &on);
            }
        }
    };
    // Sur téléphone, rien ne se tire : le clic arrive normalement.
    let click = move |_| {
        if js::narrow() {
            e.pick(id, 0);
        }
    };
    view! {
        <section class="block" data-b=id.to_string() class:sel=move || e.on.get() && e.sel.get() == id && e.dat.get() == 0 class:held=move || e.held.get() == id aria-label=title
            data-c=move || get(|b| b.color.into()).to_string() data-f=move || get(|b| b.frame.into()).to_string() data-w=move || (get(|b| b.w) >= 8).then_some("1")
            style:grid-column=move || format!("{} / span {}", get(|b| b.x) + 1, get(|b| b.w)) style:grid-row=move || format!("{} / span {}", get(|b| b.y) + 1, get(|b| b.h))>
            <Show when=move || e.on.get()>
                <button type="button" class="grab" aria-label=move || format!("{} {}", t("Régler le bloc", "Set up block"), title.get()) on:pointerdown=down(MOVE) on:keydown=keys on:click=click></button>
                {SIDES.map(|(s, n)| view! { <i class="grip" data-g=n on:pointerdown=down(s)></i> }).collect_view()}
                <button type="button" class="corner" tabindex="-1" aria-label=t("Changer la taille", "Resize") on:pointerdown=down((1, 1))>{corner_icon()}</button>
            </Show>
            {move || (!bare()).then(|| view! { <div class="block-head"><h2>{title}</h2><span class="muted small">{origin}</span></div> })}
            <div class="in" class:bare=bare>
                <div class="facts" style=("--c", move || get(Block::cols).to_string()) style=("--r", move || get(Block::lines).to_string())
                    style:height=move || format!("{}%", 100.0 * f64::from(get(Block::lines)) / f64::from(get(Block::rows)))>
                    <For each=move || ids.get() key=|i| *i let(i)>{datum(e, b, known, from, i)}</For>
                </div>
                {move || ids.with(Vec::is_empty).then(|| view! { <p class="muted empty">{t("Bloc vide. Glisse des données ici depuis « Ajouter ».", "Empty block. Drag data here from \"Add\".")}</p> })}
            </div>
        </section>
    }
}

/// « Mettre sur l'accueil » : tout ce que montre Unraid ou OPNsense, dans un accueil à lui.
/// On peut ensuite tout y déplacer ou retirer, comme ailleurs.
pub fn pin(a: App, src: String, name: String) {
    let l = a.view.with_untracked(|v| facts(a, v, &src));
    let mut homes = a.ui.with_untracked(|u| u.homes.clone());
    if homes.len() >= 11 {
        a.say(t("12 accueils au plus.", "12 home pages at most."));
        return;
    }
    if homes.is_empty() {
        // Celui d'origine n'est enregistré nulle part : on le garde.
        homes.push(Home { name: t("Principal", "Main").into(), blocks: default_blocks(a) });
    }
    let name: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
    homes.push(Home { name, blocks: whole(&[], &src, &l) });
    js::remember("home", &(homes.len() - 1).to_string());
    a.change_ui(move |u| u.homes = homes);
    a.go("/");
}

/// L'accueil d'origine, selon ce qui est relié.
fn default_blocks(a: App) -> Vec<Block> {
    let has = |k: &str, f: &str, x: &str| a.view.with(|v| arr(&v[k]).any(|m| m[f] == x));
    let mut h = Home { name: String::new(), blocks: first_blocks(has("integrations", "type", "opnsense"), has("machines", "mode", "unraid")) };
    h.upgrade();
    h.blocks
}

/// Une donnée dans un bloc.
fn datum(e: Edit, b: Memo<Option<Block>>, known: Memo<Known>, from: Memo<Vec<Source>>, id: u32) -> impl IntoView {
    let a = e.a;
    let d = Memo::new(move |old: Option<&Option<Datum>>| {
        b.with(|b| b.as_ref().and_then(|b| b.data.iter().find(|d| d.id == id).cloned())).or_else(|| old.cloned().flatten())
    });
    let get = move |f: fn(&Datum) -> u16| d.with(|d| d.as_ref().map_or(1, f));
    // Sans sa place : la déplacer ne la redessine pas.
    let look = Memo::new(move |_| d.with(|d| d.as_ref().map(|d| Datum { x: 0, y: 0, w: 1, h: 1, ..d.clone() })));
    let mine = Memo::new(move |_| known.with(|k| look.with(|d| d.as_ref().and_then(|d| find(k, d).cloned()))));
    let named = move |src: &str| from.with(|s| s.iter().find(|s| s.id == src).map(|s| s.name.clone()));
    let me = Memo::new(move |_| look.with(|d| d.as_ref().and_then(|d| named(&d.src))).unwrap_or_default());
    // Les autres machines d'un même graphique. Une machine retirée disparaît d'elle-même.
    let rest = Memo::new(move |_| {
        look.with(|d| {
            let Some(d) = d.as_ref().filter(|d| d.view == View::Chart) else { return vec![] };
            known.with(|k| d.with.iter().filter_map(|s| Some((named(s)?, k.get(s)?.iter().find(|f| f.key == d.key)?.clone()))).collect::<Vec<_>>())
        })
    });
    // Plusieurs machines dans le bloc : les données venues d'ailleurs disent la leur.
    let whose = Memo::new(move |_| {
        b.with(|b| {
            let l = b.as_ref().map(|b| b.data.as_slice()).unwrap_or_default();
            let real = |d: &&Datum| d.part.is_none() && d.src != "all";
            let me = l.iter().filter(real).find(|d| d.id == id)?;
            // Celles de la machine principale du bloc n'ont pas besoin de le redire.
            let count = |s: &str| l.iter().filter(real).filter(|d| d.src == s).count();
            let most = l.iter().filter(real).map(|d| count(&d.src)).max()?;
            let main = l.iter().filter(real).find(|d| count(&d.src) == most)?;
            (main.src != me.src || (most == 1 && l.iter().filter(real).count() > 1)).then_some(())?;
            from.with(|s| s.iter().find(|s| s.id == me.src).map(|s| s.name.clone()))
        })
    });
    let alone = Memo::new(move |_| b.with(|b| b.as_ref().is_some_and(|b| b.data.len() < 2)));
    let name = Memo::new(move |_| {
        d.with(|d| {
            d.as_ref()
                .map(|d| {
                    if d.name.is_empty() {
                        d.part.as_ref().map(|p| kind_name(p.kind).0).or(mine.with(|f| f.as_ref().map(|f| f.name))).unwrap_or("").to_owned()
                    } else {
                        d.name.clone()
                    }
                })
                .unwrap_or_default()
        })
    });
    let body = move || {
        let edit = e.on.get();
        look.with(|d| {
            let d = d.as_ref()?;
            Some(match &d.part {
                Some(p) => {
                    let (p, own) = (StoredValue::new(p.clone()), d.name.clone());
                    view! { <div class="part" class:chart=p.with_value(|p| only_chart(p).is_some())>
                        {move || (!alone.get()).then(|| { let own = own.clone(); view! { <h3>{move || p.with_value(|p| { let s = a.view.with(|v| summary(a, p, v)); let k = if own.is_empty() { kind_name(p.kind).0 } else { &own }; if s.is_empty() { k.to_owned() } else { format!("{k}, {s}") } })}</h3> } })}
                        {move || a.view.with(|v| p.with_value(|p| part_view(a, p, v)))}
                    </div> }
                    .into_any()
                }
                None => {
                    // Une courbe avance même quand le chiffre ne change pas.
                    if d.view == View::Chart {
                        a.view.track();
                    }
                    mine.with(|f| f.as_ref().map_or_else(|| a.view.with_untracked(|v| gone(d, v)), |f| match whose.get() {
                        Some(w) if d.name.is_empty() && rest.with(Vec::is_empty) => draw(a, &Datum { name: format!("{} · {w}", f.name), ..d.clone() }, f, "", &[], edit),
                        _ => rest.with(|r| draw(a, d, f, &me.get(), r, edit)),
                    }))
                }
            })
        })
    };
    let hold = move |side: Side| {
        move |ev: leptos::ev::PointerEvent| {
            if e.on.get_untracked()
                && let (Some(on), Some(x)) = (board(&ev), d.get_untracked())
            {
                e.down(&ev, Held::Data(Box::new(x), false), side, &on);
            }
        }
    };
    let edge = Memo::new(move |_| b.with(|b| b.as_ref().zip(b.as_ref().and_then(|b| b.data.iter().find(|d| d.id == id))).map_or(0, |(b, d)| b.edge(d))));
    let choose = move || e.pick(b.with_untracked(|b| b.as_ref().map_or(0, |b| b.id)), id);
    let keys = move |ev: leptos::ev::KeyboardEvent| {
        if !e.on.get_untracked() {
            return;
        }
        if enter(&ev) {
            return choose();
        }
        if ev.key() == "Delete" {
            ev.prevent_default();
            return remove(e, id);
        }
        let Some((dx, dy, size)) = arrows(&ev) else { return };
        let cols = b.with_untracked(|b| b.as_ref().map_or(4, Block::cols));
        e.patch_data(id, |d| {
            if size {
                (d.w, d.h) = (add(d.w, dx, 1, cols - d.x), add(d.h, dy, 1, 90));
            } else {
                (d.x, d.y) = (add(d.x, dx, 0, cols - d.w), add(d.y, dy, 0, 90));
            }
        });
        refocus(&ev);
    };
    view! {
        <div class="fact" data-d=id.to_string() data-e=move || Some(edge.get()).filter(|n| *n > 0).map(|n| n.to_string()) data-v=move || look.with(|d| d.as_ref().map_or("part", |d| if d.part.is_some() { "part" } else { css(d.view) }))
            class:sel=move || e.on.get() && e.dat.get() == id tabindex=move || e.on.get().then_some("0") role=move || e.on.get().then_some("button") aria-label=move || e.on.get().then(|| format!("{} {}", t("Régler", "Set up"), name.get()))
            style:grid-column=move || format!("{} / span {}", get(|d| d.x) + 1, get(|d| d.w)) style:grid-row=move || format!("{} / span {}", get(|d| d.y) + 1, get(|d| d.h))
            on:pointerdown=hold(MOVE) on:keydown=keys on:click=move |_| if e.on.get_untracked() && js::narrow() { choose() }>
            <div class="see">{body}</div>
            {move || e.on.get().then(|| view! { {SIDES.map(|(s, n)| view! { <i class="grip" data-g=n on:pointerdown=hold(s)></i> }).collect_view()}<span class="corner little" on:pointerdown=hold((1, 1))>{corner_icon()}</span> })}
        </div>
    }
}

fn css(v: View) -> &'static str {
    match v {
        View::Bar => "bar",
        View::Ring => "ring",
        View::Chart => "chart",
        View::Num => "num",
        View::Text => "text",
        View::Tag => "tag",
        View::List => "list",
        View::Rich => "rich",
        View::Cards => "cards",
        View::Bars => "bars",
        View::Waves => "chart",
        View::Sum => "sum",
    }
}

fn remove(e: Edit, id: u32) {
    let mut l = untrack(move || e.blocks());
    let mut of = 0;
    if let Some(b) = l.iter_mut().find(|b| b.data.iter().any(|d| d.id == id)) {
        b.data.retain(|d| d.id != id);
        of = b.id;
    }
    e.save(l);
    // Le bloc reste choisi : la prochaine donnée ira dedans.
    e.pop.set(false);
    e.dat.set(0);
    e.sel.set(of);
}

// --- ajouter --------------------------------------------------------------------------------

fn plain(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .map(|c| match c {
            'à' | 'â' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' => 'i',
            'ô' | 'œ' => 'o',
            'ù' | 'û' => 'u',
            'ç' => 'c',
            c => c,
        })
        .collect()
}

fn add_panel(e: Edit, known: Memo<Known>, from: Memo<Vec<Source>>, root: NodeRef<leptos::html::Div>) -> impl IntoView {
    // La première machine, tant que rien n'est choisi.
    let cur = Memo::new(move |_| from.with(|l| l.iter().find(|s| s.id == e.src.get()).or(l.first()).cloned()));
    Effect::new(move |_| {
        if let Some(s) = cur.get()
            && e.src.get_untracked() != s.id
        {
            e.src.set(s.id);
        }
    });
    // La machine choisie, même quand c'est un de ses dockers ; puis ses dockers.
    let host =
        Memo::new(move |_| cur.with(|c| c.as_ref().map(|c| box_id(&c.id).map_or_else(|| c.id.clone(), |(m, _)| format!("agent:{m}"))).unwrap_or_default()));
    let inside = Memo::new(move |_| {
        let h = host.get();
        let mine = |s: &Source| box_id(&s.id).is_some_and(|(m, _)| h.strip_prefix("agent:") == Some(m));
        from.with(|l| l.iter().filter(|s| mine(s)).map(|s| (s.id.clone(), s.name.clone())).collect::<Vec<_>>())
    });
    let here =
        move |f: &dyn Fn(&[Fact]) -> AnyView| known.with(|k| cur.with(|s| f(s.as_ref().and_then(|s| k.get(&s.id)).map(Vec::as_slice).unwrap_or_default())));
    let word = RwSignal::new(String::new());
    let target = Memo::new(move |_| {
        let id = e.sel.get();
        known.with(|k| e.blocks().iter().find(|b| b.id == id).map(|b| block_name(b, k)))
    });
    let use_kit = move |k: &Kit| {
        let l = known.with_untracked(|m| cur.with_untracked(|s| s.as_ref().and_then(|s| m.get(&s.id)).cloned().unwrap_or_default()));
        let src = cur.with_untracked(|s| s.as_ref().map(|s| s.id.clone()).unwrap_or_default());
        e.put(|id, next| k.block(id, next, &src, &l));
    };
    let ready = Memo::new(move |_| {
        known.with(|k| {
            cur.with(|s| {
                s.as_ref().map(|s| (s.sort, kits(s.sort).iter().map(|x| x.fits(k.get(&s.id).map(Vec::as_slice).unwrap_or_default())).collect::<Vec<_>>()))
            })
        })
    });
    view! {
        <aside class="panel" aria-label=t("Ajouter", "Add")>
            <div class="row between"><h2>{t("Ajouter", "Add")}</h2><button type="button" class="chip" on:click=move |_| e.adding.set(false)>{t("Fermer", "Close")}</button></div>
            <div class="froms" role="group" aria-label=t("Quelle machine", "Which machine")>
                <For each=move || from.with(|l| l.iter().filter(|s| s.sort != Sort::Box).cloned().collect::<Vec<_>>()) key=|s| (s.id.clone(), s.name.clone()) let(s)>{ let (id, k) = (StoredValue::new(s.id.clone()), s.kind()); view! { <button type="button" aria-pressed=move || host.with(|h| id.with_value(|i| i == h)).to_string() on:click=move |_| e.src.set(id.get_value())><b>{if s.sort == Sort::All { k.to_owned() } else { s.name.clone() }}</b><small>{if s.sort == Sort::All { s.name.clone() } else { k.to_owned() }}</small></button> } }</For>
            </div>
            {move || { let l = inside.get(); (!l.is_empty()).then(|| view! { <label class="row nowrap machine"><span>"Docker"</span><select class="grow" on:change:target=move |ev| e.src.set(ev.target().value())>
                <option value=move || host.get() selected=move || cur.with(|c| c.as_ref().is_none_or(|c| c.sort != Sort::Box))>{t("Toute la machine", "The whole machine")}</option>
                {l.into_iter().map(|(id, n)| { let i = id.clone(); view! { <option value=id selected=move || cur.with(|c| c.as_ref().is_some_and(|c| c.id == i))>{n}</option> } }).collect_view()}
            </select></label> }) }}
            <div class="seg" role="group" aria-label=t("Quoi ajouter", "What to add")>
                <button type="button" aria-pressed=move || (!e.data.get()).to_string() on:click=move |_| e.data.set(false)>{t("Blocs tout prêts", "Ready-made blocks")}</button>
                <button type="button" aria-pressed=move || e.data.get().to_string() on:click=move |_| e.data.set(true)>{t("Données", "Data")}</button>
            </div>
            {move || if e.data.get() { view! {
                <input type="search" autocomplete="off" aria-label=t("Chercher une donnée", "Search data") placeholder=t("Chercher une donnée", "Search data") prop:value=move || word.get() on:input:target=move |ev| word.set(ev.target().value()) />
                <p class="muted small">{move || match target.get() { Some(n) => format!("{} « {n} ».{}", t("Un clic l'ajoute dans", "A click adds it to"), t(" Tu peux aussi la glisser où tu veux.", " You can also drag it anywhere.")), None => t("Glisse une donnée dans un bloc. Un clic en fait un nouveau bloc.", "Drag data into a block. A click makes a new block.").to_owned() }}</p>
                <div class="kits">{move || here(&|l| {
                    let w = plain(word.get().trim());
                    let src = cur.with_untracked(|s| s.as_ref().map(|s| s.id.clone()).unwrap_or_default());
                    let l: Vec<AnyView> = l.iter().filter(|f| plain(f.name).contains(&w)).map(|f| {
                        let (one, two, src2) = (f.clone(), f.clone(), src.clone());
                        let src = src.clone();
                        view! { <button type="button" class="one-fact" on:pointerdown=move |ev| {
                            if let Some(on) = root.get_untracked() {
                                let on: &Element = on.as_ref();
                                let l = untrack(move || e.blocks());
                                let d = one.datum(&src, Edit::next(&l).1, &Block::blank(1, 0, 0, 4, 2));
                                e.down(&ev, Held::Data(Box::new(d), true), MOVE, on);
                            }
                        } on:click=move |ev| if ev.detail() == 0 || js::narrow() || js::coarse() { e.put_data(src2.clone(), &two) }><span>{f.name}</span><small class="num">{match &f.val { Val::List { .. } => format!("{} · {}", t("liste", "list"), f.short()), _ => f.short() }}</small></button> }.into_any()
                    }).collect();
                    if l.is_empty() { view! { <p class="muted">{t("Rien à ce nom ici.", "Nothing by that name here.")}</p> }.into_any() } else { l.into_any() }
                })}</div>
            }.into_any() } else { view! {
                <div class="kits">
                    <button type="button" class="kind blank" on:click=move |_| { e.put(|id, _| { let mut b = Block::blank(id, 0, 0, 4, 4); b.title = t("Mon bloc", "My block").into(); b }); e.data.set(true) }><b>{t("Créer un bloc vide", "Make an empty block")}</b><span class="muted small">{t("Tu y mets les données que tu veux, de n'importe quelle machine", "Put any data you want in it, from any machine")}</span></button>
                    {move || cur.with(|c| c.as_ref().is_some_and(|c| matches!(c.sort, Sort::Unraid | Sort::Opnsense | Sort::Truenas))).then(|| view! { <button type="button" class="kind" data-c="1" on:click=move |_| {
                        let l = known.with_untracked(|m| cur.with_untracked(|s| s.as_ref().and_then(|s| m.get(&s.id)).cloned().unwrap_or_default()));
                        let src = cur.with_untracked(|s| s.as_ref().map(|s| s.id.clone()).unwrap_or_default());
                        let have = untrack(move || e.blocks());
                        e.save(whole(&have, &src, &l));
                    }><b>{move || match cur.with(|c| c.as_ref().map(|c| c.sort)) { Some(Sort::Opnsense) => t("Tout OPNsense", "All of OPNsense"), Some(Sort::Truenas) => t("Tout TrueNAS", "All of TrueNAS"), _ => t("Tout Unraid", "All of Unraid") }}</b><span class="muted small">{t("Tous ses blocs d'un coup, à la suite des tiens", "All its blocks at once, after yours")}</span></button> })}
                    {move || ready.get().map(|(s, fit)| kits(s).into_iter().zip(fit).filter(|x| x.1).map(|(k, _)| { let (n, d, c) = (k.name, k.about, k.color); let k = StoredValue::new(k); view! { <button type="button" class="kind" data-c=c.to_string() on:click=move |_| k.with_value(use_kit)><b>{n}</b><span class="muted small">{d}</span></button> } }).collect_view())}
                </div>
            }.into_any() }}
        </aside>
    }
}

// --- le petit menu ------------------------------------------------------------------------------

fn tune(e: Edit, known: Memo<Known>, from: Memo<Vec<Source>>, blocks: Memo<Vec<Block>>, b: u32, d: u32) -> impl IntoView {
    // Toujours à côté de ce qu'il règle, même quand ça bouge.
    Effect::new(move |_| {
        blocks.track();
        let at = e.anchor();
        request_animation_frame(move || js::place(&at));
    });
    let keys = move |ev: leptos::ev::KeyboardEvent| {
        if ev.key() == "Escape" {
            e.pop.set(false);
        }
    };
    view! {
        <div class="tune" role="dialog" aria-label=t("Réglages", "Settings") on:keydown=keys>
            {if d == 0 { tune_block(e, known, from, b).into_any() } else { tune_data(e, known, from, d).into_any() }}
        </div>
    }
}

fn name_box(
    value: impl Fn() -> String + Copy + Send + 'static,
    hint: impl Fn() -> String + Copy + Send + 'static,
    set: impl Fn(String) + Copy + 'static,
) -> impl IntoView {
    view! { <input maxlength="60" autocomplete="off" aria-label=t("Nom", "Name") placeholder=hint prop:value=value on:change:target=move |ev| set(ev.target().value().trim().to_owned()) /> }
}

/// Change la machine : seulement celles qui ont la même chose à montrer.
/// `keys` : ce qui est montré, avec sa machine d'aujourd'hui.
/// Les machines qui donnent aussi ces données. Relu quand on change de donnée ou
/// de machine, pas à chaque chiffre.
fn owners(e: Edit, from: Memo<Vec<Source>>, now: Memo<Option<(String, Vec<String>)>>) -> Memo<Vec<(String, String)>> {
    Memo::new(move |_| {
        let Some((src, keys)) = now.get() else { return vec![] };
        from.with(|l| {
            l.iter()
                // Un docker se change contre un docker, une machine contre une machine.
                .filter(|s| s.sort != Sort::All && (s.sort == Sort::Box) == box_id(&src).is_some())
                .filter(|s| s.id == src || keys_of(e, &s.id).iter().any(|k| keys.iter().any(|x| x == k)))
                .map(|s| (s.id.clone(), s.label()))
                .collect::<Vec<_>>()
        })
    })
}

fn keys_of(e: Edit, src: &str) -> Vec<&'static str> {
    untrack(move || e.a.view.with(|v| facts(e.a, v, src).into_iter().map(|f| f.key).collect()))
}

/// « 24 h », « 7 j » : la place manque dans le petit menu.
fn short(h: u16) -> String {
    let (n, unit) = hours_name(h).split_once(' ').unwrap_or_default();
    format!("{n} {}", if h > 8000 { unit } else { &unit[..1] })
}

/// Plusieurs machines dans un seul graphique : une couleur chacune.
fn crowd(e: Edit, from: Memo<Vec<Source>>, d: Memo<Option<Datum>>, id: u32) -> impl IntoView {
    // La première machine du graphique dit seulement s'il s'agit de dockers.
    let key =
        Memo::new(move |_| d.with(|d| d.as_ref().map(|d| (if box_id(&d.src).is_some() { "box:/".to_owned() } else { String::new() }, vec![d.key.clone()]))));
    let what = move || {
        if key.with(|k| k.as_ref().is_some_and(|k| !k.0.is_empty())) {
            t("Dockers du graphique", "Containers in the chart")
        } else {
            t("Machines du graphique", "Machines in the chart")
        }
    };
    let can = owners(e, from, key);
    let on = move |s: &str| d.with(|d| d.as_ref().is_some_and(|d| d.src == s || d.with.iter().any(|w| w == s)));
    let flip = move |s: &str| {
        e.patch_data(id, |d| {
            if d.src == s {
                // Il en reste toujours une.
                if !d.with.is_empty() {
                    d.src = d.with.remove(0);
                }
            } else if d.with.iter().any(|w| w == s) {
                d.with.retain(|w| w != s);
            } else if d.with.len() < 11 {
                d.with.push(s.to_owned());
            }
        });
    };
    let all = move || {
        let l: Vec<String> = can.with_untracked(|l| l.iter().map(|x| x.0.clone()).collect());
        e.patch_data(id, |d| {
            let src = d.src.clone();
            d.with = l.iter().filter(|s| **s != src).take(11).cloned().collect();
        });
    };
    move || {
        let l = can.get();
        (l.len() > 1).then(|| view! { <div class="pick" role="group" aria-label=what()><b>{what()}</b><div class="row tight">
            {l.into_iter().map(|(s, n)| { let s = StoredValue::new(s); let n = if s.with_value(|s| box_id(s).is_some()) { n } else { n.rsplit_once(" (").map_or(n.clone(), |x| x.0.to_owned()) }; view! { <button type="button" class="chip" aria-pressed=move || s.with_value(|s| on(s)).to_string() on:click=move |_| s.with_value(|s| flip(s))>{n}</button> } }).collect_view()}
            <button type="button" class="link small" on:click=move |_| all()>{t("Toutes", "All")}</button>
        </div></div> })
    }
}

fn whose_box(
    e: Edit,
    from: Memo<Vec<Source>>,
    now: Memo<Option<(String, Vec<String>)>>,
    set: impl Fn(String, Vec<&'static str>) + Copy + Send + 'static,
) -> impl IntoView {
    let can = owners(e, from, now);
    move || {
        let (l, cur) = (can.get(), now.with(|n| n.as_ref().map(|n| n.0.clone()).unwrap_or_default()));
        (l.len() > 1).then(|| view! { <label class="row nowrap machine"><span>{if box_id(&cur).is_some() { "Docker" } else { "Machine" }}</span><select class="grow" on:change:target=move |ev| { let s = ev.target().value(); let k = keys_of(e, &s); set(s, k) }>
            {l.into_iter().map(|(id, n)| { let on = id == cur; view! { <option value=id selected=on>{n}</option> } }).collect_view()}
        </select></label> })
    }
}

fn tune_block(e: Edit, known: Memo<Known>, from: Memo<Vec<Source>>, id: u32) -> impl IntoView {
    let b = Memo::new(move |_| e.blocks().into_iter().find(|b| b.id == id));
    // Un bloc d'une seule machine peut passer en entier à une autre.
    let now = Memo::new(move |_| {
        b.with(|b| {
            let l: Vec<&Datum> = b.as_ref()?.data.iter().filter(|d| d.part.is_none() && d.src != "all").collect();
            let src = l.first()?.src.clone();
            l.iter().all(|d| d.src == src).then(|| (src, l.iter().map(|d| d.key.clone()).collect()))
        })
    });
    let num = move |f: fn(&Block) -> u8| b.with(|b| b.as_ref().map_or(0, f));
    view! {
        <div class="row nowrap">
            {name_box(move || b.with(|b| b.as_ref().map(|b| b.title.clone()).unwrap_or_default()), move || known.with(|k| b.with(|b| b.as_ref().map(|b| block_name(b, k)).unwrap_or_default())), move |v| e.patch(id, |b| b.title = v))}
            <button type="button" class="chip" aria-label=t("Fermer", "Close") on:click=move |_| e.pop.set(false)>"✕"</button>
        </div>
        {whose_box(e, from, now, move |src, keys| e.patch(id, |b| b.data.iter_mut().filter(|d| d.src != "all" && keys.iter().any(|k| *k == d.key)).for_each(|d| { d.src.clone_from(&src); d.off.clear(); })))}
        <div class="row" role="group" aria-label=t("Couleur", "Colour")>
            {[t("Neutre", "Neutral"), t("Vert", "Green"), t("Bleu", "Blue"), t("Pêche", "Peach"), t("Lilas", "Lilac")].into_iter().enumerate().map(|(i, n)| view! { <button type="button" class="dot" data-c=i.to_string() aria-label=n aria-pressed=move || (usize::from(num(|b| b.color)) == i).to_string() on:click=move |_| e.patch(id, |b| b.color = small(i))></button> }).collect_view()}
        </div>
        {choices(t("Entre les données", "Between data"), vec![t("Rien", "Nothing"), t("Des lignes", "Lines"), t("Des contours", "Outlines")], move || [0, 2, 1][usize::from(num(|b| b.lines).min(2))], move |i| e.patch(id, |b| b.lines = [0, 2, 1][i]))}
        {move || {
            let to = num(|b| b.lines);
            e.blocks().iter().any(|b| b.lines != to).then(|| view! { <button type="button" class="link small" on:click=move |_| { let mut l = untrack(move || e.blocks()); l.iter_mut().for_each(|b| b.lines = to); e.save(l); }>{t("Pareil dans tous les blocs", "Same in every block")}</button> })
        }}
        <div class="row">
            <button type="button" class="chip primary" on:click=move |_| { e.pop.set(false); e.data.set(true); e.adding.set(true) }>{t("Ajouter une donnée", "Add data")}</button>
            <button type="button" class="chip" on:click=move |_| {
                let l = untrack(move || e.blocks());
                if let Some(mut c) = l.iter().find(|b| b.id == id).cloned() {
                    e.put(move |n, next| {
                        c.id = n;
                        for (i, d) in (0..).zip(&mut c.data) { d.id = next + i; }
                        c
                    });
                }
            }>{t("Dupliquer", "Duplicate")}</button>
            <button type="button" class="chip danger" on:click=move |_| { let mut l = untrack(move || e.blocks()); l.retain(|b| b.id != id); settle(&mut l, 0); e.close(); e.save(l); }>{t("Retirer", "Remove")}</button>
        </div>
        <details><summary>{t("Bord du bloc et titre", "Block edge and title")}</summary>
            {choices(t("Bord", "Edge"), vec![t("Ombre", "Shadow"), t("Trait", "Line"), t("Sans fond", "No background")], move || num(|b| b.frame).into(), move |i| e.patch(id, |b| b.frame = small(i)))}
            {choices(t("Titre", "Title"), vec![t("Affiché", "Shown"), t("Caché", "Hidden")], move || usize::from(num(|b| b.bare.into())), move |i| e.patch(id, |b| b.bare = i == 1))}
        </details>
    }
}

fn tune_data(e: Edit, known: Memo<Known>, from: Memo<Vec<Source>>, id: u32) -> impl IntoView {
    let d = Memo::new(move |old: Option<&Option<Datum>>| e.blocks().into_iter().flat_map(|b| b.data).find(|d| d.id == id).or_else(|| old.cloned().flatten()));
    // Seulement sa forme : les chiffres en direct ne doivent rien refermer.
    #[derive(Clone, PartialEq)]
    struct Shape {
        name: &'static str,
        note: bool,
        views: &'static [View],
        cols: Vec<(&'static str, &'static str)>,
        def: usize,
        can: Vec<usize>,
        rows: Vec<(String, String)>,
    }
    let shape = Memo::new(move |_| {
        known.with(|k| {
            d.with(|d| {
                let f = find(k, d.as_ref()?)?;
                let (cols, def, can, rows) = match &f.val {
                    Val::List { cols, def, rows } => (cols.clone(), *def, tracked(rows.iter()), rows.iter().map(|r| (r.key.clone(), r.name.clone())).collect()),
                    _ => (vec![], 0, vec![], vec![]),
                };
                Some(Shape { name: f.name, note: f.val == Val::Note, views: f.views(), cols, def, can, rows })
            })
        })
    });
    let part = Memo::new(move |_| d.with(|d| d.as_ref().and_then(|d| d.part.as_ref().map(|p| p.kind))));
    let view = Memo::new(move |_| d.with(|d| d.as_ref().map(|d| d.view)));
    let now = Memo::new(move |_| d.with(|d| d.as_ref().filter(|d| d.part.is_none() && d.src != "all").map(|d| (d.src.clone(), vec![d.key.clone()]))));
    // Un graphique peut montrer plusieurs machines, sauf celui d'une liste.
    let many = Memo::new(move |_| {
        view.get() == Some(View::Chart) && part.get().is_none() && now.with(Option::is_some) && shape.with(|s| s.as_ref().is_some_and(|s| s.cols.is_empty()))
    });
    let hint = move || part.get().map(|k| kind_name(k).0).or(shape.with(|s| s.as_ref().map(|s| s.name))).unwrap_or("").to_owned();
    view! {
        <div class="row nowrap">
            {name_box(move || d.with(|d| d.as_ref().map(|d| d.name.clone()).unwrap_or_default()), hint, move |v| e.patch_data(id, |d| d.name = v))}
            <button type="button" class="chip" aria-label=t("Fermer", "Close") on:click=move |_| e.pop.set(false)>"✕"</button>
        </div>
        {move || if many.get() { crowd(e, from, d, id).into_any() } else { whose_box(e, from, now, move |src, _| e.patch_data(id, |d| { d.with.retain(|s| *s != src); d.src.clone_from(&src); d.off.clear(); })).into_any() }}
        {move || part.get().map(|k| tune_part(e, id, k, d))}
        {move || shape.get().filter(|_| part.get().is_none()).map(|s| view! {
            <div class="how" role="group" aria-label=t("Comment la montrer", "How to show it")>
                {s.views.iter().map(|v| { let v = *v; let (n, p) = view_name(v); view! { <button type="button" aria-pressed=move || (view.get() == Some(v)).to_string() on:click=move |_| e.patch_data(id, |d| {
                    // Assez de place pour la nouvelle façon, sans perdre la largeur voulue.
                    let (w, h) = v.size();
                    let flat = matches!(v, View::Bar | View::Text | View::Tag);
                    d.view = v;
                    d.w = d.w.max(w);
                    d.h = if flat { h } else { d.h.max(h) };
                })><svg viewBox="0 0 24 18" aria-hidden="true"><path d=p /></svg>{n}</button> } }).collect_view()}
            </div>
            {s.note.then(|| view! { <textarea class="plain" maxlength="1000" aria-label=t("Texte", "Text") placeholder=t("Ton texte", "Your text") prop:value=move || d.with(|d| d.as_ref().map(|d| d.text.clone()).unwrap_or_default()) on:change:target=move |ev| { let v = ev.target().value().replace('\r', ""); e.patch_data(id, |d| d.text = v) }></textarea> })}
            {move || matches!(view.get(), Some(View::Chart | View::Waves)).then(|| view! { <div class="seg" role="group" aria-label=t("Période", "Period")>{HOURS.iter().map(|h| { let h = *h; view! { <button type="button" aria-label=hours_name(h) aria-pressed=move || d.with(|d| d.as_ref().is_some_and(|d| d.hours == h)).to_string() on:click=move |_| e.patch_data(id, |d| d.hours = h)>{short(h)}</button> } }).collect_view()}</div> })}
            {
                let (cols, def, rows) = (s.cols.clone(), s.def, s.rows.clone());
                let keys = StoredValue::new(cols.clone());
                // Dans un graphique, seulement ce qui a une courbe.
                let can = StoredValue::new(s.can.clone());
                let drawn = move || matches!(view.get(), Some(View::Chart | View::Waves));
                let shown = move |i: usize| {
                    let g = drawn();
                    d.with(|d| d.as_ref().is_some_and(|d| keys.with_value(|c| if g { can.with_value(|l| charted(d, c, def, l)) } else { picked(d, c, def) }.contains(&i))))
                };
                (cols.len() > 1).then(|| view! {
                    {move || (view.get() != Some(View::Sum) && (!drawn() || can.with_value(|l| l.len() > 1))).then(|| view! { <div class="pick" role="group" aria-label=t("Informations montrées", "Information shown")><b>{t("Informations montrées", "Information shown")}</b><div class="row tight">
                        {keys.get_value().into_iter().enumerate().filter(|(i, _)| !drawn() || can.with_value(|l| l.contains(i))).map(|(i, (_, n))| view! { <button type="button" class="chip" aria-pressed=move || shown(i).to_string() on:click=move |_| e.patch_data(id, |d| {
                            let l = keys.with_value(|c| { let mut l = picked(d, c, def); if drawn() { let g = can.with_value(|x| charted(d, c, def, x)); l.retain(|x| !can.with_value(|y| y.contains(x))); l.extend(g); }
                            if l.contains(&i) { l.retain(|x| *x != i) } else { l.push(i) } l.iter().map(|x| c[*x].0.to_owned()).collect() });
                            d.cols = Some(l);
                        })>{n}</button> }).collect_view()}
                    </div></div> })}
                }).into_iter().map(IntoAny::into_any).chain((rows.len() > 1).then(|| view! {
                    <details><summary>{t("Choisir les lignes", "Choose the rows")}</summary><div class="row tight">
                        {rows.into_iter().map(|(k, n)| { let k = StoredValue::new(k); view! { <button type="button" class="chip" aria-pressed=move || k.with_value(|k| d.with(|d| d.as_ref().is_some_and(|d| !d.off.contains(k)))).to_string() on:click=move |_| e.patch_data(id, |d| k.with_value(|k| if d.off.contains(k) { d.off.retain(|x| x != k) } else { d.off.push(k.clone()) }))>{n}</button> } }).collect_view()}
                    </div></details>
                }.into_any())).collect_view()
            }
        })}
        {move || (d.with(|d| d.as_ref().is_some_and(|d| pictures(&d.key))) && !matches!(view.get(), Some(View::Chart | View::Waves | View::Sum))).then(|| choices(t("Images devant les noms", "Pictures before the names"), vec![t("Montrées", "Shown"), t("Cachées", "Hidden")], move || usize::from(d.with(|d| d.as_ref().is_some_and(|d| d.bare))), move |i| e.patch_data(id, |d| d.bare = i == 1)))}
        {choices(t("Autour de cette donnée", "Around this data"), vec![t("Comme le bloc", "Like the block"), t("Rien", "Nothing"), t("Contour", "Outline"), t("Ligne dessous", "Line below"), t("Ligne à droite", "Line on the right")], move || d.with(|d| [0, 2, 3, 4, 1][usize::from(d.as_ref().map_or(0, |d| d.edge).min(4))]), move |i| e.patch_data(id, |d| d.edge = [0, 4, 1, 2, 3][i]))}
        <div class="row">
            <button type="button" class="chip" on:click=move |_| {
                let mut l = untrack(move || e.blocks());
                let (_, next) = Edit::next(&l);
                if let Some(b) = l.iter_mut().find(|b| b.data.iter().any(|d| d.id == id)) {
                    if let Some(mut c) = b.data.iter().find(|d| d.id == id).cloned() {
                        c.id = next;
                        (c.x, c.y, c.w, c.h) = b.room(c.w, c.h);
                        b.edit(next, |b| b.data.push(c));
                    }
                    let of = b.id;
                    settle(&mut l, of);
                    e.save(l);
                    e.dat.set(next);
                }
            }>{t("Dupliquer", "Duplicate")}</button>
            <button type="button" class="chip danger" on:click=move |_| remove(e, id)>{t("Retirer", "Remove")}</button>
        </div>
    }
}

/// Un morceau tout fait : ses affichages, puis le reste, replié.
fn tune_part(e: Edit, id: u32, k: Kind, d: Memo<Option<Datum>>) -> impl IntoView {
    let a = e.a;
    let part = Memo::new(move |_| d.with(|d| d.as_ref().and_then(|d| d.part.clone())).unwrap_or_else(|| Part::new(k)));
    let set = move |f: &dyn Fn(&mut Part)| {
        e.patch_data(id, |d| {
            if let Some(p) = &mut d.part {
                f(p);
            }
        });
    };
    let items = Memo::new(move |_| a.view.with(|v| listed(a, k, v).into_iter().map(|i| (i.key, i.name)).collect::<Vec<_>>()));
    let views = [t("Barres", "Bars"), t("Cercles", "Rings"), t("Graph", "Chart"), t("Texte", "Text")];
    let names = stat_names(k);
    let boxed = matches!(k, Kind::Docker | Kind::Apps);
    let clicks: &'static [Click] = if boxed { &CLICKS } else { &[Click::Auto, Click::None] };
    view! {
        {(k == Kind::Note).then(|| view! { <textarea class="plain" maxlength="1000" aria-label=t("Texte", "Text") prop:value=move || part.with(|p| p.note.clone()) on:change:target=move |ev| { let v = ev.target().value().replace('\r', ""); set(&|p| p.note.clone_from(&v)) }></textarea> })}
        {names.into_iter().enumerate().map(|(n, name)| view! { <div class="pick" role="group" aria-label=name><b>{name}</b><div class="row tight">
            {views.iter().enumerate().map(|(i, l)| { let i = small(i); view! { <button type="button" class="chip" aria-pressed=move || part.with(|p| p.show.get(n).is_some_and(|s| s.contains(&i))).to_string() on:click=move |_| set(&|p| if let Some(s) = p.show.get_mut(n) { if s.contains(&i) { s.retain(|x| *x != i) } else { s.push(i) } })>{*l}</button> } }).collect_view()}
        </div></div> }).collect_view()}
        {move || part.with(|p| p.show.iter().any(|s| s.contains(&2))).then(|| choices(t("Période du graph", "Chart period"), HOURS.iter().map(|h| hours_name(*h)).collect(), move || HOURS.iter().position(|h| part.with(|p| p.hours == *h)).unwrap_or(1), move |i| set(&|p| p.hours = HOURS[i])))}
        {(!matches!(k, Kind::Note | Kind::Clock | Kind::Log)).then(|| view! { <details><summary>{t("Plus de réglages", "More settings")}</summary>
            {move || (!items.with(Vec::is_empty)).then(|| view! { <div class="pick" role="group" aria-label=t("Dedans", "Inside")><b>{t("Dedans", "Inside")}</b><div class="row tight">
                {items.get().into_iter().map(|(k, n)| { let k = StoredValue::new(k); view! { <button type="button" class="chip" aria-pressed=move || k.with_value(|k| part.with(|p| !p.off.contains(k))).to_string() on:click=move |_| k.with_value(|k| set(&|p| if p.off.contains(k) { p.off.retain(|x| x != k) } else { p.off.push(k.clone()) }))>{n}</button> } }).collect_view()}
            </div></div> })}
            {matches!(k, Kind::Machines | Kind::Docker | Kind::Apps).then(|| choices(t("Images devant les noms", "Pictures before the names"), vec![t("Montrées", "Shown"), t("Cachées", "Hidden")], move || usize::from(part.with(|p| p.bare)), move |i| set(&|p| p.bare = i == 1)))}
            {(k.stats() > 0).then(|| choices(t("Ordre", "Order"), vec![t("Normal", "Normal"), t("Par nom", "By name"), t("Le plus utilisé", "Most used")], move || part.with(|p| p.sort.into()), move |i| set(&|p| p.sort = small(i))))}
            {choices(t("Quand je clique dessus", "When I click it"), if boxed { clicks.iter().map(|c| click_name(*c)).collect() } else { vec![t("Ouvrir sa page", "Open its page"), t("Rien", "Nothing")] }, move || clicks.iter().position(|c| part.with(|p| p.click == *c)).unwrap_or(0), move |i| set(&|p| p.click = clicks[i]))}
        </details> })}
    }
}
