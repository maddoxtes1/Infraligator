// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Fenêtres de config flottantes : on les déplace, les réduit et change leur taille
//! sans perdre ce qui y est écrit, et le terminal s'ouvre à côté. La fenêtre de
//! signature reste toujours au-dessus, et bloque tout le reste.
use crate::core::{App, app};
use crate::js;
use crate::list::{CROSS, icon as line};
use crate::text::t;
use crate::widgets::{Text, free};
use leptos::ev::PointerEvent;
use leptos::prelude::*;
use std::sync::Arc;

type Body = Arc<dyn Fn(Pane) -> AnyView + Send + Sync>;

#[derive(Clone, Copy)]
pub struct Pane {
    pub n: usize,
    /// Ce qu'elle montre : la même chose ne s'ouvre pas deux fois. Vide : sans objet.
    pub key: Text,
    /// La partie demandée par le dernier clic qui l'a ramenée devant.
    pub part: RwSignal<Option<String>>,
    title: Signal<String>,
    /// La machine dont le terminal s'ouvre d'ici, ou rien.
    pub machine: Signal<String>,
    slim: bool,
    body: StoredValue<Body>,
    small: RwSignal<bool>,
    at: RwSignal<(f64, f64)>,
    front: RwSignal<usize>,
}

const MAX: usize = 8;

thread_local!(static TOP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

/// La place juste au-dessus de toutes les fenêtres, terminaux compris.
pub fn above() -> usize {
    TOP.set(TOP.get() + 1);
    TOP.get()
}

/// Passe devant les autres, si ce n'est pas déjà fait.
pub fn raise(front: RwSignal<usize>) {
    if front.get_untracked() != TOP.get() {
        front.set(above());
    }
}

/// Déplacer une fenêtre par sa barre de titre.
#[derive(Clone, Copy)]
pub struct Drag {
    at: RwSignal<(f64, f64)>,
    grab: StoredValue<Option<(f64, f64)>>,
}

impl Drag {
    pub fn new(at: RwSignal<(f64, f64)>) -> Self {
        Self { at, grab: StoredValue::new(None) }
    }

    pub fn down(self, e: &PointerEvent) {
        if event_target::<leptos::web_sys::Element>(e).closest("button").ok().flatten().is_some() {
            return;
        }
        let (px, py) = self.at.get_untracked();
        self.grab.set_value(Some((f64::from(e.client_x()) - px, f64::from(e.client_y()) - py)));
        js::hold(&event_target(e), e.pointer_id());
    }

    pub fn slide(self, e: &PointerEvent) {
        if let Some((dx, dy)) = self.grab.get_value() {
            // La barre de titre ne sort jamais de l'écran.
            let (w, h) = screen();
            self.at.set(((f64::from(e.client_x()) - dx).clamp(-200.0, w - 160.0), (f64::from(e.client_y()) - dy).clamp(0.0, h - 60.0)));
        }
    }

    pub fn up(self) {
        self.grab.set_value(None);
    }
}

fn screen() -> (f64, f64) {
    let of = |x: Result<wasm_bindgen::JsValue, _>, or: f64| x.ok().and_then(|x| x.as_f64()).unwrap_or(or);
    (of(window().inner_width(), 800.0), of(window().inner_height(), 600.0))
}

/// Où poser un terminal : en bas à gauche quand une config est ouverte, pour que
/// ses cases restent visibles.
pub fn beside(a: App) -> Option<(f64, f64)> {
    let open = a.panes.with_untracked(|l| l.iter().any(|p| !p.small.get_untracked()));
    open.then(|| (8.0, (screen().1 - 530.0).max(70.0)))
}

/// Ramène devant la fenêtre qui montre déjà ceci.
pub fn front(a: App, key: &str, part: Option<String>) -> bool {
    let Some(p) = a.panes.with_untracked(|l| l.iter().find(|p| p.key.with_untracked(|k| k == key)).copied()) else { return false };
    a.close();
    p.part.set(part);
    p.show();
    true
}

/// `machine` : celle dont on peut ouvrir le terminal. `slim` : une seule colonne.
pub fn open<V: IntoView + 'static>(
    a: App,
    key: String,
    title: impl Fn() -> String + Send + Sync + 'static,
    machine: impl Fn() -> String + Send + Sync + 'static,
    slim: bool,
    body: impl Fn(Pane) -> V + Send + Sync + 'static,
) {
    if !key.is_empty() && front(a, &key, None) {
        return;
    }
    if a.panes.with_untracked(Vec::len) >= MAX {
        return a.say(t("Huit fenêtres de config au plus : ferme-en une d'abord.", "Eight settings windows at most: close one first."));
    }
    let n = above();
    let k = (n % 4) as f64;
    let (w, h) = screen();
    let wide = if slim { 704.0 } else { 1120.0 };
    let p = free(|| Pane {
        n,
        key: RwSignal::new(key),
        part: RwSignal::new(None),
        title: Signal::derive(title),
        machine: Signal::derive(machine),
        slim,
        body: StoredValue::new(Arc::new(move |p| body(p).into_any())),
        small: RwSignal::new(false),
        at: RwSignal::new((((w - wide) / 2.0 + k * 26.0).max(8.0), if h > 860.0 { 24.0 + k * 20.0 } else { 8.0 })),
        front: RwSignal::new(n),
    });
    a.close();
    a.panes.update(|l| l.push(p));
}

impl Pane {
    pub fn close(self, a: App) {
        a.panes.update(|l| l.retain(|p| p.n != self.n));
    }

    pub fn show(self) {
        self.small.set(false);
        raise(self.front);
    }

    /// Encore ouverte, même réduite.
    pub fn alive(self, a: App) -> bool {
        a.panes.with_untracked(|l| l.iter().any(|p| p.n == self.n))
    }
}

/// Cette machine peut montrer un terminal : allumée, et pas un hôte Proxmox.
pub fn has_term(a: App, machine: &str) -> bool {
    !machine.is_empty()
        && a.view.with(|v| v["machines"].as_array().into_iter().flatten().any(|m| m["id"] == machine && m["power"] == "on" && m["mode"] != "proxmox"))
}

/// Le terminal de la machine, ou celui déjà ouvert sur elle.
pub fn term_button(a: App, machine: Signal<String>, label: &'static str) -> impl IntoView {
    move || {
        has_term(a, &machine.get()).then(|| {
            view! { <button type="button" title=t("Ouvre le terminal de la machine à côté, sans fermer cette fenêtre", "Opens the machine's terminal alongside, without closing this window") on:click=move |_| crate::term::near(a, machine.get_untracked())>{label}</button> }
        })
    }
}

/// Dans la barre du bas, avant les terminaux.
pub fn dock(a: App) -> impl IntoView {
    view! { <For each=move || a.panes.get() key=|p| p.n let(p)>
        <button type="button" class:primary=move || !p.small.get() on:click=move |_| if p.small.get_untracked() { p.show() } else { p.small.set(true) }><i aria-hidden="true">"✎"</i>{move || p.title.get()}</button>
    </For> }
}

pub fn panes(a: App) -> impl IntoView {
    view! { <For each=move || a.panes.get() key=|p| p.n let(p)>{pane(p)}</For> }
}

fn pane(p: Pane) -> impl IntoView {
    let a = app();
    let drag = Drag::new(p.at);
    let close = t("Fermer", "Close");
    view! {
        <div class="win pane" class:slim=p.slim class:off=p.small role="dialog" aria-label=p.title style:left=move || format!("{}px", p.at.get().0) style:top=move || format!("{}px", p.at.get().1) style:z-index=move || (12 + p.front.get().min(100_000)).to_string() on:pointerdown=move |_| raise(p.front)>
            <div class="win-head" on:pointerdown=move |e| drag.down(&e) on:pointermove=move |e| drag.slide(&e) on:pointerup=move |_| drag.up() on:pointercancel=move |_| drag.up()>
                <b title=p.title>{p.title}</b>
                <span class="push row tight">
                    {term_button(a, p.machine, "Terminal")}
                    <button type="button" title=t("Réduire, sans rien perdre", "Minimise, without losing anything") aria-label=t("Réduire", "Minimise") on:click=move |_| p.small.set(true)>"–"</button>
                    <button type="button" class="key" title=close aria-label=close on:click=move |_| p.close(a)>{line(CROSS)}</button>
                </span>
            </div>
            <div class="in-pane">{p.body.get_value()(p)}</div>
        </div>
    }
}
