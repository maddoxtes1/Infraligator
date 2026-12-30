// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Terminaux SSH dans des fenêtres flottantes : on peut en ouvrir plusieurs, les
//! déplacer, les réduire et changer de page sans couper leur session.
use crate::core::{App, app, text_of};
use crate::js;
use crate::list::{CROSS, icon as line};
use crate::text::{explain, power_word, t};
use crate::widgets::{badge, free, open_modal, x_head};
use leptos::ev::PointerEvent;
use leptos::prelude::*;
use serde_json::json;
use wasm_bindgen::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Wait,
    Open,
    Closed,
}

#[derive(Clone)]
pub struct Term {
    n: usize,
    machine: String,
    name: String,
    user: String,
    st: RwSignal<State>,
    err: RwSignal<Option<String>>,
    small: RwSignal<bool>,
    at: RwSignal<(f64, f64)>,
    /// La fenêtre touchée en dernier passe devant.
    front: RwSignal<usize>,
}

const MAX: usize = 8;

/// Utilisateur réglé pour le terminal de cette machine.
pub fn user(a: App, machine: &str) -> Option<String> {
    a.machine(machine).and_then(|m| m["live"]["data"]["health"]["config"]["ssh_user"].as_str().map(str::to_owned))
}

/// Ouvre un terminal, ou explique comment l'activer.
pub fn open(a: App, machine: String) {
    if user(a, &machine).is_some() {
        return show(a, machine);
    }
    // Peut-être vient-il d'être activé : on regarde l'état le plus récent.
    leptos::task::spawn_local(async move {
        a.refresh().await;
        show(a, machine);
    });
}

fn show(a: App, machine: String) {
    let Some(m) = a.machine(&machine) else { return a.say(explain("unknown_machine")) };
    let Some(user) = user(a, &machine) else { return help(a, text_of(&m["name"]), m["mode"] == "unraid") };
    if a.terms.with_untracked(Vec::len) >= MAX {
        return a.say(t("Huit terminaux au plus : ferme-en un d'abord.", "Eight terminals at most: close one first."));
    }
    free(|| {
        thread_local!(static N: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
        N.set(N.get() + 1);
        let n = N.get();
        let k = (n % 6) as f64;
        let x = Term {
            n,
            machine,
            name: text_of(&m["name"]),
            user,
            st: RwSignal::new(State::Wait),
            err: RwSignal::new(None),
            small: RwSignal::new(false),
            at: RwSignal::new((40.0 + k * 34.0, 90.0 + k * 34.0)),
            front: RwSignal::new(n),
        };
        a.terms.update(|l| l.push(x.clone()));
        a.close();
        start(a, x);
    });
}

fn id(n: usize) -> String {
    format!("term-{n}")
}

/// Une signature par session : clé SSH à usage unique.
fn start(a: App, x: Term) {
    if a.machine(&x.machine).is_some_and(|m| m["power"] == "off") {
        return x.st.set(State::Closed);
    }
    x.st.set(State::Wait);
    x.err.set(None);
    leptos::task::spawn_local(async move {
        let m = x.machine.clone();
        let r: Result<(), String> = async {
            let p = a.post(&format!("/api/machines/{m}/ssh/prepare"), json!({})).await?;
            let env = a.sign(&m, "ssh.open", &m, p["params"].clone(), &a.fresh_policy(&m).await).await?;
            a.post(&format!("/api/machines/{m}/ssh"), json!({"terminal": p["terminal"], "envelope": env})).await?;
            let st = x.st;
            let cb = Closure::<dyn FnMut(String)>::new(move |s: String| {
                let _ = st.try_set(if s == "open" { State::Open } else { State::Closed });
            });
            let url = format!("{}/api/terminal/{}", window().location().origin().unwrap_or_default(), text_of(&p["terminal"]));
            js::text(js::term_open(&id(x.n), &url, &cb).await)?;
            cb.forget();
            Ok(())
        }
        .await;
        if let Err(e) = r {
            let _ = x.st.try_set(State::Closed);
            let _ = x.err.try_set(Some(explain(&e)));
        }
    });
}

fn end(a: App, n: usize) {
    js::term_close(&id(n));
    a.terms.update(|l| l.retain(|x| x.n != n));
}

pub fn close_all(a: App) {
    for x in a.terms.get_untracked() {
        end(a, x.n);
    }
}

/// Bouton toujours là : s'il manque un réglage, il dit lequel.
fn help(a: App, name: String, unraid: bool) {
    open_modal(a, move || {
        view! {
            {x_head(format!("Terminal · {name}"), move || a.close())}
            <p>{t("Le terminal n'est pas encore activé sur cette machine. Il ne peut pas l'être d'ici, exprès : il faut lancer une commande dessus, une seule fois.", "The terminal is not enabled on this machine yet. It cannot be done from here, on purpose: one command has to be run on it, once.")}</p>
            {if unraid { view! { <p class="note">{t("Unraid oublie ce réglage à chaque redémarrage : le terminal n'y est pas proposé. Utilise celui de sa page web.", "Unraid forgets this setting at every reboot: the terminal is not offered there. Use the one on its web page.")}</p> }.into_any() } else { view! {
                <h3>{t("Sur la machine, en root", "On the machine, as root")}</h3><pre id="ssh-help">"infra-agent sshd-setup UTILISATEUR"</pre>
                <p class="small muted">{t("UTILISATEUR est ton compte normal sur cette machine, pas root. Une fois dans le terminal, « su - » ou « sudo -i » demande le mot de passe pour devenir root.", "UTILISATEUR is your normal account on that machine, not root. Once in the terminal, \"su -\" or \"sudo -i\" asks for the password to become root.")}</p>
                <p class="small muted">{t("Le bouton marche ensuite tout seul, en moins d'une minute. Le pare-feu doit laisser le dashboard joindre le port SSH de la machine.", "The button then works by itself, within a minute. The firewall must let the dashboard reach the machine's SSH port.")}</p>
            }.into_any() }}
        }
    });
}

/// Fenêtres et barre du bas, au-dessus de toutes les pages.
pub fn layer() -> impl IntoView {
    let a = app();
    view! {
        <div class="wins"><For each=move || a.terms.get() key=|x| x.n let(x)>{window_view(a, x)}</For></div>
        {move || a.terms.with(|l| !l.is_empty()).then(|| view! { <div class="dock" role="toolbar" aria-label=t("Terminaux ouverts", "Open terminals")>
            <For each=move || a.terms.get() key=|x| x.n let(x)>{ let (y, small, st, n) = (x.name.clone(), x.small, x.st, x.n); let z = x.clone(); view! {
                <button type="button" class:primary=move || !small.get() on:click=move |_| { small.update(|s| *s = !*s); if !small.get_untracked() { raise(a, &z); js::term_focus(&id(n)); } }>
                    <i aria-hidden="true">{move || match st.get() { State::Open => "●", State::Wait => "…", State::Closed => "○" }}</i>{y}</button>
            } }</For>
        </div> })}
    }
}

fn raise(a: App, x: &Term) {
    let top = a.terms.with_untracked(|l| l.iter().map(|x| x.front.get_untracked()).max().unwrap_or(0));
    if x.front.get_untracked() < top || a.terms.with_untracked(Vec::len) == 1 {
        x.front.set(top + 1);
    }
}

fn window_view(a: App, x: Term) -> impl IntoView {
    let (at, small, st, err, n, front) = (x.at, x.small, x.st, x.err, x.n, x.front);
    let grab = StoredValue::new(None::<(f64, f64)>);
    let down = move |e: PointerEvent| {
        if event_target::<leptos::web_sys::Element>(&e).closest("button").ok().flatten().is_some() {
            return;
        }
        let (px, py) = at.get_untracked();
        grab.set_value(Some((f64::from(e.client_x()) - px, f64::from(e.client_y()) - py)));
        js::hold(&event_target(&e), e.pointer_id());
    };
    let slide = move |e: PointerEvent| {
        if let Some((dx, dy)) = grab.get_value() {
            // La barre de titre ne sort jamais de l'écran.
            let w = window().inner_width().ok().and_then(|w| w.as_f64()).unwrap_or(800.0);
            let h = window().inner_height().ok().and_then(|h| h.as_f64()).unwrap_or(600.0);
            at.set(((f64::from(e.client_x()) - dx).clamp(-200.0, w - 160.0), (f64::from(e.client_y()) - dy).clamp(0.0, h - 60.0)));
        }
    };
    let (x1, x2, x3) = (x.clone(), x.clone(), x.clone());
    let label = format!("Terminal {}", x.name);
    let (m2, m3) = (x.machine.clone(), x.machine.clone());
    // Une machine arrêtée ne répondra pas : inutile de laisser « Connexion… ».
    let gone = Memo::new(move |_| {
        let p =
            a.view.with(|v| v["machines"].as_array().into_iter().flatten().find(|m| m["id"] == m3.as_str()).map(|m| text_of(&m["power"]))).unwrap_or_default();
        if ["off", "starting", "stopping", "restarting"].contains(&p.as_str()) { p } else { String::new() }
    });
    view! {
        <div class="win" class:off=small role="dialog" aria-label=label style:left=move || format!("{}px", at.get().0) style:top=move || format!("{}px", at.get().1) style:z-index=move || (12 + front.get().min(100_000)).to_string() on:pointerdown=move |_| raise(a, &x1)>
            <div class="win-head" on:pointerdown=down on:pointermove=slide on:pointerup=move |_| grab.set_value(None) on:pointercancel=move |_| grab.set_value(None)>
                <b>{x.name.clone()}</b><span class="muted small">{format!("{}@{}", x.user, x.machine)}</span>
                {move || match st.get() { _ if !gone.with(String::is_empty) => badge("", power_word(&gone.get())), State::Open => badge("good", t("Connecté", "Connected")), State::Wait => badge("", t("Connexion…", "Connecting…")), State::Closed => badge("", t("Fermé", "Closed")) }}
                <span class="push row tight">
                    {move || (st.get() == State::Closed && gone.with(String::is_empty)).then(|| { let x = x2.clone(); view! { <button type="button" on:click=move |_| start(a, x.clone())>{t("Reconnecter", "Reconnect")}</button> } })}
                    <button type="button" title=t("Un autre terminal sur cette machine", "Another terminal on this machine") on:click=move |_| open(a, x3.machine.clone())>"+"</button>
                    <button type="button" title=t("Réduire, sans couper", "Minimise, without closing") aria-label=t("Réduire", "Minimise") on:click=move |_| small.set(true)>"–"</button>
                    <button type="button" class="key" title=t("Fermer la session", "Close the session") aria-label=t("Fermer la session", "Close the session") on:click=move |_| end(a, n)>{line(CROSS)}</button>
                </span>
            </div>
            {move || (!gone.with(String::is_empty)).then(|| { let m = m2.clone(); let p = gone.get(); view! { <div class="note row between"><span>{format!("{} : {}", t("Machine", "Machine"), power_word(&p))}</span>
                {(p == "off").then(|| view! { <button type="button" class="primary" disabled=a.busy on:click=move |_| crate::pages::start_machine(a, m.clone())>{t("Démarrer la machine", "Start the machine")}</button> })}</div> } })}
            {move || err.get().filter(|_| gone.with(String::is_empty)).map(|e| view! { <p class="note bad">{e}</p> })}
            <div class="screen" id=id(n)></div>
        </div>
    }
}
