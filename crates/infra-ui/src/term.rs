// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Fenêtres flottantes : terminal d'une machine (SSH) ou d'un docker, et journaux.
//! On peut en ouvrir plusieurs, les déplacer, les réduire et changer de page sans
//! couper leur session.
use crate::core::{App, app, text_of};
use crate::js;
use crate::list::{CROSS, icon as line};
use crate::text::{explain, no_shell, power_word, t};
use crate::widgets::{badge, button, free, open_modal, x_head};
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

#[derive(Clone, PartialEq)]
enum Kind {
    /// Le compte utilisé sur la machine.
    Ssh(String),
    /// Unraid : par son agent, puis le mot de passe root.
    Host,
    /// Le docker dans lequel les commandes sont tapées.
    Docker(String),
    /// Le docker dont on lit les journaux.
    Logs(String),
}

#[derive(Clone)]
pub struct Term {
    n: usize,
    machine: String,
    name: String,
    kind: Kind,
    /// Journaux : ce qui a été lu.
    text: RwSignal<String>,
    st: RwSignal<State>,
    err: RwSignal<Option<String>>,
    /// Rouvrir ne servirait à rien : ce docker n'a pas de shell.
    never: RwSignal<bool>,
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

/// Permis sur la page d'Infraligator dans Unraid.
fn host(a: App, machine: &str) -> bool {
    a.machine(machine).is_some_and(|m| m["live"]["data"]["health"]["terminal"] == true && m["live"]["data"]["health"]["actions_enabled"] == true)
}

/// Ouvre un terminal, ou explique comment l'activer.
pub fn open(a: App, machine: String) {
    if user(a, &machine).is_some() || host(a, &machine) {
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
    if m["mode"] == "unraid" && host(a, &machine) {
        if let Some(x) = add(a, machine, Kind::Host, String::new()) {
            start(a, x);
        }
        return;
    }
    let Some(user) = user(a, &machine).filter(|_| m["mode"] != "unraid") else { return help(a, text_of(&m["name"]), m["mode"] == "unraid") };
    if let Some(x) = add(a, machine, Kind::Ssh(user), String::new()) {
        start(a, x);
    }
}

/// Un terminal dans un docker : une signature directe à chaque fois.
pub fn inside(a: App, machine: String, name: String) {
    if let Some(x) = add(a, machine, Kind::Docker(name), String::new()) {
        start(a, x);
    }
}

fn logs_path(name: &str) -> String {
    format!("/v1/containers/{name}/logs?tail=300")
}

/// Les journaux d'un docker. Déjà ouverts : leur fenêtre revient devant.
pub fn logs(a: App, machine: String, name: String) {
    let kind = Kind::Logs(name.clone());
    if let Some(x) = a.terms.get_untracked().into_iter().find(|x| x.machine == machine && x.kind == kind) {
        a.close();
        x.small.set(false);
        return raise(a, &x);
    }
    a.run(async move {
        let first = text_of(&a.read(&machine, &logs_path(&name)).await?["logs"]);
        if let Some(x) = add(a, machine, kind, first) {
            x.st.set(State::Open);
            js::log_end(&id(x.n));
        }
        Ok(())
    });
}

fn add(a: App, machine: String, kind: Kind, text: String) -> Option<Term> {
    let Some(m) = a.machine(&machine) else {
        a.say(explain("unknown_machine"));
        return None;
    };
    if a.terms.with_untracked(Vec::len) >= MAX {
        a.say(t("Huit fenêtres au plus : ferme-en une d'abord.", "Eight windows at most: close one first."));
        return None;
    }
    free(|| {
        thread_local!(static N: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
        N.set(N.get() + 1);
        let n = N.get();
        let k = (n % 6) as f64;
        let x = Term {
            n,
            machine,
            name: match &kind {
                Kind::Ssh(_) | Kind::Host => text_of(&m["name"]),
                Kind::Docker(n) | Kind::Logs(n) => n.clone(),
            },
            text: RwSignal::new(text),
            kind,
            st: RwSignal::new(State::Wait),
            err: RwSignal::new(None),
            never: RwSignal::new(false),
            small: RwSignal::new(false),
            at: RwSignal::new((40.0 + k * 34.0, 90.0 + k * 34.0)),
            front: RwSignal::new(n),
        };
        a.terms.update(|l| l.push(x.clone()));
        a.close();
        Some(x)
    })
}

fn id(n: usize) -> String {
    format!("term-{n}")
}

/// Une signature par session : clé SSH ou ticket à usage unique.
fn start(a: App, x: Term) {
    if a.machine(&x.machine).is_some_and(|m| m["power"] == "off") {
        return x.st.set(State::Closed);
    }
    x.st.set(State::Wait);
    x.err.set(None);
    leptos::task::spawn_local(async move {
        let m = x.machine.clone();
        let r: Result<(), String> = async {
            let (ask, action, target) = match &x.kind {
                Kind::Docker(n) => (format!("shell/{n}"), "container.shell", n.clone()),
                Kind::Host => ("shell".to_owned(), "host.shell", m.clone()),
                _ => ("ssh/prepare".to_owned(), "ssh.open", m.clone()),
            };
            let p = a.post(&format!("/api/machines/{m}/{ask}"), json!({})).await?;
            let env = a.sign(&m, action, &target, p["params"].clone(), &a.fresh_policy(&m).await).await?;
            a.post(&format!("/api/machines/{m}/ssh"), json!({"terminal": p["terminal"], "envelope": env})).await?;
            let (st, err) = (x.st, x.err);
            let cb = Closure::<dyn FnMut(String)>::new(move |s: String| {
                let _ = st.try_set(if s == "open" { State::Open } else { State::Closed });
                if let Some(why) = s.strip_prefix("closed ") {
                    let _ = err.try_set(Some(explain(why)));
                }
            });
            let url = format!("{}/api/terminal/{}", window().location().origin().unwrap_or_default(), text_of(&p["terminal"]));
            js::text(js::term_open(&id(x.n), &url, &cb).await)?;
            cb.forget();
            Ok(())
        }
        .await;
        if let Err(e) = r {
            // Fermée pendant la signature : plus rien à montrer.
            let _ = x.st.try_set(State::Closed);
            let _ = x.never.try_set(no_shell(&e));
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
            <p>{t("Le terminal n'est pas encore activé sur cette machine. Il ne peut pas l'être d'ici, exprès : ça se fait dessus, une seule fois.", "The terminal is not enabled on this machine yet. It cannot be done from here, on purpose: it is done on the machine, once.")}</p>
            {if unraid { view! {
                <p>{t("Dans Unraid : Réglages (Settings), Infraligator, puis « Permettre les actions signées » et « Permettre le terminal ».", "In Unraid: Settings, Infraligator, then \"Allow signed actions\" and \"Allow the terminal\".")}</p>
                <p class="small muted">{t("C'est gardé sur la clé USB : pas à refaire après un redémarrage. Chaque ouverture demandera ta clé, puis le mot de passe root d'Unraid.", "It is kept on the USB key: no need to do it again after a reboot. Each opening will ask for your key, then the Unraid root password.")}</p>
                <p class="small muted">{t("Ce bouton n'est pas là ? L'agent de cet Unraid est trop ancien : mets-le à jour.", "No such button? The agent of this Unraid is too old: update it.")}</p>
            }.into_any() } else { view! {
                <h3>{t("Sur la machine, en root", "On the machine, as root")}</h3><pre id="ssh-help">"infra-agent sshd-setup infra --create"</pre>
                <p class="small muted">{t("Elle installe le serveur SSH s'il manque et crée le compte « infra ». Pour ton propre compte, mets son nom à la place. Une fois dans le terminal, « su - » demande le mot de passe root.", "It installs the SSH server if missing and creates the \"infra\" account. For your own account, put its name instead. Once in the terminal, \"su -\" asks for the root password.")}</p>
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
        {move || a.terms.with(|l| !l.is_empty()).then(|| view! { <div class="dock" role="toolbar" aria-label=t("Fenêtres ouvertes", "Open windows")>
            <For each=move || a.terms.get() key=|x| x.n let(x)>{ let (y, small, st, n) = (match x.kind { Kind::Logs(_) => format!("{} · {}", x.name, t("journaux", "logs")), _ => x.name.clone() }, x.small, x.st, x.n); let z = x.clone(); view! {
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
    let (at, small, st, err, never, n, front) = (x.at, x.small, x.st, x.err, x.never, x.n, x.front);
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
    let read = matches!(x.kind, Kind::Logs(_));
    let label = format!("{} {}", if read { t("Journaux de", "Logs of") } else { "Terminal" }, x.name);
    let host = a.machine(&x.machine).map(|m| text_of(&m["name"])).unwrap_or_default();
    let sub = match &x.kind {
        Kind::Ssh(user) => format!("{user}@{}", x.machine),
        Kind::Host => format!("root@{}", x.machine),
        Kind::Docker(_) => format!("{} {host}", t("dans le docker, sur", "in the container, on")),
        Kind::Logs(_) => format!("{} {host}", t("journaux, sur", "logs, on")),
    };
    // Son docker s'est arrêté : rouvrir ne servirait à rien.
    let (m4, k4) = (x.machine.clone(), x.kind.clone());
    let down_box = Memo::new(move |_| {
        let Kind::Docker(n) = &k4 else { return false };
        a.view.with(|v| crate::docker::stopped(v, &m4, n))
    });
    let close = if read { t("Fermer", "Close") } else { t("Fermer la session", "Close the session") };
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
                <b title=x.name.clone()>{x.name.clone()}</b><span class="muted small" title=sub.clone()>{sub.clone()}</span>
                {(!read).then(|| view! { {move || match st.get() { _ if !gone.with(String::is_empty) => badge("", power_word(&gone.get())), State::Open => badge("good", t("Connecté", "Connected")), State::Wait => badge("", t("Connexion…", "Connecting…")), State::Closed if never.get() => badge("", t("Pas de terminal", "No terminal")), State::Closed if down_box.get() => badge("", t("Docker arrêté", "Container stopped")), State::Closed => badge("", t("Fermé", "Closed")) }} })}
                <span class="push row tight">
                    {move || (!read && st.get() == State::Closed && !never.get() && !down_box.get() && gone.with(String::is_empty)).then(|| { let x = x2.clone(); view! { <button type="button" on:click=move |_| start(a, x.clone())>{t("Reconnecter", "Reconnect")}</button> } })}
                    {move || (!read && !never.get()).then(|| { let x3 = x3.clone(); view! { <button type="button" title=t("Un autre terminal au même endroit", "Another terminal at the same place") on:click=move |_| match &x3.kind { Kind::Docker(n) => inside(a, x3.machine.clone(), n.clone()), _ => open(a, x3.machine.clone()) }>"+"</button> } })}
                    <button type="button" title=t("Réduire, sans couper", "Minimise, without closing") aria-label=t("Réduire", "Minimise") on:click=move |_| small.set(true)>"–"</button>
                    <button type="button" class="key" title=close aria-label=close on:click=move |_| end(a, n)>{line(CROSS)}</button>
                </span>
            </div>
            {move || (!gone.with(String::is_empty)).then(|| { let m = m2.clone(); let p = gone.get(); view! { <div class="note row between"><span>{format!("{} : {}", t("Machine", "Machine"), power_word(&p))}</span>
                {(p == "off").then(|| view! { <button type="button" class="primary" disabled=a.busy on:click=move |_| crate::pages::start_machine(a, m.clone())>{t("Démarrer la machine", "Start the machine")}</button> })}</div> } })}
            {move || err.get().filter(|_| gone.with(String::is_empty)).map(|e| view! { <p class="note bad">{e}</p> })}
            {match &x.kind { Kind::Logs(name) => log_view(a, n, x.machine.clone(), name, x.text).into_any(), _ => view! { <div class="screen" id=id(n)></div> }.into_any() }}
        </div>
    }
}

fn log_view(a: App, n: usize, machine: String, name: &str, text: RwSignal<String>) -> impl IntoView {
    let path = logs_path(name);
    view! {
        <pre class="logs" id=id(n) tabindex="0">{move || text.with(|v| if v.is_empty() { t("Rien d'écrit.", "Nothing written.").to_owned() } else { v.clone() })}</pre>
        <div class="win-foot"><span class="muted small">{t("Les 300 dernières lignes", "The last 300 lines")}</span>
            <span class="row tight">
                <button type="button" on:click=move |_| leptos::task::spawn_local(async move { let _ = js::copy(&text.get_untracked()).await; a.say(t("Copié", "Copied")); })>{t("Copier", "Copy")}</button>
                {button(t("Rafraîchir", "Refresh"), "", move || { let (m, p) = (machine.clone(), path.clone()); async move { text.set(text_of(&a.read(&m, &p).await?["logs"])); js::log_end(&id(n)); Ok(()) } })}</span></div>
    }
}
