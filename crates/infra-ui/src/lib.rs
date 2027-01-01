// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Interface web du dashboard. Tout ce qui décide vraiment est côté serveur et
//! côté agents : cette page ne fait qu'afficher, préparer et faire signer.
#![forbid(unsafe_code)]
// Les pages Leptos sont de longues vues : ces mesures n'y ont pas de sens.
#![allow(clippy::too_many_lines, clippy::cast_possible_truncation, clippy::cast_precision_loss)]

mod access;
mod add;
mod core;
mod device;
mod docker;
mod editor;
mod facts;
mod home;
mod images;
mod js;
mod keys;
mod limits;
mod list;
mod look;
mod machine;
mod pages;
mod parts;
mod settings;
mod term;
mod text;
mod tower;
mod unraid;
mod versions;
mod widgets;
mod win;

use crate::core::{App, call};
use crate::text::{set_lang, t};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(start)]
pub fn start() {
    // Leptos n'est pas encore démarré ici : son propre spawn_local paniquerait.
    wasm_bindgen_futures::spawn_local(async {
        let st = call("GET", "/api/state", json!({}), None).await.unwrap_or_default();
        set_lang(st["lang"].as_str().unwrap_or("fr"));
        if let Some(e) = document().document_element() {
            let _ = e.set_attribute("lang", text::lang());
        }
        let a = App::new();
        let logged = st["setup"] != true && a.load_session().await.is_ok();
        js::look(&js::recall("look"));
        mount_to_body(move || {
            provide_context(a);
            widgets::root();
            let by_code = st["mode"] == "code";
            let main = if st["device"] == true && a.path.with_untracked(|p| p == "/device") {
                device::page().into_any()
            } else if st["setup"] == true && by_code {
                access::setup_code().into_any()
            } else if st["setup"] == true {
                access::setup(&st).into_any()
            } else if !logged && by_code {
                access::login_code(&st).into_any()
            } else if !logged {
                access::login(&st).into_any()
            } else {
                look::follow(a);
                spawn_local(async move { a.refresh().await });
                live(a);
                shell(a).into_any()
            };
            view! {
                {main}
                {term::layer()}
                {widgets::modal_view()}
                {widgets::sign_view()}
                {widgets::wait_view()}
                {move || a.toast.get().map(|m| view! { <div class="toast" role="status">{m}</div> })}
            }
        });
    });
}

/// Rafraîchit quand le serveur signale un changement, au plus toutes les 2 s.
fn live(a: App) {
    let waiting = StoredValue::new(false);
    let cb = Closure::<dyn FnMut(String)>::new(move |m: String| {
        if m == "logout" {
            let _ = window().location().reload();
        }
        if !waiting.get_value() {
            waiting.set_value(true);
            set_timeout(
                move || {
                    waiting.set_value(false);
                    spawn_local(async move { a.refresh().await });
                },
                std::time::Duration::from_secs(2),
            );
        }
    });
    js::events(&cb);
    cb.forget();
    let pop = window_event_listener(leptos::ev::popstate, move |_| a.path.set(window().location().pathname().unwrap_or_default()));
    std::mem::forget(pop);
}

fn link(a: App, to: &'static str, label: &'static str, count: impl Fn() -> usize + Send + Sync + 'static) -> impl IntoView {
    let on = move || a.path.with(|p| if to == "/" { p == "/" } else { p.starts_with(to) || (to == "/updates" && p.starts_with("/versions")) });
    view! {
        <a href=to class:on=on aria-current=move || on().then_some("page")>{label}{move || Some(count()).filter(|n| *n > 0).map(|n| view! { <span class="num">{n}</span> })}</a>
    }
}

fn shell(a: App) -> impl IntoView {
    // Tous les liens internes passent ici : pas de rechargement de page.
    let click = move |e: leptos::ev::MouseEvent| {
        if e.ctrl_key() || e.meta_key() || e.shift_key() || e.button() != 0 {
            return;
        }
        let Some(l) = event_target::<leptos::web_sys::Element>(&e).closest("a").ok().flatten() else { return };
        if let Some(h) = l.get_attribute("href").filter(|h| h.starts_with('/') && !h.starts_with("//")) {
            e.prevent_default();
            a.go(&h);
        }
    };
    let open = move || a.view.with(|v| v["alerts"].as_array().map_or(0, |l| l.iter().filter(|x| x["acked"].is_null()).count()));
    view! {
        <div class="shell" on:click=click>
            <header><a class="brand" href="/">{gator()}"Infraligator"</a><nav aria-label="Menu">
                {link(a, "/", t("Accueil", "Home"), || 0)}
                {link(a, "/machines", "Machines", || 0)}
                {link(a, "/docker", "Docker", || 0)}
                {link(a, "/alerts", t("Alertes", "Alerts"), open)}
                {link(a, "/updates", t("Mises à jour", "Updates"), || 0)}
                {link(a, "/audit", t("Journal", "Log"), || 0)}
                {link(a, "/settings", t("Réglages", "Settings"), || 0)}
                </nav><div class="row tools">
                <button type="button" aria-expanded=move || a.looking.get().to_string() on:click=move |_| a.looking.update(|v| *v = !*v)>{t("Apparence", "Appearance")}</button>
                {move || (a.delegated_until.get() > 0).then(|| view! { <button type="button" class="link" on:click=move |_| a.lock()>{t("Reverrouiller", "Lock again")}</button> })}
                <button type="button" class="link" on:click=move |_| a.run(async move { a.post("/api/logout", Value::Null).await?; let _ = window().location().set_href("/"); Ok(()) })>{t("Déconnexion", "Log out")}</button>
            </div></header>
            <div class="with-panel"><main>{move || route(&a.path.get())}</main>{move || a.looking.get().then(look::panel)}</div>
        </div>
    }
}

fn gator() -> impl IntoView {
    view! { <svg class="gator" viewBox="0 0 330 84" aria-hidden="true"><path d="M0 84 L12 70 L20 74 L28 56 L38 66 L46 46 L56 58 L64 42 L74 53 C78 50 84 50 90 48 C94 24 124 22 130 46 C176 50 232 55 264 58 C270 44 294 44 300 60 C316 64 326 74 328 84 Z" /><circle class="a" cx="111" cy="42" r="10" /><circle class="b" cx="113" cy="42" r="5" /></svg> }
}

fn route(path: &str) -> AnyView {
    let s: Vec<&str> = path.trim_matches('/').split('/').collect();
    match s.as_slice() {
        [""] => home::page().into_any(),
        ["machines"] => pages::machines("", false).into_any(),
        ["machines", id] => pages::machines(id, false).into_any(),
        ["machines", id, "settings"] => pages::machines(id, true).into_any(),
        ["docker"] => docker::list("", "").into_any(),
        ["docker", m] => docker::list(m, "").into_any(),
        ["docker", m, c] => docker::list(m, c).into_any(),
        ["alerts"] => pages::alerts().into_any(),
        ["network"] => home::page().into_any(),
        ["probes"] => settings::page("sites").into_any(),
        // Anciennes adresses, encore dans les alertes déjà envoyées.
        ["integrations"] | ["settings", "servers"] | ["unraid"] => pages::machines("", false).into_any(),
        ["terminal" | "unraid", id] => pages::machines(id, false).into_any(),
        ["versions"] => versions::page().into_any(),
        ["updates"] => pages::updates().into_any(),
        ["templates"] => docker::list("", "").into_any(),
        ["audit"] => pages::audit().into_any(),
        ["welcome"] => settings::welcome().into_any(),
        ["settings"] => settings::page("").into_any(),
        ["settings", s] => settings::page(s).into_any(),
        _ => view! { <p>{t("Page inconnue.", "Unknown page.")}</p> }.into_any(),
    }
}
