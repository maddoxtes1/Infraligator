// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Apparence : thème, couleur, coins, espace, texte, écriture, fond.
use crate::core::{App, app};
use crate::js;
use crate::text::{lang, t};
use infra_proto::layout::Look;
use leptos::prelude::*;
use serde_json::json;

/// Pose l'apparence sur la page et la garde pour l'écran de connexion.
pub fn follow(a: App) {
    Effect::new(move |_| {
        let s = a.ui.with(|u| json!(u.look).to_string());
        js::look(&s);
        js::remember("look", &s);
    });
}

fn themes() -> [(&'static str, &'static str); 10] {
    [
        ("auto", t("Comme l'appareil", "Same as device")),
        ("brume", t("Brume", "Mist")),
        ("rose", t("Rose", "Rose")),
        ("ciel", t("Ciel", "Sky")),
        ("lavande", t("Lavande", "Lavender")),
        ("menthe", t("Menthe", "Mint")),
        ("sable", t("Sable", "Sand")),
        ("nuit", t("Nuit", "Night")),
        ("prune", t("Prune", "Plum")),
        ("ocean", t("Océan", "Ocean")),
    ]
}

/// Couleur principale d'un thème, comme dans `style.css`.
fn own(theme: &str) -> &'static str {
    match theme {
        "rose" => "#95536c",
        "ciel" => "#3d6c99",
        "lavande" => "#6b5b9a",
        "menthe" => "#2f7557",
        "sable" => "#80613a",
        "nuit" => "#8fc7b6",
        "prune" => "#c9a9dc",
        "ocean" => "#86bfe0",
        _ => "#3f7568",
    }
}

/// Rangée de choix numérotés, un seul à la fois.
pub fn choices(
    label: &'static str,
    names: Vec<&'static str>,
    cur: impl Fn() -> usize + Copy + Send + Sync + 'static,
    set: impl Fn(usize) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    view! {
        <div class="pick" role="group" aria-label=label><b>{label}</b><div class="row">
            {names.into_iter().enumerate().map(|(i, n)| view! { <button type="button" class="chip" aria-pressed=move || (cur() == i).to_string() on:click=move |_| set(i)>{n}</button> }).collect_view()}
        </div></div>
    }
}

pub fn panel() -> impl IntoView {
    let a = app();
    let look = move || a.ui.with(|u| u.look.clone());
    let set = move |f: &dyn Fn(&mut Look)| a.change_ui(|u| f(&mut u.look));
    view! {
        <aside class="panel" aria-label=t("Apparence", "Appearance")>
            <h2>{t("Apparence", "Appearance")}</h2>
            <p class="muted small">{t("Ça change toutes les pages d'un coup, et c'est gardé.", "This changes every page at once, and is saved.")}</p>
            <div class="pick" role="group" aria-label=t("Thème", "Theme")><b>{t("Thème", "Theme")}</b><div class="themes">
                {themes().map(|(k, n)| view! { <button type="button" class="theme" data-th=if k == "auto" { "brume" } else { k } class:both=k == "auto" aria-pressed=move || (look().theme == k).to_string() on:click=move |_| set(&|l| { l.theme = k.into(); l.accent.clear(); })><span aria-hidden="true"><i class="a"></i><i class="b"></i><i class="c"></i></span>{n}</button> }).collect_view()}
            </div></div>
            <label class="tint"><b>{t("Ta couleur principale", "Your main colour")}</b><input type="color" prop:value=move || { let c = look().accent; if c.is_empty() { own(&look().theme).to_owned() } else { c } } on:change:target=move |e| { let v = e.target().value(); set(&|l| l.accent.clone_from(&v)) } /></label>
            {move || (!look().accent.is_empty()).then(|| view! { <button type="button" class="chip" on:click=move |_| set(&|l| l.accent.clear())>{t("Reprendre celle du thème", "Use the theme's colour")}</button> })}
            {choices(t("Coins", "Corners"), vec![t("Droits", "Square"), t("Doux", "Soft"), t("Très ronds", "Very round")], move || look().corners.into(), move |i| set(&|l| l.corners = small(i)))}
            {choices(t("Espace entre les blocs", "Space between blocks"), vec![t("Serré", "Tight"), t("Normal", "Normal"), t("Aéré", "Airy")], move || look().space.into(), move |i| set(&|l| l.space = small(i)))}
            {choices(t("Taille du texte", "Text size"), vec![t("Petit", "Small"), t("Normal", "Normal"), t("Grand", "Large")], move || look().text.into(), move |i| set(&|l| l.text = small(i)))}
            {choices(t("Écriture", "Typeface"), vec![t("Ronde", "Rounded"), t("Simple", "Plain"), "Code"], move || look().font.into(), move |i| set(&|l| l.font = small(i)))}
            {choices(t("Fond", "Background"), vec![t("Uni", "Plain"), t("Nuancé", "Shaded"), t("Points", "Dots")], move || look().back.into(), move |i| set(&|l| l.back = small(i)))}
            <div class="pick" role="group" aria-label="Langue / Language"><b>"Langue / Language"</b><div class="row">
                {[("fr", "Français"), ("en", "English")].map(|(k, n)| view! { <button type="button" class="chip" aria-pressed=(lang() == k).to_string() disabled=a.busy on:click=move |_| speak(a, k)>{n}</button> }).collect_view()}
            </div></div>
            <button type="button" class="primary" on:click=move |_| a.looking.set(false)>{t("Fermer", "Close")}</button>
        </aside>
    }
}

/// La langue vaut aussi pour les notifications : c'est le serveur qui la garde.
fn speak(a: App, k: &'static str) {
    if k == lang() {
        return;
    }
    a.run(async move {
        a.config("PUT", "/api/settings", json!({"lang": k})).await?;
        let _ = window().location().reload();
        Ok(())
    });
}

pub fn small(i: usize) -> u8 {
    u8::try_from(i).unwrap_or(0)
}
