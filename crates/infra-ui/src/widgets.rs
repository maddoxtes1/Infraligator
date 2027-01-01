// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Petits éléments réutilisés par toutes les pages.
use crate::core::{App, Ask, Res, Signed, app, parse_cli, text_of};
use crate::js;
use crate::text::{action_name, bytes, explain, lang, t, word};
use infra_proto::show::describe;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::Value;

pub type Text = RwSignal<String>;

pub fn field(label: &'static str, v: Text, kind: &'static str, hint: &'static str) -> impl IntoView {
    view! {
        <label class="field"><span>{label}</span>
            <input type=if kind == "otp" { "text" } else { kind } inputmode=(kind == "otp").then_some("numeric") prop:value=v placeholder=hint autocomplete=match kind { "password" => "current-password", "otp" => "one-time-code", _ => "off" } on:input:target=move |e| v.set(e.target().value()) />
        </label>
    }
}

pub fn area(label: &'static str, v: Text) -> impl IntoView {
    view! { <label class="field"><span>{label}</span><textarea spellcheck="false" prop:value=v on:input:target=move |e| v.set(e.target().value())></textarea></label> }
}

pub fn check(label: impl IntoView + 'static, v: RwSignal<bool>) -> impl IntoView {
    view! { <label class="check"><input type="checkbox" prop:checked=v on:change:target=move |e| v.set(e.target().checked()) />{label.into_any()}</label> }
}

pub fn select(label: &'static str, v: Text, options: Vec<(String, String)>) -> impl IntoView {
    view! {
        <label class="field"><span>{label}</span>
            <select prop:value=v on:change:target=move |e| v.set(e.target().value())>
                {options.into_iter().map(|(k, l)| { let k2 = k.clone(); view! { <option value=k selected=move || v.get_untracked() == k2>{l}</option> } }).collect_view()}
            </select>
        </label>
    }
}

/// Bouton qui lance une tâche. Grisé tant qu'une autre est en cours.
pub fn button<F: Future<Output = Res<()>> + 'static>(label: impl IntoView + 'static, class: &'static str, f: impl Fn() -> F + 'static) -> impl IntoView {
    let a = app();
    view! { <button type="button" class=class disabled=a.busy on:click=move |_| a.run(f())>{label.into_any()}</button> }
}

/// État : toujours une icône **et** un mot, jamais la couleur seule.
pub fn badge(kind: &'static str, label: impl Into<String>) -> AnyView {
    let icon = match kind {
        "good" => "✓",
        "critical" => "✕",
        "warning" | "serious" => "!",
        _ => "–",
    };
    view! { <span class=format!("badge {kind}")><i aria-hidden="true">{icon}</i>{label.into()}</span> }.into_any()
}

pub fn severity(n: i64) -> AnyView {
    match n {
        3 => badge("critical", t("Critique", "Critical")),
        2 => badge("serious", t("Haute", "High")),
        1 => badge("warning", t("Moyenne", "Medium")),
        _ => badge("", "Info"),
    }
}

/// État d'une source (agent, Proxmox, sonde…).
pub fn source_badge(live: &Value) -> AnyView {
    if live["ok"] == true {
        badge("good", t("En ligne", "Online"))
    } else if live["error"].is_null() {
        badge("", t("En attente", "Waiting"))
    } else {
        badge("critical", t("Injoignable", "Unreachable"))
    }
}

pub fn meter(label: impl Into<String>, pct: f64, detail: String, over: bool) -> AnyView {
    let label = label.into();
    view! {
        <div class="meter" title=format!("{label} : {pct:.0} %")>
            <span>{label.clone()}</span><span class="muted num">{detail}</span>
            <svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class:over=over width=format!("{:.1}", pct.clamp(0.0, 100.0)) height="6" /></svg>
        </div>
    }.into_any()
}

pub fn used(label: impl Into<String>, u: &Value, max: &Value, over: f64) -> Option<AnyView> {
    let (u, m) = (u.as_f64()?, max.as_f64().filter(|m| *m > 0.0)?);
    let p = u * 100.0 / m;
    Some(meter(label, p, format!("{} / {}", bytes(u), bytes(m)), p >= over))
}

pub fn when(v: &Value) -> String {
    v.as_f64().map(|x| js::when(x, lang())).unwrap_or_default()
}

pub fn head(title: impl IntoView + 'static, right: impl IntoView + 'static) -> impl IntoView {
    view! { <div class="head"><h1>{title.into_any()}</h1>{right.into_any()}</div> }
}

pub fn modal_view() -> impl IntoView {
    let a = app();
    view! {
        <Show when=move || a.modal.with(Option::is_some)>
            <div class="modal" role="dialog" aria-modal="true"><div>{move || a.modal.get().map(|m| m.run())}</div></div>
        </Show>
    }
}

thread_local!(static ROOT: std::cell::RefCell<Option<Owner>> = const { std::cell::RefCell::new(None) });

/// À appeler une fois, au démarrage.
pub fn root() {
    ROOT.set(Owner::current());
}

/// Une fenêtre doit survivre au bouton qui l'ouvre : un relevé peut redessiner ce
/// bouton, et ses champs disparaîtraient avec lui.
pub fn free<T>(f: impl FnOnce() -> T) -> T {
    match ROOT.with_borrow(Clone::clone) {
        Some(o) => o.with(f),
        None => f(),
    }
}

pub fn open_modal<V: IntoView + 'static>(a: App, f: impl Fn() -> V + Send + Sync + 'static) {
    a.modal.set(Some(ViewFn::from(move || f().into_any())));
}

/// Pied de fenêtre : annuler et valider.
pub fn footer<F: Future<Output = Res<()>> + 'static>(label: &'static str, f: impl Fn() -> F + 'static) -> impl IntoView {
    let a = app();
    view! {
        <div class="row between"><button type="button" on:click=move |_| a.close()>{t("Fermer", "Close")}</button>{button(label, "primary", f)}</div>
    }
}

/// Haut d'une fenêtre : titre et croix.
pub fn x_head(title: impl IntoView + 'static, close: impl Fn() + 'static) -> impl IntoView {
    view! { <div class="row between x-head"><h2>{title.into_any()}</h2><button type="button" class="key" aria-label=t("Fermer", "Close") title=t("Fermer", "Close") on:click=move |_| close()>{crate::list::icon(crate::list::CROSS)}</button></div> }
}

/// Fenêtre large : titre, croix, contenu.
pub fn panel<V: IntoView + 'static>(a: App, title: String, f: impl Fn() -> V + Send + Sync + 'static) {
    open_modal(a, move || view! { <div class="tpl-head">{x_head(title.clone(), move || a.close())}</div>{f()} });
}

/// Suppression : il faut écrire `name` exactement avant de pouvoir continuer.
pub fn erase<V, F>(a: App, title: String, name: String, body: impl Fn() -> V + Send + Sync + 'static, f: impl Fn() -> F + Clone + Send + Sync + 'static)
where
    V: IntoView + 'static,
    F: Future<Output = Res<()>> + 'static,
{
    let typed = free(Text::default);
    open_modal(a, move || {
        let (n1, n2, f) = (name.clone(), name.clone(), f.clone());
        let ok = Memo::new(move |_| typed.with(|x| x.trim() == n1));
        view! {
            {x_head(title.clone(), move || a.close())}
            {body()}
            <label class="field"><span>{t("Écris ", "Type ")}<code class="copy-me">{n2}</code>{t(" pour confirmer", " to confirm")}</span>
                <input id="erase" autocomplete="off" spellcheck="false" prop:value=typed on:input:target=move |e| typed.set(e.target().value()) /></label>
            <div class="row between"><button type="button" on:click=move |_| a.close()>{t("Annuler", "Cancel")}</button>
                <button type="button" class="danger" disabled=move || !ok.get() || a.busy.get() on:click=move |_| if ok.get_untracked() { a.run(f()) }>{t("Supprimer", "Delete")}</button></div>
        }
    });
}

/// Catégories choisissables, « aucune » comprise.
pub fn groups(a: App) -> Vec<(String, String)> {
    std::iter::once((String::new(), t("(aucune)", "(none)").to_owned()))
        .chain(a.view.with_untracked(|v| {
            v["groups"].as_array().into_iter().flatten().filter(|g| g["type"] != "ha").map(|g| (g["id"].to_string(), text_of(&g["name"]))).collect::<Vec<_>>()
        }))
        .collect()
}

// --- signature ---------------------------------------------------------------

/// La seule fenêtre qui utilise la passkey n° 2. Elle montre l'action décodée
/// par le même code que l'agent.
pub fn sign_view() -> impl IntoView {
    let a = app();
    move || a.ask.get().map(|q| view! { <div class="modal sign" role="alertdialog" aria-modal="true"><div>{sign_inner(a, q)}</div></div> })
}

/// Une passkey est demandée : on le dit, et on donne une sortie si rien ne vient.
/// Une extension relancée pendant que la page est ouverte (Bitwarden le fait en se
/// verrouillant) peut ne plus jamais répondre à cette page : il faut la recharger.
fn waiting(again: impl Fn() + Copy + Send + 'static, label: &'static str) -> impl IntoView {
    let a = app();
    let slow = RwSignal::new(false);
    set_timeout(
        move || {
            let _ = slow.try_set(true);
        },
        std::time::Duration::from_secs(3),
    );
    view! {
        <div class="note" role="status">
            <p><b>{t("En attente de ta passkey…", "Waiting for your passkey…")}</b>" "{t("Réponds dans la fenêtre de ton navigateur ou de ton gestionnaire de mots de passe.", "Answer in the window from your browser or your password manager.")}</p>
            {move || slow.get().then(|| view! {
                <p>{t("Rien ne s'ouvre ? Ton gestionnaire (Bitwarden, Vaultwarden…) a sans doute perdu le lien avec cette page, ouverte depuis un moment. Recharge-la, puis recommence.", "Nothing opens? Your password manager (Bitwarden, Vaultwarden…) has probably lost its link with this page, open for a while. Reload it, then start again.")}
                    {(!a.terms.with(Vec::is_empty)).then(|| t(" Les terminaux ouverts seront fermés.", " Open terminals will be closed."))}
                    {(!a.panes.with(Vec::is_empty)).then(|| t(" Ce qui n'est pas enregistré dans les fenêtres de config sera perdu.", " Anything not saved in the settings windows will be lost."))}</p>
                <div class="row"><button type="button" on:click=move |_| { let _ = window().location().reload(); }>{t("Recharger la page", "Reload the page")}</button>
                    <button type="button" class="link" on:click=move |_| again()>{label}</button></div>
            })}
        </div>
    }
}

/// La même attente, hors de la fenêtre de signature : connexion, installation,
/// nouvelle clé.
pub fn wait_view() -> impl IntoView {
    let a = app();
    move || {
        (a.wait.get() != 0 && a.ask.with(Option::is_none))
            .then(|| view! { <div class="wait">{waiting(js::passkey_stop, t("Arrêter pour réessayer", "Stop, to try again"))}</div> })
    }
}

fn sign_inner(a: App, q: Ask) -> impl IntoView {
    let pasted = Text::default();
    let err = RwSignal::new(None::<String>);
    let reply = q.reply;
    let docs = StoredValue::new(q.docs.clone());
    let keys = StoredValue::new(q.keys.clone());
    let all = StoredValue::new(q.clone());
    let which = RwSignal::new(q.keys.first().map(|k| k.0.clone()).unwrap_or_default());
    let busy = RwSignal::new(false);
    // Un nouvel essai remplace l'ancien : sa réponse, même bonne, est ignorée.
    let round = StoredValue::new(0u32);
    let use_key = move || {
        round.update_value(|n| *n += 1);
        let n = round.get_value();
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            let r = a.passkey_sign(&all.get_value()).await;
            if round.try_get_value() != Some(n) {
                return;
            }
            busy.set(false);
            match r {
                Ok(s) => reply.run(Ok(Signed::Direct(s))),
                Err(e) => err.set(Some(explain(&e))),
            }
        })
    };
    // Fenêtre fermée : plus rien ne doit pouvoir être signé pour elle.
    on_cleanup(js::passkey_stop);
    let by_code = a.by_code();
    let phrase = Text::default();
    let use_code = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            let r = a.phrase_sign(&all.get_value(), &which.get_untracked(), &phrase.get_untracked()).await;
            busy.set(false);
            match r {
                Ok(s) => reply.run(Ok(Signed::Direct(s))),
                Err(e) if e == "login" => a.failed(&e),
                Err(e) => {
                    phrase.set(String::new());
                    err.set(Some(explain(&e)));
                }
            }
        })
    };
    let has_key = !q.keys.is_empty();
    let first = NodeRef::<leptos::html::Input>::new();
    // Une fois la fenêtre posée : le curseur est prêt, et l'extension le voit.
    set_timeout(move || drop(first.try_get_untracked().flatten().map(|i| i.focus())), std::time::Duration::from_millis(150));
    let many = by_code && q.keys.len() > 1;
    // L'outil infra-sign signe une action à la fois.
    let one = q.actions.len() == 1;
    let what = if q.actions.is_empty() {
        view! { <h2>{t("Débloquer les actions courantes", "Unlock routine actions")}</h2><p>{if by_code { t("Ta phrase secrète débloque, pendant 15 minutes et dans cet onglet seulement : les réglages du dashboard, les redémarrages de conteneurs et la lecture des journaux. Le reste la redemandera à chaque fois.", "Your passphrase unlocks, for 15 minutes and in this tab only: dashboard settings, container restarts and reading logs. Everything else will ask for it every time.") } else { t("Ta passkey de signature débloque, pendant 15 minutes et dans cet onglet seulement : les réglages du dashboard, les redémarrages de conteneurs et la lecture des journaux. Le reste demandera toujours une signature.", "Your signing passkey unlocks, for 15 minutes and in this tab only: dashboard settings, container restarts and reading logs. Everything else will still ask for a signature.") }}</p> }.into_any()
    } else {
        let l = &q.actions;
        let warn = l.iter().any(|x| x.1 == infra_proto::action::Level::Critique);
        let same = l.iter().all(|x| x.0.action == l[0].0.action);
        let title = if same { action_name(&l[0].0.action).to_owned() } else { t("plusieurs actions", "several actions").to_owned() };
        view! {
                <h2>{t("Signer : ", "Sign: ")}{title}{(l.len() > 1).then(|| format!(" ({})", l.len()))}</h2>
                {warn.then(|| view! { <p class="note bad">{t("Niveau critique : cette action peut donner le contrôle de la machine ou la couper.", "Critical level: this action can hand over or cut off the machine.")}</p> })}
                {l.iter().map(|(act, level)| view! { <pre>{describe(act, *level)}</pre> }).collect_view()}
            }.into_any()
    };
    view! {
        <div class="what">{what}</div>
        {(!has_key).then(|| view! { <p class="note bad">{t("Aucune des clés de ce dashboard n'a le droit de faire ça ici. Donne-lui la permission dans Réglages, Sécurité, avec une clé qui peut tout faire.", "None of this dashboard's keys may do this here. Give it the permission in Settings, Security, with a key that can do everything.")}</p> })}
        {many.then(|| select(t("Avec la clé", "With the key"), which, keys.get_value()))}
        // Un vrai formulaire, toujours visible : les gestionnaires de mots de
        // passe ignorent un champ hors de l'écran.
        <form id="unlock" on:submit=move |e| if by_code { use_code(e) } else { e.prevent_default() }>
            {(by_code && has_key).then(|| view! { <label class="field"><span>{t("Phrase secrète", "Passphrase")}</span>
                <input type="password" id="passphrase" name="password" autocomplete="current-password" required=true autofocus=true node_ref=first prop:value=phrase on:input:target=move |e| phrase.set(e.target().value()) /></label> })}
            <div class="row between">
                <button type="button" on:click=move |_| reply.run(Err("cancelled".into()))>{t("Annuler", "Cancel")}</button>
                {(by_code && has_key).then(|| view! { <button type="submit" class="primary" disabled=busy>{t("Confirmer", "Confirm")}</button> })}
                {(has_key && !by_code).then(|| view! { <button type="button" class="primary" disabled=busy on:click=move |_| use_key()>{move || if busy.get() { t("En attente…", "Waiting…") } else { t("Signer avec ma passkey", "Sign with my passkey") }}</button> })}
            </div>
        </form>
        {move || (busy.get() && !by_code).then(|| waiting(use_key, t("Réessayer", "Try again")))}
        {move || err.get().map(|e| view! { <p class="note bad" role="alert">{e}</p> })}
        {one.then(|| view! {
            <details>
                <summary>{t("Signer depuis un terminal (infra-sign)", "Sign from a terminal (infra-sign)")}</summary>
                <p class="small">{t("Copie l'action, lance « infra-sign sign » sur ton PC, puis colle la réponse ici.", "Copy the action, run \"infra-sign sign\" on your PC, then paste the answer here.")}</p>
                <button type="button" on:click=move |_| { spawn_local(async move { let _ = js::copy(&js::encode(&docs.with_value(|d| d[0].clone()))).await; a.say(t("Copié", "Copied")); }) }>{t("Copier l'action", "Copy the action")}</button>
                {area(t("Réponse d'infra-sign", "infra-sign answer"), pasted)}
                <button type="button" on:click=move |_| match parse_cli(&pasted.get_untracked()) {
                    Some(e) => reply.run(Ok(Signed::Cli(e))),
                    None => err.set(Some(t("Texte illisible.", "Unreadable text.").into())),
                }>{t("Utiliser cette signature", "Use this signature")}</button>
            </details>
        })}
    }
}

// --- suivi d'une action --------------------------------------------------------

/// Signe, envoie, puis montre la sortie jusqu'à la fin.
pub fn act(a: App, id: String, action: &'static str, target: String, params: Value) {
    a.run(async move {
        let r = a.send(&id, action, &target, params).await?;
        follow(a, id, action, target, r);
        Ok(())
    });
}

pub fn follow(a: App, id: String, action: &'static str, target: String, first: Value) {
    let job = RwSignal::new(first.clone());
    let name = text_of(&first["job"]);
    open_modal(a, move || {
        let target = target.clone();
        view! {
            <h2>{action_name(action)}" · "{target}</h2>
            {move || job.with(|j| {
                let st = text_of(&j["state"]);
                let kind = match st.as_str() { "done" => "good", "failed" => "critical", _ => "" };
                view! {
                    <p>{badge(kind, word(&st))}</p>
                    {j["result"]["error"].as_str().map(|e| view! { <p class="note bad">{e.to_owned()}</p> })}
                    {j["output"].as_str().filter(|o| !o.is_empty()).map(|o| view! { <pre>{o.to_owned()}</pre> })}
                }
            })}
            <button type="button" on:click=move |_| a.close()>{t("Fermer", "Close")}</button>
        }
    });
    spawn_local(async move {
        for i in 0..1800 {
            if job.with_untracked(|j| j["state"] != "running") {
                return;
            }
            sleep(if i < 20 { 700 } else { 3000 }).await;
            match a.get(&format!("/api/machines/{id}/v1/jobs/{name}")).await {
                Ok(v) => job.set(v),
                // Un redémarrage coupe la machine : on continue d'attendre.
                Err(_) if i < 100 => {}
                Err(e) => return a.failed(&e),
            }
        }
    });
}

/// Attend la fin d'une action déjà envoyée. Son échec devient une erreur.
pub async fn finish(a: App, id: &str, first: Value) -> Res<Value> {
    finish_to(a, id, first, |_| {}).await
}

/// Comme `finish`, en montrant la sortie au fur et à mesure.
pub async fn finish_to(a: App, id: &str, first: Value, show: impl Fn(&Value)) -> Res<Value> {
    let name = text_of(&first["job"]);
    let mut j = first;
    // L'agent peut se taire un moment : il redémarre, ou remet son ancienne version.
    let mut lost = 0;
    for i in 0..700 {
        match text_of(&j["state"]).as_str() {
            "running" => {}
            "failed" => return Err(Some(text_of(&j["result"]["error"])).filter(|e| !e.is_empty()).unwrap_or_else(|| text_of(&j["output"]))),
            _ => return Ok(j),
        }
        sleep(if i < 20 { 700 } else { 3000 }).await;
        match a.get(&format!("/api/machines/{id}/v1/jobs/{name}")).await {
            Ok(v) => {
                show(&v);
                j = v;
                lost = 0;
            }
            Err(e) if e == "login" || lost > 35 => return Err(e),
            Err(_) => lost += 1,
        }
    }
    Err(t("Toujours en cours : regarde l'état un peu plus tard.", "Still running: check its state a little later.").into())
}

pub async fn sleep(ms: i32) {
    let p = leptos::web_sys::js_sys::Promise::new(&mut |ok, _| {
        let _ = window().set_timeout_with_callback_and_timeout_and_arguments_0(&ok, ms);
    });
    let _ = wasm_bindgen_futures::JsFuture::from(p).await;
}

// --- graphique -------------------------------------------------------------------

/// Les courbes d'un panneau, dans la page. Une échelle à leur taille, relues
/// chaque minute.
pub fn trends(l: Vec<(String, String, &'static str)>) -> AnyView {
    // La même durée d'un panneau à l'autre.
    thread_local!(static HOURS: std::cell::Cell<i64> = const { std::cell::Cell::new(24) });
    if l.is_empty() {
        return ().into_any();
    }
    let hours = RwSignal::new(HOURS.get());
    view! {
        <section class="trends"><div class="row between"><h3>{t("Courbes", "Charts")}</h3>
            <select aria-label=t("Durée", "Period") on:change:target=move |e| if let Ok(h) = e.target().value().parse() { HOURS.set(h); hours.set(h); }>
                {periods().map(|(h, n)| view! { <option value=h.to_string() selected=h == HOURS.get()>{n}</option> }).collect_view()}
            </select></div>
            {l.into_iter().map(|(n, s, u)| graph(n, s, u, hours, true)).collect_view()}</section>
    }
    .into_any()
}

pub fn chart(title: String, series: String, unit: &'static str, hours: RwSignal<i64>) -> impl IntoView {
    graph(title, series, unit, hours, false)
}

/// Une seule série par graphique : le titre la nomme, pas de légende.
fn graph(title: String, series: String, unit: &'static str, hours: RwSignal<i64>, small: bool) -> impl IntoView {
    let a = app();
    let beat = Memo::new(move |_| if small { a.view.with(|_| crate::core::now() / 60) } else { 0 });
    let heading = title.clone();
    let pts = RwSignal::new(None::<Vec<(f64, f64)>>);
    let hover = RwSignal::new(None::<usize>);
    let loading = RwSignal::new(false);
    Effect::new(move |was: Option<i64>| {
        beat.get();
        let (h, s) = (
            hours.get(),
            series.replace('%', "%25").replace(':', "%3A").replace('/', "%2F").replace('&', "%26").replace('#', "%23").replace(' ', "%20").replace('+', "%2B"),
        );
        loading.set(was != Some(h));
        spawn_local(async move {
            let r = a.get(&format!("/api/metrics?hours={h}&series={s}")).await;
            loading.set(false);
            hover.set(None);
            let v = r.unwrap_or_default();
            pts.set(Some(v["points"].as_array().into_iter().flatten().filter_map(|p| Some((p[0].as_f64()?, p[1].as_f64()?))).collect()));
        });
        h
    });
    let body = move || {
        let p = pts.get()?;
        if p.len() < 2 {
            return Some(view! { <p class="muted small">{t("Pas encore assez de mesures.", "Not enough data yet.")}</p> }.into_any());
        }
        let most = p.iter().fold(0.0, |m: f64, x| m.max(x.1));
        let top = match unit {
            "%" if small => nice(most).min(100.0),
            "%" => 100.0,
            // Un nombre rond une fois écrit en Ko, Mo…
            "B" => {
                let k = 1024f64.powi((most.max(1.0).ln() / 1024f64.ln()) as i32);
                nice(most / k) * k
            }
            _ => nice(most),
        };
        let (x0, x1) = (p[0].0, p[p.len() - 1].0);
        let (w, h) = (600.0, 140.0);
        let px = move |x: f64| (x - x0) / (x1 - x0) * w;
        let py = move |y: f64| 8.0 + (1.0 - y / top) * h;
        // Un trou dans les mesures reste un trou : on ne relie pas à travers.
        let gap = crate::parts::hole(&p);
        let mut d = String::new();
        for (i, q) in p.iter().enumerate() {
            let cmd = if i == 0 || q.0 - p[i - 1].0 > gap { 'M' } else { 'L' };
            d.push_str(&format!("{cmd}{:.1} {:.1}", px(q.0), py(q.1)));
        }
        let fmt = move |v: f64| {
            if unit == "B" {
                format!("{}/s", crate::text::bytes(v))
            } else if v < 10.0 && (small || unit != "%") {
                format!("{v:.1} {unit}")
            } else {
                format!("{v:.0} {unit}")
            }
        };
        let p = StoredValue::new(p);
        let find = move |e: leptos::ev::PointerEvent| {
            let el = event_target::<leptos::web_sys::Element>(&e).closest("svg").ok().flatten()?;
            let (left, width) = js::span(&el)?;
            let x = (f64::from(e.client_x()) - left) / width * w;
            p.with_value(|p| p.iter().enumerate().min_by(|a, b| (px(a.1.0) - x).abs().total_cmp(&(px(b.1.0) - x).abs())).map(|m| m.0))
        };
        Some(view! {
            // Le tracé s'étire avec la carte ; les textes, hors du dessin, non.
            <div class="plot"><svg viewBox="0 0 600 150" preserveAspectRatio="none" role="img" aria-label=title.clone() on:pointermove=move |e| hover.set(find(e)) on:pointerleave=move |_| hover.set(None)>
                {[0.0, 0.5, 1.0].map(|f| view! {
                    <line class=if f == 0.0 { "b" } else { "g" } x1="0" x2="600" y1=py(top * f) y2=py(top * f) vector-effect="non-scaling-stroke" />
                }).collect_view()}
                <path class="l" vector-effect="non-scaling-stroke" d=d />
                {move || hover.get().and_then(|i| p.with_value(|p| p.get(i).copied())).map(|(x, y)| view! { <line class="x" x1=px(x) x2=px(x) y1="8" y2="148" vector-effect="non-scaling-stroke" /><path class="d" vector-effect="non-scaling-stroke" d=format!("M{0:.1} {1:.1}h0", px(x), py(y)) /> })}
            </svg>
            {[0.0, 0.5, 1.0].map(|f| view! { <span class="y num" style:top=format!("calc({:.0}/150*var(--high,150px))", py(top * f))>{if unit == "B" { crate::text::bytes(top * f) } else if small && top < 5.0 { format!("{:.1} {unit}", top * f) } else if small { format!("{:.0} {unit}", top * f) } else { format!("{:.0}", top * f) }}</span> }).collect_view()}
            <div class="row between"><span>{js::when(x0, lang())}</span><span>{js::when(x1, lang())}</span></div></div>
            {move || hover.get().and_then(|i| p.with_value(|p| p.get(i).copied())).map(|(x, y)| view! { <div class="tip"><b class="num">{fmt(y)}</b>" "<span class="muted">{js::when(x, lang())}</span></div> })}
            <details><summary>{t("Tableau", "Table")}</summary><div class="scroll"><table><tbody>
                {p.with_value(|p| p.iter().rev().step_by(p.len().div_ceil(24)).map(|q| view! { <tr><td>{js::when(q.0, lang())}</td><td class="num">{fmt(q.1)}</td></tr> }).collect_view())}
            </tbody></table></div></details>
        }.into_any())
    };
    view! { <div class="card chart" style:opacity=move || if loading.get() { "0.5" } else { "1" }><h2>{heading}</h2>{body}</div> }
}

/// Plafond d'axe rond.
fn nice(m: f64) -> f64 {
    let m = m.max(1.0) * 1.05;
    let p = 10f64.powf(m.log10().floor());
    [1.0, 2.0, 5.0, 10.0].into_iter().map(|k| k * p).find(|v| *v >= m).unwrap_or(m)
}

/// Fenêtre de courbes : (titre, série, unité).
pub fn curves(a: App, title: String, l: Vec<(String, String, &'static str)>) {
    let hours = free(|| RwSignal::new(24));
    panel(
        a,
        title,
        move || view! { {ranges(hours)}<p></p><div class="grid wide">{l.clone().into_iter().map(|(n, s, u)| chart(n, s, u, hours)).collect_view()}</div> },
    );
}

fn periods() -> [(i64, &'static str); 5] {
    [(3, "3 h"), (24, "24 h"), (24 * 7, t("7 jours", "7 days")), (24 * 30, t("30 jours", "30 days")), (24 * 365, t("1 an", "1 year"))]
}

pub fn ranges(hours: RwSignal<i64>) -> impl IntoView {
    view! { <div class="row">{periods().map(|(h, l)| view! { <button type="button" class:primary=move || hours.get() == h on:click=move |_| hours.set(h)>{l}</button> }).collect_view()}</div> }
}
