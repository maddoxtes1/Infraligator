// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Page « Versions » : ce qui tourne, ce qui est publié, et la mise à jour des
//! machines une par une.
use crate::core::{App, Res, VERSION, Wanted, app, call, now, text_of};
use crate::js;
use crate::text::{explain, lang, t};
use crate::widgets::{badge, button, check, finish, head, sleep, when};
use infra_proto::envelope::Envelope;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Personnes qui ont signalé une faille : (nom choisi, faille en français, en
/// anglais, version qui la corrige). Ajoutées une fois la faille corrigée, et
/// avec leur accord seulement.
const THANKS: &[(&str, &str, &str, &str)] = &[];

fn parts(v: &str) -> Vec<u64> {
    v.split('.').map(|x| x.parse().unwrap_or(0)).collect()
}

fn older(a: &str, b: &str) -> bool {
    parts(a) < parts(b)
}

#[derive(Clone, PartialEq)]
struct Line {
    id: String,
    name: String,
    now: String,
    /// Version proposée, si elle est plus récente.
    to: Option<(String, String, String)>,
    /// Pourquoi elle ne peut pas se mettre à jour d'ici.
    why: Option<&'static str>,
}

fn lines(a: App, r: &Value) -> Vec<Line> {
    a.view.with(|v| {
        v["machines"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| m["state"] == "active")
            .map(|m| {
                let h = &m["live"]["data"]["health"];
                let cur = text_of(&h["version"]);
                let f = &r["agents"][text_of(&h["arch"])];
                let to =
                    f["version"].as_str().filter(|n| !cur.is_empty() && older(&cur, n)).map(|n| (n.to_owned(), text_of(&f["sha256"]), text_of(&f["minisig"])));
                let why = if m["power"] != "on" {
                    Some(t("Machine éteinte ou injoignable", "Machine off or unreachable"))
                } else if to.is_some() && m["mode"] == "proxmox" {
                    Some(t(
                        "Sur Proxmox, jamais à distance : refais « Ajouter l'agent » dans la config du Proxmox",
                        "On Proxmox, never remotely: use \"Add the agent\" again in the Proxmox settings",
                    ))
                } else if to.is_some() && h["remote_update"] != true {
                    Some(t("À faire sur la machine : infra-agent update", "To do on the machine: infra-agent update"))
                } else if to.is_some() && h["actions_enabled"] != true && h["update_readonly"] != true {
                    Some(if m["mode"] == "unraid" {
                        t("Lecture seule : permets les actions dans la page du plugin, sur Unraid", "Read only: allow actions in the plugin page, on Unraid")
                    } else {
                        t("Machine en lecture seule", "Read-only machine")
                    })
                } else {
                    None
                };
                Line { id: text_of(&m["id"]), name: text_of(&m["name"]), now: cur, to, why }
            })
            .collect()
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Step {
    Wait,
    Run,
    Done,
    Failed,
    Skipped,
}

type Steps = RwSignal<BTreeMap<String, (Step, String)>>;

async fn sign(a: App, l: &[Line]) -> Res<Vec<Envelope>> {
    a.refresh().await;
    let w = l.iter().filter_map(|x| {
        let (_, sha, sig) = x.to.clone()?;
        Some(Wanted {
            agent: x.id.clone(),
            action: "agent.update".into(),
            target: x.id.clone(),
            params: json!({"sha256": sha, "minisig": sig}),
            policy: a.policy(&x.id),
        })
    });
    a.sign_all(w.collect()).await
}

async fn send(a: App, id: &str, env: &Envelope) -> Res<()> {
    let h = json!({"x-csrf": a.session.with_untracked(|s| text_of(&s["csrf"])), "x-activity": "1", "x-infra-auth": js::encode(&json!(env).to_string())});
    let first = call("POST", &format!("/api/machines/{id}/release"), h, None).await?;
    finish(a, id, first).await.map(|_| ())
}

/// Une machine à la fois. Au premier échec, les suivantes ne sont pas touchées ;
/// la machine en échec a déjà remis son ancienne version.
async fn update(a: App, l: Vec<Line>, steps: Steps, busy: RwSignal<bool>) -> Res<()> {
    let mut envs = sign(a, &l).await?;
    let mut at = now();
    let mark = move |id: &str, s: Step, why: String| {
        let _ = steps.try_update(|m| m.insert(id.to_owned(), (s, why)));
    };
    steps.set(l.iter().map(|x| (x.id.clone(), (Step::Wait, String::new()))).collect());
    busy.set(true);
    let mut r = Ok(());
    for (n, x) in l.iter().enumerate() {
        if r.is_ok() && now() - at > 75 {
            // Une signature ne vaut que 2 minutes : on redemande pour la suite.
            match sign(a, &l[n..]).await {
                Ok(e) => {
                    envs = e;
                    at = now();
                }
                Err(e) => r = Err(e),
            }
        }
        if r.is_err() {
            mark(&x.id, Step::Skipped, String::new());
            continue;
        }
        mark(&x.id, Step::Run, String::new());
        let env = &envs[envs.len() - (l.len() - n)];
        match send(a, &x.id, env).await {
            Ok(()) => mark(&x.id, Step::Done, String::new()),
            Err(e) => {
                mark(&x.id, Step::Failed, explain(&e));
                r = Err(format!("{} : {}", x.name, explain(&e)));
            }
        }
        a.refresh().await;
    }
    let _ = busy.try_set(false);
    if r.is_ok() {
        a.say(t("Mises à jour terminées.", "Updates finished."));
    }
    r
}

/// Le dashboard se remplace, puis la page se recharge avec la nouvelle version.
async fn renew(a: App, to: String, busy: RwSignal<bool>) -> Res<()> {
    a.config("POST", "/api/releases/dashboard", json!({"version": to})).await?;
    busy.set(true);
    for _ in 0..60 {
        sleep(3000).await;
        let Ok(r) = a.get("/api/releases").await else { continue };
        if r["dashboard"]["version"] == to.as_str() {
            let _ = window().location().reload();
            return Ok(());
        }
        let last = &r["dashboard"]["last"];
        if last["ok"] == false && last["at"].as_i64().is_some_and(|t| now() - t < 200) {
            let _ = busy.try_set(false);
            return Err(text_of(&last["error"]));
        }
    }
    let _ = busy.try_set(false);
    Err(t(
        "Pas de nouvelles après 3 minutes. Regarde « journalctl -u infra-dash-update » sur son serveur.",
        "No news after 3 minutes. Look at \"journalctl -u infra-dash-update\" on its server.",
    )
    .into())
}

/// Sur l'accueil, une seule fois après une mise à jour : ce qui est nouveau.
pub fn news(a: App) -> impl IntoView {
    let fresh = RwSignal::new(js::recall("news") != VERSION);
    let close = move || {
        js::remember("news", VERSION);
        fresh.set(false);
    };
    let used = Memo::new(move |_| a.view.with(|v| v["machines"].as_array().is_some_and(|l| !l.is_empty())));
    move || {
        (fresh.get() && used.get())
            .then(|| {
                let r = a.feed("/api/releases", 3600.0).get();
                let key = if lang() == "en" { "en" } else { "fr" };
// Tout ce qui est arrivé depuis la dernière visite, la version d'avant comprise si on ne sait pas.
                let seen = js::recall("news");
                let l: Vec<String> = (r["releases"].as_array()?.iter())
                    .filter(|x| !older(VERSION, &text_of(&x["version"])))
                    .enumerate()
                    .take_while(|(i, x)| if seen.is_empty() { *i < 2 } else { older(&seen, &text_of(&x["version"])) })
                    .flat_map(|(_, x)| x[key].as_array().into_iter().flatten().map(text_of))
                    .take(6)
                    .collect();
                if l.is_empty() {
                    return None;
                }
                Some(view! {
                    <div class="card news"><div class="row between"><h2>{format!("{} {}", t("Nouveau dans la", "New in"), a.release(VERSION))}</h2><button type="button" class="chip" aria-label=t("Fermer", "Close") on:click=move |_| close()>"✕"</button></div>
                        <ul>{l.into_iter().map(|x| view! { <li>{x}</li> }).collect_view()}</ul>
                        <a href="/versions" on:click=move |_| js::remember("news", VERSION)>{t("Tout voir", "See all")}</a></div>
                })
            })
            .flatten()
    }
}

fn changes(a: App, r: &Value, from: &str) -> AnyView {
    let key = if lang() == "en" { "en" } else { "fr" };
    let one = |x: &Value| {
        let l = x[key].as_array().filter(|l| !l.is_empty()).or(x["fr"].as_array()).cloned().unwrap_or_default();
        view! { <section class="part-of"><h3>{a.release(&text_of(&x["version"]))}<span class="muted small">{format!(" · {}", text_of(&x["date"]))}</span></h3><ul>{l.iter().map(|p| view! { <li>{text_of(p)}</li> }).collect_view()}</ul></section> }
    };
    let all: Vec<Value> = r["releases"].as_array().cloned().unwrap_or_default();
    if all.is_empty() {
        return view! { <p class="muted">{t("La liste des changements arrive avec la première version publiée.", "The list of changes comes with the first published version.")}</p> }.into_any();
    }
    let (new, old): (Vec<_>, Vec<_>) = all.into_iter().partition(|x| older(from, &text_of(&x["version"])));
    view! {
        {new.is_empty().then(|| view! { <p class="muted">{t("Tu as déjà tout.", "You already have everything.")}</p> })}
        {new.iter().map(one).collect_view()}
        {(!old.is_empty()).then(|| view! { <details><summary>{t("Versions d'avant", "Earlier versions")}</summary>{old.iter().map(one).collect_view()}</details> })}
    }
    .into_any()
}

/// Les deux moitiés de « Mises à jour ».
pub fn tabs(on: &'static str) -> impl IntoView {
    let l = [("/updates", t("Systèmes et dockers", "Systems and containers")), ("/versions", t("Versions d'Infraligator", "Infraligator versions"))];
    view! { <div class="menu tabs" role="group" aria-label=t("Mises à jour", "Updates")>{l.map(|(h, n)| view! { <a href=h class:on={h == on} aria-current=(h == on).then_some("page")>{n}</a> }).collect_view()}</div> }
}

pub fn page() -> impl IntoView {
    let a = app();
    let v = RwSignal::new(Value::Null);
    let steps: Steps = RwSignal::new(BTreeMap::new());
    let (busy, auto, test) = (RwSignal::new(false), RwSignal::new(true), RwSignal::new(false));
    let load = move || async move {
        if let Ok(r) = a.get("/api/releases").await {
            // Une case cochée mais pas encore enregistrée ne doit pas se décocher seule.
            if v.try_with_untracked(|o| o["auto"] != r["auto"] || o["test"] != r["test"]) == Some(true) {
                let _ = auto.try_set(r["auto"] == true);
                let _ = test.try_set(r["test"] == true);
            }
            let _ = v.try_set(r);
        }
    };
    Effect::new(move |_| {
        a.view.track();
        spawn_local(load());
    });
    let list = Memo::new(move |_| v.with(|r| lines(a, r)));
    let ready = move || list.with(|l| l.iter().filter(|x| x.to.is_some() && x.why.is_none()).cloned().collect::<Vec<_>>());
    let dash = Memo::new(move |_| {
        v.with(|r| (text_of(&r["dashboard"]["version"]), text_of(&r["latest"]), r["dashboard"]["can"] == true, r["dashboard"]["docker"] == true))
    });
    // Versions où le projet a trouvé une faille.
    let bad = move |x: &str| v.with(|r| r["withdrawn"].as_array().is_some_and(|l| l.iter().any(|w| w == x)));
    // Rien de lisible n'a été reçu : « À jour » serait une promesse en l'air.
    let blind = move || v.with(|r| !r["source"].is_null() && (r["checked"].is_null() || !r["error"].is_null()));
    let fine = move || if blind() { badge("", t("Impossible à vérifier", "Could not be checked")) } else { badge("good", t("À jour", "Up to date")) };
    let state = move |x: &Line| {
        let s = steps.with(|m| m.get(&x.id).cloned());
        match s {
            Some((Step::Wait, _)) => badge("", t("En attente", "Waiting")),
            Some((Step::Run, _)) => badge("warning", t("Mise à jour…", "Updating…")),
            Some((Step::Done, _)) => badge("good", t("À jour", "Up to date")),
            Some((Step::Failed, e)) => view! { {badge("critical", t("Échec", "Failed"))}<div class="small">{e}</div> }.into_any(),
            Some((Step::Skipped, _)) => badge("", t("Pas touchée", "Not touched")),
            None if x.now.is_empty() => badge("", t("Version inconnue", "Unknown version")),
            None if bad(&x.now) => badge("critical", t("Version retirée", "Withdrawn version")),
            None if x.to.is_some() => badge("warning", t("Mise à jour disponible", "Update available")),
            None => fine(),
        }
    };
    let source = move || {
        v.with(|r| {
            let line = |s: &'static str| view! { <p class="muted small">{s}</p> }.into_any();
            if r.is_null() {
                return ().into_any();
            }
            if r["key"] != true {
                return view! { <p class="note">{t("Ce programme a été compilé sans clé de publication : il ne peut vérifier aucune version. Mets-le à jour à la main.", "This program was built without a release key: it cannot verify any version. Update it by hand.")}</p> }.into_any();
            }
            match (r["source"].as_str(), r["error"].as_str()) {
                (None, _) => line(t("Aucune adresse de versions n'est réglée. Les agents livrés avec ce dashboard restent proposés.", "No release address is set. The agents shipped with this dashboard are still offered.")),
                (_, Some("bad_release_signature")) => view! { <p class="note">{t("La liste des versions n'est pas signée par la clé du projet : elle est ignorée, et rien n'a été installé.", "The version list is not signed with the project's key: it is ignored, and nothing was installed.")}
                    {(r["source"] == "dir").then(|| t(" Elle vient d'un dossier de ce serveur. Pour lire GitHub à la place, retire la ligne INFRA_DASH_RELEASES de /etc/infra-dash.env, puis relance infra-dash.", " It comes from a folder on this server. To read GitHub instead, remove the INFRA_DASH_RELEASES line from /etc/infra-dash.env, then restart infra-dash."))}</p> }.into_any(),
                (_, Some(e)) => view! { <p class="note">{explain(e)}</p> }.into_any(),
                (_, None) if r["checked"].is_null() => line(t("Pas encore vérifié.", "Not checked yet.")),
                _ => view! { <p class="muted small">{t("Vérifié le ", "Checked ")}{when(&r["checked"])}</p> }.into_any(),
            }
        })
    };
    view! {
        {head("Versions", move || v.with(|r| !r["source"].is_null()).then(|| button(t("Vérifier maintenant", "Check now"), "", move || async move { let r = a.post("/api/releases/check", Value::Null).await; load().await; r.map(|_| ()) })))}
        {tabs("/versions")}
        <div class="card"><h2>"Dashboard"</h2>
            {move || { let (cur, last, can, docker) = dash.get(); let new = older(&cur, &last); let to = last.clone(); view! {
                <div class="row between"><div class="row"><b class="num">{a.release(&cur)}</b>{if last.is_empty() { ().into_any() } else if new { badge("warning", format!("{} {}", t("Nouvelle version :", "New version:"), a.release(&last))) } else if bad(&cur) { badge("critical", t("Version retirée", "Withdrawn version")) } else { fine() }}{tested(a, if new { &last } else { &cur })}</div>
                {(new && can).then(|| view! { <span class:busy=move || busy.get()>{move || busy.get().then(|| view! { <span class="small muted" role="status">{t("En cours, garde cette page ouverte. ", "In progress, keep this page open. ")}</span> })}{button(t("Mettre à jour le dashboard", "Update the dashboard"), "primary", move || { let to = to.clone(); async move { if busy.get_untracked() { return Ok(()); } renew(a, to, busy).await } })}</span> })}</div>
                {(bad(&cur) || list.with(|l| l.iter().any(|x| bad(&x.now)))).then(|| view! { <p class="note bad" role="alert">{t("Une faille a été trouvée dans une version que tu utilises, et elle a été retirée. Installe la version suivante dès qu'elle est proposée ici.", "A vulnerability was found in a version you use, and it was withdrawn. Install the next version as soon as it is offered here.")}</p> })}
                {(new && can).then(|| view! { <p class="small muted">{t("Il s'arrête environ 10 secondes. Tes machines continuent. S'il ne redémarre pas, l'ancienne version et tes données reviennent toutes seules.", "It stops for about 10 seconds. Your machines keep running. If it does not start again, the old version and your data come back by themselves.")}</p> })}
                {(new && !can).then(|| if docker {
                    view! { <p>{t("Sur son serveur, dans le dossier du projet :", "On its server, in the project folder:")}</p><pre>"git pull && docker compose -f deploy/compose.yml up -d --build"</pre> }.into_any()
                } else {
                    view! { <p>{t("Sur son serveur, avec le paquet de la nouvelle version :", "On its server, with the new version's package:")}</p><pre>"./install.sh --update"</pre> }.into_any()
                })}
            } }}
            {source}
            {move || v.with(|r| r["source"] == "url").then(|| view! {
                {check(t("Regarder une fois par jour s'il y a une nouvelle version", "Check once a day for a new version"), auto)}
                {check(t("Recevoir aussi les versions en test", "Also receive test versions"), test)}
                <p class="small muted">{t("Elles sont signées comme les autres, mais pas encore vérifiées : à garder pour un serveur d'essai.", "They are signed like the others, but not verified yet: keep this for a test server.")}</p>
                {button(t("Enregistrer", "Save"), "", move || async move { a.config("PUT", "/api/releases", json!({"auto": auto.get_untracked(), "test": test.get_untracked()})).await?; let _ = a.post("/api/releases/check", Value::Null).await; load().await; a.say(t("Enregistré", "Saved")); Ok(()) })}
                <p class="small muted">{t("Rien n'est envoyé, à part la demande elle-même. Rien ne s'installe sans toi.", "Nothing is sent except the request itself. Nothing is installed without you.")}</p>
            })}
        </div>
        <div class="card"><div class="row between"><h2>"Agents"</h2>
            {move || { let l = ready(); (!l.is_empty()).then(|| { let n = l.len(); button(if n > 1 { format!("{} ({n})", t("Tout mettre à jour", "Update all")) } else { t("Tout mettre à jour", "Update all").to_owned() }, "primary", move || { let l = l.clone(); async move { if busy.get_untracked() { return Ok(()); } update(a, l, steps, busy).await } }) }) }}</div>
            <p class="small muted">{t("Une machine à la fois. Au premier problème, tout s'arrête et la machine remet son ancienne version. Le dashboard leur envoie le programme : elles n'ont pas besoin d'Internet.", "One machine at a time. At the first problem everything stops and the machine puts its old version back. The dashboard sends them the program: they do not need the Internet.")}</p>
            <div class="scroll"><table id="versions"><tbody>{move || list.with(|l| l.iter().map(|x| { let y = x.clone(); view! {
                <tr><td><a href=format!("/machines/{}", x.id)>{x.name.clone()}</a></td><td class="num">{a.release(&x.now)}{x.to.as_ref().map(|n| format!(" → {}", a.release(&n.0)))}</td><td>{state(x)}{x.why.map(|w| view! { <div class="small muted">{w}</div> })}</td>
                <td>{(x.to.is_some() && x.why.is_none()).then(|| button(t("Mettre à jour", "Update"), "", move || { let y = y.clone(); async move { if busy.get_untracked() { return Ok(()); } update(a, vec![y], steps, busy).await } }))}</td></tr> } }).collect_view())}</tbody></table></div>
        </div>
        <div class="card"><h2>{t("Ce qui a changé", "What changed")}</h2>{move || { let from = list.with(|l| l.iter().filter(|x| !x.now.is_empty()).map(|x| x.now.clone()).chain([dash.get().0]).min_by_key(|v| parts(v))).unwrap_or_default(); v.with(|r| changes(a, r, &from)) }}</div>
        <div class="card" id="thanks"><h2>{t("Merci", "Thank you")}</h2>
            <p>{t("Ces personnes ont trouvé une faille et l'ont signalée en privé. Merci à elles.", "These people found a vulnerability and reported it privately. Thank you.")}</p>
            {if THANKS.is_empty() { view! { <p class="muted">{t("Personne pour l'instant.", "Nobody yet.")}</p> }.into_any() } else {
                view! { <div class="scroll"><table><tbody>{THANKS.iter().map(|(n, fr, en, v)| view! { <tr><td><b>{*n}</b></td><td>{t(fr, en)}</td><td class="muted small">{t("Corrigée dans la ", "Fixed in ")}{*v}</td></tr> }).collect_view()}</tbody></table></div> }.into_any()
            }}
            <p class="small muted">{t("Tu as trouvé une faille ? N'en parle pas en public : la page GitHub du projet, Security, « Report a vulnerability ». Tu choisis le nom affiché ici, ou aucun.", "Found a vulnerability? Do not post it publicly: on the project's GitHub page, Security, \"Report a vulnerability\". You choose the name shown here, or none.")}</p>
        </div>
    }
}

/// En test, ou vérifiée ? Rien tant qu'aucune liste signée ne l'a dit.
fn tested(a: App, v: &str) -> AnyView {
    match a.known(v) {
        Some(true) => badge("good", t("Vérifiée", "Verified")).into_any(),
        Some(false) => badge("warning", t("En test", "In testing")).into_any(),
        None => ().into_any(),
    }
}
