// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Clés de signature : qui peut faire quoi, où, jusqu'à quand, et ce que chaque
//! clé a servi à faire. Les machines vérifient ces droits elles-mêmes.
use crate::core::{App, Res, Wanted, now, text_of};
use crate::js;
use crate::text::{explain, t};
use crate::widgets::{Text, badge, button, erase, field, finish, footer, free, open_modal, panel, when};
use infra_proto::action::{DASHBOARD, Level};
use infra_proto::rights::{ANY, DOCKER, MACHINE, Rights, SETTINGS};
use infra_proto::signers::{KeyType, Policy, Signer, Signers};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Nom d'un droit, tel que quelqu'un le dirait.
fn right_name(r: &str) -> &'static str {
    match r {
        "start" => t("Démarrer", "Start"),
        "stop" => t("Arrêter", "Stop"),
        "restart" => t("Redémarrer", "Restart"),
        "logs" => t("Voir les journaux et la config", "See logs and settings"),
        "update" => t("Mettre à jour les images", "Update images"),
        "install" => t("Installer et modifier", "Install and change"),
        "limits" => t("Changer les limites", "Change limits"),
        "remove" => t("Supprimer le conteneur", "Delete the container"),
        "erase" => t("Tout supprimer, données comprises", "Delete everything, data included"),
        "clean" => t("Nettoyer les vieilles images", "Clean up old images"),
        "vm-start" => t("Démarrer la machine", "Start the machine"),
        "vm-stop" => t("Arrêter la machine", "Stop the machine"),
        "vm-restart" => t("Redémarrer la machine par Proxmox", "Restart the machine through Proxmox"),
        "reboot" => t("Redémarrer son système", "Reboot its system"),
        "upgrade" => t("Mettre le système à jour", "Upgrade the system"),
        "terminal" => t("Ouvrir un terminal", "Open a terminal"),
        "config" => t("Réglages simples de l'agent", "Simple agent settings"),
        "agent" => t("Mettre infra-agent à jour", "Update infra-agent"),
        "parity" => t("Parité Unraid", "Unraid parity"),
        _ => t("Changer les réglages du dashboard", "Change the dashboard's settings"),
    }
}

fn set(l: &[&str]) -> BTreeSet<String> {
    l.iter().map(|x| (*x).to_owned()).collect()
}

const START: &[&str] = &["start", "vm-start"];
const DAILY: &[&str] = &["start", "stop", "restart", "logs", "update", "vm-start", "vm-stop", "vm-restart"];

/// Clé telle que la session la décrit, avec ses droits.
fn signer(a: App, id: &str) -> Option<Signer> {
    a.signers().ok()?.get(id).cloned()
}

/// Résumé en une ligne de ce qu'une clé peut faire.
fn summary(s: &Signer) -> String {
    let Some(r) = &s.allow else {
        return match s.max_level {
            Level::Critique => t("Peut tout faire", "Can do everything"),
            Level::Sensible => t("Niveau sensible, partout", "Sensitive level, everywhere"),
            _ => t("Actions courantes, partout", "Routine actions, everywhere"),
        }
        .into();
    };
    let all = r.get(ANY).cloned().unwrap_or_default();
    let own = r.keys().filter(|k| *k != ANY && *k != DASHBOARD).count();
    let mut out = if all == set(START) {
        t("Démarrer seulement", "Start only").to_owned()
    } else if all == set(DAILY) {
        t("Tous les jours", "Every day").to_owned()
    } else if all.is_empty() {
        t("Rien par défaut", "Nothing by default").to_owned()
    } else if all.len() <= 3 {
        all.iter().map(|x| right_name(x)).collect::<Vec<_>>().join(", ")
    } else {
        format!("{} {}", all.len(), t("permissions", "permissions"))
    };
    if own > 0 {
        out += &format!(" · {own} {}", if own > 1 { t("machines à part", "machines set apart") } else { t("machine à part", "machine set apart") });
    }
    out
}

/// « Firefox sur Windows », à partir de ce que le navigateur annonce.
pub fn device(ua: &str) -> String {
    let find = |l: &[(&'static str, &'static str)]| l.iter().find(|x| ua.contains(x.0)).map(|x| x.1);
    let b = find(&[("Firefox", "Firefox"), ("Edg", "Edge"), ("OPR", "Opera"), ("Chrome", "Chrome"), ("CriOS", "Chrome"), ("Safari", "Safari")]);
    let o = find(&[
        ("Android", "Android"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Windows", "Windows"),
        ("Mac OS", "Mac"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]);
    match (b, o) {
        (Some(b), Some(o)) => format!("{b} {} {o}", t("sur", "on")),
        (Some(x), None) | (None, Some(x)) => x.into(),
        _ => t("appareil inconnu", "unknown device").into(),
    }
}

fn machine_name(a: App, id: &str) -> String {
    a.machine(id).map_or_else(|| if id.is_empty() { t("Dashboard", "Dashboard").into() } else { id.to_owned() }, |m| text_of(&m["name"]))
}

/// Ce qu'un usage a fait, en clair.
fn deed(a: App, u: &Value) -> String {
    let (what, target) = (text_of(&u["action"]), text_of(&u["target"]));
    let n = match what.as_str() {
        "read" => match target.rsplit('/').next().unwrap_or("").split('?').next().unwrap_or("") {
            "logs" => t("Lire les journaux", "Read logs"),
            "compose" => t("Lire la config", "Read settings"),
            "data" => t("Lire ce que ça utilise", "Read what it uses"),
            "audit" => t("Lire le journal de la machine", "Read the machine's log"),
            _ => t("Lire", "Read"),
        }
        .to_owned(),
        "sign.unlock" => return t("Phrase secrète fausse", "Wrong passphrase").into(),
        "dash.config" => return t("Réglages du dashboard", "Dashboard settings").into(),
        "vm-start" | "vm-stop" | "vm-restart" => right_name(&what).to_owned(),
        w => crate::text::action_name(w).to_owned(),
    };
    let on = if what == "read" { target.split('/').nth(3).unwrap_or("").to_owned() } else { target };
    let m = text_of(&u["machine"]);
    let on = if on == m { String::new() } else { on };
    [n, on, if m.is_empty() { String::new() } else { machine_name(a, &m) }].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ")
}

fn result(u: &Value) -> AnyView {
    match text_of(&u["result"]).as_str() {
        "refused" => badge("critical", t("Refusé", "Refused")),
        "failed" => badge("warning", t("En échec", "Failed")),
        _ => badge("good", t("Fait", "Done")),
    }
}

// --- carte des réglages --------------------------------------------------------

pub fn card(a: App) -> impl IntoView {
    let last = RwSignal::new(Value::Null);
    spawn_local(async move { last.set(a.get("/api/keys").await.unwrap_or_default()) });
    let list = move || a.session.with(|s| s["signers"].as_array().cloned().unwrap_or_default());
    let row = move |k: Value| {
        let id = text_of(&k["id"]);
        let Some(s) = signer(a, &id) else { return ().into_any() };
        let kind = if s.kind == KeyType::Ed25519 {
            "infra-sign"
        } else if a.by_code() {
            t("phrase secrète", "passphrase")
        } else {
            "passkey"
        };
        let (i1, i2) = (id.clone(), id);
        view! {
            <div class="row key-row"><span><b>{text_of(&k["label"])}</b>" "<span class="muted small">{kind}</span><br /><span class="small">{summary(&s)}</span>
                <span class="muted small">{move || { let u = last.with(|l| l[&i1].clone()); if u.is_null() { format!(" · {}", t("jamais utilisée", "never used")) } else { format!(" · {} {}, {}", t("dernière fois", "last used"), when(&u["at"]), text_of(&u["ip"])) } }}</span></span>
                {shut(&s)}<span class="push"><button type="button" on:click=move |_| open(a, i2.clone())>{t("Gérer", "Manage")}</button></span></div>
        }
        .into_any()
    };
    view! {
        <div class="card"><h2>{t("Clés de signature", "Signing keys")}</h2>
            <p class="muted small">{t("Elles autorisent les actions sur tes machines. Tu choisis ce que chacune peut faire. Seule une clé qui peut tout faire gère les autres : garde-la en sécurité.", "They authorise actions on your machines. You choose what each one can do. Only a key that can do everything manages the others: keep it safe.")}</p>
            {move || { let l = list(); let n = l.iter().filter(|k| k["max_level"] == "critique" && k["rights"].is_null()).count(); view! {
                {(n < 2).then(|| view! { <p class="note">{t("Une seule clé peut tout faire : si tu la perds, il faudra passer sur la console de chaque machine.", "Only one key can do everything: if you lose it, you will have to visit each machine's console.")}</p> })}
                {l.into_iter().map(row).collect_view()}
            } }}
            <p></p><div class="row"><button type="button" on:click=move |_| add(a, false)>{t("Ajouter une clé", "Add a key")}</button><button type="button" class="link" on:click=move |_| add(a, true)>{t("Ajouter une clé infra-sign", "Add an infra-sign key")}</button></div>
            {crate::settings::common_rules(a)}
            {machines(a)}
        </div>
    }
}

fn shut(s: &Signer) -> AnyView {
    if s.blocked {
        badge("critical", t("Bloquée", "Blocked"))
    } else if let Some(u) = s.until {
        if s.closed(now()) { badge("warning", t("Terminée", "Expired")) } else { badge("", format!("{} {}", t("jusqu'au", "until"), when(&json!(u)))) }
    } else {
        ().into_any()
    }
}

fn prints(v: &Value) -> Vec<String> {
    let mut l: Vec<String> =
        v.as_array().into_iter().flatten().map(|k| format!("{} {} {}", text_of(&k["fingerprint"]), text_of(&k["max_level"]), k["rights"])).collect();
    l.sort();
    l
}

/// Une machine, vue pour l'envoi de la liste des clés.
struct Seat {
    id: String,
    name: String,
    /// Elle répond, accepte les actions et comprend cette liste.
    ready: bool,
    known: bool,
    writable: bool,
    old: bool,
    same: bool,
    rules: Value,
}

fn seats(a: App, new: &Signers) -> Vec<Seat> {
    let mine = a.session.with(|s| prints(&s["signers"]));
    let modern = new.signers.iter().any(|s| s.allow.is_some() || s.until.is_some() || s.blocked);
    a.view.with(|v| {
        v["machines"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| m["state"] == "active")
            .map(|m| {
                let h = &m["live"]["data"]["health"];
                let (known, writable) = (h.is_object() && m["live"]["ok"] == true, h["actions_enabled"] == true);
                let old = modern && !crate::editor::since(&text_of(&h["version"]), (0, 6));
                Seat {
                    id: text_of(&m["id"]),
                    name: text_of(&m["name"]),
                    ready: known && writable && !old,
                    known,
                    writable,
                    old,
                    same: prints(&h["signers"]) == mine,
                    rules: h["policy"].clone(),
                }
            })
            .collect()
    })
}

fn machines(a: App) -> impl IntoView {
    let line = move |s: Seat, common: &Value| {
        let own = s.known && s.rules != *common;
        let (i1, i2) = (s.id.clone(), s.id);
        view! { <div class="row">{s.name}<span class="push row">
            {if !s.known { badge("", t("Pas de réponse", "No answer")) } else if s.same { badge("good", t("À jour", "Up to date")) } else { badge("warning", t("Ancienne liste", "Old list")) }}
            {own.then(|| view! { <span class="muted small">{t("règles particulières", "own rules")}</span> })}
            {(own && s.ready).then(|| button(t("Mettre les règles communes", "Apply the common rules"), "link", move || { let id = i1.clone(); async move { push(a, id, a.signers()?.policy).await } }))}
            {(s.known && !s.same && !s.writable).then(|| view! { <span class="muted small">{t("Lecture seule : à envoyer quand les actions y seront activées", "Read-only: send it once actions are enabled there")}</span> })}
            {(s.known && !s.same && s.old).then(|| view! { <span class="muted small">{t("Mets d'abord infra-agent à jour (0.6.0 ou plus)", "First update infra-agent (0.6.0 or later)")}</span> })}
            {(s.ready && !s.same).then(|| button(t("Envoyer la liste", "Send the list"), "", move || { let id = i2.clone(); async move { let p = a.fresh_policy(&id).await; push(a, id, p).await } }))}
        </span></div> }
    };
    view! {
        <h3>{t("Sur chaque machine", "On each machine")}</h3>
        <p class="muted small">{t("Chaque machine garde sa propre copie de la liste et vérifie elle-même. Un changement ici lui est envoyé aussitôt ; si elle ne répondait pas, envoie-le d'ici.", "Each machine keeps its own copy of the list and checks by itself. A change here is sent at once; if it was not answering, send it from here.")}</p>
        {move || { let Ok(s) = a.signers() else { return ().into_any() }; let common = json!(s.policy); seats(a, &s).into_iter().map(|x| line(x, &common)).collect_view().into_any() }}
    }
}

/// Envoie à une machine la liste des clés d'ici, avec **ses** règles.
pub async fn push(a: App, id: String, policy: Policy) -> Res<()> {
    let s = Signers { policy, ..a.signers()? };
    s.validate()?;
    let r = a.send(&id, "signers.update", &id, json!(s)).await?;
    finish(a, &id, r).await?;
    a.refresh().await;
    a.say(t("Liste envoyée.", "List sent."));
    Ok(())
}

/// Change la liste ici **et** sur chaque machine qui répond, signé d'un coup.
/// `more` : ce que la page envoie en plus (clé chiffrée, nom…).
pub async fn change(a: App, f: impl FnOnce(&mut Signers), more: Value) -> Res<()> {
    a.refresh().await;
    let old = a.signers()?;
    let mut new = old.clone();
    f(&mut new);
    new.validate()?;
    // infra-sign signe une action à la fois : la liste s'envoie alors machine
    // par machine, depuis les réglages.
    let one = !a.can_manage(&old.policy);
    let (ready, left): (Vec<Seat>, Vec<Seat>) = seats(a, &new).into_iter().partition(|s| s.ready && !one && s.rules["critical_requires_cli"] != true);
    // Une machine qui ne reçoit pas la liste garde l'ancienne : il faut qu'une
    // clé « tout faire » qu'elle connaît existe encore, sinon elle est perdue.
    let still = old.signers.iter().any(|o| o.full() && !o.closed(now()) && new.signers.iter().any(|n| n.public_key == o.public_key && n.full() && !n.blocked));
    if !still && !left.is_empty() {
        return Err(format!("sole_key:{}", left.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", ")));
    }
    let mut want =
        vec![Wanted { agent: DASHBOARD.into(), action: "signers.update".into(), target: DASHBOARD.into(), params: json!(new), policy: old.policy.clone() }];
    for s in &ready {
        let policy = a.policy(&s.id);
        let doc = Signers { policy: policy.clone(), ..new.clone() };
        doc.validate()?;
        want.push(Wanted { agent: s.id.clone(), action: "signers.update".into(), target: s.id.clone(), params: json!(doc), policy });
    }
    let mut signed = a.sign_all(want).await?.into_iter();
    let mut body = more;
    body["envelope"] = json!(signed.next().ok_or("wrong_action")?);
    a.config("PUT", "/api/signers", body).await?;
    let mut bad = Vec::new();
    for (s, e) in ready.iter().zip(signed) {
        let r = async { finish(a, &s.id, a.post(&format!("/api/machines/{}/action", s.id), json!(e)).await?).await };
        if let Err(e) = r.await {
            bad.push(format!("{} : {}", s.name, explain(&e)));
        }
    }
    a.load_session().await?;
    // La clé de 15 minutes vient peut-être d'une clé qui vient de changer.
    if a.unlocked_by().is_some_and(|k| old.get(&k) != new.get(&k)) {
        a.forget_delegation();
    }
    a.refresh().await;
    a.close();
    if bad.is_empty() && left.is_empty() {
        a.say(t("Changé, ici et sur toutes tes machines.", "Changed, here and on all your machines."));
    } else {
        let left: Vec<String> = left.into_iter().map(|s| s.name).collect();
        panel(a, t("Changé ici, mais pas partout", "Changed here, but not everywhere").into(), move || {
            view! {
                {bad.iter().map(|b| view! { <p class="note bad">{b.clone()}</p> }).collect_view()}
                {(!left.is_empty()).then(|| view! { <p>{t("Ces machines gardent l'ancienne liste pour le moment : ", "These machines keep the old list for now: ")}<b>{left.join(", ")}</b>{t(". Quand elles seront prêtes, clique « Envoyer la liste » dans Réglages, Sécurité.", ". Once they are ready, click \"Send the list\" in Settings, Security.")}</p> })}<p></p>
            }
        });
    }
    Ok(())
}

// --- permissions ---------------------------------------------------------------

#[derive(Clone, Copy)]
struct Grid {
    full: RwSignal<bool>,
    rights: RwSignal<Rights>,
    tab: RwSignal<String>,
}

impl Grid {
    fn new(allow: Option<Rights>, full: bool) -> Self {
        Self { full: RwSignal::new(full), rights: RwSignal::new(allow.unwrap_or_default()), tab: RwSignal::new(ANY.to_owned()) }
    }

    /// Ce que la clé aura le droit de faire. Rien : tout.
    fn read(self) -> Res<Option<Rights>> {
        if self.full.get_untracked() {
            return Ok(None);
        }
        let mut r = self.rights.get_untracked();
        r.retain(|k, l| (k != DASHBOARD && k != ANY) || !l.is_empty());
        if r.values().all(BTreeSet::is_empty) { Err("no_right".into()) } else { Ok(Some(r)) }
    }

    fn boxes(self, at: &str, title: &'static str, list: &'static [&'static str]) -> impl IntoView {
        let at = at.to_owned();
        view! {
            <fieldset class="boxes"><legend>{title}</legend>{list.iter().map(|r| {
                let (r, a1, a2) = (*r, at.clone(), at.clone());
                let danger = matches!(r, "erase" | "terminal" | "agent");
                view! { <label class="check"><input type="checkbox" prop:checked=move || self.rights.with(|x| x.get(&a1).is_some_and(|l| l.contains(r))) on:change:target=move |e| {
                    let on = e.target().checked();
                    self.rights.update(|x| { let l = x.entry(a2.clone()).or_default(); if on { l.insert(r.to_owned()); } else { l.remove(r); } });
                } /><span>{right_name(r)}{danger.then(|| view! { <span class="muted small">{match r { "erase" => t(" : ne se rattrape pas", ": cannot be undone"), "terminal" => t(" : tout ce que ce compte peut taper", ": anything that account can type"), _ => t(" : version signée par le projet", ": a version signed by the project") }}</span> })}</span></label> }
            }).collect_view()}</fieldset>
        }
    }

    fn view(self, a: App) -> impl IntoView {
        let preset = move |full: bool, l: &'static [&'static str]| {
            self.full.set(full);
            if !full {
                self.rights.set([(ANY.to_owned(), set(l))].into());
                self.tab.set(ANY.to_owned());
            }
        };
        let is = move |l: &'static [&'static str]| !self.full.get() && self.rights.with(|r| r.len() == 1 && r.get(ANY) == Some(&set(l)));
        let names: Vec<(String, String)> =
            a.view.with_untracked(|v| v["machines"].as_array().into_iter().flatten().map(|m| (text_of(&m["id"]), text_of(&m["name"]))).collect());
        let names = StoredValue::new(names);
        let chip = move |id: String, n: String| {
            let (i1, i2, i3) = (id.clone(), id.clone(), id);
            view! { <button type="button" class="chip" aria-pressed=move || (self.tab.get() == i1).to_string() on:click=move |_| self.tab.set(i2.clone())>{n}{move || (i3 != ANY && self.rights.with(|r| r.contains_key(&i3))).then_some(" •")}</button> }
        };
        let page = move || {
            let at = self.tab.get();
            let own = at == ANY || self.rights.with(|r| r.contains_key(&at));
            if !own {
                return view! { <p class="muted">{t("Comme « Toutes les machines ».", "Same as \"All machines\".")}</p>
                    <button type="button" on:click=move |_| { let at = self.tab.get_untracked(); self.rights.update(|r| { let l = r.get(ANY).cloned().unwrap_or_default(); r.insert(at, l); }) }>{t("Choisir à part pour celle-ci", "Choose separately for this one")}</button> }.into_any();
            }
            view! {
                <div class="perms">{self.boxes(&at, "Dockers", DOCKER)}{self.boxes(&at, t("Machine", "Machine"), MACHINE)}</div>
                {(at != ANY).then(|| view! { <button type="button" class="link" on:click=move |_| { let at = self.tab.get_untracked(); self.rights.update(|r| { r.remove(&at); }) }>{t("Remettre comme « Toutes les machines »", "Back to \"All machines\"")}</button> })}
            }.into_any()
        };
        view! {
            <div class="pick"><b>{t("Ce que cette clé peut faire", "What this key can do")}</b><div class="row">
                <button type="button" class="chip" aria-pressed=move || is(START).to_string() on:click=move |_| preset(false, START)>{t("Démarrer seulement", "Start only")}</button>
                <button type="button" class="chip" aria-pressed=move || is(DAILY).to_string() on:click=move |_| preset(false, DAILY)>{t("Tous les jours", "Every day")}</button>
                <button type="button" class="chip" aria-pressed=move || self.full.get().to_string() on:click=move |_| preset(true, &[])>{t("Tout faire", "Everything")}</button>
                {move || (self.full.get()).then(|| view! { <button type="button" class="chip" on:click=move |_| self.full.set(false)>{t("Choisir moi-même", "Let me choose")}</button> })}
            </div></div>
            {move || if self.full.get() {
                view! { <p class="note bad">{t("Cette clé pourra tout faire, partout, et gérer les autres clés. Garde-la pour toi.", "This key will be able to do everything, everywhere, and manage the other keys. Keep it to yourself.")}</p> }.into_any()
            } else {
                view! {
                    <div class="row tabs">{chip(ANY.into(), t("Toutes les machines", "All machines").into())}{names.get_value().into_iter().map(|(i, n)| chip(i, n)).collect_view()}</div>
                    {page}
                    {self.boxes(DASHBOARD, t("Ce dashboard", "This dashboard"), &[SETTINGS])}
                }.into_any()
            }}
        }
    }
}

/// Date de fin choisie : la fin de ce jour-là, à l'heure d'ici.
fn until(v: Text) -> Res<Option<i64>> {
    let d = v.get_untracked();
    if d.is_empty() {
        return Ok(None);
    }
    let s = js::stamp(&format!("{d}T23:59:59"));
    if s.is_finite() && s as i64 > now() { Ok(Some(s as i64)) } else { Err("bad_date".into()) }
}

fn day(s: Option<i64>) -> String {
    s.map(|s| js::day(s as f64)).unwrap_or_default()
}

// --- une clé ---------------------------------------------------------------------

/// Nouvelle clé de cette sorte : partie publique, et ce qu'il faut envoyer.
async fn make(a: App, id: &str, kind: &KeyType, public: &str, phrase: (&str, &str)) -> Res<(String, Value)> {
    if *kind == KeyType::Ed25519 {
        return Ok((public.trim().to_owned(), json!({})));
    }
    if !a.by_code() {
        let r = crate::settings::register(a, true, id).await?;
        return Ok((text_of(&r["public_key"]), json!({"credentials": {id: r["credential"]}})));
    }
    if phrase.0.chars().count() < 12 {
        return Err("password_short".into());
    }
    if phrase.0 != phrase.1 {
        return Err("phrase_differs".into());
    }
    let (salt, challenge) = (js::new_salt(), js::new_salt());
    let proof = js::text(js::password_proof(phrase.0, &salt).await)?;
    let rp = a.session.with_untracked(|s| text_of(&s["rp_id"]));
    let mut k: Value = serde_json::from_str(&js::text(js::key_create(&rp, &challenge).await)?).map_err(|_| "bad_value")?;
    let (cose, cred) = (text_of(&k["cose"]), k["credential"].take());
    (k["new"], k["salt"], k["challenge"]) = (json!(proof), json!(salt), json!(challenge));
    Ok((cose, json!({"credentials": {id: cred}, "sealed": {id: k}})))
}

/// Champs qui dépendent de la sorte de clé.
fn secret(a: App, kind: KeyType, id: impl Fn() -> String + Send + 'static, public: Text, p1: Text, p2: Text) -> AnyView {
    if kind == KeyType::Ed25519 {
        view! { <p>{t("Sur ton PC, lance cette commande, puis copie ici la clé publique :", "On your PC, run this command, then copy the public key here:")}</p><div class="value mono">{move || format!("infra-sign keygen --id {}", id())}</div>{field(t("Clé publique", "Public key"), public, "text", "")} }.into_any()
    } else if a.by_code() {
        view! { {field(t("Phrase secrète de cette clé (12 caractères au moins)", "This key's passphrase (at least 12 characters)"), p1, "password", "")}{field(t("La même, encore une fois", "The same, once more"), p2, "password", "")} }.into_any()
    } else {
        view! { <p class="muted small">{t("Ton navigateur demandera où garder la passkey.", "Your browser will ask where to keep the passkey.")}</p>{crate::access::same_place()} }
            .into_any()
    }
}

/// Identifiant court tiré du nom, jamais déjà pris.
fn slug(a: App, name: &str) -> String {
    let mut s: String = name
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'à' | 'â' => 'a',
            'ç' => 'c',
            'ô' => 'o',
            'î' | 'ï' => 'i',
            'ù' | 'û' => 'u',
            c if c.is_ascii_alphanumeric() => c,
            _ => '-',
        })
        .take(40)
        .collect();
    s = s.trim_matches('-').to_owned();
    if s.is_empty() || !s.as_bytes()[0].is_ascii_alphanumeric() {
        s = "cle".into();
    }
    let used: Vec<String> = a.signers().map(|l| l.signers.into_iter().map(|x| x.id).collect()).unwrap_or_default();
    (1..).map(|i| if i == 1 { s.clone() } else { format!("{s}-{i}") }).find(|x| !used.contains(x)).unwrap_or(s)
}

pub fn add(a: App, cli: bool) {
    let kind = if cli { KeyType::Ed25519 } else { KeyType::Webauthn };
    let (name, public, p1, p2, end) = free(|| (Text::default(), Text::default(), Text::default(), Text::default(), Text::default()));
    let grid = free(|| Grid::new(Some([(ANY.to_owned(), set(DAILY))].into()), false));
    panel(a, if cli { t("Ajouter une clé infra-sign", "Add an infra-sign key") } else { t("Ajouter une clé", "Add a key") }.into(), move || {
        let (k1, k2) = (kind.clone(), kind.clone());
        view! {
            <div class="line">{field(t("Nom", "Name"), name, "text", t("Téléphone", "Phone"))}{field(t("Date de fin (option)", "End date (optional)"), end, "date", "")}</div>
            {secret(a, k1, move || slug(a, &name.get()), public, p1, p2)}
            {grid.view(a)}
            {footer(t("Créer la clé", "Create the key"), move || { let kind = k2.clone(); async move {
                let label = name.get_untracked().trim().to_owned();
                if label.is_empty() {
                    return Err("bad_name".into());
                }
                let (id, allow, until) = (slug(a, &label), grid.read()?, until(end)?);
                let (public_key, mut more) = make(a, &id, &kind, &public.get_untracked(), (&p1.get_untracked(), &p2.get_untracked())).await?;
                more["labels"] = json!({id.clone(): label});
                let max_level = if allow.is_some() { Level::Lecture } else { Level::Critique };
                change(a, move |s| s.signers.push(Signer { id, kind, public_key, max_level, allow, until, blocked: false }), more).await
            } })}
        }
    });
}

/// Tout sur une clé : ses droits, son historique, et de quoi la couper.
fn open(a: App, id: String) {
    let Some(s) = signer(a, &id) else { return };
    let label = a
        .session
        .with_untracked(|v| {
            v["signers"].as_array().into_iter().flatten().find(|k| k["id"] == id.as_str()).map(|k| (text_of(&k["label"]), text_of(&k["fingerprint"])))
        })
        .unwrap_or_default();
    let (name, end) = free(|| (RwSignal::new(label.0.clone()), RwSignal::new(day(s.until))));
    // Une ancienne clé garde ses droits tant que rien n'est changé ici.
    let level = s.allow.is_none() && !s.full();
    let grid = free(|| {
        let old = level.then(|| {
            [
                (
                    ANY.to_owned(),
                    if s.max_level == Level::Sensible {
                        set(DOCKER).into_iter().filter(|x| x != "erase").chain(set(&["vm-start", "vm-stop", "vm-restart", "upgrade", "config"])).collect()
                    } else {
                        set(&["start", "stop", "restart", "logs"])
                    },
                ),
                (DASHBOARD.to_owned(), set(&[SETTINGS])),
            ]
            .into()
        });
        Grid::new(s.allow.clone().or(old), s.full())
    });
    let editing = free(|| RwSignal::new(!level));
    let uses = free(|| RwSignal::new(None::<Vec<Value>>));
    let i = id.clone();
    spawn_local(async move { uses.set(Some(a.get(&format!("/api/keys/{i}/uses")).await.unwrap_or_default().as_array().cloned().unwrap_or_default())) });
    let print = label.1.clone();
    panel(a, label.0, move || {
        let (i1, i2, i3, i4, s, blocked) = (id.clone(), id.clone(), id.clone(), id.clone(), s.clone(), s.blocked);
        let l3 = name.get_untracked();
        view! {
            <div class="row">{shut(&s)}<code class="small">{print.clone()}</code></div>
            <div class="row"><button type="button" class="primary" on:click=move |_| rotate(a, i1.clone())>{t("Changer cette clé", "Change this key")}</button>
                {button(if blocked { t("Débloquer", "Unblock") } else { t("Bloquer", "Block") }, if blocked { "" } else { "danger" }, move || { let id = i2.clone(); change(a, move |l| for k in l.signers.iter_mut().filter(|k| k.id == id) { k.blocked = !blocked }, json!({})) })}
                <button type="button" class="link" on:click=move |_| { let id = i3.clone(); erase(a, format!("{} {l3} ?", t("Retirer la clé", "Remove the key")), l3.clone(), || view! { <p>{t("Elle ne pourra plus rien signer. Son historique reste.", "It will no longer be able to sign anything. Its history stays.")}</p> }, move || { let id = id.clone(); change(a, move |l| l.signers.retain(|k| k.id != id), json!({})) }) }>{t("Retirer", "Remove")}</button></div>
            <p class="muted small">{t("Quelqu'un connaît ta clé ? « Changer cette clé » en fait une nouvelle avec les mêmes droits : l'ancienne ne marche plus nulle part.", "Someone knows your key? \"Change this key\" makes a new one with the same rights: the old one stops working everywhere.")}</p>
            <div class="line">{field(t("Nom", "Name"), name, "text", "")}{field(t("Date de fin (option)", "End date (optional)"), end, "date", "")}</div>
            {move || if editing.get() { grid.view(a).into_any() } else { view! { <p>{summary(&s)}". "<button type="button" class="link" on:click=move |_| editing.set(true)>{t("Choisir ses permissions une par une", "Choose its permissions one by one")}</button></p> }.into_any() }}
            {button(t("Enregistrer", "Save"), "primary", move || { let id = i4.clone(); async move {
                let label = name.get_untracked().trim().to_owned();
                if label.is_empty() {
                    return Err("bad_name".into());
                }
                let (allow, until, touched) = (grid.read()?, until(end)?, editing.get_untracked());
                let more = json!({"labels": {id.clone(): label}});
                change(a, move |l| for k in l.signers.iter_mut().filter(|k| k.id == id) {
                    k.until = until;
                    if touched {
                        k.max_level = if allow.is_some() { Level::Lecture } else { Level::Critique };
                        k.allow = allow.clone();
                    }
                }, more).await
            } })}
            <h3>{t("Historique", "History")}</h3>
            {move || uses.with(|u| match u {
                None => view! { <p class="muted">{t("Lecture…", "Reading…")}</p> }.into_any(),
                Some(l) if l.is_empty() => view! { <p class="muted">{t("Jamais utilisée.", "Never used.")}</p> }.into_any(),
                Some(l) => view! { <div class="uses">{l.iter().map(|u| view! { <div class="row"><span><b>{deed(a, u)}</b><br /><span class="muted small">{when(&u["at"])}" · "<span class="mono">{text_of(&u["ip"])}</span>" · "{device(&text_of(&u["device"]))}</span></span><span class="push">{result(u)}</span></div> }).collect_view()}</div> }.into_any(),
            })}
        }
    });
}

/// Même nom, mêmes droits, nouvelle clé.
fn rotate(a: App, id: String) {
    let Some(s) = signer(a, &id) else { return };
    let (public, p1, p2) = free(|| (Text::default(), Text::default(), Text::default()));
    open_modal(a, move || {
        let (id, id2, kind) = (id.clone(), id.clone(), s.kind.clone());
        view! {
            <h2>{t("Changer cette clé", "Change this key")}</h2>
            <p>{t("Une nouvelle clé prend sa place, avec les mêmes droits. L'ancienne est refusée tout de suite, ici et sur chaque machine qui répond.", "A new key takes its place, with the same rights. The old one is refused at once, here and on every machine that answers.")}</p>
            {secret(a, kind.clone(), move || id2.clone(), public, p1, p2)}
            {footer(t("Changer", "Change"), move || { let (id, kind) = (id.clone(), kind.clone()); async move {
                let (key, more) = make(a, &id, &kind, &public.get_untracked(), (&p1.get_untracked(), &p2.get_untracked())).await?;
                change(a, move |l| for k in l.signers.iter_mut().filter(|k| k.id == id) { k.public_key.clone_from(&key) }, more).await
            } })}
        }
    });
}
