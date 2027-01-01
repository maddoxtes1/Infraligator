// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Réglages : clés, notifications, alertes, sessions, sauvegarde.
use crate::core::{App, app, text_of};
use crate::js;
use crate::text::{action_name, explain, t, word};
use crate::widgets::{Text, badge, button, check, erase, field, footer, head, open_modal, select, severity, source_badge, when};
use infra_proto::action::{ACTIONS, Level, can_raise};
use infra_proto::signers::Policy;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

pub fn page(section: &str) -> impl IntoView + use<> {
    let a = app();
    let list = [
        ("security", t("Sécurité", "Security")),
        ("notifications", "Notifications"),
        ("sites", t("Sites surveillés", "Watched sites")),
        ("backup", t("Sauvegarde", "Backup")),
    ];
    let on = list.iter().map(|s| s.0).find(|s| *s == section).unwrap_or("security");
    let body = match on {
        "notifications" => view! { {channels(a)}{calm(a)} }.into_any(),
        "sites" => view! { {crate::pages::probes(a)}{pace(a)} }.into_any(),
        "backup" => misc(a).into_any(),
        _ => view! { {crate::keys::card(a)}<div class="grid wide">{login(a)}{sessions(a)}</div> }.into_any(),
    };
    view! {
        {head(t("Réglages", "Settings"), ())}
        <div class="sections"><div class="menu" role="group" aria-label=t("Parties des réglages", "Settings sections")>{list.map(|(k, l)| view! { <a href=format!("/settings/{k}") class:on={k == on} aria-current=(k == on).then_some("page")>{l}</a> }).collect_view()}</div><div>{body}</div></div>
    }
}

/// Retire une chose des réglages, après avoir écrit son nom.
fn remove<F: Future<Output = crate::core::Res<()>> + 'static>(a: App, name: String, f: impl Fn() -> F + Clone + Send + Sync + 'static) {
    erase(
        a,
        format!("{} {name} ?", t("Retirer", "Remove")),
        name,
        || (),
        move || {
            let job = f();
            async move {
                job.await?;
                a.close();
                Ok(())
            }
        },
    );
}

// --- clés de signature -------------------------------------------------------

pub async fn register(a: App, signature: bool, name: &str) -> Result<Value, String> {
    let o = a.config("POST", "/api/passkeys/start", json!({"signature": signature})).await?;
    let mut c = a.passkey(js::passkey_create(&o.to_string())).await?;
    c["signature"] = json!(signature);
    c["name"] = json!(name);
    a.config("POST", "/api/passkeys/finish", c).await
}

/// Cases d'une politique, et de quoi la relire. Un niveau ne peut que monter :
/// l'agent refuse de toute façon de descendre sous le niveau d'origine.
fn rules_form(p: Policy) -> (impl Fn() -> AnyView + Copy + Send + Sync + 'static, impl Fn() -> Policy + Copy + Send + Sync + 'static) {
    let (cli, mon, restart) =
        (RwSignal::new(p.critical_requires_cli), RwSignal::new(!p.monitoring_without_signature), RwSignal::new(!p.container_restart_requires_signature));
    let key = |l: Level| text_of(&json!(l));
    let ssh = RwSignal::new(key(p.ssh_open_min_level.max(Level::Sensible)));
    let raised: Vec<(&'static str, Level, Text)> = ACTIONS
        .iter()
        .filter(|(n, l)| can_raise(n) && *l < Level::Critique)
        .map(|(n, l)| (*n, *l, RwSignal::new(p.min_levels.get(*n).map(|m| key(*m)).unwrap_or_default())))
        .collect();
    let raised = StoredValue::new(raised);
    let show = move || {
        view! {
            {check(t("Niveau critique seulement avec infra-sign (protège même si le dashboard est piraté)", "Critical level only with infra-sign (protects even if the dashboard is compromised)"), cli)}
            {check(t("Exiger une signature même pour la surveillance (le tableau ne se remplit plus seul)", "Require a signature even for monitoring (the overview no longer fills itself)"), mon)}
            {check(t("Redémarrer un conteneur sans signature (déconseillé)", "Restart containers without a signature (not recommended)"), restart)}
            {select(t("Ouvrir un terminal demande une clé de niveau", "Opening a terminal needs a key of level"), ssh, vec![("critique".into(), word("critique")), ("sensible".into(), word("sensible"))])}
            <details><summary>{t("Demander un niveau plus haut pour certaines actions", "Require a higher level for some actions")}</summary>
                {raised.get_value().into_iter().map(|(n, base, v)| {
                    let mut o = vec![(String::new(), format!("{} ({})", t("normal", "normal"), word(&text_of(&json!(base)))))];
                    o.extend([Level::Sensible, Level::Critique].into_iter().filter(|l| *l > base).map(|l| (text_of(&json!(l)), word(&text_of(&json!(l))))));
                    select(action_name(n), v, o)
                }).collect_view()}
            </details>
    }.into_any()
    };
    let level = |s: &str| match s {
        "critique" => Some(Level::Critique),
        "sensible" => Some(Level::Sensible),
        _ => None,
    };
    let read = move || Policy {
        critical_requires_cli: cli.get_untracked(),
        monitoring_without_signature: !mon.get_untracked(),
        container_restart_requires_signature: !restart.get_untracked(),
        ssh_open_min_level: level(&ssh.get_untracked()).unwrap_or(Level::Critique),
        min_levels: raised.with_value(|r| r.iter().filter_map(|(n, _, v)| Some(((*n).to_owned(), level(&v.get_untracked())?))).collect()),
    };
    (show, read)
}

pub fn common_rules(a: App) -> impl IntoView {
    let (show, read) = rules_form(a.signers().map(|s| s.policy).unwrap_or_default());
    view! {
        <details><summary>{t("Règles communes (dashboard et prochaines machines)", "Common rules (dashboard and future machines)")}</summary>
            {show()}
            {button(t("Signer ces règles", "Sign these rules"), "", move || crate::keys::change(a, move |s| s.policy = read(), json!({})))}
        </details>
    }
}

/// Règles d'une seule machine : elles vivent chez elle, le dashboard ne fait que
/// les proposer à la signature.
pub fn machine_policy(a: App, id: String) -> impl IntoView {
    let (show, read) = rules_form(a.policy(&id));
    view! {
        <div class="card"><h2>{t("Règles de signature de cette machine", "Signing rules of this machine")}</h2>
            <p class="muted small">{t("La liste des clés du dashboard est envoyée en même temps.", "The dashboard's key list is sent at the same time.")}</p>
            {show()}
            {button(t("Signer et appliquer", "Sign and apply"), "primary", move || crate::keys::push(a, id.clone(), read()))}
        </div>
    }
}

// --- notifications -------------------------------------------------------------

pub fn channels(a: App) -> impl IntoView {
    let v = RwSignal::new(Vec::<Value>::new());
    let push = RwSignal::new(Value::Null);
    let load = move || async move {
        v.set(a.get("/api/channels").await.unwrap_or_default().as_array().cloned().unwrap_or_default());
        push.set(a.get("/api/push").await.unwrap_or_default());
    };
    spawn_local(load());
    view! {
        <div class="card"><h2>"Notifications"</h2>
            {move || v.get().into_iter().map(|c| { let (i, j, n) = (c["id"].to_string(), c["id"].to_string(), text_of(&c["name"])); let copy = c.clone(); view! {
                <div class="row"><b>{text_of(&c["name"])}</b><span class="muted small">{text_of(&c["type"])}</span><span class="small">{t("à partir de", "from")}</span>{severity(c["min_severity"].as_i64().unwrap_or(0))}{(c["active"] == 0).then(|| badge("", t("En pause", "Paused")))}
                <span class="push row"><button type="button" class="link" on:click=move |_| edit_channel(a, &copy, load)>{t("Modifier", "Edit")}</button>{button(t("Tester", "Test"), "link", move || { let i = i.clone(); async move { a.config("POST", &format!("/api/channels/{i}/test"), json!({})).await?; a.say(t("Test envoyé", "Test sent")); Ok(()) } })}<button type="button" class="link" on:click=move |_| { let j = j.clone(); remove(a, n.clone(), move || { let j = j.clone(); async move { a.config("DELETE", &format!("/api/channels/{j}"), json!({})).await?; load().await; Ok(()) } }) }>{t("Retirer", "Remove")}</button></span></div>
                {c["last_error"].as_str().map(|e| view! { <p class="note bad small">{explain(e)}</p> })}
            } }).collect_view()}
            <p></p><button type="button" on:click=move |_| add_channel(a, load)>{t("Ajouter un canal", "Add a channel")}</button>
            <h3>{t("Appareils pour les notifications du navigateur", "Devices for browser notifications")}</h3>
            {move || push.with(|p| p["devices"].as_array().into_iter().flatten().map(|d| { let (i, n) = (d["id"].to_string(), text_of(&d["label"])); view! { <div class="row small">{text_of(&d["label"])}<span class="muted">{when(&d["created"])}</span><span class="push"><button type="button" class="link" on:click=move |_| { let i = i.clone(); remove(a, n.clone(), move || { let i = i.clone(); async move { a.config("DELETE", &format!("/api/push/{i}"), json!({})).await?; load().await; Ok(()) } }) }>{t("Retirer", "Remove")}</button></span></div> } }).collect_view())}
            {if js::push_state() == "unsupported" { view! { <p class="small muted">{t("Ce navigateur ne reçoit pas de notifications. Sur iPhone, ajoute d'abord le dashboard à l'écran d'accueil.", "This browser cannot receive notifications. On iPhone, first add the dashboard to the home screen.")}</p> }.into_any() } else { button(t("Recevoir sur cet appareil", "Receive on this device"), "", move || async move {
                let s = js::text(js::push_subscribe(&push.with_untracked(|p| text_of(&p["key"]))).await)?;
                let mut s: Value = serde_json::from_str(&s).unwrap_or_default();
                s["label"] = json!(js::device());
                a.config("POST", "/api/push/subscribe", s).await?;
                if !v.with_untracked(|v| v.iter().any(|c| c["type"] == "webpush")) {
                    a.config("POST", "/api/channels", json!({"type": "webpush", "name": t("Navigateur", "Browser"), "config": {}, "min_severity": 0})).await?;
                }
                load().await;
                Ok(())
            }).into_any() }}
        </div>
    }
}

fn severities() -> Vec<(String, String)> {
    vec![
        ("0".into(), "Info".into()),
        ("1".into(), t("Moyenne", "Medium").into()),
        ("2".into(), t("Haute", "High").into()),
        ("3".into(), t("Critique", "Critical").into()),
    ]
}

/// L'adresse et le secret ne se modifient pas : on retire et on ajoute.
fn edit_channel<F: Future<Output = ()> + 'static>(a: App, c: &Value, load: impl Fn() -> F + Copy + Send + Sync + 'static) {
    let (sev, on) = crate::widgets::free(|| (RwSignal::new(c["min_severity"].to_string()), RwSignal::new(c["active"] != 0)));
    let (id, name) = (c["id"].to_string(), text_of(&c["name"]));
    open_modal(a, move || {
        let id = id.clone();
        view! {
            <h2>{name.clone()}</h2>{select(t("À partir de quelle gravité", "From which severity"), sev, severities())}{check(t("Actif", "Active"), on)}
            {footer(t("Enregistrer", "Save"), move || { let id = id.clone(); async move {
                a.config("PATCH", &format!("/api/channels/{id}"), json!({"min_severity": sev.get_untracked().parse::<i64>().unwrap_or(0), "active": on.get_untracked()})).await?;
                load().await;
                a.close();
                Ok(())
            } })}
        }
    });
}

fn add_channel<F: Future<Output = ()> + 'static>(a: App, load: impl Fn() -> F + Copy + Send + Sync + 'static) {
    let of = |s: &str| crate::widgets::free(|| RwSignal::new(s.to_owned()));
    let (kind, sev, tls) = (of("discord"), of("1"), of("starttls"));
    let [name, secret, url, topic, host, port, from, to, user] = [(); 9].map(|()| of(""));
    port.set("587".into());
    open_modal(a, move || {
        view! {
            <h2>{t("Nouveau canal", "New channel")}</h2>
            {select("Type", kind, vec![("discord".into(), "Discord".into()), ("ntfy".into(), "ntfy".into()), ("email".into(), t("Courriel", "Email").into())])}
            {field(t("Nom", "Name"), name, "text", "")}
            {move || match kind.get().as_str() {
                "ntfy" => view! { {field(t("Adresse du serveur", "Server address"), url, "url", "https://ntfy.example.com")}{field(t("Sujet", "Topic"), topic, "text", "")}{field(t("Jeton (option)", "Token (optional)"), secret, "password", "")} }.into_any(),
                "email" => view! { {field(t("Serveur SMTP", "SMTP server"), host, "text", "")}{field("Port", port, "number", "")}{select(t("Sécurité", "Security"), tls, vec![("starttls".into(), "STARTTLS".into()), ("tls".into(), "TLS".into()), ("none".into(), t("Aucune (réseau local, sans mot de passe)", "None (local network, no password)").into())])}{field(t("De", "From"), from, "email", "")}{field(t("À", "To"), to, "email", "")}{field(t("Utilisateur (option)", "User (optional)"), user, "text", "")}{field(t("Mot de passe (option)", "Password (optional)"), secret, "password", "")} }.into_any(),
                _ => field(t("Adresse du webhook (gardée secrète)", "Webhook address (kept secret)"), secret, "password", "").into_any(),
            }}
            {select(t("À partir de quelle gravité", "From which severity"), sev, severities())}
            {footer(t("Ajouter", "Add"), move || async move {
                let g = |s: Text| s.get_untracked();
                a.config("POST", "/api/channels", json!({"type": g(kind), "name": g(name), "min_severity": g(sev).parse::<i64>().unwrap_or(0), "config": {"secret": g(secret), "url": g(url), "topic": g(topic), "host": g(host), "port": g(port).parse::<i64>().unwrap_or(0), "from": g(from), "to": g(to), "user": g(user), "security": g(tls)}})).await?;
                load().await;
                a.close();
                Ok(())
            })}
        }
    });
}

// --- alertes, langue ----------------------------------------------------------------

/// Quand prévenir : le résumé du jour, et les heures sans bruit.
fn calm(a: App) -> impl IntoView {
    let s = a.session.with_untracked(|s| s["settings"].clone());
    let hour = RwSignal::new(s["daily_hour"].as_i64().unwrap_or(7).to_string());
    let clock = |v: &Value| v.as_i64().map(|m| format!("{:02}:{:02}", m / 60, m % 60)).unwrap_or_default();
    let (from, to) = (RwSignal::new(clock(&s["quiet"]["from"])), RwSignal::new(clock(&s["quiet"]["to"])));
    let min = |s: Text| {
        s.with_untracked(|s| {
            let (h, m) = s.split_once(':')?;
            Some(h.parse::<i64>().ok()? * 60 + m.parse::<i64>().ok()?)
        })
    };
    let hours = (0..24).map(|h| (h.to_string(), format!("{h:02}:00"))).collect();
    view! {
        <div class="card"><h2>{t("Quand me prévenir", "When to notify me")}</h2>
            {select(t("Résumé de la journée à", "Daily summary at"), hour, hours)}
            {field(t("Heures calmes, début (option)", "Quiet hours, start (optional)"), from, "time", "")}{field(t("Heures calmes, fin", "Quiet hours, end"), to, "time", "")}
            <p class="small muted">{t("Les alertes critiques passent toujours. Les seuils se règlent dans la config de chaque machine.", "Critical alerts always go through. Thresholds are set in each machine's settings.")}</p>
            {button(t("Enregistrer", "Save"), "primary", move || async move {
                let q = min(from).zip(min(to)).map(|(a, b)| json!({"from": a, "to": b}));
                a.config("PUT", "/api/settings", json!({"daily_hour": hour.get_untracked().parse::<i64>().unwrap_or(7), "quiet": q})).await?;
                a.say(t("Enregistré", "Saved"));
                Ok(())
            })}
        </div>
    }
}

/// À quelle vitesse les machines et les sites sont relus.
fn pace(a: App) -> impl IntoView {
    let s = a.session.with_untracked(|s| s["settings"]["intervals"].clone());
    let every: StoredValue<Vec<(&'static str, &'static str, Text)>> = StoredValue::new(
        [
            ("agent", t("Machines", "Machines")),
            ("unraid", "Unraid"),
            ("proxmox", "Proxmox"),
            ("opnsense", "OPNsense"),
            ("truenas", "TrueNAS"),
            ("probe", t("Sites", "Sites")),
        ]
        .map(|(k, l)| (k, l, RwSignal::new(text_of(&s[k]))))
        .into(),
    );
    view! {
        <details class="card"><summary>{t("Secondes entre deux relevés (15 à 600)", "Seconds between two readings (15 to 600)")}</summary>
            {every.get_value().into_iter().map(|(_, l, v)| field(l, v, "number", "")).collect_view()}
            {button(t("Enregistrer", "Save"), "primary", move || async move {
                let l: serde_json::Map<String, Value> = every.get_value().iter().map(|(k, _, v)| ((*k).to_owned(), json!(v.get_untracked().parse::<i64>().unwrap_or(0)))).collect();
                a.config("PUT", "/api/settings", json!({"intervals": l})).await?;
                a.say(t("Enregistré", "Saved"));
                Ok(())
            })}
        </details>
    }
}

// --- connexion ------------------------------------------------------------------------

fn login(a: App) -> impl IntoView {
    let (cur, new, name) = (Text::default(), Text::default(), Text::default());
    let (phrase, phrase2) = (Text::default(), Text::default());
    if a.by_code() {
        let mine = a.phrase_keys();
        let which = RwSignal::new(mine.first().map(|k| k.0.clone()).unwrap_or_default());
        return view! {
            <div class="card"><h2>{t("Connexion", "Login")}</h2>
                <p class="muted small">{t("Mot de passe et code à 6 chiffres. Téléphone perdu ? Lance « infra-dash admin reset-login » sur le serveur. Mot de passe oublié ? « infra-dash admin reset-password ».", "Password and 6-digit code. Lost your phone? Run \"infra-dash admin reset-login\" on the server. Forgot your password? \"infra-dash admin reset-password\".")}</p>
                <h3>{t("Changer le mot de passe", "Change the password")}</h3>
                {field(t("Mot de passe actuel", "Current password"), cur, "password", "")}
                {field(t("Code à 6 chiffres", "6-digit code"), name, "otp", "")}
                {field(t("Nouveau mot de passe", "New password"), new, "password", "")}
                {button(t("Changer et fermer toutes les sessions", "Change and close all sessions"), "", move || async move { a.change_password(&cur.get_untracked(), &name.get_untracked(), &new.get_untracked()).await?; let _ = window().location().reload(); Ok(()) })}
            <h3>{t("Changer la phrase secrète", "Change the passphrase")}</h3>
                {(mine.len() > 1).then(|| select(t("De quelle clé", "Of which key"), which, mine))}
                {field(t("Phrase actuelle", "Current passphrase"), phrase, "password", "")}
                {field(t("Nouvelle phrase", "New passphrase"), phrase2, "password", "")}
                {button(t("Changer la phrase", "Change the passphrase"), "", move || async move {
                    a.change_phrase(&which.get_untracked(), &phrase.get_untracked(), &phrase2.get_untracked()).await?;
                    phrase.set(String::new());
                    phrase2.set(String::new());
                    a.say(t("Phrase secrète changée.", "Passphrase changed."));
                    Ok(())
                })}
            </div>
        }.into_any();
    }
    view! {
        <div class="card"><h2>{t("Connexion", "Login")}</h2>
            <h3>{t("Passkeys de connexion", "Login passkeys")}</h3>
            {move || a.session.with(|s| s["passkeys"].as_array().into_iter().flatten().map(|p| { let (i, n) = (p["id"].to_string(), text_of(&p["label"])); view! { <div class="row">{text_of(&p["label"])}<span class="muted small">{when(&p["created"])}</span><span class="push"><button type="button" class="link" on:click=move |_| { let i = i.clone(); remove(a, n.clone(), move || { let i = i.clone(); async move { a.config("DELETE", &format!("/api/passkeys/{i}"), json!({})).await?; a.load_session().await } }) }>{t("Retirer", "Remove")}</button></span></div> } }).collect_view())}
            {field(t("Nom de la nouvelle passkey", "Name of the new passkey"), name, "text", "")}
            {button(t("Ajouter une passkey de connexion", "Add a login passkey"), "", move || async move { register(a, false, &name.get_untracked()).await?; name.set(String::new()); a.load_session().await })}
            <h3>{t("Mot de passe", "Password")}</h3>
            {field(t("Mot de passe actuel", "Current password"), cur, "password", "")}{field(t("Nouveau mot de passe", "New password"), new, "password", "")}
            {button(t("Changer et fermer toutes les sessions", "Change and close all sessions"), "", move || async move { a.post("/api/password", json!({"current": cur.get_untracked(), "new": new.get_untracked()})).await?; let _ = window().location().reload(); Ok(()) })}
        </div>
    }.into_any()
}

fn sessions(a: App) -> impl IntoView {
    let v = RwSignal::new(Vec::<Value>::new());
    let load = move || async move { v.set(a.get("/api/sessions").await.unwrap_or_default().as_array().cloned().unwrap_or_default()) };
    spawn_local(load());
    view! {
        <div class="card"><h2>"Sessions"</h2>
            {move || v.get().into_iter().map(|s| { let i = s["id"].to_string(); let cur = s["current"] == 1; view! { <div class="row"><span class="mono">{text_of(&s["ip"])}</span><span class="muted small">{when(&s["created"])}</span>{cur.then(|| badge("good", t("celle-ci", "this one")))}<span class="push">{(!cur).then(|| button(t("Fermer", "Close"), "link", move || { let i = i.clone(); async move { a.delete(&format!("/api/sessions/{i}")).await?; load().await; Ok(()) } }))}</span></div><div class="muted small" title=text_of(&s["agent"])>{crate::keys::device(&text_of(&s["agent"]))}</div> } }).collect_view()}
            <p></p>{button(t("Fermer toutes les sessions", "Close all sessions"), "danger", move || async move { a.delete("/api/sessions/all").await?; let _ = window().location().reload(); Ok(()) })}
        </div>
    }
}

// --- premiers pas -----------------------------------------------------------------------

/// Après l'installation : quatre choses à régler, chacune peut attendre.
pub fn welcome() -> impl IntoView {
    let a = app();
    let count = move |k: &'static str| a.view.with(|v| v[k].as_array().map_or(0, Vec::len));
    let keys =
        move || a.session.with(|s| s["signers"].as_array().into_iter().flatten().filter(|k| k["max_level"] == "critique" && k["rights"].is_null()).count());
    let state = |done: bool| if done { badge("good", t("Fait", "Done")) } else { badge("", t("À faire", "To do")) };
    view! {
        {head(t("Premiers pas", "First steps"), view! { <a class="btn" href="/">{t("Aller au tableau de bord", "Go to the dashboard")}</a> })}
        <p class="muted">{t("Quatre choses à régler, dans l'ordre que tu veux. Tout peut attendre, et tout se retrouve dans les réglages.", "Four things to set up, in any order. Everything can wait, and is also in the settings.")}</p>
        <div class="grid wide">
            <div class="card"><div class="row between"><h2>{t("Une deuxième clé de signature", "A second signing key")}</h2>{move || state(keys() > 1)}</div>
                <p>{if a.by_code() { t("Si tu oublies ta phrase secrète, il faudra passer sur la console de chaque machine. Une clé infra-sign gardée sur ton PC évite ça.", "If you forget your passphrase, you will have to visit each machine's console. An infra-sign key kept on your PC avoids that.") } else { t("Si tu perds la seule clé qui signe, il faudra passer sur la console de chaque machine. Une clé sur le téléphone et une sur le PC suffisent.", "If you lose the only signing key, you will have to visit each machine's console. One key on the phone and one on the PC is enough.") }}</p>
                <div class="row"><button type="button" on:click=move |_| crate::keys::add(a, false)>{t("Ajouter une clé", "Add a key")}</button><button type="button" on:click=move |_| crate::keys::add(a, true)>{t("Ajouter une clé infra-sign", "Add an infra-sign key")}</button></div></div>
            {channels(a)}
            <div class="card"><div class="row between"><h2>{t("Proxmox, OPNsense et TrueNAS", "Proxmox, OPNsense and TrueNAS")}</h2>{move || state(count("integrations") > 0)}</div>
                <p>{t("Lus par leur API avec une clé en lecture seule. Ajoute autant d'instances que tu veux.", "Read through their API with a read-only key. Add as many instances as you like.")}</p>
                {move || a.view.with(|v| v["integrations"].as_array().into_iter().flatten().map(|i| view! { <div class="row small">{source_badge(&i["live"])}{text_of(&i["name"])}</div> }).collect_view())}
                <button type="button" on:click=move |_| crate::pages::edit_instance(a, None, "proxmox")>{t("Relier un Proxmox", "Connect a Proxmox")}</button>" "<button type="button" on:click=move |_| crate::pages::edit_instance(a, None, "opnsense")>{t("Relier OPNsense", "Connect OPNsense")}</button>" "<button type="button" on:click=move |_| crate::pages::edit_instance(a, None, "truenas")>{t("Relier TrueNAS", "Connect TrueNAS")}</button></div>
            <div class="card"><div class="row between"><h2>{t("Une première machine", "A first machine")}</h2>{move || state(count("machines") > 0)}</div>
                <p>{t("Installe infra-agent sur une machine Debian ou Unraid, puis ajoute-la ici.", "Install infra-agent on a Debian or Unraid machine, then add it here.")}</p>
                <button type="button" on:click=move |_| crate::add::machine(a, "new", None)>{t("Ajouter une machine", "Add a machine")}</button></div>
        </div>
    }
}

fn misc(a: App) -> impl IntoView {
    let name = Text::default();
    view! {
        <div class="card"><h2>{t("Sauvegarde", "Backup")}</h2><p class="small">{t("Une copie chiffrée est écrite chaque nuit, les 14 dernières sont gardées. Elle s'ouvre avec la clé de récupération.", "An encrypted copy is written every night; the last 14 are kept. It opens with the recovery key.")}</p>
            {move || a.view.with(|v| { let b = &v["backup"]; b["at"].is_number().then(|| view! { <div class="row small"><span>{t("Dernière sauvegarde : ", "Last backup: ")}{when(&b["at"])}</span>
                {if b["to"].is_null() { badge("warning", t("Une seule copie, sur ce serveur", "A single copy, on this server")).into_any() }
                 else if b["copy"].is_null() { badge("good", t("Deuxième copie faite", "Second copy done")).into_any() }
                 else { view! { {badge("critical", t("Deuxième copie en échec", "Second copy failed"))}<span class="muted">{text_of(&b["copy"])}</span> }.into_any() }}</div> }) })}
            <p class="small muted">{t("Deuxième copie : monte un partage de ton NAS sur ce serveur et donne son dossier dans INFRA_DASH_BACKUP_COPY.", "Second copy: mount a share of your NAS on this server and set its folder in INFRA_DASH_BACKUP_COPY.")}</p>
            {button(t("Sauvegarder maintenant", "Back up now"), "", move || async move { let r = a.config("POST", "/api/backup", json!({})).await?; a.say(text_of(&r["path"])); Ok(()) })}
            <p><a href="/welcome">{t("Revoir les premiers pas", "Show the first steps again")}</a></p>
            <h3>{t("Haute disponibilité (CARP)", "High availability (CARP)")}</h3><p class="small muted">{t("Pour deux OPNsense qui se relaient : mets-les dans le même groupe, l'alerte porte alors sur l'absence de maître. Les catégories de machines se créent dans la page Machines.", "For two OPNsense that take over from each other: put them in the same group, and the alert is then about having no master. Machine categories are created on the Machines page.")}</p>
            {move || a.view.with(|v| v["groups"].as_array().into_iter().flatten().filter(|g| g["type"] == "ha").map(|g| { let (i, n) = (g["id"].to_string(), text_of(&g["name"])); view! { <div class="row">{text_of(&g["name"])}<span class="push"><button type="button" class="link" on:click=move |_| { let i = i.clone(); remove(a, n.clone(), move || { let i = i.clone(); async move { a.config("DELETE", &format!("/api/groups/{i}"), json!({})).await.map(|_| ()) } }) }>{t("Retirer", "Remove")}</button></span></div> } }).collect_view())}
            {field(t("Nouveau groupe", "New group"), name, "text", "")}
            {button(t("Créer", "Create"), "", move || async move { a.config("POST", "/api/groups", json!({"name": name.get_untracked(), "type": "ha"})).await?; name.set(String::new()); Ok(()) })}
        </div>
    }
}
