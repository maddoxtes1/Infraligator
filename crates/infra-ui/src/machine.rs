// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le panneau d'une machine, sa Config, son journal et ses disques.
use crate::core::{App, text_of};
use crate::js;
use crate::list::{List, Power, drawer_head};
use crate::pages::audit_table;
use crate::text::{explain, span, t, word};
use crate::widgets::{Text, act, area, badge, button, check, field, follow, footer, free, groups, meter, open_modal, panel, select, trends, used, when};
use infra_proto::envelope::Envelope;
use leptos::prelude::*;
use serde_json::{Value, json};
use std::collections::HashSet;

/// Panneau d'une machine : ses chiffres, puis un bouton par fenêtre.
pub fn drawer(a: App, l: List, id: String, go: Power, given: AnyView, gone: AnyView) -> AnyView {
    let key = StoredValue::new(id);
    let m = Memo::new(move |_| a.machine(&key.get_value()).unwrap_or_default());
    let v = m.get_untracked();
    let id = move || key.get_value();
    let name = text_of(&v["name"]);
    let (n1, n2) = (name.clone(), name.clone());
    if v["state"] != "active" {
        return view! { {drawer_head(l, &id(), go, ().into_any(), gone)}
            <p class="note">{t("Cette machine n'est pas enrôlée. Ajoute-la de nouveau avec le même identifiant, ou retire-la.", "This machine is not enrolled. Add it again with the same identifier, or remove it.")}</p> }
        .into_any();
    }
    let power = Memo::new(move |_| m.with(|m| text_of(&m["power"])));
    let off = Memo::new(move |_| power.with(|p| p == "off"));
    let unraid_on = v["mode"] == "unraid";
    let host_on = v["mode"] == "proxmox";
    let on = Memo::new(move |_| power.with(|p| p == "on"));
    let first =
        (move || (on.get() && !host_on).then(|| view! { <button type="button" on:click=move |_| crate::term::open(a, id())>"Terminal"</button> })).into_any();
    let more = view! {
        <button type="button" on:click=move |_| settings(a, id())>"Config"</button>
        {move || (!off.get()).then(|| { let (n1, n2) = (n1.clone(), n2.clone()); view! {
            {move || m.with(|m| crate::docker::off(m).is_none()).then(|| view! { <a class="btn" href=format!("/docker/{}", id())>{t("Voir ses dockers", "See its containers")}</a> })}
            <button type="button" on:click=move |_| log(a, id(), n2.clone())>{t("Journal", "Log")}</button>
            {unraid_on.then(|| { let n3 = n1.clone(); view! { <button type="button" on:click=move |_| crate::home::pin(a, format!("agent:{}", id()), n3.clone())>{t("Mettre sur l'accueil", "Put on home page")}</button> } })}
        } })}
        {gone}
    }
    .into_any();
    // Ce qui ne bouge pas à chaque relevé : un détail déplié le reste.
    let calm = Memo::new(move |_| m.with(calm_of));
    view! {
        {drawer_head(l, &id(), go, first, more)}
        {move || m.with(|m| (m["power"] == "mute").then(|| m["live"]["error"].as_str().map(|e| view! { <p class="note bad">{explain(e)}{m["live"]["last_ok"].as_i64().filter(|t| *t > 0).map(|x| format!(" · {} {}", t("dernières données :", "last data:"), when(&json!(x))))}</p> })))}
        {move || power.with(|p| ["off", "starting", "stopping", "restarting"].contains(&p.as_str()).then(|| view! { <p class="note">{match p.as_str() {
            "off" => t("Machine arrêtée. Ses chiffres et ses dockers reviendront quand elle sera démarrée.", "Machine off. Its numbers and containers come back once it is started."),
            "starting" => t("Démarrage… Elle répond d'habitude en moins de deux minutes.", "Starting… It usually answers within two minutes."),
            "stopping" => t("Arrêt…", "Stopping…"),
            _ => t("Redémarrage…", "Restarting…"),
        }}</p> }))}
        <section class:off=move || power.with(|p| p != "on")>{move || m.with(|m| {
            let s = &m["live"]["data"]["system"];
            let mem = json!(s["mem_total"].as_f64().zip(s["mem_available"].as_f64()).map(|(t, a)| t - a));
            view! {
                {s["cpu_permille"].as_f64().map(|c| meter(t("Processeur", "CPU"), c / 10.0, format!("{:.0} % · {} {}", c / 10.0, s["cpus"], t("cœurs", "cores")), false))}
                {used(t("Mémoire", "Memory"), &mem, &s["mem_total"], 101.0)}
                {s["disks"].as_array().into_iter().flatten().map(|k| used(text_of(&k["mount"]), &k["used"], &k["size"], infra_proto::state::limit(&m["thresholds"], "*disk", &text_of(&k["mount"]), &Value::Null))).collect_view()}
                <p class="small muted">{s["uptime"].as_i64().map(|u| format!("{} {}", t("En marche depuis", "Up for"), span(u)))}{s["load"].as_array().map(|l| format!(" · {} {}", t("charge", "load"), l.iter().map(text_of).collect::<Vec<_>>().join(" ")))}</p>
            }
        })}</section>
        {trends(charts(&id(), &v))}
        {move || power.with(|p| p == "on" || p == "mute").then(|| calm.with(|c| calm_view(a, id(), c)))}
        <section>{given}</section>
    }
    .into_any()
}

fn calm_of(m: &Value) -> Value {
    let d = &m["live"]["data"];
    json!({"apt": d["system"]["apt"], "reboot": d["system"]["reboot_required"], "os": d["system"]["os"], "kernel": d["system"]["kernel"], "health": {"clock": d["health"]["clock_ok"], "rw": d["health"]["actions_enabled"], "version": d["health"]["version"], "cert": d["health"]["cert_not_after"], "open": d["health"]["open_stacks"]}, "mounts": d["mounts"]["mounts"], "reach": d["mounts"]["reach"], "docker": d["stacks"]["docker_error"], "dead": crate::docker::off(m), "bare": crate::docker::absent(m), "address": m["address"], "port": m["port"], "mode": m["mode"]})
}

/// L'agent d'un Proxmox, dans le panneau de ce Proxmox : ce que la clé ne donne pas.
pub fn inside(a: App, l: List, id: String) -> AnyView {
    let key = StoredValue::new(id);
    let m = Memo::new(move |_| a.machine(&key.get_value()).unwrap_or_default());
    let calm = Memo::new(move |_| m.with(calm_of));
    let name = m.with_untracked(|m| text_of(&m["name"]));
    let mute = Memo::new(move |_| m.with(|m| m["power"] == "mute"));
    view! {
        <section class="its-agent"><h3>{t("Son agent", "Its agent")}</h3><p class="small muted">{name.clone()}{t(" · lecture seule : ni action ni terminal", " · read-only: no action, no terminal")}</p>
            {move || mute.get().then(|| m.with(|m| m["live"]["error"].as_str().map(|e| view! { <p class="note bad">{explain(e)}{m["live"]["last_ok"].as_i64().filter(|t| *t > 0).map(|x| format!(" · {} {}", t("dernières données :", "last data:"), when(&json!(x))))}</p> })))}
            <div class:off=mute>{move || m.with(|m| m["live"]["data"]["system"]["disks"].as_array().into_iter().flatten().map(|k| {
                let at = text_of(&k["mount"]);
                used(if at == "/" { t("Disque du système", "System disk").to_owned() } else { at.clone() }, &k["used"], &k["size"], infra_proto::state::limit(&m["thresholds"], "*disk", &at, &Value::Null))
            }).collect_view())}</div>
            <div class="row"><button type="button" on:click=move |_| log(a, key.get_value(), name.clone())>{t("Journal de l'agent", "Agent log")}</button>
                <button type="button" on:click=move |_| settings(a, key.get_value())>{t("Config de l'agent", "Agent settings")}</button>
                <button type="button" class="danger" on:click=move |_| crate::pages::erase_many(a, l, vec![key.get_value()])>{t("Retirer l'agent", "Remove the agent")}</button></div></section>
        {move || calm.with(|c| calm_view(a, key.get_value(), c))}
    }
    .into_any()
}

/// Ses courbes que la clé de Proxmox n'a pas déjà.
pub fn extra(m: &Value) -> Vec<(String, String, &'static str)> {
    charts(&text_of(&m["id"]), m).into_iter().filter(|c| c.1.contains(":disk:")).collect()
}

/// Mises à jour, entretien et identité d'une machine.
fn calm_view(a: App, id: String, c: &Value) -> impl IntoView + use<> {
    let h = &c["health"];
    let rw = h["rw"] == true;
    let apt = &c["apt"];
    let open = h["open"].as_array().filter(|l| !l.is_empty()).map(|l| {
        let l = l.iter().map(text_of).collect::<Vec<_>>().join(" ");
        format!("chgrp infra-agent {l}\nchmod 750 {l}")
    });
    let mounts = c["mounts"].as_array().cloned().unwrap_or_default();
    let (i1, i2) = (id.clone(), id);
    let line = |n: &'static str, v: String| (!v.is_empty()).then(|| view! { <div class="recap-line"><span class="muted">{n}</span><span>{v}</span></div> });
    let old = a.view.with_untracked(|v| v["version"].is_string() && h["version"].is_string() && v["version"] != h["version"]);
    view! {
        <section><h3>{t("Mises à jour et entretien", "Updates and maintenance")}</h3>
            <div class="row">{(c["reboot"] == true).then(|| badge("warning", t("Redémarrage requis", "Reboot required")))}
                {(h["clock"] == false).then(|| badge("critical", t("Horloge non synchronisée : actions refusées", "Clock not synchronised: actions refused")))}
                {(h["rw"] == false).then(|| badge("", t("Lecture seule (réglé sur la machine)", "Read-only (set on the machine)")))}
                {c["dead"].as_str().filter(|_| c["bare"] != true).map(|w| badge("", w.to_owned()))}
                {old.then(|| view! { <a href="/versions">{badge("warning", t("Agent d'une autre version", "Agent of another version"))}</a> })}</div>
            {open.map(|cmd| view! { <div class="note"><p>{t("Le compte du terminal peut entrer dans des dossiers de stacks, où des applis gardent souvent des mots de passe. Pour les fermer, en root sur la machine :", "The terminal account can enter stack folders, where apps often keep passwords. To close them, as root on the machine:")}</p><pre>{cmd}</pre><p class="small">{t("Tes dockers ne sont pas gênés.", "Your containers are not affected.")}</p></div> })}
            {c["docker"].as_str().map(|e| view! { <p class="note">{t("Docker ne répond pas : ", "Docker is not responding: ")}{e.to_owned()}</p> })}
            {(!apt.is_null()).then(|| view! {
                <p>{format!("{} {}", apt["count"], t("paquets à mettre à jour", "package updates"))}" "<span class="muted small">{when(&apt["checked"])}</span></p>
                {apt["packages"].as_array().filter(|l| !l.is_empty()).map(|l| view! { <details><summary>{t("Liste", "List")}</summary><div class="scroll"><table><tbody>{l.iter().map(|p| view! { <tr><td><code>{text_of(&p["name"])}</code></td><td class="small">{text_of(&p["old"])}" → "{text_of(&p["new"])}</td><td>{(p["security"] == true).then(|| badge("serious", t("sécurité", "security")))}</td></tr> }).collect_view()}</tbody></table></div></details> })}
            })}
            <div class="row">{(rw && c["mode"] == "debian").then(|| view! { <button type="button" on:click=move |_| act(a, i1.clone(), "apt.upgrade", i1.clone(), json!({}))>{t("Mettre à jour le système", "Upgrade the system")}</button> })}
                {(rw && c["dead"].is_null()).then(|| view! { <button type="button" on:click=move |_| prune(a, i2.clone())>{t("Supprimer les vieilles images", "Remove old images")}</button> })}</div>
            {(!mounts.is_empty()).then(|| view! { <h3>{t("Montages surveillés", "Watched mounts")}</h3>{mounts.iter().map(|x| view! { <div class="row">{if x["state"] == "ok" { badge("good", "OK") } else { badge("critical", text_of(&x["state"])) }}<code>{text_of(&x["path"])}</code></div> }).collect_view()} })}
            {c["reach"].as_array().filter(|l| !l.is_empty()).map(|l| view! { <h3>{t("Pare-feu vu d'ici", "Firewall seen from here")}</h3>{l.iter().map(|x| view! { <div class="row">{match (x["open"] == true, x["got"] == true) {
                (true, true) => badge("good", t("passe", "open")),
                (false, false) => badge("good", t("bloqué", "blocked")),
                (false, true) => badge("critical", t("passe, devrait être bloqué", "open, should be blocked")),
                (true, false) => badge("warning", t("bloqué, devrait passer", "blocked, should be open")),
            }}<code>{text_of(&x["to"])}</code><span class="small muted">{text_of(&x["name"])}</span></div> }).collect_view()} })}
        </section>
        <section>{line(t("Adresse", "Address"), format!("{}:{}", text_of(&c["address"]), c["port"]))}{line(t("Système", "System"), format!("{} · {}", text_of(&c["os"]), text_of(&c["kernel"])))}{line("Agent", a.release(&text_of(&h["version"])))}{line(t("Certificat", "Certificate"), h["cert"].as_i64().map(|c| format!("{} {}", t("valable jusqu'au", "valid until"), when(&json!(c)))).unwrap_or_default())}</section>
    }
}

/// « ADRESSE:PORT bloqué|ouvert description », une par ligne. Erreur : la ligne.
fn rules(x: &str) -> Result<Vec<Value>, String> {
    let one = |l: &str| {
        let mut p = l.trim().splitn(3, char::is_whitespace);
        let to: std::net::SocketAddr = p.next()?.parse().ok()?;
        let open = match p.next()? {
            "ouvert" | "open" => true,
            "bloque" | "bloqué" | "ferme" | "fermé" | "blocked" => false,
            _ => return None,
        };
        Some(json!({"to": to, "open": open, "name": p.next().unwrap_or("").trim()}))
    };
    x.lines().filter(|l| !l.trim().is_empty()).map(|l| one(l).ok_or_else(|| l.to_owned())).collect()
}

fn prune(a: App, id: String) {
    let days = crate::widgets::free(|| RwSignal::new("30".to_owned()));
    open_modal(a, move || {
        let id = id.clone();
        view! {
            <h2>{t("Supprimer les vieilles images", "Remove old images")}</h2><p>{t("Seules les images inutilisées sont supprimées. Les images construites localement gardent leurs dernières versions.", "Only unused images are removed. Locally built images keep their latest versions.")}</p>
            {field(t("Plus vieilles que (jours)", "Older than (days)"), days, "number", "30")}
            {footer(t("Signer", "Sign"), move || { let id = id.clone(); async move { let r = a.send(&id, "image.prune", "images", json!({"days": days.get_untracked().parse::<i64>().unwrap_or(0)})).await?; follow(a, id, "image.prune", "images".into(), r); Ok(()) } })}
        }
    });
}

/// Au-delà, le navigateur n'arrive pas à calculer l'empreinte.
pub const MAX_FILE: f64 = 2e9;

/// Empreinte calculée ici, signée, puis revérifiée par l'agent.
async fn post_file(a: App, id: &str, input: &str, action: &'static str, target: &str, extra: Value) -> Result<Value, String> {
    if js::file_name(input).is_empty() {
        return Err(t("Choisis un fichier.", "Choose a file.").into());
    }
    if js::file_size(input) > MAX_FILE {
        return Err(t("Ce fichier dépasse 2 Go.", "This file is over 2 GB.").into());
    }
    let mut p = extra;
    if !p["sha256"].is_string() {
        p["sha256"] = json!(js::text(js::file_sha(input).await)?);
    }
    let env = a.sign(id, action, target, p, &a.fresh_policy(id).await).await?;
    send_blob(a, id, input, &env).await
}

/// Le fichier, accompagné de son action signée.
pub async fn send_blob(a: App, id: &str, input: &str, env: &Envelope) -> Result<Value, String> {
    let h = json!({"x-csrf": a.session.with_untracked(|s| text_of(&s["csrf"])), "x-activity": "1", "x-infra-auth": js::encode(&json!(env).to_string())});
    crate::core::reply(&js::text(js::file_send(input, &format!("/api/machines/{id}/blob"), &h.to_string()).await)?)
}

async fn send_file(a: App, id: String, input: &str, action: &'static str, target: &str, extra: Value) -> Result<(), String> {
    let r = post_file(a, &id, input, action, target, extra).await?;
    follow(a, id, action, target.to_owned(), r);
    Ok(())
}

pub fn charts(id: &str, m: &Value) -> Vec<(String, String, &'static str)> {
    let mut l = vec![
        (t("Processeur", "CPU").to_owned(), format!("agent:{id}:cpu"), "%"),
        (t("Mémoire", "Memory").to_owned(), format!("agent:{id}:mem"), "%"),
        (t("Réseau", "Network").to_owned(), format!("agent:{id}:net"), "B"),
    ];
    for d in m["live"]["data"]["system"]["disks"].as_array().into_iter().flatten().map(|d| text_of(&d["mount"])) {
        l.push((format!("{} {d}", t("Disque", "Disk")), format!("agent:{id}:disk:{d}"), "%"));
    }
    l
}

/// Journal tenu par la machine, lu dès l'ouverture de sa fenêtre.
fn log(a: App, id: String, name: String) {
    a.run(async move {
        let since = a.machine(&id).and_then(|m| m["live"]["data"]["health"]["audit"]["seq"].as_i64()).unwrap_or(0) - 500;
        let l = a.read(&id, &format!("/v1/audit?since={}", since.max(0))).await?["entries"].as_array().cloned().unwrap_or_default();
        let mine = a.get("/api/audit?limit=1000").await?;
        let sent: HashSet<String> = mine["entries"].as_array().into_iter().flatten().filter_map(|e| e["nonce"].as_str().map(str::to_owned)).collect();
        panel(a, format!("{} {name}", t("Journal de", "Log of")), move || {
            view! {
                <p class="muted small">{t("Tenu par la machine elle-même. Une action exécutée que ce dashboard n'a pas envoyée est signalée.", "Kept by the machine itself. An action this dashboard did not send is flagged.")}</p>
                {audit_table(l.iter().rev(), |e| (e["result"] == "accepted" && e["nonce"].as_str().is_some_and(|n| !sent.contains(n))).then(|| t("absente du journal du dashboard", "missing from the dashboard log")))}<p></p>
            }
        });
        Ok(())
    });
}

// --- réglages -------------------------------------------------------------------------

fn lines(v: &Value) -> String {
    v.as_array().into_iter().flatten().map(text_of).collect::<Vec<_>>().join("\n")
}

fn list(s: Text) -> Value {
    s.with_untracked(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().into())
}

/// Config d'une machine, dans une fenêtre.
pub fn settings(a: App, id: String) {
    let key = format!("machine/{id}");
    if crate::win::front(a, &key, None) {
        return;
    }
    // Au premier chargement de la page, la liste n'est pas encore arrivée.
    leptos::task::spawn_local(async move {
        for _ in 0..50 {
            if a.view.with_untracked(Value::is_object) {
                break;
            }
            crate::widgets::sleep(100).await;
        }
        let Some(m) = a.machine(&id) else { return a.failed("unknown_machine") };
        let title = format!("{} {}", t("Config de", "Settings of"), text_of(&m["name"]));
        let (at, m) = free(|| (StoredValue::new(id), Memo::new(move |_| m.clone())));
        crate::win::open(a, key, move || title.clone(), move || at.get_value(), false, move |_| settings_view(a, at, m));
    });
}

fn settings_view(a: App, key: StoredValue<String>, m: Memo<Value>) -> impl IntoView {
    // Lu une seule fois : une mise à jour en direct n'efface pas la saisie.
    let v = m.get_untracked();
    let c = v["live"]["data"]["health"]["config"].clone();
    let s = |x: String| RwSignal::new(x);
    let (name, port) = (s(text_of(&v["name"])), s(v["ssh_port"].to_string()));
    let limits = crate::limits::machine(&v);
    let guests = crate::pages::vms(a);
    let host = s(if v["vmid"].is_null() { String::new() } else { format!("{}/{}", v["host_instance"], v["vmid"]) });
    let group = s(text_of(&v["group_id"]));
    let guess = if v["vmid"].is_null() { a.view.with_untracked(|w| infra_proto::state::guess(&v, &w["integrations"])) } else { None };
    let mut opts = vec![(String::new(), t("(aucune)", "(none)").to_owned())];
    opts.extend(guests);
    let (mounts, local, keep, roots, binds) =
        (s(lines(&c["mounts"])), s(lines(&c["local_images"])), s(c["prune_keep"].to_string()), s(lines(&c["stack_roots"])), s(lines(&c["bind_roots"])));
    let (tpl, user) = (RwSignal::new(c["templates_enabled"] == true), s(text_of(&c["ssh_user"])));
    let agent = move |p: Value| async move {
        let id = key.get_value();
        let r = a.send(&id, "agent.config", &id, p).await?;
        follow(a, id.clone(), "agent.config", id, r);
        Ok(())
    };
    let keys = move || m.with(|m| m["live"]["data"]["health"]["signers"].as_array().cloned().unwrap_or_default());
    let unraid = v["mode"] == "unraid";
    let on_pve = v["mode"] == "proxmox";
    // Sans Docker, ses réglages gardent leur valeur et ne sont pas montrés.
    let boxes = !crate::docker::absent(&v);
    let (smart, audit) = (s(c["smart_ids"].as_array().into_iter().flatten().map(text_of).collect::<Vec<_>>().join(" ")), s(text_of(&c["audit_max_mb"])));
    // Une machine avec un agent plus ancien ne connaît pas ces deux réglages.
    let recent = c["audit_max_mb"].is_number();
    let watch = c["reach"].is_array();
    let reach = s(c["reach"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            format!("{} {} {}", text_of(&r["to"]), if r["open"] == true { t("ouvert", "open") } else { t("bloqué", "blocked") }, text_of(&r["name"]))
                .trim_end()
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n"));
    let off = v["power"] == "off";
    let enabled = !off && v["live"]["data"]["health"]["actions_enabled"] == true;
    let sig = Text::default();
    // Deux machines ouvertes : chacune a son propre champ de fichier.
    let bin = StoredValue::new(format!("agentbin-{}", key.get_value()));
    view! {
        <div class="grid wide">
        <div class="card"><h2>{t("Dans le dashboard", "In the dashboard")}</h2>
            {field(t("Nom", "Name"), name, "text", "")}
            {(!on_pve).then(|| select(t("Machine virtuelle correspondante", "Matching virtual machine"), host, opts))}
            {guess.map(|(k, label, sure)| { let shown = k.clone(); view! { <p class="note" class:off=move || host.get() == shown>{if sure { t("Même adresse MAC : ", "Same MAC address: ") } else { t("Même nom : ", "Same name: ") }}<b>{label}</b>". "<button type="button" class="link" on:click=move |_| host.set(k.clone())>{t("Choisir celle-ci", "Pick this one")}</button></p> } })}
            {(!on_pve).then(|| select(t("Catégorie", "Category"), group, groups(a)))}{(!on_pve).then(|| field(t("Port SSH", "SSH port"), port, "number", "22"))}
            {(!on_pve).then(|| view! { <h3>{t("Alertes de cette machine", "Alerts for this machine")}</h3>{limits.show()} })}<p></p>
            {button(t("Enregistrer", "Save"), "primary", move || async move {
                let h = host.get_untracked();
                let (hi, vm) = h.split_once('/').map_or((None, None), |(x, y)| (x.parse::<i64>().ok(), y.parse::<i64>().ok()));
                // Un agent de Proxmox reste lié à son Proxmox.
                let hi = if on_pve { m.with_untracked(|m| m["host_instance"].as_i64()) } else { hi };
                a.config("PATCH", &format!("/api/machines/{}", key.get_value()), json!({"name": name.get_untracked(), "ssh_port": port.get_untracked().parse::<i64>().unwrap_or(0), "thresholds": limits.read()?, "host_instance": hi, "vmid": vm, "group_id": group.get_untracked().parse::<i64>().ok()})).await?;
                a.say(t("Enregistré", "Saved"));
                Ok(())
            })}
        </div>
        {if enabled { view! {
            <div class="card"><h2>{t("Sur la machine : surveillance", "On the machine: monitoring")}</h2><p class="muted small">{t("Signature demandée.", "Signature required.")}</p>
                {area(t("Montages à surveiller, un par ligne", "Mounts to watch, one per line"), mounts)}{boxes.then(|| view! { {area(t("Images construites localement (nom:*)", "Locally built images (name:*)"), local)}{field(t("Versions locales à garder", "Local versions to keep"), keep, "number", "3")} })}
                {recent.then(|| field(t("M'avertir quand le journal de la machine dépasse (Mo)", "Warn me when the machine's log exceeds (MB)"), audit, "number", "200"))}
                {(recent && unraid).then(|| field(t("Attributs SMART à surveiller (alerte si plus que 0)", "SMART attributes to watch (alert above 0)"), smart, "text", "5 187 197 198 199"))}
                {watch.then(|| view! { {area(t("Vérifier le pare-feu, une connexion par ligne", "Check the firewall, one connection per line"), reach)}<p class="small muted">{t("« 192.0.2.10:22 bloqué Pas d'accès au NAS » ou « 192.0.2.53:53 ouvert DNS ». Essayé d'ici toutes les 10 minutes, sans rien envoyer. Tu es averti si le résultat change. Un docker qui a son propre réseau (VPN, macvlan) n'est pas vérifié.", "\"192.0.2.10:22 blocked No access to the NAS\" or \"192.0.2.53:53 open DNS\". Tried from here every 10 minutes, without sending anything. You are warned if the result changes. A container with its own network (VPN, macvlan) is not checked.")}</p> })}
                {button(t("Signer et appliquer", "Sign and apply"), "primary", move || {
                    let rules = reach.with_untracked(|x| rules(x));
                    let mut p = json!({"mounts": list(mounts), "local_images": list(local), "prune_keep": keep.get_untracked().parse::<i64>().unwrap_or(3)});
                    if recent {
                        p["audit_max_mb"] = json!(audit.get_untracked().parse::<i64>().unwrap_or(0));
                        p["smart_ids"] = smart.with_untracked(|x| x.split([' ', ',']).filter_map(|n| n.parse::<i64>().ok()).collect());
                    }
                    let bad = rules.as_ref().err().cloned();
                    if watch {
                        p["reach"] = json!(rules.unwrap_or_default());
                    }
                    let go = agent(p);
                    async move {
                        match bad {
                            Some(l) => Err(format!("{} {l}", t("Ligne illisible :", "Unreadable line:"))),
                            None => go.await,
                        }
                    }
                })}
            </div>
            <div class="card"><h2>{t("Sur la machine : permissions", "On the machine: permissions")}</h2><p class="muted small">{t("Niveau critique : ces réglages élargissent ce que le dashboard peut faire ici.", "Critical level: these settings widen what the dashboard can do here.")}</p>
                {boxes.then(|| view! { {area(t("Dossiers qui contiennent les stacks", "Folders holding the stacks"), roots)}{area(t("Autres dossiers que les dockers installés d'ici peuvent utiliser", "Other folders that containers installed from here may use"), binds)}{check(t("Autoriser l'installation de dockers", "Allow installing containers"), tpl)} })}
                {field(t("Utilisateur du terminal (vide : terminal désactivé)", "Terminal user (empty: terminal disabled)"), user, "text", "")}
                {button(t("Signer et appliquer", "Sign and apply"), "primary", move || agent(json!({"stack_roots": list(roots), "bind_roots": list(binds), "templates_enabled": tpl.get_untracked(), "ssh_user": Some(user.get_untracked()).filter(|u| !u.trim().is_empty())})))}
            </div>
            {crate::settings::machine_policy(a, key.get_value())}
            <div class="card"><h2>{t("Mettre à jour l'agent", "Update the agent")}</h2><p class="small muted">{t("Le plus simple : la page ", "Easiest: the ")}<a href="/versions">"Versions"</a>{t(". Ici, avec un fichier à toi.", " page. Here, with a file of your own.")}</p>
                {if v["live"]["data"]["health"]["remote_update"] == true { view! {
                    <label class="field"><span>{t("Binaire infra-agent", "infra-agent binary")}</span><input type="file" id=bin.get_value() /></label>
                    {area(t("Contenu du fichier .minisig", "Contents of the .minisig file"), sig)}
                    {button(t("Signer et envoyer", "Sign and send"), "", move || async move { let id = key.get_value(); send_file(a, id.clone(), &bin.get_value(), "agent.update", &id, json!({"minisig": sig.get_untracked()})).await })}
                }.into_any() } else { view! { <p class="muted small">{t("Cet agent se met à jour sur la machine : « infra-agent update FICHIER ».", "This agent is updated on the machine: \"infra-agent update FILE\".")}</p> }.into_any() }}
            </div>
        }.into_any() } else if off { view! { <div class="card"><p>{t("Machine arrêtée : démarre-la pour changer les réglages gardés sur elle.", "Machine off: start it to change the settings kept on it.")}</p></div> }.into_any() } else if on_pve { view! { <div class="card"><p>{t("Cet agent lit seulement. Aucune action ne peut y être autorisée, ni d'ici ni sur Proxmox.", "This agent only reads. No action can be allowed on it, neither from here nor on Proxmox.")}</p></div> }.into_any() } else { view! { <div class="card"><p>{t("Cette machine est en lecture seule. Pour autoriser les actions, mets « actions_enabled » à true dans /etc/infra-agent/config.json, sur la machine.", "This machine is read-only. To allow actions, set \"actions_enabled\" to true in /etc/infra-agent/config.json, on the machine.")}</p></div> }.into_any() }}
        <div class="card"><h2>{t("Clés autorisées à signer ici", "Keys allowed to sign here")}</h2>
            {move || keys().into_iter().map(|k| view! { <div class="row"><b>{text_of(&k["id"])}</b><span class="muted small">{word(&text_of(&k["max_level"]))}</span></div><code class="small">{text_of(&k["fingerprint"])}</code> }).collect_view()}
            <p class="small muted">{t("Cette liste vit sur la machine. Pour la changer : Réglages, Clés de signature.", "This list lives on the machine. To change it: Settings, Signing keys.")}</p>
        </div>
        </div>
    }
}
