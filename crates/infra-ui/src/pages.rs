// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Vue d'ensemble, alertes, intégrations, sondes, mises à jour, journal.
use crate::core::{App, app, text_of};
use crate::list::{BIN, Group, Kit, List, PENCIL, PLUS, Power, Row, SCREEN, Stat, State, drawer_head, key_button};
use crate::parts::arr;
use crate::text::{bytes, explain, move_word, power_word, span, t, word};
use crate::widgets::{
    Text, act, badge, button, check, curves, erase, field, follow, footer, free, groups, head, meter, open_modal, panel, select, severity, source_badge,
    trends, used, when, x_head,
};
use infra_proto::action::DASHBOARD;
use infra_proto::signers::Policy;
use infra_proto::state::{limit, main_disk, vm};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};
use std::collections::HashSet;

/// Une partie de la vue : ne se redessine que si elle change.
fn part(a: App, k: &'static str) -> Memo<Vec<Value>> {
    Memo::new(move |_| a.view.with(|v| v[k].as_array().cloned().unwrap_or_default()))
}

/// VM Proxmox d'une machine : choisie dans ses réglages, sinon même adresse MAC.
pub fn guest(v: &Value, m: &Value) -> Option<(Value, Value)> {
    vm(&v["integrations"], m["at"].as_str()?).map(|(i, g)| (i.clone(), g.clone()))
}

/// La VM d'un pare-feu relié par son API.
pub fn wall_vm(v: &Value, i: &Value) -> Option<(Value, Value)> {
    vm(&v["integrations"], i["at"].as_str()?).map(|(p, g)| (p.clone(), g.clone()))
}

/// Les agents posés sur un Proxmox relié : la même machine que lui, une seule ligne.
fn hosts<'a>(v: &'a Value, i: &Value) -> Vec<&'a Value> {
    if i["type"] != "proxmox" {
        return Vec::new();
    }
    arr(&v["machines"]).filter(|m| m["mode"] == "proxmox" && m["state"] == "active" && m["host_instance"] == i["id"]).collect()
}

/// La ligne du Proxmox où cet agent est montré, s'il n'a pas la sienne.
fn host_line(v: &Value, id: &str) -> Option<String> {
    arr(&v["integrations"]).find(|i| hosts(v, i).iter().any(|m| m["id"] == id)).map(|i| format!("i:{}", i["id"]))
}

fn state_of(p: &str) -> State {
    match p {
        "on" => State::On,
        "off" => State::Off,
        "mute" => State::Bad,
        _ => State::Wait,
    }
}

/// Ce que Proxmox peut faire maintenant : démarrer, arrêter, redémarrer.
fn powers(p: &str) -> [bool; 3] {
    match p {
        "off" => [true, false, false],
        "on" | "mute" | "wait" => [false, true, true],
        // Déjà en train de changer.
        _ => [false; 3],
    }
}

/// Toutes les VM vues par Proxmox : `(INSTANCE/VMID, libellé)`.
pub fn vms(a: App) -> Vec<(String, String)> {
    a.view.with_untracked(|w| {
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        list(&w["integrations"])
            .iter()
            .filter(|i| i["type"] == "proxmox")
            .flat_map(|i| {
                let name = text_of(&i["name"]);
                list(&i["live"]["data"]["guests"])
                    .iter()
                    .map(|g| (format!("{}/{}", i["id"], g["vmid"]), format!("{name} · {} {}", g["vmid"], text_of(&g["name"]))))
                    .collect::<Vec<_>>()
            })
            .collect()
    })
}

fn row(v: &Value, m: &Value) -> Row {
    let (l, id) = (&m["live"], text_of(&m["id"]));
    let s = &l["data"]["system"];
    let vm = guest(v, m);
    let p = m["power"].as_str().unwrap_or("wait");
    let on = p == "on";
    let state = state_of(p);
    let none = || "–".to_owned();
    let of = |x: f64| format!("{} {}", t("sur", "of"), bytes(x));
    let cpu = s["cpu_permille"].as_f64().map(|p| p / 10.0).filter(|_| on);
    let mem = s["mem_total"].as_f64().zip(s["mem_available"].as_f64()).filter(|x| x.0 > 0.0 && on);
    let disk = main_disk(&s["disks"], &m["thresholds"]);
    let boxes = containers(l);
    let group = v["groups"].as_array().into_iter().flatten().find(|g| g["id"] == m["group_id"]).map(|g| text_of(&g["name"]));
    let host = m["mode"] == "proxmox";
    let mut sub = if host { t("Agent de Proxmox, lecture seule", "Proxmox agent, read-only").to_owned() } else { text_of(&s["os"]) };
    if !boxes.is_empty() {
        let word = if boxes.len() > 1 { t("conteneurs", "containers") } else { t("conteneur", "container") };
        sub = format!("{sub} · {} {word}", boxes.len());
    }
    let reboot = l["data"]["health"]["actions_enabled"] == true && reboots(m) && on;
    Row {
        key: id.clone(),
        name: text_of(&m["name"]),
        sub: sub.trim_start_matches(" · ").to_owned(),
        state,
        word: power_word(p).into(),
        place: (text_of(&m["address"]), [group, vm.as_ref().map(|(_, g)| format!("n° {}", g["vmid"]))].into_iter().flatten().collect::<Vec<_>>().join(" · ")),
        stats: [
            Stat { pct: cpu, text: cpu.map_or_else(none, |p| format!("{p:.0} %")), more: String::new(), series: format!("agent:{id}:cpu") },
            Stat {
                pct: mem.map(|(t, a)| (t - a) * 100.0 / t),
                text: mem.map_or_else(none, |(t, a)| bytes(t - a)),
                more: mem.map(|x| of(x.0)).unwrap_or_default(),
                series: format!("agent:{id}:mem"),
            },
            Stat {
                pct: disk.map(|d| ratio(d) * 100.0),
                text: disk.and_then(|d| d["used"].as_f64()).map_or_else(none, bytes),
                more: disk.and_then(|d| Some(format!("{}{}", of(d["size"].as_f64()?), elsewhere(d)))).unwrap_or_default(),
                series: disk.map(|d| format!("agent:{id}:disk:{}", text_of(&d["mount"]))).unwrap_or_default(),
            },
        ],
        // La place prise n'a de sens que machine par machine.
        sum: [None, mem.map(|(t, a)| t - a), None],
        group: [
            vm.as_ref().map(|(i, _)| format!("p{}", i["id"])).or_else(|| host.then(|| format!("p{}", m["host_instance"]))).unwrap_or_default(),
            category(m, v),
        ],
        icon: (format!("machine:{id}"), crate::images::for_machine(m["mode"].as_str().unwrap_or(""), &text_of(&s["os"]))),
        first: false,
        pale: false,
        net: s["net"].as_f64().filter(|_| on),
        up: s["uptime"].as_i64().filter(|_| on),
        can: if vm.is_none() { [false, false, reboot] } else { powers(p) },
    }
}

/// Par Proxmox quand la machine y est : une seule signature pour tout le groupe.
/// Sinon, un redémarrage passe par son agent.
fn power(a: App, l: Option<List>, keys: Vec<String>, op: &'static str) {
    let wall = a.view.with_untracked(|v| {
        let list = |k: &str| v[k].as_array().into_iter().flatten();
        keys.iter().find_map(|k| {
            let (i, g) = vm_of(v, k)?;
            let at = format!("{}/{}", i["id"], g["vmid"]);
            let name = text_of(&g["name"]);
            let known = list("integrations").any(|x| x["type"] == "opnsense" && x["at"] == at.as_str());
            (known || ["opnsense", "pfsense"].iter().any(|w| name.to_lowercase().contains(w))).then_some(name)
        })
    });
    match wall {
        Some(name) if op != "start" => cut(a, l, keys, op, name),
        _ => power_now(a, l, keys, op),
    }
}

/// Arrêter le pare-feu peut enfermer dehors : Proxmox est souvent derrière lui.
fn cut(a: App, l: Option<List>, keys: Vec<String>, op: &'static str, name: String) {
    let stop = op == "stop";
    open_modal(a, move || {
        let (k1, k2) = (keys.clone(), keys.clone());
        let go = move |keys: Vec<String>, op: &'static str| {
            a.close();
            power_now(a, l, keys, op);
        };
        view! {
            {x_head(if stop { t("Arrêter le pare-feu ?", "Stop the firewall?") } else { t("Redémarrer le pare-feu ?", "Restart the firewall?") }, move || a.close())}
            {if stop {
                view! { <p><b>{name.clone()}</b>{t(" fait passer tes réseaux. Une fois arrêté, les machines derrière lui et Internet ne répondent plus.", " carries your networks. Once stopped, the machines behind it and the Internet stop answering.")}</p>
                    <p class="note bad">{t("Si le dashboard passe par ce pare-feu pour joindre Proxmox, il ne pourra plus le rallumer : il faudra ouvrir Proxmox toi-même.", "If the dashboard goes through this firewall to reach Proxmox, it will not be able to turn it back on: you will have to open Proxmox yourself.")}</p> }.into_any()
            } else {
                view! { <p>{t("Tes réseaux et Internet sont coupés une à deux minutes. Proxmox le rallume tout seul, même si le dashboard est coupé aussi.", "Your networks and the Internet go down for a minute or two. Proxmox turns it back on by itself, even if the dashboard is cut off too.")}</p> }.into_any()
            }}
            <div class="row between"><button type="button" on:click=move |_| a.close()>{t("Annuler", "Cancel")}</button>
                <span class="row">{stop.then(|| view! { <button type="button" class="danger" on:click=move |_| go(k1.clone(), "stop")>{t("Arrêter quand même", "Stop anyway")}</button> })}
                <button type="button" class="primary" on:click=move |_| go(k2.clone(), "restart")>{if stop { t("Redémarrer plutôt", "Restart instead") } else { t("Redémarrer", "Restart") }}</button></span></div>
        }
    });
}

fn power_now(a: App, l: Option<List>, keys: Vec<String>, op: &'static str) {
    let slot = match op {
        "start" => 0,
        "stop" => 1,
        _ => 2,
    };
    let keys: Vec<String> = keys.into_iter().filter(|k| l.is_none_or(|l| l.row(k).is_some_and(|r| r.can[slot]))).collect();
    let mut by: Vec<(Value, Vec<(String, Value)>)> = Vec::new();
    let mut alone = Vec::new();
    a.view.with_untracked(|v| {
        for k in &keys {
            let m = v["machines"].as_array().into_iter().flatten().find(|m| m["id"] == k.as_str()).cloned().unwrap_or_default();
            match vm_of(v, k) {
                // Sans clé d'alimentation, redémarrer reste possible par l'agent.
                Some((i, _)) if op == "restart" && i["config"]["power"] != true && m["live"]["ok"] == true && reboots(&m) => alone.push(k.clone()),
                Some((i, g)) => match by.iter_mut().find(|x| x.0["id"] == i["id"]) {
                    Some(x) => x.1.push((k.clone(), g)),
                    None => by.push((i, vec![(k.clone(), g)])),
                },
                None => alone.push(k.clone()),
            }
        }
    });
    if let Some((i, _)) = by.iter().find(|x| x.0["config"]["power"] != true) {
        return power_key(a, i);
    }
    if by.is_empty() && alone.is_empty() {
        return a.say(t("Rien à changer ici.", "Nothing to change here."));
    }
    let (what, busy) = match op {
        "start" => ("start", move_word(op)),
        "stop" => ("shutdown", move_word(op)),
        _ => ("reboot", move_word("restart")),
    };
    a.run(async move {
        for (i, list) in by {
            let g: Vec<Value> = list.iter().map(|(_, g)| json!({"vmid": g["vmid"], "name": g["name"], "node": g["node"]})).collect();
            let env = a.sign(DASHBOARD, "guest.power", &i["id"].to_string(), json!({"do": what, "guests": g}), &Policy::default()).await?;
            if let Some(l) = l {
                l.doing.update(|d| d.extend(list.iter().map(|x| (x.0.clone(), busy))));
            }
            spawn_local(async move {
                let r = a.post("/api/power", json!(env)).await;
                a.refresh().await;
                if let Some(l) = l {
                    l.doing.update(|d| d.retain(|k, _| !list.iter().any(|x| x.0 == *k)));
                    l.picked.update(std::collections::BTreeSet::clear);
                }
                match r {
                    Err(e) => a.failed(&e),
                    Ok(r) => {
                        let bad: Vec<String> = r["results"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|x| x["state"] == "failed")
                            .map(|x| format!("{} : {}", text_of(&x["name"]), text_of(&x["error"])))
                            .collect();
                        a.say(if bad.is_empty() { t("Proxmox s'en occupe.", "Proxmox is on it.").to_owned() } else { bad.join(" · ") });
                    }
                }
            });
        }
        for id in alone {
            let r = a.send(&id, "system.reboot", &id, json!({})).await?;
            follow(a, id.clone(), "system.reboot", id, r);
        }
        Ok(())
    });
}

/// Démarrer la machine d'un docker, depuis la page Docker ou un terminal.
pub fn start_machine(a: App, id: String) {
    power(a, None, vec![id], "start");
}

/// Deuxième clé Proxmox, au choix : seulement allumer et éteindre.
pub fn power_key(a: App, i: &Value) {
    let (id, name, on) = (i["id"].to_string(), text_of(&i["name"]), i["config"]["power"] == true);
    let sec = free(Text::default);
    let send = move |id: String, s: String| async move {
        a.config("PUT", &format!("/api/integrations/{id}/power"), json!({"secret": s})).await?;
        a.close();
        a.say(if s.is_empty() {
            t("Clé retirée.", "Key removed.")
        } else {
            t("C'est prêt : tu peux allumer et éteindre tes machines.", "Ready: you can turn your machines on and off.")
        });
        Ok(())
    };
    open_modal(a, move || {
        let (i1, i2) = (id.clone(), id.clone());
        view! {
            <h2>{t("Allumer et éteindre les machines de ", "Turn on and off the machines of ")}{name.clone()}</h2>
            <p>{t("La clé que le dashboard utilise pour lire Proxmox ne peut rien changer, exprès. Pour les boutons, il en faut une deuxième, qui peut seulement allumer et éteindre. Toute autre permission est refusée.", "The key the dashboard uses to read Proxmox cannot change anything, on purpose. The buttons need a second one, which can only turn machines on and off. Any other permission is refused.")}</p>
            <h3>{t("1. Dans le terminal de Proxmox", "1. In the Proxmox shell")}</h3>
            <pre>"pveum role add InfraPower --privs \"VM.Audit VM.PowerMgmt\"\npveum user add infra-power@pve\npveum acl modify /vms --users infra-power@pve --roles InfraPower\npveum user token add infra-power@pve dash --privsep 0"</pre>
            <h3>{t("2. Ici", "2. Here")}</h3>
            {field(t("Clé : infra-power@pve!dash=VALEUR", "Key: infra-power@pve!dash=VALUE"), sec, "password", "infra-power@pve!dash=…")}
            <p class="muted small">{t("Chaque bouton demandera quand même ta signature. Si quelqu'un prenait le contrôle du serveur du dashboard, il pourrait éteindre tes VM avec cette clé, rien de plus.", "Every button will still ask for your signature. If someone took over the dashboard's server, they could turn your VMs off with this key, nothing more.")}</p>
            {on.then(|| button(t("Retirer la clé actuelle", "Remove the current key"), "danger", move || send(i1.clone(), String::new())))}
            <p></p>{footer(t("Vérifier et enregistrer", "Check and save"), move || { let id = i2.clone(); async move { let s = sec.get_untracked().trim().to_owned(); if s.is_empty() { return Err("bad_secret".into()); } send(id, s).await } })}
        }
    });
}

/// Une ligne de la page Machines : une machine suivie, un serveur relié
/// (`i:NUMÉRO`), ou une VM Proxmox encore sans agent (`g:SERVEUR/VMID`).
fn vm_of(v: &Value, k: &str) -> Option<(Value, Value)> {
    if let Some((i, vm)) = k.strip_prefix("g:").and_then(|k| k.split_once('/')) {
        return by_id(v, i.parse().ok()?, vm.parse().ok()?);
    }
    if let Some(i) = k.strip_prefix("i:") {
        let i = i.parse::<i64>().ok()?;
        return wall_vm(v, v["integrations"].as_array()?.iter().find(|x| x["id"] == i)?);
    }
    guest(v, v["machines"].as_array()?.iter().find(|m| m["id"] == k)?)
}

fn by_id(v: &Value, i: i64, vm: i64) -> Option<(Value, Value)> {
    let i = v["integrations"].as_array()?.iter().find(|x| x["id"] == i && x["type"] == "proxmox")?;
    let g = i["live"]["data"]["guests"].as_array()?.iter().find(|g| g["vmid"] == vm)?;
    Some((i.clone(), g.clone()))
}

fn category(x: &Value, v: &Value) -> String {
    let real = v["groups"].as_array().into_iter().flatten().any(|g| g["id"] == x["group_id"] && g["type"] != "ha");
    if real { format!("c{}", x["group_id"]) } else { String::new() }
}

fn pale(v: &Value, i: &Value, g: &Value) -> Row {
    let at = format!("{}/{}", i["id"], g["vmid"]);
    let ask = v["integrations"].as_array().into_iter().flatten().any(|x| x["maybe"] == at.as_str());
    let on = g["status"] == "running";
    let busy = g["move"].as_str();
    let none = || "–".to_owned();
    let of = |x: f64| format!("{} {}", t("sur", "of"), bytes(x));
    let cpu = g["cpu"].as_f64().filter(|_| on).map(|c| c * 100.0);
    let mem = g["mem"].as_f64().zip(g["maxmem"].as_f64()).filter(|x| on && x.1 > 0.0);
    Row {
        key: format!("g:{}/{}", i["id"], g["vmid"]),
        name: text_of(&g["name"]),
        sub: format!(
            "{} {} · {}",
            if g["type"] == "lxc" { "LXC" } else { "VM" },
            g["vmid"],
            if ask { t("la même qu'OPNsense ?", "same as OPNsense?") } else { t("pas encore reliée", "not connected yet") }
        ),
        state: if busy.is_some() {
            State::Wait
        } else if on {
            State::On
        } else {
            State::Off
        },
        word: busy.map_or(power_word(if on { "on" } else { "off" }), move_word).into(),
        place: (text_of(&g["ip"]), String::new()),
        stats: [
            Stat { pct: cpu, text: cpu.map_or_else(none, |p| format!("{p:.0} %")), ..Stat::default() },
            Stat {
                pct: mem.map(|m| m.0 * 100.0 / m.1),
                text: mem.map_or_else(none, |m| bytes(m.0)),
                more: g["maxmem"].as_f64().filter(|_| on).map(of).unwrap_or_default(),
                ..Stat::default()
            },
            Stat { text: none(), ..Stat::default() },
        ],
        sum: [None; 3],
        net: None,
        up: g["uptime"].as_i64().filter(|_| on),
        can: if busy.is_some() { [false; 3] } else { [!on, on, on] },
        group: [format!("p{}", i["id"]), String::new()],
        icon: (String::new(), crate::images::for_machine("", &os_of(g))),
        first: false,
        pale: true,
    }
}

/// Proxmox, OPNsense ou TrueNAS lui-même.
fn server(v: &Value, i: &Value) -> Row {
    let (l, d) = (&i["live"], &i["live"]["data"]);
    let pve = i["type"] == "proxmox";
    let nas = i["type"] == "truenas";
    let (ok, off) = (l["ok"] == true, i["active"] == 0);
    let none = || "–".to_owned();
    let of = |x: f64| format!("{} {}", t("sur", "of"), bytes(x));
    let nodes: Vec<&Value> = d["nodes"].as_array().into_iter().flatten().filter(|_| ok).collect();
    let add = |l: &[&Value], k: &str| l.iter().filter_map(|n| n[k].as_f64()).reduce(|a, b| a + b);
    let cpu = nodes.iter().filter_map(|n| n["cpu"].as_f64()).reduce(f64::max).map(|c| c * 100.0);
    let mem = add(&nodes, "mem").zip(add(&nodes, "maxmem")).filter(|x| x.1 > 0.0);
    let stores: Vec<&Value> = d["storages"].as_array().into_iter().flatten().filter(|_| ok).collect();
    let pools: Vec<&Value> = d["pools"].as_array().into_iter().flatten().filter(|_| ok).collect();
    let disk = add(&stores, "disk").zip(add(&stores, "maxdisk")).or_else(|| add(&pools, "used").zip(add(&pools, "size"))).filter(|x| x.1 > 0.0);
    // Un pare-feu dans une VM : une seule ligne, avec ce que Proxmox mesure.
    let its = wall_vm(v, i).filter(|_| !off);
    let p = i["power"].as_str().unwrap_or("wait");
    let on = its.is_some() && p == "on";
    let cpu = cpu.or_else(|| d["cpu"].as_f64().filter(|_| ok)).or_else(|| its.as_ref()?.1["cpu"].as_f64().filter(|_| on).map(|c| c * 100.0));
    let mem = mem.or_else(|| d["memory"]["used"].as_f64().zip(d["memory"]["total"].as_f64()).filter(|_| ok));
    let given = its.as_ref().and_then(|x| x.1["maxmem"].as_f64()).filter(|_| on);
    let full = d["disk"]["pct"].as_f64().filter(|_| ok);
    let one = |s: &str| match nodes.as_slice() {
        [] if nas => match (s, pools.as_slice()) {
            ("disk", [p]) => format!("truenas:{}:pool:{}", i["id"], text_of(&p["name"])),
            ("disk", _) => String::new(),
            _ => format!("truenas:{}:{s}", i["id"]),
        },
        [] if s == "cpu" => its.as_ref().map(|(p, g)| format!("proxmox:{}:vm:{}:cpu", p["id"], g["vmid"])).unwrap_or_default(),
        [] if (s == "mem" && mem.is_some()) || (s == "disk" && full.is_some()) => format!("opnsense:{}:{s}", i["id"]),
        [n] if s != "disk" => format!("proxmox:{}:node:{}:{s}", i["id"], text_of(&n["node"])),
        _ => String::new(),
    };
    // Son agent complète la clé, et la remplace si elle ne répond plus.
    let agents = hosts(v, i);
    let seen: Vec<&Value> = agents.iter().filter(|m| m["power"] == "on").map(|m| &m["live"]["data"]["system"]).collect();
    let total = |k: &str| seen.iter().filter_map(|s| s[k].as_f64()).reduce(|a, b| a + b);
    let cpu = cpu.or_else(|| seen.iter().filter_map(|s| s["cpu_permille"].as_f64()).reduce(f64::max).map(|c| c / 10.0));
    let mem = mem.or_else(|| total("mem_total").zip(total("mem_available")).filter(|x| x.0 > 0.0).map(|(t, a)| (t - a, t)));
    let gw: Vec<&Value> = d["gateways"].as_array().into_iter().flatten().collect();
    let sub = if pve {
        let g = d["guests"].as_array().map_or(0, Vec::len);
        let mute = agents.iter().any(|m| m["power"] == "mute");
        // Devant, car la fin de la ligne peut être coupée.
        let (first, last) = match (agents.is_empty(), mute) {
            (true, _) => ("", ""),
            (_, true) => (t("Agent muet · ", "Agent silent · "), ""),
            _ => ("", t(" · avec agent", " · with agent")),
        };
        format!("{first}Proxmox · {g} {}{last}", t("machines", "guests"))
    } else if nas {
        let n = pools.len();
        let bad = pools.iter().filter(|p| crate::facts::pool_bad(p)).count();
        let more = if bad > 0 { format!(" · {bad} {}", t("à regarder", "to look at")) } else { String::new() };
        format!("TrueNAS {} · {n} {}{more}", text_of(&d["system"]["version"]).trim_start_matches("TrueNAS-"), if n > 1 { "pools" } else { "pool" })
    } else {
        format!(
            "OPNsense {} · {}/{} {}",
            text_of(&d["firmware"]["version"]),
            gw.iter().filter(|g| g["up"] == true).count(),
            gw.len(),
            t("passerelles", "gateways")
        )
    };
    let url = text_of(&i["config"]["url"]);
    let (state, word) = if off {
        (State::Off, t("en pause", "paused"))
    } else if its.is_some() || p == "wall" {
        (state_of(p), power_word(p))
    } else if ok {
        (State::On, t("en ligne", "online"))
    } else if l["error"].is_null() {
        (State::Wait, t("en attente", "waiting"))
    } else {
        (State::Bad, t("injoignable", "unreachable"))
    };
    Row {
        key: format!("i:{}", i["id"]),
        name: text_of(&i["name"]),
        sub,
        state,
        word: word.into(),
        place: (
            url.split("://").last().unwrap_or("").trim_end_matches('/').to_owned(),
            its.as_ref().map(|(_, g)| format!("n° {}", g["vmid"])).unwrap_or_default(),
        ),
        stats: [
            Stat { pct: cpu, text: cpu.map_or_else(none, |p| format!("{p:.0} %")), more: String::new(), series: one("cpu") },
            Stat {
                pct: mem.map(|m| m.0 * 100.0 / m.1),
                text: mem.map_or_else(none, |m| bytes(m.0)),
                more: mem.map(|m| m.1).or(given).map(of).unwrap_or_default(),
                series: one("mem"),
            },
            Stat {
                pct: disk.map(|m| m.0 * 100.0 / m.1).or(full),
                text: disk.map(|m| bytes(m.0)).or_else(|| full.map(|p| format!("{p:.0} %"))).unwrap_or_else(none),
                more: disk.map(|m| of(m.1)).unwrap_or_default(),
                series: one("disk"),
            },
        ],
        sum: [None; 3],
        net: its
            .as_ref()
            .and_then(|x| x.1["net"].as_f64())
            .filter(|_| on)
            .or_else(|| total("net"))
            .or_else(|| d["net"]["in"].as_f64().zip(d["net"]["out"].as_f64()).filter(|_| ok).map(|(a, b)| a + b)),
        up: nodes
            .iter()
            .filter_map(|n| n["uptime"].as_i64())
            .min()
            .or_else(|| seen.iter().filter_map(|s| s["uptime"].as_i64()).min())
            .or_else(|| d["system"]["uptime"].as_i64().filter(|_| ok))
            .or_else(|| its.as_ref()?.1["uptime"].as_i64().filter(|_| on)),
        can: if its.is_some() { powers(p) } else { [false; 3] },
        group: [if pve { format!("p{}", i["id"]) } else { its.as_ref().map(|(p, _)| format!("p{}", p["id"])).unwrap_or_default() }, category(i, v)],
        icon: (format!("inst:{}", i["id"]), format!("l:{}", text_of(&i["type"]))),
        first: pve,
        pale: false,
    }
}

fn rows(v: &Value) -> Vec<Row> {
    let list = |k: &str| v[k].as_array().into_iter().flatten();
    let mut out: Vec<Row> = list("integrations").map(|i| server(v, i)).collect();
    let mut ours: HashSet<String> = list("integrations").filter_map(|i| i["at"].as_str().map(str::to_owned)).collect();
    for m in list("machines").filter(|m| m["id"].as_str().is_none_or(|k| host_line(v, k).is_none())) {
        if let Some((i, g)) = guest(v, m) {
            ours.insert(format!("{}/{}", i["id"], g["vmid"]));
        }
        out.push(row(v, m));
    }
    for i in list("integrations").filter(|i| i["type"] == "proxmox" && i["active"] != 0) {
        out.extend(
            i["live"]["data"]["guests"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|g| !ours.contains(&format!("{}/{}", i["id"], g["vmid"])))
                .map(|g| pale(v, i, g)),
        );
    }
    out
}

fn kinds_of(v: &Value) -> Vec<Group> {
    let list = |k: &str| v[k].as_array().into_iter().flatten();
    let make = |key: String, x: &Value, icon: (String, String)| {
        let name = text_of(&x["name"]);
        Group { key, order: [name.to_lowercase(), name.to_lowercase()], name, icon, ..Group::default() }
    };
    let mut out: Vec<Group> = list("integrations")
        .filter(|i| i["type"] == "proxmox")
        .map(|i| make(format!("p{}", i["id"]), i, (format!("inst:{}", i["id"]), "l:proxmox".into())))
        .collect();
    out.extend(list("groups").filter(|g| g["type"] != "ha").map(|g| {
        let mut x = make(format!("c{}", g["id"]), g, (format!("group:{}", g["id"]), crate::images::drawn("folder")));
        x.color = g["color"].as_i64();
        x
    }));
    out
}

/// `first` : ligne à ouvrir ; `set` : ouvrir aussi sa Config.
pub fn machines(first: &str, set: bool) -> impl IntoView + use<> {
    let a = app();
    let lines = Memo::new(move |_| a.view.with(rows));
    let groups = Memo::new(move |_| a.view.with(kinds_of));
    let l = List::new("machines", t("Adresse", "Address"), lines, groups);
    if !first.is_empty() {
        l.open.set(Some(first.to_owned()));
        if set {
            crate::machine::settings(a, first.to_owned());
        }
    }
    // Un lien vers l'agent d'un Proxmox ouvre la ligne de ce Proxmox.
    Effect::new(move |_| {
        if let Some(k) = l.open.get().and_then(|k| a.view.with(|v| host_line(v, &k))) {
            l.open.set(Some(k));
        }
    });
    let go = Callback::new(move |(keys, op)| power(a, Some(l), keys, op));
    let kit = Kit {
        title: "Machines",
        ways: ["Proxmox", t("Catégorie", "Category")],
        none: true,
        // Tout arrêter d'un clic couperait aussi le pare-feu et ce dashboard.
        many: false,
        alone: [t("Hors Proxmox", "Outside Proxmox"), t("Sans catégorie", "No category")],
        tools: |a, _, g| {
            let Some(i) = g.key.strip_prefix('c') else { return ().into_any() };
            let (i, i2, n) = (i.to_owned(), i.to_owned(), g.name.clone());
            let n2 = n.clone();
            view! { {key_button(PENCIL, t("Modifier la catégorie", "Edit the category"), n.clone(), "", move || edit_category(a, i.clone()))}
                {key_button(BIN, t("Supprimer la catégorie", "Delete the category"), n, "", move || { let i = i2.clone(); erase(a, format!("{} {n2} ?", t("Supprimer la catégorie", "Delete the category")), n2.clone(), || view! { <p>{t("Ses machines restent, sans catégorie.", "Its machines stay, with no category.")}</p> }, move || { let i = i.clone(); async move { a.config("DELETE", &format!("/api/groups/{i}"), json!({})).await?; a.close(); Ok(()) } }) })} }.into_any()
        },
        keys: |a, l, k| {
            if k.starts_with("i:") {
                return ().into_any();
            }
            let n = l.row(&k).map(|r| r.name).unwrap_or_default();
            if k.starts_with("g:") {
                return key_button(PLUS, t("Relier cette machine", "Connect this machine"), n, "", move || relate(a, &k));
            }
            let off = {
                let k = k.clone();
                Memo::new(move |_| l.row(&k).is_some_and(|r| r.state == State::Off))
            };
            view! { {move || (!off.get()).then(|| { let k = k.clone(); key_button(SCREEN, "Terminal", n.clone(), "", move || crate::term::open(a, k.clone())) })} }.into_any()
        },
        erase: erase_many,
        curve: |a, l, k, i| {
            if let Some(r) = l.row(&k) {
                let n = [t("Processeur", "CPU"), t("Mémoire", "Memory"), t("Disque", "Disk")][i];
                curves(a, r.name.clone(), vec![(n.into(), r.stats[i].series.clone(), "%")]);
            }
        },
        drawer,
    };
    let add = crate::add::menu(a, |a| edit_category(a, String::new()));
    crate::list::view(l, kit, go, add)
}

fn relate(a: App, k: &str) {
    if let Some((i, g)) = a.view.with_untracked(|v| vm_of(v, k)) {
        crate::add::relate(a, i["id"].as_i64().unwrap_or(0), g);
    }
}

/// Son agent sait redémarrer le système.
fn reboots(m: &Value) -> bool {
    m["mode"] == "debian" || m["mode"] == "linux"
}

/// Système probable d'une VM, d'après Proxmox et son nom.
pub fn os_of(g: &Value) -> String {
    format!("{} {}", text_of(&g["name"]), text_of(&g["ostype"]))
}

/// Répond à « C'est la même machine ? » : `at`, ou « none » pour non.
async fn settle(a: App, i: Value, at: String) -> crate::core::Res<()> {
    let mut b = json!({"name": i["name"], "secret": "", "group_id": i["group_id"], "active": i["active"] != 0, "config": keep(&i["config"])});
    b["config"]["vm"] = json!(at);
    a.config("PATCH", &format!("/api/integrations/{}", i["id"]), b).await?;
    a.refresh().await;
    Ok(())
}

/// Les réglages d'un serveur relié, tels quels.
fn keep(c: &Value) -> Value {
    json!({"url": c["url"], "fingerprint": c["fingerprint"], "node_exporter": c["node_exporter"], "watch": c["watch"], "vm": c["vm"]})
}

/// Même nom, mais rien ne le prouve : on demande, une fois.
fn same_one(a: App, i: &Value) -> Option<AnyView> {
    let at = i["maybe"].as_str()?.to_owned();
    let label = vms(a).into_iter().find(|x| x.0 == at)?.1;
    let (i1, i2) = (i.clone(), i.clone());
    Some(view! {
        <div class="note" id="same"><p><b>{t("C'est la même machine ?", "Is it the same machine?")}</b>" "{text_of(&i["name"])}{t(" (relié par son API) et ", " (connected through its API) and ")}{label}{t(" (vue par Proxmox).", " (seen by Proxmox).")}</p>
            <div class="row">{button(t("Oui, une seule ligne", "Yes, a single line"), "primary", move || settle(a, i1.clone(), at.clone()))}
                {button(t("Non", "No"), "", move || settle(a, i2.clone(), "none".into()))}</div></div>
    }.into_any())
}

/// Une ou plusieurs machines ou serveurs, oubliés par le dashboard.
pub fn erase_many(a: App, l: List, keys: Vec<String>) {
    let list: Vec<(String, String)> = keys
        .iter()
        .filter(|k| !k.starts_with("g:"))
        .filter_map(|k| {
            // L'agent d'un Proxmox n'a pas de ligne à lui.
            let name = l.row(k).map(|r| r.name).or_else(|| a.machine(k).map(|m| text_of(&m["name"])))?;
            Some((k.clone(), name))
        })
        .collect();
    if list.is_empty() {
        return a.say(t("Une VM se supprime dans Proxmox, pas ici.", "A VM is deleted in Proxmox, not here."));
    }
    let typed = if let [one] = list.as_slice() { one.1.clone() } else { format!("{} {} machines", t("retirer", "remove"), list.len()) };
    let title = if let [one] = list.as_slice() {
        format!("{} {} ?", t("Retirer", "Remove"), one.1)
    } else {
        format!("{} {} machines ?", t("Retirer", "Remove"), list.len())
    };
    // L'agent d'un Proxmox part avec lui : c'est la même ligne.
    let with: Vec<(String, String)> = a.view.with_untracked(|v| {
        let its = arr(&v["integrations"]).filter(|i| list.iter().any(|x| x.0 == format!("i:{}", i["id"])));
        its.flat_map(|i| hosts(v, i)).map(|m| (text_of(&m["id"]), text_of(&m["name"]))).collect()
    });
    let agent = !with.is_empty() || list.iter().any(|x| !x.0.starts_with("i:"));
    let history = free(|| RwSignal::new(false));
    let names: Vec<String> = list.iter().chain(&with).map(|x| x.1.clone()).collect();
    // L'agent d'abord : interrompu, il reste visible dans la ligne du Proxmox.
    let list: Vec<(String, String)> = with.into_iter().chain(list).collect();
    erase(
        a,
        title,
        typed,
        move || {
            view! {
                <ul>{names.iter().map(|n| view! { <li><b>{n.clone()}</b></li> }).collect_view()}</ul>
                <p>{t("Le dashboard les oublie, avec leur clé. Rien n'est effacé ni arrêté sur les machines elles-mêmes.", "The dashboard forgets them, with their key. Nothing is erased or stopped on the machines themselves.")}</p>
                {agent.then(|| view! { <p class="small">{t("Pour enlever aussi l'agent, lance « infra-agent uninstall » sur la machine.", "To also remove the agent, run \"infra-agent uninstall\" on the machine.")}</p> })}
                {check(t("Effacer aussi leurs courbes passées", "Also erase their past charts"), history)}
            }
        },
        move || {
            let list = list.clone();
            async move {
                for (k, _) in list {
                    let path = k.strip_prefix("i:").map_or_else(|| format!("/api/machines/{k}"), |i| format!("/api/integrations/{i}"));
                    a.config("DELETE", &path, json!({"history": history.get_untracked()})).await?;
                }
                l.picked.update(std::collections::BTreeSet::clear);
                a.close();
                a.say(t("Retiré", "Removed"));
                Ok(())
            }
        },
    );
}

/// Nom, couleur, image et machines d'une catégorie. `id` vide : nouvelle.
fn edit_category(a: App, id: String) {
    let num: Option<i64> = id.parse().ok();
    let v = a.view.get_untracked();
    let old = v["groups"].as_array().into_iter().flatten().find(|g| num.is_some() && g["id"].as_i64() == num).cloned().unwrap_or_default();
    let (name, color) = free(|| (RwSignal::new(text_of(&old["name"])), RwSignal::new(old["color"].as_i64().unwrap_or(0))));
    let all = |k: &'static str, p: &'static str| v[k].as_array().cloned().unwrap_or_default().into_iter().map(move |m| (p, m)).collect::<Vec<_>>();
    // Un OPNsense dans un groupe haute disponibilité y reste.
    let ha: Vec<String> = v["groups"].as_array().into_iter().flatten().filter(|g| g["type"] == "ha").map(|g| g["id"].to_string()).collect();
    let list: Vec<(&'static str, Value, RwSignal<bool>)> = free(|| {
        all("machines", "")
            .into_iter()
            .filter(|(_, m)| host_line(&v, &text_of(&m["id"])).is_none())
            .chain(all("integrations", "i:"))
            .filter(|(_, m)| !ha.contains(&m["group_id"].to_string()))
            .map(|(p, m)| {
                let on = num.is_some() && m["group_id"].as_i64() == num;
                (p, m, RwSignal::new(on))
            })
            .collect()
    });
    open_modal(a, move || {
        let (id, l2) = (id.clone(), list.clone());
        let new = id.is_empty();
        view! {
            {x_head(if new { t("Nouvelle catégorie", "New category") } else { t("Modifier la catégorie", "Edit the category") }, move || a.close())}
            <div class="row nowrap">{(!new).then(|| crate::images::icon_button(a, format!("group:{id}"), crate::images::drawn("folder"), name.get_untracked(), |a| a.close()))}<div class="grow">{field(t("Nom", "Name"), name, "text", "Média")}</div></div>
            <h3>{t("Couleur", "Color")}</h3><div class="row">{(0..=5).map(|c| view! { <button type="button" class="dot" data-k=c.to_string() aria-pressed=move || (color.get() == c).to_string() aria-label=format!("{} {}", t("Couleur", "Color"), c + 1) on:click=move |_| color.set(c)></button> }).collect_view()}</div>
            <h3>{t("Ses machines", "Its machines")}</h3>{list.iter().map(|(_, m, on)| check(text_of(&m["name"]), *on)).collect_view()}
            {footer(t("Enregistrer", "Save"), move || { let (id, l) = (id.clone(), l2.clone()); async move {
                let b = json!({"name": name.get_untracked().trim(), "color": color.get_untracked(), "type": "cat"});
                let i = if new { a.config("POST", "/api/groups", b).await?["id"].to_string() } else { a.config("PATCH", &format!("/api/groups/{id}"), b).await?; id };
                for (p, m, on) in l {
                    let i = i.parse::<i64>().ok();
                    let (was, on) = (m["group_id"].as_i64() == i, on.get_untracked());
                    if was == on { continue; }
                    let g = if on { json!(i) } else { Value::Null };
                    if p.is_empty() {
                        a.config("PATCH", &format!("/api/machines/{}", text_of(&m["id"])), json!({"name": m["name"], "ssh_port": m["ssh_port"], "thresholds": m["thresholds"], "host_instance": m["host_instance"], "vmid": m["vmid"], "group_id": g})).await?;
                    } else {
                        let c = &m["config"];
                        a.config("PATCH", &format!("/api/integrations/{}", m["id"]), json!({"name": m["name"], "secret": "", "group_id": g, "active": m["active"] != 0, "config": keep(c)})).await?;
                    }
                }
                a.close();
                a.say(t("Enregistré. Choisis « Grouper par : Catégorie » pour la voir.", "Saved. Choose \"Group by: Category\" to see it."));
                Ok(())
            } })}
        }
    });
}

fn drawer(a: App, l: List, k: String, go: Power) -> AnyView {
    if let Some(i) = k.strip_prefix("i:") {
        return server_drawer(a, l, &k, i.to_owned(), go);
    }
    let vm = a.view.with_untracked(|v| vm_of(v, &k));
    if k.starts_with("g:") {
        let Some((i, g)) = vm else { return ().into_any() };
        let k2 = k.clone();
        let more =
            view! { <button type="button" class="primary" on:click=move |_| relate(a, &k2)>{t("Relier cette machine", "Connect this machine")}</button> }
                .into_any();
        let at = format!("{}/{}", i["id"], g["vmid"]);
        let ask = move || a.view.with(|v| v["integrations"].as_array().into_iter().flatten().find(|x| x["maybe"] == at.as_str()).and_then(|x| same_one(a, x)));
        return view! {
            {drawer_head(l, &k, go, ().into_any(), more)}
            {ask}
            <p class="note">{t("Proxmox la connaît, mais elle n'est pas encore reliée : pas de dockers, de journaux ni de terminal d'ici.", "Proxmox knows it, but it is not connected yet: no containers, logs or terminal from here.")}</p>
            <section><div class="recap-line"><span class="muted">"Proxmox"</span><span>{format!("{} · {}", text_of(&i["name"]), g["vmid"])}</span></div>
                <div class="recap-line"><span class="muted">{t("Donné", "Given")}</span><span>{format!("{} {} · {}", g["maxcpu"], t("cœurs", "cores"), g["maxmem"].as_f64().map(bytes).unwrap_or_default())}</span></div></section>
            {trends([(t("Processeur", "CPU"), "cpu", "%"), (t("Mémoire", "Memory"), "mem", "%"), (t("Réseau", "Network"), "net", "B")].map(|(n, k, u)| (n.to_owned(), format!("proxmox:{}:vm:{}:{k}", i["id"], g["vmid"]), u)).into())}
        }.into_any();
    }
    let given = vm.map(|(i, g)| {
        let i2 = i.clone();
        view! {
            <div class="recap-line"><span class="muted">"Proxmox"</span><span>{format!("{} · {} {}", text_of(&i["name"]), g["vmid"], text_of(&g["name"]))}</span></div>
            <div class="recap-line"><span class="muted">{t("Donné", "Given")}</span><span>{format!("{} {} · {}", g["maxcpu"], t("cœurs", "cores"), g["maxmem"].as_f64().map(bytes).unwrap_or_default())}</span></div>
            {(i["config"]["power"] != true).then(|| view! { <p><button type="button" class="link" on:click=move |_| power_key(a, &i2)>{t("Régler la clé pour l'allumer et l'éteindre", "Set the key to turn it on and off")}</button></p> })}
        }
    }).into_any();
    let k2 = k.clone();
    let gone = view! { <button type="button" class="danger" on:click=move |_| erase_many(a, l, vec![k2.clone()])>{t("Retirer", "Remove")}</button> }.into_any();
    crate::machine::drawer(a, l, k, go, given, gone)
}

/// Panneau de Proxmox, d'OPNsense ou de TrueNAS.
fn server_drawer(a: App, l: List, k: &str, id: String, go: Power) -> AnyView {
    let id: Option<i64> = id.parse().ok();
    let find = move |v: &Value| v["integrations"].as_array().into_iter().flatten().find(|i| id.is_some() && i["id"].as_i64() == id).cloned();
    let i = Memo::new(move |_| a.view.with(find));
    let Some(i0) = i.get_untracked() else { return ().into_any() };
    let pve = i0["type"] == "proxmox";
    let k2 = k.to_owned();
    let more = view! {
        {move || i.with(|i| i.as_ref().is_some_and(|i| i["type"] != "proxmox" && i["active"] != 0)).then(|| view! { <button type="button" on:click=move |_| if let Some(i) = i.get_untracked() { crate::home::pin(a, format!("{}:{}", text_of(&i["type"]), i["id"]), text_of(&i["name"])) }>{t("Mettre sur l'accueil", "Put on home page")}</button> })}
        <button type="button" on:click=move |_| if let Some(i) = i.get_untracked() { edit_instance(a, Some(i), "") }>"Config"</button>
        <button type="button" on:click=move |_| if let Some(x) = i.get_untracked() { let i = free(|| Memo::new(move |_| a.view.with(find))); panel(a, text_of(&x["name"]), move || view! { {move || i.with(|i| i.as_ref().map(instance))} }) }>{t("Tous les détails", "All details")}</button>
        {pve.then(|| view! { <button type="button" on:click=move |_| if let Some(i) = i.get_untracked() { power_key(a, &i) }>{t("Clé pour allumer et éteindre", "Key to turn on and off")}</button> })}
        <button type="button" class="danger" on:click=move |_| erase_many(a, l, vec![k2.clone()])>{t("Retirer", "Remove")}</button>
    }.into_any();
    let agents = Memo::new(move |_| a.view.with(|v| find(v).map(|i| hosts(v, &i).iter().map(|m| text_of(&m["id"])).collect::<Vec<_>>()).unwrap_or_default()));
    view! {
        {drawer_head(l, k, go, ().into_any(), more)}
        {move || i.with(|i| i.as_ref().map(|i| {
            let (l, d) = (&i["live"], &i["live"]["data"]);
            let list = |k: &str| d[k].as_array().cloned().unwrap_or_default();
            view! {
                {same_one(a, i)}
                {l["error"].as_str().filter(|_| !matches!(i["power"].as_str(), Some("off" | "starting" | "stopping" | "restarting" | "wall"))).map(|e| view! { <p class="note bad">{explain(e)}</p> })}
                {a.view.with(|v| wall_vm(v, i)).map(|(p, g)| view! { <section><div class="recap-line"><span class="muted">"Proxmox"</span><span>{format!("{} · {} {}", text_of(&p["name"]), g["vmid"], text_of(&g["name"]))}</span></div>
                    <div class="recap-line"><span class="muted">{t("Donné", "Given")}</span><span>{format!("{} {} · {}", g["maxcpu"], t("cœurs", "cores"), g["maxmem"].as_f64().map(bytes).unwrap_or_default())}</span></div>
                    {(p["config"]["power"] != true).then(|| { let p = p.clone(); view! { <p><button type="button" class="link" on:click=move |_| power_key(a, &p)>{t("Régler la clé pour l'allumer et l'éteindre", "Set the key to turn it on and off")}</button></p> } })}</section> })}
                {(i["type"] == "opnsense" && l["ok"] == true && d["memory"].is_null()).then(|| view! { <p class="small muted">{t("Pour voir sa mémoire et son disque, ajoute le privilège « Lobby: Dashboard » à infra-ro dans OPNsense. Le chiffre de Proxmox est la mémoire prise sur l'hôte, pas celle utilisée.", "To see its memory and disk, add the \"Lobby: Dashboard\" privilege to infra-ro in OPNsense. Proxmox only knows the memory taken on the host, not what is used.")}</p> })}
                {used(t("Mémoire", "Memory"), &d["memory"]["used"], &d["memory"]["total"], 101.0)}
                <section>{list("nodes").iter().map(|n| view! { {n["cpu"].as_f64().map(|c| meter(format!("{} · {}", text_of(&n["node"]), t("processeur", "CPU")), c * 100.0, format!("{:.0} %", c * 100.0), false))}{used(t("Mémoire", "Memory"), &n["mem"], &n["maxmem"], 101.0)} }).collect_view()}
                    {list("storages").iter().map(|s| used(text_of(&s["storage"]), &s["disk"], &s["maxdisk"], crate::parts::store_limit(i, s))).collect_view()}
                    {list("pools").iter().map(|p| view! { <div class="recap-line wide2"><span>{text_of(&p["name"])}</span>{badge(if crate::facts::pool_bad(p) { "critical" } else { "good" }, crate::facts::pool_word(p))}</div>{used(t("Rempli", "Full"), &p["used"], &p["size"], limit(&i["config"]["limits"], "*storage", &text_of(&p["name"]), &Value::Null))} }).collect_view()}
                    {list("alerts").iter().map(|x| view! { <p class="note bad">{text_of(&x["text"])}</p> }).collect_view()}
                    {list("gateways").iter().map(|g| view! { <div class="recap-line wide2"><span>{text_of(&g["name"])}</span><span class="row tight">{if g["up"] == true { badge("good", t("en ligne", "online")) } else { badge("critical", t("hors ligne", "offline")) }}<span class="num small muted">{g["delay"].as_f64().map(|v| format!("{v:.1} ms"))}</span></span></div> }).collect_view()}</section>
            }
        }))}
        {trends(series(std::slice::from_ref(&i0), i0["type"].as_str().unwrap_or("")).into_iter().chain(a.view.with_untracked(|v| hosts(v, &i0).into_iter().flat_map(crate::machine::extra).collect::<Vec<_>>())).collect())}
        {move || agents.get().into_iter().map(|m| crate::machine::inside(a, l, m)).collect_view()}
    }.into_any()
}

/// « · /data » : un autre disque que le principal dit lequel il est.
pub fn elsewhere(d: &Value) -> String {
    Some(text_of(&d["mount"])).filter(|m| m != "/").map(|m| format!(" · {m}")).unwrap_or_default()
}

fn ratio(d: &Value) -> f64 {
    d["used"].as_f64().zip(d["size"].as_f64()).map_or(0.0, |(u, s)| if s > 0.0 { u / s } else { 0.0 })
}

pub fn containers(live: &Value) -> Vec<&Value> {
    let st = &live["data"]["stacks"];
    let inner = st["stacks"].as_array().into_iter().flatten().flat_map(|s| s["containers"].as_array().into_iter().flatten());
    inner.chain(st["other"].as_array().into_iter().flatten()).collect()
}

// --- alertes -------------------------------------------------------------------

fn alert_line(a: App, x: &Value) -> AnyView {
    let id = x["id"].to_string();
    let link = text_of(&x["link"]);
    let can_ack = x["resolved"].is_null() && x["acked"].is_null();
    view! {
        <div class="row">
            {severity(x["severity"].as_i64().unwrap_or(0))}
            <a href=if link.starts_with('/') { link } else { "/alerts".into() }>{text_of(&x["title"])}</a>
            <span class="muted small">{when(&x["opened"])}</span>
            {can_ack.then(|| view! { <span class="push">{button(t("J'ai vu", "Acknowledge"), "link", move || { let id = id.clone(); async move { a.post(&format!("/api/alerts/{id}/ack"), Value::Null).await?; a.refresh().await; Ok(()) } })}</span> })}
        </div>
    }.into_any()
}

pub fn alerts() -> impl IntoView {
    let a = app();
    let all = RwSignal::new(Vec::<Value>::new());
    let open = part(a, "alerts");
    Effect::new(move |_| {
        // Lire la valeur : « track » seul ne calcule jamais le mémo, donc ne
        // l'abonne à rien, et la page resterait figée.
        open.with(|_| ());
        spawn_local(async move {
            if let Ok(v) = a.get("/api/alerts?limit=300").await {
                all.set(v.as_array().cloned().unwrap_or_default());
            }
        });
    });
    let list = move |ended: bool| {
        let v: Vec<Value> = all.with(|l| l.iter().filter(|x| x["resolved"].is_null() != ended).cloned().collect());
        if v.is_empty() {
            return view! { <p class="muted">{t("Rien ici.", "Nothing here.")}</p> }.into_any();
        }
        v.into_iter()
            .map(|x| view! { {alert_line(a, &x)}{x["body"].as_str().filter(|b| !b.is_empty()).map(|b| view! { <pre>{b.to_owned()}</pre> })} })
            .collect_view()
            .into_any()
    };
    view! {
        {head(t("Alertes", "Alerts"), ())}
        <div class="card" data-c=move || if open.with(Vec::is_empty) { "1" } else { "3" }><h2>{t("En cours", "Open")}</h2>{move || list(false)}</div>
        <div class="card"><h2>{t("Historique", "History")}</h2>{move || list(true)}</div>
    }
}

// --- serveurs reliés -------------------------------------------------------------

/// Courbes d'un type de serveur : une par nœud Proxmox, une par passerelle.
fn series(l: &[Value], kind: &str) -> Vec<(String, String, &'static str)> {
    let mut out = Vec::new();
    for i in l.iter().filter(|i| i["type"] == kind) {
        let key = format!("{kind}:{}", i["id"]);
        let d = &i["live"]["data"];
        if kind == "truenas" && d["cpu"].is_number() {
            out.push((t("Processeur", "CPU").to_owned(), format!("{key}:cpu"), "%"));
        }
        for p in d["pools"].as_array().into_iter().flatten().map(|p| text_of(&p["name"])) {
            out.push((format!("{p} · {}", t("rempli", "full")), format!("{key}:pool:{p}"), "%"));
        }
        if d["memory"].is_object() {
            out.push((t("Mémoire", "Memory").to_owned(), format!("{key}:mem"), "%"));
        }
        for n in d["nodes"].as_array().into_iter().flatten().map(|n| text_of(&n["node"])) {
            out.push((format!("{n} · CPU"), format!("{key}:node:{n}:cpu"), "%"));
            out.push((format!("{n} · {}", t("mémoire", "memory")), format!("{key}:node:{n}:mem"), "%"));
        }
        for g in d["gateways"].as_array().into_iter().flatten().map(|g| text_of(&g["name"])) {
            out.push((format!("{g} · {}", t("délai", "delay")), format!("{key}:gw:{g}:delay"), "ms"));
        }
    }
    out
}

fn instance(i: &Value) -> AnyView {
    let (l, d) = (&i["live"], &i["live"]["data"]);
    let rows = |k: &str| d[k].as_array().cloned().unwrap_or_default();
    let (guests, stores, tasks, gw) = (rows("guests"), rows("storages"), rows("tasks"), rows("gateways"));
    let (vpn, wg, carp) = (rows("openvpn"), rows("wireguard"), rows("carp"));
    let fw = d["firmware"].clone();
    let node = d["node"].clone();
    view! {
        <div class="card">
            <div class="row between"><h2><a class="plain" href=format!("/machines/i:{}", i["id"])>{text_of(&i["name"])}</a></h2>{if i["active"] == 0 { badge("", t("En pause", "Paused")) } else { source_badge(l) }}</div>
            {l["error"].as_str().map(|e| view! { <p class="note bad">{e.to_owned()}</p> })}
            {(!guests.is_empty()).then(|| view! { <h3>{t("Machines virtuelles et conteneurs", "Guests")}</h3><div class="scroll"><table><thead><tr><th>"ID"</th><th>{t("Nom", "Name")}</th><th>{t("État", "State")}</th><th>"CPU"</th><th>{t("Mémoire", "Memory")}</th><th>{t("En marche depuis", "Uptime")}</th></tr></thead><tbody>
                {guests.iter().map(|g| { let on = g["status"] == "running"; view! { <tr><td class="num">{g["vmid"].to_string()}</td><td>{text_of(&g["name"])}</td><td>{badge(if on { "good" } else if g["onboot"] == true { "critical" } else { "" }, word(&text_of(&g["status"])))}</td><td class="num">{g["cpu"].as_f64().filter(|_| on).map(|c| format!("{:.0} %", c * 100.0))}</td><td class="num">{g["mem"].as_f64().filter(|_| on).map(|m| format!("{} / {}", bytes(m), bytes(g["maxmem"].as_f64().unwrap_or(0.0))))}</td><td class="num">{g["uptime"].as_i64().filter(|_| on).map(span)}</td></tr> } }).collect_view()}
            </tbody></table></div> })}
            {(!stores.is_empty()).then(|| view! { <h3>{t("Stockages", "Storage")}</h3><div class="grid">{stores.iter().map(|s| view! { <div>{used(text_of(&s["storage"]), &s["disk"], &s["maxdisk"], crate::parts::store_limit(i, s))}</div> }).collect_view()}</div> })}
            {(!gw.is_empty()).then(|| view! { <h3>{t("Passerelles", "Gateways")}</h3><div class="scroll"><table><thead><tr><th>{t("Nom", "Name")}</th><th>{t("État", "State")}</th><th>{t("Délai", "Delay")}</th><th>{t("Perte", "Loss")}</th></tr></thead><tbody>
                {gw.iter().map(|g| view! { <tr><td>{text_of(&g["name"])}</td><td>{if g["up"] == true { badge("good", t("en ligne", "online")) } else { badge("critical", t("hors ligne", "offline")) }}</td><td class="num">{g["delay"].as_f64().map(|v| format!("{v:.1} ms"))}</td><td class="num">{g["loss"].as_f64().map(|v| format!("{v:.1} %"))}</td></tr> }).collect_view()}
            </tbody></table></div> })}
            {node.as_object().filter(|n| !n.is_empty()).map(exporter)}
            {(!rows("disks").is_empty()).then(|| view! { <h3>{t("Disques", "Disks")}</h3><div class="scroll"><table><thead><tr><th>{t("Nom", "Name")}</th><th>{t("Modèle", "Model")}</th><th>{t("Taille", "Size")}</th><th>"Pool"</th><th>"°C"</th></tr></thead><tbody>
                {rows("disks").iter().map(|k| view! { <tr><td>{text_of(&k["name"])}</td><td>{text_of(&k["model"])}</td><td class="num">{k["size"].as_f64().map(bytes)}</td><td>{text_of(&k["pool"])}</td><td class="num">{k["temp"].as_f64().map(|t| format!("{t:.0}"))}</td></tr> }).collect_view()}
            </tbody></table></div> })}
            {(!rows("apps").is_empty()).then(|| view! { <h3>{t("Applications", "Apps")}</h3><div class="scroll"><table><tbody>
                {rows("apps").iter().map(|x| view! { <tr><td>{text_of(&x["name"])}</td><td>{badge(match x["state"].as_str() { Some("RUNNING") => "good", Some("CRASHED" | "ERROR") => "critical", _ => "" }, crate::facts::app_word(x))}</td><td>{text_of(&x["version"])}</td><td>{(x["update"] == true).then(|| t("mise à jour disponible", "update available"))}</td></tr> }).collect_view()}
            </tbody></table></div> })}
            {d["update"].as_str().map(|v| view! { <p class="small muted">{format!("TrueNAS {v} · {}", t("mise à jour disponible", "update available"))}</p> })}
            {(!vpn.is_empty() || !wg.is_empty()).then(|| view! { <h3>"VPN"</h3><div class="row">
                {vpn.iter().map(|v| badge(if v["status"] == "connected" || v["status"] == "ok" { "good" } else { "critical" }, text_of(&v["name"]))).collect_view()}
                {wg.iter().map(|v| badge(if v["status"] == "online" { "good" } else { "" }, text_of(&v["name"]))).collect_view()}
            </div> })}
            {(!carp.is_empty()).then(|| view! { <h3>"CARP"</h3><div class="row">{carp.iter().map(|v| badge("", format!("{} {}", text_of(&v["subnet"]), text_of(&v["status_txt"])))).collect_view()}</div> })}
            {fw["version"].as_str().map(|v| view! { <p class="small muted">"OPNsense "{v.to_owned()}{fw["updates"].as_i64().filter(|n| *n > 0).map(|n| format!(" · {n} {}", t("paquets à mettre à jour", "package updates")))}</p> })}
            {(!tasks.is_empty()).then(|| view! { <details><summary>{t("Tâches récentes", "Recent tasks")}</summary><div class="scroll"><table><tbody>
                {tasks.iter().map(|k| { let s = text_of(&k["status"]); view! { <tr><td>{when(&k["start"])}</td><td>{text_of(&k["type"])}" "{text_of(&k["id"])}</td><td>{badge(if s == "OK" { "good" } else if s.is_empty() { "" } else { "critical" }, if s.is_empty() { t("en cours", "running").into() } else { s })}</td></tr> } }).collect_view()}
            </tbody></table></div></details> })}
        </div>
    }.into_any()
}

/// Quelques chiffres de node_exporter, quand il est réglé.
fn exporter(n: &serde_json::Map<String, Value>) -> AnyView {
    let g = |k: &str| n.iter().find(|(x, _)| x.split('{').next() == Some(k)).and_then(|x| x.1.as_f64());
    let size = g("node_memory_size_bytes");
    let mem = size.map(|s| json!((s - g("node_memory_free_bytes").unwrap_or(0.0) - g("node_memory_inactive_bytes").unwrap_or(0.0)).max(0.0)));
    let hot = n.iter().filter(|(k, _)| k.starts_with("node_cpu_temperature_celsius")).filter_map(|x| x.1.as_f64()).fold(f64::NAN, f64::max);
    let up = g("node_boot_time_seconds").map(|b| crate::core::now() - b as i64).filter(|u| *u > 0);
    view! {
        <h3>{t("Machine", "Host")}</h3>
        {mem.and_then(|m| used(t("Mémoire", "Memory"), &m, &json!(size), 101.0))}
        <p class="small num">{g("node_load1").map(|l| format!("{} {l:.2}", t("charge", "load")))}{(!hot.is_nan()).then(|| format!(" · CPU {hot:.0} °C"))}{up.map(|u| format!(" · {} {}", t("en marche depuis", "up for"), span(u)))}</p>
    }
    .into_any()
}

/// Empreinte écrite comme dans Firefox, Proxmox et OPNsense : `AB:CD:…`.
fn pairs(hex: &str) -> String {
    let up: Vec<char> = hex.to_ascii_uppercase().chars().collect();
    up.chunks(2).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(":")
}

/// `kind` : ce qu'on ajoute, quand `old` est vide.
pub fn edit_instance(a: App, old: Option<Value>, kind: &'static str) {
    free(|| instance_form(a, old, kind, Value::Null));
}

/// Relier un OPNsense ou un TrueNAS en partant de sa VM : le lien est déjà connu.
pub fn from_vm(a: App, i: i64, g: &Value, kind: &'static str) {
    let near = g["near"].as_str().or_else(|| g["ip"].as_str()).map(|x| format!("https://{x}"));
    let o = json!({"name": g["name"], "config": {"url": near, "vm": format!("{i}/{}", g["vmid"])}});
    free(|| instance_form(a, None, kind, o));
}

/// `first` : ce qu'on sait déjà d'un nouveau.
fn instance_form(a: App, old: Option<Value>, kind: &'static str, first: Value) {
    let o = old.clone().unwrap_or(first);
    let new = old.is_none();
    let s = |v: &Value| RwSignal::new(text_of(v));
    let kind = RwSignal::new(if new { kind.to_owned() } else { text_of(&o["type"]) });
    let (name, url, fp, sec, exp) =
        (s(&o["name"]), s(&o["config"]["url"]), RwSignal::new(pairs(&text_of(&o["config"]["fingerprint"]))), Text::default(), s(&o["config"]["node_exporter"]));
    let (seen, force) = (RwSignal::new(false), RwSignal::new(false));
    let id = o["id"].to_string();
    let group = s(&o["group_id"]);
    let vm = s(&o["config"]["vm"]);
    let mut opts = vec![
        (String::new(), t("Automatique", "Automatic").to_owned()),
        ("none".into(), t("Aucune : ce n'est pas une VM d'ici", "None: it is not a VM from here").to_owned()),
    ];
    opts.extend(vms(a));
    let mut groups = groups(a);
    // OPNsense peut aussi être dans un groupe « haute disponibilité ».
    a.view.with_untracked(|v| {
        groups.extend(
            v["groups"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|g| g["type"] == "ha")
                .map(|g| (g["id"].to_string(), format!("{} (CARP)", text_of(&g["name"])))),
        )
    });
    let active = RwSignal::new(o["active"] != 0);
    // Passerelles connues, plus celles déjà choisies mais absentes en ce moment.
    let list = |v: &Value, k: Option<&str>| v.as_array().into_iter().flatten().map(|x| text_of(k.map_or(x, |k| &x[k]))).collect::<Vec<_>>();
    let watch = RwSignal::new(list(&o["config"]["watch"], None));
    let mut gws = list(&o["live"]["data"]["gateways"], Some("name"));
    gws.extend(watch.get_untracked());
    let mut seen_gw = HashSet::new();
    gws.retain(|g| seen_gw.insert(g.clone()));
    let with = RwSignal::new(false);
    let host = StoredValue::new(o.clone());
    let limits = match o["type"].as_str().filter(|_| !new) {
        Some("proxmox") => Some(crate::limits::proxmox(&o)),
        Some("truenas") => Some(crate::limits::truenas(&o)),
        _ => None,
    };
    let brand = match kind.get_untracked().as_str() {
        "proxmox" => "Proxmox",
        "truenas" => "TrueNAS",
        _ => "OPNsense",
    };
    let body = move || json!({"type": kind.get_untracked(), "name": name.get_untracked(), "secret": sec.get_untracked(), "force": force.get_untracked(), "config": {"url": url.get_untracked(), "fingerprint": fp.get_untracked(), "node_exporter": exp.get_untracked(), "watch": watch.get_untracked(), "vm": vm.get_untracked()}});
    open_modal(a, move || {
        let (id, groups, gws, opts) = (id.clone(), groups.clone(), gws.clone(), opts.clone());
        view! {
            {x_head(format!("{} {}", if new { t("Relier", "Connect") } else { t("Config de", "Settings of") }, if !new { name.get_untracked() } else { brand.to_owned() }), move || a.close())}
            {move || (new && kind.get() == "proxmox").then(|| view! { <div class="ways" role="radiogroup" aria-label=t("Comment le relier", "How to connect it")>{[
                (false, t("Clé API seule", "API key only"), t("Le plus simple : rien à installer sur Proxmox.", "The simplest: nothing to install on Proxmox.")),
                (true, t("Clé API et agent", "API key and agent"), t("Ajoute la charge de chaque cœur. Un petit programme en lecture seule tourne sur Proxmox.", "Adds the load of each core. A small read-only program runs on Proxmox.")),
            ].map(|(on, n, h)| view! { <button type="button" class="part-of pick-kind" role="radio" class:primary=move || with.get() == on aria-checked=move || (with.get() == on).to_string() on:click=move |_| with.set(on)><span class="grow"><b>{n}</b><br /><span class="small">{h}</span></span></button> }).collect_view()}</div> })}
            <details open=new><summary>{t("Créer la clé en lecture seule", "Create the read-only key")}</summary>
                {move || if kind.get() == "proxmox" { view! { <pre>"pveum user add infra@pve\npveum acl modify / --users infra@pve --roles PVEAuditor\npveum user token add infra@pve dash --privsep 1\npveum acl modify / --tokens 'infra@pve!dash' --roles PVEAuditor"</pre><p class="small">{t("Secret : infra@pve!dash=VALEUR", "Secret: infra@pve!dash=VALUE")}</p> }.into_any() } else if kind.get() == "truenas" { view! { <ol class="small">
                    <li>{t("Dans TrueNAS : Credentials, Users, Add. Nom « infra-ro », un long mot de passe au hasard, « TrueNAS Access » coché, avec le rôle « Readonly Admin ». Ni SMB, ni SSH, ni sudo.", "In TrueNAS: Credentials, Users, Add. Name \"infra-ro\", a long random password, \"TrueNAS Access\" ticked, with the role \"Readonly Admin\". No SMB, SSH or sudo.")}</li>
                    <li>{t("Clique sur la ligne d'infra-ro, puis « Add API Key ». TrueNAS ne montre la clé qu'une fois.", "Click infra-ro's row, then \"Add API Key\". TrueNAS shows the key only once.")}</li>
                </ol><p class="small">{t("Secret : infra-ro:CLÉ. Une clé qui peut changer quelque chose est refusée.", "Secret: infra-ro:KEY. A key that can change anything is refused.")}</p> }.into_any() } else { view! { <p class="small">{t("Système, Accès, Utilisateurs : crée « infra-ro » avec seulement : Status: Gateways, Status: OpenVPN, VPN: WireGuard, Interfaces: Virtual IPs: Status, System: Firmware, Lobby: Dashboard (pour la mémoire et le disque), Reporting: Traffic (pour le trafic). Puis crée une clé d'API. Secret : CLÉ:SECRET", "System, Access, Users: create \"infra-ro\" with only: Status: Gateways, Status: OpenVPN, VPN: WireGuard, Interfaces: Virtual IPs: Status, System: Firmware, Lobby: Dashboard (for memory and disk), Reporting: Traffic (for traffic). Then create an API key. Secret: KEY:SECRET")}</p> }.into_any() }}
            </details>
            {field(t("Nom", "Name"), name, "text", "")}
            {field(t("Adresse", "Address"), url, "url", if kind.get_untracked() == "proxmox" { "https://pve.example.com:8006" } else { "https://192.0.2.1" })}
            <p class="small muted">{t("L'adresse que le serveur du dashboard peut joindre. Celle de ton PC peut être différente, surtout pour un pare-feu : il en a une par réseau.", "The address the dashboard's server can reach. The one from your PC may differ, above all for a firewall: it has one per network.")}</p>
            <div class="row between"><span class="muted small">{t("Empreinte du certificat", "Certificate fingerprint")}</span>
                {button(t("Lire le certificat", "Read the certificate"), "", move || async move { let r = a.config("POST", "/api/fingerprint", json!({"url": url.get_untracked()})).await?; fp.set(pairs(&text_of(&r["fingerprint"]))); seen.set(true); Ok(()) })}</div>
            {field("SHA-256", fp, "text", "")}
            {move || seen.get().then(|| view! { <p class="note">{t("Compare cette empreinte avec celle affichée sur la machine elle-même (Proxmox : nœud, Certificats). Elle sera la seule acceptée ensuite.", "Compare this fingerprint with the one shown on the machine itself (Proxmox: node, Certificates). Only this one will be accepted from now on.")}</p> })}
            {field(if new { "Secret" } else { t("Secret (vide : inchangé)", "Secret (empty: unchanged)") }, sec, "password", "")}
            {move || (kind.get() == "opnsense").then(|| field(t("Adresse node_exporter (option)", "node_exporter address (optional)"), exp, "url", "http://192.0.2.1:9100/metrics"))}
            {(kind.get_untracked() != "proxmox" && opts.len() > 2).then(|| select(t("Sa VM dans Proxmox", "Its VM in Proxmox"), vm, opts))}
            {new.then(|| check(t("Ajouter même si elle ne répond pas encore", "Add even if it does not answer yet"), force))}
            {(!gws.is_empty()).then(|| view! { <h3>{t("Passerelles à surveiller", "Gateways to watch")}</h3><p class="small muted">{t("Rien de coché : toutes. Une passerelle de secours normalement éteinte n'a pas à être cochée.", "Nothing ticked: all. A backup gateway that is normally off does not need ticking.")}</p>
                {gws.into_iter().map(|g| { let (g1, g2) = (g.clone(), g.clone()); view! { <label class="check"><input type="checkbox" prop:checked=move || watch.with(|w| w.contains(&g1)) on:change:target=move |e| { let on = e.target().checked(); watch.update(|w| { w.retain(|x| *x != g2); if on { w.push(g2.clone()); } }) } />{g}</label> } }).collect_view()} })}
            {(!new && kind.get_untracked() == "proxmox").then(|| host_agents(a, &host.get_value()))}
            {limits.map(|l| view! { <h3>{format!("{} {brand}", t("Alertes de ce", "Alerts for this"))}</h3>{l.show()} })}
            {(!new).then(|| check(t("Active", "Active"), active))}
            {(!new && groups.len() > 1).then(|| select(t("Catégorie", "Category"), group, groups))}
            <div class="row">{button(t("Tester", "Test"), "", move || async move { a.config("POST", "/api/integrations/test", body()).await?; a.say(t("Connexion réussie, lecture seule confirmée.", "Connected, read-only confirmed.")); Ok(()) })}</div>
            <p></p>
            {footer(t("Enregistrer", "Save"), move || { let id = id.clone(); async move {
                if new {
                    let r = a.config("POST", "/api/integrations", body()).await?;
                    if with.get_untracked() && kind.get_untracked() == "proxmox" {
                        a.refresh().await;
                        crate::add::on_proxmox(a, &json!({"id": r["id"], "name": name.get_untracked(), "config": {"url": url.get_untracked()}}));
                        return Ok(());
                    }
                } else { let mut b = body(); b["group_id"] = json!(group.get_untracked().parse::<i64>().ok()); b["active"] = json!(active.get_untracked()); if let Some(l) = limits { b["limits"] = l.read()?; } a.config("PATCH", &format!("/api/integrations/{id}"), b).await?; }
                a.close();
                Ok(())
            } })}
        }
    });
}

/// Dans la config d'un Proxmox : ses agents, et de quoi en ajouter un.
fn host_agents(a: App, i: &Value) -> impl IntoView + use<> {
    let have: Vec<(String, String)> = a.view.with_untracked(|v| {
        let l = v["machines"].as_array().into_iter().flatten();
        l.filter(|m| m["mode"] == "proxmox" && m["host_instance"] == i["id"]).map(|m| (text_of(&m["id"]), text_of(&m["name"]))).collect()
    });
    let i = i.clone();
    view! {
        <h3>{t("Agent sur Proxmox (option)", "Agent on Proxmox (optional)")}</h3>
        {have.iter().map(|(id, n)| view! { <p><a href=format!("/machines/{id}") on:click=move |_| a.close()>{n.clone()}</a></p> }).collect_view()}
        <p class="small muted">{t("Il ajoute la charge de chaque cœur, que la clé ne donne pas. Il lit seulement : aucune action et aucun terminal, même si le dashboard est piraté. Un agent par serveur du cluster.", "It adds the load of each core, which the key does not give. It only reads: no action and no terminal, even if the dashboard is hacked. One agent per server in the cluster.")}</p>
        <button type="button" on:click=move |_| crate::add::on_proxmox(a, &i)>{t("Ajouter l'agent", "Add the agent")}</button>
    }
}

// --- réseau ----------------------------------------------------------------------

/// Les sites surveillés, dans les Réglages. Leurs courbes sont des blocs de l'accueil.
pub fn probes(a: App) -> impl IntoView {
    let list = part(a, "probes");
    let past = Memo::new(move |_| a.feed("/api/alerts?limit=300", 60.0).get());
    let form = move |old: Option<Value>| {
        let o = old.clone().unwrap_or(json!({"status": 200}));
        let s = |k: &str| RwSignal::new(text_of(&o[k]));
        let (name, url, st, fp, on) = (s("name"), s("url"), s("status"), s("fingerprint"), RwSignal::new(o["active"] != 0));
        let id = old.map(|o| o["id"].to_string());
        open_modal(a, move || {
            let (id, new) = (id.clone(), id.is_none());
            view! {
                <h2>{if new { t("Nouvelle sonde", "New probe") } else { t("Modifier la sonde", "Edit the probe") }}</h2>
                {field(t("Nom", "Name"), name, "text", "")}{field(t("Adresse", "Address"), url, "url", "https://service.example.com/health")}
                {field(t("Code HTTP attendu", "Expected HTTP status"), st, "number", "200")}{field(t("Empreinte SHA-256 si le certificat est auto-signé (option)", "SHA-256 fingerprint if self-signed (optional)"), fp, "text", "")}
                {(!new).then(|| check(t("Active", "Active"), on))}
                {footer(if new { t("Ajouter", "Add") } else { t("Enregistrer", "Save") }, move || { let id = id.clone(); async move {
                    let b = json!({"name": name.get_untracked(), "url": url.get_untracked(), "status": st.get_untracked().parse::<i64>().unwrap_or(0), "fingerprint": fp.get_untracked(), "active": on.get_untracked()});
                    match id { None => a.config("POST", "/api/probes", b).await?, Some(i) => a.config("PATCH", &format!("/api/probes/{i}"), b).await? };
                    a.close();
                    Ok(())
                } })}
            }
        });
    };
    let edit = move |old| free(|| form(old));
    view! {
        <div class="card"><div class="row between"><h2>{t("Sites surveillés", "Watched sites")}</h2><button type="button" on:click=move |_| edit(None)>{t("Ajouter une sonde", "Add a probe")}</button></div>
        <p class="muted small">{t("Une requête à intervalle régulier vers chaque adresse. Une alerte s'ouvre si la réponse n'est pas celle attendue. Un trait par jour, sur 30 jours : les grands traits sont des coupures.", "Each address is requested regularly. An alert opens if the answer is not the expected one. One mark per day, over 30 days: tall marks are outages.")}" "{t("Pour les voir sur l'accueil : « Modifier l'accueil », « Ajouter », Général.", "To see them on the home page: \"Edit home page\", \"Add\", General.")}</p>
        <div class="scroll"><table><tbody>{move || past.with(|past| list.with(|l| l.iter().map(|p| { let (id, copy, gone) = (p["id"].to_string(), p.clone(), text_of(&p["name"])); view! { <tr><td>{if p["active"] == 0 { badge("", t("En pause", "Paused")) } else { source_badge(&p["live"]) }}</td><td><b>{text_of(&p["name"])}</b><div class="muted small">{text_of(&p["url"])}</div>{p["live"]["error"].as_str().map(|e| view! { <div class="small">{e.to_owned()}</div> })}</td><td>{crate::parts::strip(&crate::parts::past(p, past))}</td><td class="num">{p["live"]["data"]["ms"].as_i64().map(|m| format!("{m} ms"))}</td><td><button type="button" class="link" on:click=move |_| edit(Some(copy.clone()))>{t("Modifier", "Edit")}</button><button type="button" class="link" on:click=move |_| { let id = id.clone(); erase(a, format!("{} {gone} ?", t("Supprimer", "Delete")), gone.clone(), || view! { <p>{t("Cette adresse ne sera plus surveillée.", "This address will no longer be watched.")}</p> }, move || { let id = id.clone(); async move { a.config("DELETE", &format!("/api/probes/{id}"), json!({})).await?; a.close(); Ok(()) } }) }>{t("Supprimer", "Delete")}</button></td></tr> } }).collect_view()))}</tbody></table></div></div>
    }
}

// --- mises à jour d'images ---------------------------------------------------------

/// Ce qu'on peut faire d'un docker en retard, d'ici. Sinon, pourquoi et où.
pub fn way(a: App, u: &Value) -> AnyView {
    let (m, name) = (text_of(&u["machine"]), text_of(&u["container"]));
    let Some((on, unraid, writable)) = a.view.with(|v| {
        let x = arr(&v["machines"]).find(|x| x["id"] == m.as_str())?;
        Some((text_of(&x["name"]), x["mode"] == "unraid", x["live"]["data"]["health"]["actions_enabled"] == true))
    }) else {
        return ().into_any();
    };
    let note = |x: String| view! { <div class="small">{x}</div> }.into_any();
    if !writable {
        let how = if unraid {
            t("Dans Unraid : Settings, Infraligator, « Permettre les actions signées ».", "In Unraid: Settings, Infraligator, \"Allow signed actions\".")
        } else {
            t("Les actions y sont coupées, sur la machine elle-même.", "Actions are turned off on the machine itself.")
        };
        return note(format!("{on} {} {how}", t("est en lecture seule.", "is read-only.")));
    }
    if let Some(s) = u["stack"].as_str().map(str::to_owned) {
        let n = s.clone();
        return view! { <button type="button" on:click=move |_| act(a, m.clone(), "stack.update", s.clone(), json!({}))>{t("Mettre à jour ", "Update ")}{n}</button> }.into_any();
    }
    match u["unraid"].as_bool() {
        Some(true) => {
            let n = name.clone();
            view! { <button type="button" on:click=move |_| act(a, m.clone(), "container.update", name.clone(), json!({}))>{t("Mettre à jour ", "Update ")}{n}</button> }.into_any()
        }
        None if unraid => view! { <div class="small">{format!("{on} : ")}<a href="/versions">{t("mets d'abord son agent à jour", "update its agent first")}</a></div> }.into_any(),
        _ => view! { <button type="button" on:click=move |_| crate::editor::container(a, m.clone(), name.clone())>{t("Suivre ", "Follow ")}{text_of(&u["container"])}</button>
            <div class="small">{t("Lancé à la main : « Appliquer » en fait une stack, qui se met à jour d'ici.", "Started by hand: \"Apply\" turns it into a stack, which updates from here.")}</div> }.into_any(),
    }
}

/// Les boutons d'une image : une fois par stack, même avec plusieurs conteneurs.
fn ways(a: App, x: &Value) -> AnyView {
    let once = |l: &Value| {
        let mut seen = std::collections::BTreeSet::new();
        arr(l)
            .filter(|u| {
                seen.insert((text_of(&u["machine"]), text_of(if u["stack"].is_string() { &u["stack"] } else { &u["container"] }), u["stack"].is_string()))
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    let to = x["newer"].as_str().map(str::to_owned);
    let from = text_of(&x["image"]);
    let sure = x["sure"] == true;
    let newer = to.map(|to| {
        let l = once(&x["uses"]);
        let many = l.len() > 1;
        l.into_iter().map(|u| {
            let (m, to, from) = (text_of(&u["machine"]), to.clone(), from.clone());
            let ready = a.view.with(|v| arr(&v["machines"]).any(|x| x["id"] == m.as_str() && x["live"]["data"]["health"]["actions_enabled"] == true));
            match u["stack"].as_str().map(str::to_owned) {
                // Un agent d'avant la 0.10.3 ne sait pas le faire : il ne donne pas ce champ.
                Some(s) if ready && u["unraid"].is_boolean() => {
                    let mut label = format!("{} {to}", t("Passer à", "Move to"));
                    if many {
                        label = format!("{label} ({s})");
                    }
                    view! { <button type="button" on:click=move |_| version(a, m.clone(), s.clone(), from.clone(), to.clone(), sure)>{label}</button> }.into_any()
                }
                Some(_) if ready => view! { <div class="small"><a href="/versions">{t("Mets l'agent à jour pour changer la version d'ici", "Update the agent to change the version from here")}</a></div> }.into_any(),
                Some(_) => ().into_any(),
                None => view! { <div class="small">{format!("{} : {}", text_of(&u["container"]), t("version à changer là où il a été créé", "change the version where it was created"))}</div> }.into_any(),
            }
        }).collect_view()
    });
    view! { {once(&x["outdated"]).iter().map(|u| way(a, u)).collect_view()}{newer} }.into_any()
}

/// Le premier nombre d'une version : quand il change, l'appli change beaucoup.
fn major(tag: &str) -> &str {
    let t = tag.trim_start_matches(|c: char| !c.is_ascii_digit());
    t.split(|c: char| !c.is_ascii_digit()).next().unwrap_or("")
}

fn version(a: App, machine: String, stack: String, from: String, to: String, sure: bool) {
    let copies = a.view.with_untracked(|v| arr(&v["machines"]).any(|x| x["id"] == machine.as_str() && x["live"]["data"]["health"]["copy_first"] == true));
    let copy = RwSignal::new(copies);
    open_modal(a, move || {
        let (m, s, f, n) = (machine.clone(), stack.clone(), from.clone(), to.clone());
        let old = from.rsplit(':').next().unwrap_or("").to_owned();
        let big = major(&old) != major(&to);
        view! {
            {x_head(format!("{stack} : {old} → {to}"), move || a.close())}
            <p>{t("La version est changée dans le compose, l'image est téléchargée, puis la stack est relancée. Si le docker ne tient pas debout, l'ancienne version revient.", "The version is changed in the compose file, the image is pulled, then the stack is restarted. If the container does not stay up, the old version comes back.")}</p>
            {big.then(|| view! { <p class="note bad">{t("Le premier numéro change : c'est une grosse mise à jour. Lis d'abord les notes de l'appli. Une base de données peut refuser ses anciennes données.", "The first number changes: this is a major update. Read the app's release notes first. A database may refuse its old data.")}</p> })}
            {(!sure).then(|| view! { <p class="note bad">{t("Rien ne dit que c'est une version normale : l'auteur ne l'a pas marquée « latest ». C'est peut-être une version d'essai (bêta). Regarde sur son site avant.", "Nothing says this is a normal release: the author has not marked it \"latest\". It may be a test version (beta). Check their website first.")}</p> })}
            <p class="note">{t("L'appli peut transformer ses données au démarrage, et l'ancienne version ne saura peut-être plus les lire.", "The app may convert its data on start, and the old version may not be able to read it any more.")}" "{(!copies).then_some(t("Fais une sauvegarde si elles comptent.", "Make a backup if it matters."))}</p>
            {copies.then(|| view! { {check(t("Copier d'abord ses données", "Copy its data first"), copy)}<p class="muted small">{t("Le docker est arrêté pendant la copie. Elle reste sur la machine, dans un dossier lu par root seulement. Les gros dossiers à part, comme des films, ne sont pas copiés.", "The container is stopped during the copy. It stays on the machine, in a folder only root can read. Large separate folders, such as movies, are not copied.")}</p> })}
            <div class="row between"><button type="button" on:click=move |_| a.close()>{t("Annuler", "Cancel")}</button>
                <button type="button" class="primary" on:click=move |_| act(a, m.clone(), "stack.version", s.clone(), if copy.get_untracked() { json!({"from": f, "to": n, "copy": true}) } else { json!({"from": f, "to": n}) })>{t("Changer la version", "Change the version")}</button></div>
        }
    });
}

pub fn updates() -> impl IntoView {
    let a = app();
    let v = RwSignal::new(Value::Null);
    let load = move || spawn_local(async move { v.set(a.get("/api/updates").await.unwrap_or_default()) });
    Effect::new(move |_| {
        a.view.track();
        load();
    });
    let row = move |x: &Value| {
        let st = text_of(&x["status"]);
        let b = match st.as_str() {
            "update" => badge("warning", t("Mise à jour disponible", "Update available")),
            "current" => badge("good", t("À jour", "Up to date")),
            "local" => badge("", t("Image locale", "Local image")),
            "pinned" => badge("", t("Version figée", "Pinned")),
            "error" => badge("serious", t("Vérification impossible", "Check failed")),
            _ => badge("", t("Pas encore vérifiée", "Not checked yet")),
        };
        let uses: Vec<String> =
            x["uses"].as_array().into_iter().flatten().map(|u| format!("{} / {}", text_of(&u["machine"]), text_of(&u["container"]))).collect();
        view! {
            <tr><td><code>{text_of(&x["image"])}</code><div class="muted small">{uses.join(", ")}</div>{x["error"].as_str().map(|e| view! { <div class="small">{e.to_owned()}</div> })}{x["newer"].as_str().map(|n| view! { <div class="small">{t("Version plus récente : ", "Newer version: ")}<code>{n.to_owned()}</code></div> })}</td><td>{b}</td>
            <td>{ways(a, x)}</td></tr>
        }
    };
    let os = part(a, "machines");
    view! {
        {head(t("Mises à jour", "Updates"), button(t("Vérifier maintenant", "Check now"), "", move || async move { a.post("/api/updates/check", Value::Null).await?; a.say(t("Vérification lancée, une requête par image.", "Check started, one request per image.")); Ok(()) }))}
        {crate::versions::tabs("/updates")}
        <p class="muted">{t("Tout se vérifie tout seul une fois par jour. Rien ne s'installe sans toi.", "Everything is checked by itself once a day. Nothing is installed without you.")}</p>
        <div class="card"><h2>{t("Système", "System")}</h2><div class="scroll"><table><tbody>
            {move || os.with(|l| l.iter().filter(|m| !m["live"]["data"]["system"]["apt"].is_null()).map(|m| {
                let (id, s) = (text_of(&m["id"]), &m["live"]["data"]["system"]);
                let n = s["apt"]["count"].as_i64().unwrap_or(0);
                // Une liste trop vieille ou jamais reçue ne prouve pas que tout est à jour.
                let blind = s["apt"]["update_ok"] == false || crate::core::now() - s["apt"]["checked"].as_i64().unwrap_or(0) > 3 * 86400;
                view! { <tr><td><a href=format!("/machines/{id}")>{text_of(&m["name"])}</a><div class="muted small">{format!("{} {}", t("Vérifié le", "Checked"), when(&s["apt"]["checked"]))}</div></td><td>{if blind { badge("serious", t("Impossible à vérifier", "Cannot be checked")) } else { ().into_any() }}{if blind && n == 0 { ().into_any() } else if n > 0 { badge("warning", format!("{n} {}", t("paquets", "packages"))) } else { badge("good", t("À jour", "Up to date")) }}{s["apt"]["security"].as_i64().filter(|x| *x > 0).map(|x| format!(" ({x} {})", t("de sécurité", "security")))}</td><td>{(n > 0).then(|| view! { <button type="button" on:click=move |_| act(a, id.clone(), "apt.upgrade", id.clone(), json!({}))>{t("Mettre à jour", "Upgrade")}</button> })}</td></tr> }
            }).collect_view())}
        </tbody></table></div></div>
        <div class="card"><h2>{t("Images de conteneurs", "Container images")}</h2>
            <p class="muted small">{move || v.with(|v| if v["checked"].is_null() { t("Jamais vérifiées.", "Never checked.").to_owned() } else { format!("{} {}", t("Vérifiées le", "Checked"), when(&v["checked"])) })}</p>
            <div class="scroll"><table><tbody>{move || v.with(|v| { let mut l: Vec<Value> = v["images"].as_array().cloned().unwrap_or_default(); l.sort_by_key(|x| x["status"] != "update"); l.iter().map(row).collect_view() })}</tbody></table></div></div>
    }
}

// --- journal ------------------------------------------------------------------------------

pub fn audit() -> impl IntoView {
    let a = app();
    let v = RwSignal::new(Value::Null);
    spawn_local(async move { v.set(a.get("/api/audit?limit=500").await.unwrap_or_default()) });
    view! {
        {head(t("Journal du dashboard", "Dashboard log"), move || v.with(|v| match v["chain"]["ok"].as_bool() {
            Some(true) => badge("good", format!("{} ({})", t("Chaîne intacte", "Chain intact"), v["chain"]["count"])).into_any(),
            Some(false) => badge("critical", format!("{} {}", t("Chaîne rompue à l'entrée", "Chain broken at entry"), v["chain"]["at"])).into_any(),
            None => ().into_any(),
        }))}
        <div class="card"><p class="muted small">{t("Chaque machine garde aussi son propre journal, que le dashboard ne peut pas modifier : bouton Journal d'une machine.", "Each machine also keeps its own log, which the dashboard cannot change: the Log button of a machine.")}</p>
        {move || v.with(|v| audit_table(v["entries"].as_array().into_iter().flatten(), |_| None))}</div>
    }
}

pub fn audit_table<'a>(l: impl Iterator<Item = &'a Value>, flag: impl Fn(&Value) -> Option<&'static str>) -> AnyView {
    let rows = l.map(|e| {
        let r = text_of(&e["result"]);
        let kind = match r.as_str() { "done" | "accepted" => "good", "failed" | "refused" => "critical", _ => "" };
        let (what, target) = crate::parts::log_line(e);
        view! { <tr><td class="small num">{when(&e["ts"])}</td><td>{what}<div class="muted small mono">{target}</div></td><td>{badge(kind, word(&r))}{flag(e).map(|f| view! { <div>{badge("critical", f)}</div> })}</td><td class="small muted">{text_of(&e["key"])}{text_of(&e["ip"])}</td></tr> }
    }).collect_view();
    view! { <div class="scroll"><table><thead><tr><th>{t("Date", "Date")}</th><th>"Action"</th><th>{t("Résultat", "Result")}</th><th>{t("Clé ou adresse", "Key or address")}</th></tr></thead><tbody>{rows}</tbody></table></div> }.into_any()
}

// --- ajout d'une machine ----------------------------------------------------------------------
