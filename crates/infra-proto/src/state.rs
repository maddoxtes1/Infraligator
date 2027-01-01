// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! L'état de chaque machine et de chaque docker, décidé à un seul endroit.
//! Les pages, l'accueil, les terminaux et les alertes lisent tous ce résultat.
use serde_json::{Value, json};
use std::collections::HashMap;

/// Une demande faite d'ici et pas encore finie : `start`, `stop` ou `restart`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    pub op: &'static str,
    pub at: i64,
    /// Travail suivi par l'agent, s'il y en a un.
    pub job: String,
}

/// Clés : `vm:INSTANCE/VMID`, `agent:MACHINE`, ou `MACHINE/DOCKER`.
pub type Moves = HashMap<String, Move>;

/// Au-delà, la demande a sans doute échoué : on montre ce qui est mesuré.
pub const PATIENCE: i64 = 180;
/// Un système met un moment à répondre après son allumage.
const BOOT: i64 = 180;

/// Seuils d'une machine : une clé par disque ou stockage, et une clé en `*` pour
/// tous les autres. Le reste suit les seuils d'origine.
pub const LIMITS: [(&str, &str, f64); 3] = [("*disk", "disk", 90.0), ("*storage", "storage", 80.0), ("*temp", "temp", 50.0)];

/// Le seuil qui compte pour `name` : le sien, celui de sa machine, l'habituel.
/// `kind` : `*disk`, `*storage` ou `*temp`. `rules` : seuils d'avant la 0.10.4.
pub fn limit(own: &Value, kind: &str, name: &str, rules: &Value) -> f64 {
    let (_, old, usual) = LIMITS.into_iter().find(|l| l.0 == kind).unwrap_or(LIMITS[0]);
    own[name].as_f64().or(own[kind].as_f64()).or(rules[old].as_f64()).unwrap_or(usual)
}

/// Le disque à montrer quand il n'y a de place que pour un : le plus plein de
/// ceux qui dépassent leur seuil, sinon `/`, sinon le plus grand. Une petite
/// partition de démarrage ne prend donc jamais la place du disque principal.
pub fn main_disk<'a>(disks: &'a Value, own: &Value) -> Option<&'a Value> {
    let size = |d: &Value| d["size"].as_f64().unwrap_or(0.0);
    let pct = |d: &Value| if size(d) > 0.0 { d["used"].as_f64().unwrap_or(0.0) * 100.0 / size(d) } else { 0.0 };
    list(disks)
        .filter(|d| pct(d) >= limit(own, "*disk", d["mount"].as_str().unwrap_or(""), &Value::Null))
        .max_by(|a, b| pct(a).total_cmp(&pct(b)))
        .or_else(|| list(disks).find(|d| d["mount"] == "/"))
        .or_else(|| list(disks).max_by(|a, b| size(a).total_cmp(&size(b))))
}

/// Ce que le dashboard accepte d'enregistrer.
pub fn limits_ok(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() <= 200 && o.iter().all(|(k, x)| !k.is_empty() && k.len() <= 256 && x.as_f64().is_some_and(|x| (1.0..=100.0).contains(&x))))
}

fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn all(v: &mut Value) -> impl Iterator<Item = &mut Value> {
    v.as_array_mut().into_iter().flatten()
}

/// VM Proxmox probable, `INSTANCE/VMID` : même adresse MAC (`true`), sinon même nom.
pub fn guess(m: &Value, integrations: &Value) -> Option<(String, String, bool)> {
    // L'agent d'un hôte Proxmox : ce n'est pas une VM.
    if m["mode"] == "proxmox" {
        return None;
    }
    let sys = &m["live"]["data"]["system"];
    let macs: Vec<&str> = list(&sys["macs"]).filter_map(Value::as_str).collect();
    let name = sys["hostname"].as_str().unwrap_or("").to_lowercase();
    let (mut close, mut sure) = (None, false);
    for i in list(integrations).filter(|i| i["type"] == "proxmox") {
        for g in list(&i["live"]["data"]["guests"]) {
            let its = g["name"].as_str().unwrap_or("");
            let hit = |sure| (format!("{}/{}", i["id"], g["vmid"]), format!("{} {its}", g["vmid"]), sure);
            if list(&g["macs"]).filter_map(Value::as_str).any(|x| macs.contains(&x)) {
                // Une copie restaurée garde la même carte réseau : c'est celle
                // qui est allumée qui répond.
                if g["status"] == "running" {
                    return Some(hit(true));
                }
                if !sure {
                    (close, sure) = (Some(hit(true)), true);
                }
            } else if !sure && !name.is_empty() && its.to_lowercase() == name {
                close = Some(hit(false));
            }
        }
    }
    close
}

/// VM d'un pare-feu relié par son API : même carte réseau, ou même adresse,
/// d'après ce que voit le dashboard (`peer`).
fn by_peer(peer: &Value, integrations: &Value) -> Option<String> {
    let mut close = None;
    for i in list(integrations).filter(|i| i["type"] == "proxmox") {
        for g in list(&i["live"]["data"]["guests"]) {
            let mac = peer["mac"].is_string() && list(&g["macs"]).any(|m| *m == peer["mac"]);
            if mac || (peer["ip"].is_string() && g["ip"] == peer["ip"]) {
                let at = format!("{}/{}", i["id"], g["vmid"]);
                if g["status"] == "running" {
                    return Some(at);
                }
                close.get_or_insert(at);
            }
        }
    }
    close
}

/// Un nom ne prouve rien : il sert seulement à poser la question, et
/// seulement s'il ne reste qu'une VM possible.
fn by_name(kind: &str, integrations: &Value, taken: &[String]) -> Option<String> {
    let mut l = list(integrations).filter(|i| i["type"] == "proxmox").flat_map(|i| {
        list(&i["live"]["data"]["guests"])
            .filter(|g| g["name"].as_str().is_some_and(|n| n.to_lowercase().contains(kind)))
            .map(|g| format!("{}/{}", i["id"], g["vmid"]))
            .collect::<Vec<_>>()
    });
    let one = l.next()?;
    (l.next().is_none() && !taken.contains(&one)).then_some(one)
}

/// `on`, `off`, `starting`, `stopping`, `restarting`, `mute` (devrait répondre),
/// `wall` (le pare-feu devant elle redémarre), `wait` (jamais encore lue) ou `new` (pas enrôlée).
fn power(m: &Value, vm: Option<(&Value, &Value)>, mv: Option<&Move>, now: i64) -> &'static str {
    if m["state"] != "active" {
        return "new";
    }
    let l = &m["live"];
    let ok = l["ok"] == true;
    let op = |k: &str| mv.is_some_and(|m| m.op == k);
    let since = mv.map_or(0, |m| now - m.at);
    // Pas encore repartie : elle compte plus de temps que la demande.
    let old = l["data"]["system"]["uptime"].as_i64().is_none_or(|u| u > since + 5);
    if op("restart") && (!ok || old) {
        return "restarting";
    }
    let Some((i, g)) = vm else {
        return if ok {
            "on"
        } else if l["error"].is_null() {
            "wait"
        } else {
            "mute"
        };
    };
    let read = i["live"]["last_ok"].as_i64().unwrap_or(0);
    // La machine a répondu après le dernier relevé de Proxmox : c'est lui qui est en retard.
    let newer = ok && l["last_ok"].as_i64().unwrap_or(0) > read;
    if g["status"] == "stopped" && !newer {
        return if op("start") || op("restart") { "starting" } else { "off" };
    }
    if op("stop") {
        return "stopping";
    }
    if ok {
        return "on";
    }
    let young = g["status"] == "running" && now - read < 120 && g["uptime"].as_i64().is_some_and(|u| u < BOOT);
    if op("start") || young {
        "starting"
    } else if l["error"].is_null() {
        "wait"
    } else {
        "mute"
    }
}

/// Ajoute au relevé : `power` et `at` (sa VM) sur chaque machine, `move` sur ce
/// qui est en train de changer. `known` : VM déjà reconnues, par machine.
pub fn mark(machines: &mut Value, integrations: &mut Value, moves: &Moves, known: &Value, now: i64) {
    let find = |k: &str| moves.get(k).filter(|m| now - m.at < PATIENCE);
    for m in all(machines) {
        let id = m["id"].as_str().unwrap_or("").to_owned();
        let at = if m["vmid"].is_null() {
            guess(m, integrations).filter(|g| g.2).map(|g| g.0).or_else(|| known[&id].as_str().map(str::to_owned))
        } else {
            Some(format!("{}/{}", m["host_instance"], m["vmid"]))
        };
        let vm = at.as_deref().and_then(|at| vm(integrations, at));
        let mv = at.as_ref().and_then(|a| find(&format!("vm:{a}"))).or_else(|| find(&format!("agent:{id}")));
        let p = power(m, vm, mv, now);
        m["at"] = vm.map_or(Value::Null, |_| json!(at));
        m["power"] = json!(p);
        let st = &mut m["live"]["data"]["stacks"];
        let mut one = |c: &mut Value| {
            let Some(mv) = c["name"].as_str().and_then(|n| find(&format!("{id}/{n}"))) else { return };
            let on = c["state"] == "running";
            if !(mv.op == "start" && on || mv.op == "stop" && !on) {
                c["move"] = json!(mv.op);
            }
        };
        if st.is_object() {
            all(&mut st["stacks"]).for_each(|s| all(&mut s["containers"]).for_each(&mut one));
            all(&mut st["other"]).for_each(&mut one);
        }
    }
    // Un pare-feu ou un TrueNAS n'a pas d'agent : sa VM est choisie dans ses réglages (`vm`,
    // « none » pour aucune), sinon reconnue.
    let seen = integrations.clone();
    let mut taken: Vec<String> = list(machines).filter_map(|m| m["at"].as_str().map(str::to_owned)).collect();
    let (mut asks, mut wall) = (Vec::new(), false);
    for i in all(integrations).filter(|i| i["type"] == "opnsense" || i["type"] == "truenas") {
        let id = format!("i:{}", i["id"]);
        let set = i["config"]["vm"].as_str().unwrap_or("").to_owned();
        let at = match set.as_str() {
            "none" => None,
            "" => by_peer(&i["live"]["data"]["peer"], &seen).or_else(|| known[&id].as_str().map(str::to_owned)),
            x => Some(x.to_owned()),
        };
        let its = at.as_deref().and_then(|a| vm(&seen, a));
        let mv = at.as_ref().and_then(|a| find(&format!("vm:{a}")));
        let mut m = json!({"state": "active", "live": i["live"]});
        m["live"]["data"] = json!({"system": {"uptime": its.map(|x| &x.1["uptime"])}});
        i["power"] = if i["active"] == 0 { Value::Null } else { json!(power(&m, its, mv, now)) };
        wall |= i["type"] == "opnsense" && ["starting", "stopping", "restarting"].iter().any(|p| i["power"] == *p);
        i["at"] = json!(at.filter(|_| its.is_some()));
        if let Some(a) = i["at"].as_str() {
            taken.push(a.to_owned());
        } else if set.is_empty() {
            asks.push(i["id"].clone());
        }
    }
    // Derrière un pare-feu qui redémarre, un silence est normal.
    if wall {
        all(machines).filter(|m| m["power"] == "mute").for_each(|m| m["power"] = json!("wall"));
        all(integrations).filter(|i| i["active"] != 0 && i["type"] == "proxmox" && i["live"]["ok"] == false).for_each(|i| i["power"] = json!("wall"));
    }
    for i in all(integrations).filter(|i| asks.contains(&i["id"])) {
        i["maybe"] = json!(by_name(i["type"].as_str().unwrap_or("?"), &seen, &taken));
    }
    for i in all(integrations).filter(|i| i["type"] == "proxmox") {
        let id = i["id"].to_string();
        for g in all(&mut i["live"]["data"]["guests"]) {
            let Some(mv) = find(&format!("vm:{id}/{}", g["vmid"])) else { continue };
            let on = g["status"] == "running";
            if !(mv.op == "start" && on || mv.op == "stop" && !on || mv.op == "restart" && g["uptime"].as_i64().is_some_and(|u| on && u < now - mv.at)) {
                g["move"] = json!(mv.op);
            }
        }
    }
}

/// Instance et VM données par `INSTANCE/VMID`.
pub fn vm<'a>(integrations: &'a Value, at: &str) -> Option<(&'a Value, &'a Value)> {
    let (i, vm) = at.split_once('/')?;
    let (i, vm) = (i.parse::<i64>().ok()?, vm.parse::<i64>().ok()?);
    let i = list(integrations).find(|x| x["id"] == i && x["type"] == "proxmox")?;
    let g = list(&i["live"]["data"]["guests"]).find(|g| g["vmid"] == vm)?;
    Some((i, g))
}

/// Le docker visé par une action, et ce qui lui arrive.
pub fn container_move(action: &str) -> Option<&'static str> {
    Some(match action {
        "container.start" | "stack.up" => "start",
        "container.stop" | "stack.down" => "stop",
        "container.restart" | "container.update" | "stack.update" | "stack.version" => "restart",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_goes_from_the_disk_to_the_machine_to_the_usual() {
        let (none, old) = (json!({}), json!({"disk": 85.0, "storage": 70.0}));
        assert_eq!(limit(&none, "*disk", "/", &none), 90.0);
        assert_eq!(limit(&none, "*storage", "local@a", &old), 70.0);
        let own = json!({"*disk": 80, "/": 95, "*temp": 45});
        assert_eq!(limit(&own, "*disk", "/", &old), 95.0);
        assert_eq!(limit(&own, "*disk", "/data", &old), 80.0);
        assert_eq!(limit(&own, "*temp", "", &old), 45.0);
        assert!(limits_ok(&own) && limits_ok(&none));
        for bad in [json!([]), json!({"/": 0}), json!({"/": 101}), json!({"/": "90"}), json!({"": 90})] {
            assert!(!limits_ok(&bad), "{bad}");
        }
    }

    #[test]
    fn the_main_disk_is_not_the_boot_partition() {
        let d = |m: &str, used: u64, size: u64| json!({"mount": m, "used": used, "size": size});
        let shown = |l: Value, own: Value| main_disk(&l, &own).map(|d| d["mount"].as_str().unwrap().to_owned());
        // /boot/efi est le plus rempli en proportion, mais / est le disque.
        let usual = json!([d("/", 1500, 30000), d("/boot", 117, 880), d("/boot/efi", 9, 124)]);
        assert_eq!(shown(usual.clone(), json!({})).unwrap(), "/");
        // Au-dessus de son seuil, un autre passe devant.
        assert_eq!(shown(usual, json!({"/boot": 10})).unwrap(), "/boot");
        assert_eq!(shown(json!([d("/", 1, 10), d("/data", 95, 100)]), json!({})).unwrap(), "/data");
        assert_eq!(shown(json!([d("/boot", 50, 100), d("/mnt/a", 1, 9000)]), json!({})).unwrap(), "/mnt/a");
        assert!(shown(json!([]), json!({})).is_none() && shown(Value::Null, json!({})).is_none());
        assert!(shown(json!([{"mount": "/", "used": null, "size": 0}]), json!({})).is_some());
    }

    fn view(agent: Value, status: &str, uptime: i64) -> (Value, Value) {
        let mut m = json!({"id": "a", "state": "active", "vmid": null, "live": agent});
        m["live"]["data"]["system"] = json!({"macs": ["AA"], "hostname": "a", "uptime": 5000});
        m["live"]["data"]["stacks"] = json!({"stacks": [{"containers": [{"name": "web", "state": "running"}]}]});
        let i = json!({"id": 1, "type": "proxmox", "live": {"ok": true, "last_ok": 1000, "data": {"guests": [{"vmid": 104, "name": "a", "macs": ["AA"], "status": status, "uptime": uptime}]}}});
        (json!([m]), json!([i]))
    }

    fn state(agent: Value, status: &str, uptime: i64, op: Option<&'static str>) -> String {
        let (mut m, mut i) = view(agent, status, uptime);
        let moves: Moves = op.map(|op| ("vm:1/104".to_owned(), Move { op, at: 1000, job: String::new() })).into_iter().collect();
        mark(&mut m, &mut i, &moves, &Value::Null, 1010);
        assert_eq!(m[0]["at"], "1/104");
        m[0]["power"].as_str().unwrap().to_owned()
    }

    #[test]
    fn one_state_for_each_machine() {
        let up = || json!({"ok": true, "last_ok": 990});
        let down = || json!({"ok": false, "error": "délai dépassé", "last_ok": 900});
        assert_eq!(state(up(), "running", 5000, None), "on");
        // Proxmox dit qu'elle est arrêtée : ce n'est pas une panne.
        assert_eq!(state(down(), "stopped", 0, None), "off");
        assert_eq!(state(up(), "stopped", 0, None), "off");
        // Allumée depuis Proxmox, et le relevé de Proxmox est plus vieux.
        assert_eq!(state(json!({"ok": true, "last_ok": 1005}), "stopped", 0, None), "on");
        // Allumée mais muette : seulement là, c'est une panne.
        assert_eq!(state(down(), "running", 5000, None), "mute");
        assert_eq!(state(down(), "running", 20, None), "starting");
        assert_eq!(state(down(), "stopped", 0, Some("start")), "starting");
        assert_eq!(state(up(), "running", 5000, Some("stop")), "stopping");
        assert_eq!(state(down(), "stopped", 0, Some("stop")), "off");
        assert_eq!(state(up(), "running", 5000, Some("restart")), "restarting");
    }

    #[test]
    fn the_running_copy_answers() {
        let (m, mut i) = view(json!({}), "stopped", 0);
        assert_eq!(guess(&m[0], &i).unwrap(), ("1/104".into(), "104 a".into(), true));
        let copy = json!({"vmid": 105, "name": "copie", "macs": ["AA"], "status": "running"});
        i[0]["live"]["data"]["guests"].as_array_mut().unwrap().push(copy);
        assert_eq!(guess(&m[0], &i).unwrap().0, "1/105");
    }

    #[test]
    fn firewall_and_its_vm() {
        let wall = |peer: Value, vm: &str, ok: bool| json!({"id": 2, "type": "opnsense", "active": 1, "config": {"vm": vm}, "live": {"ok": ok, "last_ok": 990, "error": "x", "data": {"peer": peer}}});
        let run = |w: Value, status: &str, known: Value| {
            let guest = |id: i64, name: &str, mac: &str| json!({"vmid": id, "name": name, "macs": [mac], "ip": null, "status": status, "uptime": 5000});
            let pve =
                json!({"id": 1, "type": "proxmox", "live": {"last_ok": 1000, "data": {"guests": [guest(101, "opnsense-a", "BB"), guest(102, "x", "CC")]}}});
            let (mut m, mut i) = (json!([]), json!([pve, w]));
            mark(&mut m, &mut i, &Moves::new(), &known, 1010);
            (i[1]["at"].clone(), i[1]["maybe"].clone(), i[1]["power"].clone())
        };
        let no = Value::Null;
        assert_eq!(run(wall(json!({"mac": "BB"}), "", true), "running", no.clone()), (json!("1/101"), no.clone(), json!("on")));
        // Une adresse absente des deux côtés n'est pas une ressemblance.
        assert_eq!(run(wall(json!({"ip": null, "mac": null}), "", true), "running", no.clone()), (no.clone(), json!("1/101"), json!("on")));
        assert_eq!(run(wall(json!({}), "none", true), "running", no.clone()), (no.clone(), no.clone(), json!("on")));
        assert_eq!(run(wall(json!({}), "1/102", false), "stopped", no.clone()), (json!("1/102"), no.clone(), json!("off")));
        assert_eq!(run(wall(json!({}), "", false), "stopped", json!({"i:2": "1/101"})).2, "off");
        assert_eq!(run(wall(json!({}), "1/999", false), "running", no.clone()), (no.clone(), no, json!("mute")));
    }

    #[test]
    fn a_firewall_restart_is_not_an_outage() {
        let (mut m, mut i) = view(json!({"ok": false, "error": "x"}), "running", 5000);
        m[0]["live"]["data"]["system"]["macs"] = json!([]);
        i.as_array_mut()
            .unwrap()
            .push(json!({"id": 2, "type": "opnsense", "active": 1, "config": {"vm": "1/104"}, "live": {"ok": false, "error": "x", "data": {}}}));
        let go = Move { op: "restart", at: 1000, job: String::new() };
        mark(&mut m, &mut i, &[("vm:1/104".to_owned(), go.clone())].into(), &Value::Null, 1010);
        assert_eq!((&m[0]["power"], &i[1]["power"]), (&json!("wall"), &json!("restarting")));
        // Trop long : ce n'est plus normal.
        mark(&mut m, &mut i, &[("vm:1/104".to_owned(), go)].into(), &Value::Null, 1000 + PATIENCE);
        assert_eq!((&m[0]["power"], &i[1]["power"]), (&json!("mute"), &json!("mute")));
    }

    #[test]
    fn known_vm_and_old_requests() {
        // Après un redémarrage du dashboard, une machine arrêtée n'a plus de MAC lue.
        let (mut m, mut i) = view(json!({"ok": false, "error": "x"}), "stopped", 0);
        m[0]["live"]["data"] = json!({});
        mark(&mut m, &mut i, &Moves::new(), &json!({"a": "1/104"}), 1010);
        assert_eq!(m[0]["power"], "off");
        // Sans Proxmox, on ne peut pas savoir : elle devrait répondre.
        let mut none = json!([]);
        mark(&mut m, &mut none, &Moves::new(), &Value::Null, 1010);
        assert_eq!((&m[0]["power"], &m[0]["at"]), (&json!("mute"), &Value::Null));
        // Une demande oubliée ne reste pas affichée.
        let (mut m, mut i) = view(json!({"ok": true, "last_ok": 990}), "running", 5000);
        let stop = |at| Move { op: "stop", at, job: String::new() };
        mark(&mut m, &mut i, &[("a/web".to_owned(), stop(1000))].into(), &Value::Null, 1010);
        assert_eq!(m[0]["live"]["data"]["stacks"]["stacks"][0]["containers"][0]["move"], "stop");
        let (mut m, mut i) = view(json!({"ok": true, "last_ok": 990}), "running", 5000);
        mark(&mut m, &mut i, &[("vm:1/104".to_owned(), stop(1000 - PATIENCE))].into(), &Value::Null, 1010);
        assert_eq!(m[0]["power"], "on");
    }
}
