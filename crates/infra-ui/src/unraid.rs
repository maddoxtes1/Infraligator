// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Lire ce que dit Unraid : l'array, chaque disque, la parité, le cache, les
//! partages. L'accueil le montre en blocs (`facts.rs`).
use crate::core::text_of;
use crate::text::{lang, t};
use serde_json::Value;

pub fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

/// Les disques se vendent et s'affichent en puissances de 1000, dans Unraid
/// aussi : un disque de 12 To doit se lire « 12 To ». La mémoire reste en 1024.
pub fn size(n: f64) -> String {
    let u = if lang() == "en" { ["B", "KB", "MB", "GB", "TB"] } else { ["o", "Ko", "Mo", "Go", "To"] };
    let (mut n, mut i) = (n, 0);
    while n >= 1000.0 && i < 4 {
        n /= 1000.0;
        i += 1;
    }
    if n >= 100.0 || n.fract() < 0.05 { format!("{n:.0} {}", u[i]) } else { format!("{n:.1} {}", u[i]) }
}

/// `disk1` → « Disque 1 », comme Unraid.
pub fn disk_name(n: &str) -> String {
    let (word, num) = n.split_at(n.trim_end_matches(|c: char| c.is_ascii_digit()).len());
    let word = match word {
        "parity" => t("Parité", "Parity").to_owned(),
        "disk" => t("Disque", "Disk").to_owned(),
        "dev" => t("Appareil", "Device").to_owned(),
        "flash" => t("Clé USB", "Flash drive").to_owned(),
        w => {
            let mut c = w.chars();
            c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
        }
    };
    if num.is_empty() { word } else { format!("{word} {num}") }
}

pub fn asleep(d: &Value) -> bool {
    d["spun_down"] == true
}

/// (sorte de badge, mot) de l'état dans l'array.
pub fn state(d: &Value) -> (&'static str, String) {
    let s = text_of(&d["status"]);
    if d["type"].is_null() {
        return ("", if asleep(d) { t("Non assigné, en veille", "Unassigned, asleep") } else { t("Non assigné", "Unassigned") }.into());
    }
    match s.as_str() {
        "DISK_OK" | "" if asleep(d) => ("", t("En veille", "Standby").into()),
        "DISK_OK" | "" => ("good", t("Actif", "Active").into()),
        "DISK_NEW" => ("", t("Nouveau", "New").into()),
        "DISK_NP_DSBL" | "DISK_NP_MISSING" | "DISK_NP" => ("critical", t("Absent", "Missing").into()),
        "DISK_DSBL" | "DISK_DSBL_NEW" => ("critical", t("Désactivé", "Disabled").into()),
        "DISK_INVALID" if d["type"] == "Parity" => ("warning", t("Pas à jour", "Invalid").into()),
        "DISK_INVALID" => ("warning", t("Reconstruit par la parité", "Emulated by parity").into()),
        "DISK_WRONG" => ("critical", t("Mauvais disque", "Wrong disk").into()),
        _ => ("critical", s),
    }
}

/// Un compteur SMART en clair. Le 199 (câble) ne redescend jamais : il ne rend
/// pas un disque malade, seule sa hausse compte, et une alerte la signale.
fn attr(id: &str, n: i64) -> String {
    let w = match id {
        "5" => t("secteurs remplacés", "reallocated sectors"),
        "187" => t("erreurs non corrigées", "uncorrected errors"),
        "188" => t("délais dépassés", "command timeouts"),
        "197" => t("secteurs en attente", "pending sectors"),
        "198" => t("secteurs illisibles", "unreadable sectors"),
        "199" => t("erreurs de câble", "cable errors"),
        _ => return format!("SMART {id} : {n}"),
    };
    format!("{n} {w}")
}

/// (sorte, mot, détails) de la santé SMART.
pub fn health(d: &Value) -> (&'static str, &'static str, Vec<String>) {
    let s = &d["smart"];
    let over: Vec<(&String, i64)> = s["attrs"].as_object().into_iter().flatten().filter_map(|(k, v)| Some((k, v.as_i64().filter(|v| *v > 0)?))).collect();
    let mut why: Vec<String> = over.iter().map(|(k, v)| attr(k, *v)).collect();
    if let Some(n) = s["media_errors"].as_i64().filter(|n| *n > 0) {
        why.push(format!("{n} {}", t("erreurs du support", "media errors")));
    }
    if let Some(n) = s["nvme_used"].as_i64().filter(|n| *n > 0) {
        why.push(format!("{n} % {}", t("d'usure", "worn")));
    }
    let worry = over.iter().any(|(k, _)| *k != "199") || s["media_errors"].as_i64().unwrap_or(0) > 0 || s["nvme_used"].as_i64().unwrap_or(0) >= 90;
    if s["passed"] == false {
        ("critical", t("En panne", "Failing"), why)
    } else if s.is_null() || (s["passed"].is_null() && s["attrs"].as_object().is_none_or(serde_json::Map::is_empty) && s["nvme_used"].is_null()) {
        ("", if asleep(d) { t("En veille, pas encore lu", "Asleep, not read yet") } else { t("Non fournie", "Not provided") }, why)
    } else if worry {
        ("warning", t("À surveiller", "Watch it"), why)
    } else {
        ("good", t("Sain", "Healthy"), why)
    }
}

/// Seuils d'Unraid par défaut : 45 et 55 °C, 60 et 70 °C pour un SSD.
pub fn heat(d: &Value) -> u8 {
    let (hot, max) = if d["rotational"] == false { (60, 70) } else { (45, 55) };
    let c = d["temp"].as_i64().unwrap_or(0);
    u8::from(c >= d["hot"].as_i64().unwrap_or(hot)) + u8::from(c >= d["max"].as_i64().unwrap_or(max))
}

/// Ce qui ne va pas, une phrase par problème. Sert aussi au bloc de l'accueil.
pub fn problems(d: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let a = &d["array"];
    if a["started"] == false {
        out.push(t("L'array est arrêté.", "The array is stopped.").to_owned());
    }
    for k in list(&d["disks"]["disks"]).chain(list(&d["disks"]["unassigned"])) {
        let n = disk_name(&text_of(&k["name"]));
        let (kind, word) = state(k);
        if matches!(kind, "critical" | "warning") {
            out.push(format!("{n} : {}.", word.to_lowercase()));
        }
        if let Some(e) = k["errors"].as_i64().filter(|e| *e > 0) {
            out.push(format!("{n} : {e} {}.", t("erreurs de lecture ou d'écriture", "read or write errors")));
        }
        let (kind, word, why) = health(k);
        if matches!(kind, "critical" | "warning") {
            out.push(format!("{n} : {} ({}).", word.to_lowercase(), if why.is_empty() { "SMART".into() } else { why.join(", ") }));
        }
        if heat(k) > 0 && !asleep(k) {
            out.push(format!("{n} : {} °C.", k["temp"]));
        }
    }
    for p in list(&d["disks"]["pools"]) {
        let n = disk_name(&text_of(&p["name"]));
        if p["health"].as_str().is_some_and(|h| h != "ONLINE") {
            out.push(format!("{n} : {} {}.", t("pool", "pool"), text_of(&p["health"]).to_lowercase()));
        }
        if let Some(e) = p["errors"].as_i64().filter(|e| *e > 0) {
            out.push(format!("{n} : {e} {}.", t("erreurs sur le pool", "errors on the pool")));
        }
    }
    let p = &d["parity"];
    if let Some(e) = p["errors"].as_i64().filter(|e| *e > 0) {
        out.push(format!("{} : {e} {}.", t("Parité", "Parity"), t("erreurs trouvées", "errors found")));
    }
    if d["disks"]["disks"].is_array() && !list(&d["disks"]["disks"]).any(|k| k["type"] == "Parity") && list(&d["disks"]["disks"]).any(|k| k["type"] == "Data") {
        out.push(
            t("Pas de disque de parité : si un disque lâche, ses fichiers sont perdus.", "No parity disk: if a disk fails, its files are lost.").to_owned(),
        );
    }
    if list(&d["shares"]["shares"]).any(|s| s["name"] == "flash" && (s["smb"]["security"] == "public" || s["nfs_security"] == "public")) {
        out.push(
            t(
                "La clé USB d'Unraid est partagée à tout le réseau. Elle contient tes réglages et des mots de passe chiffrés : ferme ce partage.",
                "The Unraid flash drive is shared with the whole network. It holds your settings and hashed passwords: close this share.",
            )
            .to_owned(),
        );
    }
    out
}

/// Vitesse d'une vérification passée : Unraid la note en octets par seconde, ou
/// déjà en clair (« 157.0 MB/s ») dans ses vieux journaux.
pub fn past_speed(h: &Value) -> String {
    let s = text_of(&h["speed"]);
    match s.trim().parse::<f64>() {
        Ok(n) if n > 0.0 => format!("{}/s", size(n)),
        Ok(_) => String::new(),
        Err(_) => s,
    }
}

/// (sorte, mot) : la parité protège-t-elle vraiment ?
pub fn parity_state(d: &Value) -> (&'static str, &'static str) {
    let (p, l) = (&d["parity"], &d["disks"]["disks"]);
    if p["running"] == true {
        if p["paused"] == true { ("", t("En pause", "Paused")) } else { ("good", t("En cours", "Running")) }
    } else if !list(l).any(|k| k["type"] == "Parity") {
        ("warning", t("Pas de parité", "No parity"))
    } else if list(l).any(|k| k["type"] == "Parity" && matches!(state(k).0, "critical" | "warning")) {
        ("critical", t("Pas valide", "Not valid"))
    } else {
        ("good", t("Valide", "Valid"))
    }
}

/// L'action possible sur la parité maintenant. Rien en lecture seule, ni
/// pendant une reconstruction.
pub fn parity_act(d: &Value) -> Option<(&'static str, &'static str)> {
    let p = &d["parity"];
    if d["health"]["actions_enabled"] != true || d["array"]["started"] != true {
        None
    } else if p["running"] != true {
        Some(("parity.check", t("Vérifier la parité (sans corriger)", "Check parity (without correcting)")))
    } else if !text_of(&p["action"]).starts_with("check P") {
        None
    } else if p["paused"] == true {
        Some(("parity.resume", t("Reprendre la parité", "Resume parity")))
    } else {
        Some(("parity.pause", t("Mettre la parité en pause", "Pause parity")))
    }
}

/// À quoi sert la mémoire : (octets, usage).
pub fn memory_use(d: &Value) -> Vec<(f64, &'static str)> {
    let docker: f64 =
        list(&d["stacks"]["stacks"]).flat_map(|x| list(&x["containers"])).chain(list(&d["stacks"]["other"])).filter_map(|c| c["usage"]["mem"].as_f64()).sum();
    // Sans pool ZFS, le module garde quand même quelques octets : rien à montrer.
    let zfs = d["server"]["zfs_cache"].as_f64().filter(|n| *n >= 1_048_576.0).unwrap_or(0.0);
    [
        (docker, t("pour Docker", "for Docker")),
        (zfs, t("de cache ZFS", "of ZFS cache")),
        (d["system"]["mem_available"].as_f64().unwrap_or(0.0), t("libres", "free")),
    ]
    .into_iter()
    .filter(|x| x.0 > 0.0)
    .collect()
}

/// Les disques de l'array et des pools, sans la clé USB.
pub fn own_disks(d: &Value) -> Vec<&Value> {
    list(&d["disks"]["disks"]).filter(|k| k["type"] != "Flash" && k["type"] != "Boot").collect()
}

/// « 3 sains, 1 en veille ».
pub fn disk_count(d: &Value) -> String {
    let l = own_disks(d);
    let count = |k: &str| l.iter().filter(|d| health(d).0 == k).count();
    [
        (count("good"), t("sains", "healthy")),
        (count("warning"), t("à surveiller", "to watch")),
        (count("critical"), t("en panne", "failing")),
        (count(""), t("sans avis", "without a verdict")),
        (l.iter().filter(|k| asleep(k)).count(), t("en veille", "asleep")),
    ]
    .iter()
    .filter(|x| x.0 > 0)
    .map(|(n, w)| format!("{n} {w}"))
    .collect::<Vec<_>>()
    .join(", ")
}

/// Le disque le plus chaud, parmi ceux qui tournent.
pub fn hottest(d: &Value) -> Option<(i64, String)> {
    own_disks(d).into_iter().filter(|k| !asleep(k)).filter_map(|k| Some((k["temp"].as_i64()?, disk_name(&text_of(&k["name"]))))).max()
}

/// (sorte, mot) d'un pool.
pub fn pool_state(p: &Value) -> (&'static str, String) {
    match (p["mounted"] == true, p["health"].as_str()) {
        (false, _) => ("warning", t("Pas monté", "Not mounted").into()),
        (_, Some("ONLINE") | None) => ("good", t("En ligne", "Online").into()),
        (_, Some(h)) => ("critical", h.into()),
    }
}

/// (pris, total) des disques de données.
pub fn array_space(d: &Value) -> (f64, f64) {
    let sum = |f: &str| list(&d["disks"]["disks"]).filter(|k| k["type"] == "Data").filter_map(|k| k[f].as_f64()).sum::<f64>();
    (sum("used"), sum("size"))
}

/// « Vérification de la parité », « Reconstruction du disque »…
pub fn parity_word(action: &str) -> &'static str {
    let mut w = action.split_whitespace();
    match (w.next(), w.next()) {
        (Some("recon"), Some("P" | "Q")) => t("Construction de la parité", "Parity sync"),
        (Some("recon"), _) => t("Reconstruction d'un disque", "Disk rebuild"),
        (Some("check"), None) => t("Lecture de contrôle", "Read check"),
        (Some("clear"), _) => t("Effacement d'un disque", "Disk clear"),
        _ => t("Vérification de la parité", "Parity check"),
    }
}

/// Où un partage range ses fichiers.
pub fn kept_on(s: &Value) -> String {
    let pool = disk_name(s["pool"].as_str().filter(|p| !p.is_empty()).unwrap_or("cache"));
    match s["cache"].as_str() {
        Some("only") => pool,
        Some("yes") => format!("{pool} {}", t("puis array", "then array")),
        Some("prefer") => format!("{pool} {}", t("d'abord", "first")),
        Some("no") => "Array".into(),
        _ => String::new(),
    }
}
