// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Seuils d'alerte d'une seule machine : un pour tout, et un par disque au besoin.
use crate::core::text_of;
use crate::text::t;
use crate::widgets::Text;
use infra_proto::state::limit;
use leptos::prelude::*;
use serde_json::{Map, Value, json};
use std::collections::HashSet;

#[derive(Clone, Copy)]
pub struct Limits {
    own: StoredValue<Value>,
    /// Clé (`*disk`, `*temp`, `*storage`), nom, unité, valeur.
    all: StoredValue<Vec<(&'static str, &'static str, &'static str, Text)>>,
    /// Clé du disque, nom montré, valeur ; vide : comme les autres.
    each: StoredValue<Vec<(String, String, Text)>>,
}

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn new(own: &Value, all: Vec<(&'static str, &'static str, &'static str)>, each: Vec<(String, String)>) -> Limits {
    let mut seen = HashSet::new();
    let each = each.into_iter().filter(|(k, _)| !k.is_empty() && seen.insert(k.clone()));
    Limits {
        all: StoredValue::new(all.into_iter().map(|(k, l, u)| (k, l, u, RwSignal::new(limit(own, k, "", &Value::Null).to_string()))).collect()),
        each: StoredValue::new(
            each.map(|(k, l)| {
                let v = RwSignal::new(text_of(&own[&k]));
                (k, l, v)
            })
            .collect(),
        ),
        own: StoredValue::new(own.clone()),
    }
}

/// Machine avec un agent : ses disques, et leur température sur Unraid.
pub fn machine(m: &Value) -> Limits {
    let d = &m["live"]["data"];
    let mut all = vec![("*disk", t("Avertir quand un disque est plein à", "Warn when a disk is"), t("%", "% full"))];
    if m["mode"] == "unraid" {
        all.push(("*temp", t("Avertir quand un disque dépasse", "Warn when a disk is above"), "°C"));
    }
    let mounts = arr(&d["system"]["disks"]).map(|k| (text_of(&k["mount"]), text_of(&k["mount"])));
    let disks = arr(&d["disks"]["disks"]).filter(|k| k["size"].as_f64().is_some_and(|s| s > 0.0) && k["used"].is_number());
    let named = |k: &Value| (text_of(&k["name"]), crate::unraid::disk_name(&text_of(&k["name"])));
    new(&m["thresholds"], all, mounts.chain(disks.map(named)).chain(arr(&d["disks"]["zpools"]).map(named)).collect())
}

/// Proxmox : ses stockages.
pub fn proxmox(i: &Value) -> Limits {
    let l = arr(&i["live"]["data"]["storages"]).collect::<Vec<_>>();
    let many = l.iter().map(|s| text_of(&s["node"])).collect::<HashSet<_>>().len() > 1;
    let each = l.iter().map(|s| {
        let (n, node) = (text_of(&s["storage"]), text_of(&s["node"]));
        (format!("{n}@{node}"), if many { format!("{n} ({node})") } else { n })
    });
    new(&i["config"]["limits"], vec![("*storage", t("Avertir quand un stockage est plein à", "Warn when a storage is"), t("%", "% full"))], each.collect())
}

/// TrueNAS : ses pools, et la température de ses disques.
pub fn truenas(i: &Value) -> Limits {
    let all = vec![
        ("*storage", t("Avertir quand un pool est plein à", "Warn when a pool is"), t("%", "% full")),
        ("*temp", t("Avertir quand un disque dépasse", "Warn when a disk is above"), "°C"),
    ];
    new(&i["config"]["limits"], all, arr(&i["live"]["data"]["pools"]).map(|p| (text_of(&p["name"]), text_of(&p["name"]))).collect())
}

impl Limits {
    pub fn show(self) -> impl IntoView {
        let first = self.all.with_value(|l| l.first().map(|x| x.3));
        let row = |label: String, unit: &'static str, v: Text, like: Option<Text>| {
            view! {
                <label class="limit"><span>{label}</span>
                    <input type="number" min="1" max="100" prop:value=v placeholder=move || like.map(|l| l.get()).unwrap_or_default() on:input:target=move |e| v.set(e.target().value()) />
                    <span class="muted">{unit}</span></label>
            }
        };
        view! {
            {self.all.get_value().into_iter().map(|(_, l, u, v)| row(l.to_owned(), u, v, None)).collect_view()}
            {self.each.with_value(|l| l.len() > 1).then(|| view! {
                <details open=self.each.with_value(|l| l.iter().any(|x| !x.2.get_untracked().is_empty()))><summary>{t("Un autre seuil pour un disque", "Another threshold for one disk")}</summary>
                    <p class="small muted">{t("Vide : comme les autres.", "Empty: same as the others.")}</p>
                    {self.each.get_value().into_iter().map(|(_, l, v)| row(l, "%", v, first)).collect_view()}
                </details>
            })}
        }
    }

    /// Ce qui a été saisi. Un disque absent en ce moment garde son seuil.
    pub fn read(self) -> Result<Value, String> {
        let mut o: Map<String, Value> = self.own.get_value().as_object().cloned().unwrap_or_default();
        let all = self.all.get_value().into_iter().map(|(k, _, _, v)| (k.to_owned(), v, true));
        for (k, v, must) in all.chain(self.each.get_value().into_iter().map(|(k, _, v)| (k, v, false))) {
            let x = v.get_untracked().trim().replace(',', ".");
            if x.is_empty() && !must {
                o.remove(&k);
            } else {
                o.insert(k, json!(x.parse::<f64>().ok().filter(|x| (1.0..=100.0).contains(x)).ok_or("bad_value")?));
            }
        }
        Ok(o.into())
    }
}
