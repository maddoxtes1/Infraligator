// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
//! Templates : le lecteur YAML maison, et ce qu'il garde d'un fichier importé.
#![no_main]
#[allow(dead_code)]
#[path = "../../crates/infra-dash/src/templates.rs"]
mod templates;

use libfuzzer_sys::fuzz_target;
use serde_json::json;

fuzz_target!(|text: &str| {
    let _ = templates::parse(text);
    // Un fichier accepté est réécrit une fois pour toutes : le relire ne change
    // rien, et rien d'illisible n'est gardé.
    if let Ok((name, y)) = templates::import(text) {
        assert!(infra_proto::action::valid_name(&name));
        assert_eq!(templates::import(&y).expect("template gardé, illisible"), (name, y));
    }
    // Des champs libres ne peuvent pas ajouter une clé au fichier.
    let compose = "services:\n  a:\n    image: x\n";
    let mut p = text.splitn(3, '\n');
    let mut next = || p.next().unwrap_or("");
    let b = json!({"name": "a", "description": next(), "compose": compose, "notes": [next(), next()]});
    let (_, y) = templates::store(&b, "").expect("champs libres refusés");
    let t = templates::parse(&y).expect("yaml relu");
    assert_eq!(t["compose"], compose, "{y}");
    assert!(t["targets"].is_null() && t["variables"].is_null() && t["name"] == "a", "{y}");
});
