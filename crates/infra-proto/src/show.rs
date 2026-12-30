// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Affichage de ce qui va être signé : le même dans le navigateur et `infra-sign`.
use crate::action::{Action, Level};
use serde_json::Value;

/// Texte sûr à afficher : pas de séquence de terminal, pas de caractère
/// invisible ni de sens d'écriture inversé qui cacherait le vrai contenu.
pub fn safe(s: &str) -> String {
    s.chars().map(|c| if c == ' ' || c.is_ascii_graphic() || c.is_alphanumeric() { c.to_string() } else { c.escape_unicode().to_string() }).collect()
}

fn show(v: &Value, pad: usize, out: &mut String) {
    let p = " ".repeat(pad);
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, v) in m {
                match v {
                    Value::Object(_) | Value::Array(_) => {
                        out.push_str(&format!("{p}{} :\n", safe(k)));
                        show(v, pad + 2, out);
                    }
                    Value::String(s) if s.contains('\n') => {
                        out.push_str(&format!("{p}{} :\n", safe(k)));
                        for l in s.split('\n') {
                            out.push_str(&format!("{p}  │ {}\n", safe(l)));
                        }
                    }
                    _ => out.push_str(&format!("{p}{} : {}\n", safe(k), safe(&v.to_string()))),
                }
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for v in a {
                if v.is_object() || v.is_array() {
                    out.push_str(&format!("{p}-\n"));
                    show(v, pad + 2, out);
                } else {
                    out.push_str(&format!("{p}- {}\n", safe(&v.to_string())));
                }
            }
        }
        _ => out.push_str(&format!("{p}{}\n", safe(&v.to_string()))),
    }
}

/// Ce que contient une action, en clair. Seule exception, annoncée à l'écran : un
/// mot de passe qu'on vient de taper, remplacé par des étoiles.
pub fn describe(a: &Action, level: Level) -> String {
    let mut a = a.clone();
    if a.action == "template.deploy" {
        if let Some(m) = a.params.as_object_mut() {
            m.remove("salt");
        }
        if let Some(m) = a.params.get_mut("values").and_then(Value::as_object_mut) {
            m.values_mut().for_each(|v| *v = "•••••••• (caché)".into());
        }
    }
    // Pareil dans les cases d'Unraid : seulement une variable marquée cachée.
    if a.action == "unraid.docker" {
        let fields = a.params.get_mut("form").and_then(|f| f.get_mut("fields")).and_then(Value::as_array_mut);
        for f in fields.into_iter().flatten().filter(|f| f["kind"] == "Variable" && f["hidden"] == true && f["value"].is_string()) {
            f["value"] = "•••••••• (caché)".into();
        }
    }
    let a = &a;
    let mut s = format!("  machine : {}\n  action  : {}\n  cible   : {}\n  niveau  : {level:?}\n", safe(&a.agent), safe(&a.action), safe(&a.target));
    s.push_str("  paramètres :\n");
    show(&a.params, 4, &mut s);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn typed_passwords_are_starred_and_nothing_else() {
        let p = json!({"values": {"DB_PASS": "tres-secret"}, "compose": "a: tres-visible", "salt": "xyz"});
        let s = describe(&Action::new("m", "template.deploy", "x", p.clone(), "n", 1), Level::Sensible);
        assert!(s.contains("DB_PASS") && s.contains("caché") && s.contains("tres-visible") && !s.contains("tres-secret"));
        let u = json!({"form": {"fields": [{"kind": "Variable", "name": "PASS", "value": "tres-secret", "hidden": true}, {"kind": "Path", "value": "/boot", "hidden": true}]}});
        let s = describe(&Action::new("m", "unraid.docker", "x", u, "n", 1), Level::Sensible);
        assert!(s.contains("PASS") && s.contains("caché") && s.contains("/boot") && !s.contains("tres-secret"));
        // Ailleurs, « values » n'a rien de spécial : on montre tout.
        assert!(describe(&Action::new("m", "stack.up", "x", p, "n", 1), Level::Sensible).contains("tres-secret"));
    }
}
