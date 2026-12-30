// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Lecture rapide d'un docker-compose collé : ce qu'il contient, pour l'écran.
//! Ce n'est **pas** un contrôle de sécurité : celui-là est fait par l'agent, sur
//! la forme normalisée par Docker.

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// Conteneurs : (service, image).
    pub services: Vec<(String, String)>,
    /// Variables `${NOM}` ou `${NOM:-défaut}` : (nom, valeur par défaut).
    pub vars: Vec<(String, String)>,
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    let s = if s.starts_with(['"', '\'']) { s } else { s.split(" #").next().unwrap_or(s).trim() };
    s.trim_matches(['"', '\''])
}

/// Chaque `${…}` : (début, fin, nom, défaut). `$$` est un dollar ordinaire.
fn holes(text: &str) -> Vec<(usize, usize, &str, &str)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(p) = text[i..].find('$') {
        let at = i + p;
        let rest = &text[at + 1..];
        if rest.starts_with('$') {
            i = at + 2;
            continue;
        }
        i = at + 1;
        let Some(end) = rest.strip_prefix('{').and_then(|r| r.find(['}', '\n'])).filter(|e| rest.as_bytes().get(e + 1) == Some(&b'}')) else { continue };
        let inner = &rest[1..=end];
        let n = inner.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(inner.len());
        let (name, tail) = inner.split_at(n);
        let default = tail.strip_prefix(":-").or_else(|| tail.strip_prefix('-'));
        if name.is_empty() || (default.is_none() && !tail.is_empty()) {
            continue;
        }
        let stop = at + end + 3;
        out.push((at, stop, name, default.unwrap_or("")));
        i = stop;
    }
    out
}

pub fn scan(text: &str) -> Seen {
    let mut seen = Seen::default();
    let (mut inside, mut depth) = (false, None);
    for l in text.lines() {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let pad = l.len() - l.trim_start().len();
        if pad == 0 {
            inside = t.split('#').next().is_some_and(|t| t.trim() == "services:");
            depth = None;
        } else if inside {
            let first = *depth.get_or_insert(pad);
            if pad == first {
                if let Some((n, _)) = t.split_once(':') {
                    seen.services.push((unquote(n).to_owned(), String::new()));
                }
            } else if let (Some(i), Some(s)) = (t.strip_prefix("image:"), seen.services.last_mut()) {
                s.1 = unquote(i).to_owned();
            }
        }
    }
    for (_, _, n, d) in holes(text) {
        if !seen.vars.iter().any(|v| v.0 == n) {
            seen.vars.push((n.to_owned(), d.to_owned()));
        }
    }
    seen
}

/// Écrit les valeurs dans le texte. Ce que `value` ne connaît pas reste tel quel.
/// Un dollar dans une valeur est doublé : Docker ne doit pas le relire.
pub fn fill(text: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut from = 0;
    for (a, b, n, _) in holes(text) {
        if let Some(v) = value(n) {
            out.push_str(&text[from..a]);
            out.push_str(&v.replace('$', "$$"));
            from = b;
        }
    }
    out.push_str(&text[from..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = "name: photos\nservices:\n  # app\n  web:\n    image: \"ex/web:${TAG:-2}\"\n    environment:\n      - A=$${B}\n      - MDP=${MDP}\n  base: # x\n    image: pg:17 # y\nvolumes:\n  d:\n";

    #[test]
    fn scans() {
        let s = scan(C);
        assert_eq!(s.services, [("web".into(), "ex/web:${TAG:-2}".into()), ("base".into(), "pg:17".into())]);
        assert_eq!(s.vars, [("TAG".into(), "2".into()), ("MDP".into(), String::new())]);
        assert_eq!(scan(""), Seen::default());
        for odd in ["$", "${", "${}", "${A", "${A\n}", "${A:?x}", "é$é${é}", "$${A}", "services:\n a", "services:\n  é:\n    image:"] {
            assert!(scan(odd).vars.is_empty(), "{odd}");
        }
    }

    #[test]
    fn fills() {
        let f = |n: &str| (n == "TAG").then(|| "a$b".to_owned());
        assert_eq!(fill("x ${TAG:-2} ${MDP} $${TAG} ${TAG}", f), "x a$$b ${MDP} $${TAG} a$$b");
        assert_eq!(fill("", f), "");
    }
}
