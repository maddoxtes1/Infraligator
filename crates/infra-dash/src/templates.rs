// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Templates : petit sous-ensemble de YAML pour l'en-tête, compose laissé tel
//! quel. C'est l'agent qui contrôle ce qui est installé.
use infra_proto::action::valid_name;
use infra_proto::{compose, service, valid_env_key};
use serde_json::{Map, Value, json};

// Aucune autre dépendance : l'aperçu (infra-demo) compile aussi ce fichier.
type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Lit : `clé: texte`, `clé: [a, b]`, `clé: {a: b}`, listes `- …` et blocs `|`.
/// Tout le reste (ancres, étiquettes, imbrication) est refusé avec la ligne.
pub fn parse(text: &str) -> Result<Value, BoxError> {
    if text.len() > 64 * 1024 || text.contains('\t') {
        return Err("template : trop long, ou contient des tabulations".into());
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Map::new();
    let mut i = 0;
    let indent = |l: &str| l.len() - l.trim_start().len();
    let skip = |l: &str| l.trim().is_empty() || l.trim_start().starts_with('#');
    while i < lines.len() {
        let l = lines[i];
        i += 1;
        if skip(l) {
            continue;
        }
        let line = i;
        let at = |m: &str| -> BoxError { format!("template, ligne {line} : {m}").into() };
        if indent(l) != 0 {
            return Err(at("indentation inattendue"));
        }
        let (k, v) = l.split_once(':').ok_or_else(|| at("« clé: valeur » attendu"))?;
        let v = v.trim();
        if out.contains_key(k) {
            return Err(at("clé en double"));
        }
        let val = if v == "|" {
            let start = i;
            while i < lines.len() && (lines[i].trim().is_empty() || indent(lines[i]) > 0) {
                i += 1;
            }
            let b = &lines[start..i];
            let n = b.iter().filter(|l| !l.trim().is_empty()).map(|l| indent(l)).min().unwrap_or(0);
            let t: Vec<&str> = b.iter().map(|l| l.get(n..).unwrap_or("")).collect();
            json!(format!("{}\n", t.join("\n").trim_end()))
        } else if v.is_empty() || v.starts_with('#') {
            let mut a = Vec::new();
            while i < lines.len() && (skip(lines[i]) || indent(lines[i]) > 0 || lines[i].starts_with("- ")) {
                if !skip(lines[i]) {
                    let x = lines[i].trim().strip_prefix("- ").ok_or_else(|| at("liste « - » attendue"))?;
                    a.push(scalar(x).ok_or_else(|| at("valeur illisible"))?);
                }
                i += 1;
            }
            Value::Array(a)
        } else {
            scalar(v).ok_or_else(|| at("valeur illisible"))?
        };
        out.insert(k.trim().into(), val);
    }
    check(Value::Object(out))
}

/// Découpe sur les virgules hors guillemets.
fn split_flow(s: &str) -> Option<Vec<&str>> {
    let (mut out, mut start, mut q) = (Vec::new(), 0, None);
    for (i, c) in s.char_indices() {
        match (q, c) {
            (Some(x), c) if c == x => q = None,
            (None, '"' | '\'') => q = Some(c),
            (None, '[' | ']' | '{' | '}') => return None,
            (None, ',') => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if q.is_some() {
        return None;
    }
    if !s[start..].trim().is_empty() {
        out.push(&s[start..]);
    }
    Some(out)
}

fn scalar(v: &str) -> Option<Value> {
    let v = v.trim();
    if let Some(q) = v.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let (body, rest) = v[1..].split_once(q)?;
        let rest = rest.trim();
        return ((rest.is_empty() || rest.starts_with('#')) && !body.contains('\\')).then(|| json!(body));
    }
    if v.starts_with(['&', '*', '!', '>', '|', '%', '@', '`']) {
        return None;
    }
    let v = v.split(" #").next().unwrap_or("").trim();
    if let Some(x) = v.strip_prefix('[') {
        return split_flow(x.strip_suffix(']')?)?.into_iter().map(scalar).collect::<Option<Vec<_>>>().map(Value::Array);
    }
    if let Some(x) = v.strip_prefix('{') {
        let mut m = Map::new();
        for p in split_flow(x.strip_suffix('}')?)? {
            let (k, v) = p.split_once(':')?;
            m.insert(k.trim().into(), scalar(v)?);
        }
        return Some(Value::Object(m));
    }
    Some(v.parse::<i64>().map_or_else(|_| json!(v), |n| json!(n)))
}

fn check(t: Value) -> Result<Value, BoxError> {
    let e = |m: &str| -> Result<Value, BoxError> { Err(format!("template : {m}").into()) };
    for k in t.as_object().into_iter().flatten().map(|(k, _)| k.as_str()) {
        if !["name", "description", "targets", "variables", "compose", "firewall_checklist"].contains(&k) {
            return e(&format!("clé inconnue « {k} »"));
        }
    }
    if !t["name"].as_str().is_some_and(valid_name) {
        return e("name invalide");
    }
    if t["compose"].as_str().is_none_or(str::is_empty) {
        return e("compose absent");
    }
    let mut seen = Vec::new();
    for v in t["variables"].as_array().into_iter().flatten() {
        let k = v["key"].as_str().unwrap_or("");
        if !valid_env_key(k) || seen.contains(&k) {
            return e("variable sans nom valide, ou en double");
        }
        if !["port", "path", "text", "secret"].contains(&v["type"].as_str().unwrap_or("")) {
            return e(&format!("type inconnu pour {k}"));
        }
        if let Some(x) = v.as_object().into_iter().flatten().map(|(x, _)| x.as_str()).find(|x| !["key", "type", "default", "label"].contains(x)) {
            return e(&format!("« {x} » inconnu pour {k}"));
        }
        seen.push(k);
    }
    Ok(t)
}

/// Le compose d'un template, prêt à remplir : les anciennes variables `${NOM}`
/// avec une valeur par défaut sont remplacées, les valeurs cachées restent.
pub fn open(t: &Value) -> String {
    let vars: Vec<&Value> = t["variables"].as_array().into_iter().flatten().collect();
    compose::fill(t["compose"].as_str().unwrap_or(""), |n| {
        let v = vars.iter().find(|v| v["key"] == n && v["type"] != "secret")?;
        Some(match &v["default"] {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            // Sans valeur par défaut : une case vide, à remplir.
            _ => {
                if v["type"] == "path" {
                    "./data".into()
                } else {
                    String::new()
                }
            }
        })
    })
}

/// Texte libre entre guillemets, que `scalar` relira à l'identique.
fn quoted(s: &str) -> String {
    let s: String = s
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| {
            if c == '"' {
                '\''
            } else if c == '\\' {
                '/'
            } else {
                c
            }
        })
        .take(300)
        .collect();
    format!("\"{}\"", s.trim())
}

/// Nom, description et compose → YAML gardé. Un mot de passe écrit en clair n'y
/// entre jamais : seul son nom reste, et il sera redemandé à l'installation.
/// `old` : version précédente, dont les cibles et les notes sont reprises.
pub fn store(b: &Value, old: &str) -> Result<(String, String), BoxError> {
    let s = |k: &str| b[k].as_str().unwrap_or("").trim_end();
    let name = s("name").trim();
    if !valid_name(name) {
        return Err("bad_name".into());
    }
    let (text, _) = service::conceal(s("compose"));
    let l = service::read(&text).map_err(|f| format!("bad_yaml:{} {}", f.line, f.why))?;
    if l.is_empty() {
        return Err("no_service".into());
    }
    let mut out = format!("name: {name}\n");
    if !s("description").trim().is_empty() {
        out += &format!("description: {}\n", quoted(s("description")));
    }
    let mut old = parse(old).unwrap_or_default();
    if b["notes"].is_array() {
        old["firewall_checklist"] =
            b["notes"].as_array().into_iter().flatten().filter(|n| n.as_str().is_some_and(|n| !n.trim().is_empty())).take(30).cloned().collect();
    }
    let list = |k: &str| old[k].as_array().into_iter().flatten().filter_map(Value::as_str).map(quoted).collect::<Vec<_>>();
    if !list("targets").is_empty() {
        out += &format!("targets: [{}]\n", list("targets").join(", "));
    }
    let asked: Vec<String> = compose::scan(&text).vars.into_iter().filter(|v| v.1.is_empty() && valid_env_key(&v.0)).map(|v| v.0).collect();
    if !asked.is_empty() {
        out += "variables:\n";
        out.extend(asked.iter().map(|k| format!("  - {{key: {k}, type: secret}}\n")));
    }
    out += "compose: |\n";
    out.extend(text.lines().map(|l| if l.trim().is_empty() { "\n".into() } else { format!("  {l}\n") }));
    if !list("firewall_checklist").is_empty() {
        out += "firewall_checklist:\n";
        out.extend(list("firewall_checklist").iter().map(|n| format!("  - {n}\n")));
    }
    parse(&out)?;
    Ok((name.to_owned(), out))
}

/// Un fichier exporté, d'ici ou d'ailleurs. Relu puis réécrit en entier : rien
/// n'est gardé tel quel, et un mot de passe en clair est retiré.
pub fn import(text: &str) -> Result<(String, String), BoxError> {
    if text.len() > 65536 {
        return Err("bad_template:trop gros".into());
    }
    let text = text.replace("\r\n", "\n");
    let t = parse(&text).map_err(|e| format!("bad_template:{e}"))?;
    store(&json!({"name": t["name"], "description": t["description"], "compose": open(&t)}), &text)
}

/// Ce que l'écran reçoit d'un template gardé.
pub fn describe(row: Value) -> Value {
    let t = parse(row["yaml"].as_str().unwrap_or("")).unwrap_or_default();
    let images: Vec<String> = compose::scan(t["compose"].as_str().unwrap_or("")).services.into_iter().map(|s| s.1).collect();
    json!({"id": row["id"], "name": row["name"], "updated": row["updated"], "yaml": row["yaml"], "description": t["description"], "compose": open(&t), "images": images, "notes": t["firewall_checklist"]})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_templates_open_filled() {
        let t = parse("name: a\nvariables:\n  - {key: PORT, type: port, default: 3001}\n  - {key: D, type: path, default: \"/opt/a\"}\n  - {key: U, type: text}\n  - {key: S, type: secret}\ncompose: |\n  services:\n    a:\n      image: x\n      ports: [\"${PORT}:80\"]\n      volumes: [\"${D}:/d\"]\n      environment: [\"U=${U}\", \"S=${S}\"]\n").unwrap();
        let c = open(&t);
        assert!(c.contains("\"3001:80\"") && c.contains("\"/opt/a:/d\"") && c.contains("\"U=\"") && c.contains("\"S=${S}\""), "{c}");
        assert_eq!(service::read(&c).unwrap()[0].vars[1].hidden, "S");
    }

    #[test]
    fn store_keeps_names_never_values() {
        let c = "# note\nservices:\n  a:\n    image: x\n\n    environment:\n      DB_PASSWORD: tr3s-secret\n      TZ: UTC\n";
        let (n, y) = store(
            &json!({"name": "a", "description": "Un \"test\"\nx", "compose": c}),
            "name: a\ntargets: [m1]\ncompose: |\n  x\nfirewall_checklist:\n  - \"Ouvrir 80\"\n",
        )
        .unwrap();
        assert!(n == "a" && !y.contains("tr3s-secret") && y.contains("type: secret"), "{y}");
        let t = parse(&y).unwrap();
        assert_eq!((&t["targets"], &t["firewall_checklist"], &t["description"]), (&json!(["m1"]), &json!(["Ouvrir 80"]), &json!("Un 'test'x")));
        let c = open(&t);
        assert!(c.starts_with("# note\nservices:\n  a:\n    image: x\n\n") && c.contains("${DB_PASSWORD}"), "{c}");
        // Ouvert puis gardé de nouveau : rien ne bouge.
        assert_eq!(store(&json!({"name": "a", "description": "Un 'test'x", "compose": c}), &y).unwrap().1, y);
    }

    #[test]
    fn exported_file_comes_back_the_same() {
        let b = json!({"name": "a", "description": "x", "compose": "services:\n  a:\n    image: x\n", "notes": ["Ouvrir 80\nname: b", " ", 3]});
        let (_, y) = store(&b, "").unwrap();
        assert_eq!(parse(&y).unwrap()["firewall_checklist"], json!(["Ouvrir 80name: b"]));
        assert_eq!(import(&y).unwrap(), ("a".into(), y.clone()));
        assert_eq!(import(&y.replace('\n', "\r\n")).unwrap().1, y);
        // Un mot de passe en clair dans le fichier n'est pas gardé.
        let y = import("name: a\ncompose: |\n  services:\n    a:\n      image: x\n      environment:\n        DB_PASSWORD: tr3s\n").unwrap().1;
        assert!(!y.contains("tr3s") && y.contains("DB_PASSWORD"), "{y}");
        assert!(import("services:\n  a:\n    image: x\n").unwrap_err().to_string().starts_with("bad_template:"));
        assert!(import(&"x".repeat(70000)).is_err());
    }

    #[test]
    fn store_refuses_what_cannot_be_read() {
        for (n, c) in [("../a", "services:\n  a:\n    image: x\n"), ("a", ""), ("a", "services:\n\ta: x"), ("a", "services:\n  a:\n    imag"), ("a", "a: 1")] {
            assert!(store(&json!({"name": n, "compose": c}), "").is_err(), "{n} {c}");
        }
        // La description ne peut pas ajouter une clé.
        let y = store(&json!({"name": "a", "description": "x\"\ntargets: [b]", "compose": "services:\n  a:\n    image: x\n"}), "").unwrap().1;
        assert!(parse(&y).unwrap()["targets"].is_null());
    }

    #[test]
    fn refuses_exotic_yaml() {
        for bad in [
            "name: &a b\ncompose: |\n  x",
            "name: a\nname: b",
            "  name: a",
            "name: a",
            "name: a\nfoo: b\ncompose: |\n  x",
            "name: ../a\ncompose: |\n  x",
            "name: a\ncompose: |\n  x\nvariables:\n  - {key: a}",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
