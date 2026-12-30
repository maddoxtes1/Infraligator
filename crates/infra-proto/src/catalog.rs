// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le catalogue Community Applications d'Unraid. Il vient d'Internet et n'importe
//! qui peut y publier : rien n'est cru. Il sert seulement à **remplir les cases** ;
//! l'agent les revérifie ensuite comme si elles avaient été tapées à la main.
//!
//! Les plugins sont laissés de côté : ils ont tous les droits sur Unraid.
use crate::dockerman::{KINDS, PATH_MODES, image_ok, network_ok, url_ok};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Feed {
    #[serde(default)]
    last_updated_timestamp: i64,
    applist: Vec<Raw>,
}

/// Seulement ce qui sert. Tout est `Value` : le format varie d'une app à l'autre.
#[derive(Deserialize)]
#[serde(default, rename_all = "PascalCase")]
#[derive(Default)]
struct Raw {
    name: Value,
    repo: Value,
    repository: Value,
    overview: Value,
    category_list: Value,
    project: Value,
    support: Value,
    network: Value,
    #[serde(rename = "WebUI")]
    web_ui: Value,
    icon: Value,
    privileged: Value,
    extra_params: Value,
    post_args: Value,
    config: Value,
    networking: Value,
    environment: Value,
    data: Value,
    requires: Value,
    moderator_comment: Value,
    #[serde(rename = "CAComment")]
    ca_comment: Value,
    plugin: Value,
    language: Value,
    blacklist: Value,
    deprecated: Value,
    official: Value,
    beta: Value,
    #[serde(rename = "downloads")]
    downloads: Value,
}

pub struct App {
    /// Rang dans le catalogue, stable tant qu'il n'est pas relu.
    pub id: usize,
    pub name: String,
    author: String,
    image: String,
    about: String,
    note: String,
    cats: Vec<String>,
    project: String,
    support: String,
    network: String,
    webui: String,
    icon: String,
    privileged: bool,
    official: bool,
    beta: bool,
    downloads: u64,
    extra: String,
    /// Les cases, gardées en texte : 5 000 apps tiennent ainsi en peu de mémoire.
    fields: String,
    low: String,
}

pub struct Catalog {
    pub at: i64,
    pub apps: Vec<App>,
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_owned(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn yes(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// Du texte à montrer : sans balises ni caractères invisibles, coupé.
fn plain(s: &str, max: usize) -> String {
    let s = s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&nbsp;", " ").replace("&amp;", "&");
    let mut out = String::new();
    let mut rest = s.as_str();
    // `<b>`, `<br/>`, `</a>` : une balise commence par une lettre ou une barre.
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let tag = tail[1..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '/');
        match tail.find('>').filter(|_| tag) {
            Some(e) => {
                out.push(' ');
                rest = &tail[e + 1..];
            }
            None => {
                out.push('<');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    let mut one = String::new();
    for c in out.chars() {
        let c = if c.is_control() || c.is_whitespace() { ' ' } else { c };
        // Marques de sens et espaces de largeur nulle : elles servent à tromper l'œil.
        let sly = matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
        if !sly && !(c == ' ' && one.ends_with(' ')) {
            one.push(c);
        }
        if one.len() >= max {
            one.push('…');
            break;
        }
    }
    one.trim().to_owned()
}

fn link(v: &Value) -> String {
    Some(text(v)).filter(|u| url_ok(u) && u.starts_with("https://")).unwrap_or_default()
}

/// Un nom de docker accepté partout, au plus près de celui de l'app.
fn tidy(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || "_.-".contains(c) { c } else { '-' }).take(60).collect();
    let mut s = s.trim_matches(['-', '.', '_']).to_owned();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    s
}

/// « Extra Parameters » et « Post Arguments » ne sont jamais appliqués d'ici : on dit
/// seulement ce que l'app demande. `--restart` n'en est pas : Unraid relance lui-même.
fn asks(extra: &str, post: &str) -> String {
    let mut out: Vec<&str> = vec![];
    let mut skip = false;
    for w in extra.split_whitespace() {
        if std::mem::take(&mut skip) || w.starts_with("--restart=") {
            continue;
        }
        if w == "--restart" {
            skip = true;
        } else {
            out.push(w);
        }
    }
    let mut s = out.join(" ");
    if !post.trim().is_empty() {
        s = format!("{s} … {}", post.trim()).trim().to_owned();
    }
    plain(&s, 600)
}

fn field(c: &Value) -> Option<Value> {
    let a = &c["@attributes"];
    let s = |k: &str| text(&a[k]);
    let kind = KINDS.into_iter().find(|k| s("Type").eq_ignore_ascii_case(k))?;
    let usual = s("Default");
    // Vide, Unraid prendrait la valeur habituelle : autant la montrer.
    let value = Some(text(&c["value"])).filter(|v| !v.is_empty()).unwrap_or_else(|| usual.clone());
    let mode = s("Mode").to_ascii_lowercase();
    let mode = match kind {
        "Port" => {
            if mode == "udp" {
                "udp"
            } else {
                "tcp"
            }
        }
        "Path" => PATH_MODES.into_iter().find(|m| *m == mode).unwrap_or("rw"),
        _ => "",
    };
    let target = s("Target");
    // Certains s'en servent comme d'un titre entre les cases.
    if matches!(kind, "Variable" | "Label")
        && (target.is_empty() || !target.chars().all(|c| c.is_ascii_alphanumeric() || "_.-/".contains(c)) || s("Name").starts_with("---"))
    {
        return None;
    }
    // Un nom de case ne peut pas porter de guillemets : Unraid le remet dans ses pages.
    let name: String =
        plain(&s("Name"), 90).chars().map(|c| if matches!(c, '\'' | '`') { '’' } else { c }).filter(|c| !matches!(c, '<' | '>' | '&' | '"' | '\\')).collect();
    let name = Some(name.trim().to_owned()).filter(|n| !n.is_empty()).unwrap_or_else(|| if target.is_empty() { kind.into() } else { target.clone() });
    Some(json!({
        "kind": kind, "name": name, "target": target, "mode": mode, "value": value, "usual": usual,
        "about": plain(&s("Description"), 380), "hidden": kind == "Variable" && yes(&a["Mask"]), "must": yes(&a["Required"]),
        "more": s("Display").starts_with("advanced"),
    }))
}

fn app(id: usize, r: &Raw) -> Option<App> {
    if [&r.plugin, &r.language, &r.blacklist, &r.deprecated].iter().any(|v| yes(v)) {
        return None;
    }
    let image = text(&r.repository);
    let name = tidy(&text(&r.name));
    if !image_ok(&image) || name.len() < 2 {
        return None;
    }
    let config: Vec<&Value> = match &r.config {
        Value::Array(l) => l.iter().collect(),
        Value::Object(_) => vec![&r.config],
        _ => vec![],
    };
    // Ancienne forme : ses cases sont ailleurs, et Unraid les convertit mal.
    let some = |v: &Value| !matches!(v, Value::Null) && *v != json!("") && *v != json!([]);
    if config.is_empty() && [&r.networking, &r.environment, &r.data].iter().any(|v| some(v)) {
        return None;
    }
    let fields: Vec<Value> = config.into_iter().filter_map(field).take(200).collect();
    let cats: Vec<String> =
        r.category_list.as_array().into_iter().flatten().map(|c| plain(&text(c).replace(':', ""), 40)).filter(|c| !c.is_empty()).take(8).collect();
    let author = plain(&text(&r.repo), 80);
    let author = author.trim_end_matches("'s Repository").trim_end_matches("' Repository").to_owned();
    let about = plain(&text(&r.overview), 1200);
    let note = [&r.requires, &r.moderator_comment, &r.ca_comment].iter().map(|v| plain(&text(v), 500)).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    Some(App {
        id,
        low: format!("{} {} {}", name, image, author).to_lowercase(),
        name,
        author,
        about,
        note,
        cats,
        project: link(&r.project),
        support: link(&r.support),
        network: Some(text(&r.network).to_lowercase()).filter(|n| network_ok(n) && n != "none").unwrap_or_else(|| "bridge".into()),
        webui: Some(text(&r.web_ui)).filter(|u| url_ok(u)).unwrap_or_default(),
        icon: link(&r.icon),
        privileged: yes(&r.privileged),
        official: yes(&r.official),
        beta: yes(&r.beta),
        downloads: r.downloads.as_u64().unwrap_or(0),
        extra: asks(&text(&r.extra_params), &text(&r.post_args)),
        fields: serde_json::to_string(&fields).ok()?,
        image,
    })
}

impl Catalog {
    pub fn read(json: &[u8]) -> Result<Self, serde_json::Error> {
        let f: Feed = serde_json::from_slice(json)?;
        Ok(Self { at: f.last_updated_timestamp, apps: f.applist.iter().take(50_000).enumerate().filter_map(|(i, r)| app(i, r)).collect() })
    }

    /// Les plus proches d'abord, puis les plus téléchargées. `cat` : sa catégorie.
    pub fn search(&self, q: &str, cat: &str, max: usize) -> Value {
        let q = q.trim().to_lowercase();
        let words: Vec<&str> = q.split_whitespace().take(8).collect();
        let mut l: Vec<(u8, &App)> = self
            .apps
            .iter()
            .filter(|a| cat.is_empty() || a.cats.iter().any(|c| c.split('-').next() == Some(cat)))
            .filter_map(|a| {
                if words.is_empty() {
                    return Some((0, a));
                }
                let n = a.name.to_lowercase();
                if n == q {
                    Some((0, a))
                } else if n.starts_with(&q) {
                    Some((1, a))
                } else if words.iter().all(|w| a.low.contains(w)) {
                    Some((2, a))
                } else {
                    let about = a.about.to_lowercase();
                    words.iter().all(|w| a.low.contains(w) || about.contains(w)).then_some((3, a))
                }
            })
            .collect();
        l.sort_by(|a, b| {
            (a.0, std::cmp::Reverse(a.1.official), std::cmp::Reverse(a.1.downloads)).cmp(&(
                b.0,
                std::cmp::Reverse(b.1.official),
                std::cmp::Reverse(b.1.downloads),
            ))
        });
        if words.is_empty() {
            l.sort_by_key(|a| std::cmp::Reverse(a.1.downloads));
        }
        let mut cats: Vec<&str> = self.apps.iter().flat_map(|a| a.cats.iter().filter_map(|c| c.split('-').next())).collect();
        cats.sort_unstable();
        // Les catégories inventées par une seule personne ne servent à personne.
        let mut cats: Vec<&str> = cats.chunk_by(|a, b| a == b).filter(|l| l.len() * 200 >= self.apps.len()).map(|l| l[0]).collect();
        cats.retain(|c| !c.eq_ignore_ascii_case("status"));
        let apps: Vec<Value> = l
            .iter()
            .take(max)
            .map(|(_, a)| {
                json!({"id": a.id, "name": a.name, "author": a.author, "image": a.image, "about": a.about.chars().take(180).collect::<String>(), "official": a.official, "beta": a.beta, "privileged": a.privileged, "extra": !a.extra.is_empty()})
            })
            .collect();
        json!({"at": self.at, "total": l.len(), "cats": cats, "apps": apps})
    }

    /// Les cases d'une app, dans la même forme que celles d'un docker d'Unraid.
    pub fn view(&self, id: usize) -> Option<Value> {
        let a = self.apps.iter().find(|a| a.id == id)?;
        let fields: Value = serde_json::from_str(&a.fields).ok()?;
        Some(json!({
            "name": a.name, "image": a.image, "network": a.network, "webui": a.webui, "icon": a.icon, "privileged": a.privileged, "extra": false, "fields": fields,
            "app": {"author": a.author, "about": a.about, "note": a.note, "project": a.project, "support": a.support, "official": a.official, "beta": a.beta, "asks": a.extra},
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dockerman::{Field, Form, build};

    fn feed(app: Value) -> Catalog {
        Catalog::read(json!({"last_updated_timestamp": 5, "applist": [app]}).to_string().as_bytes()).unwrap()
    }

    fn form(v: &Value) -> Form {
        let s = |v: &Value| v.as_str().unwrap_or("").to_owned();
        let fields = v["fields"].as_array().unwrap().iter();
        let fields = fields.map(|f| Field {
            i: None,
            kind: s(&f["kind"]),
            name: s(&f["name"]),
            target: s(&f["target"]),
            value: Some(s(&f["value"])),
            mode: s(&f["mode"]),
            hidden: f["hidden"] == true,
        });
        Form {
            image: s(&v["image"]),
            network: s(&v["network"]),
            webui: s(&v["webui"]),
            icon: s(&v["icon"]),
            privileged: v["privileged"] == true,
            fields: fields.collect(),
        }
    }

    #[test]
    fn an_app_fills_boxes_the_agent_accepts() {
        let c = feed(
            json!({"Name": "Mon Appli", "Repo": "x's Repository", "Repository": "example/app", "Overview": "Un <b>test</b>\r\n[b] a < b", "Network": "Bridge", "Config": [
            {"value": "", "@attributes": {"Name": "Don't \"touch\"", "Type": "Port", "Target": "80", "Default": "8080", "Mode": "{3}", "Description": "x", "Required": "true"}},
            {"value": "/mnt/user/appdata/mon-appli", "@attributes": {"Name": "", "Type": "Path", "Target": "/config", "Mode": "RW"}}],
            "ExtraParams": "--restart unless-stopped --cap-add=NET_ADMIN", "PostArgs": ""}),
        );
        let v = c.view(0).unwrap();
        assert_eq!((&v["name"], &v["fields"][0]["value"], &v["fields"][0]["mode"]), (&json!("Mon-Appli"), &json!("8080"), &json!("tcp")));
        assert_eq!((&v["app"]["asks"], &v["app"]["about"], &v["app"]["author"]), (&json!("--cap-add=NET_ADMIN"), &json!("Un test [b] a < b"), &json!("x")));
        let (n, _) = build(None, "Mon-Appli", &form(&v)).unwrap();
        // Rien de ce qu'Unraid met tel quel dans sa commande ne passe par ici.
        assert!(!n.text().contains("NET_ADMIN"));
    }

    #[test]
    fn plugins_and_odd_images_are_left_out() {
        for a in [
            json!({"Name": "abc", "Repository": "example/app", "Plugin": true}),
            json!({"Name": "abc", "Repository": "example/app", "Blacklist": true}),
            json!({"Name": "abc", "Repository": "example/app --privileged"}),
            json!({"Name": "abc", "Repository": "-v"}),
            json!({"Name": ["abc"], "Repository": {"x": 1}}),
        ] {
            assert!(feed(a.clone()).apps.is_empty(), "{a}");
        }
    }

    /// `FEED=applicationFeed.json cargo test -p infra-proto real_feed -- --ignored --nocapture`
    #[test]
    #[ignore = "demande le vrai catalogue"]
    fn real_feed() {
        let t = std::time::Instant::now();
        let c = Catalog::read(&std::fs::read(std::env::var("FEED").unwrap()).unwrap()).unwrap();
        let (mut ok, mut bad) = (0, std::collections::BTreeMap::<String, u32>::new());
        for a in &c.apps {
            match build(None, &a.name, &form(&c.view(a.id).unwrap())) {
                Ok(_) => ok += 1,
                Err(e) => *bad.entry(e).or_default() += 1,
            }
        }
        let size: usize = c.apps.iter().map(|a| a.fields.len() + a.about.len() + a.low.len() + 300).sum();
        println!("{} apps, {ok} acceptées, {} refusées, {} Ko, {:?}", c.apps.len(), bad.values().sum::<u32>(), size / 1024, t.elapsed());
        println!("{}", c.search("jellyfin", "", 5));
        let mut l: Vec<_> = bad.into_iter().collect();
        l.sort_by_key(|x| std::cmp::Reverse(x.1));
        println!("{:?}", &l[..l.len().min(25)]);
    }
}
