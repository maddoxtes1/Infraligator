// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le formulaire d'un conteneur, lu dans un compose et réécrit **dans** ce
//! compose : seules les lignes changées bougent, le reste est gardé tel quel.
use crate::valid_env_key;
use crate::yaml::{Entry, Fault, Item, Node, parse, quoted};

/// Une ligne que le formulaire ne sait pas montrer garde son texte dans `raw`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Port {
    pub host: String,
    pub inside: String,
    pub udp: bool,
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Folder {
    pub host: String,
    pub inside: String,
    pub ro: bool,
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Var {
    pub name: String,
    pub value: String,
    /// Nom sous lequel la machine garde la valeur : `${CLÉ}` dans le compose.
    pub hidden: String,
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub image: String,
    pub restart: String,
    pub cpus: String,
    pub memory: String,
    pub ports: Vec<Port>,
    pub folders: Vec<Folder>,
    pub vars: Vec<Var>,
    /// Autres options, gardées dans le YAML.
    pub more: Vec<String>,
    /// Écrit d'une façon que le formulaire ne sait pas changer.
    pub locked: bool,
}

const KNOWN: [&str; 7] = ["image", "restart", "cpus", "mem_limit", "ports", "volumes", "environment"];

/// Découpe sur `:`, sans couper dans `${NOM:-x}`.
fn split(s: &str) -> Vec<&str> {
    let (mut out, mut from, mut hole) = (Vec::new(), 0, false);
    for (i, c) in s.char_indices() {
        match c {
            '{' if s[..i].ends_with('$') => hole = true,
            '}' => hole = false,
            ':' if !hole => {
                out.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[from..]);
    out
}

/// Texte d'origine d'un élément, sans son décalage ni son tiret.
fn raw(lines: &[&str], i: &Item) -> String {
    let l = lines.get(i.from..i.to).unwrap_or_default();
    l.iter().map(|l| l.trim()).collect::<Vec<_>>().join(" ").trim_start_matches("- ").to_owned()
}

fn only(n: &Node, keys: &[&str]) -> bool {
    n.entries().iter().all(|e| keys.contains(&e.key.as_str()) && matches!(e.node, Node::Text(_)))
}

fn field(n: &Node, k: &str) -> String {
    n.get(k).map(|e| e.node.text().to_owned()).unwrap_or_default()
}

fn port(n: &Node) -> Option<Port> {
    if let Node::Text(t) = n {
        let (t, udp) = match t.rsplit_once('/') {
            Some((t, "udp")) => (t, true),
            Some((t, "tcp")) => (t, false),
            Some(_) => return None,
            None => (t.as_str(), false),
        };
        let p = split(t);
        let (inside, host) = p.split_last()?;
        return (p.len() <= 3).then(|| Port { host: host.join(":"), inside: (*inside).to_owned(), udp, raw: String::new() });
    }
    let proto = field(n, "protocol");
    (matches!(n, Node::Map(..)) && only(n, &["target", "published", "protocol"]) && matches!(proto.as_str(), "" | "tcp" | "udp")).then(|| Port {
        host: field(n, "published"),
        inside: field(n, "target"),
        udp: proto == "udp",
        raw: String::new(),
    })
}

fn folder(n: &Node) -> Option<Folder> {
    if let Node::Text(t) = n {
        let p = split(t);
        let f = |host: &str, inside: &str, ro| Folder { host: host.into(), inside: inside.into(), ro, raw: String::new() };
        return match p.as_slice() {
            [a] => Some(f("", a, false)),
            [h, a] | [h, a, "rw"] => Some(f(h, a, false)),
            [h, a, "ro"] => Some(f(h, a, true)),
            _ => None,
        };
    }
    let kind = field(n, "type");
    (matches!(n, Node::Map(..)) && only(n, &["type", "source", "target", "read_only"]) && matches!(kind.as_str(), "bind" | "volume")).then(|| Folder {
        host: field(n, "source"),
        inside: field(n, "target"),
        ro: field(n, "read_only") == "true",
        raw: String::new(),
    })
}

/// `${CLÉ}` tout seul : la valeur est cachée sur la machine.
fn hole(v: &str) -> Option<&str> {
    let k = v.strip_prefix("${").and_then(|v| v.strip_suffix('}')).or_else(|| v.strip_prefix('$'))?;
    valid_env_key(k).then_some(k)
}

fn var(name: &str, v: &str) -> Var {
    match hole(v) {
        Some(k) => Var { name: name.into(), hidden: k.into(), ..Var::default() },
        // Un dollar est doublé dans un compose. Une vraie référence reste visible.
        None => Var { name: name.into(), value: if v.contains("${") { v.into() } else { v.replace("$$", "$") }, ..Var::default() },
    }
}

fn vars(lines: &[&str], n: &Node) -> Vec<Var> {
    match n {
        Node::Map(m, _) => m
            .iter()
            .map(|e| match &e.node {
                Node::Text(t) => var(&e.key, t),
                _ => Var { raw: lines[e.from..e.to].iter().map(|l| l.trim()).collect::<Vec<_>>().join(" "), ..Var::default() },
            })
            .collect(),
        Node::Seq(l, _) => {
            l.iter().map(|i| i.node.text().split_once('=').map_or_else(|| Var { raw: raw(lines, i), ..Var::default() }, |(k, v)| var(k, v))).collect()
        }
        _ => vec![],
    }
}

fn service(lines: &[&str], e: &Entry) -> Service {
    let n = &e.node;
    let list = |k: &str| n.get(k).map(|e| e.node.items().to_vec()).unwrap_or_default();
    let known = |k: &str| match n.get(k).map(|e| &e.node) {
        None | Some(Node::Empty) => true,
        Some(Node::Text(_)) => !matches!(k, "ports" | "volumes" | "environment"),
        Some(Node::Seq(..)) => matches!(k, "ports" | "volumes" | "environment"),
        Some(Node::Map(..)) => k == "environment",
        Some(Node::Raw) => false,
    };
    Service {
        name: e.key.clone(),
        image: field(n, "image"),
        restart: field(n, "restart"),
        cpus: field(n, "cpus"),
        memory: field(n, "mem_limit"),
        ports: list("ports").iter().map(|i| port(&i.node).unwrap_or_else(|| Port { raw: raw(lines, i), ..Port::default() })).collect(),
        folders: list("volumes").iter().map(|i| folder(&i.node).unwrap_or_else(|| Folder { raw: raw(lines, i), ..Folder::default() })).collect(),
        vars: n.get("environment").map(|e| vars(lines, &e.node)).unwrap_or_default(),
        more: n.entries().iter().map(|e| e.key.clone()).filter(|k| !KNOWN.contains(&k.as_str())).collect(),
        locked: matches!(n, Node::Map(_, true) | Node::Seq(..) | Node::Raw) || !KNOWN.iter().all(|k| known(k)),
    }
}

/// Tous les conteneurs du texte, ou la première ligne qui ne va pas.
pub fn read(text: &str) -> Result<Vec<Service>, Fault> {
    let n = parse(text)?;
    let lines: Vec<&str> = text.lines().collect();
    let Some(s) = n.get("services") else {
        return if n == Node::Empty { Ok(vec![]) } else { Err(Fault { line: 1, why: "services" }) };
    };
    match &s.node {
        Node::Map(..) | Node::Empty => {}
        _ => return Err(Fault { line: s.from + 2, why: "colon" }),
    }
    if let Some(e) = s.node.entries().iter().find(|e| matches!(e.node, Node::Text(_) | Node::Raw)) {
        return Err(Fault { line: e.to, why: "colon" });
    }
    Ok(s.node.entries().iter().map(|e| service(&lines, e)).collect())
}

// --- écriture --------------------------------------------------------------------

fn join(lines: Vec<String>) -> String {
    let mut s = lines.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

fn replace(text: &str, from: usize, to: usize, new: Vec<String>) -> String {
    let mut l: Vec<String> = text.lines().map(str::to_owned).collect();
    l.splice(from.min(l.len())..to.min(l.len()), new);
    join(l)
}

/// Place d'un service : (son entrée, décalage de ses options).
fn place(text: &str, name: &str) -> Option<(Entry, usize)> {
    let e = parse(text).ok()?.get("services")?.node.get(name)?.clone();
    let col = e.node.entries().first().map_or(e.col + 2, |x| x.col);
    Some((e, col))
}

/// Remplace, ajoute ou enlève une option entière.
fn put(text: &str, name: &str, key: &str, body: Vec<String>) -> Option<String> {
    let (e, _) = place(text, name)?;
    if let Some(x) = e.node.get(key) {
        return Some(replace(text, x.from, x.to, body));
    }
    let after = match key {
        "image" => e.from + 1,
        "restart" | "cpus" | "mem_limit" => ["mem_limit", "cpus", "restart", "image"].iter().find_map(|k| e.node.get(k)).map_or(e.to, |x| x.to),
        _ => e.to,
    };
    Some(replace(text, after, after, body))
}

fn scalar(text: String, name: &str, key: &str, old: &str, new: &str) -> Option<String> {
    if old == new {
        return Some(text);
    }
    let (_, col) = place(&text, name)?;
    let plain = !new.is_empty()
        && !matches!(new, "no" | "yes" | "on" | "off" | "true" | "false" | "null")
        && new.bytes().all(|c| c.is_ascii_alphanumeric() || b"._/:@-".contains(&c))
        && new.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !new.ends_with(':');
    let v = if plain { new.to_owned() } else { quoted(new) };
    put(&text, name, key, if new.is_empty() && key != "image" { vec![] } else { vec![format!("{}{key}: {v}", " ".repeat(col))] })
}

/// Réécrit une liste : un élément inchangé garde ses lignes d'origine.
fn list<T: PartialEq>(text: String, name: &str, key: &str, old: &[T], new: &[T], show: impl Fn(&T, bool) -> String) -> Option<String> {
    if old == new {
        return Some(text);
    }
    let (e, col) = place(&text, name)?;
    let lines: Vec<&str> = text.lines().collect();
    let was = e.node.get(key);
    let mut have: Vec<(usize, usize)> = Vec::new();
    let (mut head, mut pad, mut map) = (format!("{}{key}:", " ".repeat(col)), col + 2, false);
    if let Some(x) = was {
        match &x.node {
            Node::Seq(l, false) => {
                head = lines[x.from].to_owned();
                pad = l.first().map_or(pad, |i| i.col);
                have = l.iter().map(|i| (i.from, i.to)).collect();
            }
            Node::Map(l, false) => {
                head = lines[x.from].to_owned();
                pad = l.first().map_or(pad, |i| i.col);
                have = l.iter().map(|i| (i.from, i.to)).collect();
                map = true;
            }
            Node::Map(_, true) => map = true,
            _ => {}
        }
    }
    let mut body = vec![head];
    // Les commentaires entre deux éléments suivent celui d'après.
    let start = |i: usize| if i == 0 { was.map_or(0, |x| x.from + 1) } else { have[i - 1].1 };
    let mut used = vec![false; old.len()];
    for n in new {
        match (0..old.len().min(have.len())).find(|i| !used[*i] && old[*i] == *n) {
            Some(i) => {
                used[i] = true;
                body.extend(lines[start(i)..have[i].1].iter().map(|l| (*l).to_owned()));
            }
            None => body.push(format!("{}{}{}", " ".repeat(pad), if map { "" } else { "- " }, show(n, map))),
        }
    }
    put(&text, name, key, if new.is_empty() { vec![] } else { body })
}

fn show_port(p: &Port, _: bool) -> String {
    if !p.raw.is_empty() {
        return p.raw.clone();
    }
    let host = if p.host.is_empty() { String::new() } else { format!("{}:", p.host) };
    quoted(&format!("{host}{}{}", p.inside, if p.udp { "/udp" } else { "" }))
}

fn show_folder(f: &Folder, _: bool) -> String {
    if !f.raw.is_empty() {
        return f.raw.clone();
    }
    // Case laissée vide : un dossier à côté du compose, au même nom.
    let host = if f.host.is_empty() { format!("./{}", f.inside.trim_matches('/').replace('/', "-")) } else { f.host.clone() };
    quoted(&format!("{host}:{}{}", f.inside, if f.ro { ":ro" } else { "" }))
}

fn show_var(v: &Var, map: bool) -> String {
    if !v.raw.is_empty() {
        return v.raw.clone();
    }
    let val = if !v.hidden.is_empty() {
        format!("${{{}}}", v.hidden)
    } else if v.value.contains("${") {
        v.value.clone()
    } else {
        v.value.replace('$', "$$")
    };
    if map { format!("{}: {}", quoted(&v.name), quoted(&val)) } else { quoted(&format!("{}={val}", v.name)) }
}

/// Met le formulaire `new` à la place du conteneur du même nom.
pub fn write(text: &str, new: &Service) -> Option<String> {
    let old = read(text).ok()?.into_iter().find(|s| s.name == new.name && !s.locked)?;
    let n = &new.name;
    let t = scalar(text.to_owned(), n, "image", &old.image, &new.image)?;
    let t = scalar(t, n, "restart", &old.restart, &new.restart)?;
    let t = scalar(t, n, "cpus", &old.cpus, &new.cpus)?;
    let t = scalar(t, n, "mem_limit", &old.memory, &new.memory)?;
    let t = list(t, n, "ports", &old.ports, &new.ports, show_port)?;
    let t = list(t, n, "volumes", &old.folders, &new.folders, show_folder)?;
    let t = list(t, n, "environment", &old.vars, &new.vars, show_var)?;
    Some(volumes(&t, &new.folders))
}

/// Étiquette d'image, telle que Docker l'accepte.
pub fn valid_tag(t: &str) -> bool {
    (1..=128).contains(&t.len()) && !t.starts_with(['.', '-']) && t.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// La même image avec une autre étiquette. Rien si elle n'en a pas, ou si elle
/// est figée par une empreinte.
pub fn retag(image: &str, to: &str) -> Option<String> {
    let (repo, tag) = image.rsplit_once(':')?;
    (valid_tag(to) && valid_tag(tag) && !repo.is_empty() && !repo.contains('@')).then(|| format!("{repo}:{to}"))
}

/// Change la version d'une image partout où elle est écrite en toutes lettres.
/// Le reste du fichier garde son texte. Rien si elle n'y est pas.
pub fn bump(text: &str, from: &str, to: &str) -> Option<String> {
    let new = retag(from, to)?;
    let l: Vec<Service> = read(text).ok()?.into_iter().filter(|s| s.image == from).collect();
    if l.is_empty() {
        return None;
    }
    l.into_iter().try_fold(text.to_owned(), |t, s| write(&t, &Service { image: new.clone(), ..s }))
}

/// Un volume nommé doit être déclaré en bas du fichier.
fn volumes(text: &str, l: &[Folder]) -> String {
    let mut t = text.to_owned();
    for f in l.iter().filter(|f| f.raw.is_empty()) {
        let n = f.host.as_str();
        if n.is_empty() || n.starts_with(['/', '.', '~', '$']) || !crate::action::valid_container(n) {
            continue;
        }
        let Ok(d) = parse(&t) else { return t };
        match d.get("volumes") {
            None => t = format!("{t}volumes:\n  {n}: {{}}\n"),
            Some(v) if v.node.get(n).is_none() && !matches!(v.node, Node::Map(_, true) | Node::Raw | Node::Text(_)) => {
                let col = v.node.entries().first().map_or(2, |e| e.col);
                t = replace(&t, v.to, v.to, vec![format!("{}{n}: {{}}", " ".repeat(col))]);
            }
            Some(_) => {}
        }
    }
    t
}

/// Nouveau conteneur à la fin de `services`.
pub fn add(text: &str, name: &str) -> Option<String> {
    let d = parse(text).ok()?;
    let new = |col: usize| {
        let p = " ".repeat(col);
        vec![format!("{p}{name}:"), format!("{p}{p}image: \"\""), format!("{p}{p}restart: unless-stopped")]
    };
    match d.get("services") {
        None => Some(format!("{text}services:\n{}", join(new(2)))),
        Some(s) if matches!(s.node, Node::Map(_, false) | Node::Empty) => {
            let col = s.node.entries().first().map_or(2, |e| e.col);
            s.node.get(name).is_none().then(|| replace(text, s.to, s.to, new(col)))
        }
        Some(_) => None,
    }
}

pub fn remove(text: &str, name: &str) -> Option<String> {
    let (e, _) = place(text, name)?;
    Some(replace(text, e.from, e.to, vec![]))
}

pub fn rename(text: &str, old: &str, new: &str) -> Option<String> {
    let (e, _) = place(text, old)?;
    if !crate::action::valid_name(new) || place(text, new).is_some() {
        return None;
    }
    let l = text.lines().nth(e.from)?;
    // Après la clé, le reste de la ligne (commentaire, ancre) est gardé.
    let rest = l[e.col..].split_once(':')?.1;
    Some(replace(text, e.from, e.from + 1, vec![format!("{}{new}:{rest}", " ".repeat(e.col))]))
}

// --- valeurs à cacher ------------------------------------------------------------

/// Le nom d'une variable ressemble à celui d'un mot de passe.
pub fn looks_secret(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    let last = n.rsplit(['_', '-', '.']).next().unwrap_or("");
    n.split(['_', '-', '.']).any(|w| {
        ["PASS", "PASSE", "PASSWD", "PASSWORT", "PWD", "PW", "MDP", "JETON", "SECRET", "SECRETS", "TOKEN", "CREDENTIAL", "CREDENTIALS", "PASSPHRASE"]
            .contains(&w)
    }) || ["KEY", "APIKEY", "CLE"].contains(&last)
        || ["PASSWORD", "TOKEN", "SECRET", "APIKEY"].iter().any(|k| n.contains(k))
}

fn worth_hiding(v: &Var) -> bool {
    let x = v.value.trim();
    if x.is_empty() || !v.raw.is_empty() || !v.hidden.is_empty() || x.contains("${") {
        return false;
    }
    // « postgres://nom:motdepasse@hote »
    let login = x.split_once("://").and_then(|(_, r)| r.split('/').next()?.rsplit_once('@')).is_some_and(|(l, _)| l.contains(':'));
    let path =
        x.starts_with('/') && !x.contains(' ') && x.len() < 200 && ["FILE", "PATH", "DIR", "KEY"].iter().any(|k| v.name.to_ascii_uppercase().ends_with(k));
    login || (looks_secret(&v.name) && !path && !matches!(x.to_ascii_lowercase().as_str(), "true" | "false" | "yes" | "no" | "on" | "off"))
}

/// Nom libre pour garder une valeur sur la machine.
pub fn free_key(name: &str, service: &str, used: impl Fn(&str) -> bool) -> String {
    let clean = |s: &str| {
        let s: String = s.to_ascii_uppercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        s.trim_start_matches(|c: char| !c.is_ascii_uppercase()).chars().take(50).collect::<String>()
    };
    let a = Some(clean(name)).filter(|x| !x.is_empty()).unwrap_or_else(|| "SECRET".into());
    let b: String = clean(&format!("{service}_{a}"));
    [a.clone(), b].into_iter().chain((2..).map(|i| format!("{a}_{i}"))).find(|k| valid_env_key(k) && !used(k)).unwrap_or(a)
}

/// Remplace chaque mot de passe écrit en clair par `${NOM}` et rend les valeurs
/// à part. Toujours le même résultat pour le même texte : l'agent s'en sert à la
/// lecture (elles ne quittent pas la machine) et à l'écriture (il les retrouve).
pub fn conceal(text: &str) -> (String, Vec<(String, String)>) {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut t = text.to_owned();
    for s in read(text).unwrap_or_default().into_iter().filter(|s| !s.locked) {
        let mut n = s.clone();
        for v in &mut n.vars {
            if worth_hiding(v) {
                let same = out.iter().find(|o| o.0 == v.name && o.1 == v.value).map(|o| o.0.clone());
                let k = same.unwrap_or_else(|| {
                    let k =
                        free_key(&v.name, &s.name, |k| out.iter().any(|o| o.0 == k) || text.contains(&format!("${{{k}")) || text.contains(&format!("${k}")));
                    out.push((k.clone(), v.value.clone()));
                    k
                });
                v.value.clear();
                v.hidden = k;
            }
        }
        if n != s {
            t = write(&t, &n).unwrap_or(t);
        }
    }
    (t, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "# ma stack\nservices:\n  web:\n    image: a/b:1 # figée\n    ports:\n      # la page\n      - 8080:80 # http\n      - \"127.0.0.1:53:53/udp\"\n      - target: 9\n        published: 10\n        mode: host\n    environment:\n      TZ: America/Toronto\n      DB_PASSWORD: \"p$$w:'x\"\n      VIDE:\n    healthcheck:\n      test: [\"CMD\", \"x\"]\n    volumes: [\"./d:/d\", v:/v:ro]\n\n  db:\n    image: pg\n    environment:\n    - DB_PASSWORD=autre\n    - POSTGRES_PASSWORD_FILE=/run/x\n    - URL=pg://u:mdp@db/x\n    - HERITE\n    - T=${T:-2}\nvolumes:\n  v:\n";

    fn get(t: &str, n: &str) -> Service {
        read(t).unwrap().into_iter().find(|s| s.name == n).unwrap()
    }

    #[test]
    fn version_bump() {
        let t = "services:\n  # le proxy\n  a:\n    image: x/y:1.2.0   # figée\n    volumes: [\"./a:/a\"]\n  b:\n    image: \"x/y:1.2.0\"\n  c:\n    image: x/z:1.2.0\n    environment:\n      - A=x/y:1.2.0\n";
        let n = bump(t, "x/y:1.2.0", "1.3.0").unwrap();
        assert_eq!(n.matches("x/y:1.3.0").count(), 2, "{n}");
        assert!(n.contains("# le proxy") && n.contains("x/z:1.2.0") && n.contains("A=x/y:1.2.0") && n.contains("[\"./a:/a\"]"), "{n}");
        for (from, to) in
            [("x/w:1.2.0", "2"), ("x/y:1.2.0", "2\n    privileged: true"), ("x/y:1.2.0", "a:b"), ("x/y:1.2.0", ""), ("x/y:1.2.0", "2@sha256"), ("x/y", "2")]
        {
            assert!(bump(t, from, to).is_none(), "{from} {to:?}");
        }
        assert!(bump("services:\n  a:\n    image: x/y:${V}\n", "x/y:1.2.0", "2").is_none());
        assert_eq!(retag("198.51.100.2:5000/a", "2"), None);
        assert_eq!(retag("x/y@sha256:abc", "2"), None);
        assert_eq!(retag("198.51.100.2:5000/a:1", "2").as_deref(), Some("198.51.100.2:5000/a:2"));
    }

    #[test]
    fn reads_forms() {
        let w = get(T, "web");
        assert_eq!((w.image.as_str(), w.ports.len(), w.locked), ("a/b:1", 3, false));
        assert_eq!((w.ports[1].host.as_str(), w.ports[1].udp), ("127.0.0.1:53", true));
        assert!(w.ports[2].raw.contains("mode: host"));
        assert_eq!((w.folders[1].host.as_str(), w.folders[1].ro), ("v", true));
        assert_eq!((w.vars[1].value.as_str(), w.vars[2].raw.as_str()), ("p$w:'x", "VIDE:"));
        assert_eq!(w.more, ["healthcheck"]);
        let d = get(T, "db");
        assert_eq!((d.vars[3].raw.as_str(), d.vars[4].value.as_str()), ("HERITE", "${T:-2}"));
        assert_eq!(read("a: 1").unwrap_err().why, "services");
        assert_eq!(read("services:\n  web:\n    imag").unwrap_err(), Fault { line: 3, why: "colon" });
        assert!(read("services:\n").unwrap().is_empty() && read("").unwrap().is_empty());
        assert!(get("services:\n  a: {image: b}\n", "a").locked);
    }

    #[test]
    fn unchanged_form_changes_nothing() {
        for s in read(T).unwrap() {
            assert_eq!(write(T, &s).unwrap(), T);
        }
    }

    #[test]
    fn changes_only_its_lines() {
        let mut w = get(T, "web");
        w.ports[1].host = "54".into();
        w.vars.push(Var { name: "A".into(), value: "x$y\"z".into(), ..Var::default() });
        w.image = "a/b:2".into();
        w.cpus = "0.5".into();
        let t = write(T, &w).unwrap();
        for x in [
            "# ma stack\n",
            "      # la page\n      - 8080:80 # http\n",
            "      - \"54:53/udp\"\n",
            "        mode: host\n",
            "      \"A\": \"x$$y\\\"z\"\n",
            "    image: a/b:2\n    cpus: 0.5\n",
            "      test: [\"CMD\", \"x\"]\n",
            "    - HERITE\n",
        ] {
            assert!(t.contains(x), "{x}\n{t}");
        }
        assert_eq!(get(&t, "web"), w);
        assert_eq!(get(&t, "db"), get(T, "db"));
        // Et retour en arrière, à la mise en forme près.
        let mut w2 = get(T, "web");
        w2.folders.clear();
        w2.ports.clear();
        let t2 = write(&t, &w2).unwrap();
        assert!(!t2.contains("ports:") && !t2.contains("./d") && !t2.contains("cpus"));
        assert_eq!(get(&t2, "web"), w2);
    }

    #[test]
    fn builds_from_nothing() {
        let t = add("", "web").unwrap();
        let mut s = get(&t, "web");
        s.image = "nginx:1".into();
        s.restart = "no".into();
        s.ports = vec![Port { host: "80".into(), inside: "80".into(), ..Port::default() }];
        s.folders = vec![Folder { inside: "/config/x".into(), ..Folder::default() }, Folder { host: "data".into(), inside: "/d".into(), ..Folder::default() }];
        s.vars = vec![Var { name: "P".into(), hidden: "P".into(), ..Var::default() }];
        let t = write(&t, &s).unwrap();
        assert_eq!(
            t,
            "services:\n  web:\n    image: nginx:1\n    restart: \"no\"\n    ports:\n      - \"80:80\"\n    volumes:\n      - \"./config-x:/config/x\"\n      - \"data:/d\"\n    environment:\n      - \"P=${P}\"\nvolumes:\n  data: {}\n"
        );
        let t = add(&t, "db").unwrap();
        assert!(t.contains("  db:\n    image: \"\"\n"));
        assert_eq!(read(&t).unwrap().len(), 2);
        assert!(add(&t, "db").is_none());
        let t = rename(&t, "db", "base").unwrap();
        assert!(rename(&t, "base", "web").is_none() && rename(&t, "base", "a: b").is_none());
        assert_eq!(read(&remove(&t, "base").unwrap()).unwrap().len(), 1);
    }

    #[test]
    fn a_field_cannot_escape() {
        let t = add("", "a").unwrap();
        for evil in ["x\n    privileged: true", "x\"\n  b:", "x # y", "\\", "${A}\"", "x: y", "*a", "!!b", "[", "'", "\t", "\r\nb: c"] {
            let mut s = get(&t, "a");
            s.image = evil.into();
            s.restart = evil.into();
            s.ports = vec![Port { host: evil.into(), inside: evil.into(), ..Port::default() }];
            s.vars = vec![Var { name: evil.into(), value: evil.into(), ..Var::default() }];
            let w = write(&t, &s).unwrap();
            let r = read(&w).unwrap();
            assert_eq!((r.len(), r[0].more.len()), (1, 0), "{evil}\n{w}");
        }
    }

    #[test]
    fn hides_passwords() {
        let (t, v) = conceal(T);
        assert_eq!(v, [("DB_PASSWORD".into(), "p$w:'x".into()), ("DB_DB_PASSWORD".into(), "autre".into()), ("URL".into(), "pg://u:mdp@db/x".to_owned())]);
        for x in ["p$$w", "autre", "mdp@"] {
            assert!(!t.contains(x), "{x}\n{t}");
        }
        assert!(
            t.contains("POSTGRES_PASSWORD_FILE=/run/x") && t.contains("- DB_PASSWORD=${DB_DB_PASSWORD}") || t.contains("\"DB_PASSWORD=${DB_DB_PASSWORD}\"")
        );
        assert_eq!(conceal(&t), (t.clone(), vec![]), "déjà caché");
        for n in ["DB_PASS", "API_KEY", "MDP", "JWT_SECRET", "github-token", "PGPASSWORD", "NEXTAUTH_SECRET"] {
            assert!(looks_secret(n), "{n}");
        }
        for n in ["KEYBOARD", "TZ", "PASSIVE", "KEY_COUNT", "BYPASS"] {
            assert!(!looks_secret(n), "{n}");
        }
    }
}
