// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le modèle XML d'un docker d'Unraid (`my-NOM.xml`) : le montrer en cases, le
//! changer, en écrire un neuf. Ce qui n'est pas dans les cases garde son texte.
//!
//! Unraid met « Extra Parameters » et « Post Arguments » tels quels dans une
//! commande root. Ils ne sont donc **ni montrés ni changés** ici, seulement gardés.
use crate::action::valid_container;
use crate::service::looks_secret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX: usize = 256 * 1024;
const FIELDS: usize = 200;
pub const KINDS: [&str; 5] = ["Port", "Path", "Variable", "Label", "Device"];
pub const PATH_MODES: [&str; 6] = ["rw", "rw,slave", "rw,shared", "ro", "ro,slave", "ro,shared"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub kids: Vec<Node>,
    pub text: String,
}

// --- lire et écrire ce XML ---------------------------------------------------

struct Read<'a> {
    s: &'a str,
}

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')
}

impl<'a> Read<'a> {
    fn eat(&mut self, p: &str) -> bool {
        self.s.strip_prefix(p).map(|r| self.s = r).is_some()
    }

    fn until(&mut self, p: &str) -> Option<&'a str> {
        let (a, b) = self.s.split_once(p)?;
        self.s = b;
        Some(a)
    }

    fn space(&mut self) {
        self.s = self.s.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn name(&mut self) -> Option<String> {
        let end = self.s.find(|c| !name_char(c)).unwrap_or(self.s.len());
        let (n, r) = self.s.split_at(end);
        self.s = r;
        (!n.is_empty() && n.len() <= 64).then(|| n.to_owned())
    }

    /// Espaces, commentaires et déclaration. Un DOCTYPE est refusé plus loin :
    /// il pourrait définir ses propres entités.
    fn skip(&mut self) -> Option<()> {
        loop {
            self.space();
            if self.eat("<!--") {
                self.until("-->")?;
            } else if self.eat("<?") {
                self.until("?>")?;
            } else {
                return Some(());
            }
        }
    }

    fn node(&mut self, depth: u8) -> Option<Node> {
        if depth > 8 || !self.eat("<") {
            return None;
        }
        let mut n = Node { name: self.name()?, ..Node::default() };
        loop {
            self.space();
            if self.eat("/>") {
                return Some(n);
            }
            if self.eat(">") {
                break;
            }
            let k = self.name()?;
            self.space();
            if !self.eat("=") {
                return None;
            }
            self.space();
            let q = if self.eat("\"") {
                "\""
            } else if self.eat("'") {
                "'"
            } else {
                return None;
            };
            let v = self.until(q)?;
            if v.contains('<') || n.attrs.len() > 40 || n.attrs.iter().any(|a| a.0 == k) {
                return None;
            }
            n.attrs.push((k, plain(v)?));
        }
        loop {
            let at = self.s.find('<')?;
            let (t, r) = self.s.split_at(at);
            n.text += &plain(t)?;
            self.s = r;
            if self.eat("</") {
                if self.name()? != n.name {
                    return None;
                }
                self.space();
                if !self.eat(">") {
                    return None;
                }
                if !n.kids.is_empty() {
                    n.text.clear();
                }
                return Some(n);
            }
            if self.eat("<!--") {
                self.until("-->")?;
            } else if self.eat("<![CDATA[") {
                n.text += self.until("]]>")?;
            } else {
                if n.kids.len() > 600 {
                    return None;
                }
                n.kids.push(self.node(depth + 1)?);
            }
        }
    }
}

/// `&amp;` et compagnie. Une entité inconnue rend le fichier illisible.
fn plain(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut r = s;
    while let Some(i) = r.find('&') {
        out.push_str(&r[..i]);
        let (e, rest) = r[i + 1..].split_once(';')?;
        out.push(entity(e)?);
        r = rest;
    }
    out.push_str(r);
    Some(out)
}

fn entity(e: &str) -> Option<char> {
    Some(match e {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => {
            let n = e.strip_prefix('#')?;
            let n = n.strip_prefix(['x', 'X']).map_or_else(|| n.parse().ok(), |h| u32::from_str_radix(h, 16).ok())?;
            char::from_u32(n).filter(|c| *c != '\0')?
        }
    })
}

fn quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\n' | '\r' | '\t' => o.push_str(&format!("&#{};", c as u32)),
            _ => o.push(c),
        }
    }
    o
}

/// Unraid encode ses valeurs **avant** de les écrire en XML : elles le sont donc
/// deux fois dans le fichier.
fn enc(v: &str) -> String {
    v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn dec(v: &str) -> String {
    v.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

pub fn parse(text: &str) -> Option<Node> {
    if text.len() > MAX || text.contains('\0') {
        return None;
    }
    let mut r = Read { s: text.trim_start_matches('\u{feff}') };
    r.skip()?;
    let n = r.node(0)?;
    r.skip()?;
    (r.s.is_empty() && n.name == "Container").then_some(n)
}

impl Node {
    fn write(&self, out: &mut String, pad: usize) {
        let p = "  ".repeat(pad);
        out.push_str(&format!("{p}<{}", self.name));
        for (k, v) in &self.attrs {
            out.push_str(&format!(" {k}=\"{}\"", quote(v)));
        }
        if self.kids.is_empty() && self.text.is_empty() {
            out.push_str("/>\n");
        } else if self.kids.is_empty() {
            out.push_str(&format!(">{}</{}>\n", quote(&self.text), self.name));
        } else {
            out.push_str(">\n");
            self.kids.iter().for_each(|k| k.write(out, pad + 1));
            out.push_str(&format!("{p}</{}>\n", self.name));
        }
    }

    fn get(&self, k: &str) -> String {
        self.kids.iter().find(|n| n.name == k).map(|n| dec(&n.text)).unwrap_or_default()
    }

    fn attr(&self, k: &str) -> String {
        self.attrs.iter().find(|a| a.0 == k).map(|a| dec(&dec(&a.1))).unwrap_or_default()
    }

    fn put(&mut self, k: &str, v: &str) {
        if self.get(k) == v && self.kids.iter().any(|n| n.name == k) {
            return;
        }
        match self.kids.iter_mut().find(|n| n.name == k) {
            Some(n) => n.text = enc(v),
            None => self.kids.push(Node { name: k.into(), text: enc(v), ..Node::default() }),
        }
    }

    fn put_attr(&mut self, k: &str, v: &str) {
        if self.attr(k) == v && self.attrs.iter().any(|a| a.0 == k) {
            return;
        }
        match self.attrs.iter_mut().find(|a| a.0 == k) {
            Some(a) => a.1 = v.into(),
            None => self.attrs.push((k.into(), v.into())),
        }
    }

    pub fn text(&self) -> String {
        let mut s = "<?xml version=\"1.0\"?>\n".to_owned();
        self.write(&mut s, 0);
        s
    }

    /// Le nom du docker, comme Unraid le cherche.
    pub fn title(&self) -> String {
        self.get("Name")
    }

    pub fn image(&self) -> String {
        self.get("Repository")
    }

    fn fields(&self) -> impl Iterator<Item = &Node> {
        self.kids.iter().filter(|n| n.name == "Config")
    }

    fn secret(&self) -> bool {
        self.attr("Mask") == "true" || (self.attr("Type") == "Variable" && looks_secret(&self.attr("Target")))
    }

    /// Ce que le dashboard peut montrer. Un mot de passe reste sur la machine.
    pub fn view(&self) -> Value {
        let fields: Vec<Value> = self
            .fields()
            .enumerate()
            .map(|(i, c)| {
                let hidden = c.secret();
                let show = |v: String| if hidden { String::new() } else { v };
                json!({
                    "i": i, "kind": c.attr("Type"), "name": c.attr("Name"), "target": c.attr("Target"), "mode": c.attr("Mode"),
                    "value": show(dec(&c.text)), "usual": show(c.attr("Default")), "about": c.attr("Description"),
                    "hidden": hidden, "set": !c.text.is_empty() || !c.attr("Default").is_empty(), "more": c.attr("Display").starts_with("advanced"),
                })
            })
            .collect();
        json!({
            "name": self.title(), "image": self.image(), "network": self.get("Network"), "webui": self.get("WebUI"), "icon": self.get("Icon"),
            "privileged": self.get("Privileged").eq_ignore_ascii_case("true"), "extra": self.extra(), "fields": fields,
        })
    }

    /// Les dossiers de la machine qu'il ouvre.
    pub fn paths(&self) -> Vec<String> {
        self.fields().filter(|c| c.attr("Type").eq_ignore_ascii_case("path")).map(Node::used).filter(|v| !v.trim().is_empty()).collect()
    }

    /// Vide : c'est la valeur habituelle qu'Unraid prend.
    fn used(&self) -> String {
        Some(dec(&self.text)).filter(|v| !v.is_empty()).unwrap_or_else(|| self.attr("Default"))
    }

    pub fn extra(&self) -> bool {
        ["ExtraParams", "PostArgs"].iter().any(|k| !self.get(k).trim().is_empty())
    }

    /// Unraid ne lit bien que la deuxième forme de ces fichiers.
    pub fn recent(&self) -> bool {
        self.attr("version") == "2"
    }
}

// --- le changer ----------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Form {
    pub image: String,
    pub network: String,
    #[serde(default)]
    pub webui: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub privileged: bool,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Sa place dans l'ancien modèle ; absent : ajoutée.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i: Option<usize>,
    pub kind: String,
    pub name: String,
    pub target: String,
    /// Absent : la valeur déjà sur la machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub hidden: bool,
}

/// Ce qui donne au docker un pouvoir sur la machine elle-même.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Risk {
    Privileged,
    /// Paramètres en plus d'Unraid, avec une **autre** image qu'avant.
    Extra,
    Network(String),
    Device(String),
    /// Dossier de la machine. L'appelant sait lesquels sont permis.
    Path(String),
}

fn calm(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(char::is_control)
}

/// Texte qu'Unraid remet dans ses pages : rien qui puisse en sortir.
fn label(s: &str, max: usize) -> bool {
    calm(s, max) && !s.contains(['<', '>', '&', '"', '\'', '\\', '`'])
}

pub fn image_ok(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !s.contains("..")
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-/:@".contains(c))
}

pub fn url_ok(s: &str) -> bool {
    s.is_empty()
        || (s.len() <= 500
            && (s.starts_with("http://") || s.starts_with("https://"))
            && s.chars().all(|c| c.is_ascii_alphanumeric() || "-._~:/?#[]@!$*+,;=%".contains(c)))
}

pub fn network_ok(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_.-".contains(c))
}

/// Docker coupe `hôte:docker:mode` aux deux-points.
fn path_ok(s: &str) -> bool {
    s.starts_with('/') && calm(s, 500) && !s.contains(':') && !s.split('/').any(|p| p == "..")
}

fn port_ok(s: &str) -> bool {
    let one = |x: &str| !x.is_empty() && x.len() <= 5 && x.bytes().all(|b| b.is_ascii_digit()) && x.parse::<u16>().is_ok_and(|n| n > 0);
    match s.split_once('-') {
        Some((a, b)) => one(a) && one(b),
        None => one(s),
    }
}

/// Une case neuve ou changée, prête à entrer dans la commande d'Unraid.
fn field_ok(f: &Field) -> bool {
    let v = f.value.as_deref().unwrap_or("");
    let key = |extra: &str| !f.target.is_empty() && f.target.len() <= 200 && f.target.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
    label(&f.name, 100)
        && !f.name.trim().is_empty()
        && match f.kind.as_str() {
            "Port" => port_ok(&f.target) && (v.is_empty() || port_ok(v)) && matches!(f.mode.as_str(), "tcp" | "udp"),
            "Path" => path_ok(&f.target) && !f.target.contains(['<', '>', '&']) && (v.is_empty() || path_ok(v)) && PATH_MODES.contains(&f.mode.as_str()),
            "Variable" => key("_.-") && !f.target.starts_with(|c: char| c.is_ascii_digit() || c == '-') && calm(v, 8192),
            "Label" => key("_.-/") && calm(v, 8192),
            "Device" => v.starts_with("/dev/") && v.len() <= 200 && !v.contains("..") && v.chars().all(|c| c.is_ascii_alphanumeric() || "/_.:-".contains(c)),
            _ => false,
        }
}

/// Le modèle qui résulte des cases, et ce qu'il a de risqué. `old` : celui en
/// place ; rien : un docker neuf.
pub fn build(old: Option<&Node>, name: &str, f: &Form) -> Result<(Node, Vec<Risk>), String> {
    let bad = |what: &str| Err(format!("valeur refusée : {what}"));
    if !valid_container(name) || name.len() < 2 {
        return bad("nom");
    }
    if f.fields.len() > FIELDS {
        return bad("trop de cases");
    }
    let mut n = old.cloned().unwrap_or_else(|| Node {
        name: "Container".into(),
        attrs: vec![("version".into(), "2".into())],
        kids: [
            "Name",
            "Repository",
            "Registry",
            "Network",
            "MyIP",
            "Shell",
            "Privileged",
            "Support",
            "Project",
            "Overview",
            "Category",
            "WebUI",
            "TemplateURL",
            "Icon",
            "ExtraParams",
            "PostArgs",
            "CPUset",
            "DateInstalled",
            "DonateText",
            "DonateLink",
            "Requires",
        ]
        .map(|k| Node { name: k.into(), text: if k == "Shell" { "sh".into() } else { String::new() }, ..Node::default() })
        .into(),
        ..Node::default()
    });
    let new = |k: &str, v: &str| old.is_none_or(|o| o.get(k) != v);
    if new("Repository", &f.image) && !image_ok(&f.image) {
        return bad("image");
    }
    if new("Network", &f.network) && !network_ok(&f.network) {
        return bad("réseau");
    }
    if new("WebUI", &f.webui) && !url_ok(&f.webui) {
        return bad("adresse du site");
    }
    if new("Icon", &f.icon) && !url_ok(&f.icon) {
        return bad("adresse du logo");
    }
    let was = old.map(Node::image).unwrap_or_default();
    n.put("Name", name);
    n.put("Repository", &f.image);
    n.put("Network", &f.network);
    n.put("WebUI", &f.webui);
    n.put("Icon", &f.icon);
    if n.get("Privileged").eq_ignore_ascii_case("true") != f.privileged {
        n.put("Privileged", if f.privileged { "true" } else { "false" });
    }

    let before: Vec<Node> = n.fields().cloned().collect();
    n.kids.retain(|k| k.name != "Config");
    let mut used = Vec::new();
    for x in &f.fields {
        let mut c = match x.i {
            Some(i) => {
                if used.contains(&i) {
                    return bad("case en double");
                }
                used.push(i);
                before.get(i).cloned().ok_or("valeur refusée : case inconnue")?
            }
            None => Node { name: "Config".into(), ..Node::default() },
        };
        let was_secret = c.secret();
        let same = x.i.is_some()
            && c.attr("Type") == x.kind
            && c.attr("Name") == x.name
            && c.attr("Target") == x.target
            && c.attr("Mode") == x.mode
            && x.value.as_ref().is_none_or(|v| *v == dec(&c.text));
        if !same {
            // Une valeur gardée est relue ici : elle compte aussi.
            let kept = x.value.clone().unwrap_or_else(|| dec(&c.text));
            if !KINDS.contains(&x.kind.as_str()) || !field_ok(&Field { value: Some(kept.clone()), ..x.clone() }) {
                return bad(if label(&x.name, 100) && !x.name.is_empty() { &x.name } else { "nom d'une case" });
            }
            for (k, v) in [("Name", &x.name), ("Target", &x.target)] {
                c.put_attr(k, v);
            }
            if x.i.is_none() {
                c.put_attr("Default", "");
            }
            c.put_attr("Mode", &x.mode);
            if x.i.is_none() {
                c.put_attr("Description", "");
            }
            c.put_attr("Type", &x.kind);
            if x.i.is_none() {
                c.put_attr("Display", "always");
                c.put_attr("Required", "false");
                c.put_attr("Mask", if x.hidden { "true" } else { "false" });
            }
            // Renommer un mot de passe gardé ne doit pas suffire à le lire.
            if was_secret && x.value.is_none() && !c.secret() {
                c.put_attr("Mask", "true");
            }
            if dec(&c.text) != kept {
                c.text = enc(&kept);
            }
        }
        n.kids.push(c);
    }

    let mut risks = Vec::new();
    if f.privileged {
        risks.push(Risk::Privileged);
    }
    if n.extra() && bare(&was) != bare(&f.image) {
        risks.push(Risk::Extra);
    }
    if f.network == "host" {
        risks.push(Risk::Network(f.network.clone()));
    }
    for c in n.fields() {
        let v = c.used();
        match c.attr("Type").to_ascii_lowercase().as_str() {
            "device" if !v.is_empty() => risks.push(Risk::Device(v)),
            "path" if !v.trim().is_empty() => risks.push(Risk::Path(v)),
            _ => {}
        }
    }
    Ok((n, risks))
}

/// L'image sans sa version.
fn bare(image: &str) -> &str {
    let i = image.split('@').next().unwrap_or("");
    match i.rsplit_once(':') {
        Some((a, tag)) if !tag.contains('/') => a,
        _ => i,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = r#"<?xml version="1.0"?>
<!-- écrit par Unraid -->
<Container version="2">
  <Name>appli</Name>
  <Repository>example/appli:1.0</Repository>
  <Network>bridge</Network>
  <Privileged>false</Privileged>
  <Overview>Films &amp;amp; séries &amp;lt;b&amp;gt;</Overview>
  <WebUI>http://[IP]:[PORT:80]/</WebUI>
  <Icon/>
  <ExtraParams>--memory=1g -e JETON=cache</ExtraParams>
  <PostArgs></PostArgs>
  <TailscaleEnabled>false</TailscaleEnabled>
  <Config Name="Site" Target="80" Default="8080" Mode="tcp" Description="" Type="Port" Display="always" Required="true" Mask="false">8080</Config>
  <Config Name="Films" Target="/films" Default="" Mode="ro" Description="" Type="Path" Display="always" Required="false" Mask="false">/mnt/user/films &amp;amp; co</Config>
  <Config Name="Clé" Target="DB_PASSWORD" Default="" Mode="" Description="" Type="Variable" Display="always" Required="false" Mask="false">a&amp;lt;b</Config>
</Container>
"#;

    fn form(n: &Node) -> Form {
        let v = n.view();
        let s = |k: &str| v[k].as_str().unwrap().to_owned();
        Form {
            image: s("image"),
            network: s("network"),
            webui: s("webui"),
            icon: s("icon"),
            privileged: v["privileged"] == true,
            fields: v["fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    let s = |k: &str| f[k].as_str().unwrap().to_owned();
                    let hidden = f["hidden"] == true;
                    Field {
                        i: f["i"].as_u64().map(|i| i as usize),
                        kind: s("kind"),
                        name: s("name"),
                        target: s("target"),
                        value: (!hidden).then(|| s("value")),
                        mode: s("mode"),
                        hidden,
                    }
                })
                .collect(),
        }
    }

    #[test]
    fn shows_values_but_never_a_secret() {
        let n = parse(OLD).unwrap();
        let v = n.view();
        assert_eq!(v["fields"][1]["value"], "/mnt/user/films & co");
        assert_eq!((&v["fields"][2]["value"], &v["fields"][2]["hidden"], &v["extra"]), (&json!(""), &json!(true), &json!(true)));
        let t = v.to_string();
        assert!(!t.contains("a<b") && !t.contains("JETON") && !t.contains("cache"));
    }

    #[test]
    fn unchanged_form_changes_nothing() {
        let n = parse(OLD).unwrap();
        let (m, risks) = build(Some(&n), "appli", &form(&n)).unwrap();
        assert_eq!(m, n);
        assert_eq!(parse(&m.text()).unwrap(), n);
        assert_eq!(risks, [Risk::Path("/mnt/user/films & co".into())]);
    }

    #[test]
    fn a_change_touches_only_its_field() {
        let n = parse(OLD).unwrap();
        let mut f = form(&n);
        f.fields[0].value = Some("9090".into());
        f.fields[2].value = Some("x&y<z>\"'$(id)`".into());
        f.fields.remove(1);
        f.fields.push(Field { kind: "Variable".into(), name: "Fuseau".into(), target: "TZ".into(), value: Some("Europe/Paris".into()), ..Field::default() });
        let (m, risks) = build(Some(&n), "appli", &f).unwrap();
        let m = parse(&m.text()).unwrap();
        assert!(risks.is_empty());
        assert_eq!((m.get("ExtraParams"), m.get("Overview")), (n.get("ExtraParams"), n.get("Overview")));
        let l: Vec<String> = m.fields().map(|c| dec(&c.text)).collect();
        assert_eq!(l, ["9090", "x&y<z>\"'$(id)`", "Europe/Paris"]);
        // Écrit comme Unraid l'attend : encodé une fois de plus que le XML.
        assert!(m.text().contains("x&amp;amp;y&amp;lt;z"));
    }

    #[test]
    fn a_kept_secret_cannot_be_renamed_to_be_read() {
        let n = parse(OLD).unwrap();
        let mut f = form(&n);
        f.fields[2].target = "DB_NOM".into();
        let m = build(Some(&n), "appli", &f).unwrap().0;
        assert!(!m.view().to_string().contains("a<b"));
        assert_eq!(m.view()["fields"][2]["hidden"], true);
    }

    #[test]
    fn dangers_are_named() {
        let n = parse(OLD).unwrap();
        let mut f = form(&n);
        (f.privileged, f.network, f.image) = (true, "host".into(), "autre/image:2".into());
        f.fields.push(Field { kind: "Device".into(), name: "Carte".into(), value: Some("/dev/dri".into()), ..Field::default() });
        let r = build(Some(&n), "appli", &f).unwrap().1;
        for x in [Risk::Privileged, Risk::Extra, Risk::Network("host".into()), Risk::Device("/dev/dri".into())] {
            assert!(r.contains(&x), "{x:?}");
        }
        f = form(&n);
        f.image = "example/appli:2.0".into();
        assert!(!build(Some(&n), "appli", &f).unwrap().1.contains(&Risk::Extra));
    }

    #[test]
    fn refuses_what_could_escape() {
        let base = Form { image: "a/b:1".into(), network: "bridge".into(), ..Form::default() };
        let ok = |f: &Form| build(None, "essai", f).is_ok();
        assert!(ok(&base));
        for i in ["", "-v", "a b", "a;id", "$(id)", "a/../b", "a\nb"] {
            assert!(!ok(&Form { image: i.into(), ..base.clone() }), "{i}");
        }
        for w in ["javascript:alert(1)", "http://x/\"onload=", "http://x/'", "http://x/<b>"] {
            assert!(!ok(&Form { webui: w.into(), ..base.clone() }) && !ok(&Form { icon: w.into(), ..base.clone() }), "{w}");
        }
        for w in ["", "container:x", "a,ip=1", "a b", "Bridge"] {
            assert!(!ok(&Form { network: w.into(), ..base.clone() }), "{w}");
        }
        let one = |kind: &str, target: &str, value: &str, mode: &str| {
            let f = Field { kind: kind.into(), name: "n".into(), target: target.into(), value: Some(value.into()), mode: mode.into(), ..Field::default() };
            ok(&Form { fields: vec![f], ..base.clone() })
        };
        assert!(
            one("Port", "80", "8080", "tcp")
                && one("Path", "/d", "/mnt/user/appdata/x", "rw")
                && one("Variable", "A_B", "$(id) `x`", "")
                && one("Label", "a.b/c", "Host(`x`)", "")
        );
        for (k, t, v, m) in [
            ("Port", "80", "0", "tcp"),
            ("Port", "80", "80:22", "tcp"),
            ("Port", "80", "80", "sctp"),
            ("Path", "/d", "/mnt/x:/y", "rw"),
            ("Path", "/d", "/mnt/../etc", "rw"),
            ("Path", "d", "/mnt/x", "rw"),
            ("Path", "/d", "/mnt/x", "rw,z"),
            ("Variable", "A=B", "x", ""),
            ("Variable", "A", "x\ny", ""),
            ("Device", "", "/etc/passwd", ""),
            ("Device", "", "/dev/../etc", ""),
            ("Extra", "", "--privileged", ""),
        ] {
            assert!(!one(k, t, v, m), "{k} {t} {v} {m}");
        }
        for n in ["", "a", "-x", "a b", "../a", "a/b"] {
            assert!(build(None, n, &base).is_err(), "{n}");
        }
        let twice = Form { fields: vec![Field { i: Some(0), kind: "Port".into(), ..Field::default() }], ..base };
        assert!(build(None, "essai", &twice).is_err());
    }

    #[test]
    fn refuses_strange_xml() {
        for x in [
            "",
            "<Container>",
            "<Autre/>",
            "<Container></Autre>",
            "<!DOCTYPE x [<!ENTITY a \"b\">]><Container>&a;</Container>",
            "<Container>&inconnue;</Container>",
            "<Container a=1/>",
            "<Container a=\"1\" a=\"2\"/>",
            "<Container/><Container/>",
            "<Container>\0</Container>",
        ] {
            assert!(parse(x).is_none(), "{x}");
        }
        assert!(parse(&"<Container>".repeat(20)).is_none());
        assert_eq!(parse("<Container><Name><![CDATA[a&b]]></Name></Container>").unwrap().kids[0].text, "a&b");
    }

    #[test]
    fn a_new_one_is_complete() {
        let f = Form {
            image: "a/b:1".into(),
            network: "bridge".into(),
            webui: "http://[IP]:[PORT:80]/".into(),
            fields: vec![Field {
                kind: "Port".into(),
                name: "Site".into(),
                target: "80".into(),
                value: Some("8080".into()),
                mode: "tcp".into(),
                ..Field::default()
            }],
            ..Form::default()
        };
        let n = parse(&build(None, "essai", &f).unwrap().0.text()).unwrap();
        assert!(n.recent() && n.title() == "essai" && n.image() == "a/b:1" && !n.extra());
        assert_eq!(n.view()["fields"][0]["value"], "8080");
    }
}
