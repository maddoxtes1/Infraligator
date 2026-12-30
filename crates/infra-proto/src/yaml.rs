// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Lecture d'un YAML de compose **avec la place de chaque chose**, pour changer
//! une ligne sans toucher au reste (commentaires et options inconnues compris).
//! Ce n'est pas un contrôle de sécurité : l'agent relit tout avec Docker.

/// Ce qui empêche de lire le texte, et à quelle ligne (à partir de 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub line: usize,
    pub why: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Empty,
    /// Valeur simple, sans ses guillemets.
    Text(String),
    /// Texte sur plusieurs lignes, alias… : gardé, jamais interprété.
    Raw,
    /// `true` : écrit sur une ligne, entre accolades ou crochets.
    Map(Vec<Entry>, bool),
    Seq(Vec<Item>, bool),
}

/// Lignes `from..to` (à partir de 0, fin exclue).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub node: Node,
    pub from: usize,
    pub to: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub node: Node,
    pub from: usize,
    pub to: usize,
    pub col: usize,
}

impl Node {
    pub fn text(&self) -> &str {
        if let Self::Text(s) = self { s } else { "" }
    }
    pub fn entries(&self) -> &[Entry] {
        if let Self::Map(m, _) = self { m } else { &[] }
    }
    pub fn items(&self) -> &[Item] {
        if let Self::Seq(m, _) = self { m } else { &[] }
    }
    pub fn get(&self, k: &str) -> Option<&Entry> {
        self.entries().iter().find(|e| e.key == k)
    }
}

const DEEP: usize = 24;

struct P<'a> {
    lines: Vec<&'a str>,
    /// Début du contenu de chaque ligne ; avance après un tiret de liste.
    col: Vec<usize>,
    i: usize,
    /// Fin de la dernière ligne qui compte.
    last: usize,
}

type R<T> = Result<T, Fault>;

fn fault<T>(i: usize, why: &'static str) -> R<T> {
    Err(Fault { line: i + 1, why })
}

/// Position du guillemet fermant, le premier étant à zéro.
fn close(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let q = b[0];
    let mut i = 1;
    while i < b.len() {
        if q == b'"' && b[i] == b'\\' {
            i += 2;
        } else if b[i] != q {
            i += 1;
        } else if q == b'\'' && b.get(i + 1) == Some(&q) {
            i += 2;
        } else {
            return Some(i);
        }
    }
    None
}

fn unquote(s: &str) -> String {
    let inner = &s[1..s.len() - 1];
    if s.starts_with('\'') {
        return inner.replace("''", "'");
    }
    let mut out = String::new();
    let mut it = inner.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(c) => out.push(c),
                None => {}
            },
            c => out.push(c),
        }
    }
    out
}

/// Sans le commentaire de fin de ligne.
fn bare(s: &str) -> &str {
    let s = if s.starts_with('#') { "" } else { s };
    s.split_once(" #").map_or(s, |x| x.0).trim()
}

/// `clé: reste`. `None` si ce n'est pas une clé.
fn key(s: &str) -> Option<(String, &str)> {
    if s.starts_with(['"', '\'']) {
        let e = close(s)?;
        let rest = s[e + 1..].trim_start().strip_prefix(':')?;
        return (rest.is_empty() || rest.starts_with(' ')).then(|| (unquote(&s[..=e]), rest.trim()));
    }
    if s.starts_with(['{', '[', '#']) {
        return None;
    }
    let at = s.match_indices(':').map(|x| x.0).find(|i| matches!(s.as_bytes().get(i + 1), None | Some(b' ')))?;
    if s.find(" #").is_some_and(|c| c < at) {
        return None;
    }
    Some((s[..at].trim().to_owned(), s[at + 1..].trim()))
}

fn dash(s: &str) -> bool {
    s == "-" || s.starts_with("- ")
}

impl<'a> P<'a> {
    fn here(&self) -> &'a str {
        self.lines[self.i][self.col[self.i]..].trim_end()
    }

    /// Va à la prochaine ligne utile et rend son décalage.
    fn next(&mut self) -> R<Option<usize>> {
        while self.i < self.lines.len() {
            let l = self.lines[self.i];
            let t = l.trim();
            if t.is_empty() || t.starts_with('#') || t == "---" {
                self.i += 1;
                continue;
            }
            if l[..self.col[self.i]].contains('\t') || l[self.col[self.i]..].starts_with('\t') {
                return fault(self.i, "tab");
            }
            return Ok(Some(self.col[self.i]));
        }
        Ok(None)
    }

    fn eat(&mut self) {
        self.i += 1;
        self.last = self.i;
    }

    fn block(&mut self, n: usize, deep: usize) -> R<Node> {
        if deep > DEEP {
            return fault(self.i, "indent");
        }
        let s = self.here();
        if dash(s) {
            self.seq(n, deep)
        } else if key(s).is_some() {
            self.map(n, deep)
        } else if s.starts_with(['"', '\'', '[', '{', '*', '|', '>']) {
            self.value(s, n.saturating_sub(1), deep)
        } else {
            // Texte simple sur ses propres lignes.
            while self.next()?.is_some_and(|c| c >= n) {
                self.eat();
            }
            Ok(Node::Raw)
        }
    }

    fn map(&mut self, n: usize, deep: usize) -> R<Node> {
        let mut out: Vec<Entry> = Vec::new();
        while let Some(c) = self.next()? {
            if c < n || (c == n && dash(self.here())) {
                break;
            }
            if c > n {
                return fault(self.i, "indent");
            }
            let from = self.i;
            let Some((k, rest)) = key(self.here()) else { return fault(from, "colon") };
            if k != "<<" && out.iter().any(|e| e.key == k) {
                return fault(from, "double");
            }
            let node = self.value(rest, n, deep)?;
            out.push(Entry { key: k, node, from, to: self.last, col: n });
        }
        Ok(Node::Map(out, false))
    }

    fn seq(&mut self, n: usize, deep: usize) -> R<Node> {
        let mut out = Vec::new();
        while let Some(c) = self.next()? {
            if c < n || (c == n && !dash(self.here())) {
                break;
            }
            if c > n {
                return fault(self.i, "indent");
            }
            let from = self.i;
            let s = &self.here()[1..];
            let t = s.trim_start();
            let node = if key(t).is_some() || dash(t) {
                self.col[from] = n + 1 + s.len() - t.len();
                self.block(self.col[from], deep + 1)?
            } else {
                self.value(t, n, deep)?
            };
            out.push(Item { node, from, to: self.last, col: n });
        }
        Ok(Node::Seq(out, false))
    }

    /// Ce qui suit « clé: » ou « - », sur la ligne courante et les suivantes.
    fn value(&mut self, rest: &str, n: usize, deep: usize) -> R<Node> {
        let from = self.i;
        let mut rest = rest;
        // Ancre ou étiquette : la valeur vient après.
        while rest.starts_with(['&', '!']) {
            rest = rest.split_once(' ').map_or("", |x| x.1.trim());
        }
        if rest.starts_with('*') {
            self.eat();
            return Ok(Node::Raw);
        }
        if rest.starts_with(['|', '>']) {
            self.eat();
            while self.i < self.lines.len() {
                let l = self.lines[self.i];
                if l.trim().is_empty() {
                    self.i += 1;
                } else if self.col[self.i] > n {
                    self.eat();
                } else {
                    break;
                }
            }
            return Ok(Node::Raw);
        }
        if rest.starts_with(['"', '\'']) {
            let mut all = rest.to_owned();
            self.eat();
            while close(&all).is_none() {
                if self.i >= self.lines.len() {
                    return fault(from, "quote");
                }
                all.push(' ');
                all.push_str(self.lines[self.i].trim());
                self.eat();
            }
            let e = close(&all).unwrap_or(0);
            if !bare(all[e + 1..].trim()).is_empty() {
                return fault(from, "quote");
            }
            return Ok(Node::Text(unquote(&all[..=e])));
        }
        if rest.starts_with(['[', '{']) {
            let mut all = String::new();
            let mut l = rest;
            loop {
                all.push_str(l);
                all.push(' ');
                self.eat();
                if balanced(&all) {
                    break;
                }
                if self.i >= self.lines.len() {
                    return fault(from, "bracket");
                }
                l = bare(self.lines[self.i].trim());
            }
            let mut f = Flow { s: &all, line: from, last: self.last };
            let node = f.node(0)?;
            return if bare(f.s.trim()).is_empty() { Ok(node) } else { fault(from, "bracket") };
        }
        let t = bare(rest).to_owned();
        self.eat();
        if t.is_empty() {
            return match self.next()? {
                Some(c) if c > n => self.block(c, deep + 1),
                Some(c) if c == n && dash(self.here()) && key(self.lines[from][self.col[from]..].trim_end()).is_some() => self.seq(n, deep + 1),
                _ => Ok(Node::Empty),
            };
        }
        let mut node = Node::Text(t);
        while self.next()?.is_some_and(|c| c > n) {
            // Une clé ou un tiret ici est un décalage de trop, pas la suite d'un texte.
            if key(self.here()).is_some() || dash(self.here()) {
                return fault(self.i, "indent");
            }
            self.eat();
            node = Node::Raw;
        }
        Ok(node)
    }
}

/// Crochets et accolades tous refermés, hors guillemets.
fn balanced(s: &str) -> bool {
    let (mut n, mut i) = (0i32, 0);
    while i < s.len() {
        match s.as_bytes()[i] {
            b'"' | b'\'' => match close(&s[i..]) {
                Some(e) => i += e,
                None => return false,
            },
            b'[' | b'{' => n += 1,
            b']' | b'}' => n -= 1,
            _ => {}
        }
        i += 1;
    }
    n <= 0
}

struct Flow<'a> {
    s: &'a str,
    line: usize,
    last: usize,
}

impl Flow<'_> {
    fn node(&mut self, deep: usize) -> R<Node> {
        if deep > DEEP {
            return fault(self.line, "bracket");
        }
        self.s = self.s.trim_start();
        let (list, end) = match self.s.as_bytes().first() {
            Some(b'[') => (true, ']'),
            Some(b'{') => (false, '}'),
            Some(b'"' | b'\'') => {
                let Some(e) = close(self.s) else { return fault(self.line, "quote") };
                let t = unquote(&self.s[..=e]);
                self.s = &self.s[e + 1..];
                return Ok(Node::Text(t));
            }
            _ => {
                let e = self
                    .s
                    .char_indices()
                    .find(|(i, c)| matches!(c, ',' | ']' | '}') && !in_hole(self.s, *i) || (*c == ':' && self.s[i + 1..].starts_with(' ')))
                    .map_or(self.s.len(), |x| x.0);
                let t = self.s[..e].trim().to_owned();
                self.s = &self.s[e..];
                return Ok(if t.is_empty() { Node::Empty } else { Node::Text(t) });
            }
        };
        self.s = &self.s[1..];
        let (mut items, mut entries) = (Vec::new(), Vec::new());
        loop {
            self.s = self.s.trim_start();
            if let Some(r) = self.s.strip_prefix(end) {
                self.s = r;
                return Ok(if list { Node::Seq(items, true) } else { Node::Map(entries, true) });
            }
            let before = self.s.len();
            let first = self.node(deep + 1)?;
            self.s = self.s.trim_start();
            if list {
                items.push(Item { node: first, from: self.line, to: self.last, col: 0 });
            } else {
                let mut node = Node::Empty;
                if let Some(r) = self.s.strip_prefix(':') {
                    self.s = r;
                    node = self.node(deep + 1)?;
                    self.s = self.s.trim_start();
                }
                entries.push(Entry { key: first.text().to_owned(), node, from: self.line, to: self.last, col: 0 });
            }
            if let Some(r) = self.s.strip_prefix(',') {
                self.s = r;
            } else if !self.s.starts_with(end) || self.s.len() == before {
                return fault(self.line, "bracket");
            }
        }
    }
}

/// `}` d'un `${NOM}` : il ne ferme pas l'accolade du YAML.
fn in_hole(s: &str, i: usize) -> bool {
    s[..i].rfind("${").is_some_and(|a| !s[a..i].contains('}'))
}

pub fn parse(text: &str) -> R<Node> {
    let lines: Vec<&str> = text.lines().collect();
    let col = lines.iter().map(|l| l.len() - l.trim_start_matches(' ').len()).collect();
    let mut p = P { lines, col, i: 0, last: 0 };
    let Some(n) = p.next()? else { return Ok(Node::Empty) };
    if n > 0 {
        return fault(p.i, "indent");
    }
    if key(p.here()).is_none() {
        return fault(p.i, "colon");
    }
    let r = p.map(0, 0)?;
    match p.next()? {
        Some(_) => fault(p.i, "colon"),
        None => Ok(r),
    }
}

/// Valeur entre guillemets doubles, sûre dans tous les cas.
pub fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_usual() {
        let t = "# tête\nservices:\n  web: # x\n    image: 'a:1' # y\n    command: [\"sh\", '-c', \"a, ${B}\"]\n    ports:\n    - 80:80\n    - {target: 80, published: 81}\n    environment:\n      A: b\n      \"C D\": \"e: \\\"f\\\"\"\n    healthcheck:\n      test: |\n        a: b\n          c\n\n      interval: 3s\n    x: &a\n      y: 1\n    z: *a\n    list:\n      -\n        k: v\n      - k: v\n        l: m\n\n# fin\nvolumes:\n  d:\n";
        let n = parse(t).unwrap();
        let web = &n.get("services").unwrap().node.get("web").unwrap().node;
        assert_eq!(web.get("image").unwrap().node.text(), "a:1");
        assert_eq!(web.get("command").unwrap().node.items()[2].node.text(), "a, ${B}");
        let p = web.get("ports").unwrap();
        assert_eq!((p.from, p.to, p.node.items().len()), (5, 8, 2));
        assert_eq!(p.node.items()[1].node.get("published").unwrap().node.text(), "81");
        assert_eq!(web.get("environment").unwrap().node.get("C D").unwrap().node.text(), "e: \"f\"");
        assert_eq!(web.get("healthcheck").unwrap().node.get("test").unwrap().node, Node::Raw);
        assert_eq!(web.get("healthcheck").unwrap().node.get("interval").unwrap().node.text(), "3s");
        assert_eq!(web.get("x").unwrap().node.get("y").unwrap().node.text(), "1");
        assert_eq!(web.get("list").unwrap().node.items()[1].node.get("l").unwrap().node.text(), "m");
        // La fin d'un bloc ne prend pas les lignes vides ni les commentaires d'après.
        assert_eq!(n.get("services").unwrap().to, t.lines().position(|l| l == "# fin").unwrap() - 1);
        assert_eq!(parse("").unwrap(), Node::Empty);
    }

    #[test]
    fn says_where_it_is_wrong() {
        for (t, line, why) in [
            ("services:\n  web:\n    image: a\n     ports:\n      - 1", 4, "indent"),
            ("services:\n  web:\n    image: a\n    ports\n", 4, "colon"),
            ("services:\n\tweb:\n", 2, "tab"),
            ("a: \"b\nc: d", 1, "quote"),
            ("a: [b, c\nd: e", 1, "bracket"),
            ("a: 1\nb: 2\na: 3", 3, "double"),
            ("a:\n    b: 1\n  c: 2", 3, "indent"),
            ("- a", 1, "colon"),
            ("a: \"b\" c", 1, "quote"),
        ] {
            assert_eq!(parse(t), Err(Fault { line, why }), "{t}");
        }
    }

    #[test]
    fn never_panics() {
        let seed = "a:\n  - b: \"c\"\n    d: [e, {f: g}]\n  - 'h' # é\nj: |\n  k\n\tl: ${m\n&n o: *p\n";
        let c: Vec<char> = seed.chars().collect();
        for i in 0..c.len() {
            for j in [1, 2, 5] {
                let mut x = c.clone();
                x.drain(i..(i + j).min(c.len()));
                let _ = parse(&x.iter().collect::<String>());
                let mut y = c.clone();
                y.rotate_left(i);
                y.truncate(c.len() - j);
                let _ = parse(&y.iter().collect::<String>());
            }
        }
        for deep in ["[", "{a: ", "- ", "{"] {
            let _ = parse(&format!("a: {}", deep.repeat(9000)));
            let _ = parse(&format!("a:\n  {}", deep.repeat(9000)));
        }
    }

    #[test]
    fn quoting_comes_back() {
        for s in ["", "a", "a\"b\\c", "é: #", "a\nb\tc", "'"] {
            assert_eq!(parse(&format!("a: {}", quoted(s))).unwrap().get("a").unwrap().node.text(), s);
        }
    }
}
