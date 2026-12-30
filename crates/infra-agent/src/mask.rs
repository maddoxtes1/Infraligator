// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Masque ce qui ressemble à un secret dans les journaux et les sorties.
//! C'est un filet de sécurité, pas une garantie : l'accès aux journaux reste
//! signé.

const KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "private_key",
    "credential",
    "cookie",
    "session_id",
    "sessionid",
];
const REST_OF_LINE: &[&str] = &["authorization", "x-api-key"];
const PREFIXES: &[&str] = &["/api/webhooks/", "hooks.slack.com/services/", "bearer ", "basic ", "eyj"];
const STARS: &str = "****";

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                for c in it.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
        } else if c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

pub fn mask_line(line: &str) -> String {
    let line = strip_ansi(line);
    // to_ascii_lowercase garde les mêmes positions d'octets.
    let low = line.to_ascii_lowercase();
    let b = low.as_bytes();
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    for k in REST_OF_LINE {
        for (i, _) in low.match_indices(k) {
            if let Some(v) = value_start(b, i + k.len()) {
                cuts.push((v, b.len()));
            }
        }
    }
    for k in KEYS {
        for (i, _) in low.match_indices(k) {
            // MA_CLE_TOKEN_2="…", "password": "…", token=…
            let mut e = i + k.len();
            while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_' || b[e] == b'-') {
                e += 1;
            }
            if let Some(v) = value_start(b, e) {
                cuts.push((v, value_end(b, v)));
            }
        }
    }
    for p in PREFIXES {
        for (i, _) in low.match_indices(p) {
            let s = i + p.len();
            let e = value_end(b, s);
            if e - s >= 8 {
                cuts.push((s, e));
            }
        }
    }
    // scheme://user:motdepasse@hôte
    for (i, _) in low.match_indices("://") {
        let s = i + 3;
        let e = b[s..].iter().position(|c| c.is_ascii_whitespace() || matches!(c, b'/' | b'"' | b'\'')).map_or(b.len(), |n| s + n);
        if let Some(at) = b[s..e].iter().rposition(|c| *c == b'@') {
            cuts.push((s, s + at));
        }
    }
    cuts.retain(|(s, e)| s < e);
    cuts.sort_unstable();
    let mut out = String::with_capacity(line.len());
    let mut pos = 0;
    for (s, e) in cuts {
        if e <= pos {
            continue;
        }
        if s > pos {
            out.push_str(&line[pos..s]);
            out.push_str(STARS);
        } else if pos == 0 {
            out.push_str(STARS);
        }
        pos = e;
    }
    out.push_str(&line[pos..]);
    out
}

/// Après le nom de la clé : guillemet éventuel, espaces, `=` ou `:`, espaces.
fn value_start(b: &[u8], mut i: usize) -> Option<usize> {
    let skip = |mut i: usize, set: &[u8]| {
        while i < b.len() && set.contains(&b[i]) {
            i += 1;
        }
        i
    };
    i = skip(i, b"\"'\\ ]");
    if !matches!(b.get(i), Some(b'=' | b':')) {
        return None;
    }
    i = skip(i, b"=:> ");
    (i < b.len()).then_some(i)
}

fn value_end(b: &[u8], s: usize) -> usize {
    let mut s0 = s;
    while b.get(s0) == Some(&b'\\') {
        s0 += 1;
    }
    if let Some(q @ (b'"' | b'\'')) = b.get(s0) {
        return b[s0 + 1..].iter().position(|c| c == q).map_or(b.len(), |n| s0 + 1 + n);
    }
    b[s..].iter().position(|c| c.is_ascii_whitespace() || matches!(c, b'&' | b',' | b';' | b'"' | b'\'' | b'}' | b')')).map_or(b.len(), |n| s + n)
}

/// Masque ligne par ligne, y compris les blocs PEM.
pub fn mask(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pem = false;
    for l in text.lines() {
        if l.contains("-----BEGIN") && l.contains("PRIVATE KEY") {
            pem = true;
            out.push_str("[clé privée masquée]\n");
        }
        if !pem {
            out.push_str(&mask_line(l));
            out.push('\n');
        }
        if pem && l.contains("-----END") {
            pem = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_secrets() {
        for l in [
            "login password=CANARI ok",
            "PASSWORD: CANARI",
            r#"{"password": "CANARI et CANARI", "user": "bob"}"#,
            r#"{\"token\":\"CANARI\"}"#,
            "DB_PASSWORD_FILE='CANARI x'",
            "GET /x?token=CANARI&a=1",
            "Authorization: Bearer CANARI",
            "authorization: Basic CANARI CANARI",
            "url https://discord.com/api/webhooks/123/CANARI-abc fin",
            "postgres://bob:CANARI@db:5432/x",
            "\u{1b}[31mpass\u{1b}[0mword=CANARI",
            "api_key => CANARI",
            "got eyJCANARI.CANARI.CANARI",
            "password = \"CANARI",
            "Secret=CANARI;token=CANARI",
            "x-api-key: CANARI",
            "é password=CANARI é",
        ] {
            let l = l.replace(" => ", " = ");
            let m = mask_line(&l);
            assert!(!m.contains("CANARI"), "{l} → {m}");
            assert!(m.contains(STARS), "{l} → {m}");
        }
        assert!(!mask("a\n-----BEGIN RSA PRIVATE KEY-----\nCANARI\n-----END RSA PRIVATE KEY-----\nb").contains("CANARI"));
    }

    #[test]
    fn keeps_the_rest() {
        for l in ["server started on port 8080", "tokenizer loaded", "GET /index.html 200", "https://example.com/a@b", ""] {
            assert_eq!(mask_line(l), l);
        }
        assert_eq!(mask_line(r#"{"password": "abc", "user": "bob"}"#), r#"{"password": ****", "user": "bob"}"#);
    }

    #[test]
    fn never_panics() {
        let base = "é password=\"ü\" token: 'x' ://a@ bearer eyj /api/webhooks/ ü";
        let c: Vec<char> = base.chars().collect();
        for i in 0..c.len() {
            for j in i..c.len() {
                mask_line(&c[i..j].iter().collect::<String>());
            }
        }
    }
}
