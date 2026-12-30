// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Images des dockers, machines, catégories et templates. Le navigateur redessine
//! toujours l'image choisie avant de l'envoyer ; ici, on ne garde qu'un petit PNG
//! dont la structure est vérifiée, et rien que ses points.
use crate::app::App;
use infra_common::http::{BoxError, get_public};
use infra_common::util::now;
use infra_proto::webauthn::sha256;
use infra_proto::{b64, hex, unb64};
use serde_json::{Map, Value, json};

/// Côté, en points, et poids au plus.
const SIDE: u32 = 256;
const MAX: usize = 150 * 1024;
const LIMIT: usize = 2 * 1024 * 1024;

fn crc(b: &[u8]) -> u32 {
    !b.iter().fold(!0u32, |c, x| (0..8).fold(c ^ u32::from(*x), |c, _| if c & 1 == 1 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 }))
}

/// Le même PNG, réduit à ses blocs utiles (IHDR, IDAT, IEND), ou une erreur.
pub fn clean(b: &[u8]) -> Result<Vec<u8>, BoxError> {
    const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    let mut rest = b.strip_prefix(SIG).filter(|_| b.len() <= MAX).ok_or("bad_image")?;
    let mut out = SIG.to_vec();
    let (mut first, mut data) = (true, false);
    loop {
        let (len, r) = rest.split_first_chunk::<4>().ok_or("bad_image")?;
        let len = usize::try_from(u32::from_be_bytes(*len))?;
        if r.len() < len.checked_add(8).ok_or("bad_image")? {
            return Err("bad_image".into());
        }
        let (body, tail) = r.split_at(len + 4);
        let (sum, tail) = tail.split_first_chunk::<4>().ok_or("bad_image")?;
        if crc(body) != u32::from_be_bytes(*sum) {
            return Err("bad_image".into());
        }
        let (kind, inner) = body.split_at(4);
        match kind {
            b"IHDR" if first => {
                let n = |i: usize| inner.get(i..i + 4).and_then(|x| x.try_into().ok()).map_or(0, u32::from_be_bytes);
                // 8 bits par couleur, avec ou sans transparence, sans entrelacement.
                let shape = matches!(inner.get(8..), Some([8, 2 | 6, 0, 0, 0]));
                if !shape || !(1..=SIDE).contains(&n(0)) || !(1..=SIDE).contains(&n(4)) {
                    return Err("bad_image".into());
                }
            }
            _ if first => return Err("bad_image".into()),
            b"IDAT" => data = true,
            b"IEND" if data && inner.is_empty() && tail.is_empty() => {}
            // Ni un second en-tête, ni un bloc essentiel inconnu.
            _ if kind[0].is_ascii_uppercase() => return Err("bad_image".into()),
            // Texte, profil, position… : jeté.
            _ => {
                rest = tail;
                continue;
            }
        }
        first = false;
        out.extend_from_slice(&rest[..len + 12]);
        if tail.is_empty() {
            return if kind == b"IEND" { Ok(out) } else { Err("bad_image".into()) };
        }
        rest = tail;
    }
}

/// `docker:machine/nom`, `stack:machine/nom`, `machine:id`, `inst:1`, `group:1`, `tpl:1`.
fn valid_key(k: &str) -> bool {
    let name = |s: &str| !s.is_empty() && s.len() <= 130 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c));
    match k.split_once(':') {
        Some(("docker" | "stack", r)) => r.split_once('/').is_some_and(|(a, b)| name(a) && name(b)),
        Some(("machine" | "inst" | "group" | "tpl", r)) => name(r),
        _ => false,
    }
}

/// Choisit l'image d'une chose : `l:logo`, `g:dessin`, un PNG, ou rien.
pub fn put(app: &App, b: &Value) -> Result<Value, BoxError> {
    let k = b["key"].as_str().filter(|k| valid_key(k)).ok_or("bad_value")?;
    let mut all: Map<String, Value> = app.db.setting("icons").and_then(|v| v.as_object().cloned()).unwrap_or_default();
    let icon = if let Some(p) = b["png"].as_str() {
        let png = clean(&unb64(p).ok_or("bad_image")?)?;
        let sha = hex(&sha256(&png));
        app.db.run("INSERT OR IGNORE INTO icons(sha,png,created) VALUES(?1,?2,?3)", (&sha, b64(&png), now()))?;
        format!("x:{sha}")
    } else {
        let i = b["icon"].as_str().unwrap_or("");
        let ok = i.is_empty()
            || i.split_once(':').is_some_and(|(t, n)| {
                matches!(t, "l" | "g") && !n.is_empty() && n.len() <= 60 && n.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            });
        if !ok {
            return Err("bad_value".into());
        }
        i.to_owned()
    };
    if icon.is_empty() {
        all.remove(k);
    } else {
        all.insert(k.into(), json!(icon));
    }
    if all.len() > 1000 {
        return Err("too_large".into());
    }
    keep(app, &all)?;
    Ok(json!({"icon": icon}))
}

/// Oublie l'image de ce qui vient d'être retiré.
pub fn forget(app: &App, f: impl Fn(&str) -> bool) -> Result<(), BoxError> {
    let Some(Value::Object(mut all)) = app.db.setting("icons") else { return Ok(()) };
    let n = all.len();
    all.retain(|k, _| !f(k));
    if all.len() == n { Ok(()) } else { keep(app, &all) }
}

fn keep(app: &App, all: &Map<String, Value>) -> Result<(), BoxError> {
    app.db.set("icons", &json!(all))?;
    // Un PNG que plus rien n'utilise est effacé.
    for r in app.db.all("SELECT sha FROM icons", [])? {
        let sha = r["sha"].as_str().unwrap_or("");
        if !all.values().any(|v| v.as_str().and_then(|v| v.strip_prefix("x:")) == Some(sha)) {
            app.db.run("DELETE FROM icons WHERE sha=?1", [sha])?;
        }
    }
    Ok(())
}

pub fn png(app: &App, sha: &str) -> Option<Vec<u8>> {
    unb64(app.db.one("SELECT png FROM icons WHERE sha=?1", [sha]).ok()??["png"].as_str()?)
}

/// Télécharge une image une seule fois, pour que le navigateur la redessine.
pub async fn fetch(url: &str) -> Result<Value, BoxError> {
    let r = tokio::time::timeout(std::time::Duration::from_secs(10), get_public(url, LIMIT)).await.map_err(|_| "délai dépassé")??;
    let kind = match r.body.as_slice() {
        [0x89, b'P', b'N', b'G', ..] => "image/png",
        [0xff, 0xd8, 0xff, ..] => "image/jpeg",
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => "image/webp",
        _ => return Err("bad_image".into()),
    };
    Ok(json!({"type": kind, "data": b64(&r.body)}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(k: &[u8], d: &[u8]) -> Vec<u8> {
        let mut b = k.to_vec();
        b.extend_from_slice(d);
        let mut o = u32::try_from(d.len()).unwrap().to_be_bytes().to_vec();
        o.extend_from_slice(&b);
        o.extend_from_slice(&crc(&b).to_be_bytes());
        o
    }
    fn image(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut o = b"\x89PNG\r\n\x1a\n".to_vec();
        parts.iter().for_each(|p| o.extend_from_slice(p));
        o
    }
    fn head(w: u32, h: u32, tail: [u8; 5]) -> Vec<u8> {
        let mut d = w.to_be_bytes().to_vec();
        d.extend_from_slice(&h.to_be_bytes());
        d.extend_from_slice(&tail);
        chunk(b"IHDR", &d)
    }

    #[test]
    fn only_plain_png() {
        assert_eq!(crc(b"123456789"), 0xcbf4_3926);
        let (h, d, e) = (head(64, 64, [8, 6, 0, 0, 0]), chunk(b"IDAT", b"xx"), chunk(b"IEND", b""));
        let good = image(&[h.clone(), d.clone(), e.clone()]);
        assert_eq!(clean(&good).unwrap(), good);
        // Le texte caché dedans disparaît.
        assert_eq!(clean(&image(&[h.clone(), chunk(b"tEXt", b"lieu"), d.clone(), e.clone()])).unwrap(), good);
        let mut cut = good.clone();
        cut.truncate(good.len() - 3);
        let mut flip = good.clone();
        flip[45] ^= 1;
        let mut more = good.clone();
        more.extend_from_slice(b"<script>");
        for bad in [
            cut,
            flip,
            more,
            b"<svg onload=alert(1)>".to_vec(),
            vec![],
            image(&[]),
            image(&[h.clone(), e.clone()]),
            image(&[d.clone(), e.clone()]),
            image(&[h.clone(), h.clone(), d.clone(), e.clone()]),
            image(&[h.clone(), chunk(b"PLTE", b"abc"), d.clone(), e.clone()]),
            image(&[head(60000, 60000, [8, 6, 0, 0, 0]), d.clone(), e.clone()]),
            image(&[head(0, 4, [8, 6, 0, 0, 0]), d.clone(), e.clone()]),
            image(&[head(4, 4, [8, 6, 0, 0, 1]), d.clone(), e.clone()]),
            image(&[h.clone(), chunk(b"IDAT", &vec![0; MAX]), e]),
        ] {
            assert!(clean(&bad).is_err(), "{:?}", &bad[..bad.len().min(60)]);
        }
    }

    #[test]
    fn keys() {
        assert!(["docker:m/web-1", "stack:m/a", "machine:m", "inst:3", "group:1", "tpl:2"].iter().all(|k| valid_key(k)));
        assert!(!["docker:m", "docker:m/a/b", "x:1", "machine:", "machine:../a", "group:<b>"].iter().any(|k| valid_key(k)));
    }
}
