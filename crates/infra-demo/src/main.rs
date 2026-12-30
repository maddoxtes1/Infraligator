// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Aperçu de l'interface sur son propre PC : la vraie interface, des machines
//! imaginaires en mémoire. Les passkeys et les signatures sont vraies, avec le
//! même code de vérification que l'agent. Aucune connexion sortante, un seul fichier écrit (le compte), et
//! écoute sur cette machine seulement. Rien ici ne sert au vrai dashboard.
#![forbid(unsafe_code)]
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[allow(dead_code)]
#[path = "../../infra-dash/src/templates.rs"]
mod templates;

mod account;
mod sim;
type Sim = Mutex<sim::State>;

include!(concat!(env!("OUT_DIR"), "/files.rs"));

const PORT: u16 = 8149;
pub const ORIGIN: &str = "http://localhost:8149";
const DATA: &str = include_str!("data.json");
const CSS: &str = "\n.demo{position:fixed;right:12px;bottom:12px;z-index:99;padding:6px 12px;border-radius:8px;background:#8a4b00;color:#fff;font:13px system-ui;pointer-events:none}\n";

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// Ramène les dates enregistrées à aujourd'hui. Une date est un entier proche
/// du moment de l'enregistrement.
fn shift(v: &mut Value, at: i64, by: i64) {
    match v {
        Value::Array(l) => l.iter_mut().for_each(|x| shift(x, at, by)),
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                let size = ["bytes", "mem", "size", "used", "free", "total", "disk", "avail"].iter().any(|s| k.contains(s));
                if x.is_number() && size {
                    continue;
                }
                shift(x, at, by);
            }
        }
        Value::Number(n) => {
            if let Some(i) = n.as_i64().filter(|i| (at - 400 * 86400..at + 800 * 86400).contains(i)) {
                *v = json!(i + by);
            }
        }
        _ => {}
    }
}

/// Le catalogue d'apps, avec le vrai code et des apps inventées.
fn apps(api: &str, query: &str) -> Option<Option<Value>> {
    let rest = api.strip_prefix("apps")?;
    let c = infra_proto::catalog::Catalog::read(include_bytes!("apps.json")).ok()?;
    let get = |k: &str| query.split('&').find_map(|p| p.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").replace("%2D", "-").replace("%20", " ");
    Some(if rest.is_empty() { Some(c.search(&get("q"), &get("cat"), 60)) } else { rest.trim_start_matches('/').parse().ok().and_then(|i| c.view(i)) })
}

/// Courbe inventée, stable pour un même nom.
fn metrics(query: &str) -> Value {
    let get = |k: &str| query.split('&').find_map(|p| p.strip_prefix(k)?.strip_prefix('=')).unwrap_or("");
    let hours = get("hours").parse::<i64>().unwrap_or(24).clamp(1, 24 * 366);
    let name = &get("series").replace("%3A", ":");
    let seed = name.bytes().fold(7u64, |a, b| a.wrapping_mul(31).wrapping_add(u64::from(b))) % 1000;
    let s = f64::from(u16::try_from(seed).unwrap_or(0));
    let step = (hours * 3600 / 300).max(60);
    let end = now() / step * step;
    let flat = ["mem", "disk", "%2F", "temp"].iter().any(|k| name.contains(k));
    let points: Vec<Value> = (0..hours * 3600 / step)
        .map(|i| {
            let t = end - (hours * 3600 / step - 1 - i) * step;
            #[allow(clippy::cast_precision_loss)]
            let x = (t % (86400 * 365)) as f64;
            let day = (x / 86400.0 * std::f64::consts::TAU + s).sin();
            let noise = (x / 937.0 + s).sin() * (x / 2311.0).cos();
            let v = if flat { 42.0 + s / 40.0 + day * 2.0 + noise } else { 22.0 + s / 80.0 + day * 9.0 + noise * 7.0 };
            let end = name.rsplit(':').next().unwrap_or("");
            let scale = match end {
                "netin" | "net" | "in" | "read" => 200_000.0,
                "netout" | "out" | "write" => 25_000.0,
                "delay" => 0.4,
                "load" => 0.05,
                _ => 1.0,
            };
            json!([t, v.max(0.5) * scale])
        })
        .collect();
    json!({"series": name, "points": points})
}

fn mime(p: &str) -> &'static str {
    match p.rsplit('.').next() {
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        Some("webmanifest") => "application/manifest+json",
        _ => "text/html; charset=utf-8",
    }
}

fn answer(sim: &Sim, method: &str, target: &str, auth: &str, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let js = |s: u16, v: Value| (s, "application/json", v.to_string().into_bytes());
    if let Some(api) = path.strip_prefix("/api/") {
        if api == "metrics" {
            let l: Vec<&str> = query.split('&').filter(|p| p.starts_with("series=")).collect();
            let hours = query.split('&').find(|p| p.starts_with("hours=")).unwrap_or("");
            return js(200, if l.len() > 1 { json!({"all": l.iter().map(|s| metrics(&format!("{hours}&{s}"))).collect::<Vec<_>>()}) } else { metrics(query) });
        }
        if let Some(r) = apps(api, query) {
            return r.map_or_else(|| js(404, json!({"error": "not_found"})), |v| js(200, v));
        }
        if let Some(b) =
            api.strip_prefix("icons/").filter(|_| method == "GET").and_then(|h| sim.lock().unwrap_or_else(PoisonError::into_inner).pngs.get(h).cloned())
        {
            return (200, "image/png", b);
        }
        // Les dossiers d'Unraid : le chemin demandé devient un morceau de l'adresse.
        let at = query.split('&').find_map(|p| p.strip_prefix("at=")).filter(|_| api.ends_with("/v1/folders"));
        let api = &at.map_or_else(|| api.to_owned(), |a| format!("{api}/{a}"));
        let body = serde_json::from_slice(body).unwrap_or_default();
        return match sim.lock().unwrap_or_else(PoisonError::into_inner).api(method, api, auth, &body) {
            Ok(v) => js(200, v),
            Err(e) => js(if e == "login" { 401 } else { 400 }, json!({"error": e})),
        };
    }
    if path == "/demo.js" {
        return (200, mime(path), include_bytes!("demo.js").to_vec());
    }
    // Pas de notifications dans l'aperçu.
    if path == "/sw.js" {
        return js(404, json!({}));
    }
    let find = |p: &str| FILES.iter().find(|f| f.0 == p).map(|f| f.1.to_vec());
    match find(path) {
        Some(mut b) => {
            if path == "/style.css" {
                b.extend_from_slice(CSS.as_bytes());
            }
            (200, mime(path), b)
        }
        None if path.rsplit('/').next().is_some_and(|l| !l.contains('.')) => {
            let page = String::from_utf8(find("/index.html").unwrap_or_default()).unwrap_or_default();
            (200, mime("html"), page.replace("<script type=\"module\"", "<script src=\"/demo.js\"></script>\n<script type=\"module\"").into_bytes())
        }
        None => js(404, json!({"error": "not_found"})),
    }
}

fn serve(sim: &Sim, s: TcpStream) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut head = Vec::new();
    let mut r = BufReader::new((&s).take(32 * 1024));
    loop {
        let mut l = String::new();
        if r.read_line(&mut l)? == 0 || l == "\r\n" {
            break;
        }
        head.push(l);
    }
    let header =
        |k: &str| head.iter().find_map(|l| l.split_once(':').filter(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.trim().to_owned())).unwrap_or_default();
    // Lire le contenu avant de répondre : sinon Windows coupe la connexion.
    let len = header("content-length").parse::<u64>().unwrap_or(0);
    r.get_mut().set_limit(len.min(1 << 20));
    let mut body = Vec::new();
    r.take(len.min(1 << 20)).read_to_end(&mut body)?;
    let first: Vec<&str> = head.first().map(|l| l.split(' ').collect()).unwrap_or_default();
    let [method, target, _] = first.as_slice() else { return Ok(()) };
    let mut w = &s;
    // Les passkeys sont liées au nom « localhost ».
    if header("host") == format!("127.0.0.1:{PORT}") && *method == "GET" {
        return write!(w, "HTTP/1.1 302 Found\r\nlocation: {ORIGIN}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    }
    // Ni un autre nom, ni une autre page ouverte dans le navigateur.
    if header("host") != format!("localhost:{PORT}") || (*method != "GET" && header("origin") != ORIGIN) {
        return w.write_all(b"HTTP/1.1 421 Misdirected Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    }
    if *target == "/api/events" {
        w.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-store\r\nconnection: close\r\n\r\n")?;
        let (mut seen, mut n) = (sim.lock().unwrap_or_else(PoisonError::into_inner).version, 0u32);
        loop {
            std::thread::sleep(Duration::from_millis(500));
            n += 1;
            let mut g = sim.lock().unwrap_or_else(PoisonError::into_inner);
            g.tick();
            let v = g.version;
            drop(g);
            if v != seen {
                seen = v;
                w.write_all(b"event: change\ndata: state\n\n")?;
            } else if n.is_multiple_of(20) {
                w.write_all(b": ping\n\n")?;
            }
        }
    }
    let (code, kind, body) = answer(sim, method, target, &header("x-infra-auth"), &body);
    write!(
        w,
        "HTTP/1.1 {code} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\ncache-control: no-store\r\nx-content-type-options: nosniff\r\nx-frame-options: DENY\r\ncontent-security-policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nconnection: close\r\n\r\n",
        body.len()
    )?;
    w.write_all(&body)
}

fn main() {
    let url = ORIGIN;
    let l = match TcpListener::bind(("127.0.0.1", PORT)) {
        Ok(l) => l,
        Err(e) => {
            println!("Impossible de demarrer : {e}\nL'apercu est peut-etre deja ouvert : {url}\n\nAppuie sur Entree pour fermer.");
            let _ = std::io::stdin().read_line(&mut String::new());
            return;
        }
    };
    // Sans accents : la console de Windows ne les affiche pas toujours.
    println!(
        "Apercu du dashboard : {url}\n\nDonnees inventees, visible seulement depuis ce PC.\nPour arreter : ferme cette fenetre.\nPour recommencer a zero : supprime apercu-dashboard.json."
    );
    #[cfg(windows)]
    if std::env::args().len() == 1 {
        let _ = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn();
    }
    let sim: &'static Sim = Box::leak(Box::new(Mutex::new(sim::State::new(DATA, account::Account::load()))));
    for s in l.incoming().flatten() {
        std::thread::spawn(move || {
            let _ = serve(sim, s);
        });
    }
}
