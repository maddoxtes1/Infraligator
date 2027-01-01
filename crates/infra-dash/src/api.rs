// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! API JSON, évènements en direct et fichiers de l'interface.
use crate::app::{App, Shared};
use crate::keys::{self, Outcome, Who};
use crate::{agents, backup, icons, integrations, notify, registry, releases, templates};
use infra_common::http::{Body, BoxError, ReadError, json_response, next_chunk, probe_fingerprint, query, read_body, split_url};
use infra_common::hyper::body::{Bytes, Incoming};
use infra_common::hyper::header::{HeaderMap, HeaderName, HeaderValue, SET_COOKIE};
use infra_common::hyper::{Method, Request, Response, StatusCode};
use infra_common::util::{ct_eq, now, token};
use infra_common::warn;
use infra_proto::action::{Action, DASHBOARD, valid_container, valid_name};
use infra_proto::envelope::Envelope;
use infra_proto::layout::{Link, Ui as Layout};
use infra_proto::rights;
use infra_proto::signers::Signers;
use infra_proto::verify::{Verified, VerifyError, verify_envelope};
use infra_proto::webauthn::sha256;
use infra_proto::{AUTH_HEADER, hex, unb64};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use tokio::sync::mpsc;

type Reply = Response<Body>;
type Res = Result<Value, BoxError>;

const COOKIE: &str = "__Host-infra";
const DEVICE: &str = "__Host-infra-dev";
const LIMIT: usize = 256 * 1024;

fn fail(s: StatusCode, code: &str) -> Reply {
    json_response(s, &json!({"error": code}))
}

fn cookie<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|p| p.trim().split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| v))
}

fn header<'a>(h: &'a HeaderMap, n: &str) -> &'a str {
    h.get(n).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// `%2F` → `/`. Tout ce qui est mal formé donne `None`.
fn unescape(v: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut b = v.bytes();
    while let Some(c) = b.next() {
        if c == b'%' {
            let h = [b.next()?, b.next()?];
            out.push(u8::from_str_radix(std::str::from_utf8(&h).ok()?, 16).ok()?);
        } else {
            out.push(c);
        }
    }
    String::from_utf8(out).ok()
}

pub struct Ui(HashMap<String, (Bytes, &'static str)>);

impl Ui {
    /// Tout est lu au démarrage : une requête ne touche jamais au disque, donc
    /// aucun chemin ne peut s'échapper du dossier.
    pub fn load(dir: &Path) -> Self {
        fn walk(d: &Path, base: &Path, out: &mut HashMap<String, (Bytes, &'static str)>) {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, base, out);
                } else if let (Ok(b), Some(n)) = (std::fs::read(&p), p.strip_prefix(base).ok().and_then(|n| n.to_str())) {
                    let mime = match p.extension().and_then(|x| x.to_str()) {
                        Some("html") => "text/html; charset=utf-8",
                        Some("js") => "text/javascript; charset=utf-8",
                        Some("css") => "text/css; charset=utf-8",
                        Some("wasm") => "application/wasm",
                        Some("svg") => "image/svg+xml",
                        Some("png") => "image/png",
                        Some("woff2") => "font/woff2",
                        Some("webmanifest") => "application/manifest+json",
                        _ => continue,
                    };
                    out.insert(format!("/{n}"), (b.into(), mime));
                }
            }
        }
        let mut m = HashMap::new();
        walk(dir, dir, &mut m);
        if !m.contains_key("/index.html") {
            warn!("interface absente", "dir": dir.display().to_string());
        }
        Self(m)
    }

    fn get(&self, path: &str) -> Reply {
        let hit = self.0.get(path);
        // Les routes de l'interface (sans extension) donnent toutes la page.
        let hit = hit.or_else(|| if path.rsplit('/').next().is_some_and(|l| !l.contains('.')) { self.0.get("/index.html") } else { None });
        let Some((b, mime)) = hit else { return fail(StatusCode::NOT_FOUND, "not_found") };
        let mut r = Response::new(Body::from(b.clone()));
        r.headers_mut().insert("content-type", HeaderValue::from_static(mime));
        r.headers_mut().insert("cache-control", HeaderValue::from_static("no-cache"));
        r
    }
}

/// En-têtes de sécurité sur **toutes** les réponses.
fn harden(r: &mut Reply, https: bool) {
    // Ni script ni style en ligne, nulle part.
    let csp = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    let h = r.headers_mut();
    for (k, v) in [
        ("content-security-policy", csp),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ] {
        if let Ok(v) = HeaderValue::from_str(v) {
            h.insert(HeaderName::from_static(k), v);
        }
    }
    if https {
        h.insert("strict-transport-security", HeaderValue::from_static("max-age=31536000"));
    }
}

/// Mot de passe et code à 6 chiffres au lieu des passkeys. Choisi une fois pour
/// toutes à l'installation.
fn code_mode(app: &App, host: &str) -> bool {
    if app.auth.needs_setup() { app.cfg.own_cert || by_ip(host) } else { app.db.setting_str("login_mode").as_deref() == Some("code") }
}

/// Une passkey se lie à un nom, jamais à une adresse IP.
fn by_ip(host: &str) -> bool {
    host.starts_with('[') || host.rsplit_once(':').map_or(host, |h| h.0).parse::<IpAddr>().is_ok()
}

pub async fn handle(app: Shared, ui: &'static Ui, peer: IpAddr, req: Request<Incoming>) -> Reply {
    let path = req.uri().path().to_owned();
    // Avant l'installation, l'origine n'est pas encore connue.
    // Avec un certificat maison, HSTS interdirait de l'accepter.
    let https = !app.cfg.own_cert && (app.cfg.tls.is_some() || app.db.setting_str("origin").is_some_and(|o| o.starts_with("https://")));
    let mut r = route(app, ui, peer, req, &path).await;
    harden(&mut r, https);
    r
}

async fn route(app: Shared, ui: &Ui, peer: IpAddr, req: Request<Incoming>, path: &str) -> Reply {
    // Derrière un proxy, seul lui peut se connecter, et lui seul dit l'IP.
    let ip = if app.cfg.proxies.is_empty() {
        peer
    } else if app.cfg.proxies.contains(&peer) {
        let last = req
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok());
        match last {
            Some(ip) => ip,
            None => return fail(StatusCode::BAD_REQUEST, "no_client_ip"),
        }
    } else {
        warn!("connexion hors proxy refusée", "ip": peer.to_string());
        return fail(StatusCode::FORBIDDEN, "proxy_only");
    }
    .to_canonical()
    .to_string();

    if path == "/healthz" {
        return json_response(StatusCode::OK, &json!({"ok": true}));
    }
    // Un autre nom d'hôte (DNS rebinding) n'obtient rien.
    let origin = app.db.setting_str("origin").or_else(|| app.cfg.origin.clone());
    // Le certificat à ajouter se prend aussi par l'adresse IP : un téléphone ne
    // connaît pas encore le nom, ou refuse de l'ouvrir avant de l'avoir.
    let root = path == "/api/infraligator.crt" && by_ip(header(req.headers(), "host"));
    if let Some(o) = origin.as_ref().filter(|_| !root) {
        let want = o.split("://").nth(1).unwrap_or("");
        if !header(req.headers(), "host").eq_ignore_ascii_case(want) {
            if path.starts_with("/api/") {
                return fail(StatusCode::MISDIRECTED_REQUEST, "wrong_host");
            }
            // Le nom est déjà public : il est dans le certificat.
            let mut r = Response::new(Body::from(format!("Mauvaise adresse. Ouvre le dashboard ici :\nWrong address. Open the dashboard here:\n\n{o}\n")));
            *r.status_mut() = StatusCode::MISDIRECTED_REQUEST;
            r.headers_mut().insert("content-type", HeaderValue::from_static("text/plain; charset=utf-8"));
            return r;
        }
    }
    if !path.starts_with("/api/") {
        return if req.method() == Method::GET { ui.get(path) } else { fail(StatusCode::METHOD_NOT_ALLOWED, "method") };
    }
    let from = header(req.headers(), "origin").to_owned();
    let write = !matches!(*req.method(), Method::GET);
    if write && (from.is_empty() || origin.as_ref().is_some_and(|o| *o != from)) {
        return fail(StatusCode::FORBIDDEN, "bad_origin");
    }
    let segs: Vec<&str> = path[5..].split('/').collect();
    let by_code = code_mode(&app, header(req.headers(), "host"));

    // --- sans session ---
    match (req.method().as_str(), segs.as_slice()) {
        ("GET", ["state"]) => {
            return json_response(
                StatusCode::OK,
                &json!({"setup": app.auth.needs_setup(), "mode": if by_code { "code" } else { "passkey" }, "salt": app.db.setting("password_salt"), "lang": app.lang(), "reset": app.db.setting("reset").map(|r| r["what"].as_str().unwrap_or("login").to_owned()), "terminal": cfg!(feature = "ssh-terminal"), "device": app.cfg.root_cert.is_some()}),
            );
        }
        // Rien de secret : ce certificat est fait pour être ajouté sur les appareils.
        ("GET", ["infraligator.crt"]) => {
            let Some(c) = &app.cfg.root_cert else { return fail(StatusCode::NOT_FOUND, "not_found") };
            let mut r = Response::new(Body::from(c.clone()));
            r.headers_mut().insert("content-type", HeaderValue::from_static("application/x-x509-ca-cert"));
            r.headers_mut().insert("content-disposition", HeaderValue::from_static("attachment; filename=\"infraligator.crt\""));
            return r;
        }
        ("POST", ["setup" | "login" | "recover", ..]) => return public(&app, &ip, &from, by_code, req, &segs).await,
        _ => {}
    }

    // --- session obligatoire ---
    let active = header(req.headers(), "x-activity") == "1";
    let Some(sess) = cookie(req.headers(), COOKIE).and_then(|t| app.auth.session(&app, t, active)) else { return fail(StatusCode::UNAUTHORIZED, "login") };
    if write && !ct_eq(header(req.headers(), "x-csrf").as_bytes(), sess.csrf.as_bytes()) {
        return fail(StatusCode::FORBIDDEN, "csrf");
    }
    let who = Who { ip: ip.clone(), session: sess.id };
    match (req.method().as_str(), segs.as_slice()) {
        ("GET", ["events"]) => return sse(&app, cookie(req.headers(), COOKIE).unwrap_or("").to_owned()),
        #[cfg(feature = "ssh-terminal")]
        ("GET", ["terminal", id]) => return terminal(&app, sess.id, id, &from, origin.as_deref(), req).await,
        ("GET", ["icons", sha]) => {
            let Some(b) = icons::png(&app, sha) else { return fail(StatusCode::NOT_FOUND, "not_found") };
            let mut r = Response::new(Body::from(b));
            r.headers_mut().insert("content-type", HeaderValue::from_static("image/png"));
            // L'adresse est l'empreinte du contenu : il ne change jamais.
            r.headers_mut().insert("cache-control", HeaderValue::from_static("private, max-age=31536000, immutable"));
            return r;
        }
        ("POST", ["machines", id, "release"]) => return send_agent(&app, &who, id, req).await,
        ("POST", ["machines", id, "blob"]) => return relay_blob(&app, &who, id, req).await,
        ("GET", ["machines", id, "v1", rest @ ..]) if matches!(rest.first(), Some(&("containers" | "stacks" | "audit" | "jobs" | "templates" | "folders"))) => {
            let p = req.uri().path_and_query().map_or("", |p| p.as_str());
            let sub = p.split_once("/v1/").map_or("", |x| x.1);
            let auth = Some(header(req.headers(), AUTH_HEADER)).filter(|a| !a.is_empty());
            let r = relay(&app, id, Method::GET, &format!("/v1/{sub}"), Body::empty(), auth, 30).await;
            if let Some(env) = auth.and_then(unb64).and_then(|b| serde_json::from_slice::<Envelope>(&b).ok()) {
                keys::used(&app, &who, keys::claimed(&env), id, "read", &format!("/v1/{sub}"), outcome(r.status()));
            }
            return r;
        }
        _ => {}
    }

    let method = req.method().clone();
    let (parts, body) = req.into_parts();
    let raw = match read_body(body, LIMIT).await {
        Ok(b) => b,
        Err(ReadError::TooLarge) => return fail(StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
        Err(ReadError::Broken) => return fail(StatusCode::BAD_REQUEST, "broken"),
    };
    let body: Value = if raw.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "bad_json"),
        }
    };
    let ctx = Ctx { app: &app, ip: &ip, session: sess.id, csrf: &sess.csrf, query: parts.uri.query(), body: &body };

    // Lectures et gestes sans conséquence : la session suffit.
    if let Some(r) = ctx.simple(&method, &segs).await {
        return finish(r);
    }
    // Relais vers les agents : ce sont eux qui vérifient la signature.
    if let ("POST", ["machines", id, "action"]) = (method.as_str(), segs.as_slice()) {
        return relay_action(&app, &who, id, &body, raw).await;
    }
    if let ("POST", ["machines", id, "restart", name]) = (method.as_str(), segs.as_slice()) {
        let _ = app.log("restart", &format!("{id}/{name}"), "admin", "sent", json!({}));
        return relay(&app, id, Method::POST, &format!("/v1/restart/{name}"), Body::empty(), None, 30).await;
    }
    // Alimentation d'une VM : signée elle aussi, mais vérifiée ici (Proxmox ne
    // connaît pas nos clés).
    if let ("POST", ["power"]) = (method.as_str(), segs.as_slice()) {
        return match ctx.power().await {
            Err(e) if e.to_string().starts_with("sign_") || e.to_string().starts_with("key_") => fail(StatusCode::FORBIDDEN, &e.to_string()),
            r => finish(r),
        };
    }
    #[cfg(feature = "ssh-terminal")]
    if let ("POST", ["machines", id, "ssh"]) = (method.as_str(), segs.as_slice()) {
        let r = relay_action(&app, &who, id, &body["envelope"], body["envelope"].to_string().into_bytes()).await;
        if r.status().is_success() && !app.terminals.opened(body["terminal"].as_str().unwrap_or(""), sess.id, id) {
            return fail(StatusCode::CONFLICT, "expired");
        }
        return r;
    }
    // Tout le reste change la configuration : il faut **en plus** la clé de
    // session déléguée par la passkey n° 2. Un cookie volé ne suffit donc pas.
    if let Err(e) = app.check_config_signature(&who, header(&parts.headers, AUTH_HEADER), &format!("{method} {path}"), &raw) {
        return fail(StatusCode::FORBIDDEN, &e.to_string());
    }
    let r = ctx.config(&method, &segs).await;
    let shown = if r.is_ok() { "done" } else { "failed" };
    if app.log("config", &format!("{method} {path}"), "admin", shown, json!({"ip": ip})).is_err() {
        warn!("audit impossible");
    }
    let _ = app.events.send("config");
    finish(r)
}

fn finish(r: Res) -> Reply {
    match r {
        Ok(v) => json_response(StatusCode::OK, &v),
        Err(e) => {
            let m = e.to_string();
            if e.downcast_ref::<rusqlite::Error>().is_some() {
                warn!("base de données", "error": m);
                let dup = m.contains("UNIQUE");
                return fail(StatusCode::CONFLICT, if dup { "exists" } else { "database" });
            }
            fail(if m == "not_found" { StatusCode::NOT_FOUND } else { StatusCode::BAD_REQUEST }, &m)
        }
    }
}

impl App {
    /// Vérifie une action `dash.config` liée à **cette** requête précise.
    fn check_config_signature(&self, who: &Who, h: &str, target: &str, raw: &[u8]) -> Result<(), BoxError> {
        let env: Envelope = unb64(h).and_then(|b| serde_json::from_slice(&b).ok()).ok_or("sign_needed")?;
        let v = self.verified(who, &env)?;
        let a = &v.action;
        if a.action != "dash.config" || a.target != target || a.params["sha256"] != hex(&sha256(raw)).as_str() {
            return Err("sign_invalid".into());
        }
        self.use_nonce(&a.nonce, a.iat)?;
        keys::used(self, who, &v.key_id, "", "dash.config", target, Outcome::Done);
        Ok(())
    }

    /// Une action pour le dashboard lui-même, signée par une clé qui en a le
    /// droit. Un refus est noté ici ; un usage, par l'appelant.
    fn verified(&self, who: &Who, env: &Envelope) -> Result<Verified, BoxError> {
        let r = verify_envelope(env, &self.signers()?, DASHBOARD, now());
        let (what, target) = Action::parse(&env.action).map_or_else(|_| Default::default(), |a| (a.action, a.target));
        r.map_err(|e| {
            keys::used(self, who, keys::claimed(env), "", &what, &target, Outcome::Refused);
            warn!("signature refusée", "error": e.to_string());
            match e {
                VerifyError::NotGranted | VerifyError::LevelTooLow => "key_rights",
                VerifyError::KeyClosed => "key_closed",
                _ => "sign_invalid",
            }
            .into()
        })
    }

    fn use_nonce(&self, nonce: &str, iat: i64) -> Result<(), BoxError> {
        let mut n = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
        n.retain(|_, t| now() - *t < 600);
        // Les nonces sont en mémoire : ce qui date d'avant le démarrage est refusé.
        if iat < self.started || n.insert(nonce.into(), now()).is_some() {
            return Err("sign_replay".into());
        }
        Ok(())
    }
}

// --- avant connexion ---------------------------------------------------------

async fn public(app: &Shared, ip: &str, origin: &str, by_code: bool, req: Request<Incoming>, segs: &[&str]) -> Reply {
    let h = req.headers().clone();
    let Some(b) = read_body(req.into_body(), 32 * 1024).await.ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else {
        return fail(StatusCode::BAD_REQUEST, "bad_json");
    };
    let open = |s: crate::auth::NewSession, extra: Value| {
        let mut v = extra;
        v["csrf"] = json!(s.csrf);
        let mut r = json_response(StatusCode::OK, &v);
        let set = |n: &str, t: &str, age: i64| HeaderValue::from_str(&format!("{n}={t}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={age}"));
        if let Ok(c) = set(COOKIE, &s.token, 12 * 3600) {
            r.headers_mut().append(SET_COOKIE, c);
        }
        if let Some(Ok(c)) = s.device.map(|d| set(DEVICE, &d, 400 * 86400)) {
            r.headers_mut().append(SET_COOKIE, c);
        }
        r
    };
    let ua = header(&h, "user-agent");
    let offset = |b: &Value| match b["utc_offset"].as_i64().filter(|o| o.abs() <= 14 * 60) {
        Some(o) => app.db.set("utc_offset", &json!(o)),
        None => Ok(()),
    };
    let r: Result<Reply, BoxError> = async {
        Ok(match segs {
            ["recover", "password"] => {
                app.auth.recover_password(app, ip, by_code, &b).await?;
                json_response(StatusCode::OK, &json!({}))
            }
            // Un seul des deux chemins existe, selon le choix fait à l'installation.
            ["setup", "start"] if by_code => {
                let (a, ip, o) = (app.clone(), ip.to_owned(), origin.to_owned());
                json_response(StatusCode::OK, &tokio::task::spawn_blocking(move || a.auth.code_setup_start(&ip, &o, &b)).await??)
            }
            ["setup", "code"] if by_code => {
                app.auth.code_setup_finish(app, ip, &b)?;
                open(app.auth.open_session(app, ip, ua, None)?, json!({"recovery_key": backup::key(app)?}))
            }
            ["login", "code"] if by_code => {
                offset(&b)?;
                open(app.auth.login_code(app, ip, ua, cookie(&h, DEVICE), &b).await?, json!({}))
            }
            ["recover", "start"] if by_code => json_response(StatusCode::OK, &app.auth.code_recover_start(app, ip, &b)?),
            ["recover", "finish"] if by_code => {
                app.auth.code_recover_finish(app, ip, &b)?;
                json_response(StatusCode::OK, &json!({}))
            }
            _ if by_code => fail(StatusCode::NOT_FOUND, "not_found"),
            ["setup", "start"] => {
                // Le calcul du mot de passe prend du temps : hors du fil réseau.
                let (a, ip, o) = (app.clone(), ip.to_owned(), origin.to_owned());
                json_response(StatusCode::OK, &tokio::task::spawn_blocking(move || a.auth.setup_start(&ip, &o, &b)).await??)
            }
            ["setup", "passkey"] => match app.auth.setup_passkey(app, ip, &b)? {
                Some(next) => json_response(StatusCode::OK, &json!({"next": next})),
                None => open(app.auth.open_session(app, ip, ua, None)?, json!({"recovery_key": backup::key(app)?})),
            },
            ["login", "password"] => json_response(StatusCode::OK, &app.auth.login_password(app, ip, b["password"].as_str().unwrap_or("")).await?),
            ["login", "passkey"] => {
                offset(&b)?;
                open(app.auth.login_passkey(app, ip, ua, cookie(&h, DEVICE), &b)?, json!({}))
            }
            ["recover", "start"] => json_response(StatusCode::OK, &app.auth.recover_start(app, ip, &b)?),
            ["recover", "finish"] => {
                app.auth.recover_finish(app, ip, &b)?;
                json_response(StatusCode::OK, &json!({}))
            }
            _ => fail(StatusCode::NOT_FOUND, "not_found"),
        })
    }
    .await;
    r.unwrap_or_else(|e| {
        let m = e.to_string();
        fail(if m.starts_with("wait:") { StatusCode::TOO_MANY_REQUESTS } else { StatusCode::FORBIDDEN }, &m)
    })
}

// --- évènements en direct ----------------------------------------------------

fn sse(app: &Shared, cookie: String) -> Reply {
    let mut rx = app.events.subscribe();
    let (tx, body) = mpsc::channel::<Bytes>(16);
    let app = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(20));
        loop {
            let m = tokio::select! {
                _ = tick.tick() => {
                    // La session peut avoir été fermée entre-temps.
                    if app.auth.session(&app, &cookie, false).is_none() {
                        let _ = tx.send("event: logout\ndata: 1\n\n".into()).await;
                        return;
                    }
                    ": ping\n\n".to_owned()
                }
                e = rx.recv() => match e {
                    Ok(e) => format!("event: change\ndata: {e}\n\n"),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => "event: change\ndata: state\n\n".into(),
                    Err(_) => return,
                },
            };
            if tx.send(m.into()).await.is_err() {
                return;
            }
        }
    });
    let mut r = Response::new(Body::Stream(body));
    r.headers_mut().insert("content-type", HeaderValue::from_static("text/event-stream"));
    r.headers_mut().insert("cache-control", HeaderValue::from_static("no-store"));
    r.headers_mut().insert("x-accel-buffering", HeaderValue::from_static("no"));
    r
}

// --- relais vers les agents --------------------------------------------------

fn active(app: &App, id: &str) -> Result<Value, BoxError> {
    agents::machine(app, id).ok().filter(|m| m["state"] == "active").ok_or_else(|| "unknown_machine".into())
}

async fn relay(app: &Shared, id: &str, method: Method, path: &str, body: Body, auth: Option<&str>, secs: u64) -> Reply {
    let r = match active(app, id) {
        Ok(m) => agents::call(app, &m, method, path, body, auth, secs).await,
        Err(e) => return fail(StatusCode::NOT_FOUND, &e.to_string()),
    };
    match r {
        Ok(r) => {
            let v = r.json().unwrap_or(json!({"error": "bad_agent_reply"}));
            // Une action vient de finir : l'écran doit le voir sans attendre le
            // prochain relevé. La page arrête de demander à ce moment-là.
            if path.starts_with("/v1/jobs/")
                && matches!(v["state"].as_str(), Some("done" | "failed"))
                && let Ok(m) = active(app, id)
            {
                let (app, job) = (app.clone(), path.trim_start_matches("/v1/jobs/").to_owned());
                tokio::spawn(async move {
                    agents::collect(app.clone(), m).await;
                    app.settled(|_, x| x.job == job);
                });
            }
            json_response(r.status, &v)
        }
        Err(e) => fail(StatusCode::BAD_GATEWAY, &format!("agent : {e}")),
    }
}

/// Une machine répond 403 quand la signature, la clé ou ses droits ne vont pas.
fn outcome(s: StatusCode) -> Outcome {
    match s {
        s if s.is_success() => Outcome::Done,
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => Outcome::Refused,
        _ => Outcome::Failed,
    }
}

/// Trace côté dashboard : à comparer avec le journal de l'agent.
fn note(app: &App, who: &Who, id: &str, env: &Envelope, status: StatusCode) {
    let a = Action::parse(&env.action).ok();
    let (what, target, nonce) = a.map_or_else(Default::default, |a| (a.action, a.target, a.nonce));
    keys::used(app, who, keys::claimed(env), id, &what, &target, outcome(status));
    let _ = app.log(
        "relay",
        &format!("{id}/{target}"),
        "admin",
        if status.is_success() { "accepted" } else { "refused" },
        json!({"what": what, "nonce": nonce, "sha256": hex(&sha256(env.action.as_bytes())), "ip": who.ip, "key": keys::claimed(env).chars().take(63).collect::<String>()}),
    );
}

async fn relay_action(app: &Shared, who: &Who, id: &str, body: &Value, raw: Vec<u8>) -> Reply {
    let Ok(env) = serde_json::from_value::<Envelope>(body.clone()) else { return fail(StatusCode::BAD_REQUEST, "bad_envelope") };
    let r = relay(app, id, Method::POST, "/v1/action", raw.into(), None, 60).await;
    note(app, who, id, &env, r.status());
    if r.status().is_success()
        && let Ok(a) = Action::parse(&env.action)
    {
        moving(app, id, &a.action, &a.target, &a.nonce);
        if infra_proto::state::container_move(&a.action).is_some() {
            tokio::spawn(watch(app.clone(), id.to_owned(), a.nonce));
        }
    }
    r
}

/// Suit l'action jusqu'au bout, même si la page qui l'a demandée est fermée :
/// tous les écrans voient alors le nouvel état aussitôt.
async fn watch(app: Shared, id: String, job: String) {
    for i in 0..60u64 {
        tokio::time::sleep(std::time::Duration::from_secs(if i < 10 { 1 } else { 3 })).await;
        // La page, ou un relevé, l'a déjà vue finir.
        if !app.moves.lock().unwrap_or_else(|e| e.into_inner()).values().any(|m| m.job == job) {
            return;
        }
        let _ = relay(&app, &id, Method::GET, &format!("/v1/jobs/{job}"), Body::empty(), None, 15).await;
    }
}

/// La machine a accepté : ses dockers, ou elle-même, vont changer d'état.
fn moving(app: &App, id: &str, action: &str, target: &str, job: &str) {
    if action == "system.reboot" {
        return app.moving([format!("agent:{id}")], "restart", "");
    }
    let Some(op) = infra_proto::state::container_move(action) else { return };
    if action.starts_with("container.") {
        return app.moving([format!("{id}/{target}")], op, job);
    }
    let src = app.source(&format!("agent:{id}")).data;
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let names = list(&src.get("stacks").cloned().unwrap_or_default()["stacks"])
        .iter()
        .filter(|s| s["name"] == target)
        .flat_map(|s| list(&s["containers"]))
        .filter_map(|c| Some(format!("{id}/{}", c["name"].as_str()?)))
        .collect::<Vec<_>>();
    app.moving(names, op, job);
}

async fn relay_blob(app: &Shared, who: &Who, id: &str, req: Request<Incoming>) -> Reply {
    let auth = header(req.headers(), AUTH_HEADER).to_owned();
    let Some(env) = unb64(&auth).and_then(|b| serde_json::from_slice::<Envelope>(&b).ok()) else { return fail(StatusCode::BAD_REQUEST, "bad_envelope") };
    let (tx, rx) = mpsc::channel(8);
    let mut body = req.into_body();
    // Le fichier traverse sans être gardé.
    tokio::spawn(async move {
        while let Some(Ok(c)) = next_chunk(&mut body).await {
            if tx.send(c).await.is_err() {
                return;
            }
        }
    });
    let r = relay(app, id, Method::POST, "/v1/blob", Body::Stream(rx), Some(&auth), 1800).await;
    note(app, who, id, &env, r.status());
    r
}

/// Envoie à une machine l'agent signé par le projet, avec l'action signée par
/// l'utilisateur. La machine vérifie les deux.
async fn send_agent(app: &Shared, who: &Who, id: &str, req: Request<Incoming>) -> Reply {
    let auth = header(req.headers(), AUTH_HEADER).to_owned();
    let Some(env) = unb64(&auth).and_then(|b| serde_json::from_slice::<Envelope>(&b).ok()) else { return fail(StatusCode::BAD_REQUEST, "bad_envelope") };
    let sha = Action::parse(&env.action).ok().and_then(|a| a.params["sha256"].as_str().map(str::to_owned)).unwrap_or_default();
    let data = match releases::agent_file(app, &sha).await {
        Ok(d) => d,
        Err(e) => return fail(StatusCode::BAD_GATEWAY, &e.to_string()),
    };
    let r = relay(app, id, Method::POST, "/v1/blob", data.into(), Some(&auth), 300).await;
    note(app, who, id, &env, r.status());
    r
}

#[cfg(feature = "ssh-terminal")]
async fn terminal(app: &Shared, session: i64, id: &str, from: &str, origin: Option<&str>, mut req: Request<Incoming>) -> Reply {
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
    // Un WebSocket n'est pas soumis à la politique de même origine.
    if origin != Some(from) || !header(req.headers(), "upgrade").eq_ignore_ascii_case("websocket") {
        return fail(StatusCode::FORBIDDEN, "bad_origin");
    }
    let key = derive_accept_key(header(req.headers(), "sec-websocket-key").as_bytes());
    let o = match crate::terminal::connect(app, id, session).await {
        Ok(o) => o,
        Err(e) => {
            warn!("terminal refusé", "error": e.to_string());
            return fail(StatusCode::BAD_GATEWAY, &e.to_string());
        }
    };
    let app = app.clone();
    let up = infra_common::hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        if let Ok(io) = up.await {
            crate::terminal::relay(app, o, io).await;
        }
    });
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    for (k, v) in [("connection", "Upgrade"), ("upgrade", "websocket"), ("sec-websocket-accept", key.as_str())] {
        if let Ok(v) = HeaderValue::from_str(v) {
            r.headers_mut().insert(HeaderName::from_static(k), v);
        }
    }
    r
}

// --- le reste ----------------------------------------------------------------

struct Ctx<'a> {
    app: &'a Shared,
    ip: &'a str,
    session: i64,
    csrf: &'a str,
    query: Option<&'a str>,
    body: &'a Value,
}

/// Nom du secret de la clé d'alimentation, à côté de celui de l'instance.
fn power_ref(row: &Value) -> String {
    format!("{}-power", row["secret_ref"].as_str().unwrap_or(""))
}

fn id(s: &str) -> Result<i64, BoxError> {
    s.parse().map_err(|_| "not_found".into())
}

fn hit(n: usize) -> Res {
    if n == 0 { Err("not_found".into()) } else { Ok(json!({})) }
}

impl Ctx<'_> {
    fn who(&self) -> Who {
        Who { ip: self.ip.into(), session: self.session }
    }

    fn text(&self, k: &str) -> &str {
        self.body[k].as_str().unwrap_or("").trim()
    }

    fn name(&self) -> Result<&str, BoxError> {
        let n = self.text("name");
        if n.is_empty() || n.len() > 80 || n.chars().any(char::is_control) { Err("bad_name".into()) } else { Ok(n) }
    }

    fn by_code(&self) -> bool {
        self.app.db.setting_str("login_mode").as_deref() == Some("code")
    }

    async fn simple(&self, m: &Method, segs: &[&str]) -> Option<Res> {
        let app = self.app;
        let num = |k: &str, d: i64| query(self.query, k).and_then(|v| v.parse().ok()).unwrap_or(d);
        Some(match (m.as_str(), segs) {
            ("GET", ["session"]) => self.session_info(),
            ("GET", ["overview"]) => self.overview(),
            ("GET", ["metrics"]) => self.metrics(),
            ("GET", ["alerts"]) => app
                .db
                .all("SELECT * FROM alerts ORDER BY resolved IS NOT NULL OR event=1, id DESC LIMIT ?1", [num("limit", 200).clamp(1, 1000)])
                .map(|v| json!(v))
                .map_err(Into::into),
            ("POST", ["alerts", i, "ack"]) => id(i).and_then(|i| hit(app.db.run("UPDATE alerts SET acked=?2 WHERE id=?1 AND resolved IS NULL", (i, now()))?)),
            // Accueil et apparence : ni adresse ni secret dedans, la session suffit.
            ("PUT", ["ui"]) => match serde_json::from_value::<Layout>(self.body.clone()) {
                Ok(u) if u.valid() => app.db.set("ui", &json!(u)).map(|()| json!({})).map_err(Into::into),
                _ => Err("bad_value".into()),
            },
            ("GET", ["machines", i, "waiting"]) => app.enroll.waiting(app, i).await.map(|w| json!({"state": w})),
            ("GET", ["updates"]) => {
                let l = registry::report(app);
                if l.iter().any(|i| i["status"] == "unchecked") {
                    registry::soon(app);
                }
                Ok(json!({"images": l, "checked": app.db.setting("images_checked")}))
            }
            ("GET", ["apps"]) => {
                let q = |k: &str| query(self.query, k).and_then(unescape).filter(|v| v.len() <= 200).unwrap_or_default();
                crate::apps::search(app, &q("q"), &q("cat")).await
            }
            ("GET", ["apps", i]) => crate::apps::view(app, i).await,
            ("GET", ["releases"]) => Ok(releases::report(app)),
            ("POST", ["releases", "check"]) => releases::check(app).await.map(|()| json!({})),
            ("POST", ["updates", "check"]) => {
                tokio::spawn(registry::check_all(app.clone(), true));
                Ok(json!({}))
            }
            ("GET", ["templates"]) => {
                app.db.all("SELECT * FROM templates ORDER BY name", []).map(|v| v.into_iter().map(templates::describe).collect()).map_err(Into::into)
            }
            ("GET", ["audit"]) => Ok(
                json!({"entries": app.audit.tail(usize::try_from(num("limit", 200)).unwrap_or(200).min(1000)), "chain": match infra_common::audit::Audit::verify(&app.cfg.data.join("audit")) { Ok(n) => json!({"ok": true, "count": n}), Err(n) => json!({"ok": false, "at": n}) }}),
            ),
            ("GET", ["sessions"]) => app
                .db
                .all("SELECT id,ip,agent,created,seen,id=?1 AS current FROM sessions ORDER BY seen DESC", [self.session])
                .map(|v| json!(v))
                .map_err(Into::into),
            ("DELETE", ["sessions", "all"]) => app.db.run("DELETE FROM sessions", []).map(|_| json!({})).map_err(Into::into),
            ("DELETE", ["sessions", i]) => id(i).and_then(|i| hit(app.db.run("DELETE FROM sessions WHERE id=?1", [i])?)),
            ("POST", ["logout"]) => app.db.run("DELETE FROM sessions WHERE id=?1", [self.session]).map(|_| json!({})).map_err(Into::into),
            ("POST", ["sign-key"]) if self.by_code() => app.auth.sign_key(app, &self.who(), self.body).await,
            ("POST", ["password"]) if self.by_code() => app.auth.change_password_code(app, self.ip, self.body).await.map(|()| json!({})),
            ("POST", ["phrase"]) if self.by_code() => app.auth.change_phrase(app, self.ip, self.session, self.body).await.map(|()| json!({})),
            ("POST", ["password"]) => app.auth.change_password(app, self.ip, self.body).await.map(|()| json!({})),
            ("GET", ["keys"]) => keys::last(app),
            ("GET", ["keys", k, "uses"]) => keys::history(app, k, num("before", 0)),
            ("GET", ["channels"]) => self.channels(),
            ("GET", ["push"]) => {
                notify::vapid_public(app).and_then(|k| Ok(json!({"key": k, "devices": app.db.all("SELECT id,label,created FROM push_subs", [])?})))
            }
            #[cfg(feature = "ssh-terminal")]
            ("POST", ["machines", i, "ssh", "prepare"]) => active(app, i).and_then(|_| {
                let u = app
                    .source(&format!("agent:{i}"))
                    .data
                    .get("health")
                    .and_then(|h| h["config"]["ssh_user"].as_str().map(str::to_owned))
                    .ok_or("ssh_disabled")?;
                app.terminals.prepare(self.session, i, &u)
            }),
            #[cfg(feature = "ssh-terminal")]
            ("POST", ["machines", i, "shell"]) => active(app, i).and_then(|_| app.terminals.prepare_docker(self.session, i, "")),
            #[cfg(feature = "ssh-terminal")]
            ("POST", ["machines", i, "shell", name]) if infra_proto::action::valid_container(name) => {
                active(app, i).and_then(|_| app.terminals.prepare_docker(self.session, i, name))
            }
            _ => return None,
        })
    }

    fn session_info(&self) -> Res {
        let app = self.app;
        let signers = app.signers()?;
        let creds = app.db.setting("signer_credentials").unwrap_or_default();
        let sealed = if self.by_code() { crate::auth::code::sealed_keys(app) } else { Value::Null };
        let list: Vec<Value> = signers
            .signers
            .iter()
            .map(|s| {
                let mut v = json!({"id": s.id, "type": s.kind, "max_level": s.max_level, "fingerprint": agents::key_fingerprint(&s.public_key), "credential": creds[&s.id],
                    "label": keys::label(app, &s.id), "salt": sealed[&s.id]["salt"]});
                if s.allow.is_some() || s.until.is_some() || s.blocked {
                    v["rights"] = json!({"allow": s.allow, "until": s.until, "blocked": s.blocked});
                }
                v
            })
            .collect();
        Ok(json!({
            "mode": if self.by_code() { "code" } else { "passkey" }, "salt": app.db.setting("password_salt"), "phrase_salt": app.db.setting("phrase_salt"),
            "csrf": self.csrf, "lang": app.lang(), "rp_id": signers.rp_id, "origin": signers.origin, "signers": list, "signers_doc": signers, "now": now(),
            "ui": app.db.setting("ui"),
            "passkeys": app.db.all("SELECT id,label,created FROM passkeys", [])?,
            "settings": {"rules": app.db.setting("rules"), "quiet": app.db.setting("quiet"), "daily_hour": app.db.setting("daily_hour"), "intervals": crate::intervals(app)},
        }))
    }

    fn overview(&self) -> Res {
        let app = self.app;
        let (machines, inst) = app.board()?;
        let mut probes = app.db.all("SELECT * FROM probes ORDER BY name", [])?;
        for p in &mut probes {
            p["live"] = app.source(&format!("probe:{}", p["id"])).json();
        }
        Ok(json!({
            "machines": machines, "integrations": inst, "probes": probes, "groups": app.db.all("SELECT * FROM groups ORDER BY name", [])?,
            "alerts": app.db.all("SELECT * FROM alerts WHERE resolved IS NULL ORDER BY severity DESC, id DESC", [])?,
            "links": app.db.setting("links").unwrap_or(json!({})), "icons": app.db.setting("icons").unwrap_or(json!({})), "backup": app.db.setting("backup_state"), "version": env!("CARGO_PKG_VERSION"), "verified": releases::verified(app), "now": now(),
        }))
    }

    /// Une courbe, ou plusieurs avec `series` répété : une seule demande par graphique.
    fn metrics(&self) -> Res {
        let hours = query(self.query, "hours").and_then(|v| v.parse::<i64>().ok()).unwrap_or(24).clamp(1, 24 * 366);
        let names: Vec<String> = self.query.unwrap_or("").split('&').filter_map(|p| p.strip_prefix("series=")).take(60).filter_map(unescape).collect();
        match &names[..] {
            [] => Err("not_found".into()),
            [one] => self.curve(one, hours),
            l => Ok(json!({"all": l.iter().map(|s| self.curve(s, hours)).collect::<Result<Vec<_>, _>>()?})),
        }
    }

    fn curve(&self, series: &str, hours: i64) -> Res {
        let res = if hours <= 48 {
            60
        } else if hours <= 24 * 30 || crate::db::detail(series) {
            900
        } else {
            3600
        };
        let rows = self.app.db.all("SELECT ts,value FROM metrics WHERE series=?1 AND res=?2 AND ts>=?3 ORDER BY ts", (series, res, now() - hours * 3600))?;
        // 500 points suffisent pour un graphique.
        let step = rows.len().div_ceil(500).max(1);
        let pts: Vec<Value> =
            rows.chunks(step).map(|c| json!([c[0]["ts"], c.iter().filter_map(|r| r["value"].as_f64()).sum::<f64>() / c.len() as f64])).collect();
        Ok(json!({"series": series, "points": pts}))
    }

    fn channels(&self) -> Res {
        let mut v = self
            .app
            .db
            .all("SELECT id,type,name,config,min_severity,active,last_error,secret_ref IS NOT NULL AS has_secret FROM channels ORDER BY name", [])?;
        for c in &mut v {
            c["config"] = serde_json::from_str(c["config"].as_str().unwrap_or("{}")).unwrap_or_default();
        }
        Ok(json!(v))
    }

    /// Changements de configuration, déjà signés à ce stade.
    async fn config(&self, m: &Method, segs: &[&str]) -> Res {
        let (app, b) = (self.app, self.body);
        match (m.as_str(), segs) {
            ("PUT", ["releases"]) => {
                let (auto, test) = (b["auto"].as_bool().ok_or("bad_value")?, b["test"].as_bool().ok_or("bad_value")?);
                app.db.set("releases_auto", &json!(auto))?;
                app.db.set("releases_test", &json!(test))?;
                Ok(json!({}))
            }
            ("POST", ["releases", "dashboard"]) => releases::update_dashboard(app).await.map(|()| json!({})),
            // Machines
            ("POST", ["machines"]) => {
                let ip = self.dash_ip(b["address"].as_str().unwrap_or("")).await?;
                app.enroll.create(app, b, &ip)
            }
            ("POST", ["machines", i, "connect"]) => app.enroll.connect(app, i).await,
            ("POST", ["machines", i, "confirm"]) => app.enroll.confirm(app, i, b["ok"] == true).map(|()| json!({})),
            ("PATCH", ["machines", i]) => {
                let sp = b["ssh_port"].as_i64().unwrap_or(22);
                if !infra_proto::state::limits_ok(&b["thresholds"]) || !(1..=65535).contains(&sp) {
                    return Err("bad_value".into());
                }
                let was = agents::machine(app, i)?;
                let n = app.db.run(
                    "UPDATE machines SET name=?2, thresholds=?3, ssh_port=?4, host_instance=?5, vmid=?6, group_id=?7 WHERE id=?1",
                    (i, self.name()?, b["thresholds"].to_string(), sp, b["host_instance"].as_i64(), b["vmid"].as_i64(), b["group_id"].as_i64()),
                )?;
                if ["host_instance", "vmid"].iter().any(|k| was[k].as_i64() != b[k].as_i64()) {
                    crate::alerts::unlink(app, i)?;
                }
                hit(n)
            }
            ("DELETE", ["machines", i]) => {
                let key = format!("agent:{i}");
                let n = app.db.run("DELETE FROM machines WHERE id=?1", [i])?;
                app.db.run("DELETE FROM alerts WHERE source=?1 AND resolved IS NULL", [&key])?;
                if b["history"] == true {
                    app.db.run("DELETE FROM metrics WHERE substr(series,1,length(?1))=?1", [format!("{key}:")])?;
                }
                if let Some(Value::Object(mut l)) = app.db.setting("links") {
                    l.retain(|k, _| k.split('/').next() != Some(*i));
                    app.db.set("links", &l.into())?;
                }
                icons::forget(app, |k| k == format!("machine:{i}") || k.split_once(':').is_some_and(|(_, r)| r.split_once('/').is_some_and(|x| x.0 == *i)))?;
                app.forget(&key);
                crate::alerts::unlink(app, i)?;
                hit(n)
            }
            // Intégrations
            ("POST", ["fingerprint"]) => Ok(json!({"fingerprint": probe_fingerprint(self.text("url")).await?})),
            ("POST", ["integrations", "test"]) => {
                let c = integrations::check_config(self.text("type"), &b["config"])?;
                let s = self.instance_secret()?;
                integrations::Instance::draft(self.text("type"), c, &s).test().await
            }
            ("POST", ["integrations"]) => {
                let (kind, name) = (self.text("type"), self.name()?);
                let c = integrations::check_config(kind, &b["config"])?;
                let s = self.instance_secret()?;
                let t = integrations::Instance::draft(kind, c.clone(), &s).test().await;
                // Trop de droits : refusé. Injoignable : accepté si demandé.
                if let Err(e) = t
                    && (e.to_string().starts_with("write_rights") || b["force"] != true)
                {
                    return Err(e);
                }
                let r = format!("inst-{}", token().to_ascii_lowercase().replace(['-', '_'], "")[..20].to_owned());
                app.secrets.put(&r, s.as_bytes())?;
                let i = app
                    .db
                    .insert(
                        "INSERT INTO integration_instances(type,name,config,secret_ref,created) VALUES(?1,?2,?3,?4,?5)",
                        (kind, name, c.to_string(), &r, now()),
                    )
                    .inspect_err(|_| app.secrets.delete(&r))?;
                Ok(json!({"id": i}))
            }
            ("PATCH", ["integrations", i]) => {
                let i = id(i)?;
                let row = app.db.one("SELECT * FROM integration_instances WHERE id=?1", [i])?.ok_or("not_found")?;
                let kind = row["type"].as_str().unwrap_or("");
                let mut c = integrations::check_config(kind, &b["config"])?;
                let secret = self.text("secret");
                if secret.is_empty() {
                    // Même secret, autre destination : il partirait chez un inconnu.
                    let old: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}"))?;
                    if old["url"] != c["url"] || old["fingerprint"] != c["fingerprint"] {
                        return Err("secret_needed".into());
                    }
                } else {
                    integrations::check_secret(kind, secret)?;
                    if let Err(e) = integrations::Instance::draft(kind, c.clone(), secret).test().await
                        && e.to_string().starts_with("write_rights")
                    {
                        return Err(e);
                    }
                    app.secrets.put(row["secret_ref"].as_str().unwrap_or(""), secret.as_bytes())?;
                }
                // La clé d'alimentation ne suit jamais vers une autre adresse.
                let old: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}"))?;
                if old["power"] == true {
                    if old["url"] == c["url"] && old["fingerprint"] == c["fingerprint"] {
                        c["power"] = json!(true);
                    } else {
                        app.secrets.delete(&power_ref(&row));
                    }
                }
                if b["active"] == false {
                    app.forget(&format!("{kind}:{i}"));
                }
                c["limits"] = if b["limits"].is_null() { old["limits"].clone() } else { b["limits"].clone() };
                if c["limits"].is_null() {
                    c["limits"] = json!({});
                }
                if !infra_proto::state::limits_ok(&c["limits"]) {
                    return Err("bad_value".into());
                }
                if old["vm"] != c["vm"] || old["url"] != c["url"] {
                    crate::alerts::unlink(app, &format!("i:{i}"))?;
                }
                hit(app.db.run(
                    "UPDATE integration_instances SET name=?2, config=?3, group_id=?4, active=?5 WHERE id=?1",
                    (i, self.name()?, c.to_string(), b["group_id"].as_i64(), b["active"] != false),
                )?)
            }
            ("DELETE", ["integrations", i]) => {
                let i = id(i)?;
                let row = app.db.one("SELECT * FROM integration_instances WHERE id=?1", [i])?.ok_or("not_found")?;
                app.db.run("DELETE FROM integration_instances WHERE id=?1", [i])?;
                app.secrets.delete(row["secret_ref"].as_str().unwrap_or(""));
                app.secrets.delete(&power_ref(&row));
                let key = format!("{}:{i}", row["type"].as_str().unwrap_or(""));
                app.db.run("DELETE FROM alerts WHERE source=?1 AND resolved IS NULL", [&key])?;
                if b["history"] == true {
                    app.db.run("DELETE FROM metrics WHERE substr(series,1,length(?1))=?1", [format!("{key}:")])?;
                }
                icons::forget(app, |k| k == format!("inst:{i}"))?;
                crate::alerts::unlink(app, &format!("i:{i}"))?;
                app.forget(&key);
                Ok(json!({}))
            }
            // Deuxième clé Proxmox, qui ne peut qu'allumer et éteindre. Vide : retirée.
            ("PUT", ["integrations", i, "power"]) => {
                let i = id(i)?;
                let row = app.db.one("SELECT * FROM integration_instances WHERE id=?1 AND type='proxmox'", [i])?.ok_or("not_found")?;
                let mut c: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}"))?;
                let secret = self.text("secret");
                if secret.is_empty() {
                    c["power"] = json!(false);
                } else {
                    integrations::check_secret("proxmox", secret)?;
                    integrations::Instance::draft("proxmox", c.clone(), secret).test_power().await?;
                    app.secrets.put(&power_ref(&row), secret.as_bytes())?;
                    c["power"] = json!(true);
                }
                app.db.run("UPDATE integration_instances SET config=?2 WHERE id=?1", (i, c.to_string()))?;
                if secret.is_empty() {
                    app.secrets.delete(&power_ref(&row));
                }
                Ok(json!({}))
            }
            // « cat » : catégorie de machines, avec sa couleur.
            ("POST", ["groups"]) => {
                let t = self.text("type");
                if !["ha", "site", "cat"].contains(&t) {
                    return Err("bad_type".into());
                }
                Ok(
                    json!({"id": app.db.insert("INSERT INTO groups(name,type,color) VALUES(?1,?2,?3)", (self.name()?, t, b["color"].as_i64().unwrap_or(0).clamp(0, 5)))?}),
                )
            }
            ("PATCH", ["groups", i]) => {
                hit(app.db.run("UPDATE groups SET name=?2, color=?3 WHERE id=?1", (id(i)?, self.name()?, b["color"].as_i64().unwrap_or(0).clamp(0, 5)))?)
            }
            ("DELETE", ["groups", i]) => {
                let i = id(i)?;
                icons::forget(app, |k| k == format!("group:{i}"))?;
                hit(app.db.run("DELETE FROM groups WHERE id=?1", [i])?)
            }
            // Images
            ("PUT", ["icons"]) => icons::put(app, b),
            ("POST", ["icons", "fetch"]) => icons::fetch(self.text("url")).await,
            // Sondes
            ("POST", ["probes"]) => {
                let (st, fp) = self.probe()?;
                Ok(
                    json!({"id": app.db.insert("INSERT INTO probes(name,url,status,fingerprint) VALUES(?1,?2,?3,?4)", (self.name()?, self.text("url"), st, fp))?}),
                )
            }
            ("PATCH", ["probes", i]) => {
                let (st, fp) = self.probe()?;
                app.forget(&format!("probe:{}", id(i)?));
                hit(app.db.run(
                    "UPDATE probes SET name=?2, url=?3, status=?4, fingerprint=?5, active=?6 WHERE id=?1",
                    (id(i)?, self.name()?, self.text("url"), st, fp, b["active"] != false),
                )?)
            }
            ("DELETE", ["probes", i]) => {
                app.forget(&format!("probe:{}", id(i)?));
                hit(app.db.run("DELETE FROM probes WHERE id=?1", [id(i)?])?)
            }
            // Canaux de notification
            ("POST", ["channels"]) => {
                let kind = self.text("type");
                let (c, s) = notify::check(kind, &b["config"])?;
                let sev = b["min_severity"].as_i64().unwrap_or(0).clamp(0, 3);
                let r = s
                    .map(|s| -> Result<String, BoxError> {
                        let r = format!("chan-{}", token().to_ascii_lowercase().replace(['-', '_'], "")[..20].to_owned());
                        app.secrets.put(&r, s.as_bytes())?;
                        Ok(r)
                    })
                    .transpose()?;
                let i = app
                    .db
                    .insert(
                        "INSERT INTO channels(type,name,config,secret_ref,min_severity,created) VALUES(?1,?2,?3,?4,?5,?6)",
                        (kind, self.name()?, c.to_string(), &r, sev, now()),
                    )
                    .inspect_err(|_| r.iter().for_each(|r| app.secrets.delete(r)))?;
                Ok(json!({"id": i}))
            }
            ("PATCH", ["channels", i]) => hit(app.db.run(
                "UPDATE channels SET min_severity=?2, active=?3 WHERE id=?1",
                (id(i)?, b["min_severity"].as_i64().unwrap_or(0).clamp(0, 3), b["active"] != false),
            )?),
            ("DELETE", ["channels", i]) => {
                let row = app.db.one("SELECT secret_ref FROM channels WHERE id=?1", [id(i)?])?.ok_or("not_found")?;
                let done = hit(app.db.run("DELETE FROM channels WHERE id=?1", [id(i)?])?)?;
                if let Some(r) = row["secret_ref"].as_str() {
                    app.secrets.delete(r);
                }
                Ok(done)
            }
            ("POST", ["channels", i, "test"]) => {
                let c = app.db.one("SELECT * FROM channels WHERE id=?1", [id(i)?])?.ok_or("not_found")?;
                notify::send(app, &c, &json!({"severity": 0, "title": app.tr("Test du dashboard", "Dashboard test"), "body": app.tr("Si tu lis ceci, le canal fonctionne.", "If you can read this, the channel works."), "link": "/"})).await?;
                Ok(json!({}))
            }
            ("POST", ["push", "subscribe"]) => {
                notify::check_subscription(b)?;
                let label: String = self.text("label").chars().filter(|c| !c.is_control()).take(80).collect();
                app.db.run("INSERT INTO push_subs(endpoint,p256dh,auth,label,created) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(endpoint) DO UPDATE SET p256dh=excluded.p256dh, auth=excluded.auth, label=excluded.label", (self.text("endpoint"), self.text("p256dh"), self.text("auth"), label, now()))?;
                Ok(json!({}))
            }
            ("DELETE", ["push", i]) => hit(app.db.run("DELETE FROM push_subs WHERE id=?1", [id(i)?])?),
            // Adresse ouverte par un clic. Signée : sinon un cookie volé suffirait
            // pour envoyer vers une fausse page de connexion.
            ("PUT", ["links", m, c]) => {
                let l: Link = serde_json::from_value(b.clone()).map_err(|_| "bad_value")?;
                if !l.valid() {
                    return Err("bad_url".into());
                }
                if !valid_name(m) || !valid_container(c) || agents::machine(app, m).is_err() {
                    return Err("not_found".into());
                }
                let mut all = app.db.setting("links").unwrap_or(json!({}));
                all[format!("{m}/{c}")] = json!(l);
                if all.as_object().is_some_and(|a| a.len() > 1000) {
                    return Err("too_large".into());
                }
                app.db.set("links", &all)?;
                Ok(json!({}))
            }
            // Réglages
            // Chaque partie s'enregistre depuis sa propre fenêtre.
            ("PUT", ["settings"]) => {
                if !b["daily_hour"].is_null() {
                    let Some(h) = b["daily_hour"].as_i64().filter(|h| (0..24).contains(h)) else { return Err("bad_value".into()) };
                    let q = &b["quiet"];
                    let ok = |k: &str| q[k].as_i64().is_some_and(|v| (0..1440).contains(&v));
                    app.db.set("daily_hour", &json!(h))?;
                    app.db.set("quiet", &if ok("from") && ok("to") { json!({"from": q["from"], "to": q["to"]}) } else { Value::Null })?;
                }
                if let Some(every) = b["intervals"].as_object().filter(|e| !e.is_empty()) {
                    if every.iter().any(|(k, v)| !crate::INTERVALS.iter().any(|(n, _)| n == k) || !v.as_i64().is_some_and(|v| (15..=600).contains(&v))) {
                        return Err("bad_value".into());
                    }
                    app.db.set("intervals", &every.clone().into())?;
                }
                if let Some(l) = b["lang"].as_str() {
                    app.db.set("lang", &json!(if l == "en" { "en" } else { "fr" }))?;
                }
                Ok(json!({}))
            }
            ("POST", ["templates"]) => {
                // `id` : template modifié, qui peut changer de nom.
                let old = match b["id"].as_i64() {
                    Some(i) => Some(app.db.one("SELECT id,yaml FROM templates WHERE id=?1", [i])?.ok_or("not_found")?),
                    None => None,
                };
                let (name, yaml) = if let Some(text) = b["import"].as_str() {
                    let (name, yaml) = templates::import(text)?;
                    if app.db.one("SELECT id FROM templates WHERE name=?1", [&name])?.is_some() {
                        return Err("exists".into());
                    }
                    (name, yaml)
                } else {
                    templates::store(b, old.as_ref().and_then(|o| o["yaml"].as_str()).unwrap_or(""))?
                };
                let i = match old.and_then(|o| o["id"].as_i64()) {
                    Some(i) => {
                        app.db.run("UPDATE templates SET name=?2, yaml=?3, updated=?4 WHERE id=?1", (i, &name, &yaml, now()))?;
                        i
                    }
                    None => app.db.insert("INSERT INTO templates(name,yaml,updated) VALUES(?1,?2,?3)", (&name, &yaml, now()))?,
                };
                Ok(json!({"id": i}))
            }
            ("DELETE", ["templates", i]) => {
                let i = id(i)?;
                icons::forget(app, |k| k == format!("tpl:{i}"))?;
                hit(app.db.run("DELETE FROM templates WHERE id=?1", [i])?)
            }
            ("POST", ["backup"]) => {
                let p = backup::full(app).await?;
                Ok(json!({"path": p}))
            }
            // Clés
            // Le navigateur les refuserait de toute façon.
            ("POST", ["passkeys", ..]) if self.by_code() => Err("not_found".into()),
            ("POST", ["passkeys", "start"]) => app.auth.register_start(app, self.session, b["signature"] == true),
            ("POST", ["passkeys", "finish"]) => {
                let (cred, cose) = app.auth.register_finish(app, self.session, b)?;
                if b["signature"] != true {
                    app.db.run("INSERT INTO passkeys(user_id,credential,cose,label,created) VALUES(1,?1,?2,?3,?4)", (&cred, &cose, self.name()?, now()))?;
                }
                Ok(json!({"credential": cred, "public_key": cose}))
            }
            ("DELETE", ["passkeys", i]) => {
                let n = app.db.one("SELECT count(*) AS n FROM passkeys", [])?.and_then(|r| r["n"].as_i64()).unwrap_or(0);
                if n < 2 {
                    return Err("last_passkey".into());
                }
                hit(app.db.run("DELETE FROM passkeys WHERE id=?1", [id(i)?])?)
            }
            ("PUT", ["signers"]) => self.put_signers().await,
            _ => Err("not_found".into()),
        }
    }

    /// Allumer ou éteindre une VM : l'enveloppe est vérifiée ici, comme un agent
    /// le ferait, et la cible doit exister telle qu'elle a été montrée.
    async fn power(&self) -> Res {
        let app = self.app;
        let env: Envelope = serde_json::from_value(self.body.clone()).map_err(|_| "bad_envelope")?;
        let v = app.verified(&self.who(), &env)?;
        let a = v.action;
        if a.action != "guest.power" {
            return Err("sign_invalid".into());
        }
        app.use_nonce(&a.nonce, a.iat)?;
        let i = id(&a.target)?;
        let row = app.db.one("SELECT * FROM integration_instances WHERE id=?1 AND type='proxmox' AND active=1", [i])?.ok_or("not_found")?;
        let c: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}"))?;
        if c["power"] != true {
            return Err("power_off".into());
        }
        let op = a.params["do"].as_str().unwrap_or("").to_owned();
        let want = a.params["guests"].as_array().filter(|l| (1..=50).contains(&l.len())).ok_or("bad_value")?;
        let src = app.source(&format!("proxmox:{i}"));
        let live: Vec<&Value> = src.data.get("guests").and_then(Value::as_array).into_iter().flatten().collect();
        let mut list = Vec::new();
        for w in want {
            // Le nom signé est celui qui a été affiché : pas de surprise si le
            // numéro a changé de VM entre-temps.
            let g = live.iter().find(|g| ["vmid", "name", "node"].iter().all(|k| g[k] == w[k])).ok_or("not_found")?;
            list.push((*g).clone());
        }
        self.power_allowed(&v.key_id, &op, i, &list)?;
        let key = app.secrets.text(&power_ref(&row))?;
        let at = |g: &Value| format!("{i}/{}", g["vmid"]);
        let what = match op.as_str() {
            "start" => "start",
            "shutdown" => "stop",
            "reboot" => "restart",
            _ => return Err("bad_value".into()),
        };
        app.moving(list.iter().map(|g| format!("vm:{}", at(g))), what, "");
        let pve = std::sync::Arc::new(integrations::Instance::draft("proxmox", c, &key));
        let mut jobs = tokio::task::JoinSet::new();
        for g in list {
            let (pve, op) = (pve.clone(), op.clone());
            jobs.spawn(async move {
                let r = pve.power(g["node"].as_str().unwrap_or(""), g["type"].as_str().unwrap_or(""), g["vmid"].as_i64().unwrap_or(0), &op).await;
                (g, r)
            });
        }
        let mut out = Vec::new();
        while let Some(r) = jobs.join_next().await {
            let (g, r) = r?;
            let shown = if r.is_ok() { "done" } else { "failed" };
            let target = format!("proxmox:{i}/{}", g["vmid"]);
            if r.is_err() {
                app.settled(|k, _| k == format!("vm:{}", at(&g)));
            } else if what == "stop" {
                // Voulu : ni une panne, ni une alerte.
                let _ = crate::alerts::on_purpose(app, &at(&g), true);
            }
            if app.log("power", &target, "admin", shown, json!({"what": op, "ip": self.ip, "nonce": a.nonce, "key": v.key_id})).is_err() {
                warn!("audit impossible");
            }
            out.push(match r {
                Ok(state) => json!({"vmid": g["vmid"], "name": g["name"], "state": state}),
                Err(e) => json!({"vmid": g["vmid"], "name": g["name"], "state": "failed", "error": e.to_string()}),
            });
        }
        integrations::collect(app.clone(), row).await;
        Ok(json!({"results": out}))
    }

    /// Proxmox n'a qu'un seul droit pour allumer et éteindre (VM.PowerMgmt) :
    /// c'est donc ici que la différence se fait, machine par machine.
    fn power_allowed(&self, key: &str, op: &str, instance: i64, guests: &[Value]) -> Result<(), BoxError> {
        let signers = self.app.signers()?;
        let k = signers.get(key).ok_or("key_rights")?;
        let right = rights::needed("guest.power", &json!({"do": op})).ok_or("bad_value")?;
        let (machines, _) = self.app.board()?;
        let all: Vec<&Value> = machines.as_array().into_iter().flatten().collect();
        let may = |m: &Value| k.granted(m["id"].as_str().unwrap_or(""), right);
        // Une machine dont la VM n'est pas reconnue pourrait être n'importe
        // laquelle : si elle a une règle plus stricte, c'est elle qui compte.
        let unknown = all.iter().filter(|m| !m["at"].is_string() && m["mode"] != "proxmox").all(|m| may(m));
        let ok = guests.iter().all(|g| {
            let at = format!("{instance}/{}", g["vmid"]);
            all.iter().find(|m| m["at"] == at.as_str()).map_or_else(|| unknown && k.granted(rights::ANY, right), |m| may(m))
        });
        let names: Vec<&str> = guests.iter().filter_map(|g| g["name"].as_str()).collect();
        keys::used(self.app, &self.who(), key, "", right, &names.join(", "), if ok { Outcome::Done } else { Outcome::Refused });
        if ok { Ok(()) } else { Err("key_rights".into()) }
    }

    fn probe(&self) -> Result<(i64, Option<String>), BoxError> {
        let (https, ..) = split_url(self.text("url")).map_err(|_| "bad_url")?;
        let st = self.body["status"].as_i64().unwrap_or(200);
        let fp = Some(self.text("fingerprint").to_ascii_lowercase().replace(':', "")).filter(|f| !f.is_empty());
        if !(100..600).contains(&st) || fp.as_ref().is_some_and(|f| f.len() != 64 || !https) {
            return Err("bad_value".into());
        }
        Ok((st, fp))
    }

    fn instance_secret(&self) -> Result<String, BoxError> {
        let s = self.text("secret");
        integrations::check_secret(self.text("type"), s)?;
        Ok(s.to_owned())
    }

    /// Adresse par laquelle ce dashboard sort vers la machine (`--from`).
    /// Un socket UDP « connecté » n'envoie aucun paquet.
    async fn dash_ip(&self, to: &str) -> Result<String, BoxError> {
        if let Some(ip) = self.body["dash_ip"].as_str().filter(|s| !s.is_empty()) {
            return if agents::valid_address(ip) { Ok(ip.into()) } else { Err("bad_address".into()) };
        }
        let to: IpAddr = to.parse().map_err(|_| "bad_address")?;
        let s = tokio::net::UdpSocket::bind(if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
        s.connect((to, 9)).await?;
        Ok(s.local_addr()?.ip().to_string())
    }

    /// Liste donnée aux **prochaines** machines. Elle doit être signée comme
    /// sur un agent : clé critique, signature directe.
    async fn put_signers(&self) -> Res {
        let app = self.app;
        let env: Envelope = serde_json::from_value(self.body["envelope"].clone()).map_err(|_| "bad_envelope")?;
        let cur = app.signers()?;
        let v = app.verified(&self.who(), &env)?;
        if v.action.action != "signers.update" {
            return Err("sign_invalid".into());
        }
        app.use_nonce(&v.action.nonce, v.action.iat)?;
        let new: Signers = serde_json::from_value(v.action.params).map_err(|_| "bad_value")?;
        new.validate()?;
        for k in &new.signers {
            if crate::auth::is_login(app, &k.public_key)? {
                return Err("same_passkey".into());
            }
        }
        if new.rp_id != cur.rp_id || new.origin != cur.origin {
            return Err("bad_value".into());
        }
        let map = |k: &str| app.db.setting(k).and_then(|v| v.as_object().cloned()).unwrap_or_default();
        // Une clé retirée ou changée ne laisse ni accès ni clé chiffrée.
        let same = |k: &str| new.get(k).is_some_and(|n| cur.get(k).is_some_and(|c| c.public_key == n.public_key));
        let mut creds = map("signer_credentials");
        creds.retain(|k, _| same(k));
        for (k, x) in self.body["credentials"].as_object().into_iter().flatten() {
            if new.get(k).is_some() && x.as_str().is_some_and(|x| unb64(x).is_some()) {
                creds.insert(k.clone(), x.clone());
            }
        }
        let mut labels = map("signer_labels");
        labels.retain(|k, _| new.get(k).is_some());
        for (k, x) in self.body["labels"].as_object().into_iter().flatten() {
            let n = x.as_str().map(str::trim).filter(|n| !n.is_empty() && n.chars().count() <= 60 && !n.chars().any(char::is_control)).ok_or("bad_name")?;
            if new.get(k).is_some() {
                labels.insert(k.clone(), json!(n));
            }
        }
        let sealed = if self.by_code() { Some(crate::auth::code::reseal(app, &new, &same, &self.body["sealed"]).await?) } else { None };
        app.db.tx(|t| {
            let put =
                |k: &str, v: Value| t.execute("INSERT INTO settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v.to_string()));
            put("signers", json!(new))?;
            put("signer_credentials", json!(creds))?;
            put("signer_labels", json!(labels))?;
            if let Some(l) = sealed {
                put("sign_keys", l)?;
                t.execute("DELETE FROM settings WHERE key IN ('phrase','phrase_salt','sign_key')", [])?;
            }
            Ok(())
        })?;
        keys::used(app, &self.who(), &v.key_id, "", "signers.update", "", Outcome::Done);
        app.log(
            "signers.update",
            "",
            "admin",
            "done",
            json!({"ip": self.ip, "key": v.key_id, "keys": new.signers.iter().map(|s| s.id.clone()).collect::<Vec<_>>()}),
        )?;
        Ok(json!({}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(unescape("agent%3Aa%3Adisk%3A%2F").as_deref(), Some("agent:a:disk:/"));
        assert_eq!(unescape("%"), None);
        assert_eq!(unescape("%zz"), None);
        let mut h = HeaderMap::new();
        h.insert("cookie", HeaderValue::from_static("a=1; __Host-infra=tok; b=2"));
        assert_eq!(cookie(&h, COOKIE), Some("tok"));
        assert_eq!(cookie(&h, "infra"), None);
    }
}
