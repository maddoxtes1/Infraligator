// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Service réseau de l'agent : mTLS, une seule IP source, routes écrites à la main.
use crate::config::{Config, Mode, is_root, load_signers};
use crate::nonces::Nonces;
use crate::privileged::{self, Ctx, write_job};
use crate::system::{Clock, Sampler, clock};
use crate::unraid::Smart;
use crate::{docker, erase, exec, recipe, sshkeys, stacks, unraid};
use infra_common::audit::Audit;
use infra_common::http::{Body, BoxError, ReadError, json_response, next_chunk, query, read_body, serve};
use infra_common::hyper::body::Incoming;
use infra_common::hyper::header::HeaderValue;
use infra_common::hyper::{Method, Request, Response, StatusCode};
use infra_common::tls::{self, ReloadableCert};
use infra_common::util::{mkdir, now, write_atomic};
use infra_common::x509::{self, Key};
use infra_common::{info, tokio_rustls, warn};
use infra_proto::action::{Action, agent_dns, is_monitoring_path, valid_container, valid_nonce};
use infra_proto::envelope::Envelope;
use infra_proto::signers::Signers;
use infra_proto::verify::{Verified, verify_envelope};
use infra_proto::{AUTH_HEADER, MAX_REQUEST, PROTOCOL_VERSION, b64, hex, unb64};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::Semaphore;

pub struct Agent {
    pub cfg: RwLock<Arc<Config>>,
    config_path: PathBuf,
    etc: PathBuf,
    nonces: Nonces,
    passes: crate::folders::Passes,
    shells: crate::shell::Shells,
    browsing: Arc<Semaphore>,
    audit: Audit,
    chain: crate::chain::Chain,
    sampler: Sampler,
    smart: Smart,
    cert: Arc<ReloadableCert>,
    ca: Vec<u8>,
    not_after: Mutex<i64>,
    pending_key: Mutex<Option<Key>>,
    sig_failures: AtomicU64,
    started: i64,
    root: bool,
}

type Reply = Response<Body>;

fn err(s: StatusCode, m: &str) -> Reply {
    json_response(s, &json!({"error": m}))
}
fn ok(v: &Value) -> Reply {
    json_response(StatusCode::OK, v)
}

pub async fn run(config_path: &Path) -> Result<(), BoxError> {
    let cfg = Config::load(config_path)?;
    if cfg.mode == Mode::Unraid && crate::plugin::stopped() {
        return Ok(());
    }
    let etc = config_path.parent().ok_or("chemin de config")?.to_path_buf();
    mkdir(&cfg.state_dir, 0o700)?;
    for d in ["spool", "jobs", "pending", "tls", "shells"] {
        mkdir(&cfg.state_dir.join(d), 0o700)?;
    }
    load_signers(&etc).map_err(|e| format!("signers.json : {e}"))?;
    let ca = std::fs::read(etc.join("tls/ca.der"))?;
    // Le certificat renouvelé (état) passe avant celui de l'enrôlement.
    let load = |d: &Path| -> Option<(Vec<u8>, Vec<u8>)> {
        let (c, k) = (std::fs::read(d.join("agent.der")).ok()?, std::fs::read(d.join("agent.key")).ok()?);
        tls::check_server_cert(&ca, &c, &agent_dns(&cfg.agent_id)).ok()?;
        Some((c, k))
    };
    let (cert, key) =
        load(&cfg.state_dir.join("tls")).or_else(|| load(&etc.join("tls"))).ok_or("aucun certificat valide : relancer « infra-agent enroll --force »")?;
    let (audit, chain) = crate::chain::open(&cfg, &etc)?;
    let agent = Arc::new(Agent {
        nonces: Nonces::open(&cfg.state_dir.join("nonces"))?,
        passes: crate::folders::Passes::default(),
        shells: crate::shell::Shells::default(),
        browsing: Arc::new(Semaphore::new(4)),
        audit,
        chain,
        sampler: Sampler::default(),
        smart: Smart::default(),
        cert: ReloadableCert::new(&cert, &key)?,
        not_after: Mutex::new(x509::info(&cert).map_or(0, |i| i.not_after)),
        ca,
        pending_key: Mutex::new(None),
        sig_failures: AtomicU64::new(0),
        started: now(),
        root: is_root(),
        config_path: config_path.into(),
        etc,
        cfg: RwLock::new(Arc::new(cfg)),
    });
    let cfg = agent.config();
    let listener = infra_common::util::listen(cfg.listen).await.map_err(|e| format!("écoute sur {} : {e}", cfg.listen))?;
    let _ = agent.audit.append(json!({"action": "agent.start", "result": env!("CARGO_PKG_VERSION")}));
    // Suivi des actions lancées avant un redémarrage de l'agent.
    for e in std::fs::read_dir(cfg.state_dir.join("pending")).into_iter().flatten().flatten() {
        if let Some(v) = std::fs::read(e.path()).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
            tokio::spawn(agent.clone().follow(v));
        }
    }
    {
        let c = cfg.clone();
        tokio::spawn(async move { crate::shell::sweep(&c).await });
    }
    if cfg.mode == Mode::Unraid {
        let a = agent.clone();
        tokio::spawn(async move {
            loop {
                a.chain.save(&a.audit);
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
        let a = agent.clone();
        tokio::spawn(async move {
            loop {
                let c = a.config();
                a.smart.refresh(&c).await;
                tokio::time::sleep(Duration::from_secs(c.tunable.smart_interval_s)).await;
            }
        });
    }
    let tls_cfg = tls::mtls_server(agent.cert.clone(), &agent.ca)?;
    write_atomic(&cfg.state_dir.join("ready.json"), json!({"version": env!("CARGO_PKG_VERSION"), "at": now()}).to_string().as_bytes(), 0o600)?;
    info!("agent prêt", "listen": cfg.listen.to_string(), "agent": cfg.agent_id, "version": env!("CARGO_PKG_VERSION"));

    if cfg.mode == Mode::Unraid && is_root() && std::env::current_exe().is_ok_and(|p| p == Path::new(privileged::BINARY)) {
        // Cette version répond : elle peut prendre place sur la clé USB.
        if let Err(e) = crate::plugin::persist() {
            warn!("plugin Unraid non écrit", "error": e.to_string());
        }
    }
    let slots = Arc::new(Semaphore::new(64));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        let (tcp, peer) = tokio::select! {
            _ = term.recv() => {
                agent.chain.save(&agent.audit);
                return Ok(());
            }
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => { warn!("accept", "error": e.to_string()); tokio::time::sleep(Duration::from_millis(200)).await; continue; }
            }
        };
        if !agent.config().allowed_ips.contains(&peer.ip().to_canonical()) {
            warn!("connexion refusée : IP inconnue", "ip": peer.ip().to_string());
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let (acc, agent) = (tokio_rustls::TlsAcceptor::from(tls_cfg.clone()), agent.clone());
        tokio::spawn(async move {
            let _slot = slot;
            match tokio::time::timeout(Duration::from_secs(10), acc.accept(tcp)).await {
                Ok(Ok(t)) => {
                    let h = move |r| agent.clone().handle(r);
                    // Durée totale bornée : assez pour envoyer une grosse image.
                    let _ = tokio::time::timeout(Duration::from_secs(1800), serve(t, h, true)).await;
                }
                Ok(Err(e)) => warn!("mTLS refusé", "ip": peer.ip().to_string(), "error": e.to_string()),
                Err(_) => {}
            }
        });
    }
}

impl Agent {
    pub fn config(&self) -> Arc<Config> {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn reload(&self) {
        match Config::load(&self.config_path) {
            Ok(c) => *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(c),
            Err(e) => warn!("config non rechargée", "error": e.to_string()),
        }
    }

    async fn handle(self: Arc<Self>, req: Request<Incoming>) -> Reply {
        let path = req.uri().path().to_owned();
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        // Un Proxmox ne donne que ses propres chiffres. Tout le reste s'arrête ici,
        // signé ou non, sauf le renouvellement de son certificat.
        let calm = matches!(segs.as_slice(), ["v1", "health" | "system" | "audit"] | ["v1", "cert", "begin" | "finish"]);
        if self.config().mode == Mode::Proxmox && !calm {
            return err(StatusCode::FORBIDDEN, "hôte Proxmox : lecture seule, pour toujours");
        }
        match (req.method(), segs.as_slice()) {
            (&Method::POST, ["v1", "action"]) => match read_body(req.into_body(), MAX_REQUEST).await {
                Ok(b) => match serde_json::from_slice::<Envelope>(&b) {
                    Ok(e) => self.action(e).await,
                    Err(_) => err(StatusCode::BAD_REQUEST, "enveloppe illisible"),
                },
                Err(ReadError::TooLarge) => err(StatusCode::PAYLOAD_TOO_LARGE, "requête trop grande"),
                Err(ReadError::Broken) => err(StatusCode::BAD_REQUEST, "requête interrompue"),
            },
            (&Method::POST, ["v1", "blob"]) => self.blob(req).await,
            (&Method::POST, ["v1", "restart", name]) => self.unsigned_restart(name).await,
            (&Method::POST, ["v1", "cert", "begin"]) => self.cert_begin(),
            (&Method::POST, ["v1", "cert", "finish"]) => match read_body(req.into_body(), MAX_REQUEST).await {
                Ok(b) => self.cert_finish(&b),
                Err(_) => err(StatusCode::BAD_REQUEST, "requête illisible"),
            },
            (&Method::GET, ["v1", "shell"]) => self.shell(req).await,
            (&Method::GET, ["v1", ..]) => self.read(&req, &path, &segs).await,
            _ => err(StatusCode::NOT_FOUND, "inconnu"),
        }
    }

    /// Vérifie une enveloppe **et** consomme son nonce.
    async fn authorize(&self, env: &Envelope, signers: &Signers) -> Result<Verified, Reply> {
        let cfg = self.config();
        let refuse = |why: String| {
            self.sig_failures.fetch_add(1, Ordering::Relaxed);
            let sha = hex(&infra_proto::webauthn::sha256(env.action.as_bytes()));
            let _ = self.audit.append(json!({"action": "signature.refused", "result": why, "sha256": sha}));
            warn!("signature refusée", "why": why);
            err(StatusCode::FORBIDDEN, &format!("signature refusée : {why}"))
        };
        if !clock().await.allows_signatures(cfg.mode) {
            return Err(err(StatusCode::CONFLICT, "horloge non synchronisée : actions signées refusées"));
        }
        let v = verify_envelope(env, signers, &cfg.agent_id, now()).map_err(|e| refuse(e.to_string()))?;
        if !self.nonces.consume(&v.action.nonce) {
            return Err(refuse("Replay".into()));
        }
        Ok(v)
    }

    fn signers(&self) -> Result<Signers, Reply> {
        load_signers(&self.etc).map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "signers.json illisible"))
    }

    /// Les cases d'un docker d'Unraid, avec de quoi choisir ses dossiers.
    fn boxes(&self, v: Result<serde_json::Value, BoxError>) -> Reply {
        match v {
            Ok(mut v) => {
                v["pass"] = self.passes.give().into();
                ok(&v)
            }
            Err(e) => err(StatusCode::NOT_FOUND, &e.to_string()),
        }
    }

    /// Un partage réseau qui ne répond plus bloque la lecture : quatre à la fois, pas plus.
    async fn folders(&self, at: Option<Vec<u8>>) -> Reply {
        let Some(at) = at.and_then(|b| String::from_utf8(b).ok()) else { return err(StatusCode::BAD_REQUEST, "chemin illisible") };
        let Ok(slot) = self.browsing.clone().try_acquire_owned() else { return err(StatusCode::SERVICE_UNAVAILABLE, "Unraid cherche encore : réessaie") };
        let r = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            crate::folders::list(Path::new(crate::folders::TOP), &at)
        });
        match tokio::time::timeout(Duration::from_secs(15), r).await {
            Ok(Ok(Ok(v))) => ok(&v),
            Ok(Ok(Err(e))) => err(StatusCode::FORBIDDEN, &e),
            _ => err(StatusCode::GATEWAY_TIMEOUT, "ce dossier ne répond pas"),
        }
    }

    async fn read(&self, req: &Request<Incoming>, path: &str, segs: &[&str]) -> Reply {
        let signers = match self.signers() {
            Ok(s) => s,
            Err(r) => return r,
        };
        // Le suivi d'une action n'apprend rien de plus que ce qu'on a signé.
        let q = req.uri().query();
        let open = segs.get(1) == Some(&"jobs")
            || (segs[1..] == ["folders"] && query(q, "pass").is_some_and(|p| self.passes.good(p)))
            || (is_monitoring_path(path) && signers.policy.monitoring_without_signature);
        if !open {
            let env = req.headers().get(AUTH_HEADER).and_then(|h| unb64(h.to_str().ok()?)).and_then(|b| serde_json::from_slice::<Envelope>(&b).ok());
            let Some(env) = env else { return err(StatusCode::UNAUTHORIZED, "lecture à signer") };
            match self.authorize(&env, &signers).await {
                Ok(v) if v.action.action == "read" && Some(v.action.target.as_str()) == req.uri().path_and_query().map(|p| p.as_str()) => {}
                Ok(_) => return err(StatusCode::FORBIDDEN, "signature prévue pour autre chose"),
                Err(r) => return r,
            }
        }
        let cfg = self.config();
        let num = |k: &str, d: i64| query(q, k).and_then(|v| v.parse::<i64>().ok()).unwrap_or(d);
        let opt = |v: Option<Value>| v.map_or_else(|| err(StatusCode::NOT_FOUND, "non disponible sur cette machine"), |v| ok(&v));
        match segs[1..] {
            ["health"] => ok(&self.health(&cfg, &signers).await),
            ["system"] => ok(&self.sampler.system(&cfg).await),
            ["mounts"] => ok(&self.sampler.mounts(&cfg).await),
            ["stacks"] => ok(&stacks::report(&cfg).await),
            ["audit"] => ok(&json!({"entries": self.audit.since(u64::try_from(num("since", 0)).unwrap_or(0), 1000)})),
            ["jobs", id] => self.job(&cfg, id),
            ["stacks", name, "compose"] => recipe::stack(&cfg, name).map_or_else(|e| err(StatusCode::NOT_FOUND, &e.to_string()), |v| ok(&v)),
            ["containers", name, "compose"] if valid_container(name) => {
                recipe::container(&cfg, name).await.map_or_else(|e| err(StatusCode::NOT_FOUND, &e.to_string()), |v| ok(&v))
            }
            [kind @ ("containers" | "stacks"), name, "data"] if valid_container(name) => {
                let what = if kind == "stacks" { erase::What::Stack(name) } else { erase::What::Container(name) };
                erase::report(&cfg, what).await.map_or_else(|e| err(StatusCode::NOT_FOUND, &e.to_string()), |v| ok(&v))
            }
            ["templates"] => self.boxes(crate::tower::view(&cfg, None).await),
            ["templates", id] => self.boxes(crate::tower::saved(&cfg, id).await),
            ["folders"] if crate::tower::able(&cfg) && cfg.actions_enabled && cfg.tunable.templates_enabled => {
                self.folders(query(q, "at").and_then(unb64)).await
            }
            ["containers", name, "template"] if valid_container(name) => self.boxes(crate::tower::view(&cfg, Some(name)).await),
            ["containers", name, what] if valid_container(name) => {
                let r = match what {
                    "stats" => docker::stats(&cfg.docker_socket, name).await,
                    "logs" => docker::logs(&cfg.docker_socket, name, u32::try_from(num("tail", 200).clamp(1, 2000)).unwrap_or(200), num("since", 0).max(0))
                        .await
                        .map(|t| json!({"logs": t})),
                    _ => return err(StatusCode::NOT_FOUND, "inconnu"),
                };
                r.map_or_else(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()), |v| ok(&v))
            }
            ["unraid", what] if cfg.mode == Mode::Unraid => match what {
                "array" => opt(unraid::array(&cfg)),
                "parity" => opt(unraid::parity(&cfg)),
                "disks" => opt(unraid::disks(&cfg, &self.smart).await),
                // Parcourt les fichiers ouverts : hors du fil des requêtes.
                "shares" => {
                    let c = cfg.clone();
                    opt(tokio::task::spawn_blocking(move || unraid::shares(&c)).await.ok().flatten())
                }
                "server" => opt(unraid::server(&cfg, &self.sampler).await),
                _ => err(StatusCode::NOT_FOUND, "inconnu"),
            },
            _ => err(StatusCode::NOT_FOUND, "inconnu"),
        }
    }

    async fn health(&self, cfg: &Config, signers: &Signers) -> Value {
        let (seq, hash) = self.audit.head();
        let keys: Vec<Value> = signers
            .signers
            .iter()
            .map(|s| {
                let mut v = json!({"id": s.id, "type": s.kind, "max_level": s.max_level, "fingerprint": key_fingerprint(&s.public_key)});
                if s.allow.is_some() || s.until.is_some() || s.blocked {
                    v["rights"] = json!({"allow": s.allow, "until": s.until, "blocked": s.blocked});
                }
                v
            })
            .collect();
        json!({
            "v": PROTOCOL_VERSION, "protocols": [PROTOCOL_VERSION], "version": env!("CARGO_PKG_VERSION"), "arch": std::env::consts::ARCH,
            "agent": cfg.agent_id, "mode": cfg.mode, "time": now(), "uptime": now() - self.started,
            "clock": clock().await.name(), "clock_ok": clock().await != Clock::Unsynced,
            "actions_enabled": cfg.actions_enabled, "remote_update": privileged::remote_update(cfg.mode), "update_readonly": true, "copy_first": true, "unraid_edit": crate::tower::able(cfg),
            "audit": {"seq": seq, "hash": hash, "size": self.audit.size()}, "sig_failures": self.sig_failures.load(Ordering::Relaxed), "started": self.started,
            "cert_not_after": *self.not_after.lock().unwrap_or_else(|e| e.into_inner()),
            "signers": keys, "policy": signers.policy, "config": cfg.tunable, "terminal": cfg.terminal && cfg.mode == Mode::Unraid, "ssh_host_key": crate::enroll::host_key(), "open_stacks": stacks::open_to_terminal(cfg),
        })
    }

    fn job(&self, cfg: &Config, id: &str) -> Reply {
        if !valid_nonce(id) {
            return err(StatusCode::NOT_FOUND, "inconnu");
        }
        // Le résultat de la partie root passe avant celui du service.
        let v = [&cfg.root_dir, &cfg.state_dir]
            .iter()
            .find_map(|d| std::fs::read(d.join("jobs").join(format!("{id}.json"))).ok())
            .and_then(|b| serde_json::from_slice(&b).ok());
        v.map_or_else(|| err(StatusCode::NOT_FOUND, "inconnu"), |v: Value| ok(&v))
    }

    async fn action(self: Arc<Self>, env: Envelope) -> Reply {
        let signers = match self.signers() {
            Ok(s) => s,
            Err(r) => return r,
        };
        let v = match self.authorize(&env, &signers).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        if v.action.action == "read" {
            return err(StatusCode::BAD_REQUEST, "lecture : utiliser GET");
        }
        if !self.may(&v.action.action) {
            return err(StatusCode::FORBIDDEN, "machine en lecture seule");
        }
        if let Some(why) = stacks::no_docker(&self.config(), &v.action.action).await {
            return err(StatusCode::CONFLICT, why);
        }
        self.execute(env, v, signers).await
    }

    /// En lecture seule, une seule action passe : remplacer l'agent par une
    /// version plus récente. Il faut la signature d'une clé admise ici **et**
    /// celle du projet sur le programme.
    fn may(&self, action: &str) -> bool {
        let c = self.config();
        c.actions_enabled || (action == "agent.update" && privileged::remote_update(c.mode))
    }

    async fn execute(self: Arc<Self>, env: Envelope, v: Verified, signers: Signers) -> Reply {
        let cfg = self.config();
        let a = v.action;
        let entry = json!({"action": a.action, "target": a.target, "key": v.key_id, "delegated": v.delegated, "nonce": a.nonce, "sha256": v.sha256});
        if self.log(&entry, "accepted", None).is_err() {
            return err(StatusCode::INTERNAL_SERVER_ERROR, "audit impossible : action refusée");
        }
        if a.action == "ssh.open" {
            let r = sshkeys::authorize(&cfg, &a.params);
            let _ = self.log(&entry, if r.is_ok() { "done" } else { "failed" }, None);
            return match r {
                Ok(v) => ok(&json!({"job": a.nonce, "state": "done", "result": v})),
                Err(e) => err(StatusCode::CONFLICT, &e.to_string()),
            };
        }
        if a.action == "host.shell" {
            let r = if a.target == cfg.agent_id { self.shells.authorize_host(&cfg, &a.params, &v.key_id) } else { Err("cible".into()) };
            let _ = self.log(&entry, if r.is_ok() { "done" } else { "failed" }, None);
            return match r {
                Ok(v) => ok(&json!({"job": a.nonce, "state": "done", "result": v})),
                Err(e) => err(StatusCode::CONFLICT, &e.to_string()),
            };
        }
        if a.action.starts_with("container.") && !docker::exists(&cfg.docker_socket, &a.target).await {
            let _ = self.log(&entry, "failed", None);
            return err(StatusCode::NOT_FOUND, "conteneur inconnu");
        }
        if a.action == "container.shell" {
            let r = self.shells.authorize(&cfg, &a.target, &a.params, &v.key_id).await;
            let _ = self.log(&entry, if r.is_ok() { "done" } else { "failed" }, None);
            return match r {
                Ok(v) => ok(&json!({"job": a.nonce, "state": "done", "result": v})),
                Err(e) => err(StatusCode::CONFLICT, &e.to_string()),
            };
        }
        let job = a.nonce.clone();
        let _ = write_job(&cfg.state_dir.join("jobs"), &a, "running", now(), &Value::Null, "");
        let mark = json!({"entry": entry, "since": now()});
        let _ = write_atomic(&cfg.state_dir.join("pending").join(&job), mark.to_string().as_bytes(), 0o600);
        if matches!(a.action.as_str(), "container.restart" | "container.start" | "container.stop") {
            tokio::spawn(self.clone().container(a));
        } else if self.root && a.action != "agent.update" {
            let me = self.clone();
            tokio::spawn(async move {
                let cfg = me.config();
                privileged::run(&Ctx { cfg: &cfg, config_path: &me.config_path, etc: &me.etc }, &signers, &a).await;
            });
        } else {
            let spool = cfg.state_dir.join("spool").join(format!("{job}.json"));
            let raw = serde_json::to_vec(&env).unwrap_or_default();
            // L'unité systemd « .path » surveille ce dossier et lance la partie root.
            if let Err(e) = write_atomic(&spool, &raw, 0o600) {
                let _ = write_job(&cfg.state_dir.join("jobs"), &a, "failed", now(), &json!({"error": e.to_string()}), "");
            } else if self.root {
                // Unraid : cette partie doit survivre au remplacement du service.
                let conf = self.config_path.to_string_lossy().into_owned();
                if let Err(e) = crate::plugin::detach(privileged::BINARY, &["actions", "--config", &conf], None) {
                    let _ = std::fs::remove_file(&spool);
                    let _ = write_job(&cfg.state_dir.join("jobs"), &a, "failed", now(), &json!({"error": e.to_string()}), "");
                }
            }
        }
        tokio::spawn(self.follow(mark));
        json_response(StatusCode::ACCEPTED, &json!({"job": job, "state": "running"}))
    }

    fn log(&self, entry: &Value, result: &str, duration: Option<i64>) -> std::io::Result<()> {
        let mut e = entry.clone();
        e["result"] = json!(result);
        if let Some(d) = duration {
            e["duration_s"] = json!(d);
        }
        self.audit.append(e)
    }

    /// Attend la fin d'une action pour l'inscrire au journal.
    async fn follow(self: Arc<Self>, mark: Value) {
        let Some(id) = mark["entry"]["nonce"].as_str().filter(|n| valid_nonce(n)) else { return };
        let since = mark["since"].as_i64().unwrap_or(0);
        let result = loop {
            let cfg = self.config();
            let files = [cfg.root_dir.join("jobs"), cfg.state_dir.join("jobs")];
            let spool = cfg.state_dir.join("spool").join(format!("{id}.json"));
            if now() - since > 60 && std::fs::remove_file(&spool).is_ok() {
                // Jamais pris en charge : on le retire pour qu'il ne parte pas plus tard.
                let a = Action::new(
                    &cfg.agent_id,
                    mark["entry"]["action"].as_str().unwrap_or(""),
                    mark["entry"]["target"].as_str().unwrap_or(""),
                    Value::Null,
                    id,
                    since,
                );
                let _ = write_job(
                    &cfg.state_dir.join("jobs"),
                    &a,
                    "failed",
                    since,
                    &json!({"error": "la partie root (infra-agent-action.path) ne répond pas"}),
                    "",
                );
            }
            let state = files
                .iter()
                .find_map(|d| serde_json::from_slice::<Value>(&std::fs::read(d.join(format!("{id}.json"))).ok()?).ok())
                .and_then(|v| v["state"].as_str().map(str::to_owned));
            match state.as_deref() {
                Some("done") => break "done",
                Some("failed") => break "failed",
                _ if now() - since > 2 * 3600 => break "unknown",
                _ => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        };
        let _ = self.log(&mark["entry"], result, Some(now() - since));
        let cfg = self.config();
        let _ = std::fs::remove_file(cfg.state_dir.join("pending").join(id));
        let _ = std::fs::remove_file(cfg.state_dir.join("spool").join(format!("{id}.json")));
        if mark["entry"]["action"] == "agent.config" {
            self.reload();
        }
    }

    /// Démarrer, arrêter ou redémarrer : le mot de l'action est celui de Docker.
    async fn container(self: Arc<Self>, a: Action) {
        let start = now();
        let verb = match a.action.as_str() {
            "container.start" => "start",
            "container.stop" => "stop",
            _ => "restart",
        };
        let o = exec::run("docker", &[verb, "--", &a.target], 120).await;
        let r = if o.ok { json!({}) } else { json!({"error": o.stderr}) };
        let _ = write_job(&self.config().state_dir.join("jobs"), &a, if o.ok { "done" } else { "failed" }, start, &r, &o.text());
    }

    /// Redémarrage sans signature, seulement si `signers.json` le permet.
    async fn unsigned_restart(self: Arc<Self>, name: &str) -> Reply {
        let cfg = self.config();
        let allowed = self.signers().is_ok_and(|s| !s.policy.container_restart_requires_signature && !s.policy.min_levels.contains_key("container.restart"));
        if !allowed || !cfg.actions_enabled {
            return err(StatusCode::UNAUTHORIZED, "redémarrage à signer");
        }
        if !docker::exists(&cfg.docker_socket, name).await {
            return err(StatusCode::NOT_FOUND, "conteneur inconnu");
        }
        let a = Action::new(&cfg.agent_id, "container.restart", name, json!({}), &infra_common::util::nonce(), now());
        let entry = json!({"action": a.action, "target": a.target, "key": null, "nonce": a.nonce});
        if self.log(&entry, "accepted", None).is_err() {
            return err(StatusCode::INTERNAL_SERVER_ERROR, "audit impossible");
        }
        let job = a.nonce.clone();
        let _ = write_job(&cfg.state_dir.join("jobs"), &a, "running", now(), &Value::Null, "");
        tokio::spawn(self.clone().container(a));
        tokio::spawn(self.follow(json!({"entry": entry, "since": now()})));
        json_response(StatusCode::ACCEPTED, &json!({"job": job, "state": "running"}))
    }

    /// Fichier accompagné de son action signée. La signature est vérifiée
    /// **avant** d'écrire le moindre octet, l'empreinte après.
    async fn blob(self: Arc<Self>, req: Request<Incoming>) -> Reply {
        let env = req.headers().get(AUTH_HEADER).and_then(|h| unb64(h.to_str().ok()?)).and_then(|b| serde_json::from_slice::<Envelope>(&b).ok());
        let (Some(env), Ok(signers)) = (env, self.signers()) else { return err(StatusCode::UNAUTHORIZED, "action à signer") };
        let v = match self.authorize(&env, &signers).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        if !self.may(&v.action.action) {
            return err(StatusCode::FORBIDDEN, "machine en lecture seule");
        }
        let max: u64 = match v.action.action.as_str() {
            "agent.update" => 128 << 20,
            "image.load" => 8 << 30,
            _ => return err(StatusCode::BAD_REQUEST, "cette action n'a pas de fichier"),
        };
        let Some(sha) = v.action.params["sha256"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())).map(str::to_owned) else {
            return err(StatusCode::BAD_REQUEST, "sha256 absent");
        };
        let dst = self.config().state_dir.join("spool").join(format!("{sha}.blob"));
        if let Err(e) = receive(req.into_body(), &dst, max, &sha).await {
            let _ = std::fs::remove_file(&dst);
            return err(StatusCode::BAD_REQUEST, &e.to_string());
        }
        self.execute(env, v, signers).await
    }

    /// Le terminal d'Unraid ou d'un docker, une fois sa signature acceptée. Le ticket prouve
    /// que c'est bien la session signée.
    async fn shell(self: Arc<Self>, mut req: Request<Incoming>) -> Reply {
        let cfg = self.config();
        if !cfg.actions_enabled {
            return err(StatusCode::FORBIDDEN, "machine en lecture seule");
        }
        let ticket = req.headers().get(infra_proto::TICKET_HEADER).and_then(|h| h.to_str().ok()).unwrap_or("").to_owned();
        let o = match self.shells.open(&cfg, &ticket).await {
            Ok(o) => o,
            Err(e) => return err(StatusCode::CONFLICT, &e.to_string()),
        };
        let entry = json!({"action": if o.host { "host.shell" } else { "container.shell" }, "target": o.name, "key": o.key});
        let up = infra_common::hyper::upgrade::on(&mut req);
        let start = now();
        tokio::spawn(async move {
            // Sans réponse, le tuyau se ferme et le shell avec lui.
            let why = match tokio::time::timeout(Duration::from_secs(20), up).await {
                Ok(Ok(io)) => {
                    let _ = self.log(&entry, "open", None);
                    let (me, host) = (self.clone(), o.host);
                    let still = move || {
                        let c = me.config();
                        c.actions_enabled && (!host || c.terminal)
                    };
                    o.relay(infra_common::http::io(io), still).await
                }
                _ => {
                    o.give_up().await;
                    "failed"
                }
            };
            let _ = self.log(&entry, why, Some(now() - start));
        });
        let mut r = json_response(StatusCode::SWITCHING_PROTOCOLS, &Value::Null);
        *r.body_mut() = Body::empty();
        r.headers_mut().clear();
        for (k, v) in [("connection", "Upgrade"), ("upgrade", "infra-shell")] {
            r.headers_mut().insert(k, HeaderValue::from_static(v));
        }
        r
    }

    /// Renouvellement : la nouvelle clé est générée ici et ne sort jamais.
    fn cert_begin(&self) -> Reply {
        let k = Key::generate();
        let p = b64(k.public());
        *self.pending_key.lock().unwrap_or_else(|e| e.into_inner()) = Some(k);
        ok(&json!({"public_key": p}))
    }

    fn cert_finish(&self, body: &[u8]) -> Reply {
        let r = (|| -> Result<i64, BoxError> {
            let v: Value = serde_json::from_slice(body)?;
            let cert = v["cert"].as_str().and_then(unb64).ok_or("cert absent")?;
            let key = self.pending_key.lock().unwrap_or_else(|e| e.into_inner()).take().ok_or("aucun renouvellement en cours")?;
            let i = x509::info(&cert).ok_or("certificat illisible")?;
            if i.public != key.public() {
                return Err("clé différente".into());
            }
            let cfg = self.config();
            tls::check_server_cert(&self.ca, &cert, &agent_dns(&cfg.agent_id))?;
            let d = cfg.state_dir.join("tls");
            write_atomic(&d.join("agent.key"), &key.pkcs8, 0o600)?;
            write_atomic(&d.join("agent.der"), &cert, 0o600)?;
            self.cert.replace(&cert, &key.pkcs8)?;
            *self.not_after.lock().unwrap_or_else(|e| e.into_inner()) = i.not_after;
            Ok(i.not_after)
        })();
        match r {
            Ok(t) => {
                let _ = self.audit.append(json!({"action": "agent.cert_renew", "result": "done"}));
                ok(&json!({"cert_not_after": t}))
            }
            Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
        }
    }
}

async fn receive(mut body: Incoming, dst: &Path, max: u64, sha: &str) -> Result<(), BoxError> {
    use tokio::io::AsyncWriteExt;
    let mut f = tokio::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(dst).await?;
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    let mut total = 0;
    while let Some(c) = next_chunk(&mut body).await {
        let c = c?;
        total += c.len() as u64;
        if total > max {
            return Err("fichier trop grand".into());
        }
        h.update(&c);
        f.write_all(&c).await?;
    }
    f.flush().await?;
    if hex(h.finish().as_ref()) != sha.to_ascii_lowercase() {
        return Err("empreinte du fichier différente de celle signée".into());
    }
    Ok(())
}

/// Empreinte courte et lisible d'une clé autorisée, à comparer à l'œil.
pub fn key_fingerprint(public_key: &str) -> String {
    let h = hex(&infra_proto::webauthn::sha256(public_key.as_bytes()));
    h.as_bytes()[..32].chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(":")
}
