// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! infra-dash : un seul binaire, une base SQLite, aucune télémétrie.
#![forbid(unsafe_code)]

mod agents;
mod alerts;
mod api;
mod app;
mod apps;
mod auth;
mod backup;
mod db;
mod icons;
mod integrations;
mod keys;
mod notify;
mod pki;
mod qr;
mod registry;
mod releases;
mod secrets;
mod site;
mod templates;
#[cfg(feature = "ssh-terminal")]
mod terminal;
mod truenas;
mod vpn;

use app::{App, Settings, Shared};
use infra_common::http::{BoxError, Call, Trust, serve};
use infra_common::util::{mkdir, now, token};
use infra_common::{info, tls, tokio_rustls, warn, x509};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const HELP: &str = "infra-dash — dashboard d'infra

  run                    démarre le dashboard (défaut)
  backup                 écrit une sauvegarde chiffrée maintenant
  restore FICHIER        restaure dans un dossier de données vide (clé lue sur l'entrée standard)
  admin reset-login      passkey ou codes à 6 chiffres perdus : affiche un code valable 15 minutes
  admin reset-password   mot de passe oublié : affiche un code valable 15 minutes
  audit verify           vérifie la chaîne du journal d'audit
  admin setup-code       affiche le code d'installation, tant qu'aucun compte n'existe
  site-cert [NOM]        certificat du site par un nom, créé ou renouvelé (root, lancé par systemd)
  device [APPAREIL]      ajoute un appareil (windows, android, ios, mac, linux) : dit quoi faire, et où
  vpn                    installe un VPN vers ce dashboard, ajoute ou retire un appareil (root, pose ses questions)
  vpn setup ADRESSE | add NOM | list | remove NOM | off    la même chose, sans menu
  self-update            installe le paquet signé déposé par le dashboard (root, lancé par systemd)
  version

Réglages (variables d'environnement) : INFRA_DASH_LISTEN, INFRA_DASH_DATA,
INFRA_DASH_UI, INFRA_DASH_TRUSTED_PROXIES, INFRA_DASH_TLS_CERT/_TLS_KEY,
INFRA_DASH_MASTER_KEY_FILE, INFRA_DASH_BACKUP_DIR, INFRA_DASH_BACKUP_COPY,
INFRA_DASH_ORIGIN, INFRA_DASH_ROOT_CERT, INFRA_DASH_RELEASES
";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match go(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

fn open(cfg: Settings) -> Result<Shared, BoxError> {
    mkdir(&cfg.data, 0o700)?;
    let secrets = secrets::Secrets::open(&cfg.data.join("secrets"), cfg.master_key.as_deref())?;
    Ok(Arc::new(App {
        db: db::Db::open(&cfg.data.join("db.sqlite"))?,
        pki: pki::Pki::open(&secrets)?,
        audit: infra_common::audit::Audit::open(&cfg.data.join("audit"))?,
        secrets,
        live: Default::default(),
        events: tokio::sync::broadcast::channel(64).0,
        auth: Default::default(),
        started: now(),
        enroll: Default::default(),
        acc: Default::default(),
        nonces: Default::default(),
        watch: Default::default(),
        moves: Default::default(),
        #[cfg(feature = "ssh-terminal")]
        terminals: Default::default(),
        cfg,
    }))
}

/// Les réglages écrits par install.sh.
const ENV_FILE: &str = "/etc/infra-dash.env";

/// Installé par install.sh, et lancé à la main en root : recommence avec le compte
/// et les réglages du service. Root n'ouvre jamais un fichier du dashboard, et
/// `setsid` détache ce compte du terminal : il ne peut rien y taper pour root.
fn as_service(args: &[String]) -> Result<bool, BoxError> {
    use std::os::unix::fs::MetadataExt;
    if std::env::var_os("INFRA_DASH_DATA").is_some() || std::fs::metadata("/proc/self")?.uid() != 0 {
        return Ok(false);
    }
    let Ok(env) = std::fs::read_to_string(ENV_FILE) else { return Ok(false) };
    let vars = env.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| k.starts_with("INFRA_DASH_"));
    let s = std::process::Command::new("setsid")
        .args(["-w", "runuser", "-u", "infra-dash", "--"])
        .arg(std::env::current_exe()?)
        .args(args)
        .envs(vars)
        .current_dir("/")
        .status()
        .map_err(|e| format!("setsid : {e}"))?;
    if s.success() { Ok(true) } else { std::process::exit(s.code().unwrap_or(1)) }
}

/// « infra-dash device » : demande l'appareil, puis dit quoi faire et où.
fn device(said: &str) -> Result<(), BoxError> {
    use std::io::{IsTerminal, Write};
    let none = "ce dashboard n'a pas été installé avec un nom, ou il faut être root";
    let root = site::root(&std::path::Path::new(site::SITE).join("root.crt")).map_err(|_| none)?;
    let at = site::place(&std::fs::read_to_string(ENV_FILE)?).ok_or(none)?;
    let asked = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let mut on = site::kind(said);
    if on.is_none() && !asked {
        if !said.is_empty() {
            return Err("appareil inconnu : windows, android, ios, mac ou linux".into());
        }
        println!("{}", site::show(&root));
        return Ok(());
    }
    while on.is_none() {
        print!("{}", site::menu());
        std::io::stdout().flush()?;
        let mut l = String::new();
        if std::io::stdin().read_line(&mut l)? == 0 {
            return Ok(());
        }
        on = site::kind(&l);
        if on.is_none() {
            println!("\nJe n'ai pas compris. Écris un numéro de 1 à 5, ou par exemple « windows ».\n");
        }
    }
    let on = on.unwrap_or_default();
    // Sortie redirigée : la ligne seule, pour un script.
    match site::command(&root, &at, on).filter(|_| !std::io::stdout().is_terminal()) {
        Some(c) => println!("{c}"),
        None => println!("{}", site::guide(&root, &at, on)),
    }
    Ok(())
}

async fn go(args: &[String]) -> Result<(), BoxError> {
    let a = |i: usize| args.get(i).map_or("", String::as_str);
    if matches!((a(0), a(1)), ("backup", _) | ("admin", "reset-login" | "reset-password" | "setup-code") | ("audit", "verify")) && as_service(args)? {
        return Ok(());
    }
    match (a(0), a(1)) {
        ("" | "run", _) => run(open(Settings::from_env()?)?).await,
        ("backup", _) => {
            println!("{}", backup::full(&open(Settings::from_env()?)?).await?.display());
            Ok(())
        }
        ("restore", f) if !f.is_empty() => {
            eprintln!("Clé de récupération :");
            let mut k = String::new();
            std::io::stdin().read_line(&mut k)?;
            let cfg = Settings::from_env()?;
            backup::restore(f.as_ref(), &k, &cfg.data)?;
            println!("Restauré dans {}.", cfg.data.display());
            Ok(())
        }
        ("admin", what @ ("reset-login" | "reset-password")) => {
            let cfg = Settings::from_env()?;
            let d = db::Db::open(&cfg.data.join("db.sqlite"))?;
            if d.setting("origin").is_none() {
                return Err("dashboard pas encore installé".into());
            }
            let c = token();
            let what = what.trim_start_matches("reset-");
            d.set("reset", &json!({"hash": auth::hash(&c), "exp": now() + 900, "what": what}))?;
            let link = if what == "password" { "« Mot de passe oublié »" } else { "« Passkey perdue » ou « Codes perdus »" };
            println!("Code (15 minutes) : {c}\nRecharge le dashboard, puis clique {link}.");
            Ok(())
        }
        ("admin", "setup-code") => {
            let c = std::fs::read_to_string(Settings::from_env()?.data.join(auth::SETUP_CODE));
            println!("{}", c.map_err(|_| "aucun code : le compte existe déjà, ou le dashboard n'est pas démarré")?);
            Ok(())
        }
        // Pour install.sh, sur une copie de la base.
        ("admin", "has-account") => {
            let d = db::Db::open(&Settings::from_env()?.data.join("db.sqlite"))?;
            println!("{}", if d.setting("origin").is_some() { "oui" } else { "non" });
            Ok(())
        }
        ("audit", "verify") => match infra_common::audit::Audit::verify(&Settings::from_env()?.data.join("audit")) {
            Ok(n) => {
                println!("Chaîne intacte ({n} entrées).");
                Ok(())
            }
            Err(n) => Err(format!("chaîne rompue à l'entrée {n}").into()),
        },
        // Pour install.sh, avant d'écrire quoi que ce soit.
        ("site-name", name) => {
            if site::valid(name) {
                Ok(())
            } else {
                Err(site::BAD_NAME.into())
            }
        }
        ("site-cert", name) => {
            let (n, new) = site::issue(name, site::VAULT.as_ref(), site::SITE.as_ref())?;
            println!("{}", if new { format!("Certificat créé pour {n}.") } else { format!("Le certificat de {n} est encore bon.") });
            if new {
                let _ = std::process::Command::new("systemctl").args(["try-restart", "infra-dash"]).stderr(std::process::Stdio::null()).status();
            }
            Ok(())
        }
        ("device", _) => device(&args[1..].join(" ")),
        ("vpn", what) => vpn::run(what, &args.get(2..).unwrap_or_default().join(" ")),
        ("self-update", _) => {
            println!("Version {} installée.", releases::self_update(std::path::Path::new("/var/lib/infra-dash"))?);
            Ok(())
        }
        // Le numéro interne pour les programmes, le nom pour les humains.
        ("version", "name") => {
            println!("{}", infra_proto::version::name::<&str>(env!("CARGO_PKG_VERSION"), None));
            Ok(())
        }
        ("version", _) => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            print!("{HELP}");
            Ok(())
        }
    }
}

/// Une base vide (premier démarrage, ou perdue) ne prouve rien : on ne touche à rien.
fn sweep(app: &App) -> Result<usize, BoxError> {
    if app.db.one("SELECT 1 AS x FROM users", [])?.is_none() {
        return Ok(0);
    }
    let l = app.db.all("SELECT secret_ref FROM channels UNION SELECT secret_ref FROM integration_instances", [])?;
    app.secrets.sweep(&l.iter().filter_map(|r| r["secret_ref"].as_str().map(Into::into)).collect::<Vec<_>>())
}

async fn run(app: Shared) -> Result<(), BoxError> {
    if app.db.one("SELECT 1 AS x FROM users", [])?.is_none() {
        app.auth.arm("PREMIER DÉMARRAGE : code d'installation à saisir dans le navigateur", &app.cfg.data.join(auth::SETUP_CODE));
    } else {
        let _ = std::fs::remove_file(app.cfg.data.join(auth::SETUP_CODE));
    }
    let ui: &'static api::Ui = Box::leak(Box::new(api::Ui::load(&app.cfg.ui)));
    let tls_cfg = match &app.cfg.tls {
        Some((c, k)) => Some(tls::plain_server(&std::fs::read(c)?, &std::fs::read(k)?)?),
        None if app.cfg.own_cert => {
            let (cert, key) = pki::own_cert(&app.secrets, app.cfg.listen.ip())?;
            let print = site::colons(&x509::fingerprint(&cert));
            info!("certificat créé par le dashboard : compare son empreinte avec celle montrée par le navigateur", "sha256": print);
            // Lu par install.sh, même sans journal.
            infra_common::util::write_atomic(&app.cfg.data.join("cert-sha256"), print.as_bytes(), 0o600)?;
            Some(tls::own_server(&cert, &key)?)
        }
        None => None,
    };
    let l = infra_common::util::listen(app.cfg.listen).await?;
    // Port obtenu : aucun autre dashboard n'est en train d'écrire un secret.
    match sweep(&app) {
        Ok(0) => {}
        Ok(n) => info!("secrets orphelins effacés", "count": n),
        Err(e) => warn!("secrets orphelins", "error": e.to_string()),
    }
    info!("dashboard prêt", "listen": app.cfg.listen.to_string(), "tls": tls_cfg.is_some(), "version": env!("CARGO_PKG_VERSION"));
    // Lu par `install.sh --update` : sans ce fichier, l'ancienne version revient.
    infra_common::util::write_atomic(&app.cfg.data.join("ready"), env!("CARGO_PKG_VERSION").as_bytes(), 0o600)?;
    tokio::spawn(schedule(app.clone()));
    let slots = Arc::new(Semaphore::new(256));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        let (tcp, peer) = tokio::select! {
            _ = term.recv() => return Ok(()),
            _ = tokio::signal::ctrl_c() => return Ok(()),
            r = l.accept() => match r {
                Ok(x) => x,
                Err(e) => { warn!("accept", "error": e.to_string()); tokio::time::sleep(Duration::from_millis(200)).await; continue; }
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let (app, tls_cfg, ip) = (app.clone(), tls_cfg.clone(), peer.ip().to_canonical());
        tokio::spawn(async move {
            let _slot = slot;
            let _ = tcp.set_nodelay(true);
            let h = move |r| {
                let app = app.clone();
                async move { api::handle(app, ui, ip, r).await }
            };
            match tls_cfg {
                None => drop(serve(tcp, h, true).await),
                Some(c) => {
                    if let Ok(Ok(t)) = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsAcceptor::from(c).accept(tcp)).await {
                        let _ = serve(t, h, true).await;
                    }
                }
            }
        });
    }
}

/// Secondes entre deux relevés, par sorte de source. Bornées : assez souvent
/// pour les alertes, assez peu pour ne charger personne.
pub const INTERVALS: &[(&str, i64)] = &[("agent", 30), ("unraid", 30), ("proxmox", 30), ("opnsense", 60), ("truenas", 60), ("probe", 60)];

pub fn intervals(app: &App) -> Value {
    let v = app.db.setting("intervals").unwrap_or_default();
    INTERVALS.iter().map(|(k, d)| ((*k).to_owned(), json!(v[k].as_i64().unwrap_or(*d).clamp(15, 600)))).collect::<serde_json::Map<_, _>>().into()
}

/// Lance chaque source à son rythme. Une source lente ou morte n'en bloque
/// aucune autre : une seule collecte à la fois **par source**.
async fn schedule(app: Shared) {
    let mut busy: HashMap<String, (tokio::task::JoinHandle<()>, i64)> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut minute, mut slow, mut mail) = (0, 0, None::<tokio::task::JoinHandle<()>>);
    loop {
        tick.tick().await;
        let n = now();
        let mut due = |key: String, every: i64, start: &dyn Fn() -> tokio::task::JoinHandle<()>| {
            if busy.get(&key).is_none_or(|(h, at)| h.is_finished() && n - at >= every) {
                busy.insert(key, (start(), n));
            }
        };
        let every = intervals(&app);
        // Pendant un démarrage ou un arrêt, on regarde plus souvent.
        let hot = app.moves.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|(k, m)| (k.starts_with("agent:") || k.starts_with("vm:")) && n - m.at < 180);
        let every = |k: &str| {
            every[k].as_i64().unwrap_or(60).min(if !hot || k == "probe" {
                600
            } else if k == "opnsense" || k == "truenas" {
                10
            } else {
                4
            })
        };
        for m in app.db.all("SELECT * FROM machines WHERE state='active'", []).unwrap_or_default() {
            due(format!("agent:{}", m["id"].as_str().unwrap_or("")), every(if m["mode"] == "unraid" { "unraid" } else { "agent" }), &|| {
                tokio::spawn(agents::collect(app.clone(), m.clone()))
            });
        }
        for i in app.db.all("SELECT * FROM integration_instances WHERE active=1", []).unwrap_or_default() {
            due(format!("inst:{}", i["id"]), every(i["type"].as_str().unwrap_or("")), &|| tokio::spawn(integrations::collect(app.clone(), i.clone())));
        }
        for p in app.db.all("SELECT * FROM probes WHERE active=1", []).unwrap_or_default() {
            due(format!("probe:{}", p["id"]), every("probe"), &|| tokio::spawn(probe(app.clone(), p.clone())));
        }
        if n % 5 == 0 {
            let _ = alerts::tick(&app).map_err(|e| warn!("alertes", "error": e.to_string()));
            if mail.as_ref().is_none_or(tokio::task::JoinHandle::is_finished) {
                let a = app.clone();
                mail = Some(tokio::spawn(async move { drop(alerts::deliver(&a).await) }));
            }
        }
        if n / 60 != minute {
            minute = n / 60;
            let a = app.clone();
            tokio::task::spawn_blocking(move || {
                let _ = flush_metrics(&a, n).map_err(|e| warn!("mesures", "error": e.to_string()));
                let _ = alerts::daily(&a);
            });
        }
        if n - slow >= 3600 {
            slow = n;
            tokio::spawn(hourly(app.clone()));
        }
    }
}

async fn probe(app: Shared, p: Value) {
    let trust = p["fingerprint"].as_str().map_or(Trust::Public, |f| Trust::Pinned(f.into()));
    let t = std::time::Instant::now();
    let want = p["status"].as_i64().unwrap_or(200);
    let r = async {
        let r = Call::get(p["url"].as_str().unwrap_or("")).timeout(10).send(&trust).await?;
        if i64::from(r.status.as_u16()) != want {
            return Err::<_, BoxError>(format!("HTTP {} (attendu : {want})", r.status.as_u16()).into());
        }
        let ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
        app.metric(format!("probe:{}:ms", p["id"]), ms as f64);
        Ok(json!({"ms": ms}).as_object().cloned().unwrap_or_default())
    }
    .await;
    app.update(&format!("probe:{}", p["id"]), r);
}

/// 1 min pendant 48 h, 15 min pendant 30 jours, 1 h pendant 1 an. Le détail
/// (chaque cœur, réseau et disque de chaque docker) s'arrête à 30 jours : il y a
/// des dizaines de courbes par machine.
fn flush_metrics(app: &App, n: i64) -> rusqlite::Result<()> {
    let acc = std::mem::take(&mut *app.acc.lock().unwrap_or_else(|e| e.into_inner()));
    let detail = db::DETAIL;
    app.db.tx(|t| {
        for (s, (sum, c)) in &acc {
            t.execute("INSERT OR REPLACE INTO metrics VALUES(?1,60,?2,?3)", (s, n / 60 * 60, sum / f64::from(*c)))?;
        }
        if n / 60 % 15 == 0 {
            for (from, to, keep) in [(60, 900, 48 * 3600), (900, 3600, 30 * 86400)] {
                let end = n / to * to;
                t.execute(&format!("INSERT OR REPLACE INTO metrics SELECT series, ?2, ts/?2*?2, avg(value) FROM metrics WHERE res=?1 AND ts>=?3 AND ts<?4 AND (?2<3600 OR NOT ({detail})) GROUP BY series, ts/?2"), (from, to, end - 2 * to, end))?;
                t.execute("DELETE FROM metrics WHERE res=?1 AND ts<?2", (from, n - keep))?;
            }
            t.execute("DELETE FROM metrics WHERE res=3600 AND ts<?1", [n - 366 * 86400])?;
            t.execute("DELETE FROM alerts WHERE resolved<?1", [n - 366 * 86400])?;
            t.execute("DELETE FROM key_uses WHERE at<?1", [n - 366 * 86400])?;
        }
        Ok(())
    })
}

async fn hourly(app: Shared) {
    if app.auth.needs_setup() {
        return;
    }
    match app.pki.renew_client_if_needed(&app.secrets) {
        Ok(true) => info!("certificat client renouvelé"),
        Ok(false) => {}
        Err(e) => warn!("certificat client non renouvelé", "error": e.to_string()),
    }
    for m in app.db.all("SELECT * FROM machines WHERE state='active'", []).unwrap_or_default() {
        if m["cert_not_after"].as_i64().is_some_and(|t| t - now() < pki::RENEW_BEFORE)
            && let Err(e) = agents::renew(&app, &m).await
        {
            warn!("certificat d'agent non renouvelé", "agent": m["id"], "error": e.to_string());
        }
    }
    let day = |k: &str, h: i64| app.db.setting(k).and_then(|v| v.as_i64()).is_none_or(|t| now() - t >= h * 3600);
    if day("images_checked", 23) {
        // Laisse les agents répondre une première fois après un démarrage.
        tokio::time::sleep(Duration::from_secs(90)).await;
        registry::check_all(app.clone(), false).await;
    }
    let seen = app.db.setting("releases_checked").and_then(|v| v["at"].as_i64());
    if releases::auto(&app) && seen.is_none_or(|t| now() - t >= 23 * 3600) {
        let _ = releases::check(&app).await.map_err(|e| warn!("versions", "error": e.to_string()));
    }
    if day("backup_last", 23) {
        let _ = app.db.set("backup_last", &json!(now()));
        if let Err(e) = backup::full(&app).await {
            let t = app.tr("Sauvegarde du dashboard en échec", "Dashboard backup failed");
            alerts::event(&app, "dashboard", alerts::HIGH, &t, &e.to_string(), "/settings");
        }
    }
}
