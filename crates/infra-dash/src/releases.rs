// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Versions d'Infraligator : ce qui est publié, ce qui tourne, et les fichiers à
//! envoyer. Rien n'est cru sans la signature du projet, et rien ne s'installe
//! tout seul : un agent demande une signature de l'utilisateur en plus.
use crate::app::{App, Shared};
use infra_common::http::{BoxError, get_public};
use infra_common::release::{self, LIST, List, MAX, newer, plain, version};
use infra_common::util::{mkdir, now, write_atomic};
use infra_common::{minisign, warn};
use infra_proto::hex;
use infra_proto::webauthn::sha256;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

const HERE: &str = env!("CARGO_PKG_VERSION");
/// Dossier de la partie root qui met le dashboard à jour (`deploy/install.sh`).
const HELPER: &str = "/var/lib/infra-dash-update";
const HELPER_UNIT: &str = "/etc/systemd/system/infra-dash-update.path";
const PACKAGE: &str = "package.tar.gz";

/// D'où viennent les versions : l'adresse du projet, ou un dossier (serveur sans
/// Internet, version pas encore publiée).
enum Source {
    Url(String),
    Dir(PathBuf),
}

fn source(app: &App) -> Option<Source> {
    let s = app.cfg.releases.as_deref().or(release::URL).filter(|s| !s.is_empty())?;
    Some(if s.starts_with('/') { Source::Dir(s.into()) } else { Source::Url(s.trim_end_matches('/').to_owned()) })
}

impl Source {
    /// `v` vide : la version la plus récente.
    async fn read(&self, v: &str, name: &str, max: usize) -> Result<Vec<u8>, BoxError> {
        if !plain(name) {
            return Err("bad_value".into());
        }
        match self {
            Self::Dir(d) => {
                let p = d.join(name);
                let n = std::fs::metadata(&p).map_err(|_| "release_unreachable")?.len();
                if n > max as u64 {
                    return Err("too_large".into());
                }
                Ok(std::fs::read(p).map_err(|_| "release_unreachable")?)
            }
            Self::Url(u) => {
                let at = if v.is_empty() { format!("{u}/latest/download/{name}") } else { format!("{u}/download/v{v}/{name}") };
                let r = tokio::time::timeout(Duration::from_secs(300), get_public(&at, max)).await.map_err(|_| "délai dépassé")?;
                r.map(|r| r.body).map_err(|e| {
                    // Pas encore de version publiée, ou dépôt privé.
                    if e.to_string() == "HTTP 404" { "no_release".into() } else { e }
                })
            }
        }
    }
}

fn dir(app: &App) -> PathBuf {
    app.cfg.data.join("releases")
}

/// La dernière liste vérifiée. La signature est revue à chaque lecture.
fn list(app: &App) -> Option<List> {
    let d = dir(app);
    let sig = std::fs::read_to_string(d.join("versions.minisig")).ok()?;
    List::open(release::KEY, &std::fs::read(d.join(LIST)).ok()?, &sig).ok()
}

/// Demande la liste signée. Rien n'est envoyé, à part la demande elle-même.
pub async fn check(app: &App) -> Result<(), BoxError> {
    let r = refresh(app).await;
    let e = r.as_ref().err().map(ToString::to_string);
    app.db.set("releases_checked", &json!({"at": now(), "error": e}))?;
    let _ = app.events.send("config");
    r
}

async fn refresh(app: &App) -> Result<(), BoxError> {
    let s = source(app).ok_or("no_release")?;
    let data = s.read("", LIST, 1 << 20).await?;
    let sig = String::from_utf8(s.read("", &format!("{LIST}.minisig"), 4096).await?)?;
    let new = List::open(release::KEY, &data, &sig)?;
    let old = list(app);
    if let Some(o) = &old
        && newer(o.latest(), new.latest())
    {
        // Quelqu'un ressert une vieille liste, pourtant bien signée.
        return Err("older_release_list".into());
    }
    let d = dir(app);
    mkdir(&d, 0o700)?;
    write_atomic(&d.join(LIST), &data, 0o600)?;
    write_atomic(&d.join("versions.minisig"), sig.as_bytes(), 0o600)?;
    if newer(new.latest(), HERE) && old.is_none_or(|o| newer(new.latest(), o.latest())) {
        let v = new.latest();
        let t = app.tr(format!("Infraligator {v} est disponible"), format!("Infraligator {v} is available"));
        crate::alerts::event(app, "dashboard", crate::alerts::INFO, &t, "", "/versions");
    }
    Ok(())
}

pub struct Agent {
    pub arch: &'static str,
    pub version: String,
    pub sha: String,
    pub minisig: String,
    /// `None` : à prendre dans la version publiée.
    path: Option<PathBuf>,
}

const ARCHS: [(&str, &str); 2] = [("x86_64", "infra-agent"), ("aarch64", "infra-agent-aarch64")];

/// Version annoncée par une signature valable, pour ce type de processeur.
fn signed(data: &[u8], sig: &str, arch: &str) -> Option<String> {
    let c = minisign::verify(release::KEY?, data, sig)?;
    let mut f = c.split(' ');
    let v = (f.next()? == "infra-agent").then(|| f.next()).flatten()?;
    (f.next()? == arch && f.next().is_none() && version(v).is_some()).then(|| v.to_owned())
}

/// Agent livré à côté du dashboard : il marche sans Internet.
struct Near {
    arch: &'static str,
    path: PathBuf,
    sha: String,
    /// Version et signature, si le `.minisig` est livré avec.
    signed: Option<(String, String)>,
}

/// Le paquet ne change pas pendant que le programme tourne.
fn bundled(app: &App) -> &'static [Near] {
    static L: OnceLock<Vec<Near>> = OnceLock::new();
    L.get_or_init(|| {
        let one = |(arch, file): (&'static str, &str)| {
            let path = app.cfg.ui.with_file_name(file);
            let data = std::fs::read(&path).ok()?;
            let sig = std::fs::read_to_string(app.cfg.ui.with_file_name(format!("{file}.minisig"))).ok();
            let signed = sig.and_then(|s| Some((signed(&data, &s, arch)?, s)));
            Some(Near { arch, path, sha: hex(&sha256(&data)), signed })
        };
        ARCHS.into_iter().filter_map(one).collect()
    })
}

/// L'agent le plus récent pour chaque type de processeur, livré ou publié.
fn agents(app: &App, l: Option<&List>) -> Vec<Agent> {
    let one = |(arch, _): &(&'static str, &str)| {
        let near = bundled(app).iter().find(|a| a.arch == *arch);
        // Le dashboard d'abord : il ne connaît pas encore un agent plus récent que lui.
        let far = l.filter(|l| !newer(l.latest(), HERE)).and_then(|l| Some((l.latest(), l.files.get(&format!("infra-agent-{arch}"))?))).map(|(v, f)| Agent {
            arch,
            version: v.into(),
            sha: f.sha256.clone(),
            minisig: f.minisig.clone(),
            // Le même fichier est déjà là : rien à télécharger.
            path: near.filter(|n| n.sha == f.sha256).map(|n| n.path.clone()),
        });
        let here = near.and_then(|n| {
            let (version, minisig) = n.signed.clone()?;
            Some(Agent { arch, version, sha: n.sha.clone(), minisig, path: Some(n.path.clone()) })
        });
        match (here, far) {
            (Some(h), Some(f)) if newer(&f.version, &h.version) => Some(f),
            (None, f) => f,
            (h, _) => h,
        }
    };
    ARCHS.iter().filter_map(one).collect()
}

/// Le programme signé qui a cette empreinte.
pub async fn agent_file(app: &App, sha: &str) -> Result<Vec<u8>, BoxError> {
    let l = list(app);
    let a = agents(app, l.as_ref()).into_iter().find(|a| a.sha == sha).ok_or("not_found")?;
    let data = match &a.path {
        Some(p) => std::fs::read(p)?,
        None => stored(app, l.as_ref().ok_or("not_found")?, &format!("infra-agent-{}", a.arch)).await?,
    };
    if hex(&sha256(&data)) != sha {
        return Err("bad_release_signature".into());
    }
    Ok(data)
}

/// Fichier de la version la plus récente, gardé ici pour ne le télécharger
/// qu'une fois, et contrôlé à chaque usage.
async fn stored(app: &App, l: &List, name: &str) -> Result<Vec<u8>, BoxError> {
    let f = l.files.get(name).ok_or("not_found")?;
    let good = |d: &[u8]| d.len() as u64 == f.size && hex(&sha256(d)) == f.sha256;
    let keep = dir(app).join("files");
    let at = keep.join(&f.sha256);
    if let Ok(d) = std::fs::read(&at)
        && good(&d)
    {
        return Ok(d);
    }
    let d = source(app).ok_or("no_release")?.read(l.latest(), name, MAX).await?;
    if !good(&d) {
        return Err("bad_release_signature".into());
    }
    // Les fichiers des versions d'avant ne servent plus.
    let wanted: Vec<&str> = l.files.values().map(|f| f.sha256.as_str()).collect();
    for e in std::fs::read_dir(&keep).into_iter().flatten().flatten() {
        if !e.file_name().to_str().is_some_and(|n| wanted.contains(&n)) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    mkdir(&dir(app), 0o700)?;
    mkdir(&keep, 0o700)?;
    write_atomic(&at, &d, 0o600)?;
    Ok(d)
}

fn package() -> String {
    format!("infra-dash-{}.tar.gz", std::env::consts::ARCH)
}

pub fn report(app: &App) -> Value {
    let l = list(app);
    let latest = l.as_ref().map(List::latest).filter(|v| newer(v, HERE)).unwrap_or(HERE);
    let last = app.db.setting("releases_checked").unwrap_or_default();
    json!({
        "source": match source(app) { Some(Source::Url(_)) => json!("url"), Some(Source::Dir(_)) => json!("dir"), None => Value::Null },
        "key": release::KEY.is_some(),
        "auto": auto(app),
        "checked": last["at"], "error": last["error"],
        "latest": latest,
        "releases": l.as_ref().map(|l| l.releases.iter().map(|r| json!({"version": r.version, "date": r.date, "fr": r.fr, "en": r.en})).collect::<Vec<_>>()).unwrap_or_default(),
        "dashboard": {
            "version": HERE,
            // Avec Docker, c'est l'image qu'il faut changer.
            "can": Path::new(HELPER_UNIT).exists() && l.as_ref().is_some_and(|l| l.files.contains_key(&package())),
            "docker": Path::new("/.dockerenv").exists() || std::process::id() == 1,
            "last": std::fs::read(Path::new(HELPER).join("result.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()),
        },
        "agents": agents(app, l.as_ref()).into_iter().map(|a| (a.arch.to_owned(), json!({"version": a.version, "sha256": a.sha, "minisig": a.minisig}))).collect::<serde_json::Map<_, _>>(),
    })
}

pub fn auto(app: &App) -> bool {
    app.db.setting("releases_auto").and_then(|v| v.as_bool()).unwrap_or(true) && source(app).is_some()
}

/// Dépose le paquet pour la partie root, qui revérifie la signature elle-même :
/// un dashboard piraté ne peut installer qu'une vraie version, plus récente.
pub async fn update_dashboard(app: &Shared) -> Result<(), BoxError> {
    let l = list(app).filter(|l| newer(l.latest(), HERE)).ok_or("not_found")?;
    let name = package();
    if !Path::new(HELPER_UNIT).exists() {
        return Err("no_update_helper".into());
    }
    let sig = l.files.get(&name).ok_or("not_found")?.minisig.clone();
    let d = stored(app, &l, &name).await?;
    release::program(release::KEY, "infra-dash", HERE, &d, &sig)?;
    let to = app.cfg.data.join("update");
    mkdir(&to, 0o700)?;
    write_atomic(&to.join(PACKAGE), &d, 0o600)?;
    write_atomic(&to.join(format!("{PACKAGE}.minisig")), sig.as_bytes(), 0o600)?;
    // Ce fichier réveille la partie root.
    write_atomic(&to.join("go"), l.latest().as_bytes(), 0o600)?;
    Ok(())
}

/// `infra-dash self-update` : lancé en root par systemd. Lit un dossier que le
/// dashboard contrôle, donc ne croit que la signature.
pub fn self_update(data: &Path) -> Result<String, BoxError> {
    let base = Path::new(HELPER);
    let r = install(data, base);
    let v = match &r {
        Ok(v) => json!({"ok": true, "version": v, "at": now()}),
        Err(e) => json!({"ok": false, "error": e.to_string(), "at": now()}),
    };
    write_atomic(&base.join("result.json"), v.to_string().as_bytes(), 0o644)?;
    r
}

fn install(data: &Path, base: &Path) -> Result<String, BoxError> {
    let read = |n: &str, max: u64| -> Result<Vec<u8>, BoxError> {
        use std::io::Read;
        let p = data.join("update").join(n);
        if !std::fs::symlink_metadata(&p)?.is_file() {
            return Err("paquet illisible".into());
        }
        let mut b = Vec::new();
        std::fs::File::open(p)?.take(max).read_to_end(&mut b)?;
        Ok(b)
    };
    let pack = read(PACKAGE, MAX as u64)?;
    let sig = String::from_utf8(read(&format!("{PACKAGE}.minisig"), 4096)?).map_err(|_| "signature illisible")?;
    let v = release::program(release::KEY, "infra-dash", HERE, &pack, &sig)?;
    let new = base.join("new");
    let _ = std::fs::remove_dir_all(&new);
    mkdir(&new, 0o700)?;
    // À partir d'ici, tout vient de la copie vérifiée.
    write_atomic(&new.join(PACKAGE), &pack, 0o600)?;
    let run = |c: &mut std::process::Command| -> Result<(), BoxError> {
        let o = c.current_dir(&new).output()?;
        if o.status.success() {
            return Ok(());
        }
        let t = String::from_utf8_lossy(&o.stderr).trim().chars().take(500).collect::<String>();
        warn!("mise à jour du dashboard", "error": t);
        Err(if t.is_empty() { "échec sans message".into() } else { t.into() })
    };
    run(std::process::Command::new("tar").args(["--no-same-owner", "-xzf", PACKAGE]))?;
    let done = run(std::process::Command::new("sh").args(["install.sh", "--update", &v]));
    let _ = std::fs::remove_dir_all(&new);
    done.map(|()| v)
}

/// L'adresse du plugin Unraid de cette version, à coller dans l'onglet Plugins.
pub fn plugin_url(app: &App) -> Option<String> {
    let Some(Source::Url(u)) = source(app) else { return None };
    list(app).filter(|l| l.latest() == HERE && l.files.contains_key("infraligator.plg")).map(|_| format!("{u}/download/v{HERE}/infraligator.plg"))
}

/// La même commande sur toutes les machines, seul le code change. Elle contrôle
/// le script, qui contrôle le programme : tout vient de la liste signée.
pub fn join_command(app: &App, port: i64, code: &str, force: bool) -> Option<String> {
    let Some(Source::Url(u)) = source(app) else { return None };
    let l = list(app)?;
    let f = l.files.get("agent.sh")?;
    if l.latest() != HERE {
        return None;
    }
    let port = if port == 8130 { String::new() } else { format!(" --port {port}") };
    let force = if force { " --force" } else { "" };
    let code = code.replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "");
    Some(format!(
        "{}f=$(mktemp) && curl -fsSL -o \"$f\" {u}/download/v{HERE}/agent.sh && echo \"{}  $f\" | sha256sum -c - && INFRA_CODE={code} sh \"$f\"{port}{force}; rm -f \"$f\"",
        crate::agents::FORGET,
        f.sha256
    ))
}
