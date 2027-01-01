// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Partie qui tourne en root : `infra-agent actions`, lancée par systemd dès
//! qu'une action est déposée (`infra-agent-action.path`). Elle **revérifie la signature
//! elle-même** : elle ne croit pas le service réseau qui l'a déclenchée.
use crate::compose_check;
use crate::config::{Config, Mode, load_signers};
use crate::erase::{self, Item};
use crate::exec::{self, Output};
use crate::mask::mask;
use crate::{docker, install, nolink, recipe, stacks};
use infra_common::http::BoxError;
use infra_common::util::{mkdir, now, random, stamp, write_atomic};
use infra_common::{info, release, warn};
use infra_proto::action::{Action, valid_name};
use infra_proto::envelope::{Envelope, Proof};
use infra_proto::service::{bump, conceal, retag};
use infra_proto::signers::Signers;
use infra_proto::verify::verify_envelope;
use infra_proto::webauthn::sha256;
use infra_proto::{hex, valid_env_key};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const BINARY: &str = "/usr/local/bin/infra-agent";

pub struct Ctx<'a> {
    pub cfg: &'a Config,
    pub config_path: &'a Path,
    pub etc: &'a Path,
}

pub fn write_job(dir: &Path, a: &Action, state: &str, started: i64, result: &Value, output: &str) -> std::io::Result<()> {
    mkdir(dir, 0o755)?;
    let v = json!({"id": a.nonce, "action": a.action, "target": a.target, "state": state, "started": started,
        "ended": if state == "running" { None } else { Some(now()) }, "result": result, "output": mask(output)});
    write_atomic(&dir.join(format!("{}.json", a.nonce)), v.to_string().as_bytes(), 0o644)
}

fn purge(dir: &Path, age: i64) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|d| d.as_secs() as i64 > age);
        if old && e.file_type().is_ok_and(|t| t.is_file()) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Lit un fichier déposé et le retire. S'il ne peut pas être retiré, il n'est
/// pas exécuté.
pub fn take_spooled(p: &Path) -> Result<Vec<u8>, BoxError> {
    let mut raw = Vec::new();
    let r = std::fs::File::open(p).and_then(|f| f.take(infra_proto::MAX_REQUEST as u64 + 1).read_to_end(&mut raw));
    std::fs::remove_file(p)?;
    r?;
    Ok(raw)
}

/// Note un refus pour que le service (et donc le dashboard) l'apprenne.
pub fn refuse(cfg: &Config, id: &str, why: &str) {
    if infra_proto::action::valid_nonce(id) {
        let a = Action::new(&cfg.agent_id, "", "", Value::Null, id, now());
        let _ = write_job(&cfg.root_dir.join("jobs"), &a, "failed", now(), &json!({"error": why}), "");
    }
}

/// Point d'entrée root : revérifie, puis exécute.
pub async fn run_spooled(ctx: &Ctx<'_>, nonce: &str, raw: &[u8]) -> Result<(), BoxError> {
    if !infra_proto::action::valid_nonce(nonce) {
        return Err("nonce invalide".into());
    }
    let env: Envelope = serde_json::from_slice(raw)?;
    let signers = load_signers(ctx.etc)?;
    let v = verify_envelope(&env, &signers, &ctx.cfg.agent_id, now()).map_err(|e| {
        warn!("signature refusée par la partie root", "error": e.to_string());
        format!("signature refusée : {e}")
    })?;
    if v.delegated || !matches!(env.proof, Proof::Direct(_)) || v.action.nonce != nonce {
        return Err("signature directe exigée".into());
    }
    // Un fichier par nonce, créé de façon exclusive : usage unique garanti.
    let used = ctx.cfg.root_dir.join("used");
    mkdir(&ctx.cfg.root_dir, 0o755)?;
    mkdir(&used, 0o700)?;
    std::fs::OpenOptions::new().write(true).create_new(true).open(used.join(nonce)).map_err(|_| "nonce déjà utilisé")?;
    purge(&used, 24 * 3600);
    run(ctx, &signers, &v.action).await;
    Ok(())
}

/// Exécute une action déjà vérifiée et écrit son résultat.
pub async fn run(ctx: &Ctx<'_>, signers: &Signers, a: &Action) {
    let jobs = ctx.cfg.root_dir.join("jobs");
    let start = now();
    let _ = write_job(&jobs, a, "running", start, &Value::Null, "");
    purge(&jobs, 7 * 24 * 3600);
    info!("action", "action": a.action, "target": a.target, "nonce": a.nonce);
    let (state, result, out) = match perform(ctx, signers, a).await {
        Ok((r, o)) => ("done", r, o),
        Err(e) => ("failed", json!({"error": mask(&e.to_string()).trim()}), String::new()),
    };
    info!("action terminée", "action": a.action, "target": a.target, "nonce": a.nonce, "state": state);
    if let Err(e) = write_job(&jobs, a, state, start, &result, &out) {
        warn!("résultat non écrit", "error": e.to_string());
    }
    if state == "done" && a.action == "system.reboot" {
        // Laisse le temps au résultat d'être lu par le dashboard.
        tokio::time::sleep(Duration::from_secs(5)).await;
        exec::run("systemctl", &["reboot"], 30).await;
    }
}

type Done = (Value, String);

fn check(o: Output) -> Result<String, BoxError> {
    let t = o.text();
    if o.ok { Ok(t) } else { Err(t.chars().rev().take(4000).collect::<Vec<_>>().into_iter().rev().collect::<String>().into()) }
}

async fn perform(ctx: &Ctx<'_>, signers: &Signers, a: &Action) -> Result<Done, BoxError> {
    let cfg = ctx.cfg;
    let debian = || if cfg.mode == Mode::Debian { Ok(()) } else { Err("action réservée au mode debian") };
    // Un verrou par stack (ou par type d'action), libéré à la fin du processus.
    let lock_name = if matches!(a.action.as_str(), "container.limits" | "container.remove" | "container.update" | "unraid.docker") {
        if !infra_proto::action::valid_container(&a.target) {
            return Err("nom de conteneur invalide".into());
        }
        format!("box-{}", a.target)
    } else if a.action.starts_with("stack.") || a.action == "template.deploy" {
        if !valid_name(&a.target) {
            return Err("nom de stack invalide".into());
        }
        format!("stack-{}", a.target)
    } else if a.action.starts_with("parity.") {
        "parity".to_owned()
    } else {
        a.action.clone()
    };
    let locks = cfg.root_dir.join("locks");
    mkdir(&locks, 0o700)?;
    let lock = std::fs::File::create(locks.join(lock_name))?;
    lock.try_lock().map_err(|_| "une autre action est déjà en cours sur cette cible")?;

    match a.action.as_str() {
        "stack.pull" => Ok((json!({}), compose(cfg, &a.target, &["pull"], 900).await?)),
        "stack.up" => Ok((json!({}), compose(cfg, &a.target, &["up", "-d", "--remove-orphans"], 300).await?)),
        "stack.down" => Ok((json!({}), compose(cfg, &a.target, &["down"], 300).await?)),
        "stack.update" => {
            let before = digests(cfg, &a.target).await;
            let mut out = compose(cfg, &a.target, &["pull"], 900).await?;
            out += &compose(cfg, &a.target, &["up", "-d", "--remove-orphans"], 300).await?;
            Ok((json!({"before": before, "after": digests(cfg, &a.target).await}), out))
        }
        "stack.version" => bump_stack(cfg, &a.target, &a.params).await,
        "container.update" => crate::unraid::update_container(cfg, &a.target).await,
        "unraid.docker" => crate::tower::apply(cfg, &a.target, &a.params).await,
        "image.prune" => prune(cfg, a.params["days"].as_i64().filter(|d| (1..=3650).contains(d)).ok_or("days : 1 à 3650")?).await,
        "image.load" => {
            let f = take_blob(cfg, &a.params, 8 << 30)?;
            let o = exec::run("docker", &["load", "-i", f.0.to_str().ok_or("chemin")?], 900).await;
            let out = check(o)?;
            let images: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("Loaded image: ")).map(str::trim).take(20).collect();
            Ok((json!({"images": images}), out))
        }
        "container.remove" => drop_container(cfg, &a.target, &a.params).await,
        "stack.remove" => drop_stack(cfg, &a.target, &a.params).await,
        "container.limits" => limits(cfg, &a.target, &a.params).await,
        "template.deploy" => deploy(cfg, &a.target, &a.params).await,
        "apt.upgrade" => {
            debian()?;
            let mut c = exec::command(
                "apt-get",
                &["-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=120", "upgrade"],
            );
            c.env("DEBIAN_FRONTEND", "noninteractive");
            let o = check(exec::run_cmd(c, "apt-get", 3600).await)?;
            apt_refresh(cfg).await?;
            Ok((json!({}), o))
        }
        "system.reboot" => {
            if !cfg.mode.two_parts() {
                return Err("redémarrage impossible sur ce système".into());
            }
            Ok((json!({}), "redémarrage dans 5 s\n".into()))
        }
        "parity.check" | "parity.pause" | "parity.resume" => {
            if cfg.mode != Mode::Unraid {
                return Err("action réservée à Unraid".into());
            }
            Ok((json!({}), crate::unraid::parity_action(cfg, &a.action).await?))
        }
        "agent.config" => {
            cfg.patched(&a.params)?.save(ctx.config_path)?;
            Ok((json!({}), String::new()))
        }
        "signers.update" => {
            let new: Signers = serde_json::from_value(a.params.clone())?;
            new.validate()?;
            if new.rp_id != signers.rp_id || new.origin != signers.origin {
                info!("domaine de signature modifié", "rp_id": new.rp_id);
            }
            write_atomic(&ctx.etc.join("signers.json"), &serde_json::to_vec_pretty(&new)?, 0o644)?;
            Ok((json!({"signers": new.signers.iter().map(|s| s.id.clone()).collect::<Vec<_>>()}), String::new()))
        }
        "agent.update" => agent_update(cfg, &a.params).await,
        _ => Err("action non prise en charge ici".into()),
    }
}

async fn compose(cfg: &Config, name: &str, args: &[&str], secs: u64) -> Result<String, BoxError> {
    let s = stacks::find(cfg, name).ok_or("stack inconnue")?;
    let file = s.file.to_str().ok_or("chemin")?;
    let mut all = vec!["compose", "-f", file];
    all.extend_from_slice(args);
    check(exec::run_in(&s.dir, "docker", &all, secs).await)
}

/// Change la version d'une image dans le compose, puis relance. Rien d'autre du
/// fichier ne change, et l'ancien revient si la nouvelle version ne tient pas.
async fn bump_stack(cfg: &Config, name: &str, p: &Value) -> Result<Done, BoxError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let s = stacks::find(cfg, name).ok_or("stack inconnue")?;
    let (from, to) = (p["from"].as_str().ok_or("from absent")?, p["to"].as_str().ok_or("to absent")?);
    let image = retag(from, to).ok_or("version invalide")?;
    let m = s.file.symlink_metadata()?;
    if !m.is_file() {
        return Err("le compose est un lien : change la version à la main".into());
    }
    let old = recipe::stack_text(&s)?;
    let new =
        bump(&old, from, to).ok_or("cette version n'est pas écrite telle quelle dans le compose (une variable, par exemple) : change-la dans sa Config")?;
    let write = |t: &str| {
        // Le propriétaire est posé avant que le fichier prenne sa place.
        infra_common::util::write_atomic_as(&s.file, t.as_bytes(), m.permissions().mode() & 0o777, Some((m.uid(), m.gid())))
    };
    let when = stamp(now());
    let file = s.file.file_name().and_then(|f| f.to_str()).unwrap_or("compose.yml");
    write_atomic(&s.file.with_file_name(format!("{file}.bak-{when}")), old.as_bytes(), 0o600)?;
    let before = digests(cfg, name).await;
    write(&new)?;
    let mut out = match compose(cfg, name, &["pull"], 900).await {
        Ok(o) => o,
        Err(e) => {
            // Rien n'a été arrêté : remettre le fichier suffit.
            write(&old)?;
            return Err(format!("{e}\n\nRien n'a changé : l'image n'a pas pu être téléchargée.").into());
        }
    };
    // L'appli peut transformer ses données au premier démarrage : la copie se fait
    // avant, docker arrêté.
    let mut copy = Value::Null;
    if p["copy"] == true {
        match copy_first(cfg, name).await {
            Ok((c, t)) => {
                copy = c;
                out += &t;
            }
            Err(e) => {
                write(&old)?;
                let up = compose(cfg, name, &["up", "-d", "--remove-orphans"], 300).await.is_ok();
                return Err(format!("{e}\n\n{}", if up { "La version n'a pas changé." } else { "ATTENTION : la stack n'a pas pu être relancée." }).into());
            }
        }
    }
    let mut why = match compose(cfg, name, &["up", "-d", "--remove-orphans"], 300).await {
        Ok(o) => {
            out += &o;
            settle(cfg, &s.dir, Some(&image)).await.join("\n")
        }
        Err(e) => e.to_string(),
    };
    if why.is_empty() {
        tidy(std::slice::from_ref(&s.file), &when);
        return Ok((json!({"before": before, "after": digests(cfg, name).await, "copy": copy}), out));
    }
    write(&old)?;
    if let Some(f) = copy["file"].as_str() {
        why += &format!("\nCopie des données d'avant : {f}");
    }
    let end = if compose(cfg, name, &["up", "-d", "--remove-orphans"], 300).await.is_ok() {
        "L'ancienne version est revenue."
    } else {
        "ATTENTION : l'ancienne version n'a pas pu être relancée."
    };
    Err(format!("{why}\n\n{end}").into())
}

/// Arrête la stack et copie ses données. Ce qui est partagé avec d'autres dockers,
/// ou hors des dossiers permis (des films, par exemple), n'est pas copié mais dit.
async fn copy_first(cfg: &Config, name: &str) -> Result<(Value, String), BoxError> {
    let list = erase::items(cfg, erase::What::Stack(name), false).await?;
    let chosen = erase::pick(&list, &Value::Bool(true))?;
    let rest: Vec<&str> = list.iter().filter(|i| i.kind != "image" && !chosen.iter().any(|c| c.key() == i.key())).map(|i| i.name.as_str()).collect();
    compose(cfg, name, &["stop"], 300).await?;
    let copy = erase::backup(cfg, name, &chosen).await?;
    let mut out = match &copy {
        Some(c) => format!("Données copiées avant : {} ({} Mo)\n", c["file"].as_str().unwrap_or(""), c["size"].as_u64().unwrap_or(0) >> 20),
        None => "Aucune donnée à copier.\n".into(),
    };
    if !rest.is_empty() {
        out += &format!("Pas copié : {}\n", rest.join(", "));
    }
    Ok((copy.unwrap_or_default(), out))
}

async fn digests(cfg: &Config, name: &str) -> Value {
    let Some(s) = stacks::find(cfg, name) else { return Value::Null };
    let l = docker::containers(&cfg.docker_socket).await.unwrap_or_default();
    l.iter()
        .filter(|c| stacks::same_dir(c, &s.dir))
        .filter_map(|c| Some((c["service"].as_str()?.to_owned(), json!({"image": c["image"], "id": c["image_id"], "digests": c["digests"]}))))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

async fn prune(cfg: &Config, days: i64) -> Result<Done, BoxError> {
    let used: Vec<String> = docker::get_json(&cfg.docker_socket, "/containers/json?all=1")
        .await?
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c["ImageID"].as_str().map(str::to_owned))
        .collect();
    let images = docker::get_json(&cfg.docker_socket, "/images/json").await?;
    let mut imgs: Vec<&Value> = images.as_array().into_iter().flatten().collect();
    imgs.sort_by_key(|i| -i["Created"].as_i64().unwrap_or(0));
    let mut kept_local = std::collections::HashMap::<String, u32>::new();
    let mut out = String::new();
    let mut removed = 0;
    for i in imgs {
        let Some(id) = i["Id"].as_str() else { continue };
        let tags: Vec<&str> = i["RepoTags"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|t| !t.contains("<none>")).collect();
        // Images locales : impossibles à retélécharger, on garde les N dernières.
        if let Some(t) = tags.iter().find(|t| cfg.is_local_image(t)) {
            let n = kept_local.entry(t.split(':').next().unwrap_or("").into()).or_default();
            *n += 1;
            if *n <= cfg.tunable.prune_keep {
                continue;
            }
        }
        if used.iter().any(|u| u == id) || i["Created"].as_i64().unwrap_or(i64::MAX) > now() - days * 86400 {
            continue;
        }
        let mut args = vec!["image", "rm", "--"];
        if tags.is_empty() {
            args.push(id)
        } else {
            args.extend(&tags)
        }
        let o = exec::run("docker", &args, 120).await;
        removed += i32::from(o.ok);
        out += &o.text();
    }
    Ok((json!({"removed": removed}), out))
}

/// Limites d'un conteneur, sans le recréer. Zéro veut dire « sans limite » :
/// Docker ne sait pas l'enlever, alors on met toute la machine.
fn limit_args(p: &Value, cpus: u64, mem: u64) -> Result<Vec<String>, BoxError> {
    for k in p.as_object().ok_or("paramètres")?.keys() {
        if !["cpu_milli", "memory", "restart"].contains(&k.as_str()) {
            return Err(format!("{k} : inconnu").into());
        }
    }
    let n = |k: &str| match &p[k] {
        Value::Null => Ok(None),
        v => v.as_u64().map(Some).ok_or_else(|| format!("{k} : nombre attendu")),
    };
    let mut out = Vec::new();
    if let Some(c) = n("cpu_milli")? {
        let c = if c == 0 { cpus * 1000 } else { c };
        if !(10..=cpus * 1000).contains(&c) {
            return Err(format!("processeur : entre 0,01 et {cpus} cœurs").into());
        }
        out.push(format!("--cpus={}.{:03}", c / 1000, c % 1000));
    }
    if let Some(m) = n("memory")? {
        let m = if m == 0 { mem } else { m };
        if !(6 << 20..=mem).contains(&m) {
            return Err("mémoire : au moins 6 Mo, au plus celle de la machine".into());
        }
        out.push(format!("--memory={m}"));
        // Sinon Docker refuse une mémoire plus grande que l'ancien total.
        out.push("--memory-swap=-1".into());
    }
    match p["restart"].as_str() {
        None if p["restart"].is_null() => {}
        Some(r @ ("no" | "always" | "unless-stopped" | "on-failure")) => out.push(format!("--restart={r}")),
        _ => return Err("restart : valeur inconnue".into()),
    }
    if out.is_empty() { Err("rien à changer".into()) } else { Ok(out) }
}

async fn limits(cfg: &Config, name: &str, p: &Value) -> Result<Done, BoxError> {
    if !docker::exists(&cfg.docker_socket, name).await {
        return Err("conteneur inconnu".into());
    }
    let i = docker::get_json(&cfg.docker_socket, "/info").await?;
    let mut args = vec!["update".to_owned()];
    args.extend(limit_args(p, i["NCPU"].as_u64().unwrap_or(1).max(1), i["MemTotal"].as_u64().unwrap_or(0))?);
    args.extend(["--".to_owned(), name.to_owned()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    Ok((json!({}), check(exec::run("docker", &args, 60).await)?))
}

/// Fichier copié en zone root, supprimé à la fin.
struct Blob(PathBuf);
impl Drop for Blob {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Copie le fichier reçu vers un dossier de root **en le hachant** : ce qui est
/// vérifié est exactement ce qui sera utilisé.
fn take_blob(cfg: &Config, params: &Value, max: u64) -> Result<Blob, BoxError> {
    let sha = params["sha256"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())).ok_or("sha256 invalide")?;
    let src = cfg.state_dir.join("spool").join(format!("{sha}.blob"));
    let dir = cfg.root_dir.join("blobs");
    mkdir(&dir, 0o700)?;
    let dst = Blob(dir.join(infra_common::util::nonce()));
    let mut r = std::fs::File::open(&src).map_err(|_| "fichier non reçu")?.take(max + 1);
    let mut w = std::fs::File::create(&dst.0)?;
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&buf[..n]);
        std::io::Write::write_all(&mut w, &buf[..n])?;
    }
    w.sync_all()?;
    let _ = std::fs::remove_file(&src);
    if total > max || hex(h.finish().as_ref()) != sha.to_ascii_lowercase() {
        return Err("empreinte du fichier différente de celle signée".into());
    }
    Ok(dst)
}

/// Ce que `template.deploy` doit faire, une fois ses paramètres relus.
struct Plan {
    dir: PathBuf,
    /// Fichier compose à écrire : celui de la stack, ou `compose.yml`.
    file: PathBuf,
    /// Une stack est déjà là et sera remplacée.
    replace: bool,
    /// Conteneurs lancés à la main que cette stack remplace.
    adopt: Vec<Value>,
    /// Valeurs que la machine avait déjà, écrites en clair ailleurs que dans `.env`.
    known: Vec<(String, String)>,
    /// Valeurs déjà dans `.env`, pour ne jamais les montrer.
    kept: Vec<(String, String)>,
}

/// Relit une ligne écrite par `env_line`, ou par la main de quelqu'un.
fn kept_value(l: &str) -> Option<(String, String)> {
    let (k, v) = l.split_once('=')?;
    let v = v.trim();
    let v = if let Some(x) = v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        x.to_owned()
    } else if let Some(x) = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        x.replace("\\$", "$").replace("\\\"", "\"").replace("\\\\", "\\")
    } else {
        v.to_owned()
    };
    // Une valeur ordinaire (un port, « true ») rendrait le résultat illisible.
    (v.len() >= 6).then(|| (k.trim().to_owned(), v))
}

/// Garde une seule ancienne version de chaque fichier, lisible par root seul.
fn tidy(files: &[PathBuf], keep: &str) {
    for f in files {
        let (Some(dir), Some(name)) = (f.parent(), f.file_name().and_then(|n| n.to_str())) else { continue };
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let n = e.file_name();
            let Some(when) = n.to_str().and_then(|n| n.strip_prefix(name)).and_then(|n| n.strip_prefix(".bak-")) else { continue };
            if when == keep {
                let _ = nolink::restrict(&e.path(), 0o600);
            } else if when.bytes().all(|c| c.is_ascii_digit() || b"-T:Z".contains(&c)) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

async fn plan(cfg: &Config, name: &str, p: &Value) -> Result<Plan, BoxError> {
    let flag = |k: &str| p[k].as_bool().unwrap_or(false);
    let (dir, old) = match stacks::find(cfg, name) {
        Some(s) => (s.dir.clone(), Some(s)),
        None => (cfg.tunable.stack_roots.first().ok_or("aucune racine de stacks")?.join(name), None),
    };
    let mut adopt = Vec::new();
    let list = p["adopt"].as_array().cloned().unwrap_or_default();
    if !list.is_empty() {
        let all = docker::containers(&cfg.docker_socket).await?;
        for n in &list {
            let c = all.iter().find(|c| c["name"] == *n).ok_or("conteneur à remplacer introuvable")?;
            if stacks::discover(cfg).iter().any(|s| s.name != name && stacks::same_dir(c, &s.dir)) {
                return Err("un des conteneurs à remplacer vient d'une autre stack".into());
            }
            adopt.push(c.clone());
        }
    }
    let mut known = if adopt.is_empty() { vec![] } else { conceal(&recipe::compose(cfg, &adopt).await?.0).1 };
    // Même dossier : compose sait remplacer ses propres conteneurs.
    let home = !adopt.is_empty() && adopt.iter().all(|c| stacks::same_dir(c, &dir));
    if home {
        adopt.clear();
    }
    if let Some(s) = &old {
        if !flag("replace") && !home {
            return Err(format!("{} existe déjà", dir.display()).into());
        }
        // La partie service ne pouvait peut-être pas lire ce fichier : root, si.
        if known.is_empty() {
            known = conceal(&recipe::stack_text(s)?).1;
        }
    } else if let Ok(m) = dir.symlink_metadata() {
        let names: Vec<_> = std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.file_name()).collect();
        let left = names.is_empty() || names.iter().any(|n| n.to_string_lossy().contains(REMOVED));
        if !m.is_dir() || !(left || home || flag("replace")) {
            return Err(format!("{} existe déjà", dir.display()).into());
        }
    }
    Ok(Plan { file: old.as_ref().map_or_else(|| dir.join("compose.yml"), |s| s.file.clone()), replace: old.is_some(), dir, adopt, known, kept: vec![] })
}

/// Marque d'une stack retirée dont les données sont gardées.
const REMOVED: &str = ".retire-";

/// Une ligne de `.env` que compose relira à l'identique.
fn env_line(k: &str, v: &str) -> Result<String, BoxError> {
    if v.is_empty() || v.len() > 4096 || v.chars().any(char::is_control) {
        return Err(format!("valeur refusée pour {k} : vide, trop longue, ou sur plusieurs lignes").into());
    }
    if v.contains('\'') {
        // Entre guillemets doubles, ces trois-là ont un sens.
        return Ok(format!("{k}=\"{}\"\n", v.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$")));
    }
    Ok(format!("{k}='{v}'\n"))
}

/// Le `.env` suivant : l'ancien, avec les valeurs cachées changées ou ajoutées.
fn next_env(old: &str, p: &Value, known: &[(String, String)]) -> Result<String, BoxError> {
    let list = |k: &str| p[k].as_array().cloned().unwrap_or_default();
    let invent = list("invent");
    let mut lines: Vec<String> = old.lines().map(|l| format!("{l}\n")).collect();
    for k in list("secrets") {
        let k = k.as_str().filter(|k| valid_env_key(k)).ok_or("nom de secret invalide")?;
        let at = lines.iter().position(|l| l.split_once('=').is_some_and(|x| x.0.trim() == k));
        let new = if let Some(v) = p["values"][k].as_str() {
            env_line(k, v)?
        } else if invent.iter().any(|x| x == k) {
            env_line(k, &hex(&random::<32>()))?
        } else if at.is_some() {
            continue;
        } else if let Some((_, v)) = known.iter().find(|x| x.0 == k) {
            env_line(k, v)?
        } else {
            return Err(format!("missing_value:{k}").into());
        };
        match at {
            Some(i) => lines[i] = new,
            None => lines.push(new),
        }
    }
    Ok(lines.concat())
}

/// Un mot de passe ne ressort pas dans le résultat, même si le programme l'écrit.
fn scrub(text: &str, p: &Value, known: &[(String, String)]) -> String {
    let typed = p["values"].as_object().into_iter().flatten().filter_map(|(_, v)| v.as_str());
    let mut t = text.to_owned();
    for v in typed.chain(known.iter().map(|k| k.1.as_str())).filter(|v| v.len() >= 4) {
        t = t.replace(v, "****");
    }
    t
}

async fn deploy(cfg: &Config, name: &str, p: &Value) -> Result<Done, BoxError> {
    if !cfg.tunable.templates_enabled {
        return Err("templates désactivés sur cette machine".into());
    }
    let text = p["compose"].as_str().ok_or("compose absent")?;
    if p["sha256"].as_str() != Some(&hex(&sha256(text.as_bytes()))) {
        return Err("sha256 du compose différent".into());
    }
    let mut plan = plan(cfg, name, p).await?;
    // Les valeurs déjà gardées ici ne doivent pas ressortir non plus.
    plan.kept = std::fs::read_to_string(plan.dir.join(".env")).unwrap_or_default().lines().filter_map(kept_value).collect();
    let r = apply(cfg, name, p, text, &plan).await;
    let clean = |t: &str| scrub(&scrub(t, p, &plan.known), &Value::Null, &plan.kept);
    match r {
        Ok((v, o)) => Ok((v, clean(&o))),
        Err(e) => Err(clean(&e.to_string()).into()),
    }
}

async fn apply(cfg: &Config, name: &str, p: &Value, text: &str, plan: &Plan) -> Result<Done, BoxError> {
    let dir = &plan.dir;
    // Mots de passe : gardés dans un fichier que root seul lit, jamais renvoyés.
    let env = next_env(&std::fs::read_to_string(dir.join(".env")).unwrap_or_default(), p, &plan.known)?;

    // Tout est contrôlé dans un dossier à part avant de toucher à la stack.
    let staging = cfg.root_dir.join("staging").join(infra_common::util::nonce());
    mkdir(&staging, 0o700)?;
    let r = check_staged(cfg, name, dir, &staging, text, &env, p["allow_dangerous"] == true).await;
    let _ = std::fs::remove_dir_all(&staging);
    r?;

    // Les images d'abord : une image introuvable ne doit rien arrêter.
    let fresh = !dir.exists();
    if fresh {
        // Les applis y écrivent des secrets : fermé aux autres comptes. Un
        // conteneur n'est pas gêné, Docker monte ses dossiers en root.
        let (up, last) = (dir.parent().ok_or("chemin")?, dir.file_name().ok_or("chemin")?);
        std::fs::create_dir_all(up)?;
        let g = install::group_id("infra-agent");
        nolink::create(&up.canonicalize()?.join(last), if g.is_some() { 0o750 } else { 0o755 }, None, g)?;
    }
    let when = stamp(now());
    let files = [plan.file.clone(), dir.join(".env")];
    let bak = |f: &Path| f.with_file_name(format!("{}.bak-{when}", f.file_name().and_then(|n| n.to_str()).unwrap_or("compose.yml")));
    for f in &files {
        if f.symlink_metadata().is_ok() {
            std::fs::rename(f, bak(f))?;
        }
    }
    write_atomic(&plan.file, text.as_bytes(), 0o644)?;
    write_atomic(&dir.join(".env"), env.as_bytes(), 0o600)?;

    let away = |n: &str| format!("{}-avant-{when}", n.chars().take(80).collect::<String>());
    let started = async {
        let mut out = String::new();
        if !plan.adopt.is_empty() {
            out += &compose(cfg, name, &["pull", "--ignore-pull-failures"], 900).await.unwrap_or_default();
            for c in &plan.adopt {
                let n = c["name"].as_str().unwrap_or("");
                check(exec::run("docker", &["stop", "--", n], 120).await)?;
                check(exec::run("docker", &["rename", n, &away(n)], 30).await)?;
            }
        }
        out += &compose(cfg, name, &["up", "-d", "--remove-orphans"], 900).await?;
        let bad = settle(cfg, dir, None).await;
        Ok::<_, BoxError>((out, bad))
    }
    .await;
    let first = !plan.replace && plan.adopt.is_empty();
    if started.as_ref().is_ok_and(|x| x.1.is_empty()) {
        tidy(&files, &when);
    }
    let why = match started {
        Ok((out, bad)) if bad.is_empty() => {
            for c in &plan.adopt {
                exec::run("docker", &["rm", "--", &away(c["name"].as_str().unwrap_or(""))], 60).await;
            }
            return Ok((json!({"dir": dir}), out));
        }
        // Une première installation reste là : ses journaux disent quoi corriger.
        Ok((out, bad)) if first => return Ok((json!({"dir": dir, "warn": bad.join("\n")}), out)),
        Ok((_, bad)) => bad.join("\n"),
        Err(e) => e.to_string(),
    };

    // Retour à ce qui marchait.
    if !plan.replace {
        let _ = compose(cfg, name, &["down"], 300).await;
    }
    for f in &files {
        let _ = std::fs::remove_file(f);
        if bak(f).exists() {
            std::fs::rename(bak(f), f)?;
        }
    }
    // Seulement s'il est vide : jamais de données effacées ici. Sinon une marque
    // permet de réessayer sous le même nom.
    if fresh && std::fs::remove_dir(dir).is_err() {
        let _ = write_atomic(&dir.join(format!("{REMOVED}{when}")), b"", 0o600);
    }
    if first {
        return Err(why.into());
    }
    let mut back = true;
    if plan.replace {
        back = compose(cfg, name, &["up", "-d", "--remove-orphans"], 900).await.is_ok();
    }
    for c in &plan.adopt {
        let n = c["name"].as_str().unwrap_or("");
        // Déjà renommé, ou seulement arrêté : dans les deux cas il revient.
        exec::run("docker", &["rename", &away(n), n], 30).await;
        if c["state"] == "running" {
            back &= exec::run("docker", &["start", "--", n], 120).await.ok;
        }
    }
    let end = if back { "L'ancienne configuration est revenue." } else { "ATTENTION : l'ancienne configuration n'a pas pu être relancée." };
    Err(format!("{why}\n\n{end}").into())
}

/// Laisse les conteneurs démarrer, puis rend ceux qui ne tiennent pas debout,
/// avec la fin de leur journal.
///
/// `image` : ne regarde que les conteneurs de cette image.
async fn settle(cfg: &Config, dir: &Path, image: Option<&str>) -> Vec<String> {
    let look = || async {
        docker::containers(&cfg.docker_socket)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|c| stacks::same_dir(c, dir) && image.is_none_or(|i| c["image"] == i))
            .collect::<Vec<_>>()
    };
    let first = look().await;
    let mut out = Vec::new();
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        out = look()
            .await
            .into_iter()
            .filter(|c| {
                let was = first.iter().find(|f| f["id"] == c["id"]).map_or(0, |f| f["restarts"].as_i64().unwrap_or(0));
                matches!(c["state"].as_str(), Some("restarting" | "dead"))
                    || (c["state"] == "exited" && c["exit_code"] != 0)
                    || c["restarts"].as_i64().unwrap_or(0) > was
            })
            .collect();
    }
    let mut l = Vec::new();
    for c in out {
        let n = c["name"].as_str().unwrap_or("");
        let log = docker::logs(&cfg.docker_socket, n, 15, 0).await.unwrap_or_default();
        let log = if log.trim().is_empty() {
            format!("Il s'arrête aussitôt, sans rien écrire (code {}). Il lui manque peut-être une commande à lancer.", c["exit_code"].as_i64().unwrap_or(0))
        } else {
            log
        };
        l.push(format!("{n} ne démarre pas :\n{log}"));
    }
    l
}

/// Ce qui reste sur la machine : volumes et dossiers non effacés, jamais ceux
/// du système.
fn left(list: &[Item], gone: &[Item], bad: &[String]) -> Value {
    let l: Vec<String> = list
        .iter()
        .filter(|i| i.kind != "image" && !gone.iter().any(|g| g.key() == i.key()))
        .map(|i| if i.kind == "volume" { format!("volume {}", i.name) } else { i.name.clone() })
        .collect();
    json!({"kept": l, "failed": bad})
}

/// Retire un conteneur, puis ce qui a été choisi dans `data`.
async fn drop_container(cfg: &Config, name: &str, p: &Value) -> Result<Done, BoxError> {
    let list = erase::items(cfg, erase::What::Container(name), false).await?;
    let chosen = erase::pick(&list, &p["data"])?;
    let was = docker::get_json(&cfg.docker_socket, &format!("/containers/{name}/json")).await?["State"]["Running"] == true;
    exec::run("docker", &["stop", "--", name], 120).await;
    let saved = if p["backup"] == true { erase::backup(cfg, name, &chosen).await } else { Ok(None) };
    let saved = match saved {
        Ok(s) => s,
        Err(e) => {
            if was {
                exec::run("docker", &["start", "--", name], 120).await;
            }
            return Err(e);
        }
    };
    let mut out = check(exec::run("docker", &["rm", "-f", "--", name], 120).await)?;
    let (bad, more) = erase::wipe(cfg, &chosen).await;
    out += &more;
    let mut r = left(&list, &chosen, &bad);
    r["backup"] = saved.into();
    Ok((r, out))
}

/// Retire une stack. Si son dossier n'est pas choisi, il reste : seul le compose
/// change de nom, et une nouvelle stack du même nom retrouve ses données.
async fn drop_stack(cfg: &Config, name: &str, p: &Value) -> Result<Done, BoxError> {
    let s = stacks::find(cfg, name).ok_or("stack inconnue")?;
    let list = erase::items(cfg, erase::What::Stack(name), false).await?;
    let chosen = erase::pick(&list, &p["data"])?;
    let mut saved = None;
    if p["backup"] == true {
        compose(cfg, name, &["stop"], 300).await?;
        saved = match erase::backup(cfg, name, &chosen).await {
            Ok(s) => s,
            Err(e) => {
                let _ = compose(cfg, name, &["start"], 300).await;
                return Err(e);
            }
        };
    }
    let mut out = compose(cfg, name, &["down", "--remove-orphans"], 300).await?;
    let (bad, more) = erase::wipe(cfg, &chosen).await;
    out += &more;
    if s.file.exists() {
        let file = s.file.file_name().and_then(|f| f.to_str()).unwrap_or("compose.yml");
        std::fs::rename(&s.file, s.dir.join(format!("{file}{REMOVED}{}", stamp(now()))))?;
    }
    let mut r = left(&list, &chosen, &bad);
    r["backup"] = saved.into();
    Ok((r, out))
}

async fn check_staged(cfg: &Config, name: &str, dir: &Path, staging: &Path, text: &str, env: &str, dangerous: bool) -> Result<(), BoxError> {
    write_atomic(&staging.join("compose.yml"), text.as_bytes(), 0o600)?;
    write_atomic(&staging.join(".env"), env.as_bytes(), 0o600)?;
    let s = |p: PathBuf| p.to_str().map(str::to_owned).ok_or("chemin");
    let (f, e, d) = (s(staging.join("compose.yml"))?, s(staging.join(".env"))?, s(dir.to_path_buf())?);
    let config = async |more: &[&str]| {
        let base = ["compose", "-f", &f, "--env-file", &e, "--project-directory", &d, "config", "--format", "json"];
        exec::run("docker", &[&base, more].concat(), 30).await
    };
    let mut o = config(&["--no-env-resolution"]).await;
    // Debian 13 a Docker Compose 2.26, sans cette option : il lirait les
    // `env_file` sans plus les montrer. On les contrôle donc avant.
    if !o.ok && o.stderr.contains("unknown flag") {
        if !dangerous && compose_check::may_read_files(text) {
            let r = config(&["--no-interpolate"]).await;
            let c: Value = serde_json::from_str(&r.stdout).unwrap_or_default();
            let bad = if r.ok { compose_check::env_files(&c, dir) } else { vec!["env_file impossible à contrôler avec ce Docker Compose".into()] };
            if !bad.is_empty() {
                return Err(format!("refusé sans signature critique : {}", bad.join(" ; ")).into());
            }
            o = config(&[]).await;
            // Un profil écrit avec une variable peut n'apparaître qu'ici : ce
            // service n'a donc pas été contrôlé au-dessus.
            let full: Value = serde_json::from_str(&o.stdout).unwrap_or_default();
            if let Some(n) = full["services"].as_object().into_iter().flatten().map(|(n, _)| n).find(|n| c["services"][n.as_str()].is_null()) {
                return Err(format!("refusé sans signature critique : {n} : env_file impossible à contrôler").into());
            }
        } else {
            o = config(&[]).await;
        }
    }
    if !o.ok {
        return Err(format!("compose invalide : {}", o.stderr).into());
    }
    let c: Value = serde_json::from_str(&o.stdout)?;
    let never = compose_check::forbidden_always(&c);
    if !never.is_empty() {
        return Err(format!("interdit : {}", never.join(" ; ")).into());
    }
    let bad = compose_check::problems(&c, name, dir, &cfg.tunable.bind_roots);
    if !bad.is_empty() && !dangerous {
        return Err(format!("refusé sans signature critique : {}", bad.join(" ; ")).into());
    }
    Ok(())
}

/// `apt-get update` puis liste des paquets à mettre à jour.
pub async fn apt_refresh(cfg: &Config) -> Result<(), BoxError> {
    let up = exec::run("apt-get", &["-q", "-o", "DPkg::Lock::Timeout=120", "update"], 600).await;
    let o = check(exec::run("apt-get", &["-s", "-o", "Debug::NoLocking=true", "upgrade"], 120).await)?;
    // Inst paquet [ancienne] (nouvelle Debian-Security:13/stable-security [amd64])
    let pk: Vec<Value> = o
        .lines()
        .filter_map(|l| {
            let mut f = l.strip_prefix("Inst ")?.splitn(2, ' ');
            let (n, rest) = (f.next()?, f.next().unwrap_or(""));
            let new = rest.split_once('(').and_then(|(_, r)| r.split(' ').next()).unwrap_or("");
            let old = rest.strip_prefix('[').and_then(|r| r.split(']').next()).unwrap_or("");
            Some(json!({"name": n, "old": old, "new": new, "security": rest.to_ascii_lowercase().contains("security")}))
        })
        .collect();
    mkdir(&cfg.run_dir, 0o755)?;
    let v = json!({"checked": now(), "update_ok": up.ok, "count": pk.len(), "security": pk.iter().filter(|p| p["security"] == true).count(), "packages": pk});
    Ok(write_atomic(&cfg.run_dir.join("apt.json"), v.to_string().as_bytes(), 0o644)?)
}

async fn agent_update(cfg: &Config, p: &Value) -> Result<Done, BoxError> {
    if !remote_update(cfg.mode) {
        return Err("mise à jour à faire sur la machine : « infra-agent update »".into());
    }
    let blob = take_blob(cfg, p, 128 << 20)?;
    let data = std::fs::read(&blob.0)?;
    let v = install_release(cfg, &data, p["minisig"].as_str().ok_or("minisig absent")?).await?;
    Ok((json!({"version": v}), String::new()))
}

/// À distance, la partie root doit survivre au redémarrage du service : systemd
/// s'en charge, et sur Unraid elle est lancée à part.
pub fn remote_update(mode: Mode) -> bool {
    release::KEY.is_some() && !matches!(mode, Mode::Other | Mode::Proxmox)
}

/// `infra-agent update FICHIER` (avec `FICHIER.minisig` à côté), ou
/// `infra-agent update -` : les 4 lignes du `.minisig` puis le binaire, sur
/// l'entrée standard. Cette forme peut servir de commande SSH forcée : seul un
/// binaire plus récent, signé par la clé du projet, est accepté.
pub async fn local_update(cfg: &Config, from: &str) -> Result<String, BoxError> {
    const MAX: u64 = 128 << 20;
    let (data, sig) = if from == "-" {
        let mut all = Vec::new();
        std::io::stdin().lock().take(MAX).read_to_end(&mut all)?;
        split_update(&all).ok_or("entrée illisible : 4 lignes de .minisig puis le binaire")?
    } else {
        let mut d = Vec::new();
        std::fs::File::open(from)?.take(MAX).read_to_end(&mut d)?;
        (d, std::fs::read_to_string(format!("{from}.minisig")).map_err(|e| format!("{from}.minisig : {e}"))?)
    };
    install_release(cfg, &data, &sig).await
}

fn split_update(all: &[u8]) -> Option<(Vec<u8>, String)> {
    let end = all.iter().enumerate().take(4096).filter(|(_, c)| **c == b'\n').nth(3)?.0;
    Some((all[end + 1..].to_vec(), String::from_utf8(all[..=end].to_vec()).ok()?))
}

/// Vérifie, remplace, redémarre, et revient en arrière si rien ne répond.
async fn install_release(cfg: &Config, data: &[u8], sig: &str) -> Result<String, BoxError> {
    // Signature du projet, bonne architecture, jamais de retour en arrière.
    let v = release::program(release::KEY, "infra-agent", env!("CARGO_PKG_VERSION"), data, sig)?;
    let bin = Path::new(BINARY);
    let prev = bin.with_extension("prev");
    std::fs::copy(bin, &prev)?;
    let ready = cfg.state_dir.join("ready.json");
    let _ = std::fs::remove_file(&ready);
    install::put_binary(cfg.mode, data).await?;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let r: Option<Value> = std::fs::read(&ready).ok().and_then(|b| serde_json::from_slice(&b).ok());
        if r.is_some_and(|r| r["version"] == v.as_str()) {
            let _ = std::fs::remove_file(&prev);
            return Ok(v);
        }
    }
    install::put_binary(cfg.mode, &std::fs::read(&prev)?).await?;
    Err("la nouvelle version n'a pas répondu en 30 s : ancienne version remise".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_values() {
        const G: u64 = 1 << 30;
        let f = |v: Value| limit_args(&v, 4, 8 * G).map_err(|e| e.to_string());
        assert_eq!(
            f(json!({"cpu_milli": 1500, "memory": G, "restart": "always"})).unwrap(),
            ["--cpus=1.500", "--memory=1073741824", "--memory-swap=-1", "--restart=always"]
        );
        assert_eq!(f(json!({"cpu_milli": 0})).unwrap(), ["--cpus=4.000"]);
        assert_eq!(f(json!({"memory": 0})).unwrap()[0], format!("--memory={}", 8 * G));
        for bad in [
            json!({}),
            json!([]),
            json!({"cpu_milli": 4001}),
            json!({"cpu_milli": -1}),
            json!({"cpu_milli": "1"}),
            json!({"memory": 5}),
            json!({"memory": 9 * G}),
            json!({"restart": "--privileged"}),
            json!({"restart": 1}),
            json!({"pids": 1}),
        ] {
            assert!(f(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn kept_values_and_backups() {
        for v in ["simple-valeur", "a b\"c$d\\e", "l'autre \\ \"x\" $y"] {
            assert_eq!(kept_value(env_line("K", v).unwrap().trim_end()).unwrap(), ("K".into(), v.to_owned()));
        }
        assert!(kept_value("PORT=8080").is_none() && kept_value("# rien").is_none());
        let d = std::env::temp_dir().join(infra_common::util::nonce());
        std::fs::create_dir(&d).unwrap();
        for f in [".env", ".env.bak-1", ".env.bak-2", ".env.bak-moi", "a.txt"] {
            std::fs::write(d.join(f), "x").unwrap();
        }
        tidy(&[d.join(".env")], "2");
        let mut l: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        l.sort();
        assert_eq!(l, [".env", ".env.bak-2", ".env.bak-moi", "a.txt"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn env_file() {
        let p = json!({"secrets": ["A", "B", "C", "D"], "values": {"A": "x'$y\"\\"}, "invent": ["C"]});
        let e = next_env("# note\nTZ=UTC\nB=garde moi\nA=vieux\n", &p, &[("D".into(), "$d#".into())]).unwrap();
        let l: Vec<&str> = e.lines().collect();
        assert_eq!(&l[..4], ["# note", "TZ=UTC", "B=garde moi", "A=\"x'\\$y\\\"\\\\\""]);
        assert!(l[4].starts_with("C='") && l[4].len() == 68);
        assert_eq!(l[5], "D='$d#'");
        assert_eq!(next_env("", &json!({"secrets": ["Z"]}), &[]).unwrap_err().to_string(), "missing_value:Z");
        for bad in [json!({"secrets": ["a b"]}), json!({"secrets": ["A"], "values": {"A": "x\nB=1"}}), json!({"secrets": ["A"], "values": {"A": ""}})] {
            assert!(next_env("", &bad, &[]).is_err(), "{bad}");
        }
        assert_eq!(scrub("a secret! b garde", &json!({"values": {"A": "secret!"}}), &[("B".into(), "garde".into())]), "a **** b ****");
    }

    #[test]
    fn update_input() {
        assert_eq!(split_update(b"a\nb\nc\nd\n\x7fELF\n").unwrap(), (b"\x7fELF\n".to_vec(), "a\nb\nc\nd\n".to_owned()));
        assert!(split_update(b"a\nb\nc\n").is_none());
        assert!(split_update(&[b'x'; 9000]).is_none());
    }
}
