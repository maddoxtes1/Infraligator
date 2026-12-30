// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Les dockers créés par la page Docker d'Unraid : lire leur modèle, le changer,
//! en ajouter un. Le docker est toujours refait par le programme d'Unraid.
use crate::config::{Config, Mode};
use crate::{compose_check, docker, exec, folders, stacks};
use infra_common::http::BoxError;
use infra_common::util::write_atomic;
use infra_proto::dockerman::{Form, Node, Risk, build, parse};
use infra_proto::hex;
use infra_proto::webauthn::sha256;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Ancien modèle, gardé une fois à côté. Unraid ne lit que les `.xml`.
const KEEP: &str = "avant-infraligator";
/// Dockers lancés au démarrage de l'array, un par ligne : `NOM [attente]`.
const START: &str = "/var/lib/docker/unraid-autostart";

fn dir(cfg: &Config) -> PathBuf {
    cfg.boot_config_dir.join("plugins/dockerMan/templates-user")
}

/// Le programme d'Unraid qui refait un docker depuis son modèle.
fn rebuild(cfg: &Config) -> PathBuf {
    cfg.dockerman.with_file_name("rebuild_container")
}

/// Cette machine sait-elle le faire ? Sinon, rien n'est proposé.
pub fn able(cfg: &Config) -> bool {
    cfg.mode == Mode::Unraid && rebuild(cfg).is_file()
}

/// Tous les modèles gardés sur la clé USB : dockers installés et enlevés.
fn all(cfg: &Config) -> std::io::Result<Vec<(PathBuf, String, Node)>> {
    let mut l: Vec<PathBuf> = std::fs::read_dir(dir(cfg))?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "xml"))
        .take(2000)
        .collect();
    l.sort();
    let read = |p: PathBuf| {
        let small = std::fs::metadata(&p).is_ok_and(|m| m.len() <= 256 * 1024);
        let t = std::fs::read_to_string(&p).ok().filter(|_| small)?;
        let n = parse(&t)?;
        Some((p, t, n))
    };
    Ok(l.into_iter().filter_map(read).collect())
}

/// Le modèle d'un docker, cherché comme Unraid : par le nom écrit dedans.
fn find(cfg: &Config, name: &str) -> Result<(PathBuf, String, Node), BoxError> {
    let mut hits = all(cfg)?.into_iter().filter(|x| x.2.title() == name);
    let one = hits.next().ok_or("modèle de ce docker introuvable ou illisible sur la clé USB d'Unraid")?;
    if hits.next().is_some() {
        return Err("deux modèles portent ce nom : supprime celui qui est en trop dans Unraid".into());
    }
    Ok(one)
}

/// Désigne un fichier sans jamais recevoir de chemin du dashboard.
fn mark(p: &Path) -> String {
    hex(&sha256(p.file_name().unwrap_or_default().as_encoded_bytes()))[..24].to_owned()
}

fn by_mark(cfg: &Config, id: &str) -> Result<(PathBuf, String, Node), BoxError> {
    all(cfg)?.into_iter().find(|x| mark(&x.0) == id).ok_or_else(|| "ce template n'est plus sur Unraid".into())
}

/// Les cases d'un template gardé, sans ses mots de passe.
pub async fn saved(cfg: &Config, id: &str) -> Result<Value, BoxError> {
    if !able(cfg) {
        return Err("cette machine ne sait pas le faire".into());
    }
    let (_, text, n) = by_mark(cfg, id)?;
    let mut v = n.view();
    v["sha256"] = print(&text).into();
    v["from"] = id.into();
    v["old"] = (!n.recent()).into();
    v["networks"] = networks(cfg).await.into();
    v["roots"] = json!(cfg.tunable.bind_roots);
    Ok(v)
}

fn print(text: &str) -> String {
    hex(&sha256(text.as_bytes()))
}

async fn networks(cfg: &Config) -> Vec<String> {
    let l = docker::get_json(&cfg.docker_socket, "/networks").await.unwrap_or_default();
    let mut l: Vec<String> = l.as_array().into_iter().flatten().filter_map(|n| n["Name"].as_str().map(str::to_owned)).collect();
    l.sort();
    l
}

/// Les cases d'un docker, sans ses mots de passe. Sans nom : pour un docker neuf.
pub async fn view(cfg: &Config, name: Option<&str>) -> Result<Value, BoxError> {
    if !able(cfg) {
        return Err("cette machine ne sait pas le faire".into());
    }
    let mut v = json!({});
    if let Some(name) = name {
        let (_, text, n) = find(cfg, name)?;
        v = n.view();
        v["sha256"] = print(&text).into();
        v["old"] = (!n.recent()).into();
    } else {
        let have = docker::containers(&cfg.docker_socket).await.unwrap_or_default();
        let one = |(p, _, n): &(PathBuf, String, Node)| {
            let t = n.title();
            json!({"id": mark(p), "name": t, "image": n.image(), "used": have.iter().any(|c| c["name"] == t.as_str()), "old": !n.recent()})
        };
        v["saved"] = all(cfg).unwrap_or_default().iter().filter(|x| !x.2.title().is_empty()).map(one).collect();
    }
    v["networks"] = networks(cfg).await.into();
    v["roots"] = json!(cfg.tunable.bind_roots);
    Ok(v)
}

/// Ce qui demande une signature critique, en clair. Permis sans elle : le dossier
/// de l'appli dans `appdata`, et les dossiers choisis dans la config de la machine.
fn dangers(cfg: &Config, name: &str, l: Vec<Risk>) -> Vec<String> {
    let own = |p: &str| {
        ["/mnt/user/appdata", "/mnt/cache/appdata"].iter().any(|r| {
            let first = p.strip_prefix(r).and_then(|x| x.trim_start_matches('/').split('/').next()).unwrap_or("");
            first.eq_ignore_ascii_case(name) && compose_check::path_ok(p, &[Path::new(r).join(first)])
        })
    };
    l.into_iter()
        .filter_map(|r| match r {
            Risk::Privileged => Some("mode privilégié".into()),
            Risk::Extra => Some("une autre image, avec les paramètres en plus d'Unraid".into()),
            Risk::Network(n) => Some(format!("réseau {n}")),
            Risk::Device(d) => Some(format!("accès à {d}")),
            Risk::Path(p) if own(&p) || compose_check::path_ok(&p, &cfg.tunable.bind_roots) => None,
            Risk::Path(p) => Some(format!("accès au dossier {p}")),
        })
        .collect()
}

async fn state(cfg: &Config, name: &str) -> Option<Value> {
    docker::containers(&cfg.docker_socket).await.ok()?.into_iter().find(|c| c["name"] == name)
}

/// Lance le programme d'Unraid, puis remet le docker dans l'état voulu. Il ne dit
/// pas toujours qu'il a échoué : on compare donc avant et après.
async fn remake(cfg: &Config, name: &str, old: Option<&Value>, run: bool) -> Result<(), String> {
    let path = rebuild(cfg);
    let o = exec::run(path.to_str().ok_or("chemin")?, &[name], 1800).await;
    let new = state(cfg, name).await.ok_or_else(|| format!("Unraid n'a pas pu créer ce docker.\n{}", o.text()))?;
    if old.is_some_and(|c| c["id"] == new["id"]) {
        return Err(format!("Unraid n'a rien changé.\n{}", o.text()));
    }
    // Resté « créé » : il n'a pas pu démarrer (port déjà pris, dossier impossible à
    // monter…). Ne pas insister : Docker le lancerait parfois sans ses ports.
    if new["state"] == "created" {
        // Il devait rester arrêté : il l'est, avec sa nouvelle configuration.
        if !run {
            return Ok(());
        }
        return Err(refused(cfg, name).await);
    }
    // Unraid arrête ceux qui ne démarrent pas avec l'array.
    let on = new["state"] == "running";
    if on != run {
        exec::run("docker", &[if run { "start" } else { "stop" }, "--", name], 120).await;
    }
    if !run {
        return Ok(());
    }
    // Un programme qui s'arrête aussitôt paraît d'abord en marche.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let c = state(cfg, name).await.unwrap_or_default();
    if c["state"] == "running" && c["restarts"].as_i64().unwrap_or(0) == 0 {
        return Ok(());
    }
    Err(refused(cfg, name).await)
}

/// Pourquoi il ne démarre pas. Docker garde la raison ; le programme d'Unraid ne l'affiche pas.
async fn refused(cfg: &Config, name: &str) -> String {
    let why = exec::run("docker", &["inspect", "-f", "{{.State.Error}}", "--", name], 20).await.stdout;
    let log = docker::logs(&cfg.docker_socket, name, 15, 0).await.unwrap_or_default();
    format!("{name} ne démarre pas :\n{why}{log}")
}

/// `{form, sha256}` : change un docker. `{form, new: true, start}` : en ajoute un ;
/// avec `from` et `sha256`, à partir d'un template gardé. `local` : l'image vient
/// d'être chargée d'un fichier, elle n'est pas à télécharger.
pub async fn apply(cfg: &Config, name: &str, p: &Value) -> Result<(Value, String), BoxError> {
    if !able(cfg) {
        return Err("action réservée à Unraid".into());
    }
    if !cfg.tunable.templates_enabled {
        return Err("les installations sont désactivées sur cette machine".into());
    }
    let form: Form = serde_json::from_value(p["form"].clone()).map_err(|_| "cases illisibles")?;
    let r = if p["new"] == true { create(cfg, name, p, &form).await } else { change(cfg, name, p, &form).await };
    // Un mot de passe tapé ne ressort pas, même si le programme l'écrit.
    let clean = |t: &str| {
        form.fields
            .iter()
            .filter(|f| f.kind == "Variable")
            .filter_map(|f| f.value.as_deref())
            .filter(|v| v.len() >= 4)
            .fold(t.to_owned(), |t, v| t.replace(v, "****"))
    };
    r.map(|(v, o)| (v, clean(&o))).map_err(|e| clean(&e.to_string()).into())
}

async fn check(cfg: &Config, name: &str, p: &Value, form: &Form, old: Option<&Node>) -> Result<Node, BoxError> {
    let (n, risks) = build(old, name, form)?;
    let mut bad = dangers(cfg, name, risks);
    // Un docker de plus avec ces paramètres : il faut le savoir en signant.
    if p["new"] == true && n.extra() {
        bad.push("les paramètres en plus gardés dans ce template".into());
    }
    if !bad.is_empty() && p["allow_dangerous"] != true {
        return Err(format!("refusé sans signature critique : {}", bad.join(" ; ")).into());
    }
    let net = &form.network;
    if !net.starts_with("container:") && !networks(cfg).await.iter().any(|x| x.eq_ignore_ascii_case(net)) {
        return Err(format!("réseau inconnu : {net}").into());
    }
    Ok(n)
}

async fn pull(image: &str) -> Result<String, BoxError> {
    let o = exec::run("docker", &["pull", "--", image], 1800).await;
    if o.ok { Ok(o.text()) } else { Err(format!("image impossible à télécharger, rien n'a été changé.\n{}", o.text()).into()) }
}

async fn image_id(image: &str) -> String {
    exec::run("docker", &["image", "inspect", "-f", "{{.Id}}", "--", image], 20).await.stdout.trim().to_owned()
}

/// L'image demandée : déjà là si elle vient d'un fichier, sinon téléchargée.
async fn fetch(image: &str, p: &Value) -> Result<String, BoxError> {
    if p["local"] != true {
        return pull(image).await;
    }
    if image_id(image).await.is_empty() {
        return Err("cette image n'était pas dans le fichier : rien n'a été changé".into());
    }
    Ok(String::new())
}

async fn change(cfg: &Config, name: &str, p: &Value, form: &Form) -> Result<(Value, String), BoxError> {
    let was = state(cfg, name).await.ok_or("conteneur inconnu")?;
    if was["unraid"] != true {
        return Err("ce docker n'a pas été créé par la page Docker d'Unraid".into());
    }
    let (file, text, old) = find(cfg, name)?;
    if p["sha256"].as_str() != Some(&print(&text)) {
        return Err("ce docker a été changé entre-temps : rouvre sa config".into());
    }
    if !old.recent() {
        return Err("modèle trop ancien : ouvre ce docker dans Unraid et clique une fois sur Apply".into());
    }
    let new = check(cfg, name, p, form, Some(&old)).await?;
    // Un fichier peut porter le même nom d'image, avec un autre contenu.
    let other = p["local"] == true && image_id(&new.image()).await != was["image_id"].as_str().unwrap_or("");
    if new == old && !other {
        return Err("rien à changer".into());
    }
    // Un dossier déjà écrit dans Unraid reste comme il est.
    let had = old.paths();
    let dirs: Vec<String> = new.paths().into_iter().filter(|p| !had.contains(p)).collect();
    folders::missing(Path::new(folders::TOP), &dirs)?;
    // L'image d'abord : une image introuvable ne doit rien arrêter.
    let mut out = if new.image() == old.image() && !other { String::new() } else { fetch(&new.image(), p).await? };
    let run = was["state"] == "running";
    let dirs = folders::make(Path::new(folders::TOP), &dirs)?;
    write_atomic(&file.with_extension(KEEP), text.as_bytes(), 0o600)?;
    write_atomic(&file, new.text().as_bytes(), 0o600)?;
    let Err(why) = remake(cfg, name, Some(&was), run).await else {
        out += &format!("{name} : refait par Unraid avec sa nouvelle config\n");
        out += &told(&dirs);
        return Ok((json!({}), out));
    };
    // Retour à ce qui marchait.
    write_atomic(&file, text.as_bytes(), 0o600)?;
    if other && let Some(id) = was["image_id"].as_str().filter(|i| i.starts_with("sha256:")) {
        exec::run("docker", &["tag", id, &old.image()], 30).await;
    }
    let now = state(cfg, name).await;
    let back = now.as_ref().is_some_and(|c| c["id"] == was["id"] && c["state"] == was["state"]) || remake(cfg, name, now.as_ref(), run).await.is_ok();
    folders::undo(&dirs);
    let end = if back {
        "L'ancienne configuration est revenue."
    } else {
        "ATTENTION : l'ancienne configuration n'a pas pu être relancée. Son modèle est remis : page Docker d'Unraid, clique sur ce docker, « Edit », puis « Apply »."
    };
    Err(format!("{why}\n\n{end}").into())
}

async fn create(cfg: &Config, name: &str, p: &Value, form: &Form) -> Result<(Value, String), BoxError> {
    if docker::exists(&cfg.docker_socket, name).await || stacks::find(cfg, name).is_some() {
        return Err("ce nom est déjà pris".into());
    }
    let base = match p["from"].as_str() {
        Some(id) => {
            let x = by_mark(cfg, id)?;
            if p["sha256"].as_str() != Some(&print(&x.1)) {
                return Err("ce template a été changé entre-temps : rouvre-le".into());
            }
            if !x.2.recent() {
                return Err("template trop ancien : ouvre-le une fois dans Unraid".into());
            }
            Some(x)
        }
        None => None,
    };
    let d = dir(cfg);
    let file = d.join(format!("my-{name}.xml"));
    // La clé USB ne distingue pas les majuscules.
    let lower = format!("my-{name}.xml").to_ascii_lowercase();
    // Reprendre un docker enlevé : son propre template n'est pas un obstacle.
    let own = base.as_ref().filter(|b| b.2.title() == name).map(|b| b.0.clone());
    let taken = std::fs::read_dir(&d)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().to_ascii_lowercase() == lower && own.as_ref() != Some(&e.path()));
    let named = all(cfg).unwrap_or_default().iter().filter(|x| x.2.title() == name && own.as_ref() != Some(&x.0)).count();
    if taken || named > 0 {
        return Err("Unraid garde déjà un modèle de ce nom : choisis-en un autre, ou supprime l'ancien dans Unraid".into());
    }
    let file = own.unwrap_or(file);
    let new = check(cfg, name, p, form, base.as_ref().map(|b| &b.2)).await?;
    folders::missing(Path::new(folders::TOP), &new.paths())?;
    let mut out = fetch(&new.image(), p).await?;
    let dirs = folders::make(Path::new(folders::TOP), &new.paths())?;
    let was = std::fs::read(&file).ok();
    std::fs::create_dir_all(&d)?;
    write_atomic(&file, new.text().as_bytes(), 0o600)?;
    let made = remake(cfg, name, None, true).await;
    if state(cfg, name).await.is_none() {
        // Rien n'a été créé : la clé USB revient comme avant.
        let _ = match was {
            Some(t) => write_atomic(&file, &t, 0o600),
            None => std::fs::remove_file(&file),
        };
        folders::undo(&dirs);
        return Err(made.err().unwrap_or_default().into());
    }
    out += &told(&dirs);
    if p["start"] == true
        && let Err(e) = autostart(Path::new(START), name)
    {
        out += &format!("démarrage avec l'array non réglé : {e}\n");
    }
    // Il reste là même s'il ne démarre pas : ses journaux disent quoi corriger.
    Ok((made.err().map_or(json!({}), |w| json!({"warn": w})), out))
}

fn told(dirs: &[PathBuf]) -> String {
    dirs.iter().map(|d| format!("dossier créé : {}\n", d.display())).collect()
}

/// Comme la page d'Unraid : une ligne de plus à la fin.
fn autostart(file: &Path, name: &str) -> std::io::Result<()> {
    let mut t = std::fs::read_to_string(file).unwrap_or_default();
    if t.lines().any(|l| l.split(' ').next() == Some(name)) {
        return Ok(());
    }
    if !t.is_empty() && !t.ends_with('\n') {
        t.push('\n');
    }
    t += &format!("{name}\n");
    write_atomic(file, t.as_bytes(), 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_its_own_folder_is_calm() {
        let cfg: Config = serde_json::from_value(json!({"agent_id": "demo", "mode": "unraid", "listen": "127.0.0.1:8130", "allowed_ips": ["127.0.0.1"], "actions_enabled": true, "bind_roots": ["/mnt/user/films"]})).unwrap();
        let ask = |p: &str| dangers(&cfg, "Appli", vec![Risk::Path(p.into())]).len();
        for p in ["/mnt/user/appdata/appli", "/mnt/user/appdata/Appli/config", "/mnt/user/films/a"] {
            assert_eq!(ask(p), 0, "{p}");
        }
        for p in [
            "/",
            "/mnt/user",
            "/mnt/user/appdata",
            "/mnt/user/appdata/",
            "/mnt/user/appdata/autre",
            "/boot",
            "/var/run/docker.sock",
            "/mnt/user/appdata/appli/../autre",
            "/etc",
        ] {
            assert_eq!(ask(p), 1, "{p}");
        }
        assert_eq!(dangers(&cfg, "a", vec![Risk::Privileged, Risk::Device("/dev/dri".into()), Risk::Network("host".into())]).len(), 3);
    }

    #[test]
    fn autostart_adds_one_line() {
        let f = std::env::temp_dir().join(format!("start-{}", infra_common::util::nonce()));
        std::fs::write(&f, "un 10\ndeux").unwrap();
        autostart(&f, "trois").unwrap();
        autostart(&f, "un").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "un 10\ndeux\ntrois\n");
        std::fs::remove_file(&f).unwrap();
    }

    /// Avec le vrai programme d'Unraid et un vrai Docker : voir tests/e2e/tower.sh.
    #[tokio::test]
    #[ignore = "demande les programmes d'Unraid et Docker"]
    async fn with_the_real_unraid_scripts() {
        let cfg: Config = serde_json::from_value(json!({
            "agent_id": "demo", "mode": "unraid", "listen": "127.0.0.1:8130", "allowed_ips": ["127.0.0.1"], "actions_enabled": true,
            "docker_socket": "/var/run/docker.sock", "boot_config_dir": "/boot/config",
        }))
        .unwrap();
        assert!(able(&cfg));
        let up = |n: &'static str| state(&cfg, n);
        let env = async |n: &str| exec::run("docker", &["inspect", "-f", "{{json .Config.Env}} {{json .HostConfig}}", n], 20).await.stdout;
        let port = |v: &str| json!({"kind": "Port", "name": "Page", "target": "80", "value": v, "mode": "tcp"});
        let made = json!({"image": "demo:1", "network": "bridge", "fields": [
            port("8085"),
            {"kind": "Path", "name": "Config", "target": "/config", "value": "/mnt/user/appdata/essai", "mode": "rw"},
            {"kind": "Variable", "name": "Mot", "target": "PASS", "value": "a&b <\"'$(touch /pwned)`x`", "hidden": true},
        ]});
        // Ajout, avec des signes piégés.
        let (r, out) = apply(&cfg, "essai", &json!({"new": true, "start": true, "form": made})).await.unwrap();
        assert!(r["warn"].is_null() && !out.contains("touch /pwned"), "{r} {out}");
        let c = up("essai").await.unwrap();
        assert!(c["state"] == "running" && c["unraid"] == true, "{c}");
        let e = env("essai").await;
        assert!(e.contains(r#"PASS=a&b <\"'$(touch /pwned)`x`"#) || e.contains("PASS=a\\u0026b"), "{e}");
        assert!(!Path::new("/pwned").exists() && e.contains("/mnt/user/appdata/essai:/config:rw") && e.contains("8085"), "{e}");
        // Son dossier, créé comme le fait Unraid ; un chemin perdu au redémarrage est refusé avant tout.
        let m = std::fs::metadata("/mnt/user/appdata/essai").unwrap();
        assert!(out.contains("dossier créé : /mnt/user/appdata/essai") && std::os::unix::fs::MetadataExt::uid(&m) == 99, "{out}");
        for (p, danger) in [("/appdata/tv", true), ("/mnt/absent/tv", true), ("/mnt/user/appdata/refus/x", false)] {
            let image = if danger { "demo:1" } else { "absente:9" };
            let f = json!({"image": image, "network": "bridge", "fields": [{"kind": "Path", "name": "C", "target": "/c", "value": p, "mode": "rw"}]});
            let e = apply(&cfg, "refus", &json!({"new": true, "allow_dangerous": true, "form": f})).await.unwrap_err().to_string();
            assert!(!danger || e.contains("n'existe pas sur Unraid"), "{p} {e}");
            assert!(!Path::new(p).exists() && up("refus").await.is_none(), "{p}");
        }
        assert!(std::fs::read_to_string(START).unwrap().lines().any(|l| l == "essai"));
        assert!(apply(&cfg, "essai", &json!({"new": true, "form": made})).await.is_err(), "nom déjà pris");
        // Changé : un autre port, et le mot de passe jamais montré reste.
        let v = view(&cfg, Some("essai")).await.unwrap();
        assert!(!v.to_string().contains("pwned") && v["networks"].to_string().contains("bridge"), "{v}");
        let edit = |p: &str| {
            json!({"image": "demo:1", "network": "bridge", "fields": [
                {"i": 0, "kind": "Port", "name": "Page", "target": "80", "value": p, "mode": "tcp"},
                {"i": 1, "kind": "Path", "name": "Config", "target": "/config", "value": "/mnt/user/appdata/essai", "mode": "rw"},
                {"i": 2, "kind": "Variable", "name": "Mot", "target": "PASS", "hidden": true},
            ]})
        };
        assert!(apply(&cfg, "essai", &json!({"sha256": "0", "form": edit("8086")})).await.is_err(), "ancienne version du modèle");
        apply(&cfg, "essai", &json!({"sha256": v["sha256"], "form": edit("8086")})).await.unwrap();
        let e = env("essai").await;
        assert!(e.contains("8086") && !e.contains("8085") && e.contains("pwned"), "{e}");
        // Port déjà pris : l'ancien revient, en marche.
        let v = view(&cfg, Some("essai")).await.unwrap();
        let bad = apply(&cfg, "essai", &json!({"sha256": v["sha256"], "form": edit("8099")})).await.unwrap_err().to_string();
        assert!(bad.contains("L'ancienne configuration est revenue") && bad.contains("port is already allocated"), "{bad}");
        assert!(up("essai").await.unwrap()["state"] == "running" && env("essai").await.contains("8086"));
        assert_eq!(view(&cfg, Some("essai")).await.unwrap()["sha256"], v["sha256"]);
        // Une image qui s'arrête aussitôt : pareil.
        let mut f = edit("8086");
        f["image"] = "tombe:1".into();
        let bad = apply(&cfg, "essai", &json!({"sha256": v["sha256"], "form": f})).await.unwrap_err().to_string();
        assert!(bad.contains("L'ancienne configuration est revenue"), "{bad}");
        assert!(up("essai").await.unwrap()["image"].as_str().unwrap().contains("demo:1"));
        // Arrêté avant : il le reste.
        exec::run("docker", &["stop", "-t", "1", "essai"], 60).await;
        apply(&cfg, "essai", &json!({"sha256": v["sha256"], "form": edit("8087")})).await.unwrap();
        assert_ne!(up("essai").await.unwrap()["state"], "running");
        // Dangereux sans signature critique, image inconnue : rien n'est créé.
        for f in [
            json!({"image": "demo:1", "network": "bridge", "privileged": true, "fields": []}),
            json!({"image": "absente:9", "network": "bridge", "fields": []}),
            json!({"image": "demo:1", "network": "nulle", "fields": []}),
        ] {
            assert!(apply(&cfg, "autre", &json!({"new": true, "form": f})).await.is_err());
        }
        assert!(up("autre").await.is_none() && find(&cfg, "autre").is_err());
        let v = view(&cfg, Some("ancien")).await.unwrap();
        assert!(v["extra"] == true && !v.to_string().contains("--memory"), "{v}");
        // Un docker d'Unraid qui démarre ailleurs garde ses paramètres en plus.
        let f = json!({"image": "demo:1", "network": "bridge", "fields": [{"kind": "Label", "name": "x", "target": "x.y", "value": "z"}]});
        apply(&cfg, "ancien", &json!({"sha256": v["sha256"], "form": f})).await.unwrap();
        assert!(env("ancien").await.contains("\"Memory\":134217728"));

        // Enlevé, puis repris de son template : même fichier, mot de passe gardé et jamais montré.
        exec::run("docker", &["rm", "-f", "essai"], 60).await;
        let l = view(&cfg, None).await.unwrap()["saved"].clone();
        let of = |n: &str| l.as_array().unwrap().iter().find(|x| x["name"] == n).unwrap().clone();
        assert!(of("essai")["used"] == false && of("ancien")["used"] == true && !l.to_string().contains(".xml"), "{l}");
        let id = of("essai")["id"].as_str().unwrap().to_owned();
        let v = saved(&cfg, &id).await.unwrap();
        assert!(!v.to_string().contains("pwned") && saved(&cfg, "../../boot").await.is_err(), "{v}");
        let ask = |sha: &Value, f: Value| json!({"new": true, "from": id, "sha256": sha, "form": f});
        assert!(apply(&cfg, "essai", &ask(&json!("0"), edit("8086"))).await.is_err(), "template changé entre-temps");
        apply(&cfg, "essai", &ask(&v["sha256"], edit("8086"))).await.unwrap();
        assert!(env("essai").await.contains("pwned") && up("essai").await.unwrap()["state"] == "running");
        assert_eq!(all(&cfg).unwrap().iter().filter(|x| x.2.title() == "essai").count(), 1);
        // Un deuxième sous un autre nom, sans toucher au premier.
        let v = saved(&cfg, &id).await.unwrap();
        let mut f = edit("8090");
        f["fields"][1]["value"] = "/mnt/user/appdata/double".into();
        apply(&cfg, "double", &ask(&v["sha256"], f)).await.unwrap();
        assert!(up("double").await.is_some() && saved(&cfg, &id).await.unwrap()["sha256"] == v["sha256"]);
        // Des paramètres en plus gardés dans le template : signature critique.
        let id2 = of("ancien")["id"].clone();
        let v2 = saved(&cfg, id2.as_str().unwrap()).await.unwrap();
        let f = json!({"image": "demo:1", "network": "bridge", "fields": []});
        let mut p = json!({"new": true, "from": id2, "sha256": v2["sha256"], "form": f});
        assert!(apply(&cfg, "ancien2", &p).await.unwrap_err().to_string().contains("paramètres en plus"));
        p["allow_dangerous"] = true.into();
        apply(&cfg, "ancien2", &p).await.unwrap();
        assert!(env("ancien2").await.contains("\"Memory\":134217728"));

        // Image prise dans un fichier : jamais téléchargée ; absente, rien n'est créé.
        let f = json!({"image": "absente:9", "network": "bridge", "fields": []});
        assert!(apply(&cfg, "autre", &json!({"new": true, "local": true, "form": f})).await.unwrap_err().to_string().contains("pas dans le fichier"));
        assert!(up("autre").await.is_none() && find(&cfg, "autre").is_err());
        // Un nouveau fichier du même nom, qui ne démarre pas : l'ancienne image revient sous ce nom.
        let was = up("essai").await.unwrap();
        exec::run("docker", &["tag", "tombe:1", "demo:1"], 30).await;
        let v = view(&cfg, Some("essai")).await.unwrap();
        let bad = apply(&cfg, "essai", &json!({"local": true, "sha256": v["sha256"], "form": edit("8086")})).await.unwrap_err().to_string();
        assert!(bad.contains("L'ancienne configuration est revenue"), "{bad}");
        assert!(up("essai").await.unwrap()["image_id"] == was["image_id"] && json!(image_id("demo:1").await) == was["image_id"]);
        // Et un bon : le docker l'utilise.
        exec::run("docker", &["tag", "bon:2", "demo:1"], 30).await;
        apply(&cfg, "essai", &json!({"local": true, "sha256": v["sha256"], "form": edit("8086")})).await.unwrap();
        assert!(up("essai").await.unwrap()["image_id"] != was["image_id"]);
    }
}
