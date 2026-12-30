// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Ce qu'un docker laisse derrière lui : volumes, dossiers et image. Le service
//! réseau s'en sert pour montrer la liste, la partie root pour la **recalculer**
//! avant d'effacer : rien de ce qu'un autre docker utilise, ni du système, n'est
//! jamais effacé, même si quelqu'un l'a signé.
use crate::config::{Config, Mode};
use crate::{docker, exec, stacks};
use infra_common::http::BoxError;
use infra_common::util::{mkdir, now, stamp};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MAX_ITEMS: usize = 100;

/// Une chose qui peut être effacée avec le docker.
#[derive(Debug, Clone)]
pub struct Item {
    /// `volume`, `dir` ou `image`.
    pub kind: &'static str,
    pub id: String,
    /// Nom à montrer.
    pub name: String,
    pub size: Option<u64>,
    /// Une partie n'a pas pu être lue : la taille est un minimum.
    pub more: bool,
    /// Vide si l'effacement est permis, sinon pourquoi il ne l'est pas.
    pub why: String,
    /// Dossier hors des dossiers autorisés, ou image introuvable sur Internet.
    pub care: bool,
}

impl Item {
    fn new(kind: &'static str, id: String, name: String) -> Self {
        Self { kind, id, name, size: None, more: false, why: String::new(), care: false }
    }
    pub fn key(&self) -> String {
        format!("{}:{}", self.kind, self.id)
    }
    fn json(&self) -> Value {
        json!({"key": self.key(), "kind": self.kind, "name": self.name, "size": self.size, "more": self.more, "why": self.why, "care": self.care})
    }
}

/// Un docker seul, ou une stack entière.
#[derive(Clone, Copy)]
pub enum What<'a> {
    Container(&'a str),
    Stack(&'a str),
}

const NEVER: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/proc",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var/run",
    "/var/log",
    "/var/cache",
    "/var/backups",
    "/var/spool",
    "/var/local",
    "/var/tmp",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/infra-agent",
    "/var/lib/infra-agent-root",
    "/var/lib/systemd",
    "/var/lib/dpkg",
    "/var/lib/apt",
    "/root",
    "/lost+found",
];

/// Le système, Docker ou l'agent : jamais effacé, et jamais montré comme un reste.
pub fn system(p: &Path, cfg: &Config) -> bool {
    let own = [&cfg.state_dir, &cfg.root_dir, &cfg.docker_socket];
    p.components().count() < 3
        || p.extension().is_some_and(|e| e == "sock")
        || NEVER.iter().any(|n| p.starts_with(n))
        || own.iter().any(|o| p.starts_with(o) || o.starts_with(p))
        // Le dossier d'une personne, ou la racine des données d'un NAS.
        || (p.components().count() == 3 && (p.starts_with("/home") || p.starts_with("/var")))
        || ["/var/lib", "/mnt/user", "/mnt/user0", "/mnt/cache"].iter().any(|n| Path::new(n) == p)
}

/// L'un contient l'autre, ou c'est le même.
fn meet(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Le même dossier, vu par deux chemins. Sur Unraid, `/mnt/user`, `/mnt/cache`
/// et `/mnt/disk1` montrent les mêmes fichiers ; ailleurs, un montage peut en
/// faire autant.
fn alike(a: &Path, b: &Path, unraid: bool) -> bool {
    let share = |p: &Path| p.strip_prefix("/mnt").ok().map(|r| r.components().skip(1).collect::<PathBuf>()).filter(|r| r.components().count() > 0);
    let id = |p: &Path| p.metadata().ok().map(|m| (m.dev(), m.ino()));
    meet(a, b) || (unraid && share(a).zip(share(b)).is_some_and(|(a, b)| meet(&a, &b))) || id(a).is_some_and(|x| id(b) == Some(x))
}

/// Vrai chemin, si on peut le lire. Sans droits root, un dossier privé ne se
/// résout pas : le chemin tel que Docker le donne sert alors de nom.
fn real(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

/// Disques et partages montés sur cette machine.
fn mounted() -> Vec<PathBuf> {
    let t = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    t.lines().filter_map(|l| l.split(' ').nth(4)).map(|p| PathBuf::from(p.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\"))).collect()
}

/// Place prise par un dossier, en un temps borné, sans suivre les liens ni
/// changer de disque. Vrai : tout n'a pas pu être lu.
fn weigh(p: &Path, until: Instant) -> (u64, bool) {
    let (mut sum, mut more, mut todo) = (0u64, false, vec![p.to_path_buf()]);
    let dev = p.symlink_metadata().map(|m| m.dev()).ok();
    let mut seen = BTreeSet::new();
    while let Some(p) = todo.pop() {
        if Instant::now() > until {
            return (sum, true);
        }
        let Ok(m) = p.symlink_metadata() else {
            more = true;
            continue;
        };
        if Some(m.dev()) != dev || (m.nlink() > 1 && m.is_file() && !seen.insert(m.ino())) {
            continue;
        }
        sum += m.blocks() * 512;
        if m.is_dir() {
            match std::fs::read_dir(&p) {
                Ok(d) => todo.extend(d.flatten().map(|e| e.path())),
                Err(_) => more = true,
            }
        }
    }
    (sum, more)
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn sources<'a>(c: &'a Value, kind: &'a str) -> impl Iterator<Item = &'a Value> {
    c["mounts"].as_array().into_iter().flatten().filter(move |m| m["type"] == kind)
}

/// Tout ce que ce docker ou cette stack utilise, avec ce qui interdit de
/// l'effacer. Une erreur de lecture arrête tout : dans le doute, rien.
pub async fn items(cfg: &Config, what: What<'_>, sizes: bool) -> Result<Vec<Item>, BoxError> {
    let sock = &cfg.docker_socket;
    let all = docker::containers(sock).await?;
    // `containers` saute un conteneur qui disparaît pendant la lecture : on
    // vérifie que tous sont là, sinon l'un d'eux pourrait être oublié.
    if docker::get_json(sock, "/containers/json?all=1").await?.as_array().is_none_or(|l| l.len() != all.len()) {
        return Err("la liste des conteneurs change en ce moment : réessaie".into());
    }
    let every = stacks::discover(cfg);
    let (mine, stack) = match what {
        What::Container(n) => (all.iter().filter(|c| c["name"] == n).collect::<Vec<_>>(), None),
        What::Stack(n) => {
            let s = every.iter().find(|s| s.name == n).ok_or("stack inconnue")?;
            (all.iter().filter(|c| stacks::same_dir(c, &s.dir)).collect(), Some(s))
        }
    };
    if mine.is_empty() && stack.is_none() {
        return Err("conteneur inconnu".into());
    }
    let others: Vec<&Value> = all.iter().filter(|c| !mine.iter().any(|m| m["id"] == c["id"])).collect();
    let user = |f: &dyn Fn(&Value) -> bool| others.iter().find(|c| f(c)).map(|c| format!("utilisé aussi par {}", text(&c["name"])));
    let mut out = Vec::new();

    // Volumes Docker : ceux des conteneurs, et ceux que la stack a créés.
    let known = docker::get_json(sock, "/volumes").await?;
    let known: Vec<&Value> = known["Volumes"].as_array().into_iter().flatten().collect();
    let mut names: BTreeSet<&str> = mine.iter().flat_map(|c| sources(c, "volume")).map(|m| text(&m["name"])).collect();
    if stack.is_some() {
        let projects: BTreeSet<&str> = mine.iter().map(|c| text(&c["project"])).filter(|p| !p.is_empty()).collect();
        names.extend(known.iter().filter(|v| projects.contains(text(&v["Labels"]["com.docker.compose.project"]))).map(|v| text(&v["Name"])));
    }
    let weights = if sizes && !names.is_empty() { docker::get_json(sock, "/system/df?type=volume").await.unwrap_or_default() } else { Value::Null };
    for n in names.into_iter().filter(|n| !n.is_empty()) {
        let mut i = Item::new("volume", n.into(), n.into());
        i.size = weights["Volumes"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|v| v["Name"] == n)
            .and_then(|v| v["UsageData"]["Size"].as_i64())
            .and_then(|s| u64::try_from(s).ok());
        // Un autre docker peut aussi y entrer par son chemin sur le disque.
        let at = known.iter().find(|v| v["Name"] == n).map(|v| PathBuf::from(text(&v["Mountpoint"]))).filter(|p| p.is_absolute());
        let inside = |m: &Value| at.as_ref().is_some_and(|a| Path::new(text(&m["source"])).starts_with(a));
        i.why = user(&|c| sources(c, "volume").any(|m| m["name"] == n) || sources(c, "bind").any(inside)).unwrap_or_default();
        out.push(i);
    }

    // Dossiers de la machine.
    let disks = mounted();
    let mut dirs: BTreeSet<PathBuf> = mine.iter().flat_map(|c| sources(c, "bind")).map(|m| real(Path::new(text(&m["source"])))).collect();
    let home = stack.map(|s| real(&s.dir));
    if let Some(h) = &home {
        dirs.retain(|d| !d.starts_with(h));
        dirs.insert(h.clone());
    }
    // Un dossier déjà compté dans un autre n'est pas répété.
    let whole = dirs.clone();
    dirs.retain(|d| !whole.iter().any(|w| w != d && d.starts_with(w) && !system(w, cfg)));
    let until = Instant::now() + Duration::from_secs(8);
    let roots: Vec<PathBuf> = cfg.tunable.stack_roots.iter().chain(&cfg.tunable.bind_roots).map(|r| real(r)).collect();
    for d in dirs.into_iter().filter(|d| !system(d, cfg)) {
        let name = d.to_string_lossy().into_owned();
        let mut i = Item::new("dir", name.clone(), name);
        let taken = user(&|c| sources(c, "bind").any(|m| alike(&real(Path::new(text(&m["source"]))), &d, cfg.mode == Mode::Unraid)));
        let other = every.iter().find(|s| meet(&real(&s.dir), &d) && stack.is_none_or(|x| x.name != s.name));
        i.why = if d.to_str().is_none() || !crate::config::clean_path(&d) {
            "nom de dossier illisible".into()
        } else if let Some(u) = taken {
            u
        } else if let Some(s) = other.filter(|s| !d.starts_with(real(&s.dir)) || d == real(&s.dir) || !mine.iter().any(|c| stacks::same_dir(c, &s.dir))) {
            format!("contient la stack {}", s.name)
        } else if stack.is_none() && every.iter().any(|s| real(&s.file) == d || real(&s.dir.join(".env")) == d) {
            "fichier de réglages d'une stack".into()
        } else if disks.iter().any(|m| m.starts_with(&d)) {
            "un disque ou un partage est monté dedans".into()
        } else if roots.iter().any(|r| r.starts_with(&d)) {
            "contient d'autres stacks".into()
        } else if home.as_ref() == Some(&d) && !cfg.tunable.stack_roots.iter().any(|r| d.parent() == Some(&real(r))) {
            "ce dossier n'est pas dans une racine de stacks".into()
        } else {
            String::new()
        };
        i.care = !roots.iter().any(|r| d.starts_with(r));
        out.push(i);
    }
    if sizes {
        out = tokio::task::spawn_blocking(move || {
            for i in out.iter_mut().filter(|i| i.kind == "dir") {
                let (n, more) = weigh(Path::new(&i.id), until);
                (i.size, i.more) = ((n > 0 || !more).then_some(n), more);
            }
            out
        })
        .await?;
    }

    // Images.
    let images: BTreeSet<&str> = mine.iter().map(|c| text(&c["image_id"])).filter(|i| !i.is_empty()).collect();
    for id in images {
        let c = mine.iter().find(|c| c["image_id"] == id).ok_or("image")?;
        let info = docker::get_json(sock, &format!("/images/{id}/json")).await.unwrap_or_default();
        let mut i = Item::new("image", id.into(), text(&c["image"]).into());
        i.size = info["Size"].as_u64();
        i.why = user(&|c| c["image_id"] == id).unwrap_or_default();
        // Jamais venue d'un registre : elle ne se retélécharge pas.
        i.care = info["RepoDigests"].as_array().is_none_or(Vec::is_empty) || cfg.is_local_image(text(&c["image"]));
        out.push(i);
    }
    out.truncate(MAX_ITEMS);
    Ok(out)
}

/// Réponse du service : la liste, à relire et à signer.
pub async fn report(cfg: &Config, what: What<'_>) -> Result<Value, BoxError> {
    Ok(json!({"items": items(cfg, what, true).await?.iter().map(Item::json).collect::<Vec<_>>()}))
}

/// Choisit parmi ce qui existe : `true` prend tout ce qui est permis, une liste
/// prend exactement ces éléments, et refuse tout si l'un d'eux ne l'est pas.
pub fn pick(list: &[Item], data: &Value) -> Result<Vec<Item>, BoxError> {
    match data {
        Value::Bool(true) => Ok(list.iter().filter(|i| i.why.is_empty() && i.kind != "image" && !i.care).cloned().collect()),
        Value::Bool(false) => Ok(vec![]),
        Value::Array(l) if l.len() <= MAX_ITEMS => l
            .iter()
            .map(|k| {
                let i = list.iter().find(|i| *k == i.key().as_str()).ok_or_else(|| format!("{} : ce docker ne s'en sert pas (plus)", text(k)))?;
                if i.why.is_empty() { Ok(i.clone()) } else { Err(format!("{} : {}", i.name, i.why).into()) }
            })
            .collect(),
        _ => Err("data : vrai, faux ou une liste".into()),
    }
}

/// Copie des volumes et dossiers choisis dans une archive que seul root lit.
/// Les conteneurs sont déjà arrêtés : rien ne change pendant la copie.
pub async fn backup(cfg: &Config, name: &str, chosen: &[Item]) -> Result<Option<Value>, BoxError> {
    let mut paths = Vec::new();
    for i in chosen {
        match i.kind {
            "dir" => paths.push(PathBuf::from(&i.id)),
            "volume" => {
                let v = docker::get_json(&cfg.docker_socket, "/volumes").await?;
                let v = v["Volumes"].as_array().into_iter().flatten().find(|v| v["Name"] == i.id.as_str()).cloned().unwrap_or_default();
                let own = v["Driver"] == "local" && v["Options"].as_object().is_none_or(serde_json::Map::is_empty);
                let p = v["Mountpoint"].as_str().filter(|_| own).ok_or_else(|| format!("{} : ce volume est ailleurs, il ne se sauvegarde pas ici", i.name))?;
                paths.push(p.into());
            }
            _ => {}
        }
    }
    if paths.is_empty() {
        return Ok(None);
    }
    let dir = cfg.root_dir.join("backups");
    mkdir(&dir, 0o700)?;
    let l = paths.clone();
    let need = tokio::task::spawn_blocking(move || {
        let until = Instant::now() + Duration::from_secs(300);
        l.iter().map(|p| weigh(p, until)).fold((0, false), |a, b| (a.0 + b.0, a.1 | b.1))
    })
    .await?;
    let free = exec::run("df", &["-B1", "--output=avail", dir.to_str().ok_or("chemin")?], 10).await;
    let free: u64 = free.stdout.lines().nth(1).and_then(|l| l.trim().parse().ok()).ok_or("place libre inconnue")?;
    if need.1 || need.0 + (1 << 30) > free {
        return Err("pas assez de place sur la machine pour cette sauvegarde : rien n'a changé".into());
    }
    let file = dir.join(format!("{name}-{}.tar.gz", stamp(now())));
    // Créé avant, lisible par root seul : une archive contient des mots de passe.
    let f = std::fs::OpenOptions::new().write(true).create_new(true).open(&file)?;
    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let to = file.to_str().ok_or("chemin")?;
    let mut args = vec!["-C", "/", "--numeric-owner", "--one-file-system", "-czf", to, "--"];
    let rel: Vec<String> = paths.iter().map(|p| p.to_string_lossy().trim_start_matches('/').to_owned()).collect();
    args.extend(rel.iter().map(String::as_str));
    let o = exec::run("tar", &args, 7200).await;
    if !o.ok {
        let _ = std::fs::remove_file(&file);
        return Err(format!("sauvegarde impossible, rien n'a changé : {}", o.text().trim()).into());
    }
    Ok(Some(json!({"file": to, "size": std::fs::metadata(&file)?.len()})))
}

/// Efface ce qui a été choisi, une fois les conteneurs retirés. Rend ce qui n'a
/// pas pu l'être.
pub async fn wipe(cfg: &Config, chosen: &[Item]) -> (Vec<String>, String) {
    let (mut bad, mut out) = (Vec::new(), String::new());
    for i in chosen {
        let o = match i.kind {
            "volume" => exec::run("docker", &["volume", "rm", "--", &i.id], 120).await,
            "image" => {
                let info = docker::get_json(&cfg.docker_socket, &format!("/images/{}/json", i.id)).await.unwrap_or_default();
                let tags: Vec<&str> = info["RepoTags"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|t| !t.contains("<none>")).collect();
                let mut args = vec!["rmi", "--"];
                if tags.is_empty() {
                    args.push(&i.id)
                } else {
                    args.extend(tags)
                }
                exec::run("docker", &args, 300).await
            }
            _ => {
                let p = PathBuf::from(&i.id);
                // Le chemin signé doit toujours mener au même endroit, sans lien.
                let same = p.canonicalize().is_ok_and(|r| r == p) && !system(&p, cfg) && !mounted().iter().any(|m| m.starts_with(&p));
                let r = if !same {
                    Err(std::io::Error::other("ce dossier a changé"))
                } else if p.is_dir() {
                    tokio::task::spawn_blocking(move || std::fs::remove_dir_all(p)).await.unwrap_or_else(|e| Err(std::io::Error::other(e)))
                } else {
                    std::fs::remove_file(p)
                };
                match r {
                    Ok(()) => out += &format!("{} effacé\n", i.name),
                    Err(e) => bad.push(format!("{} : {e}", i.name)),
                }
                continue;
            }
        };
        if o.ok {
            out += &o.text();
        } else {
            bad.push(format!("{} : {}", i.name, o.text().trim()));
        }
    }
    (bad, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_paths_are_never_offered() {
        let c = crate::config::sample();
        for p in [
            "/",
            "/opt",
            "/srv",
            "/etc/nginx",
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/var/lib/docker/volumes",
            "/var/lib/docker",
            "/usr/share/zoneinfo",
            "/home/ana",
            "/root/x",
            "/var/lib",
            "/mnt/user",
            "/mnt/user/x/ha.sock",
            "/dev/dri",
            "/proc/1",
            "/var/log/x",
        ] {
            assert!(system(Path::new(p), &c), "{p}");
        }
        for p in ["/opt/app", "/srv/app/data", "/home/ana/app", "/mnt/user/appdata/x", "/var/lib/monapp", "/mnt/disque/films"] {
            assert!(!system(Path::new(p), &c), "{p}");
        }
    }

    #[test]
    fn meeting_paths() {
        let m = |a: &str, b: &str| meet(Path::new(a), Path::new(b));
        assert!(m("/opt/a", "/opt/a") && m("/opt/a/x", "/opt/a") && m("/opt", "/opt/a"));
        assert!(!m("/opt/a", "/opt/ab"));
        let u = |a: &str, b: &str| alike(Path::new(a), Path::new(b), true);
        assert!(u("/mnt/user/appdata/x", "/mnt/cache/appdata/x") && u("/mnt/disk1/appdata", "/mnt/user/appdata/x"));
        assert!(!u("/mnt/user/appdata/x", "/mnt/cache/appdata/y") && !u("/mnt/user/a", "/opt/a"));
        assert!(!alike(Path::new("/mnt/a/x/1"), Path::new("/mnt/b/x/1"), false));
    }

    #[test]
    fn picking() {
        let ok = Item::new("volume", "a".into(), "a".into());
        let taken = Item { why: "utilisé aussi par b".into(), ..Item::new("volume", "b".into(), "b".into()) };
        let image = Item::new("image", "sha256:1".into(), "x:1".into());
        let l = [ok, taken, image];
        let n = |d: Value| pick(&l, &d).map(|l| l.iter().map(Item::key).collect::<Vec<_>>());
        assert_eq!(n(json!(true)).unwrap(), ["volume:a"]);
        assert!(n(json!(false)).unwrap().is_empty());
        assert_eq!(n(json!(["image:sha256:1", "volume:a"])).unwrap(), ["image:sha256:1", "volume:a"]);
        for bad in [json!(["volume:a", "volume:b"]), json!(["dir:/etc"]), json!([1]), json!(null), json!("volume:a"), json!({})] {
            assert!(n(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn weight_does_not_follow_links() {
        let d = std::env::temp_dir().join(format!("w{}", infra_common::util::nonce()));
        std::fs::create_dir_all(d.join("a")).unwrap();
        std::fs::write(d.join("a/f"), vec![1; 100_000]).unwrap();
        std::os::unix::fs::symlink("/usr", d.join("lien")).unwrap();
        let (n, more) = weigh(&d, Instant::now() + Duration::from_secs(5));
        assert!((100_000..1_000_000).contains(&n) && !more, "{n}");
        assert!(weigh(&d, Instant::now() - Duration::from_secs(1)).1);
        std::fs::remove_dir_all(d).unwrap();
    }
}
