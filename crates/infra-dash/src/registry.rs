// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Mises à jour d'images : compare l'empreinte du registre à celle de l'agent.
use crate::app::{App, Shared};
use infra_common::http::{Body, BoxError, Call, Reply, Trust, split_url};
use infra_common::hyper::{Method, StatusCode};
use infra_common::util::now;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, PartialEq)]
pub struct Image {
    pub host: String,
    pub repo: String,
    pub tag: String,
    pub pinned: bool,
}

pub fn parse(image: &str) -> Option<Image> {
    let (name, digest) = image.split_once('@').map_or((image, None), |(n, d)| (n, Some(d)));
    let (name, tag) = match name.rsplit_once(':') {
        Some((n, t)) if !t.contains('/') => (n, t),
        _ => (name, "latest"),
    };
    let (host, repo) = match name.split_once('/') {
        Some((h, r)) if h.contains('.') || h.contains(':') || h == "localhost" => (h.to_owned(), r.to_owned()),
        Some(_) => ("docker.io".into(), name.to_owned()),
        None => ("docker.io".into(), format!("library/{name}")),
    };
    if repo.is_empty() || repo.ends_with('/') {
        return None;
    }
    let ok = |s: &str, extra: &[u8]| !s.is_empty() && s.len() < 256 && s.bytes().all(|c| c.is_ascii_alphanumeric() || extra.contains(&c));
    if !ok(&host, b".:-") || !ok(&repo, b"/._-") || !ok(tag, b"._-") || repo.contains("..") {
        return None;
    }
    let host = if host == "docker.io" || host == "index.docker.io" { "registry-1.docker.io".into() } else { host };
    Some(Image { host, repo, tag: tag.into(), pinned: digest.is_some() })
}

/// `Bearer realm="…",service="…",scope="…"`
fn challenge(h: &str) -> Option<BTreeMap<String, String>> {
    let r = h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer "))?;
    let mut m = BTreeMap::new();
    let mut rest = r;
    while let Some((k, v)) = rest.split_once("=\"") {
        let (v, after) = v.split_once('"')?;
        m.insert(k.trim_matches([',', ' ']).to_owned(), v.to_owned());
        rest = after;
    }
    Some(m)
}

struct Registry<'a> {
    i: &'a Image,
    token: Option<String>,
}

impl Registry<'_> {
    async fn call(&mut self, method: Method, path: &str) -> Result<Reply, BoxError> {
        let u = format!("https://{}/v2/{}/{path}", self.i.host, self.i.repo);
        for _ in 0..2 {
            let mut c = Call { method: method.clone(), body: Body::empty(), ..Call::get(&u) }.header("accept", ACCEPT).timeout(30);
            if let Some(t) = &self.token {
                c = c.header("authorization", format!("Bearer {t}"));
            }
            let r = c.send(&Trust::Public).await?;
            if r.status != StatusCode::UNAUTHORIZED || self.token.is_some() {
                return Ok(r);
            }
            let ch = r.header("www-authenticate").and_then(challenge).ok_or("registre : authentification inconnue")?;
            let realm = ch.get("realm").ok_or("registre : realm absent")?;
            if !split_url(realm)?.0 {
                return Err("registre : realm non chiffré".into());
            }
            let esc = |s: &str| {
                s.bytes()
                    .map(|c| if c.is_ascii_alphanumeric() || b"-._~:/,".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") })
                    .collect::<String>()
            };
            let tu = format!("{realm}?service={}&scope={}", esc(ch.get("service").map_or("", |s| s)), esc(&format!("repository:{}:pull", self.i.repo)));
            let v = Call::get(&tu).timeout(30).send(&Trust::Public).await?.ok()?.json()?;
            self.token = Some(v["token"].as_str().or(v["access_token"].as_str()).ok_or("registre : pas de jeton")?.to_owned());
        }
        Err("registre : accès refusé".into())
    }

    async fn digest(&mut self, tag: &str) -> Result<String, BoxError> {
        let r = self.call(Method::HEAD, &format!("manifests/{tag}")).await?.ok()?;
        r.header("docker-content-digest").filter(|d| d.starts_with("sha256:")).map(str::to_owned).ok_or_else(|| "registre : pas d'empreinte".into())
    }

    async fn tags(&mut self) -> Result<Vec<String>, BoxError> {
        let mut out = Vec::new();
        let mut path = "tags/list?n=1000".to_owned();
        for _ in 0..10 {
            let r = self.call(Method::GET, &path).await?.ok()?;
            let v = r.json()?;
            let n: Vec<String> = v["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(str::to_owned)).collect();
            let Some(last) = n.last().cloned() else { break };
            out.extend(n);
            if r.header("link").is_none_or(|l| !l.contains("next")) || !last.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)) {
                break;
            }
            path = format!("tags/list?n=1000&last={last}");
        }
        Ok(out)
    }
}

/// « v1.37.1-alpine » → (préfixe, nombres, suffixe).
fn shape(t: &str) -> Option<(&str, Vec<u64>, &str)> {
    let start = t.find(|c: char| c.is_ascii_digit())?;
    if !matches!(&t[..start], "" | "v") {
        return None;
    }
    let end = t[start..].find(|c: char| !c.is_ascii_digit() && c != '.').map_or(t.len(), |i| start + i);
    let n = t[start..end].split('.').map(|p| p.parse().ok()).collect::<Option<Vec<u64>>>()?;
    Some((&t[..start], n, &t[end..]))
}

/// Tags plus récents de **même forme** (même suffixe, même nombre de nombres), le
/// plus haut d'abord.
fn newer(cur: &str, all: &[String]) -> Vec<String> {
    let Some((p, n, s)) = shape(cur) else { return vec![] };
    if n.len() < 2 {
        return vec![]; // « 16 » suit déjà les mises à jour mineures
    }
    let mut l: Vec<_> = all
        .iter()
        .filter_map(|t| shape(t).map(|x| (x, t)))
        // Évite les tags de date (2024.01.05) face à une version ordinaire.
        .filter(|((p2, n2, s2), _)| *p2 == p && *s2 == s && n2.len() == n.len() && *n2 > n && (n2[0] < 1000 || n[0] >= 1000))
        .collect();
    l.sort_by(|a, b| b.0.1.cmp(&a.0.1));
    l.into_iter().map(|(_, t)| t.clone()).collect()
}

/// Au plus tant de versions comparées à « latest », pour ménager le registre.
const LOOK: usize = 12;

impl Registry<'_> {
    /// La version à proposer, et si elle est sûre. Des projets publient leurs
    /// versions d'essai avec de simples numéros : seule celle que l'auteur
    /// appelle « latest » est sûrement une version normale.
    async fn stable(&mut self, cur: &str, now: Option<&str>) -> Option<(String, bool)> {
        let l = newer(cur, &self.tags().await.ok()?);
        let top = l.first()?.clone();
        let end = shape(cur).map_or("", |s| s.2).trim_start_matches('-').to_owned();
        let Ok(latest) = self.digest(if end.is_empty() { "latest" } else { &end }).await else { return Some((top, false)) };
        if now == Some(latest.as_str()) {
            return None; // déjà la version normale : le reste, ce sont des essais
        }
        for t in l.iter().take(LOOK) {
            if self.digest(t).await.is_ok_and(|d| d == latest) {
                return Some((t.clone(), true));
            }
        }
        Some((top, false))
    }
}

pub async fn check(image: &str) -> Value {
    let Some(i) = parse(image) else { return json!({"error": "nom d'image illisible"}) };
    if i.pinned {
        return json!({"pinned": true});
    }
    let mut r = Registry { i: &i, token: None };
    let d = r.digest(&i.tag).await;
    let next = if shape(&i.tag).is_some_and(|s| s.1.len() > 1) { r.stable(&i.tag, d.as_deref().ok()).await } else { None };
    let (newer, sure) = next.map_or((None, false), |(t, s)| (Some(t), s));
    match d {
        Ok(d) => json!({"digest": d, "newer": newer, "sure": sure}),
        Err(e) => json!({"error": e.to_string(), "newer": newer, "sure": sure}),
    }
}

/// Toutes les images connues, avec les machines qui les utilisent.
pub fn used(app: &App) -> BTreeMap<String, Vec<Value>> {
    let mut m: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (k, s) in app.live.read().unwrap_or_else(|e| e.into_inner()).iter() {
        let Some(id) = k.strip_prefix("agent:") else { continue };
        let Some(st) = s.data.get("stacks") else { continue };
        let stacks =
            st["stacks"].as_array().into_iter().flatten().flat_map(|x| x["containers"].as_array().into_iter().flatten().map(|c| (x["name"].as_str(), c)));
        for (stack, c) in stacks.chain(st["other"].as_array().into_iter().flatten().map(|c| (None, c))) {
            if let Some(img) = c["image"].as_str() {
                m.entry(img.into()).or_default().push(
                    json!({"machine": id, "stack": stack, "container": c["name"], "digests": c["digests"], "local": c["local_image"], "unraid": c["unraid"]}),
                );
            }
        }
    }
    m
}

pub fn report(app: &App) -> Vec<Value> {
    let known = app.db.all("SELECT image,result,checked FROM images", []).unwrap_or_default();
    used(app)
        .into_iter()
        .map(|(img, uses)| {
            let k = known.iter().find(|k| k["image"] == img.as_str());
            let r: Value = k.and_then(|k| serde_json::from_str(k["result"].as_str()?).ok()).unwrap_or_default();
            // Une image sans empreinte de registre n'a jamais été tirée : locale.
            let local = uses.iter().all(|u| u["local"] == true || u["digests"].as_array().is_none_or(Vec::is_empty));
            let old: Vec<&Value> = uses.iter().filter(|u| r["digest"].as_str().is_some_and(|d| !u["digests"].as_array().into_iter().flatten().any(|x| x.as_str().is_some_and(|x| x.ends_with(d))))).collect();
            let status = if local {
                "local"
            } else if r["pinned"] == true {
                "pinned"
            } else if k.is_none() {
                "unchecked"
            } else if !r["error"].is_null() {
                "error"
            } else if old.is_empty() {
                "current"
            } else {
                "update"
            };
            json!({"image": img, "status": status, "newer": if local { &Value::Null } else { &r["newer"] }, "sure": r["sure"] == true, "error": r["error"], "checked": k.map(|k| k["checked"].clone()), "outdated": old, "uses": uses})
        })
        .collect()
}

/// Une image encore jamais vérifiée, après une mise à jour par exemple. Au plus
/// un passage toutes les 5 minutes, et seules les images nouvelles sont demandées.
pub fn soon(app: &Shared) {
    static LAST: AtomicI64 = AtomicI64::new(0);
    let old = LAST.load(Ordering::Relaxed);
    if now() - old >= 300 && LAST.compare_exchange(old, now(), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        let app = app.clone();
        tokio::spawn(async move {
            pass(&app, i64::MAX).await;
            let _ = app.events.send("updates");
        });
    }
}

/// Une requête par image, même si dix machines l'utilisent, et espacées.
pub async fn check_all(app: Shared, force: bool) {
    pass(&app, if force { 600 } else { 20 * 3600 }).await;
    let _ = app.db.set("images_checked", &json!(now()));
    let _ = app.events.send("updates");
}

/// Demande au registre les images dont la réponse a plus de `age` secondes.
async fn pass(app: &Shared, age: i64) {
    for (img, uses) in used(app) {
        if uses.iter().all(|u| u["local"] == true || u["digests"].as_array().is_none_or(Vec::is_empty)) {
            continue;
        }
        let fresh =
            app.db.one("SELECT checked FROM images WHERE image=?1", [&img]).ok().flatten().is_some_and(|r| now() - r["checked"].as_i64().unwrap_or(0) < age);
        if fresh {
            continue;
        }
        let r = check(&img).await;
        let _ = app.db.run(
            "INSERT INTO images VALUES(?1,?2,?3) ON CONFLICT(image) DO UPDATE SET result=excluded.result, checked=excluded.checked",
            (&img, r.to_string(), now()),
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let p = |s| parse(s).map(|i| (i.host, i.repo, i.tag, i.pinned)).unwrap();
        let hub = "registry-1.docker.io".to_owned();
        assert_eq!(p("nginx"), (hub.clone(), "library/nginx".into(), "latest".into(), false));
        assert_eq!(p("a/b:1.2"), (hub.clone(), "a/b".into(), "1.2".into(), false));
        assert_eq!(p("ghcr.io/x/y/z:v1"), ("ghcr.io".into(), "x/y/z".into(), "v1".into(), false));
        assert_eq!(p("reg.example.com:5000/x"), ("reg.example.com:5000".into(), "x".into(), "latest".into(), false));
        assert!(p("a/b:1@sha256:00").3);
        for bad in ["", "a b", "x/../y", "h.example/x?y", "a:b/c d"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn newer_tags() {
        let t: Vec<String> = ["1.37.1", "1.38.0", "1.38.0-alpine", "1.40", "2024.1.1", "v1.39.0", "latest", "1.9.9"].map(Into::into).into();
        assert_eq!(newer("1.37.1", &t), ["1.38.0"]);
        assert_eq!(newer("1.9.0", &t), ["1.38.0", "1.37.1", "1.9.9"]);
        assert_eq!(newer("1.37.0-alpine", &t), ["1.38.0-alpine"]);
        for none in ["1.38.0", "latest", "1"] {
            assert!(newer(none, &t).is_empty(), "{none}");
        }
    }

    /// Avec Internet : `cargo test real_registry -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "demande Internet"]
    async fn real_registry() {
        for i in ["emby/embyserver:4.9.0.30", "emby/embyserver:4.10.3.0", "nginx:1.27.0-alpine", "ghcr.io/immich-app/immich-server:v1.120.0", "postgres:16.1"] {
            println!("{i} {}", check(i).await);
        }
    }

    #[test]
    fn auth_header() {
        let c = challenge(r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a/b:pull""#).unwrap();
        assert_eq!(c["realm"], "https://auth.docker.io/token");
        assert_eq!(c["service"], "registry.docker.io");
        assert!(challenge("Basic x").is_none());
    }
}
