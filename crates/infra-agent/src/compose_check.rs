// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Contrôle d'un compose de template, sur la forme **normalisée** en JSON par
//! `docker compose config`. C'est une liste de ce qui est permis : une option
//! inconnue (ou ajoutée plus tard par Docker) est refusée par défaut.
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

const SERVICE_OK: &[&str] = &[
    "image",
    "command",
    "entrypoint",
    "environment",
    "env_file",
    "ports",
    "expose",
    "volumes",
    "networks",
    "network_mode",
    "restart",
    "depends_on",
    "healthcheck",
    "labels",
    "container_name",
    "hostname",
    "user",
    "working_dir",
    "mem_limit",
    "mem_reservation",
    "memswap_limit",
    "cpus",
    "cpu_shares",
    "deploy",
    "init",
    "tty",
    "stdin_open",
    "stop_grace_period",
    "stop_signal",
    "read_only",
    "tmpfs",
    "logging",
    "ulimits",
    "shm_size",
    "dns",
    "dns_search",
    "extra_hosts",
    "cap_drop",
    "cap_add",
    "security_opt",
    "profiles",
    "platform",
    "pull_policy",
    "configs",
    "secrets",
    "scale",
    "annotations",
    "attach",
    "pids_limit",
    "oom_score_adj",
];
const TOP_OK: &[&str] = &["name", "services", "networks", "volumes", "configs", "secrets"];
const CAPS_OK: &[&str] = &["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "NET_BIND_SERVICE", "SETGID", "SETUID"];

/// Refusé même avec une signature critique : exécuterait un programme de
/// l'hôte ou construirait une image non prévue.
const NEVER: &[&str] = &["provider", "build", "develop", "post_start", "pre_stop"];

fn empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        Value::String(s) => s.is_empty(),
        Value::Number(_) => false,
    }
}

pub fn forbidden_always(c: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for (n, s) in c["services"].as_object().into_iter().flatten() {
        out.extend(NEVER.iter().filter(|k| !empty(&s[**k])).map(|k| format!("{n} : {k}")));
    }
    out
}

/// Suit les liens symboliques de la partie qui existe déjà.
pub fn resolve(p: &Path) -> Option<PathBuf> {
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let mut base = p.to_path_buf();
    let mut tail = Vec::new();
    loop {
        // symlink_metadata : un lien cassé « existe » et doit être refusé.
        if base.symlink_metadata().is_ok() {
            let mut r = base.canonicalize().ok()?;
            r.extend(tail.iter().rev());
            return Some(r);
        }
        tail.push(base.file_name()?.to_owned());
        base.pop();
    }
}

pub fn path_ok(p: &str, roots: &[PathBuf]) -> bool {
    resolve(Path::new(p)).is_some_and(|r| {
        !r.ends_with("docker.sock")
            && roots.iter().any(|root| {
                let root = resolve(root).unwrap_or_else(|| root.clone());
                r.starts_with(&root) && r.components().count() >= root.components().count()
            })
    })
}

/// Ce texte peut-il faire lire un autre fichier à Docker Compose ? En YAML, le
/// nom d'une clé ne peut être caché que par ces échappements.
pub fn may_read_files(text: &str) -> bool {
    ["env_file", "extends", "include", "\\x", "\\u", "\\U", "\\\n", "\\\r"].iter().any(|x| text.contains(x))
}

/// Les `env_file` hors du dossier de la stack. Pour un compose dont les
/// variables ne sont pas remplies : un chemin qui en contient une est refusé.
pub fn env_files(c: &Value, dir: &Path) -> Vec<String> {
    let own = [dir.to_path_buf()];
    let mut out = Vec::new();
    for (n, s) in c["services"].as_object().into_iter().flatten() {
        let v = &s["env_file"];
        for e in v.as_array().map_or(std::slice::from_ref(v), Vec::as_slice).iter().filter(|e| !e.is_null()) {
            let p = e["path"].as_str().or(e.as_str()).unwrap_or("");
            if p.contains('$') || !path_ok(p, &own) {
                out.push(format!("{n} : env_file {p}"));
            }
        }
    }
    out
}

/// Liste des problèmes ; vide = acceptable avec une signature sensible.
pub fn problems(c: &Value, name: &str, dir: &Path, bind_roots: &[PathBuf]) -> Vec<String> {
    let mut out = Vec::new();
    let mut roots = vec![dir.to_path_buf()];
    roots.extend(bind_roots.iter().cloned());
    let own = [dir.to_path_buf()];

    for (k, v) in c.as_object().into_iter().flatten() {
        if !TOP_OK.contains(&k.as_str()) && !k.starts_with("x-") && !empty(v) {
            out.push(format!("section {k}"));
        }
    }
    if c["name"] != name {
        out.push("name : doit être le nom de la stack".into());
    }
    let services = c["services"].as_object();
    if services.is_none_or(serde_json::Map::is_empty) {
        out.push("aucun service".into());
    }
    for (n, s) in services.into_iter().flatten() {
        let mut bad = |what: String| out.push(format!("{n} : {what}"));
        for (k, v) in s.as_object().into_iter().flatten() {
            if !SERVICE_OK.contains(&k.as_str()) && !empty(v) {
                bad(k.clone());
            }
        }
        if empty(&s["image"]) {
            bad("image absente".into());
        }
        if let Some(m) = s["network_mode"].as_str()
            && !matches!(m, "bridge" | "none")
            && !m.starts_with("service:")
        {
            bad(format!("network_mode {m}"));
        }
        for cap in s["cap_add"].as_array().into_iter().flatten() {
            let cap = cap.as_str().unwrap_or("?").to_ascii_uppercase();
            if !CAPS_OK.contains(&cap.trim_start_matches("CAP_")) {
                bad(format!("cap_add {cap}"));
            }
        }
        for o in s["security_opt"].as_array().into_iter().flatten() {
            if !matches!(o.as_str(), Some("no-new-privileges" | "no-new-privileges:true" | "no-new-privileges=true")) {
                bad(format!("security_opt {o}"));
            }
        }
        for v in s["volumes"].as_array().into_iter().flatten() {
            match v["type"].as_str() {
                Some("volume" | "tmpfs") => {}
                Some("bind") => {
                    let src = v["source"].as_str().unwrap_or("");
                    if !path_ok(src, &roots) {
                        bad(format!("montage de {src}"));
                    }
                    if !matches!(v["bind"]["propagation"].as_str(), None | Some("" | "rprivate" | "private" | "rslave" | "slave")) {
                        bad("propagation du montage".into());
                    }
                }
                t => bad(format!("volume de type {}", t.unwrap_or("?"))),
            }
        }
        for e in s["env_file"].as_array().into_iter().flatten() {
            let p = e["path"].as_str().or(e.as_str()).unwrap_or("");
            if !path_ok(p, &own) {
                bad(format!("env_file {p}"));
            }
        }
        if !empty(&s["deploy"]["resources"]["reservations"]["devices"]) {
            bad("accès à un périphérique".into());
        }
        if let Some(d) = s["logging"]["driver"].as_str()
            && !matches!(d, "json-file" | "local" | "journald" | "none")
        {
            bad(format!("logging {d}"));
        }
    }
    for (n, v) in c["volumes"].as_object().into_iter().flatten() {
        // driver_opts peut cacher un montage de l'hôte (type: none, o: bind).
        if !empty(&v["driver_opts"]) || !matches!(v["driver"].as_str(), None | Some("" | "local")) {
            out.push(format!("volume {n} : pilote ou options"));
        }
    }
    for (n, v) in c["networks"].as_object().into_iter().flatten() {
        if !empty(&v["driver_opts"]) || !matches!(v["driver"].as_str(), None | Some("" | "bridge")) {
            out.push(format!("réseau {n} : pilote ou options"));
        }
    }
    for k in ["configs", "secrets"] {
        for (n, v) in c[k].as_object().into_iter().flatten() {
            if v["file"].as_str().is_some_and(|f| !path_ok(f, &own)) || !empty(&v["driver"]) || !empty(&v["environment"]) {
                out.push(format!("{k} {n}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(service: Value) -> Vec<String> {
        problems(
            &json!({"name": "demo", "services": {"a": service}, "networks": {"default": {"name": "demo_default", "ipam": {}}}}),
            "demo",
            Path::new("/opt/demo"),
            &["/srv/media".into()],
        )
    }

    #[test]
    fn accepts_normal() {
        let ok = json!({"image": "x:1", "command": null, "entrypoint": null, "ports": [{"target": 80, "published": "8080"}], "restart": "unless-stopped", "cap_add": ["NET_BIND_SERVICE"],
            "volumes": [{"type": "bind", "source": "/opt/demo/data", "target": "/d", "bind": {}}, {"type": "bind", "source": "/srv/media/films", "target": "/m"}, {"type": "volume", "source": "v", "target": "/v"}],
            "security_opt": ["no-new-privileges:true"], "network_mode": "service:b", "privileged": false});
        assert_eq!(p(ok), Vec::<String>::new());
    }

    #[test]
    fn refuses_dangerous() {
        let bind = |s: &str| json!({"image": "x", "volumes": [{"type": "bind", "source": s, "target": "/h"}]});
        for bad in [
            json!({"image": "x", "privileged": true}),
            json!({"image": "x", "network_mode": "host"}),
            json!({"image": "x", "network_mode": "container:abc"}),
            json!({"image": "x", "pid": "host"}),
            json!({"image": "x", "ipc": "host"}),
            json!({"image": "x", "userns_mode": "host"}),
            json!({"image": "x", "cap_add": ["SYS_ADMIN"]}),
            json!({"image": "x", "cap_add": ["cap_all"]}),
            json!({"image": "x", "cap_add": ["ALL"]}),
            json!({"image": "x", "devices": [{"source": "/dev/sda"}]}),
            json!({"image": "x", "security_opt": ["apparmor:unconfined"]}),
            json!({"image": "x", "use_api_socket": true}),
            json!({"image": "x", "volumes_from": ["container:y"]}),
            json!({"image": "x", "cgroup_parent": "/"}),
            json!({"image": "x", "runtime": "autre"}),
            json!({"image": "x", "option_future": 1}),
            json!({"image": "x", "env_file": [{"path": "/etc/infra-agent/config.json"}]}),
            json!({"image": "x", "volumes": [{"type": "npipe", "source": "x"}]}),
            json!({"build": {"context": "."}}),
            bind("/"),
            bind("/etc"),
            bind("/var/run/docker.sock"),
            bind("/run/docker.sock"),
            bind("/opt"),
            bind("/opt/demo2"),
            bind("/opt/demo/../../etc"),
            bind("/srv"),
            bind("relatif"),
        ] {
            assert!(!p(bad.clone()).is_empty(), "{bad}");
        }
        let base = json!({"name": "demo", "services": {"a": {"image": "x"}}});
        for (k, v) in [
            ("name", json!("autre")),
            ("volumes", json!({"v": {"driver_opts": {"type": "none", "o": "bind", "device": "/etc"}}})),
            ("networks", json!({"n": {"driver": "macvlan"}})),
            ("secrets", json!({"s": {"file": "/etc/shadow"}})),
            ("configs", json!({"s": {"environment": "HOME"}})),
            ("services", json!({})),
            ("include", json!(["x"])),
        ] {
            let mut c = base.clone();
            c[k] = v;
            assert!(!problems(&c, "demo", Path::new("/opt/demo"), &[]).is_empty(), "{k}");
        }
        assert!(!forbidden_always(&json!({"services": {"a": {"provider": {"type": "sh"}}}})).is_empty());
    }

    #[test]
    fn old_compose_env_files() {
        let d = Path::new("/opt/a");
        let f = |e: Value| env_files(&json!({"services": {"a": {"image": "x", "env_file": e}, "b": {}}}), d).len();
        assert_eq!((f(json!([{"path": "/opt/a/x.env"}])), f(json!("/opt/a/x.env")), f(Value::Null)), (0, 0, 0));
        assert_eq!((f(json!([{"path": "/etc/x"}, "/opt/a/${X}"])), f(json!("../x")), f(json!(3))), (2, 1, 1));
        assert!(!may_read_files("services:\n  a:\n    command: [sh, -c, \"echo \\\"a\\\"\"]\n"));
        for t in ["env_file: x", "\"env\\x5ffile\": x", "\"env\\u005ffile\": x", "? \"env_\\\n  file\"", "extends: x", "include: [x]"] {
            assert!(may_read_files(t), "{t}");
        }
    }

    #[test]
    fn follows_symlinks() {
        let d = std::env::temp_dir().join(infra_common::util::nonce().replace('-', "x"));
        std::fs::create_dir_all(&d).unwrap();
        std::os::unix::fs::symlink("/etc", d.join("piege")).unwrap();
        std::os::unix::fs::symlink("/n-existe-pas", d.join("casse")).unwrap();
        let roots = [d.clone()];
        assert!(path_ok(d.join("neuf/data").to_str().unwrap(), &roots));
        assert!(!path_ok(d.join("piege").to_str().unwrap(), &roots));
        assert!(!path_ok(d.join("piege/ssl").to_str().unwrap(), &roots));
        assert!(!path_ok(d.join("casse/x").to_str().unwrap(), &roots));
        std::fs::remove_dir_all(d).unwrap();
    }
}
