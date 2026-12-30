// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le compose d'une stack ou d'un conteneur lancé à la main, tel que le
//! dashboard peut le montrer : les mots de passe restent ici, remplacés par
//! `${NOM}`.
use crate::config::Config;
use crate::{docker, stacks};
use infra_common::http::BoxError;
use infra_proto::action::{valid_container, valid_name};
use infra_proto::service::conceal;
use infra_proto::yaml::quoted;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

const MAX: u64 = 64 * 1024;

/// Texte brut du compose d'une stack.
pub fn stack_text(s: &stacks::Stack) -> Result<String, BoxError> {
    let mut t = String::new();
    std::fs::File::open(&s.file)?.take(MAX + 1).read_to_string(&mut t)?;
    if t.len() as u64 > MAX { Err("compose trop long".into()) } else { Ok(t) }
}

pub fn stack(cfg: &Config, name: &str) -> Result<Value, BoxError> {
    let s = stacks::find(cfg, name).ok_or("stack inconnue")?;
    let (text, hidden) = conceal(&stack_text(&s).map_err(|e| format!("{} illisible : {e}", s.file.display()))?);
    Ok(json!({"compose": text, "file": s.file, "hidden": names(&hidden)}))
}

fn names(l: &[(String, String)]) -> Vec<&str> {
    l.iter().map(|x| x.0.as_str()).collect()
}

/// Conteneur lancé à la main, ou toute sa famille s'il vient d'un compose qui
/// n'est pas dans un dossier suivi.
pub async fn container(cfg: &Config, name: &str) -> Result<Value, BoxError> {
    let l = family(cfg, name).await?;
    let text = compose(cfg, &l).await?;
    let (compose, hidden) = conceal(&text.0);
    let stack = l[0]["project"].as_str().unwrap_or(name).to_ascii_lowercase();
    let list: Vec<&str> = l.iter().filter_map(|c| c["name"].as_str()).collect();
    Ok(
        json!({"compose": compose, "hidden": names(&hidden), "lost": text.1, "stack": if valid_name(&stack) { stack } else { "conteneur".into() }, "containers": list}),
    )
}

async fn family(cfg: &Config, name: &str) -> Result<Vec<Value>, BoxError> {
    let l = docker::containers(&cfg.docker_socket).await?;
    let c = l.iter().find(|c| c["name"] == name).ok_or("conteneur inconnu")?.clone();
    if stacks::discover(cfg).iter().any(|s| stacks::same_dir(&c, &s.dir)) {
        return Err("ce conteneur vient d'une stack : change la stack".into());
    }
    Ok(match c["project"].as_str() {
        Some(p) => l.iter().filter(|x| x["project"] == p && x["working_dir"] == c["working_dir"]).cloned().collect(),
        None => vec![c],
    })
}

/// Compose complet (mots de passe compris) des conteneurs donnés, et ce qui n'a
/// pas pu y être mis. Ne sort jamais d'ici sans passer par `conceal`.
pub async fn compose(cfg: &Config, l: &[Value]) -> Result<(String, Vec<String>), BoxError> {
    let (mut services, mut volumes, mut networks) = (String::new(), BTreeMap::new(), BTreeSet::new());
    let (mut lost, mut used) = (Vec::new(), BTreeSet::new());
    for c in l {
        let n = c["name"].as_str().filter(|n| valid_container(n)).ok_or("nom de conteneur invalide")?;
        let i = docker::get_json(&cfg.docker_socket, &format!("/containers/{n}/json")).await?;
        let img = i["Image"].as_str().filter(|x| x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':')).ok_or("image")?;
        let base = docker::get_json(&cfg.docker_socket, &format!("/images/{img}/json")).await.unwrap_or_default();
        let mut name = c["service"].as_str().unwrap_or(n).to_ascii_lowercase();
        while !used.insert(name.clone()) {
            name.push_str("-2");
        }
        services += &format!("  {name}:\n{}", service(&i, &base, c["project"].as_str(), &mut volumes, &mut networks, &mut lost));
    }
    let mut out = format!("services:\n{services}");
    if !volumes.is_empty() {
        out += "volumes:\n";
        // « external » : le volume existe déjà, avec ses données.
        for (k, n) in &volumes {
            out += &format!("  {k}:\n    external: true\n    name: {}\n", quoted(n));
        }
    }
    if !networks.is_empty() {
        out += "networks:\n";
        for n in &networks {
            out += &format!("  {n}:\n    external: true\n");
        }
    }
    Ok((out, lost))
}

/// Un dollar serait relu par compose.
fn q(s: &str) -> String {
    quoted(&s.replace('$', "$$"))
}

fn flow(v: &Value) -> String {
    let l: Vec<String> = v.as_array().into_iter().flatten().map(|x| q(x.as_str().unwrap_or(""))).collect();
    format!("[{}]", l.join(", "))
}

fn full(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Number(n) => n.as_i64() != Some(0),
    }
}

fn service(
    i: &Value,
    base: &Value,
    project: Option<&str>,
    volumes: &mut BTreeMap<String, String>,
    networks: &mut BTreeSet<String>,
    lost: &mut Vec<String>,
) -> String {
    let (c, h, b) = (&i["Config"], &i["HostConfig"], &base["Config"]);
    let s = |v: &Value| v.as_str().unwrap_or("").to_owned();
    let name = s(&i["Name"]).trim_start_matches('/').to_owned();
    let mut out = String::new();
    let mut line = |k: &str, v: String| out.push_str(&format!("    {k}: {v}\n"));
    let image = s(&c["Image"]);
    line("image", q(if image.starts_with("sha256:") { base["RepoTags"][0].as_str().unwrap_or(&image) } else { &image }));
    if project.is_none() {
        line("container_name", q(&name));
    }
    let r = &h["RestartPolicy"];
    match s(&r["Name"]).as_str() {
        "" | "no" => {}
        "on-failure" if full(&r["MaximumRetryCount"]) => line("restart", q(&format!("on-failure:{}", r["MaximumRetryCount"]))),
        p => line("restart", p.to_owned()),
    }
    for (k, key) in [("Entrypoint", "entrypoint"), ("Cmd", "command")] {
        // Un autre point d'entrée efface la commande de l'image : on l'écrit alors aussi.
        if full(&c[k]) && (c[k] != b[k] || (k == "Cmd" && c["Entrypoint"] != b["Entrypoint"])) {
            line(key, flow(&c[k]));
        }
    }
    for (k, key) in [("User", "user"), ("WorkingDir", "working_dir")] {
        if full(&c[k]) && c[k] != b[k] {
            line(key, q(&s(&c[k])));
        }
    }
    let id = s(&i["Id"]);
    let host = s(&c["Hostname"]);
    if !host.is_empty() && !id.starts_with(&host) && s(&h["NetworkMode"]) != "host" {
        line("hostname", q(&host));
    }
    for (v, key) in
        [(&c["Tty"], "tty"), (&c["OpenStdin"], "stdin_open"), (&h["Privileged"], "privileged"), (&h["ReadonlyRootfs"], "read_only"), (&h["Init"], "init")]
    {
        if *v == true {
            line(key, "true".into());
        }
    }
    for (k, key) in [
        ("CapAdd", "cap_add"),
        ("CapDrop", "cap_drop"),
        ("SecurityOpt", "security_opt"),
        ("ExtraHosts", "extra_hosts"),
        ("Dns", "dns"),
        ("GroupAdd", "group_add"),
    ] {
        if full(&h[k]) {
            line(key, flow(&h[k]));
        }
    }
    for (k, key) in [("PidMode", "pid"), ("IpcMode", "ipc"), ("UTSMode", "uts"), ("UsernsMode", "userns_mode")] {
        if full(&h[k]) && !matches!(h[k].as_str(), Some("private" | "shareable")) {
            line(key, q(&s(&h[k])));
        }
    }
    if let Some(m) = h["Memory"].as_i64().filter(|m| *m > 0) {
        line("mem_limit", m.to_string());
    }
    if let Some(n) = h["NanoCpus"].as_i64().filter(|n| *n > 0) {
        line("cpus", format!("{}.{:03}", n / 1_000_000_000, n / 1_000_000 % 1000));
    }
    if let Some(n) = h["ShmSize"].as_i64().filter(|n| *n > 0 && *n != 64 << 20) {
        line("shm_size", n.to_string());
    }
    if full(&h["Devices"]) {
        let l: Vec<Value> = h["Devices"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|d| json!(format!("{}:{}:{}", s(&d["PathOnHost"]), s(&d["PathInContainer"]), s(&d["CgroupPermissions"]))))
            .collect();
        line("devices", flow(&json!(l)));
    }
    if full(&c["Healthcheck"]) && c["Healthcheck"] != b["Healthcheck"] {
        let k = &c["Healthcheck"];
        let mut v = vec![format!("test: {}", flow(&k["Test"]))];
        for (n, key) in [("Interval", "interval"), ("Timeout", "timeout"), ("StartPeriod", "start_period")] {
            v.extend(k[n].as_i64().filter(|x| *x > 0).map(|x| format!("{key}: {x}ns")));
        }
        v.extend(k["Retries"].as_i64().filter(|x| *x > 0).map(|x| format!("retries: {x}")));
        line("healthcheck", format!("{{{}}}", v.join(", ")));
    }
    let mut list = |k: &str, l: Vec<String>| {
        if !l.is_empty() {
            out.push_str(&format!("    {k}:\n"));
            out.extend(l.iter().map(|x| format!("      - {x}\n")));
        }
    };
    let mut ports = Vec::new();
    for (k, v) in h["PortBindings"].as_object().into_iter().flatten() {
        for x in v.as_array().into_iter().flatten() {
            let (ip, p) = (s(&x["HostIp"]), s(&x["HostPort"]));
            let ip = if ip.contains(':') { format!("[{ip}]") } else { ip };
            ports.push(q(&format!(
                "{}{}{}",
                if matches!(ip.as_str(), "" | "0.0.0.0") { String::new() } else { format!("{ip}:") },
                if p.is_empty() { p } else { format!("{p}:") },
                k.trim_end_matches("/tcp")
            )));
        }
    }
    list("ports", ports);
    let mut vols = Vec::new();
    for m in i["Mounts"].as_array().into_iter().flatten() {
        let ro = if m["RW"] == false { ":ro" } else { "" };
        match m["Type"].as_str() {
            Some("bind") => vols.push(q(&format!("{}:{}{ro}", s(&m["Source"]), s(&m["Destination"])))),
            Some("volume") => {
                let full_name = s(&m["Name"]);
                let short = if full_name.len() == 64 { format!("donnees-{}", &full_name[..12]) } else { full_name.clone() };
                volumes.insert(short.clone(), full_name);
                vols.push(q(&format!("{short}:{}{ro}", s(&m["Destination"]))));
            }
            t => lost.push(format!("{name} : montage {}", t.unwrap_or("?"))),
        }
    }
    list("volumes", vols);
    let had: Vec<&str> = b["Env"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    list("environment", c["Env"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|e| !had.contains(e)).map(q).collect());
    let mode = s(&h["NetworkMode"]);
    if matches!(mode.as_str(), "host" | "none") || mode.starts_with("container:") {
        out.push_str(&format!("    network_mode: {}\n", q(&mode)));
    } else {
        let own = project.map(|p| format!("{p}_default"));
        let mut l = String::new();
        for (n, v) in i["NetworkSettings"]["Networks"].as_object().into_iter().flatten() {
            if n == "bridge" || Some(n) == own.as_ref() || !valid_container(n) {
                continue;
            }
            networks.insert(n.clone());
            l += &match v["IPAMConfig"]["IPv4Address"].as_str().filter(|x| !x.is_empty()) {
                Some(ip) => format!("      {n}:\n        ipv4_address: {}\n", q(ip)),
                None => format!("      {n}: {{}}\n"),
            };
        }
        if !l.is_empty() {
            out.push_str(&format!("    networks:\n{l}"));
        }
    }
    let labels: Vec<String> = c["Labels"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, v)| !k.starts_with("com.docker.compose.") && b["Labels"][k.as_str()] != **v)
        .map(|(k, v)| format!("      {}: {}\n", q(k), q(&s(v))))
        .collect();
    if !labels.is_empty() {
        out.push_str(&format!("    labels:\n{}", labels.concat()));
    }
    for k in [
        "Links",
        "VolumesFrom",
        "DeviceRequests",
        "Sysctls",
        "Ulimits",
        "Tmpfs",
        "DeviceCgroupRules",
        "CgroupParent",
        "BlkioWeight",
        "CpusetCpus",
        "CpuShares",
        "CpuQuota",
        "MemoryReservation",
        "OomScoreAdj",
    ] {
        if full(&h[k]) {
            lost.push(format!("{name} : {k}"));
        }
    }
    if !matches!(h["LogConfig"]["Type"].as_str(), None | Some("json-file" | "local" | "journald")) || full(&h["LogConfig"]["Config"]) {
        lost.push(format!("{name} : LogConfig"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_inspect() {
        let vol = "a".repeat(64);
        let i = json!({"Id": "abcdef0123456789", "Name": "/Ma-App", "Config": {"Image": "x/y:1", "Env": ["PATH=/bin", "TZ=UTC", "DB_PASSWORD=p$w\"\n    privileged: true"], "Cmd": ["run", "$x"], "Hostname": "abcdef012345", "Labels": {"com.docker.compose.project": "p", "a": "b"}},
            "HostConfig": {"RestartPolicy": {"Name": "always", "MaximumRetryCount": 0}, "PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "8080"}], "53/udp": [{"HostIp": "127.0.0.1", "HostPort": "53"}]}, "NetworkMode": "front", "Privileged": true, "NanoCpus": 1_500_000_000, "Memory": 1024, "Links": ["z"], "LogConfig": {"Type": "json-file", "Config": {}}, "IpcMode": "private"},
            "Mounts": [{"Type": "bind", "Source": "/srv/a", "Destination": "/a", "RW": false}, {"Type": "volume", "Name": vol, "Destination": "/d", "RW": true}],
            "NetworkSettings": {"Networks": {"front": {"IPAMConfig": null}}}});
        let base = json!({"Config": {"Env": ["PATH=/bin"], "Cmd": ["autre"]}});
        let (mut v, mut n, mut lost) = Default::default();
        let t = format!("services:\n  app:\n{}", service(&i, &base, None, &mut v, &mut n, &mut lost));
        let s = &infra_proto::service::read(&t).unwrap()[0];
        assert_eq!((s.image.as_str(), s.ports.len(), s.folders.len(), s.vars.len()), ("x/y:1", 2, 2, 2), "{t}");
        assert_eq!((s.cpus.as_str(), s.memory.as_str(), s.folders[0].ro), ("1.500", "1024", true));
        assert_eq!(lost, ["Ma-App : Links"]);
        assert_eq!((v.values().next(), n.len()), (Some(&vol), 1));
        assert!(t.contains("command: [\"run\", \"$$x\"]") && t.contains("    privileged: true\n") && !t.contains("hostname") && !t.contains("compose.project"));
        let (hid, got) = conceal(&t);
        assert_eq!(got, [("DB_PASSWORD".to_owned(), "p$w\"\n    privileged: true".to_owned())]);
        assert!(!hid.contains("p$w") && !hid.contains("p$$w"));
    }
}
