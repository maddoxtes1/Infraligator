// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Petit client de l'API Docker sur le socket Unix. Lecture seule : aucune
//! route qui modifie quelque chose n'est appelée ici.
use infra_common::http::{Body, BoxError, exchange};
use infra_common::hyper::Method;
use infra_proto::action::valid_container;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const LIMIT: usize = 16 << 20;

async fn get(sock: &Path, path: &str, limit: usize) -> Result<Vec<u8>, BoxError> {
    let f = async {
        let s = tokio::net::UnixStream::connect(sock).await?;
        exchange(s, "docker", path, Method::GET, vec![], Body::empty(), limit).await?.ok()
    };
    Ok(tokio::time::timeout(Duration::from_secs(15), f).await.map_err(|_| "Docker : délai dépassé")??.body)
}

pub async fn get_json(sock: &Path, path: &str) -> Result<Value, BoxError> {
    Ok(serde_json::from_slice(&get(sock, path, LIMIT).await?)?)
}

/// Y a-t-il `/bin/sh` dans ce docker ? Docker regarde lui-même le fichier : rien
/// n'est lancé dedans, et rien n'en est lu. Retenu tant que le docker existe.
/// `None` : on ne sait pas.
async fn has_shell(sock: &Path, id: &str) -> Option<bool> {
    if let Some(yes) = SHELLS.lock().unwrap_or_else(PoisonError::into_inner).get(id) {
        return Some(*yes);
    }
    let f = async {
        let s = tokio::net::UnixStream::connect(sock).await?;
        exchange(s, "docker", &format!("/containers/{id}/archive?path=/bin/sh"), Method::HEAD, vec![], Body::empty(), 1 << 16).await
    };
    let yes = match tokio::time::timeout(Duration::from_secs(5), f).await.ok()?.ok()?.status.as_u16() {
        200 => true,
        404 => false,
        _ => return None,
    };
    SHELLS.lock().unwrap_or_else(PoisonError::into_inner).insert(id.to_owned(), yes);
    Some(yes)
}
static SHELLS: Mutex<BTreeMap<String, bool>> = Mutex::new(BTreeMap::new());

/// Tous les conteneurs, avec redémarrages, santé et empreintes d'image.
pub async fn containers(sock: &Path) -> Result<Vec<Value>, BoxError> {
    let list = get_json(sock, "/containers/json?all=1").await?;
    let images = get_json(sock, "/images/json").await?;
    let digests = |id: &str| images.as_array().into_iter().flatten().find(|i| i["Id"] == id).map_or(json!([]), |i| i["RepoDigests"].clone());
    let mut out = Vec::new();
    for c in list.as_array().into_iter().flatten() {
        let (Some(id), Some(image_id)) = (c["Id"].as_str(), c["ImageID"].as_str()) else { continue };
        if !valid_container(id) {
            continue;
        }
        // Le conteneur peut disparaître entre les deux appels.
        let Ok(i) = get_json(sock, &format!("/containers/{id}/json")).await else { continue };
        let ports: Vec<Value> = c["Ports"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| !p["PublicPort"].is_null())
            .map(|p| json!({"ip": p["IP"], "public": p["PublicPort"], "private": p["PrivatePort"], "proto": p["Type"]}))
            .collect();
        let networks: Vec<Value> =
            i["NetworkSettings"]["Networks"].as_object().into_iter().flatten().map(|(n, v)| json!({"name": n, "ip": v["IPAddress"]})).collect();
        let mounts: Vec<Value> = i["Mounts"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|m| json!({"type": m["Type"], "name": m["Name"], "source": m["Source"], "destination": m["Destination"], "rw": m["RW"]}))
            .collect();
        let shell = if i["State"]["Running"] == true { has_shell(sock, id).await } else { None };
        let l = &c["Labels"];
        out.push(json!({
            "id": &id[..id.len().min(12)],
            "name": i["Name"].as_str().unwrap_or("").trim_start_matches('/'),
            "image": i["Config"]["Image"],
            "image_id": image_id,
            "digests": digests(image_id),
            "state": i["State"]["Status"],
            "exit_code": i["State"]["ExitCode"],
            "health": i["State"]["Health"]["Status"],
            "restarts": i["RestartCount"],
            "restart_policy": i["HostConfig"]["RestartPolicy"]["Name"],
            // Zéro : pas de limite.
            "cpu_milli": i["HostConfig"]["NanoCpus"].as_i64().unwrap_or(0) / 1_000_000,
            "mem_max": i["HostConfig"]["Memory"],
            "started_at": i["State"]["StartedAt"],
            "status": c["Status"],
            "ports": ports,
            "networks": networks,
            "network_mode": i["HostConfig"]["NetworkMode"],
            "mounts": mounts,
            // Vide : un terminal peut s'y ouvrir. Sinon, pourquoi pas.
            "powers": crate::shell::powers(&i),
            // Faux : l'image n'a pas de shell, donc pas de terminal.
            "shell": shell,
            "project": l["com.docker.compose.project"],
            "service": l["com.docker.compose.service"],
            "working_dir": l["com.docker.compose.project.working_dir"],
            // Créé par la page Docker d'Unraid, qui sait donc le refaire.
            "unraid": l["net.unraid.docker.managed"] == "dockerman",
        }));
    }
    let here = |id: &String| list.as_array().into_iter().flatten().any(|c| c["Id"] == id.as_str());
    SHELLS.lock().unwrap_or_else(PoisonError::into_inner).retain(|id, _| here(id));
    Ok(out)
}

/// Docker répond-il, tout simplement ?
pub async fn answers(sock: &Path) -> bool {
    get_json(sock, "/version").await.is_ok()
}

pub async fn exists(sock: &Path, name: &str) -> bool {
    valid_container(name) && get_json(sock, &format!("/containers/{name}/json")).await.is_ok()
}

/// Derniers compteurs d'un conteneur.
#[derive(Clone, Copy)]
struct Count {
    /// (temps utilisé, temps de la machine)
    cpu: (u64, u64),
    /// Octets reçus, envoyés, lus et écrits.
    io: [u64; 4],
    at: Instant,
}
static LAST: Mutex<Option<HashMap<String, Count>>> = Mutex::new(None);

/// Place prise par chaque conteneur (image comprise). Docker met parfois
/// plusieurs secondes à la calculer : relue toutes les 10 minutes, à côté.
static SIZES: Mutex<(Option<Instant>, Option<HashMap<String, u64>>)> = Mutex::new((None, None));

fn sizes(sock: &Path) -> HashMap<String, u64> {
    let mut s = SIZES.lock().unwrap_or_else(PoisonError::into_inner);
    if s.0.is_none_or(|t| t.elapsed() > Duration::from_secs(600)) {
        s.0 = Some(Instant::now());
        let sock = sock.to_owned();
        tokio::spawn(async move {
            if let Ok(l) = get_json(&sock, "/containers/json?all=1&size=1").await {
                let m = l
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|c| Some((c["Id"].as_str()?.chars().take(12).collect(), c["SizeRootFs"].as_u64()?)))
                    .collect();
                SIZES.lock().unwrap_or_else(PoisonError::into_inner).1 = Some(m);
            }
        });
    }
    s.1.clone().unwrap_or_default()
}

/// Octets de toutes ses cartes réseau.
fn wire(s: &Value, k: &str) -> u64 {
    s["networks"].as_object().into_iter().flatten().filter_map(|(_, v)| v[k].as_u64()).sum()
}

/// Octets lus ou écrits sur les disques.
fn disk(s: &Value, op: &str) -> u64 {
    let l = s["blkio_stats"]["io_service_bytes_recursive"].as_array().into_iter().flatten();
    l.filter(|e| e["op"].as_str().is_some_and(|o| o.eq_ignore_ascii_case(op))).filter_map(|e| e["value"].as_u64()).sum()
}

/// Octets par seconde entre deux relevés. Compteur reparti de zéro : inconnu.
fn rate(old: Option<(u64, f64)>, new: u64) -> Option<u64> {
    let (o, secs) = old.filter(|x| x.1 >= 1.0)?;
    Some((new.checked_sub(o)? as f64 / secs) as u64)
}

/// Part du processeur de la machine depuis le relevé d'avant, en pour mille.
fn share(old: Option<(u64, u64)>, new: (u64, u64)) -> Option<u64> {
    let (o, sys) = (old?, new.1);
    let dt = sys.checked_sub(o.1).filter(|d| *d > 0)?;
    // Conteneur redémarré : ses compteurs repartent de zéro.
    let used = new.0.checked_sub(o.0)?;
    u64::try_from((u128::from(used) * 1000 / u128::from(dt)).min(1000)).ok()
}

/// Processeur et mémoire des conteneurs en marche. « one-shot » répond tout de
/// suite : la différence se fait ici, d'un relevé à l'autre.
pub async fn usage(sock: &Path, list: &mut [Value]) {
    let mut seen = HashMap::new();
    let size = sizes(sock);
    for c in list.iter_mut() {
        c["size"] = json!(c["id"].as_str().and_then(|i| size.get(i)));
    }
    for c in list.iter_mut().filter(|c| c["state"] == "running").take(100) {
        let Some(id) = c["id"].as_str().map(str::to_owned) else { continue };
        let Ok(s) = get_json(sock, &format!("/containers/{id}/stats?stream=false&one-shot=true")).await else { continue };
        let n = |v: &Value| v.as_u64().unwrap_or(0);
        let cur = Count {
            cpu: (n(&s["cpu_stats"]["cpu_usage"]["total_usage"]), n(&s["cpu_stats"]["system_cpu_usage"])),
            io: [wire(&s, "rx_bytes"), wire(&s, "tx_bytes"), disk(&s, "read"), disk(&s, "write")],
            at: Instant::now(),
        };
        let old = LAST.lock().unwrap_or_else(PoisonError::into_inner).as_ref().and_then(|l| l.get(&id).copied());
        let speed = |i: usize| rate(old.map(|o| (o.io[i], (cur.at - o.at).as_secs_f64())), cur.io[i]);
        let (rx, tx) = (speed(0), speed(1));
        c["usage"] = json!({
            "cpu_permille": share(old.map(|o| o.cpu), cur.cpu),
            "net": rx.zip(tx).map(|(a, b)| a + b), "rx": rx, "tx": tx, "read": speed(2), "write": speed(3),
            "mem": n(&s["memory_stats"]["usage"]).saturating_sub(n(&s["memory_stats"]["stats"]["inactive_file"])),
            "mem_limit": n(&s["memory_stats"]["limit"]),
        });
        seen.insert(id, cur);
    }
    *LAST.lock().unwrap_or_else(PoisonError::into_inner) = Some(seen);
}

/// Un seul échantillon, réduit aux chiffres utiles.
pub async fn stats(sock: &Path, name: &str) -> Result<Value, BoxError> {
    let s = get_json(sock, &format!("/containers/{name}/stats?stream=false")).await?;
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let cpu = n(&s["cpu_stats"]["cpu_usage"]["total_usage"]).saturating_sub(n(&s["precpu_stats"]["cpu_usage"]["total_usage"]));
    let sys = n(&s["cpu_stats"]["system_cpu_usage"]).saturating_sub(n(&s["precpu_stats"]["system_cpu_usage"]));
    let cpus = n(&s["cpu_stats"]["online_cpus"]).max(1);
    Ok(json!({
        // Pour mille d'un cœur, en entier.
        "cpu_permille": if sys == 0 { 0 } else { u64::try_from(u128::from(cpu) * u128::from(cpus) * 1000 / u128::from(sys)).unwrap_or(0) },
        "mem": n(&s["memory_stats"]["usage"]).saturating_sub(n(&s["memory_stats"]["stats"]["inactive_file"])),
        "mem_limit": n(&s["memory_stats"]["limit"]),
        "net_rx": wire(&s, "rx_bytes"), "net_tx": wire(&s, "tx_bytes"),
        "io_read": disk(&s, "read"), "io_write": disk(&s, "write"),
    }))
}

/// Sépare le flux multiplexé de Docker (en-tête de 8 octets par bloc).
fn demux(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut r = raw;
    while let Some((h, rest)) = r.split_at_checked(8) {
        let n = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
        let n = n.min(rest.len());
        out.extend_from_slice(&rest[..n]);
        r = &rest[n..];
    }
    out
}

pub async fn logs(sock: &Path, name: &str, tail: u32, since: i64) -> Result<String, BoxError> {
    let info = get_json(sock, &format!("/containers/{name}/json")).await?;
    let raw = get(sock, &format!("/containers/{name}/logs?stdout=1&stderr=1&timestamps=1&tail={tail}&since={since}"), LIMIT).await?;
    let raw = if info["Config"]["Tty"] == true { raw } else { demux(&raw) };
    let text = String::from_utf8_lossy(&raw);
    let mut m = crate::mask::mask(&text);
    if m.len() > crate::exec::MAX_OUTPUT {
        let cut = m.len() - crate::exec::MAX_OUTPUT;
        let cut = (cut..m.len()).find(|i| m.is_char_boundary(*i)).unwrap_or(m.len());
        m = format!("[début tronqué]\n{}", &m[cut..]);
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    #[test]
    fn cpu_share_of_the_machine() {
        use super::share;
        assert_eq!(share(None, (5, 100)), None);
        assert_eq!(share(Some((5, 100)), (30, 200)), Some(250));
        assert_eq!(share(Some((5, 100)), (30, 100)), None);
        assert_eq!(share(Some((50, 100)), (3, 200)), None);
        assert_eq!(share(Some((0, 0)), (u64::MAX, 1)), Some(1000));
    }

    #[test]
    fn net_rate() {
        use super::rate;
        assert_eq!(rate(None, 5), None);
        assert_eq!(rate(Some((100, 0.2)), 200), None);
        assert_eq!(rate(Some((100, 10.0)), 1100), Some(100));
        assert_eq!(rate(Some((100, 10.0)), 50), None);
    }

    #[test]
    fn demux_handles_garbage() {
        assert_eq!(super::demux(b"\x01\0\0\0\0\0\0\x02hi\x02\0\0\0\0\0\0\x01!"), b"hi!");
        assert_eq!(super::demux(b"\x01\0\0\0\xff\xff\xff\xffhi"), b"hi");
        assert_eq!(super::demux(b"abc"), b"");
    }
}
