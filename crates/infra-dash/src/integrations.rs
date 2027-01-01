// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Proxmox, OPNsense et TrueNAS, en lecture seule, avec certificat épinglé.
//! Rien ne suppose une seule instance.
//! Seule exception à la lecture seule : une **deuxième** clé Proxmox, au choix
//! de l'utilisateur, qui ne peut qu'allumer et éteindre. Voir `power`.
use crate::app::{App, Shared};
use infra_common::http::{BoxError, Call, Trust, split_url};
use infra_common::util::now;
use serde_json::{Map, Value, json};

pub struct Instance {
    pub id: i64,
    pub kind: String,
    pub name: String,
    pub config: Value,
    secret: String,
}

impl Instance {
    pub fn load(app: &App, row: &Value) -> Result<Self, BoxError> {
        Ok(Self {
            id: row["id"].as_i64().ok_or("id")?,
            kind: row["type"].as_str().unwrap_or("").into(),
            name: row["name"].as_str().unwrap_or("").into(),
            config: serde_json::from_str(row["config"].as_str().unwrap_or("{}"))?,
            secret: app.secrets.text(row["secret_ref"].as_str().unwrap_or(""))?,
        })
    }

    pub fn draft(kind: &str, config: Value, secret: &str) -> Self {
        Self { id: 0, kind: kind.into(), name: String::new(), config, secret: secret.into() }
    }

    pub fn key(&self) -> String {
        format!("{}:{}", self.kind, self.id)
    }

    fn trust(&self) -> Trust {
        Trust::Pinned(self.config["fingerprint"].as_str().unwrap_or("").into())
    }

    fn url(&self) -> &str {
        self.config["url"].as_str().unwrap_or("").trim_end_matches('/')
    }

    async fn raw(&self, path: &str) -> Result<infra_common::http::Reply, BoxError> {
        let base = self.config["url"].as_str().unwrap_or("").trim_end_matches('/');
        let u = format!("{base}{path}");
        let auth = if self.kind == "proxmox" { format!("PVEAPIToken={}", self.secret) } else { format!("Basic {}", base64_std(self.secret.as_bytes())) };
        Call::get(&u).header("authorization", auth).send(&self.trust()).await
    }

    async fn get(&self, path: &str) -> Result<Value, BoxError> {
        let v = self.raw(path).await?.ok()?.json()?;
        Ok(if self.kind == "proxmox" { v["data"].clone() } else { v })
    }

    pub async fn collect(&self, app: &App) -> Result<Map<String, Value>, BoxError> {
        let v = match self.kind.as_str() {
            "proxmox" => self.proxmox(app).await?,
            "truenas" => {
                let (mut v, curves) = crate::truenas::collect(self.url(), &self.trust(), &self.secret, &app.source(&self.key()).data).await?;
                for (k, x) in curves {
                    app.metric(format!("{}:{k}", self.key()), x);
                }
                v["peer"] = self.peer().await;
                v
            }
            _ => self.opnsense(app).await?,
        };
        match v {
            Value::Object(m) => Ok(m),
            _ => Err("réponse inattendue".into()),
        }
    }

    // --- Proxmox ------------------------------------------------------------

    async fn proxmox(&self, app: &App) -> Result<Value, BoxError> {
        let res = self.get("/api2/json/cluster/resources").await?;
        let (mut nodes, mut guests, mut stores, mut tasks) = (vec![], vec![], vec![], vec![]);
        let old = app.source(&self.key()).data;
        let near = neighbours().await;
        for r in res.as_array().ok_or("réponse Proxmox inattendue")? {
            match r["type"].as_str() {
                Some("node") => nodes.push(r.clone()),
                Some("storage") => stores.push(json!({"storage": r["storage"], "node": r["node"], "status": r["status"], "disk": r["disk"], "maxdisk": r["maxdisk"], "shared": r["shared"], "type": r["plugintype"], "content": r["content"]})),
                Some(t @ ("qemu" | "lxc")) if r["template"] != 1 => {
                    let (n, id) = (r["node"].as_str().unwrap_or(""), r["vmid"].as_i64().unwrap_or(0));
                    let mut g = r.clone();
                    if host_memory(r) {
                        g["mem"] = Value::Null;
                    }
                    // onboot ne change presque jamais : relu toutes les 10 min.
                    let known = old.get("guests").and_then(Value::as_array).into_iter().flatten().find(|o| o["vmid"] == id && o["node"] == n && now() - o["conf_at"].as_i64().unwrap_or(0) < 600);
                    if let Some(k) = known {
                        g["onboot"] = k["onboot"].clone();
                        g["macs"] = k["macs"].clone();
                        g["ip"] = k["ip"].clone();
                        g["ostype"] = k["ostype"].clone();
                        g["conf_at"] = k["conf_at"].clone();
                    } else if safe(n) && let Ok(c) = self.get(&format!("/api2/json/nodes/{n}/{t}/{id}/config")).await {
                        g["onboot"] = json!(c["onboot"].as_i64() == Some(1) || c["onboot"] == "1");
                        g["macs"] = c.as_object().into_iter().flatten().filter(|(k, _)| k.starts_with("net")).filter_map(|(_, v)| mac_of(v.as_str()?)).collect();
                        g["ip"] = json!(["ipconfig0", "net0"].into_iter().find_map(|k| ip_of(c[k].as_str()?)));
                        g["ostype"] = c["ostype"].clone();
                        g["conf_at"] = json!(now());
                    }
                    // Adresse à laquelle le dashboard la voit, sur son propre réseau.
                    g["near"] = json!(near.iter().find(|x| g["macs"].as_array().into_iter().flatten().any(|m| *m == x.1.as_str())).map(|x| &x.0));
                    if let Some(o) = old.get("guests").and_then(Value::as_array).into_iter().flatten().find(|o| o["vmid"] == id && o["node"] == n) {
                        g["net"] = json!(net_rate(o, r, now()));
                    }
                    g["seen"] = json!(now());
                    guests.push(g);
                }
                _ => {}
            }
        }
        for n in &mut nodes {
            let Some(name) = n["node"].as_str().filter(|n| safe(n)).map(str::to_owned) else { continue };
            if n["status"] != "online" {
                continue;
            }
            if let Ok(s) = self.get(&format!("/api2/json/nodes/{name}/status")).await {
                n["detail"] = json!({"loadavg": s["loadavg"], "pveversion": s["pveversion"], "cpuinfo": s["cpuinfo"]["model"], "cpus": s["cpuinfo"]["cpus"], "sockets": s["cpuinfo"]["sockets"],
                    "swap": s["swap"], "rootfs": s["rootfs"], "wait": s["wait"], "ksm": s["ksm"]["shared"], "kernel": s["current-kernel"]["release"], "boot": s["boot-info"]["mode"]});
            }
            // Ce que Proxmox montre dans ses propres graphiques.
            if let Ok(l) = self.get(&format!("/api2/json/nodes/{name}/rrddata?timeframe=hour&cf=AVERAGE")).await {
                n["rrd"] = last_rrd(&l);
            }
            if let Ok(t) = self.get(&format!("/api2/json/nodes/{name}/tasks?limit=30")).await {
                tasks.extend(t.as_array().into_iter().flatten().map(|t| json!({"node": name, "type": t["type"], "id": t["id"], "user": t["user"], "status": t["status"], "start": t["starttime"], "end": t["endtime"], "upid": t["upid"]})));
            }
            if let Ok(d) = self.get(&format!("/api2/json/nodes/{name}/disks/list")).await {
                n["disks"] = d
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|d| json!({"dev": d["devpath"], "model": d["model"], "health": d["health"], "size": d["size"], "wearout": d["wearout"]}))
                    .collect();
            }
        }
        for n in &nodes {
            let at = format!("{}:node:{}", self.key(), n["node"].as_str().unwrap_or(""));
            let d = &n["detail"];
            let part = |v: &Value| Some(v["used"].as_f64()? * 100.0 / v["total"].as_f64().filter(|t| *t > 0.0)?);
            let first = d["loadavg"][0].as_str().and_then(|l| l.parse().ok());
            let all = [("wait", d["wait"].as_f64().map(|w| w * 100.0)), ("swap", part(&d["swap"])), ("root", part(&d["rootfs"])), ("load", first)];
            for (k, v) in all.into_iter().chain(RRD.iter().map(|k| (*k, n["rrd"][*k].as_f64()))) {
                if let Some(v) = v {
                    app.metric(format!("{at}:{k}"), v);
                }
            }
        }
        for s in &stores {
            if let (Some(u), Some(m)) = (s["disk"].as_f64(), s["maxdisk"].as_f64().filter(|m| *m > 0.0)) {
                app.metric(format!("{}:store:{}:{}", self.key(), s["node"].as_str().unwrap_or(""), s["storage"].as_str().unwrap_or("")), u * 100.0 / m);
            }
        }
        for g in guests.iter().filter(|g| g["status"] == "running") {
            if let Some(v) = g["net"].as_f64() {
                app.metric(format!("{}:vm:{}:net", self.key(), g["vmid"]), v);
            }
        }
        // Une VM arrêtée laisse un trou dans sa courbe, pas une ligne à zéro.
        for g in nodes.iter().chain(guests.iter().filter(|g| g["status"] == "running")) {
            let id = if g["type"] == "node" { format!("node:{}", g["node"].as_str().unwrap_or("")) } else { format!("vm:{}", g["vmid"]) };
            if let Some(c) = g["cpu"].as_f64() {
                app.metric(format!("{}:{id}:cpu", self.key()), c * 100.0);
            }
            if let (Some(u), Some(m)) = (g["mem"].as_f64(), g["maxmem"].as_f64())
                && m > 0.0
            {
                app.metric(format!("{}:{id}:mem", self.key()), u * 100.0 / m);
            }
        }
        Ok(json!({"nodes": nodes, "guests": guests, "storages": stores, "tasks": tasks}))
    }

    // --- OPNsense -----------------------------------------------------------

    async fn opnsense(&self, app: &App) -> Result<Value, BoxError> {
        let gw = self.get("/api/routes/gateway/status").await?;
        let items: Vec<Value> = gw["items"]
            .as_array()
            .ok_or("réponse OPNsense inattendue")?
            .iter()
            .map(|g| {
                json!({
                    "name": g["name"], "address": g["address"], "status": g["status"], "label": g["status_translated"],
                    // Codes de l'API : « none » = en ligne (pas de problème).
                    "up": !matches!(g["status"].as_str(), Some("down" | "force_down")),
                    "loss": leading(&g["loss"]), "delay": leading(&g["delay"]), "jitter": leading(&g["stddev"]), "monitor": g["monitor"],
                })
            })
            .collect();
        for g in &items {
            let n = g["name"].as_str().unwrap_or("");
            for k in ["loss", "delay"] {
                if let Some(v) = g[k].as_f64() {
                    app.metric(format!("{}:gw:{n}:{k}", self.key()), v);
                }
            }
        }
        // Le reste est optionnel : selon les privilèges et les services actifs.
        let vpn = self.get("/api/openvpn/service/search_sessions").await.ok().map(|v| {
            v["rows"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| json!({"id": r["id"], "name": r["description"], "type": r["type"], "status": r["status"], "since": r["connected_since"]}))
                .collect::<Vec<_>>()
        });
        let wg = self.get("/api/wireguard/service/show").await.ok().map(|v| {
            v["rows"].as_array().into_iter().flatten().filter(|r| r["type"] == "peer").map(|r| json!({"name": r["name"], "if": r["ifname"], "handshake": r["latest-handshake"], "status": r["peer-status"], "rx": r["transfer-rx"], "tx": r["transfer-tx"]})).collect::<Vec<_>>()
        });
        let vip = self.get("/api/diagnostics/interface/get_vip_status").await.ok().map(|v| v["rows"].clone());
        let fw = self.get("/api/core/firmware/status").await.ok().map(|v| {
            let n = |k: &str| v[k].as_array().map_or(0, Vec::len);
            json!({"version": v["product"]["product_version"], "status": v["status"], "message": v["status_msg"], "updates": n("upgrade_packages") + n("new_packages"), "reboot": v["needs_reboot"]})
        });
        // Privilège « Lobby: Dashboard », au choix : la mémoire et le disque.
        let mem = self.get("/api/diagnostics/system/system_resources").await.ok().and_then(|v| {
            let n = |k: &str| v["memory"][k].as_f64().or_else(|| v["memory"][k].as_str()?.parse().ok());
            let total = n("total").filter(|t| *t > 0.0)?;
            // Le cache de ZFS se rend tout seul : il ne compte pas comme pris.
            let used = (n("used")? - n("arc").unwrap_or(0.0)).clamp(0.0, total);
            app.metric(format!("{}:mem", self.key()), used * 100.0 / total);
            Some(json!({"used": used, "total": total}))
        });
        let disk = self.get("/api/diagnostics/system/system_disk").await.ok().and_then(|v| {
            let d = v["devices"].as_array()?.iter().find(|d| d["mountpoint"] == "/")?;
            let p = d["used_pct"].as_f64().filter(|p| (0.0..=100.0).contains(p))?;
            app.metric(format!("{}:disk", self.key()), p);
            Some(json!({"pct": p, "used": d["used"], "size": d["blocks"]}))
        });
        let time = self.get("/api/diagnostics/system/system_time").await.ok().map(|v| {
            let load: Vec<&str> = v["loadavg"].as_str().unwrap_or("").split(',').map(str::trim).filter(|l| l.parse::<f64>().is_ok()).collect();
            if let Some(l) = load.first().and_then(|l| l.parse().ok()) {
                app.metric(format!("{}:load", self.key()), l);
            }
            json!({"uptime": v["uptime"], "load": load})
        });
        // Privilège « Reporting: Traffic », au choix : le trafic de chaque carte.
        let old = app.source(&self.key()).data.get("traffic").cloned().unwrap_or_default();
        let traffic = self.get("/api/diagnostics/traffic/interface").await.ok().and_then(|v| flow(&old, &v));
        for i in traffic.iter().flat_map(|t| t["ifs"].as_array().into_iter().flatten()) {
            for k in ["in", "out"] {
                if let Some(v) = i[k].as_f64() {
                    app.metric(format!("{}:if:{}:{k}", self.key(), i["id"].as_str().unwrap_or("")), v);
                }
            }
        }
        let node = match self.config["node_exporter"].as_str().filter(|u| !u.is_empty()) {
            Some(u) => exporter(u).await.ok(),
            None => None,
        };
        Ok(
            json!({"gateways": items, "openvpn": vpn, "wireguard": wg, "carp": vip, "firmware": fw, "node": node, "memory": mem, "disk": disk, "time": time, "traffic": traffic, "peer": self.peer().await}),
        )
    }

    /// Son adresse et sa carte réseau, si elle est sur le même réseau que ce
    /// dashboard : de quoi reconnaître sa VM sans rien demander.
    async fn peer(&self) -> Value {
        let Ok((_, host, port, _)) = split_url(self.config["url"].as_str().unwrap_or("")) else { return Value::Null };
        let Ok(mut l) = tokio::net::lookup_host((host.trim_matches(['[', ']']), port)).await else { return Value::Null };
        let Some(ip) = l.next().map(|a| a.ip().to_string()) else { return Value::Null };
        let mac = neighbours().await.into_iter().find(|n| n.0 == ip).map(|n| n.1);
        json!({"ip": ip, "mac": mac})
    }

    /// Droits de la clé, tous chemins confondus.
    async fn rights(&self) -> Result<Vec<String>, BoxError> {
        let p = self.get("/api2/json/access/permissions").await?;
        let mut v: Vec<String> = p.as_object().into_iter().flatten().flat_map(|(_, m)| m.as_object().into_iter().flatten().map(|(k, _)| k.clone())).collect();
        v.sort();
        v.dedup();
        Ok(v)
    }

    /// La clé d'alimentation ne doit rien pouvoir faire d'autre.
    pub async fn test_power(&self) -> Result<(), BoxError> {
        let r = self.rights().await?;
        let extra = power_extra(&r);
        if !extra.is_empty() {
            return Err(format!("write_rights:{}", extra.join(", ")).into());
        }
        if r.iter().any(|k| k == POWER) { Ok(()) } else { Err("no_power_right".into()) }
    }

    /// Allume, éteint proprement ou redémarre une VM. `self` porte la clé
    /// d'alimentation. La demande est déjà signée et vérifiée par l'appelant.
    pub async fn power(&self, node: &str, kind: &str, vmid: i64, op: &str) -> Result<&'static str, BoxError> {
        if !safe(node) || !["qemu", "lxc"].contains(&kind) || !["start", "shutdown", "reboot"].contains(&op) || vmid < 1 {
            return Err("bad_value".into());
        }
        let base = self.config["url"].as_str().unwrap_or("").trim_end_matches('/');
        let u = format!("{base}/api2/json/nodes/{node}/{kind}/{vmid}/status/{op}");
        let r = Call::post(&u, Vec::new())
            .header("authorization", format!("PVEAPIToken={}", self.secret))
            .header("content-type", "application/x-www-form-urlencoded")
            .send(&self.trust())
            .await?
            .ok()?
            .json()?;
        let upid =
            r["data"].as_str().filter(|u| u.starts_with("UPID:") && u.len() < 256 && u.bytes().all(|c| c.is_ascii_alphanumeric() || b":@!._-".contains(&c)));
        let Some(upid) = upid else { return Ok("running") };
        let upid = upid.replace(':', "%3A").replace('@', "%40").replace('!', "%21");
        // Le plus souvent fini en quelques secondes ; sinon la page suit l'état.
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let Ok(t) = self.get(&format!("/api2/json/nodes/{node}/tasks/{upid}/status")).await else { break };
            if t["status"] == "stopped" {
                let e = t["exitstatus"].as_str().unwrap_or("");
                return if e == "OK" || e.starts_with("WARNINGS") { Ok("done") } else { Err(format!("Proxmox : {e}").into()) };
            }
        }
        Ok("running")
    }

    /// Bouton « Tester » : joignable, bon certificat, bons droits, et surtout
    /// **pas plus** de droits que nécessaire.
    pub async fn test(&self) -> Result<Value, BoxError> {
        if self.kind == "truenas" {
            return crate::truenas::test(self.url(), &self.trust(), &self.secret).await;
        }
        if self.kind == "proxmox" {
            let extra: Vec<String> = self.rights().await?.into_iter().filter(|k| !k.ends_with(".Audit")).collect();
            if !extra.is_empty() {
                return Err(format!("write_rights:{}", extra.join(", ")).into());
            }
            self.get("/api2/json/cluster/resources").await?;
            return Ok(json!({"ok": true, "warnings": []}));
        }
        self.get("/api/routes/gateway/status").await?;
        let mut w = vec![];
        // L'API ne dit pas quels droits possède une clé : on essaie de lire des
        // pages que infra-ro ne devrait jamais voir.
        for p in ["/api/auth/user/search", "/api/core/backup/backups/this", "/api/firewall/alias/search_item"] {
            if self.raw(p).await.is_ok_and(|r| r.status.is_success() && r.json().is_ok_and(|v| v["rows"].is_array() || v["items"].is_array())) {
                w.push(p);
            }
        }
        if w.is_empty() { Ok(json!({"ok": true, "warnings": []})) } else { Err(format!("write_rights:{}", w.join(", ")).into()) }
    }
}

pub async fn collect(app: Shared, row: Value) {
    let key = format!("{}:{}", row["type"].as_str().unwrap_or(""), row["id"]);
    let r = match Instance::load(&app, &row) {
        Ok(i) => {
            let r = tokio::time::timeout(std::time::Duration::from_secs(60), i.collect(&app)).await.unwrap_or_else(|_| Err("délai dépassé".into()));
            if let Ok(d) = &r {
                crate::alerts::instance_events(&app, &i, d);
            }
            r
        }
        Err(e) => Err(e),
    };
    if r.is_err() && row["type"] != "proxmox" && app.source(&key).ok {
        ask_proxmox(&app).await;
    }
    app.update(&key, r);
}

/// Une source vient de se taire. Proxmox dira tout de suite si elle est arrêtée.
pub async fn ask_proxmox(app: &Shared) {
    for i in app.db.all("SELECT * FROM integration_instances WHERE active=1 AND type='proxmox'", []).unwrap_or_default() {
        if now() - app.source(&format!("proxmox:{}", i["id"])).last_ok > 3 {
            Box::pin(collect(app.clone(), i)).await;
        }
    }
}

/// Un nom venu d'une API n'entre dans une URL que s'il est inoffensif.
fn safe(s: &str) -> bool {
    !s.is_empty() && s.len() < 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// Sans pilote dans la VM (FreeBSD, balloon coupé), Proxmox donne la mémoire
/// prise sur l'hôte : elle monte à 100 % et y reste, sans rien vouloir dire.
fn host_memory(g: &Value) -> bool {
    let n = |k: &str| g[k].as_f64();
    g["type"] == "qemu" && n("mem").is_some_and(|m| m > 0.0 && (n("memhost") == Some(m) || n("maxmem").is_some_and(|x| m >= x)))
}

/// Les voisins de ce dashboard, `(adresse, carte réseau)`, d'après le noyau.
async fn neighbours() -> Vec<(String, String)> {
    neighbours_of(&tokio::fs::read_to_string("/proc/net/arp").await.unwrap_or_default())
}

fn neighbours_of(t: &str) -> Vec<(String, String)> {
    t.lines()
        .skip(1)
        .filter_map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            // 0x2 : adresse confirmée. Sinon, la carte est inconnue.
            let known = i64::from_str_radix(c.get(2)?.trim_start_matches("0x"), 16).ok()? & 2 != 0;
            (known && c.get(3)?.len() == 17 && c[3] != "00:00:00:00:00:00").then(|| (c[0].to_owned(), c[3].to_uppercase()))
        })
        .collect()
}

/// `virtio=AA:BB:…,bridge=vmbr0`
fn mac_of(net: &str) -> Option<String> {
    net.split(',').filter_map(|p| p.split_once('=')).map(|(_, v)| v).find(|v| v.len() == 17 && v.split(':').count() == 6).map(str::to_uppercase)
}

const POWER: &str = "VM.PowerMgmt";

fn power_extra(rights: &[String]) -> Vec<&str> {
    rights.iter().map(String::as_str).filter(|k| *k != POWER && !k.ends_with(".Audit")).collect()
}

/// `ip=192.0.2.5/24,gw=…` : l'adresse fixe, si la configuration en donne une.
fn ip_of(net: &str) -> Option<String> {
    let ip = net.split(',').find_map(|p| p.trim().strip_prefix("ip="))?.split('/').next()?;
    ip.parse::<std::net::Ipv4Addr>().ok().map(|a| a.to_string())
}

/// Octets par seconde, reçus et envoyés, depuis le relevé d'avant.
fn net_rate(old: &Value, new: &Value, at: i64) -> Option<i64> {
    let sum = |v: &Value| Some(v["netin"].as_i64()? + v["netout"].as_i64()?);
    let secs = at - old["seen"].as_i64()?;
    let d = sum(new)? - sum(old)?;
    (secs > 0 && d >= 0).then(|| d / secs)
}

/// Colonnes gardées des mesures d'un nœud. Les « pressure » (temps passé à
/// attendre, en %) n'existent que depuis Proxmox 9.
const RRD: &[&str] = &["netin", "netout", "pressurecpusome", "pressureiosome", "pressurememorysome"];

/// Dernière mesure complète : la toute dernière est souvent encore vide.
fn last_rrd(l: &Value) -> Value {
    let last = l.as_array().into_iter().flatten().rev().find(|p| p["netin"].is_number());
    last.map(|p| RRD.iter().filter(|k| p[**k].is_number()).map(|k| ((*k).to_owned(), p[*k].clone())).collect()).unwrap_or_default()
}

/// Octets par seconde de chaque carte réseau du pare-feu, d'après ses compteurs
/// et ceux d'avant. Un compteur remis à zéro ne donne rien cette fois-là.
fn flow(old: &Value, new: &Value) -> Option<Value> {
    let n = |v: &Value| v.as_f64().or_else(|| v.as_str()?.parse().ok());
    let at = n(&new["time"])?;
    let secs = old["at"].as_f64().map(|o| at - o).filter(|s| *s > 0.0);
    let ifs: Vec<Value> = new["interfaces"]
        .as_object()?
        .iter()
        .take(64)
        .map(|(id, i)| {
            let (rx, tx) = (n(&i["bytes received"]), n(&i["bytes transmitted"]));
            let was = old["ifs"].as_array().into_iter().flatten().find(|o| o["id"] == id.as_str());
            let rate = |v: Option<f64>, k: &str| {
                let d = v? - was?[k].as_f64()?;
                if d < 0.0 { None } else { secs.map(|s| (d / s).round()) }
            };
            let (a, b): (Option<f64>, Option<f64>) = (rate(rx, "rx"), rate(tx, "tx"));
            json!({"id": id, "name": i["name"], "device": i["device"], "rx": rx, "tx": tx, "in": a, "out": b})
        })
        .collect();
    Some(json!({"at": at, "ifs": ifs}))
}

/// « 12.3 ms », « 0.0 % » ou « ~ ».
fn leading(v: &Value) -> Option<f64> {
    v.as_str()?.split_whitespace().next()?.parse().ok()
}

fn base64_std(b: &[u8]) -> String {
    let s = infra_proto::b64(b).replace('-', "+").replace('_', "/");
    format!("{s}{}", "=".repeat((4 - s.len() % 4) % 4))
}

/// Quelques valeurs de node_exporter (FreeBSD), par un lecteur minimal du
/// format texte de Prometheus.
async fn exporter(url: &str) -> Result<Value, BoxError> {
    let r = Call::get(url).send(&Trust::Public).await?.ok()?;
    Ok(parse_prometheus(&String::from_utf8_lossy(&r.body)))
}

const WANTED: &[&str] = &[
    "node_load1",
    "node_memory_size_bytes",
    "node_memory_free_bytes",
    "node_memory_inactive_bytes",
    "node_network_receive_bytes_total",
    "node_network_transmit_bytes_total",
    "node_boot_time_seconds",
    "node_cpu_temperature_celsius",
];

fn parse_prometheus(t: &str) -> Value {
    let mut m = Map::new();
    for l in t.lines().filter(|l| !l.starts_with('#')) {
        let Some((k, v)) = l.rsplit_once(' ') else { continue };
        let base = k.split('{').next().unwrap_or("");
        if WANTED.contains(&base)
            && m.len() < 200
            && let Ok(v) = v.parse::<f64>()
            && v.is_finite()
        {
            m.insert(k.into(), json!(v));
        }
    }
    Value::Object(m)
}

/// Contrôle commun à la création et au test.
pub fn check_config(kind: &str, c: &Value) -> Result<Value, BoxError> {
    if !["proxmox", "opnsense", "truenas"].contains(&kind) {
        return Err("bad_type".into());
    }
    let url = c["url"].as_str().unwrap_or("").trim_end_matches('/');
    let (https, _, _, path) = split_url(url).map_err(|_| "bad_url")?;
    if !https || path != "/" {
        return Err("bad_url".into());
    }
    let fp: String = c["fingerprint"].as_str().unwrap_or("").to_ascii_lowercase().chars().filter(|c| *c != ':').collect();
    if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad_fingerprint".into());
    }
    let watch: Vec<&str> = c["watch"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|w| !w.is_empty() && w.len() <= 64).take(64).collect();
    let mut out = json!({"url": url, "fingerprint": fp, "watch": watch});
    if let Some(v) = c["vm"].as_str().filter(|s| kind != "proxmox" && !s.is_empty()) {
        if v != "none" && !v.split_once('/').is_some_and(|(a, b)| [a, b].iter().all(|x| x.len() < 12 && x.parse::<u32>().is_ok())) {
            return Err("bad_value".into());
        }
        out["vm"] = json!(v);
    }
    if let Some(n) = c["node_exporter"].as_str().filter(|s| kind == "opnsense" && !s.is_empty()) {
        split_url(n).map_err(|_| "bad_url")?;
        out["node_exporter"] = json!(n);
    }
    Ok(out)
}

pub fn check_secret(kind: &str, s: &str) -> Result<(), BoxError> {
    let good = if kind == "proxmox" { s.contains('!') && s.contains('=') } else { s.split_once(':').is_some_and(|(k, v)| !k.is_empty() && !v.is_empty()) };
    if good && s.len() < 1000 && s.bytes().all(|c| c.is_ascii_graphic()) { Ok(()) } else { Err("bad_secret".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_parsers() {
        assert_eq!(mac_of("virtio=aa:bb:cc:dd:ee:ff,bridge=vmbr0").unwrap(), "AA:BB:CC:DD:EE:FF");
        assert_eq!(ip_of("name=eth0,bridge=vmbr0,ip=192.0.2.5/24,gw=192.0.2.1").unwrap(), "192.0.2.5");
        assert_eq!(ip_of("ip=dhcp"), None);
        assert_eq!(net_rate(&json!({"netin": 10, "netout": 10, "seen": 100}), &json!({"netin": 110, "netout": 110}), 110), Some(20));
        assert_eq!(net_rate(&json!({"netin": 10, "netout": 10, "seen": 100}), &json!({"netin": 0, "netout": 0}), 110), None);
        let r = ["VM.Audit", "VM.PowerMgmt", "VM.Config.Disk", "Sys.Modify"].map(String::from);
        assert_eq!(power_extra(&r), ["VM.Config.Disk", "Sys.Modify"]);
        assert_eq!(leading(&json!("12.3 ms")), Some(12.3));
        assert_eq!(leading(&json!("~")), None);
        assert_eq!(base64_std(b"a:b"), "YTpi");
        assert_eq!(base64_std(b"ab"), "YWI=");
        let l = json!([{"netin": 1.5, "netout": 2, "pressurecpusome": 0.4, "time": 5}, {"time": 6}]);
        assert_eq!(last_rrd(&l), json!({"netin": 1.5, "netout": 2, "pressurecpusome": 0.4}));
        assert!(last_rrd(&json!([{"time": 1}])).is_null());
        let t = |at: f64, a: &str| json!({"time": at, "interfaces": {"wan": {"name": "Internet", "bytes received": a, "bytes transmitted": 50}}});
        let one = flow(&Value::Null, &t(100.0, "1000")).unwrap();
        assert!(one["ifs"][0]["in"].is_null());
        let two = flow(&one, &t(110.0, "3000")).unwrap();
        assert_eq!((&two["ifs"][0]["in"], &two["ifs"][0]["out"]), (&json!(200.0), &json!(0.0)));
        assert!(flow(&two, &t(120.0, "10")).unwrap()["ifs"][0]["in"].is_null(), "compteur remis à zéro");
        assert!(flow(&Value::Null, &json!({"errorMessage": "x"})).is_none());
        let p = parse_prometheus("# HELP x\nnode_load1 0.5\nautre 3\nnode_network_receive_bytes_total{device=\"igb0\"} 1e3\nnode_load1 NaN\n");
        assert_eq!(p["node_network_receive_bytes_total{device=\"igb0\"}"], 1000.0);
        assert_eq!(p.as_object().unwrap().len(), 2);
        assert!(!safe("a/../b") && safe("pve-1"));
    }

    #[test]
    fn whose_memory_and_neighbours() {
        assert!(host_memory(&json!({"type": "qemu", "mem": 5.0, "memhost": 5.0, "maxmem": 9.0})));
        assert!(host_memory(&json!({"type": "qemu", "mem": 10.0, "maxmem": 9.0})));
        assert!(!host_memory(&json!({"type": "qemu", "mem": 5.0, "memhost": 7.0, "maxmem": 9.0})));
        assert!(!host_memory(&json!({"type": "lxc", "mem": 5.0, "memhost": 5.0, "maxmem": 5.0})));
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n192.0.2.1        0x1         0x2         aa:bb:cc:00:11:22     *        eth0\n192.0.2.9        0x1         0x0         00:00:00:00:00:00     *        eth0\nx\n";
        assert_eq!(neighbours_of(t), [("192.0.2.1".to_owned(), "AA:BB:CC:00:11:22".to_owned())]);
    }

    #[test]
    fn config_checks() {
        let fp = "ab".repeat(32);
        assert!(check_config("proxmox", &json!({"url": "https://192.0.2.1:8006/", "fingerprint": fp})).is_ok());
        for u in ["http://192.0.2.1", "https://a/chemin", "https://u:p@h", "ftp://x"] {
            assert!(check_config("proxmox", &json!({"url": u, "fingerprint": fp})).is_err(), "{u}");
        }
        assert!(check_config("proxmox", &json!({"url": "https://h", "fingerprint": ""})).is_err());
        let vm = |v: &str| check_config("opnsense", &json!({"url": "https://h", "fingerprint": fp, "vm": v}));
        assert!(vm("1/101").unwrap()["vm"] == "1/101" && vm("none").is_ok() && vm("").unwrap()["vm"].is_null());
        assert!(vm("1").is_err() && vm("a/b").is_err() && vm("1/2/3").is_err());
        assert!(check_secret("proxmox", "infra@pve!dash=uuid").is_ok());
        assert!(check_secret("opnsense", "cle:secret").is_ok());
        assert!(check_secret("opnsense", "a:b\r\nX: y").is_err());
        assert!(check_secret("truenas", "infra-ro:1-abc").is_ok() && check_secret("truenas", "1-abc").is_err());
        assert!(check_config("truenas", &json!({"url": "https://192.0.2.7", "fingerprint": fp, "vm": "1/104"})).unwrap()["vm"] == "1/104");
        assert!(check_config("truenas", &json!({"url": "http://192.0.2.7", "fingerprint": fp})).is_err(), "jamais sans chiffrement");
    }
}
