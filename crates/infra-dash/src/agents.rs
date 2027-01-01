// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Dialogue avec les agents : enrôlement, collecte, relais des signatures.
use crate::app::{App, Shared};
use infra_common::enroll::{check, join_code, join_token, mac, pair_code};
use infra_common::http::{Body, BoxError, Call, Reply, exchange, tls_connect};
use infra_common::hyper::Method;
use infra_common::hyper::body::Bytes;
use infra_common::util::{nonce, now};
use infra_common::{info, x509};
use infra_proto::action::{DASHBOARD, valid_agent_id, valid_name};
use infra_proto::canon::to_canonical;
use infra_proto::webauthn::sha256;
use infra_proto::{b64, hex, unb64};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone)]
struct Pending {
    token: String,
    until: i64,
    code: Option<String>,
    /// Le programme de l'agent, à donner à la machine si elle l'attend.
    file: Option<Bytes>,
    arm: Option<Bytes>,
}

/// Jetons d'enrôlement : en mémoire seulement, 15 minutes, usage unique.
#[derive(Default)]
pub struct Enrollments(Mutex<HashMap<String, Pending>>);

pub fn valid_address(a: &str) -> bool {
    a.parse::<IpAddr>().is_ok_and(|ip| !ip.is_unspecified() && !ip.is_multicast())
}

fn url(m: &Value, path: &str) -> String {
    let a = m["address"].as_str().unwrap_or("");
    let a = if a.contains(':') { format!("[{a}]") } else { a.to_owned() };
    format!("https://{a}:{}{path}", m["port"])
}

pub fn machine(app: &App, id: &str) -> Result<Value, BoxError> {
    app.db.one("SELECT * FROM machines WHERE id=?1", [id])?.ok_or_else(|| "unknown_machine".into())
}

/// Appel vers un agent. `auth` est relayé tel quel : le dashboard ne peut ni
/// le fabriquer ni le modifier.
pub async fn call(app: &App, m: &Value, method: Method, path: &str, body: Body, auth: Option<&str>, secs: u64) -> Result<Reply, BoxError> {
    let u = url(m, path);
    let mut c = Call { method, body, ..Call::get(&u) }.timeout(secs);
    if let Some(a) = auth {
        c = c.header(infra_proto::AUTH_HEADER, a);
    }
    c.send(&app.pki.trust(m["id"].as_str().unwrap_or(""))).await
}

/// Un tuyau vers l'agent, pour le terminal d'un docker.
#[cfg(feature = "ssh-terminal")]
pub async fn pipe(app: &App, m: &Value, path: &str, headers: Vec<(&'static str, String)>) -> Result<infra_common::hyper::upgrade::Upgraded, BoxError> {
    infra_common::http::open_pipe(&url(m, path), &app.pki.trust(m["id"].as_str().unwrap_or("")), headers).await
}

impl Enrollments {
    /// Crée la machine et renvoie la commande à lancer dessus.
    pub fn create(&self, app: &App, b: &Value, dash_ip: &str) -> Result<Value, BoxError> {
        let id = b["id"].as_str().unwrap_or("");
        let (name, addr, mode) = (b["name"].as_str().unwrap_or("").trim(), b["address"].as_str().unwrap_or(""), b["mode"].as_str().unwrap_or("debian"));
        if !valid_agent_id(id) || id == DASHBOARD || name.is_empty() || name.len() > 80 {
            return Err("bad_name".into());
        }
        if !valid_address(addr) {
            return Err("bad_address".into());
        }
        if !["debian", "linux", "unraid", "proxmox", "other"].contains(&mode) {
            return Err("bad_mode".into());
        }
        let port = b["port"].as_i64().unwrap_or(8130);
        if !(1..=65535).contains(&port) {
            return Err("bad_port".into());
        }
        // Compte du terminal web, préparé par la même commande. Il finit dans une
        // ligne lancée en root : rien d'autre qu'un nom de compte.
        let term = match b["terminal"].as_str().unwrap_or("") {
            "" => String::new(),
            u if valid_name(u) && u != "root" && u.as_bytes()[0].is_ascii_lowercase() && ["debian", "linux", "other"].contains(&mode) => {
                format!(" --terminal {u}")
            }
            _ => return Err("bad_user".into()),
        };
        let term = if b["docker"] == true && ["debian", "linux", "other"].contains(&mode) { format!("{term} --docker") } else { term };
        match app.db.one("SELECT state FROM machines WHERE id=?1", [id])? {
            Some(m) if m["state"] != "pending" && b["reenroll"] != true => return Err("exists".into()),
            _ => {}
        }
        app.db.run(
            "INSERT INTO machines(id,name,mode,address,port,state,created) VALUES(?1,?2,?3,?4,?5,'pending',?6) ON CONFLICT(id) DO UPDATE SET name=excluded.name,mode=excluded.mode,address=excluded.address,port=excluded.port,state='pending'",
            (id, name, mode, addr, port, now()),
        )?;
        let short = join_code();
        let t = join_token(&short).ok_or("code")?;
        self.0.lock().unwrap_or_else(|e| e.into_inner()).insert(id.into(), Pending { token: t.clone(), until: now() + 900, code: None, file: None, arm: None });
        let listen = if addr.contains(':') { format!("[{addr}]:{port}") } else { format!("{addr}:{port}") };
        let force = if b["reenroll"] == true { " --force" } else { "" };
        // Le jeton passe par l'environnement : les arguments d'un programme sont
        // visibles de tous les comptes de la machine.
        let enroll = format!("enroll --ca SHA256:{} --listen {listen} --from {dash_ip} --mode {mode}{force}{term}", app.pki.ca_fingerprint());
        let v4 = addr.parse::<Ipv4Addr>().ok().zip(dash_ip.parse::<Ipv4Addr>().ok());
        // Un ancien agent occupe déjà le port : on ne sait l'arrêter qu'avec systemd.
        let one = v4
            .filter(|_| force.is_empty() || ["debian", "linux", "proxmox"].contains(&mode))
            .zip(std::fs::read(app.cfg.ui.with_file_name("infra-agent")).ok())
            .map(|((to, from), f)| {
                let arm = std::fs::read(app.cfg.ui.with_file_name("infra-agent-aarch64")).ok();
                let sha = |f: &Vec<u8>| hex(&sha256(f));
                let c = install_command((to, port), from, &sha(&f), arm.as_ref().map(sha), (&t, &enroll), !force.is_empty());
                if let Some(p) = self.0.lock().unwrap_or_else(|e| e.into_inner()).get_mut(id) {
                    p.file = Some(f.into());
                    p.arm = arm.map(Into::into);
                }
                c
            });
        Ok(
            json!({"command": as_root(&format!("infra-agent {enroll} --token {t}")), "install": one, "code": short, "online": crate::releases::join_command(app, port, &short, &format!("{force}{term}")), "plugin": crate::releases::plugin_url(app).filter(|_| mode == "unraid"), "expires": now() + 900}),
        )
    }

    /// Où en est la machine à ajouter ? Si elle attend le programme de l'agent,
    /// il lui est envoyé. C'est toujours le dashboard qui se connecte.
    pub async fn waiting(&self, app: &App, id: &str) -> Result<&'static str, BoxError> {
        let m = machine(app, id)?;
        let p = self.0.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned().filter(|p| p.until > now() && p.code.is_none()).ok_or("token_expired")?;
        let at = SocketAddr::new(m["address"].as_str().unwrap_or("").parse()?, u16::try_from(m["port"].as_i64().unwrap_or(0))?);
        let Ok(Ok(mut c)) = tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(at)).await else { return Ok("absent") };
        // L'agent, lui, ne parle jamais en premier (TLS).
        let mut hello = [0u8; HELLO.len()];
        match tokio::time::timeout(Duration::from_secs(1), c.read_exact(&mut hello)).await {
            Err(_) => return Ok("ready"),
            Ok(Ok(_)) if hello == *HELLO || hello == *HELLO_ARM => {}
            Ok(_) => return Ok("absent"),
        }
        let f = if hello == *HELLO { p.file } else { p.arm }.ok_or("not_found")?;
        // Pas de TLS ici : la commande contient l'empreinte du fichier.
        let send = async {
            c.write_all(&f).await?;
            c.shutdown().await
        };
        tokio::time::timeout(Duration::from_secs(120), send).await.map_err(|_| "délai dépassé")??;
        Ok("sent")
    }

    /// Se connecte à l'agent en attente, prouve le jeton et signe son certificat.
    pub async fn connect(&self, app: &App, id: &str) -> Result<Value, BoxError> {
        let m = machine(app, id)?;
        let p = self.0.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned().filter(|p| p.until > now() && p.code.is_none()).ok_or("token_expired")?;
        let addr: IpAddr = m["address"].as_str().unwrap_or("").parse()?;
        let port = u16::try_from(m["port"].as_i64().unwrap_or(0))?;
        let run = async {
            // 1. Première connexion : on capture le certificat provisoire.
            let nd = nonce();
            let (fp, r) = self
                .post(
                    app,
                    addr,
                    port,
                    "/enroll/hello",
                    |fp| json!({"nonce": nd, "ca": app.pki.ca_fingerprint(), "mac": mac(&p.token, &["dash", &nd, &app.pki.ca_fingerprint(), fp])}),
                    None,
                )
                .await?;
            let g = |k: &str| r[k].as_str().ok_or("réponse incomplète");
            let (na, pk, inf) = (g("nonce")?, g("public_key")?, g("info")?);
            if !check(&p.token, &["agent", &nd, na, pk, inf, &app.pki.ca_fingerprint(), &fp], g("mac")?) {
                return Err::<Value, BoxError>("intercepted".into());
            }
            // 2. L'agent a prouvé le jeton : on certifie sa clé.
            let cert = app.pki.issue_agent(id, &addr.to_string(), &unb64(pk).ok_or("clé")?)?;
            let payload = to_canonical(&json!({"agent_id": id, "ca": b64(&app.pki.ca), "cert": b64(&cert), "client_fp": app.pki.client_fingerprint(), "signers": app.db.setting("signers")})).map_err(|_| "canonisation")?;
            let tag = mac(&p.token, &["finish", na, &payload, &fp]);
            self.post(app, addr, port, "/enroll/finish", |_| json!({"payload": payload, "mac": tag}), Some(&fp)).await?;
            let i: Value = serde_json::from_str(inf)?;
            app.db.run(
                "UPDATE machines SET ssh_host_key=?2, cert_not_after=?3, info=?4, mode=?5, state='confirm', audit_seq=0, audit_hash='' WHERE id=?1",
                (id, i["ssh_host_key"].as_str(), x509::info(&cert).map(|i| i.not_after), inf, i["mode"].as_str().unwrap_or("debian")),
            )?;
            Ok(json!({"code": pair_code(&app.pki.ca_fingerprint(), &app.pki.client_fingerprint(), &x509::fingerprint(&cert)), "info": i}))
        };
        let r = tokio::time::timeout(Duration::from_secs(30), run).await.map_err(|_| "délai dépassé")??;
        // Jeton consommé.
        if let Some(e) = self.0.lock().unwrap_or_else(|e| e.into_inner()).get_mut(id) {
            e.code = r["code"].as_str().map(str::to_owned);
        }
        Ok(r)
    }

    async fn post(
        &self,
        app: &App,
        addr: IpAddr,
        port: u16,
        path: &str,
        body: impl FnOnce(&str) -> Value,
        expect: Option<&str>,
    ) -> Result<(String, Value), BoxError> {
        let tcp = tokio::net::TcpStream::connect((addr, port)).await?;
        let io = tls_connect(tcp, app.pki.enroll_config()?, &addr.to_string()).await?;
        let fp = io.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| x509::fingerprint(c)).ok_or("aucun certificat")?;
        if expect.is_some_and(|e| e != fp) {
            return Err("intercepted".into());
        }
        let b = body(&fp).to_string();
        let r = exchange(io, "agent", path, Method::POST, vec![], b.into(), 64 * 1024).await?;
        let v = r.json()?;
        if !r.status.is_success() {
            return Err(v["error"].as_str().unwrap_or("refusé").to_owned().into());
        }
        Ok((fp, v))
    }

    /// L'admin a comparé les codes. `ok` faux : tout est jeté.
    pub fn confirm(&self, app: &App, id: &str, ok: bool) -> Result<(), BoxError> {
        let p = self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        if p.is_none_or(|p| p.code.is_none()) {
            return Err("token_expired".into());
        }
        app.db.run("UPDATE machines SET state=?2 WHERE id=?1 AND state='confirm'", (id, if ok { "active" } else { "pending" }))?;
        Ok(())
    }
}

/// Premier mot de la machine qui attend le programme.
const HELLO: &[u8; 12] = b"INFRA-AGENT\n";
/// Le même, d'une machine ARM 64 bits (Raspberry Pi…).
const HELLO_ARM: &[u8; 12] = b"INFRA-ARM64\n";

/// Début des commandes qui portent un jeton : la ligne sort tout de suite de
/// l'historique du terminal, même si elle est interrompue ensuite.
const FORGET: &str = "[ -z \"$BASH_VERSION\" ] || history -d -1 2>/dev/null; ";

/// La commande entière en root, même collée avec un compte sudo, ou avec « sudo »
/// ajouté devant (il ne couvre alors que le début, sans effet). Le script passe
/// par l'entrée standard : le jeton ne se voit pas dans « ps ».
pub fn as_root(script: &str) -> String {
    let quoted = script.replace('\'', "'\\''");
    format!(
        "{FORGET}if [ \"$(id -u)\" = 0 ]; then set -- sh; elif command -v sudo >/dev/null; then set -- sudo sh; else set --; echo 'Il faut être root : tape « su - », puis colle la commande encore une fois.' >&2; fi; [ $# = 0 ] || printf '%s\\n' '{quoted}' | \"$@\""
    )
}

/// Attend le programme sur le port de l'agent, seulement depuis le dashboard, le
/// vérifie, puis enrôle. Rien ne s'exécute si l'empreinte diffère. `perl` est
/// toujours là sur Debian, contrairement à curl.
fn install_command((to, port): (Ipv4Addr, i64), from: Ipv4Addr, sha: &str, arm: Option<String>, (token, enroll): (&str, &str), replace: bool) -> String {
    let stop = if replace { "systemctl stop infra-agent; " } else { "" };
    // Chaque type de processeur a son programme, donc son empreinte.
    let arm = arm.map(|a| format!("[ \"$(uname -m)\" != aarch64 ] || {{ h=INFRA-ARM64; s={a}; }}; ")).unwrap_or_default();
    as_root(&format!(
        "{stop}h=INFRA-AGENT; s={sha}; {arm}f=$(mktemp /root/infra-agent.XXXXXX) && perl -MIO::Socket::INET -e '$|=1;$SIG{{ALRM}}=sub{{die\"15 min\\n\"}};alarm 900;$s=IO::Socket::INET->new(Listen=>5,ReuseAddr=>1,LocalAddr=>\"{to}\",LocalPort=>{port}) or die \"port {port}: $!\\n\";print STDERR \"Infraligator...\\n\";do{{$c=$s->accept or die}}while $c->peerhost ne \"{from}\";syswrite $c,\"$ARGV[0]\\n\";binmode STDOUT;print $b while read $c,$b,65536' \"$h\" > \"$f\" && echo \"$s  $f\" | sha256sum -c - && chmod 700 \"$f\" && INFRA_TOKEN={token} \"$f\" {enroll}; rm -f \"$f\""
    ))
}

/// Une collecte complète d'un agent.
pub async fn collect(app: Shared, m: Value) {
    let id = m["id"].as_str().unwrap_or("").to_owned();
    let key = format!("agent:{id}");
    let r = gather(&app, &m).await;
    if let Ok(d) = &r {
        crate::alerts::parity_event(&app, &m, d);
        after(&app, &m, d);
    } else if app.source(&key).ok {
        crate::integrations::ask_proxmox(&app).await;
    }
    app.update(&key, r);
}

async fn gather(app: &App, m: &Value) -> Result<Map<String, Value>, BoxError> {
    let mut out = Map::new();
    let mut paths = vec!["health", "system", "stacks", "mounts"];
    if m["mode"] == "proxmox" {
        // Seulement ses propres chiffres ; le reste vient de la clé en lecture seule.
        paths.truncate(2);
    }
    if m["mode"] == "unraid" {
        paths.extend(["unraid/array", "unraid/parity", "unraid/disks", "unraid/shares", "unraid/server"]);
    }
    for p in paths {
        let r = call(app, m, Method::GET, &format!("/v1/{p}"), Body::empty(), None, 25).await?;
        let v = r.json().unwrap_or_default();
        if r.status.is_success() {
            out.insert(p.trim_start_matches("unraid/").into(), v);
        } else if p == "health" && r.status != 401 {
            return Err(format!("agent : {}", v["error"].as_str().unwrap_or("erreur")).into());
        } else {
            // 401 : la politique de l'agent exige une signature même ici.
            out.insert(p.trim_start_matches("unraid/").into(), json!({"error": v["error"]}));
        }
    }
    Ok(out)
}

fn after(app: &App, m: &Value, d: &Map<String, Value>) {
    let id = m["id"].as_str().unwrap_or("");
    let (Some(s), Some(h)) = (d.get("system"), d.get("health")) else { return };
    if let Some(c) = s["cpu_permille"].as_f64() {
        app.metric(format!("agent:{id}:cpu"), c / 10.0);
    }
    if let (Some(t), Some(a)) = (s["mem_total"].as_f64(), s["mem_available"].as_f64())
        && t > 0.0
    {
        app.metric(format!("agent:{id}:mem"), (t - a) * 100.0 / t);
    }
    let load = s["load"][0].as_str().and_then(|l| l.parse().ok());
    let swap = s["swap_total"].as_f64().filter(|t| *t > 0.0).zip(s["swap_free"].as_f64()).map(|(t, f)| (t - f) * 100.0 / t);
    for (k, v) in [("load", load), ("swap", swap), ("net", s["net"].as_f64())] {
        if let Some(v) = v {
            app.metric(format!("agent:{id}:{k}"), v);
        }
    }
    // Unraid donne ses cœurs avec le reste de son tableau de bord.
    let cores = [s, d.get("server").unwrap_or(&Value::Null)].into_iter().filter_map(|x| x["cores"].as_array()).find(|l| !l.is_empty());
    for (i, c) in cores.into_iter().flatten().enumerate().take(256) {
        if let Some(c) = c.as_f64() {
            app.metric(format!("agent:{id}:core:{i}"), c / 10.0);
        }
    }
    unraid(app, id, d);
    for k in s["disks"].as_array().into_iter().flatten() {
        if let (Some(u), Some(t)) = (k["used"].as_f64(), k["size"].as_f64())
            && t > 0.0
        {
            app.metric(format!("agent:{id}:disk:{}", k["mount"].as_str().unwrap_or("")), u * 100.0 / t);
        }
    }
    // Conteneurs : au plus 100 courbes par machine.
    let none = Value::Null;
    let st = d.get("stacks").unwrap_or(&none);
    let arr = |v: &'_ Value| v.as_array().cloned().unwrap_or_default();
    for c in arr(&st["stacks"]).iter().flat_map(|x| arr(&x["containers"])).chain(arr(&st["other"])).take(100) {
        let u = &c["usage"];
        let Some(n) = c["name"].as_str() else { continue };
        if let Some(p) = u["cpu_permille"].as_f64() {
            app.metric(format!("agent:{id}:box:{n}:cpu"), p / 10.0);
        }
        if let (Some(m), Some(t)) = (u["mem"].as_f64(), u["mem_limit"].as_f64())
            && t > 0.0
        {
            app.metric(format!("agent:{id}:box:{n}:mem"), m * 100.0 / t);
        }
        for (k, s) in [("rx", "netin"), ("tx", "netout"), ("read", "read"), ("write", "write")] {
            if let Some(v) = u[k].as_f64() {
                app.metric(format!("agent:{id}:box:{n}:{s}"), v);
            }
        }
    }
    // SSH installé après l'enrôlement : sa clé arrive par le canal chiffré de
    // l'agent. Une clé déjà connue n'est jamais remplacée ici.
    if m["ssh_host_key"].as_str().unwrap_or("").is_empty()
        && let Some(k) = h["ssh_host_key"].as_str().filter(|k| k.starts_with("ssh-ed25519 ") && k.len() < 200)
    {
        let _ = app.db.run("UPDATE machines SET ssh_host_key=?2 WHERE id=?1 AND COALESCE(ssh_host_key,'')=''", (id, k));
    }
    // Journal de l'agent : il ne peut que grandir. Sinon il a été touché.
    let (seq, hash) = (h["audit"]["seq"].as_i64().unwrap_or(0), h["audit"]["hash"].as_str().unwrap_or(""));
    let (old, old_hash) = (m["audit_seq"].as_i64().unwrap_or(0), m["audit_hash"].as_str().unwrap_or(""));
    let key = format!("agent:{id}");
    let name = m["name"].as_str().unwrap_or(id);
    if old > 0 && (seq < old || (seq == old && hash != old_hash)) {
        let t = app.tr(format!("{name} : journal d'audit modifié"), format!("{name}: audit log altered"));
        crate::alerts::event(
            app,
            &key,
            3,
            &t,
            &app.tr(format!("Entrée {seq}, alors que {old} était déjà connue."), format!("Entry {seq}, but {old} was already known.")),
            &format!("/machines/{id}"),
        );
    }
    if seq != old || hash != old_hash {
        let _ = app.db.run("UPDATE machines SET audit_seq=?2, audit_hash=?3 WHERE id=?1", (id, seq, hash));
    }
    // Échecs de signature : compteur remis à zéro quand l'agent redémarre.
    let prev = app.source(&key).data.get("health").cloned().unwrap_or_default();
    let (n, was) = (h["sig_failures"].as_i64().unwrap_or(0), if prev["started"] == h["started"] { prev["sig_failures"].as_i64().unwrap_or(0) } else { 0 });
    if n > was && !prev.is_null() {
        let t = app.tr(format!("{name} : signature refusée"), format!("{name}: signature refused"));
        crate::alerts::event(
            app,
            &key,
            2,
            &t,
            &app.tr(format!("{} demande(s) avec une signature invalide.", n - was), format!("{} request(s) with an invalid signature.", n - was)),
            &format!("/machines/{id}"),
        );
    }
}

/// Courbes propres à Unraid : place de l'array et du cache, réseau, parité.
fn unraid(app: &App, id: &str, d: &Map<String, Value>) {
    let list = |v: Option<&Value>| v.and_then(Value::as_array).cloned().unwrap_or_default();
    let disks = list(d.get("disks").map(|k| &k["disks"]));
    for (kind, name) in [("Data", "array"), ("Cache", "cache")] {
        let sum = |f: &str| disks.iter().filter(|k| k["type"] == kind).filter_map(|k| k[f].as_f64()).sum::<f64>();
        let total = sum("size");
        if total > 0.0 {
            app.metric(format!("agent:{id}:{name}"), sum("used") * 100.0 / total);
        }
    }
    let ports = list(d.get("server").map(|s| &s["ports"]));
    for (k, name) in [("rx", "netin"), ("tx", "netout")] {
        if !ports.is_empty() {
            app.metric(format!("agent:{id}:{name}"), infra_proto::layout::ports_total(&ports, k));
        }
    }
    if let Some(p) = d.get("parity").filter(|p| p["running"] == true).and_then(|p| p["permille"].as_f64()) {
        app.metric(format!("agent:{id}:parity"), p / 10.0);
    }
}

/// Renouvelle le certificat d'un agent par le canal mTLS existant.
pub async fn renew(app: &App, m: &Value) -> Result<(), BoxError> {
    let id = m["id"].as_str().ok_or("id")?;
    let r = call(app, m, Method::POST, "/v1/cert/begin", Body::empty(), None, 20).await?.ok()?.json()?;
    let pk = r["public_key"].as_str().and_then(unb64).ok_or("clé absente")?;
    let cert = app.pki.issue_agent(id, m["address"].as_str().unwrap_or(""), &pk)?;
    let r = call(app, m, Method::POST, "/v1/cert/finish", json!({"cert": b64(&cert)}).to_string().into(), None, 20).await?.ok()?.json()?;
    app.db.run("UPDATE machines SET cert_not_after=?2 WHERE id=?1", (id, r["cert_not_after"].as_i64()))?;
    info!("certificat d'agent renouvelé", "agent": id);
    Ok(())
}

/// Même calcul que l'agent, pour comparer à l'œil.
pub fn key_fingerprint(public_key: &str) -> String {
    let h = hex(&sha256(public_key.as_bytes()));
    h.as_bytes()[..32].chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_processor_gets_its_own_program() {
        let at = ("192.0.2.2".parse().unwrap(), 8130);
        let say = |cpu: &str, arm: Option<&str>| {
            let c = install_command(at, "192.0.2.1".parse().unwrap(), "aa", arm.map(Into::into), ("jeton", "enroll"), false);
            let (_, body) = c.split_once("printf '%s\\n' '").unwrap();
            let (head, _) = body.split_once("f=$(mktemp").unwrap();
            let o = std::process::Command::new("sh").args(["-c", &format!("uname() {{ echo {cpu}; }}; {head} echo $h $s")]).output().unwrap();
            String::from_utf8(o.stdout).unwrap().trim().to_owned()
        };
        assert_eq!(say("x86_64", Some("bb")), "INFRA-AGENT aa");
        assert_eq!(say("aarch64", Some("bb")), "INFRA-ARM64 bb");
        assert_eq!(say("aarch64", None), "INFRA-AGENT aa");
    }

    /// Root, compte sudo, « sudo » ajouté devant, et ni l'un ni l'autre.
    #[test]
    fn the_whole_command_runs_as_root() {
        let d = std::env::temp_dir().join(format!("sudo-{}", infra_common::util::token()));
        std::fs::create_dir_all(&d).unwrap();
        let put = |n: &str, t: &str| {
            let p = d.join(n);
            std::fs::write(&p, t).unwrap();
            std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        };
        // Faux « id » et faux « sudo » : le second fait passer pour root.
        put("id", "#!/bin/sh\necho ${FAUX_ID:-1000}\n");
        let run = |cmd: &str, id: &str, path: &str| {
            let o = std::process::Command::new("/bin/bash").args(["-c", cmd]).env("PATH", path).env("FAUX_ID", id).output().unwrap();
            (String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
        };
        let cmd = as_root("a='il dit \"ok\"'; echo \"$(id -u) $a\"; cat; echo fin");
        for n in ["sh", "cat"] {
            std::os::unix::fs::symlink(format!("/bin/{n}"), d.join(n)).unwrap();
        }
        let only = d.to_str().unwrap().to_owned();
        assert_eq!(run(&cmd, "0", &only).0, "0 il dit \"ok\"\nfin\n");
        let (out, err) = run(&cmd, "1000", &only);
        assert!(out.is_empty() && err.contains("su -"), "{out}{err}");
        put("sudo", "#!/bin/sh\nFAUX_ID=0 exec \"$@\"\n");
        assert_eq!(run(&cmd, "1000", &only).0, "0 il dit \"ok\"\nfin\n");
        assert_eq!(run(&format!("sudo {cmd}"), "1000", &only).0, "0 il dit \"ok\"\nfin\n");
        std::fs::remove_dir_all(d).unwrap();
    }
}
