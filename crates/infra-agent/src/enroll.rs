// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! `infra-agent enroll` : attend le dashboard, prouve le jeton, reçoit son
//! certificat et la liste des clés autorisées.
use crate::config::{Config, Mode, Tunable};
use crate::{install, server::key_fingerprint};
use infra_common::enroll::{check, mac, pair_code};
use infra_common::http::{Body, BoxError, json_response, read_body, serve};
use infra_common::hyper::body::Incoming;
use infra_common::hyper::{Method, Request, Response, StatusCode};
use infra_common::tls::{self, ReloadableCert};
use infra_common::tokio_rustls::TlsAcceptor;
use infra_common::util::{mkdir_guarded, nonce, now, write_atomic};
use infra_common::x509::{self, Key, Usage};
use infra_proto::action::agent_dns;
use infra_proto::canon::to_canonical;
use infra_proto::signers::Signers;
use infra_proto::{b64, unb64};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Args {
    pub token: String,
    /// Vide avec `join` : elle arrive avec la preuve du jeton.
    pub ca: String,
    pub listen: SocketAddr,
    /// Absente avec `join` : ce sera celle qui prouve le jeton.
    pub from: Option<IpAddr>,
    pub mode: Mode,
    pub etc: PathBuf,
    pub force: bool,
    /// Compte du terminal web, à préparer en même temps.
    pub terminal: Option<String>,
    /// Installer aussi Docker, s'il manque.
    pub docker: bool,
    /// Faux dans les tests : n'installe ni utilisateur ni service.
    pub system: bool,
}

struct Session {
    a: Args,
    key: Key,
    own_fp: String,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    nonce_a: Option<String>,
    failures: u32,
    /// Connexion en cours : (adresse du dashboard, adresse d'ici).
    ends: Option<(IpAddr, SocketAddr)>,
    /// Empreinte de la CA qui a prouvé le jeton.
    proved: Option<String>,
    done: Option<Result<String, String>>,
}

pub async fn run(a: Args) -> Result<(), BoxError> {
    if a.etc.join("config.json").exists() && !a.force {
        return Err("machine déjà enrôlée (ajoute --force pour recommencer)".into());
    }
    if a.token.len() < 40 || (a.from.is_some() && a.listen.ip().is_unspecified()) {
        return Err("jeton ou adresse d'écoute invalide".into());
    }
    // Un Proxmox ne reçoit jamais l'agent qui peut agir.
    if a.system && install::detect() == Mode::Proxmox && a.mode != Mode::Proxmox {
        return Err("ici c'est un Proxmox : dans le dashboard, ouvre la « Config » de ce Proxmox, puis « Ajouter l'agent »".into());
    }
    if a.system && Path::new("/usr/bin/midclt").exists() {
        return Err("TrueNAS n'est pas encore pris en charge : il efface à chaque mise à jour ce qu'on y installe. Rien n'a été changé".into());
    }
    let ca_fp = a.ca.trim_start_matches("SHA256:").to_ascii_lowercase();
    if ca_fp.len() != 64 && a.from.is_some() {
        return Err("empreinte de CA invalide".into());
    }
    if a.system {
        // Avant le service : il rejoint le groupe de Docker dès son installation.
        if a.docker
            && let Err(e) = install::docker_install(a.mode).await
        {
            println!("\nDocker laissé de côté : {e}\nLa machine se relie quand même.\n");
        }
        install::install(a.mode).await?;
        if a.mode.two_parts() || a.mode == Mode::Proxmox {
            // Libère le port si un ancien agent tourne encore (--force).
            crate::exec::run("systemctl", &["stop", "infra-agent.service"], 30).await;
        } else if a.mode == Mode::Unraid {
            install::stop_unraid().await;
        }
    }
    // Avant tout échange : la clé de `sshd` part vers le dashboard avec le reste.
    let mut terminal = a.terminal.clone().filter(|_| a.system);
    if let Some(u) = &terminal
        && let Err(e) = install::sshd_install(a.mode, u).await
    {
        println!("\nTerminal laissé de côté : {e}\nLa machine se relie quand même.\n");
        terminal = None;
    }
    let key = Key::generate();
    let own = x509::issue(("infra-agent", &key), "infra-agent", key.public(), Usage::Server, &[], &[], now() - 300, now() + 3600)?;
    let cfg = tls::enroll_server(ReloadableCert::new(&own, &key.pkcs8)?, &ca_fp)?;
    let l = tokio::net::TcpListener::bind(a.listen).await.map_err(|e| listen_error(a.listen, &e))?;
    println!("En attente du dashboard sur le port {} (15 minutes). Le dashboard s'y connecte tout seul.", a.listen.port());
    let from = a.from;
    let s = Arc::new(Session { own_fp: x509::fingerprint(&own), key, state: Mutex::default(), a: Args { ca: ca_fp, ..a } });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(900);
    loop {
        let r = tokio::time::timeout_at(deadline, l.accept()).await.map_err(|_| "délai de 15 minutes dépassé")?;
        let (tcp, peer) = r?;
        let who = peer.ip().to_canonical();
        if let Some(f) = from.filter(|f| *f != who) {
            println!("Connexion ignorée depuis {who} (attendu : {f}).");
            continue;
        }
        let Ok(here) = tcp.local_addr().map(|a| SocketAddr::new(a.ip().to_canonical(), a.port())) else { continue };
        let t = match tokio::time::timeout(Duration::from_secs(10), TlsAcceptor::from(cfg.clone()).accept(tcp)).await {
            Ok(Ok(t)) => t,
            // Le dashboard regarde seulement si l'agent attend déjà.
            Ok(Err(e)) if matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset) => continue,
            _ => {
                println!("Certificat du dashboard refusé (empreinte de CA différente ?).");
                continue;
            }
        };
        // Une connexion à la fois : ce qu'elle prouve vaut pour ces adresses.
        s.state.lock().unwrap_or_else(|e| e.into_inner()).ends = Some((who, here));
        let me = s.clone();
        let _ = tokio::time::timeout(Duration::from_secs(30), serve(t, move |r| me.clone().handle(r), false)).await;
        let mut st = s.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.failures >= 5 {
            return Err("trop d'essais avec un mauvais jeton : enrôlement arrêté".into());
        }
        if let Some(d) = st.done.take() {
            let code = d?;
            println!(
                "\nCODE DE COUPLAGE : {} {}\nIl doit être identique dans le dashboard. Sinon, quelqu'un intercepte la connexion :",
                &code[..3],
                &code[3..]
            );
            println!("  n'approuve pas, et relance l'enrôlement.");
            print_signers(&s.a.etc)?;
            break;
        }
    }
    if s.a.system {
        // Le port doit être libre pour l'agent.
        drop(l);
        if let Some(u) = &terminal {
            let at = s.a.etc.join("config.json");
            if let Err(e) = install::sshd_setup(&Config::load(&at)?, &at, u).await {
                println!("\nTerminal non activé : {e}");
            }
        }
        install::start(s.a.mode).await?;
        if s.a.mode == Mode::Other {
            return Ok(());
        }
        let cfg = Config::load(&s.a.etc.join("config.json"))?;
        let at = cfg.listen;
        if !install::answers(at).await {
            let log = if s.a.mode == Mode::Unraid { "tail /var/log/infra-agent/agent.log" } else { "journalctl -u infra-agent -n 20" };
            return Err(format!("machine reliée, mais l'agent ne répond pas sur {at}. Pour voir pourquoi : {log}").into());
        }
        println!("\nAgent démarré : il répond sur {at}.");
        if let Some(r) = if s.a.mode == Mode::Unraid { crate::plugin::lost_route(&cfg).await } else { None } {
            println!("\nAttention : Unraid oublie la route vers le dashboard à chaque redémarrage.\nAjoute cette ligne à la fin de {} :\n  {r}", install::GO);
        }
    }
    Ok(())
}

/// La clé publique de `sshd`, pour que le dashboard sache à qui il parle.
pub fn host_key() -> Option<String> {
    let k = std::fs::read_to_string("/etc/ssh/ssh_host_ed25519_key.pub").ok()?;
    Some(k.split_whitespace().take(2).collect::<Vec<_>>().join(" "))
}

/// Dit quoi faire quand le port ou l'adresse ne convient pas.
fn listen_error(at: SocketAddr, e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::AddrInUse => {
            format!("le port {} est déjà utilisé sur cette machine. Pour voir par quel programme : ss -ltnp 'sport = :{}'", at.port(), at.port())
        }
        std::io::ErrorKind::AddrNotAvailable => format!("l'adresse {} n'est pas celle de cette machine. Pour voir ses adresses : ip -br a", at.ip()),
        _ => format!("écoute impossible sur {at} : {e}"),
    }
}

pub fn print_signers(etc: &Path) -> Result<(), BoxError> {
    let s = crate::config::load_signers(etc)?;
    println!("\nClés autorisées à signer (compare avec le dashboard) :");
    for k in &s.signers {
        println!(
            "  {:<24} {:<9} {}",
            k.id,
            if k.blocked {
                "bloquée".into()
            } else if k.allow.is_some() {
                "limitée".into()
            } else {
                format!("{:?}", k.max_level).to_lowercase()
            },
            key_fingerprint(&k.public_key)
        );
    }
    Ok(())
}

impl Session {
    async fn handle(self: Arc<Self>, req: Request<Incoming>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        if req.method() != Method::POST {
            return json_response(StatusCode::NOT_FOUND, &json!({}));
        }
        let Ok(b) = read_body(req.into_body(), 256 * 1024).await else { return json_response(StatusCode::BAD_REQUEST, &json!({})) };
        let v: Value = serde_json::from_slice(&b).unwrap_or_default();
        let r = match path.as_str() {
            "/enroll/hello" => self.hello(&v),
            "/enroll/finish" => self.finish(&v),
            _ => Err("inconnu".into()),
        };
        match r {
            Ok(v) => json_response(StatusCode::OK, &v),
            Err(e) => json_response(StatusCode::FORBIDDEN, &json!({"error": e.to_string()})),
        }
    }

    fn verify(&self, parts: &[&str], tag: &Value) -> Result<(), BoxError> {
        if check(&self.a.token, parts, tag.as_str().unwrap_or("")) {
            return Ok(());
        }
        self.state.lock().unwrap_or_else(|e| e.into_inner()).failures += 1;
        Err("jeton incorrect".into())
    }

    fn hello(&self, v: &Value) -> Result<Value, BoxError> {
        let nd = v["nonce"].as_str().ok_or("nonce")?;
        // Avec `join`, l'empreinte de la CA est annoncée, puis prouvée par le jeton
        // en même temps que notre certificat : un intermédiaire ne peut rien changer.
        let ca = if self.a.ca.is_empty() { v["ca"].as_str().filter(|c| c.len() == 64).ok_or("ca")? } else { &self.a.ca };
        self.verify(&["dash", nd, ca, &self.own_fp], &v["mac"])?;
        let na = nonce();
        let pk = b64(self.key.public());
        let info = to_canonical(&json!({"mode": self.a.mode, "hostname": std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim(), "version": env!("CARGO_PKG_VERSION"),
            "ssh_host_key": host_key()}))
        .map_err(|_| "canonisation")?;
        let tag = mac(&self.a.token, &["agent", nd, &na, &pk, &info, ca, &self.own_fp]);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.nonce_a = Some(na.clone());
        st.proved = Some(ca.to_owned());
        Ok(json!({"nonce": na, "public_key": pk, "info": info, "mac": tag}))
    }

    fn finish(&self, v: &Value) -> Result<Value, BoxError> {
        let (na, ca_fp, (from, here)) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (st.nonce_a.take().ok_or("hello d'abord")?, st.proved.take().ok_or("hello d'abord")?, st.ends.ok_or("adresse")?)
        };
        // Avec `join`, on n'écoutera ensuite que là où le dashboard est arrivé.
        let listen = if self.a.listen.ip().is_unspecified() { here } else { self.a.listen };
        let payload = v["payload"].as_str().ok_or("payload")?;
        self.verify(&["finish", &na, payload, &self.own_fp], &v["mac"])?;
        let p: Value = serde_json::from_str(payload)?;
        let der = |k: &str| p[k].as_str().and_then(unb64).ok_or_else(|| format!("{k} absent"));
        let (ca, cert) = (der("ca")?, der("cert")?);
        let id = p["agent_id"].as_str().ok_or("agent_id")?;
        if x509::fingerprint(&ca) != ca_fp || x509::info(&cert).ok_or("certificat")?.public != self.key.public() {
            return Err("certificat inattendu".into());
        }
        tls::check_server_cert(&ca, &cert, &agent_dns(id))?;
        let signers: Signers = serde_json::from_value(p["signers"].clone())?;
        signers.validate()?;
        let old = Config::load(&self.a.etc.join("config.json")).ok();
        let cfg = Config {
            agent_id: id.into(),
            mode: self.a.mode,
            listen,
            allowed_ips: vec![from],
            // Unraid : lecture seule au départ, à changer localement.
            actions_enabled: !matches!(self.a.mode, Mode::Unraid | Mode::Proxmox),
            tunable: old.map_or_else(Tunable::default, |o| o.tunable),
            ..serde_json::from_value(json!({"agent_id": id, "mode": self.a.mode, "listen": listen, "allowed_ips": [from], "actions_enabled": false}))?
        };
        cfg.check()?;
        let d = self.a.etc.join("tls");
        mkdir_guarded(&self.a.etc)?;
        mkdir_guarded(&d)?;
        write_atomic(&d.join("ca.der"), &ca, 0o644)?;
        write_atomic(&d.join("agent.der"), &cert, 0o644)?;
        write_atomic(&d.join("agent.key"), &self.key.pkcs8, 0o600)?;
        // Un ancien certificat renouvelé ne doit pas reprendre la main.
        for f in ["agent.der", "agent.key"] {
            let _ = std::fs::remove_file(cfg.state_dir.join("tls").join(f));
        }
        write_atomic(&self.a.etc.join("signers.json"), &serde_json::to_vec_pretty(&signers)?, 0o644)?;
        cfg.save(&self.a.etc.join("config.json"))?;
        if self.a.system && (self.a.mode.two_parts() || self.a.mode == Mode::Proxmox) {
            install::own_tls(&self.a.etc)?;
        }
        let code = pair_code(&ca_fp, p["client_fp"].as_str().unwrap_or(""), &x509::fingerprint(&cert));
        self.state.lock().unwrap_or_else(|e| e.into_inner()).done = Some(Ok(code));
        Ok(json!({"ok": true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn port_pris_message_clair() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let e = tokio::net::TcpListener::bind(at).await.unwrap_err();
        let m = listen_error(at, &e);
        assert!(m.contains(&format!("le port {} est déjà utilisé", at.port())) && m.contains("ss -ltnp"), "{m}");
        let at: SocketAddr = "192.0.2.1:8130".parse().unwrap();
        let e = tokio::net::TcpListener::bind(at).await.unwrap_err();
        assert!(listen_error(at, &e).contains("n'est pas celle de cette machine"), "{e}");
    }
}
