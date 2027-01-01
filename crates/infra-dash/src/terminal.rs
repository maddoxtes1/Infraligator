// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Terminal SSH : clé éphémère en mémoire, clé d'hôte épinglée, relais vers le
//! navigateur par WebSocket. Le contenu n'est jamais journalisé.
//! Le terminal d'un docker passe par l'agent, en mTLS, avec les mêmes règles.
use crate::app::Shared;
use hyper_util::rt::TokioIo;
use infra_common::http::BoxError;
use infra_common::hyper::upgrade::Upgraded;
use infra_common::util::{now, random, token};
use infra_common::{info, warn};
use russh::client::{self, AuthResult, Handle};
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig, frame::coding::CloseCode};

const IDLE: Duration = Duration::from_secs(15 * 60);
const MAX: Duration = Duration::from_secs(2 * 3600);
/// Pour chaque étape de la connexion SSH.
const WAIT: Duration = Duration::from_secs(10);
/// Dit à la page que l'autre bout est prêt : avant, rien n'est « Connecté ».
const READY: &str = "ready";
/// Code de fermeture (4000 à 4999 : libres) qui porte la raison.
const WHY: u16 = 4000;

enum Way {
    Ssh { key: Box<PrivateKey>, user: String },
    Docker { name: String, ticket: String },
}

struct Prepared {
    way: Way,
    machine: String,
    session: i64,
    until: i64,
    /// Vrai quand l'agent a accepté la clé publique.
    open: bool,
}

#[derive(Default)]
pub struct Terminals(Mutex<HashMap<String, Prepared>>);

struct HostKey(String);

impl client::Handler for HostKey {
    type Error = russh::Error;
    async fn check_server_key(&mut self, k: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = k else { return Ok(false) };
        let got = key.to_openssh().unwrap_or_default();
        Ok(!self.0.is_empty() && got.split_whitespace().take(2).eq(self.0.split_whitespace().take(2)))
    }
}

impl Terminals {
    /// Génère la clé éphémère. Seule sa partie publique sort d'ici.
    pub fn prepare(&self, session: i64, machine: &str, user: &str) -> Result<Value, BoxError> {
        let kp = Ed25519Keypair::from_seed(&random::<32>());
        let key = PrivateKey::new(KeypairData::Ed25519(kp), "")?;
        let public: String = key.public_key().to_openssh()?.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        let id = self.keep(session, machine, Way::Ssh { key: Box::new(key), user: user.into() })?;
        Ok(json!({"terminal": id, "params": {"user": user, "pubkey": public}}))
    }

    /// Pour un docker : seule l'empreinte du ticket sort d'ici.
    pub fn prepare_docker(&self, session: i64, machine: &str, name: &str) -> Result<Value, BoxError> {
        let ticket = token();
        let sha = infra_proto::hex(&infra_proto::webauthn::sha256(ticket.as_bytes()));
        let id = self.keep(session, machine, Way::Docker { name: name.into(), ticket })?;
        Ok(json!({"terminal": id, "params": {"ticket": sha}}))
    }

    fn keep(&self, session: i64, machine: &str, way: Way) -> Result<String, BoxError> {
        let id = token();
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, p| p.until > now());
        if g.len() >= 16 {
            return Err("busy".into());
        }
        g.insert(id.clone(), Prepared { way, machine: machine.into(), session, until: now() + 180, open: false });
        Ok(id)
    }

    pub fn opened(&self, id: &str, session: i64, machine: &str) -> bool {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match g.get_mut(id).filter(|p| p.session == session && p.machine == machine) {
            Some(p) => {
                p.open = true;
                p.until = now() + 60;
                true
            }
            None => false,
        }
    }

    /// Retire la clé : une seule connexion possible.
    fn take(&self, id: &str, session: i64) -> Option<Prepared> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.get(id).filter(|p| p.session == session && p.open && p.until > now())?;
        g.remove(id)
    }
}

/// Ouvre l'autre bout. Les erreurs sont des codes que la page sait expliquer.
async fn connect(app: &Shared, id: &str, session: i64) -> Result<Open, BoxError> {
    let p = app.terminals.take(id, session).ok_or("expired")?;
    let m = crate::agents::machine(app, &p.machine)?;
    if m["mode"] == "proxmox" {
        return Err("pas de terminal vers un hôte Proxmox".into());
    }
    let (key, user) = match p.way {
        Way::Ssh { key, user } => (key, user),
        Way::Docker { name, ticket } => {
            let io = crate::agents::pipe(app, &m, "/v1/shell", vec![(infra_proto::TICKET_HEADER, ticket)]).await?;
            return Ok(Open { to: To::Docker(io), machine: p.machine, name, session });
        }
    };
    let (addr, port) = (m["address"].as_str().unwrap_or("").to_owned(), u16::try_from(m["ssh_port"].as_i64().unwrap_or(22))?);
    let mut cfg = client::Config::default();
    cfg.inactivity_timeout = Some(IDLE);
    cfg.keepalive_interval = Some(Duration::from_secs(30));
    let cfg = Arc::new(cfg);
    let pinned = HostKey(m["ssh_host_key"].as_str().unwrap_or("").into());
    if pinned.0.is_empty() {
        return Err("host_key_unknown".into());
    }
    let tcp = reach(&addr, port).await?;
    let mut h = tokio::time::timeout(WAIT, client::connect_stream(cfg, tcp, pinned))
        .await
        .map_err(|_| format!("ssh_silent: {port}"))?
        .map_err(|e| if matches!(e, russh::Error::UnknownKey) { "host_key_changed".to_owned() } else { broken(&e) })?;
    // Sans essai préalable : la clé ne sert qu'une fois côté machine.
    let r = h.authenticate_publickey_direct(&user, PrivateKeyWithHashAlg::new(Arc::from(key), None));
    let r = tokio::time::timeout(WAIT, r).await.map_err(|_| format!("ssh_silent: {port}"))?.map_err(|e| broken(&e))?;
    if !matches!(r, AuthResult::Success) {
        return Err("ssh_refused".into());
    }
    Ok(Open { to: To::Ssh(h), machine: p.machine, name: user, session })
}

/// Le détail va dans le journal du serveur, pas dans la page.
fn broken(e: &russh::Error) -> String {
    warn!("SSH interrompu", "error": e.to_string());
    "ssh_broken".into()
}

/// Joint le port SSH, ou dit ce qui bloque : rien ne répond (pare-feu), rien
/// n'écoute, ou aucun chemin jusqu'à la machine.
async fn reach(addr: &str, port: u16) -> Result<TcpStream, String> {
    let at = || if addr.contains(':') { format!("[{addr}]:{port}") } else { format!("{addr}:{port}") };
    match tokio::time::timeout(WAIT, TcpStream::connect((addr, port))).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Err(format!("ssh_closed: {}", at())),
        Ok(Err(e)) if e.kind() != ErrorKind::TimedOut => Err(format!("ssh_unreachable: {}", at())),
        _ => Err(format!("ssh_timeout: {}", at())),
    }
}

enum To {
    Ssh(Handle<HostKey>),
    Docker(Upgraded),
}

struct Open {
    to: To,
    machine: String,
    /// Le compte de la machine, ou le nom du docker.
    name: String,
    session: i64,
}

/// L'autre bout du terminal.
enum Pipe {
    Ssh(russh::Channel<client::Msg>),
    Docker(ReadHalf<TokioIo<Upgraded>>, WriteHalf<TokioIo<Upgraded>>, Vec<u8>),
}

impl Pipe {
    /// Peut être abandonné à tout moment sans rien perdre. Vide : à ignorer.
    async fn next(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Ssh(ch) => match ch.wait().await {
                Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => Some(data.to_vec()),
                Some(ChannelMsg::Eof | ChannelMsg::Close | ChannelMsg::ExitStatus { .. }) | None => None,
                _ => Some(vec![]),
            },
            Self::Docker(r, _, b) => match r.read(b).await {
                Ok(n) if n > 0 => Some(b[..n].to_vec()),
                _ => None,
            },
        }
    }

    async fn typed(&mut self, b: &[u8]) -> Result<(), BoxError> {
        match self {
            Self::Ssh(ch) => Ok(ch.data(b).await?),
            Self::Docker(_, w, _) => frame(w, 0, b).await,
        }
    }

    async fn size(&mut self, cols: u32, rows: u32) -> Result<(), BoxError> {
        match self {
            Self::Ssh(ch) => Ok(ch.window_change(cols, rows, 0, 0).await?),
            Self::Docker(_, w, _) => {
                let n = |x: u32| u16::try_from(x).unwrap_or(80).to_be_bytes();
                frame(w, 1, &[n(cols), n(rows)].concat()).await
            }
        }
    }
}

/// Un genre, une taille, puis le contenu : l'agent sépare la frappe des tailles d'écran.
async fn frame(w: &mut WriteHalf<TokioIo<Upgraded>>, kind: u8, b: &[u8]) -> Result<(), BoxError> {
    let send = async {
        w.write_all(&[&[kind][..], &u32::try_from(b.len()).unwrap_or(0).to_be_bytes(), b].concat()).await?;
        w.flush().await
    };
    Ok(tokio::time::timeout(Duration::from_secs(20), send).await.map_err(|_| "le docker ne lit plus")??)
}

/// Un navigateur ne montre pas à la page la réponse d'un WebSocket refusé : il
/// est donc accepté d'abord, et la raison d'un échec part avec sa fermeture.
pub async fn serve(app: Shared, id: String, session: i64, io: Upgraded) {
    let cfg = WebSocketConfig::default().max_message_size(Some(1 << 20)).max_frame_size(Some(1 << 20));
    let mut ws = WebSocketStream::from_raw_socket(TokioIo::new(io), Role::Server, Some(cfg)).await;
    let why = match connect(&app, &id, session).await {
        Ok(o) => relay(&app, o, &mut ws).await.err(),
        Err(e) => {
            warn!("terminal refusé", "error": e.to_string());
            Some(e)
        }
    };
    let end = why.map(|e| CloseFrame { code: CloseCode::from(WHY), reason: short(&e.to_string()).into() });
    // Une page partie sans prévenir ne retient rien ici.
    let _ = tokio::time::timeout(WAIT, send(&mut ws, Message::Close(end))).await;
}

/// La raison d'une fermeture tient en 123 octets.
fn short(s: &str) -> String {
    s.chars()
        .scan(0, |n, c| {
            *n += c.len_utf8();
            (*n <= 123).then_some(c)
        })
        .collect()
}

async fn relay(app: &Shared, o: Open, ws: &mut Ws) -> Result<(), BoxError> {
    let start = now();
    let Open { to, machine, name, session } = o;
    let (what, who) = match &to {
        To::Ssh(_) => ("ssh.session", "user"),
        To::Docker(_) if name.is_empty() => ("host.session", "container"),
        To::Docker(_) => ("docker.session", "container"),
    };
    let _ = app.log(what, &machine, "admin", "open", json!({who: name}));
    let r = match to {
        To::Ssh(h) => {
            let r = async { pump(app, session, Pipe::Ssh(shell(&h).await.map_err(|e| broken(&e))?), ws).await }.await;
            let _ = h.disconnect(Disconnect::ByApplication, "", "").await;
            r
        }
        To::Docker(io) => {
            let (r, w) = tokio::io::split(TokioIo::new(io));
            pump(app, session, Pipe::Docker(r, w, vec![0; 16 * 1024]), ws).await
        }
    };
    let _ = app.log(what, &machine, "admin", "closed", json!({who: name, "duration_s": now() - start}));
    if let Err(e) = &r {
        info!("terminal fermé", "machine": machine, "reason": e.to_string());
    }
    r
}

async fn shell(h: &Handle<HostKey>) -> Result<russh::Channel<client::Msg>, russh::Error> {
    let ch = h.channel_open_session().await?;
    ch.request_pty(false, "xterm-256color", 80, 24, 0, 0, &[]).await?;
    ch.request_shell(true).await?;
    Ok(ch)
}

/// Du navigateur : binaire = frappe, texte = `{"cols":…,"rows":…}`.
async fn pump(app: &Shared, session: i64, mut to: Pipe, ws: &mut Ws) -> Result<(), BoxError> {
    send(ws, Message::Text(READY.into())).await?;
    let end = Instant::now() + MAX;
    let mut idle = Instant::now() + IDLE;
    let mut check = tokio::time::interval(Duration::from_secs(3));
    let mut typed = false;
    loop {
        tokio::select! {
            // Déconnexion, « fermer partout » ou mot de passe changé : le
            // terminal se ferme aussi.
            _ = check.tick() => {
                if !app.auth.alive(app, session, std::mem::take(&mut typed)) {
                    return Err("term_logout".into());
                }
            }
            () = tokio::time::sleep_until(end.min(idle)) => return Err(if Instant::now() >= end { "term_max" } else { "term_idle" }.into()),
            m = to.next() => match m {
                Some(b) if b.is_empty() => {}
                Some(b) => send(ws, Message::Binary(b.into())).await?,
                None => return Ok(()),
            },
            m = recv(ws) => {
                match m {
                    // Seule une frappe repousse la fermeture : une fenêtre
                    // réduite ou redimensionnée n'est pas une présence.
                    Some(Ok(Message::Binary(b))) => {
                        idle = Instant::now() + IDLE;
                        typed = true;
                        to.typed(&b).await?;
                    }
                    Some(Ok(Message::Text(t))) => {
                        let v: Value = serde_json::from_str(&t).unwrap_or_default();
                        let n = |k: &str| u32::try_from(v[k].as_u64().unwrap_or(80).clamp(2, 1000)).unwrap_or(80);
                        to.size(n("cols"), n("rows")).await?;
                    }
                    Some(Ok(Message::Close(_))) | None => return Ok(()),
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(e.into()),
                }
            }
        }
    }
}

type Ws = WebSocketStream<TokioIo<Upgraded>>;

async fn recv(ws: &mut Ws) -> Option<Result<Message, tokio_tungstenite::tungstenite::Error>> {
    std::future::poll_fn(|cx| futures_util::Stream::poll_next(std::pin::Pin::new(&mut *ws), cx)).await
}

async fn send(ws: &mut Ws, m: Message) -> Result<(), BoxError> {
    Ok(futures_util::SinkExt::send(ws, m).await?)
}
