// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Terminal SSH : clé éphémère en mémoire, clé d'hôte épinglée, relais vers le
//! navigateur par WebSocket. Le contenu n'est jamais journalisé.
use crate::app::Shared;
use hyper_util::rt::TokioIo;
use infra_common::http::BoxError;
use infra_common::hyper::upgrade::Upgraded;
use infra_common::info;
use infra_common::util::{now, random, token};
use russh::client::{self, AuthResult, Handle};
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

const IDLE: Duration = Duration::from_secs(15 * 60);
const MAX: Duration = Duration::from_secs(2 * 3600);

struct Prepared {
    key: PrivateKey,
    machine: String,
    user: String,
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
        let id = token();
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, p| p.until > now());
        if g.len() >= 16 {
            return Err("busy".into());
        }
        g.insert(id.clone(), Prepared { key, machine: machine.into(), user: user.into(), session, until: now() + 180, open: false });
        Ok(json!({"terminal": id, "params": {"user": user, "pubkey": public}}))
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

/// Ouvre la session SSH **avant** d'accepter le WebSocket, pour que les refus
/// (clé d'hôte, clé expirée) soient de vraies erreurs HTTP.
pub async fn connect(app: &Shared, id: &str, session: i64) -> Result<Open, BoxError> {
    let p = app.terminals.take(id, session).ok_or("expired")?;
    let m = crate::agents::machine(app, &p.machine)?;
    if m["mode"] == "proxmox" {
        return Err("pas de terminal vers un hôte Proxmox".into());
    }
    let (addr, port) = (m["address"].as_str().unwrap_or("").to_owned(), u16::try_from(m["ssh_port"].as_i64().unwrap_or(22))?);
    let mut cfg = client::Config::default();
    cfg.inactivity_timeout = Some(IDLE);
    cfg.keepalive_interval = Some(Duration::from_secs(30));
    let cfg = Arc::new(cfg);
    let pinned = HostKey(m["ssh_host_key"].as_str().unwrap_or("").into());
    let mut h = tokio::time::timeout(Duration::from_secs(10), client::connect(cfg, (addr.as_str(), port), pinned))
        .await
        .map_err(|_| "délai dépassé")?
        .map_err(|e| if matches!(e, russh::Error::UnknownKey) { "host_key_changed".to_owned() } else { format!("SSH : {e}") })?;
    // Sans essai préalable : la clé ne sert qu'une fois côté machine.
    let r = h.authenticate_publickey_direct(&p.user, PrivateKeyWithHashAlg::new(Arc::new(p.key), None)).await?;
    if !matches!(r, AuthResult::Success) {
        return Err("ssh_refused".into());
    }
    Ok(Open { h, machine: p.machine, user: p.user, session })
}

pub struct Open {
    h: Handle<HostKey>,
    pub machine: String,
    pub user: String,
    session: i64,
}

pub async fn relay(app: Shared, o: Open, ws: Upgraded) {
    let start = now();
    let _ = app.log("ssh.session", &o.machine, "admin", "open", json!({"user": o.user}));
    let r = pump(&app, &o, ws).await;
    let _ = o.h.disconnect(Disconnect::ByApplication, "", "").await;
    let _ = app.log("ssh.session", &o.machine, "admin", "closed", json!({"user": o.user, "duration_s": now() - start}));
    if let Err(e) = r {
        info!("terminal fermé", "machine": o.machine, "reason": e.to_string());
    }
}

/// Du navigateur : binaire = frappe, texte = `{"cols":…,"rows":…}`.
async fn pump(app: &Shared, o: &Open, ws: Upgraded) -> Result<(), BoxError> {
    let cfg = WebSocketConfig::default().max_message_size(Some(1 << 20)).max_frame_size(Some(1 << 20));
    let mut ws = WebSocketStream::from_raw_socket(TokioIo::new(ws), Role::Server, Some(cfg)).await;
    let mut ch = o.h.channel_open_session().await?;
    ch.request_pty(false, "xterm-256color", 80, 24, 0, 0, &[]).await?;
    ch.request_shell(true).await?;
    let end = Instant::now() + MAX;
    let mut idle = Instant::now() + IDLE;
    let mut check = tokio::time::interval(Duration::from_secs(3));
    let mut typed = false;
    loop {
        tokio::select! {
            // Déconnexion, « fermer partout » ou mot de passe changé : le
            // terminal se ferme aussi.
            _ = check.tick() => {
                if !app.auth.alive(app, o.session, std::mem::take(&mut typed)) {
                    let _ = send(&mut ws, Message::Close(None)).await;
                    return Err("session fermée".into());
                }
            }
            () = tokio::time::sleep_until(end.min(idle)) => return Err("durée maximum ou inactivité".into()),
            m = ch.wait() => match m {
                Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => send(&mut ws, Message::Binary(data.to_vec().into())).await?,
                Some(ChannelMsg::Eof | ChannelMsg::Close | ChannelMsg::ExitStatus { .. }) | None => {
                    let _ = send(&mut ws, Message::Close(None)).await;
                    return Ok(());
                }
                _ => {}
            },
            m = recv(&mut ws) => {
                match m {
                    // Seule une frappe repousse la fermeture : une fenêtre
                    // réduite ou redimensionnée n'est pas une présence.
                    Some(Ok(Message::Binary(b))) => {
                        idle = Instant::now() + IDLE;
                        typed = true;
                        ch.data(&b[..]).await?;
                    }
                    Some(Ok(Message::Text(t))) => {
                        let v: Value = serde_json::from_str(&t).unwrap_or_default();
                        let n = |k: &str| u32::try_from(v[k].as_u64().unwrap_or(80).clamp(2, 1000)).unwrap_or(80);
                        ch.window_change(n("cols"), n("rows"), 0, 0).await?;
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
