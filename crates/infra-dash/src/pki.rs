// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! CA privée du dashboard : identifie le dashboard et ses agents, rien de plus.
//! Elle ne donne **aucun** pouvoir d'agir (voir THREAT_MODEL.md).
use crate::secrets::Secrets;
use infra_common::http::{BoxError, Trust};
use infra_common::rustls::ClientConfig;
use infra_common::tls;
use infra_common::util::now;
use infra_common::x509::{self, Key, Usage};
use infra_proto::action::agent_dns;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

const CA_NAME: &str = "Infraligator CA";
const DAY: i64 = 86400;
pub const RENEW_BEFORE: i64 = 30 * DAY;

/// Certificat web fait maison, gardé d'un démarrage à l'autre : l'exception
/// acceptée dans le navigateur reste valable, et un changement se remarque.
/// Rien à voir avec la CA des agents.
pub fn own_cert(s: &Secrets, ip: IpAddr) -> Result<(Vec<u8>, Vec<u8>), BoxError> {
    if let (Ok(c), Ok(k)) = (s.get("web.crt"), s.get("web.key"))
        && x509::info(&c).is_some_and(|i| i.not_after - now() > RENEW_BEFORE)
    {
        return Ok((c, k));
    }
    let k = Key::generate();
    let ips: Vec<IpAddr> = Some(ip).filter(|i| !i.is_unspecified()).into_iter().collect();
    let dns = if ips.is_empty() { vec!["infraligator.invalid".to_owned()] } else { vec![] };
    let c = x509::issue(("Infraligator", &k), "Infraligator", k.public(), Usage::Server, &dns, &ips, now() - 300, now() + 3650 * DAY)?;
    s.put("web.key", &k.pkcs8)?;
    s.put("web.crt", &c)?;
    Ok((c, k.pkcs8))
}

struct Client {
    cert: Vec<u8>,
    key: Vec<u8>,
    cfg: Arc<ClientConfig>,
}

pub struct Pki {
    pub ca: Vec<u8>,
    ca_key: Key,
    client: RwLock<Client>,
}

impl Pki {
    pub fn open(s: &Secrets) -> Result<Self, BoxError> {
        if s.get("ca.crt").is_err() {
            let k = Key::generate();
            let c = x509::issue((CA_NAME, &k), CA_NAME, k.public(), Usage::Ca, &[], &[], now() - 300, now() + 3650 * DAY)?;
            s.put("ca.key", &k.pkcs8)?;
            s.put("ca.crt", &c)?;
        }
        let (ca, ca_key) = (s.get("ca.crt")?, Key::from_pkcs8(&s.get("ca.key")?)?);
        let client = match (s.get("client.crt"), s.get("client.key")) {
            (Ok(cert), Ok(key)) => Client { cfg: tls::mtls_client(&ca, &cert, &key)?, cert, key },
            _ => Self::new_client(s, &ca, &ca_key)?,
        };
        Ok(Self { ca, ca_key, client: RwLock::new(client) })
    }

    fn new_client(s: &Secrets, ca: &[u8], ca_key: &Key) -> Result<Client, BoxError> {
        let k = Key::generate();
        let cert = x509::issue((CA_NAME, ca_key), "infraligator", k.public(), Usage::Client, &[], &[], now() - 300, now() + 365 * DAY)?;
        s.put("client.key", &k.pkcs8)?;
        s.put("client.crt", &cert)?;
        Ok(Client { cfg: tls::mtls_client(ca, &cert, &k.pkcs8)?, cert, key: k.pkcs8 })
    }

    fn client(&self) -> std::sync::RwLockReadGuard<'_, Client> {
        self.client.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn renew_client_if_needed(&self, s: &Secrets) -> Result<bool, BoxError> {
        if self.client_not_after() - now() > RENEW_BEFORE {
            return Ok(false);
        }
        *self.client.write().unwrap_or_else(|e| e.into_inner()) = Self::new_client(s, &self.ca, &self.ca_key)?;
        Ok(true)
    }

    pub fn client_not_after(&self) -> i64 {
        x509::info(&self.client().cert).map_or(0, |i| i.not_after)
    }

    pub fn ca_fingerprint(&self) -> String {
        x509::fingerprint(&self.ca)
    }

    pub fn client_fingerprint(&self) -> String {
        x509::fingerprint(&self.client().cert)
    }

    /// Certificat serveur d'un agent. Le nom dans le certificat est celui de
    /// l'agent : un agent ne peut donc pas se faire passer pour un autre.
    pub fn issue_agent(&self, id: &str, address: &str, public: &[u8]) -> Result<Vec<u8>, BoxError> {
        let ips: Vec<IpAddr> = address.parse().into_iter().collect();
        Ok(x509::issue((CA_NAME, &self.ca_key), id, public, Usage::Server, &[agent_dns(id)], &ips, now() - 300, now() + 365 * DAY)?)
    }

    pub fn trust(&self, id: &str) -> Trust {
        Trust::Mutual(self.client().cfg.clone(), agent_dns(id))
    }

    pub fn enroll_config(&self) -> Result<Arc<ClientConfig>, BoxError> {
        let c = self.client();
        Ok(tls::enroll_client(&self.ca, &c.cert, &c.key)?)
    }
}
