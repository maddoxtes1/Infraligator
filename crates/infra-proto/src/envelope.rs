// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Une action canonique et la preuve qui l'accompagne.
use crate::action::Level;
use crate::canon::{self, CanonError};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum DirectSig {
    Webauthn { key_id: String, authenticator_data: String, client_data_json: String, signature: String },
    Ed25519 { key_id: String, signature: String },
}

impl Proof {
    /// Clé annoncée, pas encore vérifiée.
    pub fn key_id(&self) -> &str {
        match self {
            Self::Direct(s) => s.key_id(),
            Self::Delegated { delegation, .. } => delegation.sig.key_id(),
        }
    }
}

impl DirectSig {
    pub fn key_id(&self) -> &str {
        match self {
            Self::Webauthn { key_id, .. } | Self::Ed25519 { key_id, .. } => key_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDelegation {
    /// Délégation canonique.
    pub delegation: String,
    pub sig: DirectSig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proof {
    Direct(DirectSig),
    Delegated { delegation: SignedDelegation, signature: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Action canonique, octet pour octet ce qui a été signé.
    pub action: String,
    pub proof: Proof,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    pub v: u32,
    #[serde(rename = "type")]
    pub kind: String,
    /// Point P-256 non compressé (65 octets), base64url.
    pub session_pubkey: String,
    pub max_level: Level,
    pub agents: Vec<String>,
    pub nonce: String,
    pub iat: i64,
    pub exp: i64,
}

impl Delegation {
    pub fn new(session_pubkey: &str, nonce: &str, now: i64) -> Self {
        Self {
            v: crate::PROTOCOL_VERSION,
            kind: "delegation".into(),
            session_pubkey: session_pubkey.into(),
            max_level: Level::Courant,
            agents: vec!["*".into()],
            nonce: nonce.into(),
            iat: now,
            exp: now + crate::action::MAX_DELEGATION,
        }
    }

    pub fn canonical(&self) -> Result<String, CanonError> {
        canon::to_canonical(&json!({
            "v": self.v, "type": self.kind, "session_pubkey": self.session_pubkey,
            "max_level": self.max_level, "agents": self.agents, "nonce": self.nonce,
            "iat": self.iat, "exp": self.exp,
        }))
    }

    pub fn parse(s: &str) -> Result<Self, CanonError> {
        serde_json::from_value(canon::parse_canonical(s)?).map_err(|_| CanonError::Json)
    }
}
