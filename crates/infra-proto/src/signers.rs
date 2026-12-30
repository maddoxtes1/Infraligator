// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Clés autorisées à signer et politique de la machine (`signers.json`).
use crate::action::{Level, can_raise, valid_name};
use crate::rights::{self, Rights};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyType {
    Webauthn,
    Ed25519,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: KeyType,
    /// Clé COSE (webauthn) ou 32 octets bruts (ed25519), base64url.
    pub public_key: String,
    /// Niveau d'une clé sans liste de droits. `lecture` quand il y en a une :
    /// une version plus ancienne, qui ne lirait que ce niveau, refuserait tout.
    pub max_level: Level,
    /// Droits choisis un par un. Absent : la clé suit son niveau.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Rights>,
    /// Fin de validité.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub container_restart_requires_signature: bool,
    pub monitoring_without_signature: bool,
    pub ssh_open_min_level: Level,
    /// Si vrai, le niveau critique n'accepte que les clés `infra-sign` : un
    /// dashboard piraté ne peut alors pas mentir sur ce qui est affiché.
    pub critical_requires_cli: bool,
    /// Niveaux relevés, par action. Absent quand vide : une machine avec une
    /// version plus ancienne accepte encore la liste.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub min_levels: BTreeMap<String, Level>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            container_restart_requires_signature: true,
            monitoring_without_signature: true,
            ssh_open_min_level: Level::Critique,
            critical_requires_cli: false,
            min_levels: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signers {
    pub rp_id: String,
    pub origin: String,
    pub signers: Vec<Signer>,
    #[serde(default)]
    pub policy: Policy,
}

impl Signers {
    pub fn get(&self, id: &str) -> Option<&Signer> {
        self.signers.iter().find(|s| s.id == id)
    }

    /// Vérifie la cohérence. Refuse surtout une liste sans clé critique
    /// utilisable : plus personne ne pourrait la corriger à distance.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.rp_id.is_empty() || self.rp_id.len() > 253 || self.origin.len() > 300 {
            return Err("rp_id/origin");
        }
        if self.signers.len() > 32 {
            return Err("too_many_signers");
        }
        for (i, s) in self.signers.iter().enumerate() {
            if !valid_name(&s.id) {
                return Err("signer_id");
            }
            if self.signers[..i].iter().any(|o| o.id == s.id || o.public_key == s.public_key) {
                return Err("duplicate_signer");
            }
            let raw = crate::unb64(&s.public_key).ok_or("public_key")?;
            match s.kind {
                KeyType::Ed25519 if raw.len() != 32 => return Err("public_key"),
                KeyType::Webauthn if raw.len() > 1024 => return Err("public_key"),
                _ => {}
            }
            if s.allow.as_ref().is_some_and(|a| s.max_level != Level::Lecture || !rights::valid(a)) || s.until.is_some_and(|t| t <= 0) {
                return Err("rights");
            }
        }
        if !self.policy.min_levels.keys().all(|k| can_raise(k)) {
            return Err("min_levels");
        }
        let critical = |s: &&Signer| s.full() && !s.blocked && s.until.is_none() && (!self.policy.critical_requires_cli || s.kind == KeyType::Ed25519);
        if !self.signers.iter().any(|s| critical(&s)) {
            return Err("no_critical_signer");
        }
        Ok(())
    }
}
