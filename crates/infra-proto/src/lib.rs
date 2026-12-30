// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Tout ce qui est signé ou vérifié passe par ce crate : le navigateur, le
//! dashboard, l'agent et `infra-sign` partagent exactement le même code.
#![forbid(unsafe_code)]

pub mod action;
pub mod canon;
pub mod catalog;
pub mod compose;
pub mod dockerman;
pub mod envelope;
pub mod layout;
pub mod rights;
pub mod service;
pub mod show;
pub mod signers;
pub mod state;
pub mod version;
pub mod yaml;

#[cfg(feature = "verify")]
pub mod cbor;
#[cfg(feature = "verify")]
pub mod verify;
#[cfg(feature = "verify")]
pub mod webauthn;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Version du protocole parlée par ce code.
pub const PROTOCOL_VERSION: u32 = 1;
/// Taille maximum d'une requête normale (hors envoi de fichier).
pub const MAX_REQUEST: usize = 64 * 1024;
/// Ticket à usage unique d'un terminal de docker.
pub const TICKET_HEADER: &str = "x-infra-ticket";
/// En-tête qui transporte une enveloppe signée pour les lectures.
pub const AUTH_HEADER: &str = "x-infra-auth";

pub fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

pub fn hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        s.push(char::from_digit(u32::from(b & 15), 16).unwrap_or('0'));
    }
    s
}

/// Nom de variable d'environnement : `^[A-Z][A-Z0-9_]{0,63}$`
pub fn valid_env_key(s: &str) -> bool {
    s.len() <= 64 && s.as_bytes().first().is_some_and(u8::is_ascii_uppercase) && s.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}
