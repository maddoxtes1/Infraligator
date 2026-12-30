// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Vérification WebAuthn écrite à la main : structures seulement, la crypto
//! vient de `ring`.
use crate::cbor::{self, Cbor};
use crate::{b64, unb64};
use ring::digest::{SHA256, digest};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebauthnError {
    Format,
    Type,
    Challenge,
    Origin,
    RpId,
    UserPresence,
    UserVerification,
    Key,
    Signature,
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, data);
    let mut out = [0; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

pub struct Expected<'a> {
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub challenge: &'a [u8],
}

fn check_client_data(raw: &[u8], kind: &str, exp: &Expected) -> Result<(), WebauthnError> {
    let cd: ClientData = serde_json::from_slice(raw).map_err(|_| WebauthnError::Format)?;
    if cd.kind != kind {
        return Err(WebauthnError::Type);
    }
    if cd.challenge != b64(exp.challenge) {
        return Err(WebauthnError::Challenge);
    }
    if cd.origin != exp.origin || cd.cross_origin {
        return Err(WebauthnError::Origin);
    }
    Ok(())
}

fn check_auth_data(ad: &[u8], rp_id: &str) -> Result<u8, WebauthnError> {
    if ad.len() < 37 {
        return Err(WebauthnError::Format);
    }
    if ad[..32] != sha256(rp_id.as_bytes()) {
        return Err(WebauthnError::RpId);
    }
    let flags = ad[32];
    if flags & 0x01 == 0 {
        return Err(WebauthnError::UserPresence);
    }
    if flags & 0x04 == 0 {
        return Err(WebauthnError::UserVerification);
    }
    Ok(flags)
}

pub enum PublicKey {
    Es256(Vec<u8>),
    EdDsa(Vec<u8>),
}

/// Lit une clé COSE ES256 (-7) ou EdDSA (-8).
pub fn parse_cose(raw: &[u8]) -> Result<PublicKey, WebauthnError> {
    let (k, used) = cbor::decode(raw).ok_or(WebauthnError::Key)?;
    if used != raw.len() {
        return Err(WebauthnError::Key);
    }
    let coord = |id: i64| k.bytes(&Cbor::Int(id)).filter(|b| b.len() == 32).ok_or(WebauthnError::Key);
    match (k.int(1), k.int(3), k.int(-1)) {
        (Some(2), Some(-7), Some(1)) => {
            let mut p = vec![4u8];
            p.extend_from_slice(coord(-2)?);
            p.extend_from_slice(coord(-3)?);
            Ok(PublicKey::Es256(p))
        }
        (Some(1), Some(-8), Some(6)) => Ok(PublicKey::EdDsa(coord(-2)?.to_vec())),
        _ => Err(WebauthnError::Key),
    }
}

/// Vérifie une assertion (`navigator.credentials.get`).
pub fn verify_assertion(cose_key: &[u8], auth_data: &[u8], client_data: &[u8], sig: &[u8], exp: &Expected) -> Result<(), WebauthnError> {
    check_client_data(client_data, "webauthn.get", exp)?;
    check_auth_data(auth_data, exp.rp_id)?;
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(&sha256(client_data));
    let ok = match parse_cose(cose_key)? {
        PublicKey::Es256(p) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, p).verify(&msg, sig),
        PublicKey::EdDsa(p) => UnparsedPublicKey::new(&ED25519, p).verify(&msg, sig),
    };
    ok.map_err(|_| WebauthnError::Signature)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub cose_key: Vec<u8>,
}

/// Vérifie une inscription (`navigator.credentials.create`). L'attestation
/// n'est pas exigée : les gestionnaires de mots de passe n'en donnent pas.
pub fn verify_registration(attestation: &[u8], client_data: &[u8], exp: &Expected) -> Result<Registration, WebauthnError> {
    check_client_data(client_data, "webauthn.create", exp)?;
    let (obj, _) = cbor::decode(attestation).ok_or(WebauthnError::Format)?;
    let ad = obj.bytes(&Cbor::Text("authData".into())).ok_or(WebauthnError::Format)?;
    let flags = check_auth_data(ad, exp.rp_id)?;
    if flags & 0x40 == 0 || ad.len() < 55 {
        return Err(WebauthnError::Format);
    }
    let id_len = usize::from(u16::from_be_bytes([ad[53], ad[54]]));
    if id_len == 0 || id_len > 1023 {
        return Err(WebauthnError::Format);
    }
    let id = ad.get(55..55 + id_len).ok_or(WebauthnError::Format)?;
    let rest = &ad[55 + id_len..];
    let (_, used) = cbor::decode(rest).ok_or(WebauthnError::Key)?;
    let cose = &rest[..used];
    parse_cose(cose)?;
    Ok(Registration { credential_id: id.to_vec(), cose_key: cose.to_vec() })
}

/// Variante pratique avec des champs base64url venant du navigateur.
pub fn verify_assertion_b64(cose_key: &[u8], ad: &str, cd: &str, sig: &str, exp: &Expected) -> Result<(), WebauthnError> {
    let d = |s: &str| unb64(s).ok_or(WebauthnError::Format);
    verify_assertion(cose_key, &d(ad)?, &d(cd)?, &d(sig)?, exp)
}
