// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Vérification complète d'une enveloppe. C'est **le** point de contrôle :
//! l'agent n'exécute rien qui ne soit pas passé ici.
use crate::action::{Action, CLOCK_SKEW, Level, MAX_DELEGATION, MAX_LIFETIME, required_level, requires_direct, valid_nonce};
use crate::envelope::{Delegation, DirectSig, Envelope, Proof};
use crate::signers::{KeyType, Signer, Signers};
use crate::unb64;
use crate::webauthn::{self, Expected, WebauthnError, sha256};
use ring::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    Malformed,
    Version,
    WrongAgent,
    UnknownAction,
    Nonce,
    Lifetime,
    Expired,
    NotYetValid,
    UnknownKey,
    LevelTooLow,
    /// Clé bloquée, ou sa date de fin est passée.
    KeyClosed,
    /// Cette clé n'a pas reçu ce droit sur cette machine.
    NotGranted,
    DirectRequired,
    CliRequired,
    BadSignature,
    BadDelegation,
    Webauthn(WebauthnError),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone)]
pub struct Verified {
    pub action: Action,
    pub level: Level,
    pub key_id: String,
    pub delegated: bool,
    /// Empreinte de l'action canonique, pour l'audit.
    pub sha256: String,
}

fn check_window(iat: i64, exp: i64, max: i64, now: i64) -> Result<(), VerifyError> {
    // checked_* : des valeurs extrêmes ne doivent pas faire déborder le calcul.
    let life = exp.checked_sub(iat).ok_or(VerifyError::Lifetime)?;
    if !(1..=max).contains(&life) {
        return Err(VerifyError::Lifetime);
    }
    if iat > now + CLOCK_SKEW {
        return Err(VerifyError::NotYetValid);
    }
    if now > exp.saturating_add(CLOCK_SKEW) {
        return Err(VerifyError::Expired);
    }
    Ok(())
}

fn verify_direct<'a>(signers: &'a Signers, doc: &str, sig: &DirectSig) -> Result<&'a Signer, VerifyError> {
    let signer = signers.get(sig.key_id()).ok_or(VerifyError::UnknownKey)?;
    let key = unb64(&signer.public_key).ok_or(VerifyError::UnknownKey)?;
    match (sig, &signer.kind) {
        (DirectSig::Webauthn { authenticator_data, client_data_json, signature, .. }, KeyType::Webauthn) => {
            let challenge = sha256(doc.as_bytes());
            let exp = Expected { rp_id: &signers.rp_id, origin: &signers.origin, challenge: &challenge };
            webauthn::verify_assertion_b64(&key, authenticator_data, client_data_json, signature, &exp).map_err(VerifyError::Webauthn)?;
        }
        (DirectSig::Ed25519 { signature, .. }, KeyType::Ed25519) => {
            let s = unb64(signature).ok_or(VerifyError::Malformed)?;
            UnparsedPublicKey::new(&ED25519, key).verify(doc.as_bytes(), &s).map_err(|_| VerifyError::BadSignature)?;
        }
        _ => return Err(VerifyError::BadSignature),
    }
    Ok(signer)
}

/// Vérifie tout sauf l'unicité du nonce, que l'appelant doit consommer juste
/// après (il faut un stockage).
pub fn verify_envelope(env: &Envelope, signers: &Signers, agent_id: &str, now: i64) -> Result<Verified, VerifyError> {
    let action = Action::parse(&env.action).map_err(|_| VerifyError::Malformed)?;
    if action.v != crate::PROTOCOL_VERSION {
        return Err(VerifyError::Version);
    }
    if action.agent != agent_id {
        return Err(VerifyError::WrongAgent);
    }
    if !valid_nonce(&action.nonce) {
        return Err(VerifyError::Nonce);
    }
    let level = required_level(&action.action, &action.params, &signers.policy).ok_or(VerifyError::UnknownAction)?;
    check_window(action.iat, action.exp, MAX_LIFETIME, now)?;

    let (signer, delegated) = match &env.proof {
        Proof::Direct(sig) => (verify_direct(signers, &env.action, sig)?, false),
        Proof::Delegated { delegation, signature } => {
            if requires_direct(&action.action, level) {
                return Err(VerifyError::DirectRequired);
            }
            let d = Delegation::parse(&delegation.delegation).map_err(|_| VerifyError::BadDelegation)?;
            if d.v != crate::PROTOCOL_VERSION || d.kind != "delegation" || d.max_level > Level::Courant || d.max_level < level || !valid_nonce(&d.nonce) {
                return Err(VerifyError::BadDelegation);
            }
            if !d.agents.iter().any(|a| a == "*" || a == agent_id) {
                return Err(VerifyError::WrongAgent);
            }
            check_window(d.iat, d.exp, MAX_DELEGATION, now)?;
            let signer = verify_direct(signers, &delegation.delegation, &delegation.sig)?;
            let pk = unb64(&d.session_pubkey).filter(|k| k.len() == 65).ok_or(VerifyError::BadDelegation)?;
            let s = unb64(signature).ok_or(VerifyError::Malformed)?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pk).verify(env.action.as_bytes(), &s).map_err(|_| VerifyError::BadSignature)?;
            (signer, true)
        }
    };
    if signer.closed(now) {
        return Err(VerifyError::KeyClosed);
    }
    if !signer.may(agent_id, &action.action, &action.params, level) {
        return Err(if signer.allow.is_some() { VerifyError::NotGranted } else { VerifyError::LevelTooLow });
    }
    if level == Level::Critique && signers.policy.critical_requires_cli && signer.kind != KeyType::Ed25519 {
        return Err(VerifyError::CliRequired);
    }
    Ok(Verified { level, key_id: signer.id.clone(), delegated, sha256: crate::hex(&sha256(env.action.as_bytes())), action })
}
