// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Vérification de signatures minisign **non pré-hachées** (`minisign -S -l`),
//! parce que `ring` n'a pas BLAKE2b et qu'on n'ajoute pas de bibliothèque.
use ring::signature::{ED25519, UnparsedPublicKey};

fn b64(s: &str) -> Option<Vec<u8>> {
    infra_proto::unb64(&s.trim().trim_end_matches('=').replace('+', "-").replace('/', "_"))
}

/// Renvoie le commentaire de confiance (signé lui aussi) si tout est valide.
pub fn verify(public_key: &str, data: &[u8], sig_file: &str) -> Option<String> {
    let pk = b64(public_key.lines().rfind(|l| !l.trim().is_empty())?)?;
    if pk.len() != 42 || &pk[..2] != b"Ed" {
        return None;
    }
    let mut l = sig_file.lines();
    let _untrusted = l.next()?;
    let sig = b64(l.next()?)?;
    let comment = l.next()?.strip_prefix("trusted comment: ")?;
    let global = b64(l.next()?)?;
    if sig.len() != 74 || &sig[..2] != b"Ed" || sig[2..10] != pk[2..10] {
        return None;
    }
    let key = UnparsedPublicKey::new(&ED25519, &pk[10..]);
    key.verify(data, &sig[10..]).ok()?;
    key.verify(&[&sig[10..], comment.as_bytes()].concat(), &global).ok()?;
    Some(comment.to_owned())
}
