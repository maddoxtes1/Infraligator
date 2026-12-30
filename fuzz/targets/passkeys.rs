// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Réponses d'une passkey : CBOR, clé COSE, authenticatorData, clientDataJSON.
#![no_main]
use infra_proto::cbor;
use infra_proto::webauthn::{Expected, parse_cose, verify_assertion, verify_registration};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|parts: (&[u8], &[u8], &[u8], &[u8])| {
    let (key, auth, client, sig) = parts;
    let exp = Expected { rp_id: "a.example", origin: "https://a.example", challenge: &[7; 32] };
    if let Some((_, used)) = cbor::decode(auth) {
        assert!(used <= auth.len());
    }
    let _ = parse_cose(key);
    let _ = verify_registration(auth, client, &exp);
    // La clé vient ici de l'attaquant : on cherche une panique, pas une fausse signature.
    let _ = verify_assertion(key, auth, client, sig, &exp);
});
