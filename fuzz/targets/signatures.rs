// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Tout ce que l'agent lit avant de savoir qui parle : forme canonique, action,
//! enveloppe. Aucune entrée ne doit paniquer, ni passer la vérification.
#![no_main]
use infra_proto::action::{Action, required_level};
use infra_proto::canon::{parse_canonical, to_canonical};
use infra_proto::envelope::{Delegation, Envelope};
use infra_proto::signers::Signers;
use infra_proto::verify::verify_envelope;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

/// Une clé Ed25519 dont personne ici n'a la partie secrète.
static SIGNERS: LazyLock<Signers> = LazyLock::new(|| {
    serde_json::from_str(r#"{"rp_id":"a.example","origin":"https://a.example","signers":[{"id":"k","type":"ed25519","public_key":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","max_level":"critique"}]}"#).expect("signers")
});

fuzz_target!(|text: &str| {
    if let Ok(v) = parse_canonical(text) {
        // Une seule écriture possible pour un contenu donné.
        assert_eq!(to_canonical(&v).as_deref(), Ok(text));
    }
    if let Ok(a) = Action::parse(text) {
        assert_eq!(a.canonical().as_deref(), Ok(text));
        let _ = required_level(&a.action, &a.params, &SIGNERS.policy);
    }
    let _ = Delegation::parse(text);
    let _ = serde_json::from_str::<Signers>(text).map(|s| s.validate());
    if let Ok(e) = serde_json::from_str::<Envelope>(text) {
        assert!(verify_envelope(&e, &SIGNERS, "a", 1_800_000_000).is_err(), "signature inventée acceptée");
    }
});
