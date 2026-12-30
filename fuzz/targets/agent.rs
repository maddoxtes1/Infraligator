// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Ce que l'agent lit de Docker, des certificats et des mises à jour.
#![no_main]
#[allow(dead_code)]
#[path = "../../crates/infra-agent/src/compose_check.rs"]
mod compose_check;
#[allow(dead_code)]
#[path = "../../crates/infra-agent/src/mask.rs"]
mod mask;
use infra_common::{minisign, x509};
use libfuzzer_sys::fuzz_target;
use std::path::Path;

const KEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

fuzz_target!(|data: &[u8]| {
    let _ = x509::info(data);
    let Ok(text) = std::str::from_utf8(data) else { return };
    let _ = mask::mask(text);
    // Un secret reconnaissable est masqué, quel que soit le texte autour.
    let around: String = text.chars().filter(|c| !c.is_control()).collect();
    if around.contains("CANARI") {
        return;
    }
    for secret in ["password=ZQCANARIZQ", "\"token\": \"ZQCANARIZQ\"", "Authorization: Bearer ZQCANARIZQ", "db://u:ZQCANARIZQ@h/"] {
        assert!(!mask::mask(&format!("{around} {secret} {around}")).contains("ZQCANARIZQ"), "{secret}");
    }
    assert!(minisign::verify(KEY, b"x", text).is_none());
    if let Ok(v) = serde_json::from_str(text) {
        let _ = compose_check::forbidden_always(&v);
        let _ = compose_check::problems(&v, "a", Path::new("/opt/a"), &["/srv".into()]);
    }
});
