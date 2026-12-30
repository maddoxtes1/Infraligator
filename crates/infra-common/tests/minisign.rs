// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Compatibilité avec le vrai outil `minisign` (test sauté s'il est absent).
use infra_common::minisign::verify;
use std::process::Command;

#[test]
fn real_tool() {
    if Command::new("minisign").arg("-v").output().is_err() {
        eprintln!("minisign absent : test sauté");
        return;
    }
    let d = std::env::temp_dir().join(infra_common::util::nonce());
    std::fs::create_dir(&d).unwrap();
    let run = |a: &[&str]| assert!(Command::new("minisign").current_dir(&d).args(a).output().unwrap().status.success(), "{a:?}");
    run(&["-G", "-W", "-f", "-p", "k.pub", "-s", "k.sec"]);
    std::fs::write(d.join("bin"), b"binaire").unwrap();
    run(&["-S", "-l", "-s", "k.sec", "-m", "bin", "-t", "infra-agent 9.9.9 x86_64"]);
    let pk = std::fs::read_to_string(d.join("k.pub")).unwrap();
    let sig = std::fs::read_to_string(d.join("bin.minisig")).unwrap();
    assert_eq!(verify(&pk, b"binaire", &sig).as_deref(), Some("infra-agent 9.9.9 x86_64"));
    assert!(verify(&pk, b"binairf", &sig).is_none());
    assert!(verify(&pk, b"binaire", &sig.replace("9.9.9", "9.9.8")).is_none());
    run(&["-G", "-W", "-f", "-p", "k2.pub", "-s", "k2.sec"]);
    assert!(verify(&std::fs::read_to_string(d.join("k2.pub")).unwrap(), b"binaire", &sig).is_none());
    std::fs::remove_dir_all(d).unwrap();
}
