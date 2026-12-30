// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
#![cfg(feature = "verify")]
//! Authentificateur WebAuthn simulé + les fraudes à refuser.
use infra_proto::action::{Action, Level};
use infra_proto::b64;
use infra_proto::envelope::{Delegation, DirectSig, Envelope, Proof, SignedDelegation};
use infra_proto::signers::{KeyType, Policy, Signer, Signers};
use infra_proto::verify::{VerifyError, verify_envelope};
use infra_proto::webauthn::{Expected, WebauthnError, sha256, verify_registration};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

const NOW: i64 = 1_766_270_000;
const RP: &str = "infra.example.com";
const ORIGIN: &str = "https://infra.example.com";

fn ec(alg: &'static ring::signature::EcdsaSigningAlgorithm) -> EcdsaKeyPair {
    let r = SystemRandom::new();
    let p = EcdsaKeyPair::generate_pkcs8(alg, &r).unwrap();
    EcdsaKeyPair::from_pkcs8(alg, p.as_ref(), &r).unwrap()
}

struct Passkey(EcdsaKeyPair);

impl Passkey {
    fn new() -> Self {
        Self(ec(&ECDSA_P256_SHA256_ASN1_SIGNING))
    }
    fn cose(&self) -> Vec<u8> {
        let p = self.0.public_key().as_ref();
        let mut c = vec![0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32];
        c.extend_from_slice(&p[1..33]);
        c.extend_from_slice(&[0x22, 0x58, 32]);
        c.extend_from_slice(&p[33..]);
        c
    }
    fn sign_with(&self, id: &str, doc: &str, rp: &str, origin: &str, flags: u8, kind: &str) -> DirectSig {
        let cd = json!({"type": kind, "challenge": b64(&sha256(doc.as_bytes())), "origin": origin, "crossOrigin": false}).to_string();
        let mut ad = sha256(rp.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend_from_slice(&[0; 4]);
        let mut m = ad.clone();
        m.extend_from_slice(&sha256(cd.as_bytes()));
        let s = self.0.sign(&SystemRandom::new(), &m).unwrap();
        DirectSig::Webauthn { key_id: id.into(), authenticator_data: b64(&ad), client_data_json: b64(cd.as_bytes()), signature: b64(s.as_ref()) }
    }
    fn sign(&self, id: &str, doc: &str) -> DirectSig {
        self.sign_with(id, doc, RP, ORIGIN, 5, "webauthn.get")
    }
}

struct World {
    sig: Passkey,
    login: Passkey,
    low: Passkey,
    cli: Ed25519KeyPair,
    signers: Signers,
}

fn world() -> World {
    let (sig, login, low) = (Passkey::new(), Passkey::new(), Passkey::new());
    let p = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let cli = Ed25519KeyPair::from_pkcs8(p.as_ref()).unwrap();
    let k = |id: &str, kind, key: &[u8], l| Signer { id: id.into(), kind, public_key: b64(key), max_level: l, allow: None, until: None, blocked: false };
    let signers = Signers {
        rp_id: RP.into(),
        origin: ORIGIN.into(),
        signers: vec![
            k("sig", KeyType::Webauthn, &sig.cose(), Level::Critique),
            k("low", KeyType::Webauthn, &low.cose(), Level::Sensible),
            k("cli", KeyType::Ed25519, cli.public_key().as_ref(), Level::Critique),
        ],
        policy: Policy::default(),
    };
    signers.validate().unwrap();
    World { sig, login, low, cli, signers }
}

fn act(name: &str, params: Value) -> String {
    Action::new("medias", name, "medias", params, "AAAAAAAAAAAAAAAAAAAAAA", NOW).canonical().unwrap()
}

fn direct(doc: String, sig: DirectSig) -> Envelope {
    Envelope { action: doc, proof: Proof::Direct(sig) }
}

fn check(w: &World, e: &Envelope) -> Result<Level, VerifyError> {
    verify_envelope(e, &w.signers, "medias", NOW + 5).map(|v| v.level)
}

#[test]
fn valid_direct() {
    let w = world();
    let d = act("stack.update", json!({}));
    assert_eq!(check(&w, &direct(d.clone(), w.sig.sign("sig", &d))), Ok(Level::Sensible));
    let d = act("system.reboot", json!({}));
    let s = DirectSig::Ed25519 { key_id: "cli".into(), signature: b64(w.cli.sign(d.as_bytes()).as_ref()) };
    assert_eq!(check(&w, &direct(d, s)), Ok(Level::Critique));
}

#[test]
fn tampering_and_context() {
    let w = world();
    let d = act("stack.update", json!({"a": 1}));
    let s = w.sig.sign("sig", &d);
    assert_eq!(check(&w, &direct(d.replace("\"a\":1", "\"a\":2"), s.clone())), Err(VerifyError::Webauthn(WebauthnError::Challenge)));
    let e = direct(d.clone(), s);
    assert_eq!(verify_envelope(&e, &w.signers, "services", NOW).unwrap_err(), VerifyError::WrongAgent);
    assert_eq!(verify_envelope(&e, &w.signers, "medias", NOW + 151).unwrap_err(), VerifyError::Expired);
    assert_eq!(verify_envelope(&e, &w.signers, "medias", NOW - 31).unwrap_err(), VerifyError::NotYetValid);
    use WebauthnError as W;
    for (rp, origin, flags, kind, err) in [
        ("evil.example.com", ORIGIN, 5, "webauthn.get", W::RpId),
        (RP, "https://evil.example.com", 5, "webauthn.get", W::Origin),
        (RP, ORIGIN, 4, "webauthn.get", W::UserPresence),
        (RP, ORIGIN, 1, "webauthn.get", W::UserVerification),
        (RP, ORIGIN, 5, "webauthn.create", W::Type),
    ] {
        let s = w.sig.sign_with("sig", &d, rp, origin, flags, kind);
        assert_eq!(check(&w, &direct(d.clone(), s)), Err(VerifyError::Webauthn(err)));
    }
}

#[test]
fn keys_and_levels() {
    let w = world();
    let d = act("system.reboot", json!({}));
    assert_eq!(check(&w, &direct(d.clone(), w.low.sign("low", &d))), Err(VerifyError::LevelTooLow));
    // Passkey n° 1 : inconnue des agents, même en se faisant passer pour la n° 2.
    assert_eq!(check(&w, &direct(d.clone(), w.login.sign("login", &d))), Err(VerifyError::UnknownKey));
    assert_eq!(check(&w, &direct(d.clone(), w.login.sign("sig", &d))), Err(VerifyError::Webauthn(WebauthnError::Signature)));
    let d2 = act("rm.rf", json!({}));
    assert_eq!(check(&w, &direct(d2.clone(), w.sig.sign("sig", &d2))), Err(VerifyError::UnknownAction));
    // Durée de vie trop longue.
    let mut a = Action::parse(&d).unwrap();
    a.exp = a.iat + 121;
    let c = a.canonical().unwrap();
    assert_eq!(check(&w, &direct(c.clone(), w.sig.sign("sig", &c))), Err(VerifyError::Lifetime));
    a.iat = -(1 << 53);
    a.exp = 1 << 53;
    let c = a.canonical().unwrap();
    assert_eq!(check(&w, &direct(c.clone(), w.sig.sign("sig", &c))), Err(VerifyError::Lifetime));
    // Politique « critique = infra-sign seulement ».
    let mut w = w;
    w.signers.policy.critical_requires_cli = true;
    assert_eq!(check(&w, &direct(d.clone(), w.sig.sign("sig", &d))), Err(VerifyError::CliRequired));
}

fn delegated(w: &World, session: &EcdsaKeyPair, doc: String, f: impl Fn(&mut Delegation)) -> Envelope {
    let mut d = Delegation::new(&b64(session.public_key().as_ref()), "BBBBBBBBBBBBBBBBBBBBBB", NOW);
    f(&mut d);
    let dc = d.canonical().unwrap();
    let sig = w.sig.sign("sig", &dc);
    let signature = b64(session.sign(&SystemRandom::new(), doc.as_bytes()).unwrap().as_ref());
    Envelope { action: doc, proof: Proof::Delegated { delegation: SignedDelegation { delegation: dc, sig }, signature } }
}

#[test]
fn delegation_rules() {
    let w = world();
    let k = ec(&ECDSA_P256_SHA256_FIXED_SIGNING);
    let read = act("read", json!({}));
    assert_eq!(check(&w, &delegated(&w, &k, read.clone(), |_| {})), Ok(Level::Lecture));
    assert_eq!(check(&w, &delegated(&w, &k, act("container.restart", json!({})), |_| {})), Ok(Level::Courant));
    for a in ["stack.update", "system.reboot", "ssh.open", "signers.update"] {
        assert_eq!(check(&w, &delegated(&w, &k, act(a, json!({})), |_| {})), Err(VerifyError::DirectRequired), "{a}");
    }
    // Une délégation « critique » n'existe pas, même signée par la bonne clé.
    assert_eq!(check(&w, &delegated(&w, &k, read.clone(), |d| d.max_level = Level::Critique)), Err(VerifyError::BadDelegation));
    assert_eq!(check(&w, &delegated(&w, &k, read.clone(), |d| d.exp += 1)), Err(VerifyError::Lifetime));
    assert_eq!(check(&w, &delegated(&w, &k, read.clone(), |d| d.agents = vec!["autre".into()])), Err(VerifyError::WrongAgent));
    // 15 min après, une nouvelle lecture signée par la clé de session échoue.
    let late = Action::new("medias", "read", "/v1/audit", json!({}), "CCCCCCCCCCCCCCCCCCCCCC", NOW + 931).canonical().unwrap();
    let e = delegated(&w, &k, late, |_| {});
    assert_eq!(verify_envelope(&e, &w.signers, "medias", NOW + 931).unwrap_err(), VerifyError::Expired);
    // Une autre clé de session que celle déléguée.
    let mut e = delegated(&w, &k, read.clone(), |_| {});
    let other = ec(&ECDSA_P256_SHA256_FIXED_SIGNING);
    if let Proof::Delegated { signature, .. } = &mut e.proof {
        *signature = b64(other.sign(&SystemRandom::new(), read.as_bytes()).unwrap().as_ref());
    }
    assert_eq!(check(&w, &e), Err(VerifyError::BadSignature));
    // Une délégation signée ne peut pas servir d'action.
    let d = Delegation::new("x", "BBBBBBBBBBBBBBBBBBBBBB", NOW).canonical().unwrap();
    assert_eq!(check(&w, &direct(d.clone(), w.sig.sign("sig", &d))), Err(VerifyError::Malformed));
}

#[test]
fn signers_validation() {
    let w = world();
    let mut s = w.signers.clone();
    s.signers.retain(|k| k.max_level != Level::Critique);
    assert_eq!(s.validate(), Err("no_critical_signer"));
    let mut s = w.signers.clone();
    s.signers.retain(|k| k.id == "sig");
    s.policy.critical_requires_cli = true;
    assert_eq!(s.validate(), Err("no_critical_signer"));
    let mut s = w.signers.clone();
    s.signers.push(s.signers[0].clone());
    assert_eq!(s.validate(), Err("duplicate_signer"));
}

fn attestation(pk: &Passkey, rp: &str) -> Vec<u8> {
    let mut ad = sha256(rp.as_bytes()).to_vec();
    ad.push(0x45);
    ad.extend_from_slice(&[0; 20]);
    ad.extend_from_slice(&[0, 4, 9, 9, 9, 9]);
    ad.extend_from_slice(&pk.cose());
    let mut o = vec![0xa3, 0x63];
    o.extend_from_slice(b"fmt\x64none\x67attStmt\xa0\x68authData\x58");
    o.push(u8::try_from(ad.len()).unwrap());
    o.extend_from_slice(&ad);
    o
}

#[test]
fn registration_and_mutations() {
    let pk = Passkey::new();
    let att = attestation(&pk, RP);
    let cd = json!({"type": "webauthn.create", "challenge": b64(b"abc"), "origin": ORIGIN}).to_string();
    let exp = Expected { rp_id: RP, origin: ORIGIN, challenge: b"abc" };
    let r = verify_registration(&att, cd.as_bytes(), &exp).unwrap();
    assert_eq!((r.credential_id, r.cose_key), (vec![9; 4], pk.cose()));
    assert_eq!(verify_registration(&attestation(&pk, "x"), cd.as_bytes(), &exp), Err(WebauthnError::RpId));
    // Aucune entrée abîmée ne doit faire paniquer le lecteur.
    for i in 0..att.len() {
        for x in [0x00, 0x1b, 0x5b, 0x9b, 0xbb, 0xff, att[i] ^ 0x20] {
            let mut m = att.clone();
            m[i] = x;
            let _ = verify_registration(&m, cd.as_bytes(), &exp);
        }
        let _ = verify_registration(&att[..i], cd.as_bytes(), &exp);
    }
}

/// Droits choisis un par un : la machine les vérifie elle-même, avec une
/// signature directe comme avec la clé de 15 minutes.
#[test]
fn chosen_rights() {
    let mut w = world();
    let set = |w: &mut World, f: &dyn Fn(&mut Signer)| f(w.signers.signers.iter_mut().find(|s| s.id == "low").unwrap());
    set(&mut w, &|s| {
        s.max_level = Level::Lecture;
        s.allow = Some(serde_json::from_value(json!({"*": ["start", "update"], "autre": ["stop"]})).unwrap());
    });
    w.signers.validate().unwrap();
    let try_it = |w: &World, name: &str, p: Value| {
        let d = act(name, p);
        check(w, &direct(d.clone(), w.low.sign("low", &d)))
    };
    assert!(try_it(&w, "container.start", json!({})).is_ok() && try_it(&w, "stack.update", json!({})).is_ok());
    for a in ["container.stop", "container.restart", "system.reboot", "ssh.open", "signers.update", "agent.update", "stack.remove", "template.deploy"] {
        assert_eq!(try_it(&w, a, json!({})), Err(VerifyError::NotGranted), "{a}");
    }
    // Terminée, puis bloquée : plus rien, même ce qui était permis.
    set(&mut w, &|s| s.until = Some(NOW + 5));
    assert_eq!(try_it(&w, "container.start", json!({})), Err(VerifyError::KeyClosed));
    set(&mut w, &|s| (s.until, s.blocked) = (Some(NOW + 500), true));
    assert_eq!(try_it(&w, "container.start", json!({})), Err(VerifyError::KeyClosed));
}

/// Une liste ne peut pas laisser une machine sans clé qui gère les autres, ni
/// donner un niveau à une clé limitée.
#[test]
fn someone_must_manage() {
    let w = world();
    let bad = |f: &dyn Fn(&mut Signer)| {
        let mut s = w.signers.clone();
        s.signers.retain(|k| k.id == "sig");
        s.validate().unwrap();
        f(&mut s.signers[0]);
        s.validate().unwrap_err()
    };
    assert_eq!(bad(&|s| s.blocked = true), "no_critical_signer");
    assert_eq!(bad(&|s| s.until = Some(NOW)), "no_critical_signer");
    assert_eq!(bad(&|s| s.allow = Some(Default::default())), "rights");
    assert_eq!(bad(&|s| (s.max_level, s.allow) = (Level::Lecture, Some(Default::default()))), "no_critical_signer");
    // Une clé sans rien de nouveau s'écrit comme avant : une machine plus
    // ancienne accepte encore la liste.
    assert!(!serde_json::to_string(&w.signers).unwrap().contains("allow"));
}
