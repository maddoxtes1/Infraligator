// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Échanges d'enrôlement, communs aux deux côtés.
//!
//! C'est le **dashboard** qui se connecte à l'agent (comme pour tout le reste),
//! donc rien n'a besoin d'entrer dans le réseau de gestion. Le jeton prouve
//! chaque côté à l'autre et il est lié aux certificats vus sur la connexion :
//! un intermédiaire changerait ces empreintes et le HMAC ne correspondrait plus.
use ring::hmac::{HMAC_SHA256, Key, sign, verify};

fn message(parts: &[&str]) -> Vec<u8> {
    let mut m = b"infra-enroll-v1".to_vec();
    for p in parts {
        m.extend_from_slice(&(p.len() as u64).to_be_bytes());
        m.extend_from_slice(p.as_bytes());
    }
    m
}

pub fn mac(token: &str, parts: &[&str]) -> String {
    infra_proto::b64(sign(&Key::new(HMAC_SHA256, token.as_bytes()), &message(parts)).as_ref())
}

pub fn check(token: &str, parts: &[&str], tag: &str) -> bool {
    infra_proto::unb64(tag).is_some_and(|t| verify(&Key::new(HMAC_SHA256, token.as_bytes()), &message(parts), &t).is_ok())
}

/// Sans I, L, O ni U : rien à confondre en le recopiant.
const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Code à usage unique d'une machine à ajouter : 80 bits au hasard, bien plus
/// que ce qu'on peut essayer en 15 minutes, même hors ligne.
pub fn join_code() -> String {
    let n = crate::util::random::<16>();
    let l: Vec<char> = n.iter().map(|b| LETTERS[usize::from(b & 31)] as char).collect();
    l.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

/// Jeton d'enrôlement tiré du code, tel que tapé.
pub fn join_token(code: &str) -> Option<String> {
    let c: String = code
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    let ok = c.len() == 16 && c.bytes().all(|b| LETTERS.contains(&b));
    ok.then(|| infra_proto::b64(&infra_proto::webauthn::sha256(&message(&["join", &c]))))
}

/// Code à 6 chiffres affiché des deux côtés.
pub fn pair_code(ca_fp: &str, client_fp: &str, agent_fp: &str) -> String {
    let d = infra_proto::webauthn::sha256(&message(&["pair", ca_fp, client_fp, agent_fp]));
    format!("{:06}", u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let c = join_code();
        assert_eq!(c.len(), 19);
        let t = join_token(&c).unwrap();
        assert!(t.len() >= 40);
        assert_eq!(join_token(&c.to_lowercase().replace('-', " ")), Some(t.clone()));
        assert_ne!(join_token(&join_code()), Some(t));
        assert_eq!(join_token("oooo-iiii-llll-0000"), join_token("0000-1111-1111-0000"));
        for bad in ["", "ABCD", "UUUU-UUUU-UUUU-UUUU", "ABCD-ABCD-ABCD-ABCD-A", "é"] {
            assert!(join_token(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn unambiguous() {
        let t = mac("k", &["ab", "c"]);
        assert!(check("k", &["ab", "c"], &t));
        assert!(!check("k", &["a", "bc"], &t));
        assert!(!check("x", &["ab", "c"], &t));
        assert!(!check("k", &["ab", "c"], ""));
        assert_eq!(pair_code("a", "b", "c").len(), 6);
        assert_ne!(pair_code("a", "b", "c"), pair_code("a", "b", "d"));
    }
}
