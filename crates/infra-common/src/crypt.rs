// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Chiffrement des secrets sur disque : HKDF-SHA256 puis AES-256-GCM.
use crate::util::random;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};

struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// Dérive une clé propre à un usage, pour ne jamais partager une clé AES.
fn derive(master: &[u8], salt: &[u8], purpose: &str) -> LessSafeKey {
    let mut k = [0u8; 32];
    Salt::new(HKDF_SHA256, salt).extract(master).expand(&[purpose.as_bytes()], Len32).and_then(|o| o.fill(&mut k)).expect("HKDF : longueur fixe valide");
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k).expect("clé de 32 octets"))
}

/// `sel(16) || nonce(12) || chiffré+tag`. Le sel donne une clé neuve à chaque
/// écriture : aucun risque de réutiliser un nonce.
pub fn seal(master: &[u8], purpose: &str, plain: &[u8]) -> Vec<u8> {
    let (salt, nonce) = (random::<16>(), random::<12>());
    let mut buf = plain.to_vec();
    derive(master, &salt, purpose).seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(purpose), &mut buf).expect("taille raisonnable");
    [&salt[..], &nonce[..], &buf[..]].concat()
}

pub fn open(master: &[u8], purpose: &str, data: &[u8]) -> Option<Vec<u8>> {
    let (salt, rest) = data.split_at_checked(16)?;
    let (nonce, ct) = rest.split_at_checked(12)?;
    let mut buf = ct.to_vec();
    let n = derive(master, salt, purpose).open_in_place(Nonce::try_assume_unique_for_key(nonce).ok()?, Aad::from(purpose), &mut buf).ok()?.len();
    buf.truncate(n);
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let k = random::<32>();
        let c = seal(&k, "a", b"secret");
        assert_eq!(open(&k, "a", &c).unwrap(), b"secret");
        assert!(open(&k, "b", &c).is_none());
        assert!(open(&random::<32>(), "a", &c).is_none());
        for i in 0..c.len() {
            let mut m = c.clone();
            m[i] ^= 1;
            assert!(open(&k, "a", &m).is_none());
            assert!(open(&k, "a", &c[..i]).is_none());
        }
    }
}
