// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Lecteur CBOR minimal, juste ce qu'il faut pour une clé COSE et un
//! `attestationObject`. Longueurs définies seulement, profondeur limitée.

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Simple(u8),
}

impl Cbor {
    pub fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Self::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn int(&self, key: i64) -> Option<i64> {
        match self.get(&Self::Int(key)) {
            Some(Self::Int(i)) => Some(*i),
            _ => None,
        }
    }

    pub fn bytes(&self, key: &Cbor) -> Option<&[u8]> {
        match self.get(key) {
            Some(Self::Bytes(b)) => Some(b),
            _ => None,
        }
    }
}

/// Décode un élément et renvoie aussi le nombre d'octets lus.
pub fn decode(input: &[u8]) -> Option<(Cbor, usize)> {
    let mut pos = 0;
    let v = item(input, &mut pos, 0)?;
    Some((v, pos))
}

fn take<'a>(b: &'a [u8], pos: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(n)?;
    let s = b.get(*pos..end)?;
    *pos = end;
    Some(s)
}

fn item(b: &[u8], pos: &mut usize, depth: u8) -> Option<Cbor> {
    if depth > 8 {
        return None;
    }
    let first = take(b, pos, 1)?[0];
    let (major, info) = (first >> 5, first & 31);
    if major == 7 {
        return (info < 24).then_some(Cbor::Simple(info));
    }
    let n = match info {
        0..=23 => u64::from(info),
        24 => u64::from(take(b, pos, 1)?[0]),
        25 => u64::from(u16::from_be_bytes(take(b, pos, 2)?.try_into().ok()?)),
        26 => u64::from(u32::from_be_bytes(take(b, pos, 4)?.try_into().ok()?)),
        27 => u64::from_be_bytes(take(b, pos, 8)?.try_into().ok()?),
        _ => return None,
    };
    let len = usize::try_from(n).ok();
    match major {
        0 => i64::try_from(n).ok().map(Cbor::Int),
        1 => i64::try_from(n).ok().map(|n| Cbor::Int(-1 - n)),
        2 => take(b, pos, len?).map(|s| Cbor::Bytes(s.to_vec())),
        3 => String::from_utf8(take(b, pos, len?)?.to_vec()).ok().map(Cbor::Text),
        4 => {
            // Chaque élément prend au moins un octet : borne la mémoire.
            let len = len.filter(|l| *l <= b.len())?;
            (0..len).map(|_| item(b, pos, depth + 1)).collect::<Option<Vec<_>>>().map(Cbor::Array)
        }
        5 => {
            let len = len.filter(|l| *l <= b.len())?;
            let mut m: Vec<(Cbor, Cbor)> = Vec::new();
            for _ in 0..len {
                let k = item(b, pos, depth + 1)?;
                if m.len() > 64 || m.iter().any(|(o, _)| *o == k) {
                    return None;
                }
                m.push((k, item(b, pos, depth + 1)?));
            }
            Some(Cbor::Map(m))
        }
        _ => None,
    }
}
