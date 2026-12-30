// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Petite autorité de certification privée : écriture DER de certificats
//! X.509 v3 ECDSA P-256. La **vérification** est toujours faite par `rustls`.
use crate::util::{civil, from_civil, random};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use std::net::IpAddr;

#[derive(Debug)]
pub struct Error(pub &'static str);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}

pub struct Key {
    pub pkcs8: Vec<u8>,
    pair: EcdsaKeyPair,
}

impl Key {
    pub fn generate() -> Self {
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new()).expect("génération de clé");
        Self::from_pkcs8(doc.as_ref()).expect("clé qui vient d'être générée")
    }
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, Error> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der, &SystemRandom::new()).map_err(|_| Error("clé PKCS#8 illisible"))?;
        Ok(Self { pkcs8: der.to_vec(), pair })
    }
    /// Point non compressé, 65 octets.
    pub fn public(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.pair.sign(&SystemRandom::new(), msg).expect("signature ECDSA").as_ref().to_vec()
    }
}

// --- écriture DER -----------------------------------------------------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    let n = body.len();
    if n < 128 {
        o.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let s = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
        o.push(0x80 | (b.len() - s) as u8);
        o.extend_from_slice(&b[s..]);
    }
    o.extend_from_slice(body);
    o
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
fn bits(b: &[u8], unused: u8) -> Vec<u8> {
    tlv(3, &[&[unused], b].concat())
}
fn name(cn: &str) -> Vec<u8> {
    seq(&[tlv(0x31, &seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, cn.as_bytes())]))])
}
fn time(ts: i64) -> Vec<u8> {
    let (y, m, d) = civil(ts);
    let s = ts.rem_euclid(86400);
    let rest = format!("{m:02}{d:02}{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60);
    if y < 2050 { tlv(0x17, format!("{:02}{rest}", y % 100).as_bytes()) } else { tlv(0x18, format!("{y:04}{rest}").as_bytes()) }
}
fn ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut p = vec![tlv(6, oid)];
    if critical {
        p.push(tlv(1, &[0xff]));
    }
    p.push(tlv(4, value));
    seq(&p)
}

const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];

#[derive(Clone, Copy, PartialEq)]
pub enum Usage {
    Ca,
    Server,
    Client,
}

/// Fabrique un certificat. `issuer` = (nom, clé) de la CA.
pub fn issue(
    issuer: (&str, &Key),
    subject: &str,
    public: &[u8],
    usage: Usage,
    dns: &[String],
    ips: &[IpAddr],
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>, Error> {
    let mut exts = Vec::new();
    if usage != Usage::Ca {
        let eku = if usage == Usage::Server { SERVER_AUTH } else { &[0x2b, 6, 1, 5, 5, 7, 3, 2] };
        exts.push(ext(&[0x55, 0x1d, 0x25], false, &seq(&[tlv(6, eku)])));
        let mut san: Vec<Vec<u8>> = dns.iter().map(|d| tlv(0x82, d.as_bytes())).collect();
        san.extend(ips.iter().map(|ip| match ip {
            IpAddr::V4(v) => tlv(0x87, &v.octets()),
            IpAddr::V6(v) => tlv(0x87, &v.octets()),
        }));
        if !san.is_empty() {
            exts.push(ext(&[0x55, 0x1d, 0x11], false, &seq(&san)));
        }
    }
    build(issuer, subject, public, usage == Usage::Ca, exts, not_before, not_after)
}

/// Autorité racine qui ne vaut que pour **un seul nom de site** : volée, elle ne
/// peut imiter ni un autre site, ni une adresse IP, ni signer un programme.
pub fn issue_root(key: &Key, subject: &str, site: &str, not_before: i64, not_after: i64) -> Result<Vec<u8>, Error> {
    let only = tlv(0xa0, &seq(&[tlv(0x82, site.as_bytes())]));
    let never = tlv(0xa1, &[seq(&[tlv(0x87, &[0; 8])]), seq(&[tlv(0x87, &[0; 32])])].concat());
    let exts = vec![ext(&[0x55, 0x1d, 0x1e], true, &seq(&[only, never])), ext(&[0x55, 0x1d, 0x25], false, &seq(&[tlv(6, SERVER_AUTH)]))];
    build((subject, key), subject, key.public(), true, exts, not_before, not_after)
}

const SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];

fn build(issuer: (&str, &Key), subject: &str, public: &[u8], ca: bool, more: Vec<Vec<u8>>, not_before: i64, not_after: i64) -> Result<Vec<u8>, Error> {
    if public.len() != 65 || public[0] != 4 {
        return Err(Error("clé publique P-256 attendue"));
    }
    if subject.is_empty() || subject.len() > 64 || issuer.0.len() > 64 {
        return Err(Error("nom de certificat invalide"));
    }
    let key_id = |p: &[u8]| ring::digest::digest(&ring::digest::SHA256, p).as_ref()[..20].to_vec();
    let mut serial = random::<16>();
    serial[0] = (serial[0] & 0x7f) | 0x40; // positif et sans zéro de tête
    let sig_alg = seq(&[tlv(6, ECDSA_SHA256)]);
    let mut exts = vec![
        ext(&[0x55, 0x1d, 0x13], true, &if ca { seq(&[tlv(1, &[0xff]), tlv(2, &[0])]) } else { seq(&[]) }),
        ext(&[0x55, 0x1d, 0x0f], true, &if ca { bits(&[0x06], 1) } else { bits(&[0x80], 7) }),
        ext(&[0x55, 0x1d, 0x0e], false, &tlv(4, &key_id(public))),
        ext(&[0x55, 0x1d, 0x23], false, &seq(&[tlv(0x80, &key_id(issuer.1.public()))])),
    ];
    exts.extend(more);
    let tbs = seq(&[
        tlv(0xa0, &tlv(2, &[2])),
        tlv(2, &serial),
        sig_alg.clone(),
        name(issuer.0),
        seq(&[time(not_before), time(not_after)]),
        name(subject),
        seq(&[seq(&[tlv(6, EC_PUBLIC_KEY), tlv(6, P256)]), bits(public, 0)]),
        tlv(0xa3, &seq(&exts)),
    ]);
    let sig = issuer.1.sign(&tbs);
    Ok(seq(&[tbs, sig_alg, bits(&sig, 0)]))
}

// --- lecture DER, seulement pour nos propres certificats --------------------

fn read(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&l, rest) = rest.split_first()?;
    let (len, rest) = if l < 128 {
        (usize::from(l), rest)
    } else {
        let n = usize::from(l & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let (lb, rest) = rest.split_at_checked(n)?;
        (lb.iter().fold(0usize, |a, x| (a << 8) | usize::from(*x)), rest)
    };
    let (body, rest) = rest.split_at_checked(len)?;
    Some((tag, body, rest))
}

pub struct Info {
    pub not_after: i64,
    pub public: Vec<u8>,
}

/// Date de fin et clé publique d'un certificat émis par [`issue`].
pub fn info(der: &[u8]) -> Option<Info> {
    let (_, cert, _) = read(der)?;
    let (_, tbs, _) = read(cert)?;
    let mut rest = tbs;
    let mut fields = Vec::new();
    while fields.len() < 7 {
        let (_, b, r) = read(rest)?;
        fields.push(b);
        rest = r;
    }
    let (_, _, after) = read(fields[4])?;
    let (tag, t, _) = read(after)?;
    let t = std::str::from_utf8(t).ok().filter(|t| t.is_ascii())?;
    let (y, t) = if tag == 0x17 { (2000 + t.get(..2)?.parse::<i64>().ok()?, t.get(2..)?) } else { (t.get(..4)?.parse().ok()?, t.get(4..)?) };
    let n = |i: usize| t.get(i..i + 2)?.parse::<u32>().ok();
    let not_after = from_civil(y, n(0)?, n(2)?, i64::from(n(4)? * 3600 + n(6)? * 60 + n(8)?));
    let (_, _, key) = read(fields[6])?;
    let (_, key, _) = read(key)?;
    Some(Info { not_after, public: key.get(1..)?.to_vec() })
}

pub fn fingerprint(der: &[u8]) -> String {
    infra_proto::hex(&infra_proto::webauthn::sha256(der))
}

/// L'ancienne empreinte, la seule que Windows montre avant d'accepter une racine.
pub fn fingerprint_sha1(der: &[u8]) -> String {
    infra_proto::hex(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der).as_ref())
}
