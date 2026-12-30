// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Certificat du site quand on l'ouvre par un nom interne, sans nom de domaine
//! acheté. Une autorité racine est créée sur ce serveur, à ajouter une fois sur
//! chaque appareil. Sa clé n'appartient qu'à root : le dashboard, même piraté,
//! ne peut pas la lire. Rien à voir avec l'autorité des agents (`pki`).
use infra_common::http::BoxError;
use infra_common::util::{mkdir, now, write_atomic};
use infra_common::x509::{self, Key, Usage};
use serde_json::{Value, json};
use std::os::unix::fs::{MetadataExt, chown};
use std::path::Path;

const DAY: i64 = 86400;
/// La clé de l'autorité : lue par root seulement, à l'installation puis au renouvellement.
pub const VAULT: &str = "/etc/infra-dash-ca";
/// Ce que le dashboard peut lire : son certificat, sa clé, et l'autorité **sans** sa clé.
pub const SITE: &str = "/etc/infra-dash";
/// Les appareils d'Apple refusent plus de 825 jours.
const SITE_DAYS: i64 = 397;
const RENEW: i64 = 45 * DAY;

/// `.internal` et `home.arpa` sont réservés aux réseaux privés : aucun vrai site
/// n'y existe, donc une clé volée n'imiterait que ce dashboard. Pour un nom de
/// domaine à soi, un vrai certificat convient mieux.
pub fn valid(name: &str) -> bool {
    name.len() <= 48
        && [".internal", ".home.arpa"].iter().any(|end| {
            name.strip_suffix(end).is_some_and(|n| {
                n.split('.').all(|l| {
                    !l.is_empty() && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                })
            })
        })
}

/// Base64 ordinaire (avec `=`), en lignes de `width`.
fn base64(der: &[u8]) -> String {
    let mut s = infra_proto::b64(der).replace('-', "+").replace('_', "/");
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    s
}

fn pem(label: &str, der: &[u8]) -> String {
    let b = base64(der);
    let lines: Vec<&str> = (0..b.len()).step_by(64).map(|i| &b[i..b.len().min(i + 64)]).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// Crée ou renouvelle, en root. `name` vide : garde le nom actuel. Renvoie le
/// nom et si le certificat du site a changé.
pub fn issue(name: &str, vault: &Path, site: &Path) -> Result<(String, bool), BoxError> {
    let old = std::fs::read_to_string(vault.join("name")).ok().map(|s| s.trim().to_owned());
    let name = if name.is_empty() { old.clone().ok_or("aucun nom choisi : infra-dash site-cert NOM")? } else { name.to_owned() };
    if !valid(&name) {
        return Err("nom en minuscules attendu, qui finit par .internal ou .home.arpa (exemple : infraligator.internal)".into());
    }
    mkdir(vault, 0o700)?;
    let subject = format!("Infraligator {name}");
    let same = old.as_deref() == Some(&name);
    let kept = same.then(|| Some((std::fs::read(vault.join("root.crt")).ok()?, Key::from_pkcs8(&std::fs::read(vault.join("root.key")).ok()?).ok()?))).flatten();
    let fresh = kept.is_none();
    let (root, key) = match kept {
        Some(k) => k,
        // Jamais remplacée en silence : tous les appareils seraient à refaire.
        None if same => {
            return Err(format!("autorité illisible dans {} : remets-la depuis une copie, ou efface ce dossier pour en refaire une", vault.display()).into());
        }
        None => {
            let k = Key::generate();
            let c = x509::issue_root(&k, &subject, &name, now() - 300, now() + 3650 * DAY)?;
            write_atomic(&vault.join("root.key"), &k.pkcs8, 0o600)?;
            write_atomic(&vault.join("root.crt"), &c, 0o644)?;
            write_atomic(&vault.join("name"), name.as_bytes(), 0o644)?;
            (c, k)
        }
    };
    let until = std::fs::read(vault.join("site.crt")).ok().and_then(|c| x509::info(&c)).map_or(0, |i| i.not_after);
    let there = ["tls.crt", "tls.key", "root.crt"].iter().all(|f| site.join(f).is_file());
    if !fresh && there && until - now() > RENEW {
        return Ok((name, false));
    }
    let k = Key::generate();
    let end = (now() + SITE_DAYS * DAY).min(x509::info(&root).map_or(i64::MAX, |i| i.not_after));
    let c = x509::issue((&subject, &key), "Infraligator", k.public(), Usage::Server, std::slice::from_ref(&name), &[], now() - 300, end)?;
    // Même groupe que le dossier : le compte du dashboard.
    let group = std::fs::metadata(site)?.gid();
    for (f, text) in [("tls.key", pem("PRIVATE KEY", &k.pkcs8)), ("tls.crt", pem("CERTIFICATE", &c)), ("root.crt", pem("CERTIFICATE", &root))] {
        let p = site.join(f);
        write_atomic(&p, text.as_bytes(), 0o600)?;
        chown(&p, None, Some(group))?;
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o640))?;
    }
    write_atomic(&vault.join("site.crt"), &c, 0o644)?;
    Ok((name, true))
}

/// `ab12…` → `AB:12:…`, comme dans les navigateurs.
pub fn colons(h: &str) -> String {
    h.to_uppercase().as_bytes().chunks(2).map(String::from_utf8_lossy).collect::<Vec<_>>().join(":")
}

/// De quoi ajouter un appareil : rien de secret, l'autorité est faite pour être donnée.
pub fn device(root: &[u8]) -> Value {
    json!({"sha256": colons(&x509::fingerprint(root)), "sha1": colons(&x509::fingerprint_sha1(root))})
}

/// L'autorité en DER, depuis le fichier PEM écrit par [`issue`].
pub fn root(path: &Path) -> Result<Vec<u8>, BoxError> {
    let t = std::fs::read_to_string(path)?;
    let b: String = t.lines().filter(|l| !l.starts_with("-----")).collect();
    infra_proto::unb64(&b.trim_end_matches('=').replace('+', "-").replace('/', "_")).ok_or_else(|| "autorité illisible".into())
}

/// Ce que `infra-dash device` affiche sur le serveur : l'endroit sûr où comparer.
pub fn show(root: &[u8]) -> String {
    let d = device(root);
    let s = |k: &str| d[k].as_str().unwrap_or("").to_owned();
    format!("Empreintes à comparer avec celles que montre l'appareil :\n  SHA-256  {}\n  SHA-1    {}   (la seule que montre Windows)", s("sha256"), s("sha1"))
}

/// Une ligne à coller sur un ordinateur. Elle contient le certificat, et vient
/// du terminal du serveur : la page web, ouverte avant que le navigateur puisse
/// la vérifier, ne doit jamais donner de commande.
pub fn command(root: &[u8], on: &str) -> Option<String> {
    let c = base64(root);
    match on {
        "windows" => Some(format!(
            "$f=\"$env:TEMP\\infraligator.crt\"; [IO.File]::WriteAllBytes($f,[Convert]::FromBase64String('{c}')); Import-Certificate -FilePath $f -CertStoreLocation Cert:\\CurrentUser\\Root; Remove-Item $f"
        )),
        "linux" => Some(format!(
            "f=$(mktemp) && echo '{c}' | base64 -d > \"$f\" && mkdir -p ~/.pki/nssdb && certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n Infraligator -i \"$f\"; rm -f \"$f\""
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for n in ["infraligator.internal", "infra.home.arpa", "a-b.c.internal"] {
            assert!(valid(n), "{n}");
        }
        for n in [
            "internal",
            ".internal",
            "home.arpa",
            "infra.example.com",
            "Infra.internal",
            "a..internal",
            "-a.internal",
            "a b.internal",
            "192.0.2.1",
            "a.internal;x",
            "é.internal",
        ] {
            assert!(!valid(n), "{n}");
        }
    }

    #[test]
    fn issued_once_then_renewed_only_when_needed() {
        let d = std::env::temp_dir().join(format!("site-{}", infra_common::util::token()));
        let (v, s) = (d.join("ca"), d.join("site"));
        std::fs::create_dir_all(&s).unwrap();
        assert!(issue("", &v, &s).is_err(), "aucun nom");
        assert_eq!(issue("infra.internal", &v, &s).unwrap(), ("infra.internal".into(), true));
        let first = root(&s.join("root.crt")).unwrap();
        assert_eq!(first, std::fs::read(v.join("root.crt")).unwrap());
        assert!(!std::fs::read_to_string(s.join("root.crt")).unwrap().contains("PRIVATE"));
        assert_eq!(issue("", &v, &s).unwrap(), ("infra.internal".into(), false));
        // Presque fini : un nouveau certificat, la même autorité, donc rien à refaire sur les appareils.
        let k = Key::generate();
        let old = x509::issue(("x", &k), "x", k.public(), Usage::Server, &[], &[], now() - 9, now() + 10 * DAY).unwrap();
        std::fs::write(v.join("site.crt"), old).unwrap();
        let before = std::fs::read(s.join("tls.crt")).unwrap();
        assert!(issue("", &v, &s).unwrap().1);
        assert_ne!(before, std::fs::read(s.join("tls.crt")).unwrap());
        assert_eq!(first, root(&s.join("root.crt")).unwrap());
        // Clé perdue : pas de nouvelle autorité en silence.
        std::fs::remove_file(v.join("root.key")).unwrap();
        assert!(issue("", &v, &s).is_err());
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!((mode(&v), mode(&s.join("tls.key"))), (0o700, 0o640));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Lu par OpenSSL : le nom prévu passe, tout le reste est refusé.
    #[test]
    fn the_root_is_worth_one_name() {
        let d = std::env::temp_dir().join(format!("root-{}", infra_common::util::token()));
        std::fs::create_dir_all(&d).unwrap();
        let k = Key::generate();
        let r = x509::issue_root(&k, "Infraligator infra.internal", "infra.internal", now() - 60, now() + DAY).unwrap();
        std::fs::write(d.join("root.pem"), pem("CERTIFICATE", &r)).unwrap();
        let check = |dns: &[&str], ips: &[&str], usage: Usage| {
            let s = Key::generate();
            let dns: Vec<String> = dns.iter().map(|x| (*x).to_owned()).collect();
            let ips: Vec<std::net::IpAddr> = ips.iter().map(|x| x.parse().unwrap()).collect();
            let c = x509::issue(("Infraligator infra.internal", &k), "Infraligator", s.public(), usage, &dns, &ips, now() - 60, now() + DAY).unwrap();
            std::fs::write(d.join("site.pem"), pem("CERTIFICATE", &c)).unwrap();
            let o = std::process::Command::new("openssl")
                .args(["verify", "-x509_strict", "-purpose", "sslserver", "-CAfile", "root.pem", "site.pem"])
                .current_dir(&d)
                .output();
            o.is_ok_and(|o| o.status.success())
        };
        if std::process::Command::new("openssl").arg("version").output().is_err() {
            return;
        }
        assert!(check(&["infra.internal"], &[], Usage::Server));
        assert!(!check(&["example.com"], &[], Usage::Server), "autre site");
        assert!(!check(&["infra.internal", "autre.internal"], &[], Usage::Server), "autre nom en plus");
        assert!(!check(&["infra.internal"], &["192.0.2.1"], Usage::Server), "adresse IPv4");
        assert!(!check(&["infra.internal"], &["2001:db8::1"], Usage::Server), "adresse IPv6");
        assert!(!check(&["infra.internal"], &[], Usage::Client), "autre usage");
        std::fs::remove_dir_all(d).unwrap();
    }
}
