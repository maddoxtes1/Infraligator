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

/// Le nom du dashboard : `.internal` ou `.home.arpa`, réservés aux réseaux
/// privés, ou un **sous-domaine** à soi. L'autorité ne vaut que pour ce nom et ce
/// qui est dessous : un domaine entier (`example.com`) est donc refusé, car une
/// clé volée imiterait alors tous ses sites.
pub fn valid(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    let clean =
        |l: &&str| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    // Une fin sans lettre est une adresse IP.
    let end = labels.last().is_some_and(|l| l.len() >= 2 && l.bytes().any(|c| c.is_ascii_lowercase()));
    let least = if name.ends_with(".internal") { 2 } else { 3 };
    name.len() <= 48 && labels.len() >= least && end && labels.iter().all(clean) && !name.ends_with(".local")
}

pub const BAD_NAME: &str = "nom refusé. Écris infraligator.internal, ou un sous-domaine à toi comme infra.tondomaine.com, en minuscules et sans https://";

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
        return Err(BAD_NAME.into());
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

/// Les sortes d'appareils, et les mots qui les font reconnaître dans un nom
/// libre (« iPhone de Max »). L'ordre compte : « mac » est cherché en dernier.
const KINDS: [(&str, &str, &[&str]); 5] = [
    ("windows", "PC Windows", &["windows", "pc", "win"]),
    ("android", "Téléphone ou tablette Android", &["android", "samsung", "galaxy", "pixel", "xiaomi"]),
    ("ios", "iPhone ou iPad", &["iphone", "ipad", "ios"]),
    ("linux", "Ordinateur Linux", &["linux", "ubuntu", "debian", "fedora"]),
    ("mac", "Mac", &["mac", "macbook", "imac"]),
];

/// « 1 », « windows » ou « PC de Max » → `windows`. Deux sortes possibles : aucune.
pub fn kind(said: &str) -> Option<&'static str> {
    let said = said.trim().to_lowercase();
    if let Some(k) = said.parse::<usize>().ok().and_then(|n| KINDS.get(n.checked_sub(1)?)) {
        return Some(k.0);
    }
    let words: Vec<&str> = said.split(|c: char| !c.is_alphanumeric()).collect();
    let mut found = KINDS.iter().filter(|k| k.2.iter().any(|w| words.contains(w)));
    match (found.next(), found.next()) {
        (Some(k), None) => Some(k.0),
        // « PC Linux » : le système l'emporte sur le mot « pc ».
        (Some(a), Some(b)) if a.0 == "windows" && !words.contains(&"windows") && found.next().is_none() => Some(b.0),
        _ => None,
    }
}

pub fn menu() -> String {
    let l: Vec<String> = KINDS.iter().enumerate().map(|(i, k)| format!("  {}) {}", i + 1, k.1)).collect();
    format!("Quel appareil veux-tu ajouter ?\n{}\nSon numéro ou son nom : ", l.join("\n"))
}

/// Où mène le dashboard : lu dans les réglages écrits par l'installateur (root).
pub struct Place {
    pub name: String,
    pub ip: Option<std::net::Ipv4Addr>,
}

/// Le nom et l'adresse finissent dans une commande à coller : tous deux sont
/// revérifiés ici, jamais recopiés tels quels.
pub fn place(env: &str) -> Option<Place> {
    let get = |k: &str| env.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('='));
    let name = get("INFRA_DASH_ORIGIN")?.strip_prefix("https://").filter(|n| valid(n))?.to_owned();
    let ip = get("INFRA_DASH_LISTEN").and_then(|l| l.parse::<std::net::SocketAddrV4>().ok()).map(|a| *a.ip()).filter(|i| !i.is_unspecified());
    Some(Place { name, ip })
}

/// Une ligne à coller sur un ordinateur : elle ajoute l'autorité, puis le nom
/// dans le fichier hosts si l'ordinateur ne le trouve pas. Elle contient le
/// certificat, et vient du terminal du serveur : la page web, ouverte avant que le
/// navigateur puisse la vérifier, ne doit jamais donner de commande.
pub fn command(root: &[u8], at: &Place, on: &str) -> Option<String> {
    let (c, n) = (base64(root), &at.name);
    let ip = at.ip.map(|i| i.to_string()).unwrap_or_default();
    let unix =
        |found: String| if ip.is_empty() { String::new() } else { format!("; {found} || echo '{ip} {n} # Infraligator' | sudo tee -a /etc/hosts >/dev/null") };
    match on {
        // Sans accent ni fichier temporaire. Ne retire du fichier hosts que sa propre ligne.
        "windows" => Some(
            [
                "& { $ErrorActionPreference='Stop'; ",
                "if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Rien de fait : ouvre PowerShell en administrateur, puis recolle la ligne.' -ForegroundColor Yellow; return }; ",
                &format!("$n='{n}'; $ip='{ip}'; $c=New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(,[Convert]::FromBase64String('{c}')); "),
                "$s=New-Object Security.Cryptography.X509Certificates.X509Store 'Root','LocalMachine'; $s.Open('ReadWrite'); $s.Add($c); $s.Close(); ",
                "$r=@(); try { $r=@([Net.Dns]::GetHostAddresses($n) | ForEach-Object { \"$_\" }) } catch {}; ",
                "if ($ip -and $r -notcontains $ip) { $h=\"$env:SystemRoot\\System32\\drivers\\etc\\hosts\"; $mine=\" $n # Infraligator\"; ",
                "$l=@(Get-Content $h); if (@($l | Where-Object { $_.EndsWith($mine) })) { Set-Content $h @($l | Where-Object { -not $_.EndsWith($mine) }) }; ",
                "Add-Content $h \"`r`n$ip$mine\" }; ",
                "Write-Host \"C'est fait. Ferme ton navigateur au complet, puis ouvre https://$n\" -ForegroundColor Green }",
            ]
            .concat(),
        ),
        "linux" => Some(format!(
            "f=$(mktemp) && echo '{c}' | base64 -d > \"$f\" && mkdir -p ~/.pki/nssdb && certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n Infraligator -i \"$f\"; rm -f \"$f\"{}",
            unix(format!("getent ahostsv4 {n} | grep -qF '{ip} '"))
        )),
        "mac" => Some(format!(
            "f=$(mktemp) && echo '{c}' | openssl base64 -d -A > \"$f\" && sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"$f\"; rm -f \"$f\"{}",
            unix(format!("dscacheutil -q host -a name {n} | grep -qxF 'ip_address: {ip}'"))
        )),
        _ => None,
    }
}

/// La marche à suivre pour un appareil, avec l'endroit où faire chaque chose.
pub fn guide(root: &[u8], at: &Place, on: &str) -> String {
    let (n, line) = ("https://".to_owned() + &at.name, command(root, at, on).unwrap_or_default());
    let paste = |before: &str, whereto: &str| {
        format!(
            "{before}\n\n2. Copie toute la ligne entre les traits et colle-la {whereto}, pas ici. Puis Entrée.\n\n------------------------------------------------------------\n{line}\n------------------------------------------------------------\n\n3. Ferme ton navigateur au complet, puis ouvre {n}"
        )
    };
    let phone = |steps: &str| {
        let ip = at.ip.map_or_else(|| at.name.clone(), |i| i.to_string());
        format!(
            "Tout se fait sur le téléphone, relié à ton réseau. Rien à coller.\n\n1. Ouvre cette adresse dans le navigateur : https://{ip}/api/infraligator.crt\n   Il affiche un avertissement la première fois : continue quand même. Un fichier se télécharge.\n{steps}\n\nEmpreinte SHA-256 à comparer :\n  {}\n\nUn téléphone n'a pas de fichier hosts : ton DNS (OPNsense, Pi-hole, routeur) doit faire mener {} à {ip}.\nEnsuite, ouvre {n}",
            device(root)["sha256"].as_str().unwrap_or(""),
            at.name
        )
    };
    let title = KINDS.iter().find(|k| k.0 == on).map_or("", |k| k.1);
    let body = match on {
        "windows" => {
            paste("1. Sur ton PC : menu Démarrer, tape PowerShell, clic droit dessus, « Exécuter en tant qu'administrateur ».", "dans cette fenêtre PowerShell")
        }
        "mac" => paste("1. Sur ton Mac : ouvre l'application Terminal.", "dans ce Terminal (il demande ton mot de passe du Mac)"),
        "linux" => {
            paste("1. Sur ton ordinateur : ouvre un terminal, et installe d'abord le paquet libnss3-tools (Debian, Ubuntu).", "dans ce terminal, sans root")
                + "\n\nC'est pour Chrome. Pour Firefox, les étapes sont sur "
                + &n
                + "/device"
        }
        "ios" => phone(
            "2. Réglages › Profil téléchargé › Plus de détails : compare l'empreinte ci-dessous, et touche Installer seulement si c'est la même.\n3. Réglages › Général › Informations › Réglages des certificats : active Infraligator.",
        ),
        _ => phone(
            "2. Dans les Réglages, cherche « certificat CA », puis choisis le fichier infraligator.crt.\n3. Dans « Certificats de confiance », onglet « Utilisateur », ouvre Infraligator et compare l'empreinte ci-dessous. Différente : supprime-le.",
        ),
    };
    format!("\n=== {title} ===\n\n{body}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for n in ["infraligator.internal", "infra.home.arpa", "a-b.c.internal", "infra.example.com", "a.b.example.co.uk"] {
            assert!(valid(n), "{n}");
        }
        for n in [
            "internal",
            ".internal",
            "home.arpa",
            "example.com",
            "infra.local",
            "a.infra.local",
            "192.0.2.110",
            "https://infra.example.com",
            "infra.example.com/",
            "infra.example.com.",
            "x'y.example.com",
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
    fn devices_by_name() {
        for (said, want) in [
            ("1", Some("windows")),
            ("windows", Some("windows")),
            (" PC de Max ", Some("windows")),
            ("iPhone de Max", Some("ios")),
            ("PC Linux", Some("linux")),
            ("macbook", Some("mac")),
            ("0", None),
            ("6", None),
            ("", None),
            ("machin", None),
            ("iphone android", None),
            ("macaron", None),
        ] {
            assert_eq!(kind(said), want, "{said}");
        }
    }

    #[test]
    fn what_to_paste() {
        let at = place("INFRA_DASH_LISTEN=192.0.2.10:443\nINFRA_DASH_ORIGIN=https://infra.example.com\n").unwrap();
        for on in ["windows", "linux", "mac"] {
            let c = command(b"abc", &at, on).unwrap();
            assert!(c.is_ascii() && !c.contains('\n') && c.contains("192.0.2.10") && c.contains("infra.example.com"), "{on}");
            assert!(guide(b"abc", &at, on).contains(&c));
        }
        for on in ["ios", "android"] {
            assert!(command(b"abc", &at, on).is_none());
            assert!(guide(b"abc", &at, on).contains("https://192.0.2.10/api/infraligator.crt"));
        }
        // Écoute partout : aucune adresse à écrire dans le fichier hosts.
        let any = place("INFRA_DASH_ORIGIN=https://infra.internal\nINFRA_DASH_LISTEN=0.0.0.0:443").unwrap();
        assert!(!command(b"abc", &any, "linux").unwrap().contains("/etc/hosts"));
        for bad in ["", "INFRA_DASH_ORIGIN=https://192.0.2.10", "INFRA_DASH_ORIGIN=https://x';id;'.example.com"] {
            assert!(place(bad).is_none(), "{bad}");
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
        // Sous-domaine à soi : les autres sites du même domaine restent hors d'atteinte.
        let r = x509::issue_root(&k, "Infraligator infra.internal", "infra.example.com", now() - 60, now() + DAY).unwrap();
        std::fs::write(d.join("root.pem"), pem("CERTIFICATE", &r)).unwrap();
        assert!(check(&["infra.example.com"], &[], Usage::Server));
        for other in ["example.com", "www.example.com", "xinfra.example.com"] {
            assert!(!check(&[other], &[], Usage::Server), "{other}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }
}
