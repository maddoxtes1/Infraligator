// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! La liste signée des versions publiées. Une seule clé, gardée hors ligne par
//! l'auteur du projet : ni GitHub ni le dashboard ne peuvent en fabriquer une.
use crate::minisign;
use serde::Deserialize;
use std::collections::BTreeMap;

/// Clé publique minisign du projet, fixée à la compilation.
pub const KEY: Option<&str> = option_env!("INFRA_RELEASE_PUBKEY");
/// Adresse des versions publiées, fixée à la compilation (sans `/` à la fin).
pub const URL: Option<&str> = option_env!("INFRA_RELEASES_URL");
pub const LIST: &str = "versions.json";
/// Programme de l'agent, tout compris.
pub const MAX: usize = 128 << 20;

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub version: String,
    pub date: String,
    #[serde(default)]
    pub fr: Vec<String>,
    #[serde(default)]
    pub en: Vec<String>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub sha256: String,
    pub size: u64,
    /// Contenu du `.minisig` (programmes seulement).
    #[serde(default)]
    pub minisig: String,
}

/// Où en est cette liste. Écrit **dans** la liste signée : ni GitHub ni personne
/// d'autre ne peut faire passer une version en test pour une version vérifiée.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Test,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct List {
    pub v: u32,
    /// Absent : version vérifiée, pour tous.
    #[serde(default)]
    pub channel: Option<Channel>,
    /// Versions où une faille a été trouvée : plus proposées, et signalées à
    /// ceux qui les ont.
    #[serde(default)]
    pub withdrawn: Vec<String>,
    /// De la plus récente à la plus ancienne.
    pub releases: Vec<Release>,
    /// Fichiers de la version la plus récente.
    pub files: BTreeMap<String, File>,
}

pub fn version(s: &str) -> Option<[u64; 3]> {
    let mut i = s.split('.').map(|p| if p.starts_with('+') { None } else { p.parse().ok() });
    let v = [i.next()??, i.next()??, i.next()??];
    i.next().is_none().then_some(v)
}

pub fn newer(a: &str, b: &str) -> bool {
    version(a).zip(version(b)).is_some_and(|(a, b)| a > b)
}

/// Nom de fichier publié : jamais un chemin.
pub fn plain(n: &str) -> bool {
    (1..=80).contains(&n.len()) && !n.starts_with(['.', '-']) && n.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

impl List {
    pub fn testing(&self) -> bool {
        self.channel == Some(Channel::Test)
    }

    pub fn latest(&self) -> &str {
        self.releases.first().map_or("", |r| &r.version)
    }

    /// Signature, forme, et accord entre la signature et le contenu.
    pub fn open(key: Option<&str>, data: &[u8], sig: &str) -> Result<Self, &'static str> {
        let comment = minisign::verify(key.ok_or("no_release_key")?, data, sig).ok_or("bad_release_signature")?;
        let l: Self = serde_json::from_slice(data).map_err(|_| "bad_release_list")?;
        let ok = l.v == 1
            && !l.releases.is_empty()
            && l.releases.iter().all(|r| version(&r.version).is_some())
            && l.releases.windows(2).all(|w| newer(&w[0].version, &w[1].version))
            // Un seul build par numéro : les autres n'ont jamais été vérifiés.
            && !infra_proto::version::twice(l.releases.iter().map(|r| r.version.as_str()))
            && l.withdrawn.iter().all(|v| version(v).is_some())
            && l.files.iter().all(|(n, f)| plain(n) && f.size <= MAX as u64 && f.sha256.len() == 64 && f.sha256.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
            // Une vieille signature d'un autre fichier ne peut pas servir ici.
            && comment == format!("infraligator-versions {}", l.latest());
        if ok { Ok(l) } else { Err("bad_release_list") }
    }
}

/// Programme signé : renvoie sa version si c'est bien `name`, pour ce type de
/// processeur, et plus récent que `current`.
pub fn program(key: Option<&str>, name: &str, current: &str, data: &[u8], sig: &str) -> Result<String, &'static str> {
    let key = key.ok_or("ce programme a été compilé sans clé de publication : mise à jour désactivée")?;
    let c = minisign::verify(key, data, sig).ok_or("fichier non signé par la clé de publication du projet")?;
    let f: Vec<&str> = c.split(' ').collect();
    let [n, v, arch] = f.as_slice() else { return Err("commentaire de signature inattendu") };
    if *n != name {
        return Err("commentaire de signature inattendu");
    }
    if *arch != std::env::consts::ARCH {
        return Err("mauvaise architecture");
    }
    if newer(v, current) { Ok((*v).to_owned()) } else { Err("la version doit être plus récente que celle installée") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(newer("0.10.0", "0.9.9") && !newer("0.6.1", "0.6.1") && !newer("x", "0.1.0"));
        for bad in ["1.2", "1.2.3.4", "+1.2.3", "1.2.3-rc1", "", "1..2"] {
            assert!(version(bad).is_none(), "{bad}");
        }
        assert!(plain("infra-agent-x86_64") && plain("agent.sh"));
        for bad in ["", "..", "../x", "a/b", "-rf", ".x", "a b"] {
            assert!(!plain(bad), "{bad}");
        }
    }

    #[test]
    fn unsigned_is_refused() {
        let l = br#"{"v":1,"releases":[{"version":"9.9.9","date":"2026-01-01"}],"files":{}}"#;
        assert_eq!(List::open(None, l, "").unwrap_err(), "no_release_key");
        assert_eq!(List::open(Some("RWQ"), l, "").unwrap_err(), "bad_release_signature");
        assert!(program(None, "infra-agent", "0.0.1", b"", "").is_err());
        assert!(program(Some("RWQ"), "infra-agent", "0.0.1", b"", "").is_err());
    }
}
