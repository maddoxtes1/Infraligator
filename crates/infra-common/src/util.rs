// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Map, Value};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Écoute sur une adresse. Au démarrage d'une machine, l'adresse peut arriver
/// après le service : on l'attend un peu au lieu de planter.
pub async fn listen(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let mut tries = 0;
    loop {
        match tokio::net::TcpListener::bind(addr).await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable && tries < 60 => {
                if tries == 0 {
                    crate::warn!("adresse pas encore disponible, j'attends", "listen": addr.to_string());
                }
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            r => return r,
        }
    }
}

/// Octets aléatoires du système. Sans aléa, rien n'est sûr : on s'arrête.
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    SystemRandom::new().fill(&mut b).expect("générateur aléatoire du système indisponible");
    b
}

pub fn nonce() -> String {
    infra_proto::b64(&random::<16>())
}

pub fn token() -> String {
    infra_proto::b64(&random::<32>())
}

/// Comparaison en temps constant (via un HMAC à clé aléatoire).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &random::<32>());
    ring::hmac::verify(&k, b, ring::hmac::sign(&k, a).as_ref()).is_ok()
}

/// Écriture atomique : jamais de fichier à moitié écrit, et les droits sont
/// posés dès la création.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    write_atomic_as(path, data, mode, None)
}

/// La même, pour un propriétaire donné.
pub fn write_atomic_as(path: &Path, data: &[u8], mode: u32, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    let tmp = path.with_file_name(format!(".{}.{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("f"), nonce()));
    let r = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        if let Some((u, g)) = owner {
            std::os::unix::fs::fchown(&f, Some(u), Some(g))?;
        }
        // Corrige l'umask. Un échec (FAT32 d'Unraid) est sans risque : les droits
        // de création sont toujours inférieurs ou égaux à `mode`.
        let _ = f.set_permissions(std::fs::Permissions::from_mode(mode));
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

pub fn mkdir(path: &Path, mode: u32) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Dossier de réglages : écrit par son propriétaire seulement, quel que soit
/// l'umask du shell. FAT32 (clé USB d'Unraid) refuse chmod : on vérifie donc
/// le résultat au lieu de l'appel.
pub fn mkdir_guarded(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
    guarded(path)
}

/// Refuse un fichier ou un dossier que d'autres comptes peuvent modifier.
pub fn guarded(path: &Path) -> std::io::Result<()> {
    if std::fs::metadata(path)?.permissions().mode() & 0o022 != 0 {
        return Err(std::io::Error::other(format!("{} est modifiable par d'autres comptes : chmod go-w {0}", path.display())));
    }
    Ok(())
}

/// Une ligne JSON par évènement sur stdout (journald ou Docker la garde).
pub fn log(level: &str, msg: &str, fields: Value) {
    let mut m = match fields {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    m.insert("ts".into(), now().into());
    m.insert("level".into(), level.into());
    m.insert("msg".into(), msg.into());
    let _ = writeln!(std::io::stdout().lock(), "{}", Value::Object(m));
}

#[macro_export]
macro_rules! info {
    ($m:expr $(, $k:literal : $v:expr)* $(,)?) => { $crate::util::log("info", $m, serde_json::json!({$($k: $v),*})) };
}
#[macro_export]
macro_rules! warn {
    ($m:expr $(, $k:literal : $v:expr)* $(,)?) => { $crate::util::log("warn", $m, serde_json::json!({$($k: $v),*})) };
}

/// (année, mois, jour) à partir d'un temps Unix, en UTC.
pub fn civil(ts: i64) -> (i64, u32, u32) {
    let z = ts.div_euclid(86400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, u32::try_from(m).unwrap_or(1), u32::try_from(d).unwrap_or(1))
}

pub fn from_civil(y: i64, m: u32, d: u32, secs: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86400 + secs
}

/// `20261227-031500`, pour les noms de fichiers.
pub fn stamp(ts: i64) -> String {
    let (y, m, d) = civil(ts);
    let s = ts.rem_euclid(86400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(951_782_400), (2000, 2, 29));
        assert_eq!(stamp(1_766_270_000), "20251220-223320");
        for t in (0..4_000_000_000i64).step_by(86_400 * 97) {
            let (y, m, d) = civil(t);
            assert_eq!(from_civil(y, m, d, t.rem_euclid(86400)), t);
        }
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
