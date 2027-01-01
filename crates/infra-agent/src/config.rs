// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
use infra_common::http::BoxError;
use infra_common::util::{guarded, write_atomic};
use infra_proto::signers::Signers;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Debian,
    /// systemd sans apt : Fedora, Rocky, Arch, openSUSE…
    Linux,
    Unraid,
    Other,
    /// Un hôte Proxmox : lecture seule pour toujours, sans partie root. Il porte
    /// toutes les VM, donc rien ne peut y être demandé d'ici.
    Proxmox,
}

impl Mode {
    /// Un Linux ordinaire : deux services séparés, tenus par systemd.
    pub fn two_parts(self) -> bool {
        matches!(self, Self::Debian | Self::Linux)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub agent_id: String,
    pub mode: Mode,
    pub listen: SocketAddr,
    /// IP du dashboard : seule source acceptée.
    pub allowed_ips: Vec<IpAddr>,
    #[serde(default = "d_state")]
    pub state_dir: PathBuf,
    #[serde(default = "d_root_state")]
    pub root_dir: PathBuf,
    #[serde(default = "d_log")]
    pub log_dir: PathBuf,
    #[serde(default = "d_run")]
    pub run_dir: PathBuf,
    #[serde(default = "d_sock")]
    pub docker_socket: PathBuf,
    #[serde(default = "d_emhttp")]
    pub emhttp_dir: PathBuf,
    #[serde(default = "d_boot")]
    pub boot_config_dir: PathBuf,
    #[serde(default = "d_mdcmd")]
    pub mdcmd: PathBuf,
    /// La commande de la page Docker d'Unraid.
    #[serde(default = "d_dockerman")]
    pub dockerman: PathBuf,
    /// Interrupteur local : faux = lecture seule, quoi que dise le dashboard.
    pub actions_enabled: bool,
    /// Terminal d'Unraid : permis par sa page, jamais à distance.
    #[serde(default)]
    pub terminal: bool,
    #[serde(flatten)]
    pub tunable: Tunable,
}

/// Ce que `agent.config` peut changer à distance, et rien d'autre.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Tunable {
    pub stack_roots: Vec<PathBuf>,
    /// Montages à surveiller.
    pub mounts: Vec<PathBuf>,
    /// Images construites localement, sans registre (`nom:*`).
    pub local_images: Vec<String>,
    pub prune_keep: u32,
    /// Dossiers de l'hôte qu'un template peut monter, en plus du sien.
    pub bind_roots: Vec<PathBuf>,
    pub templates_enabled: bool,
    pub ssh_user: Option<String>,
    pub smart_interval_s: u64,
    /// Attributs SMART relevés (numéros).
    pub smart_ids: Vec<u8>,
    /// Taille du journal d'audit à partir de laquelle une alerte est donnée.
    /// Rien n'est jamais effacé plus tôt pour autant.
    pub audit_max_mb: u64,
    /// Connexions qui doivent passer, ou être bloquées par le pare-feu.
    pub reach: Vec<Reach>,
}

/// Une adresse IP et non un nom : une panne de DNS ferait croire à un blocage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reach {
    pub to: SocketAddr,
    pub open: bool,
    #[serde(default)]
    pub name: String,
}

impl Default for Tunable {
    fn default() -> Self {
        Self {
            stack_roots: vec!["/opt".into()],
            mounts: vec![],
            local_images: vec![],
            prune_keep: 3,
            bind_roots: vec![],
            templates_enabled: true,
            ssh_user: None,
            smart_interval_s: 3600,
            smart_ids: vec![5, 187, 197, 198, 199],
            audit_max_mb: 200,
            reach: vec![],
        }
    }
}

const TUNABLE_KEYS: &[&str] = &[
    "stack_roots",
    "mounts",
    "local_images",
    "prune_keep",
    "bind_roots",
    "templates_enabled",
    "ssh_user",
    "smart_interval_s",
    "smart_ids",
    "audit_max_mb",
    "reach",
];

fn d_state() -> PathBuf {
    "/var/lib/infra-agent".into()
}
fn d_root_state() -> PathBuf {
    "/var/lib/infra-agent-root".into()
}
fn d_log() -> PathBuf {
    "/var/log/infra-agent".into()
}
fn d_run() -> PathBuf {
    "/run/infra-agent".into()
}
fn d_sock() -> PathBuf {
    "/var/run/docker.sock".into()
}
fn d_emhttp() -> PathBuf {
    "/var/local/emhttp".into()
}
fn d_mdcmd() -> PathBuf {
    "/usr/local/sbin/mdcmd".into()
}
fn d_dockerman() -> PathBuf {
    "/usr/local/emhttp/plugins/dynamix.docker.manager/scripts/update_container".into()
}
fn d_boot() -> PathBuf {
    "/boot/config".into()
}

/// Chemin absolu, sans `..` ni caractère de contrôle.
pub fn clean_path(p: &Path) -> bool {
    use std::path::Component::{Normal, RootDir};
    p.is_absolute() && p.components().all(|c| matches!(c, RootDir | Normal(_))) && p.to_str().is_some_and(|s| s.len() < 512 && !s.chars().any(char::is_control))
}

impl Tunable {
    fn check(&self) -> Result<(), BoxError> {
        if self.stack_roots.len() > 16 || self.mounts.len() > 64 || self.bind_roots.len() > 64 || self.local_images.len() > 64 {
            return Err("trop d'éléments".into());
        }
        if !self.stack_roots.iter().chain(&self.mounts).chain(&self.bind_roots).all(|p| clean_path(p)) {
            return Err("chemin invalide".into());
        }
        if self.stack_roots.iter().chain(&self.bind_roots).any(|p| p == Path::new("/")) {
            return Err("la racine / est interdite".into());
        }
        if !self.local_images.iter().all(|i| !i.is_empty() && i.len() < 200 && !i.chars().any(char::is_whitespace)) {
            return Err("motif d'image invalide".into());
        }
        if self.ssh_user.as_deref().is_some_and(|u| !infra_proto::action::valid_name(u)) {
            return Err("utilisateur SSH invalide".into());
        }
        if !(300..=7 * 86400).contains(&self.smart_interval_s)
            || !(1..=100).contains(&self.prune_keep)
            || !(10..=10_240).contains(&self.audit_max_mb)
            || self.smart_ids.len() > 32
        {
            return Err("valeur hors limites".into());
        }
        if self.reach.len() > 50
            || !self.reach.iter().all(|r| {
                let ip = r.to.ip();
                r.to.port() > 0 && !ip.is_unspecified() && !ip.is_multicast() && r.name.len() <= 200 && !r.name.chars().any(char::is_control)
            })
        {
            return Err("connexion à vérifier invalide, ou plus de 50".into());
        }
        Ok(())
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, BoxError> {
        let mut c: Self = serde_json::from_slice(&std::fs::read(path).map_err(|e| format!("{} : {e}", path.display()))?)?;
        // Même si quelqu'un a changé le fichier.
        c.actions_enabled &= c.mode != Mode::Proxmox;
        c.check()?;
        Ok(c)
    }

    pub fn check(&self) -> Result<(), BoxError> {
        if !infra_proto::action::valid_agent_id(&self.agent_id) {
            return Err("agent_id invalide".into());
        }
        if self.listen.ip().is_unspecified() {
            return Err("l'agent doit écouter sur une IP précise, jamais 0.0.0.0".into());
        }
        if self.allowed_ips.is_empty() {
            return Err("allowed_ips vide".into());
        }
        self.tunable.check()
    }

    /// Applique `agent.config` : clés connues seulement.
    pub fn patched(&self, params: &Value) -> Result<Self, BoxError> {
        let patch = params.as_object().ok_or("objet attendu")?;
        let mut v = serde_json::to_value(self)?;
        for (k, x) in patch {
            if !TUNABLE_KEYS.contains(&k.as_str()) {
                return Err(format!("réglage non modifiable à distance : {k}").into());
            }
            v[k] = x.clone();
        }
        let c: Self = serde_json::from_value(v)?;
        c.check()?;
        Ok(c)
    }

    pub fn save(&self, path: &Path) -> Result<(), BoxError> {
        Ok(write_atomic(path, &serde_json::to_vec_pretty(self)?, 0o644)?)
    }

    pub fn is_local_image(&self, image: &str) -> bool {
        self.tunable.local_images.iter().any(|p| match p.strip_suffix('*') {
            Some(pre) => image.starts_with(pre),
            None => image == p,
        })
    }
}

pub fn load_signers(etc: &Path) -> Result<Signers, BoxError> {
    // Qui peut écrire ici décide qui commande la machine.
    guarded(etc)?;
    guarded(&etc.join("signers.json"))?;
    Ok(serde_json::from_slice(&std::fs::read(etc.join("signers.json"))?)?)
}

/// Seul moyen sans `unsafe` de connaître l'utilisateur effectif.
pub fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("Uid:").map(|l| l.split_whitespace().nth(1) == Some("0"))))
        .unwrap_or(false)
}

#[cfg(test)]
pub fn sample() -> Config {
    serde_json::from_value(
        serde_json::json!({"agent_id": "demo", "mode": "debian", "listen": "127.0.0.1:8130", "allowed_ips": ["127.0.0.1"], "actions_enabled": true}),
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signers_need_a_guarded_folder() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("infra-etc-{}", infra_common::util::nonce()));
        infra_common::util::mkdir_guarded(&d).unwrap();
        let set = |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        write_atomic(&d.join("signers.json"), br#"{"rp_id":"a.example","origin":"https://a.example","signers":[]}"#, 0o644).unwrap();
        assert!(load_signers(&d).is_ok());
        set(&d, 0o777);
        assert!(load_signers(&d).is_err());
        infra_common::util::mkdir_guarded(&d).unwrap();
        set(&d.join("signers.json"), 0o664);
        assert!(load_signers(&d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
    use serde_json::json;

    #[test]
    fn patch_is_closed() {
        let c = sample();
        assert_eq!(c.patched(&json!({"mounts": ["/mnt/a"]})).unwrap().tunable.mounts, [PathBuf::from("/mnt/a")]);
        for bad in [
            json!({"actions_enabled": true}),
            json!({"allowed_ips": ["0.0.0.0"]}),
            json!({"listen": "1.2.3.4:1"}),
            json!({"mounts": ["../x"]}),
            json!({"mounts": ["/a/../etc"]}),
            json!({"bind_roots": ["/"]}),
            json!({"ssh_user": "-x"}),
            json!({"state_dir": "/tmp"}),
            json!({"mdcmd": "/tmp/x"}),
            json!({"audit_max_mb": 0}),
            json!({"smart_ids": [300]}),
            json!({"reach": [{"to": "nas.example.com:22", "open": false}]}),
            json!({"reach": [{"to": "192.0.2.1:0", "open": false}]}),
            json!({"reach": [{"to": "192.0.2.1:22", "open": false, "name": "a\nb"}]}),
            json!({"reach": [{"to": "192.0.2.1:22", "open": false, "send": "x"}]}),
            json!([]),
        ] {
            assert!(c.patched(&bad).is_err(), "{bad}");
        }
        let r = c.patched(&json!({"reach": [{"to": "192.0.2.1:22", "open": false}, {"to": "[2001:db8::1]:53", "open": true, "name": "DNS"}]})).unwrap();
        assert_eq!(r.tunable.reach.len(), 2);
        let mut z = c.clone();
        z.listen = "0.0.0.0:8130".parse().unwrap();
        assert!(z.check().is_err());
    }
}
