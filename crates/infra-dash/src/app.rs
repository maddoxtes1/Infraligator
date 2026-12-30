// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! État partagé du dashboard.
use crate::db::Db;
use crate::pki::Pki;
use crate::secrets::Secrets;
use infra_common::audit::Audit;
use infra_common::http::BoxError;
use infra_common::util::now;
use infra_proto::signers::Signers;
use infra_proto::state::{Move, Moves, PATIENCE, mark};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::broadcast;

pub struct Settings {
    pub listen: SocketAddr,
    pub data: PathBuf,
    pub ui: PathBuf,
    /// Seuls ces proxys peuvent se connecter ; vide = accès direct.
    pub proxies: Vec<IpAddr>,
    pub tls: Option<(PathBuf, PathBuf)>,
    /// Ouvert au réseau sans proxy ni certificat : le dashboard fait le sien.
    pub own_cert: bool,
    /// Autorité à ajouter sur les appareils, quand le site a un nom interne.
    pub root_cert: Option<Vec<u8>>,
    pub master_key: Option<PathBuf>,
    pub backup_dir: Option<PathBuf>,
    /// Partage monté qui reçoit une deuxième copie des sauvegardes.
    pub backup_copy: Option<PathBuf>,
    /// Adresse attendue avant l'installation. Ensuite, celle de la base fait foi.
    pub origin: Option<String>,
    /// D'où viennent les nouvelles versions : adresse https ou dossier. Vide :
    /// l'adresse du projet, si elle a été donnée à la compilation.
    pub releases: Option<String>,
    /// Une copie locale du catalogue Apps d'Unraid, ou une autre adresse.
    pub apps: Option<String>,
}

impl Settings {
    pub fn from_env() -> Result<Self, BoxError> {
        let get = |k: &str| std::env::var(format!("INFRA_DASH_{k}")).ok().filter(|v| !v.is_empty());
        let data: PathBuf = get("DATA").unwrap_or_else(|| "/data".into()).into();
        let mut s = Self {
            listen: get("LISTEN").unwrap_or_else(|| "127.0.0.1:8140".into()).parse().map_err(|_| "INFRA_DASH_LISTEN : IP:port attendu")?,
            ui: get("UI").unwrap_or_else(|| "/usr/share/infra-dash/ui".into()).into(),
            proxies: get("TRUSTED_PROXIES")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::parse)
                .collect::<Result<_, _>>()
                .map_err(|_| "INFRA_DASH_TRUSTED_PROXIES : liste d'IP attendue")?,
            own_cert: false,
            tls: get("TLS_CERT").zip(get("TLS_KEY")).map(|(c, k)| (c.into(), k.into())),
            root_cert: get("ROOT_CERT").map(|p| crate::site::root(p.as_ref())).transpose().map_err(|_| "INFRA_DASH_ROOT_CERT : certificat illisible")?,
            master_key: get("MASTER_KEY_FILE").map(Into::into),
            backup_dir: get("BACKUP_DIR").map(Into::into),
            backup_copy: get("BACKUP_COPY").map(Into::into),
            origin: match get("ORIGIN") {
                Some(o) => crate::auth::rp_from_origin(&o)
                    .or_else(|_| crate::auth::code::code_origin(&o))
                    .map(|_| Some(o))
                    .map_err(|_| "INFRA_DASH_ORIGIN : https://192.0.2.10 ou https://nom.example.com attendu, sans rien après")?,
                None => None,
            },
            releases: match get("RELEASES") {
                Some(r) if r.starts_with('/') || r.starts_with("https://") => Some(r),
                Some(_) => return Err("INFRA_DASH_RELEASES : adresse https:// ou dossier attendu".into()),
                None => None,
            },
            apps: match get("APPS") {
                Some(r) if r.starts_with('/') || r.starts_with("https://") => Some(r),
                Some(_) => return Err("INFRA_DASH_APPS : adresse https:// ou fichier attendu".into()),
                None => None,
            },
            data,
        };
        s.own_cert = s.tls.is_none() && s.proxies.is_empty() && !s.listen.ip().is_loopback();
        Ok(s)
    }
}

/// Dernier état connu d'une source (agent, instance, sonde).
#[derive(Clone, Default)]
pub struct Source {
    pub ok: bool,
    pub error: Option<String>,
    pub last_ok: i64,
    /// Début de la panne actuelle.
    pub down_since: Option<i64>,
    pub data: Map<String, Value>,
}

impl Source {
    pub fn json(&self) -> Value {
        json!({"ok": self.ok, "error": self.error, "last_ok": self.last_ok, "down_since": self.down_since, "data": self.data})
    }
}

pub struct App {
    pub cfg: Settings,
    pub db: Db,
    pub secrets: Secrets,
    pub pki: Pki,
    pub audit: Audit,
    pub live: RwLock<HashMap<String, Source>>,
    pub events: broadcast::Sender<&'static str>,
    pub auth: crate::auth::Auth,
    pub started: i64,
    pub enroll: crate::agents::Enrollments,
    pub acc: Mutex<HashMap<String, (f64, u32)>>,
    pub nonces: Mutex<HashMap<String, i64>>,
    pub watch: Mutex<crate::alerts::Memory>,
    /// Ce qui est en train de démarrer, de s'arrêter ou de redémarrer.
    pub moves: Mutex<Moves>,
    #[cfg(feature = "ssh-terminal")]
    pub terminals: crate::terminal::Terminals,
}

pub type Shared = Arc<App>;

impl App {
    pub fn source(&self, key: &str) -> Source {
        self.live.read().unwrap_or_else(|e| e.into_inner()).get(key).cloned().unwrap_or_default()
    }

    /// Enregistre le résultat d'une collecte. En cas d'échec, les anciennes
    /// données restent visibles (avec leur âge).
    pub fn update(&self, key: &str, r: Result<Map<String, Value>, BoxError>) {
        let mut l = self.live.write().unwrap_or_else(|e| e.into_inner());
        let s = l.entry(key.into()).or_default();
        match r {
            Ok(d) => {
                *s = Source { ok: true, error: None, last_ok: now(), down_since: None, data: d };
            }
            Err(e) => {
                s.ok = false;
                s.error = Some(e.to_string());
                s.down_since.get_or_insert(now());
            }
        }
        drop(l);
        let _ = self.events.send("state");
    }

    /// Machines et serveurs reliés, avec leur dernier relevé et **un seul** état
    /// par machine : les pages et les alertes lisent le même.
    pub fn board(&self) -> rusqlite::Result<(Value, Value)> {
        let mut machines = self.db.all(
            "SELECT id,name,mode,address,port,state,host_instance,vmid,group_id,ssh_port,cert_not_after,thresholds,info,created FROM machines ORDER BY name",
            [],
        )?;
        let rules = self.db.setting("rules").unwrap_or_default();
        // Les pages montrent le seuil qui compte vraiment, même hérité.
        let limits = |own: &mut Value, kinds: &[&str], rules: &Value| {
            for k in kinds {
                let x = infra_proto::state::limit(own, k, "", rules);
                own[*k] = json!(x);
            }
        };
        for m in &mut machines {
            m["live"] = self.source(&format!("agent:{}", m["id"].as_str().unwrap_or(""))).json();
            for k in ["thresholds", "info"] {
                m[k] = serde_json::from_str(m[k].as_str().unwrap_or("{}")).unwrap_or_default();
            }
            limits(&mut m["thresholds"], &["*disk", "*temp"], &rules);
        }
        let mut inst = self.db.all("SELECT id,type,name,config,group_id,active,created FROM integration_instances ORDER BY name", [])?;
        for i in &mut inst {
            i["live"] = self.source(&format!("{}:{}", i["type"].as_str().unwrap_or(""), i["id"])).json();
            i["config"] = serde_json::from_str(i["config"].as_str().unwrap_or("{}")).unwrap_or_default();
            if i["type"] == "proxmox" {
                limits(&mut i["config"]["limits"], &["*storage"], &rules);
            }
        }
        let (mut machines, mut inst) = (json!(machines), json!(inst));
        let known = self.db.setting("vm_known").unwrap_or_default();
        mark(&mut machines, &mut inst, &self.moves.lock().unwrap_or_else(|e| e.into_inner()), &known, now());
        Ok((machines, inst))
    }

    /// Une demande vient de partir : tous les écrans doivent le montrer.
    pub fn moving(&self, keys: impl IntoIterator<Item = String>, op: &'static str, job: &str) {
        let mut l = self.moves.lock().unwrap_or_else(|e| e.into_inner());
        l.retain(|_, m| now() - m.at < PATIENCE);
        l.extend(keys.into_iter().map(|k| (k, Move { op, at: now(), job: job.into() })));
        drop(l);
        let _ = self.events.send("state");
    }

    pub fn settled(&self, f: impl Fn(&str, &Move) -> bool) {
        self.moves.lock().unwrap_or_else(|e| e.into_inner()).retain(|k, m| !f(k, m));
        let _ = self.events.send("state");
    }

    pub fn forget(&self, key: &str) {
        self.live.write().unwrap_or_else(|e| e.into_inner()).remove(key);
    }

    pub fn metric(&self, series: String, v: f64) {
        if v.is_finite() {
            let mut a = self.acc.lock().unwrap_or_else(|e| e.into_inner());
            let e = a.entry(series).or_default();
            *e = (e.0 + v, e.1 + 1);
        }
    }

    pub fn lang(&self) -> String {
        self.db.setting_str("lang").unwrap_or_else(|| "fr".into())
    }

    pub fn tr(&self, fr: impl Into<String>, en: impl Into<String>) -> String {
        if self.lang() == "en" { en.into() } else { fr.into() }
    }

    pub fn signers(&self) -> Result<Signers, BoxError> {
        Ok(serde_json::from_value(self.db.setting("signers").ok_or("signers absent")?)?)
    }

    pub fn log(&self, action: &str, target: &str, actor: &str, result: &str, extra: Value) -> std::io::Result<()> {
        let mut e = json!({"action": action, "target": target, "actor": actor, "result": result});
        if let (Some(m), Value::Object(x)) = (e.as_object_mut(), extra) {
            m.extend(x);
        }
        self.audit.append(e)
    }
}
