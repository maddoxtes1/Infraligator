// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! SQLite en mode WAL. Requêtes toujours paramétrées, migrations numérotées
//! précédées d'une copie de la base.
use infra_common::http::BoxError;
use infra_common::util::{now, stamp};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Params};
use serde_json::{Map, Value};
use std::path::Path;
use std::sync::Mutex;

const MIGRATIONS: &[&str] = &["
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, password TEXT NOT NULL, created INTEGER NOT NULL) STRICT;
CREATE TABLE passkeys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, credential TEXT NOT NULL UNIQUE, cose TEXT NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL) STRICT;
CREATE TABLE sessions(id INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, csrf TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, ip TEXT NOT NULL, agent TEXT NOT NULL, created INTEGER NOT NULL, seen INTEGER NOT NULL) STRICT;
CREATE TABLE devices(hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL) STRICT;
CREATE TABLE groups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, type TEXT NOT NULL) STRICT;
CREATE TABLE integration_instances(id INTEGER PRIMARY KEY, type TEXT NOT NULL CHECK(type IN ('proxmox','opnsense')), name TEXT NOT NULL UNIQUE, config TEXT NOT NULL, secret_ref TEXT NOT NULL, group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL, active INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL) STRICT;
CREATE TABLE machines(id TEXT PRIMARY KEY, name TEXT NOT NULL, mode TEXT NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL, state TEXT NOT NULL, host_instance INTEGER REFERENCES integration_instances(id) ON DELETE SET NULL, vmid INTEGER, group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
  ssh_port INTEGER NOT NULL DEFAULT 22, ssh_host_key TEXT, cert_not_after INTEGER, audit_seq INTEGER NOT NULL DEFAULT 0, audit_hash TEXT NOT NULL DEFAULT '', thresholds TEXT NOT NULL DEFAULT '{}', info TEXT NOT NULL DEFAULT '{}', created INTEGER NOT NULL) STRICT;
CREATE TABLE probes(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, url TEXT NOT NULL, status INTEGER NOT NULL, fingerprint TEXT, active INTEGER NOT NULL DEFAULT 1) STRICT;
CREATE TABLE channels(id INTEGER PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL UNIQUE, config TEXT NOT NULL, secret_ref TEXT, min_severity INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1, last_error TEXT, created INTEGER NOT NULL) STRICT;
CREATE TABLE push_subs(id INTEGER PRIMARY KEY, endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL) STRICT;
CREATE TABLE alerts(id INTEGER PRIMARY KEY, key TEXT NOT NULL, source TEXT NOT NULL, severity INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, link TEXT NOT NULL, event INTEGER NOT NULL, opened INTEGER NOT NULL, sent INTEGER, resolved INTEGER, acked INTEGER) STRICT;
CREATE INDEX alerts_open ON alerts(resolved, key);
CREATE INDEX alerts_time ON alerts(opened);
CREATE TABLE outbox(id INTEGER PRIMARY KEY, channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE, message TEXT NOT NULL, tries INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL) STRICT;
CREATE TABLE images(image TEXT PRIMARY KEY, result TEXT NOT NULL, checked INTEGER NOT NULL) STRICT;
CREATE TABLE templates(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, yaml TEXT NOT NULL, updated INTEGER NOT NULL) STRICT;
CREATE TABLE metrics(series TEXT NOT NULL, res INTEGER NOT NULL, ts INTEGER NOT NULL, value REAL NOT NULL, PRIMARY KEY(series, res, ts)) STRICT, WITHOUT ROWID;
", "
ALTER TABLE groups ADD COLUMN color INTEGER NOT NULL DEFAULT 0;
CREATE TABLE icons(sha TEXT PRIMARY KEY, png TEXT NOT NULL, created INTEGER NOT NULL) STRICT;
", "
CREATE TABLE key_uses(id INTEGER PRIMARY KEY, key TEXT NOT NULL, at INTEGER NOT NULL, ip TEXT NOT NULL, device TEXT NOT NULL, machine TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, result TEXT NOT NULL) STRICT;
CREATE INDEX key_uses_key ON key_uses(key, id);
", "
CREATE TABLE new_instances(id INTEGER PRIMARY KEY, type TEXT NOT NULL CHECK(type IN ('proxmox','opnsense','truenas')), name TEXT NOT NULL UNIQUE, config TEXT NOT NULL, secret_ref TEXT NOT NULL, group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL, active INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL) STRICT;
INSERT INTO new_instances(id,type,name,config,secret_ref,group_id,active,created) SELECT id,type,name,config,secret_ref,group_id,active,created FROM integration_instances;
DROP TABLE integration_instances;
ALTER TABLE new_instances RENAME TO integration_instances;
"];

pub struct Db(Mutex<Connection>);

/// Courbes de détail, gardées 30 jours : chaque cœur, réseau et disque de chaque docker.
pub const DETAIL: &str =
    "series GLOB 'agent:*:core:*' OR series GLOB 'agent:*:box:*:net*' OR series GLOB 'agent:*:box:*:read' OR series GLOB 'agent:*:box:*:write'";

/// La même règle, pour choisir où lire une courbe.
pub fn detail(series: &str) -> bool {
    let p: Vec<&str> = series.split(':').collect();
    matches!(p[..], ["agent", _, "core", _] | ["agent", _, "box", _, "netin" | "netout" | "read" | "write"])
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, BoxError> {
        let c = Connection::open(path)?;
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.pragma_update(None, "synchronous", "NORMAL")?;
        // Refaire une table viderait ce qui pointe vers elle : remis juste après.
        c.pragma_update(None, "foreign_keys", "OFF")?;
        c.pragma_update(None, "secure_delete", "ON")?;
        let v: usize = c.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?.try_into()?;
        if v > MIGRATIONS.len() {
            return Err("base créée par une version plus récente du dashboard".into());
        }
        if v > 0 && v < MIGRATIONS.len() {
            let copy = path.with_file_name(format!("db-avant-migration-{v}-{}.sqlite", stamp(now())));
            c.execute("VACUUM INTO ?1", [copy.to_str().ok_or("chemin")?])?;
        }
        for (i, m) in MIGRATIONS.iter().enumerate().skip(v) {
            c.execute_batch(&format!("BEGIN; {m} PRAGMA user_version = {}; COMMIT;", i + 1))?;
        }
        c.pragma_update(None, "foreign_keys", "ON")?;
        Ok(Self(Mutex::new(c)))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lignes sous forme d'objets JSON (nom de colonne → valeur).
    pub fn all(&self, sql: &str, p: impl Params) -> rusqlite::Result<Vec<Value>> {
        let c = self.lock();
        let mut st = c.prepare_cached(sql)?;
        let cols: Vec<String> = st.column_names().map(str::to_owned).collect();
        let rows = st.query_map(p, |r| {
            let mut m = Map::new();
            for (i, n) in cols.iter().enumerate() {
                let v = match r.get_ref(i)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(i) => i.into(),
                    ValueRef::Real(f) => f.into(),
                    ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
                    ValueRef::Blob(_) => Value::Null,
                };
                m.insert(n.clone(), v);
            }
            Ok(Value::Object(m))
        })?;
        rows.collect()
    }

    pub fn one(&self, sql: &str, p: impl Params) -> rusqlite::Result<Option<Value>> {
        Ok(self.all(sql, p)?.into_iter().next())
    }

    /// Exécute et renvoie le nombre de lignes touchées.
    pub fn run(&self, sql: &str, p: impl Params) -> rusqlite::Result<usize> {
        self.lock().prepare_cached(sql)?.execute(p)
    }

    pub fn insert(&self, sql: &str, p: impl Params) -> rusqlite::Result<i64> {
        let c = self.lock();
        c.prepare_cached(sql)?.execute(p)?;
        Ok(c.last_insert_rowid())
    }

    pub fn setting(&self, key: &str) -> Option<Value> {
        let s: Option<String> = self.lock().query_row("SELECT value FROM settings WHERE key=?1", [key], |r| r.get(0)).optional().ok()?;
        serde_json::from_str(&s?).ok()
    }

    pub fn setting_str(&self, key: &str) -> Option<String> {
        self.setting(key)?.as_str().map(str::to_owned)
    }

    pub fn set(&self, key: &str, v: &Value) -> rusqlite::Result<()> {
        self.run("INSERT INTO settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, v.to_string())).map(|_| ())
    }

    /// Plusieurs écritures dans une seule transaction.
    pub fn tx<T>(&self, f: impl FnOnce(&rusqlite::Transaction) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        let mut c = self.lock();
        let t = c.transaction()?;
        let r = f(&t)?;
        t.commit()?;
        Ok(r)
    }

    pub fn snapshot(&self, to: &Path) -> Result<(), BoxError> {
        self.lock().execute("VACUUM INTO ?1", [to.to_str().ok_or("chemin")?])?;
        Ok(())
    }
}

#[cfg(test)]
pub fn temp() -> Db {
    Db::open(Path::new(":memory:")).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_rule_is_the_same_in_sql() {
        let d = temp();
        let l = ["agent:m:cpu", "agent:m:core:0", "agent:m:box:plex:cpu", "agent:m:box:plex:mem", "agent:m:box:plex:netin", "agent:m:box:plex:netout"];
        for s in l.into_iter().chain(["agent:m:box:plex:read", "agent:m:box:plex:write", "agent:m:netin", "agent:m:disk:/core:/x", "proxmox:1:pve:netin"]) {
            let sql = d.one(&format!("SELECT ({DETAIL}) AS x FROM (SELECT ?1 AS series)"), [s]).unwrap().unwrap()["x"] == 1;
            assert_eq!(sql, detail(s), "{s}");
        }
        assert!(detail("agent:m:core:0") && !detail("agent:m:box:plex:cpu"));
    }

    #[test]
    fn settings_and_json_rows() {
        let d = temp();
        d.set("a", &serde_json::json!({"x": 1})).unwrap();
        d.set("a", &serde_json::json!({"x": 2})).unwrap();
        assert_eq!(d.setting("a").unwrap()["x"], 2);
        assert_eq!(d.one("SELECT key FROM settings WHERE key=?1", ["a' OR 1=1"]).unwrap(), None);
    }

    #[test]
    fn a_rebuilt_table_keeps_its_links() {
        let d = std::env::temp_dir().join(format!("infra-db-{}", infra_common::util::token()));
        std::fs::create_dir(&d).unwrap();
        let p = d.join("db.sqlite");
        let before = MIGRATIONS.len() - 1;
        let c = Connection::open(&p).unwrap();
        for m in &MIGRATIONS[..before] {
            c.execute_batch(m).unwrap();
        }
        c.execute_batch(&format!(
            "INSERT INTO groups(id,name,type) VALUES(4,'g','custom');
             INSERT INTO integration_instances VALUES(7,'proxmox','pve','{{}}','inst-a',4,1,5);
             INSERT INTO machines(id,name,mode,address,port,state,host_instance,vmid,created) VALUES('m','M','debian','192.0.2.1',8130,'active',7,101,5);
             PRAGMA user_version = {before};"
        ))
        .unwrap();
        drop(c);
        let db = Db::open(&p).unwrap();
        assert_eq!(db.one("SELECT host_instance AS h FROM machines", []).unwrap().unwrap()["h"], 7);
        let i = db.one("SELECT * FROM integration_instances", []).unwrap().unwrap();
        assert_eq!((&i["name"], &i["secret_ref"], &i["group_id"]), (&"pve".into(), &"inst-a".into(), &4.into()));
        assert!(db.all("PRAGMA foreign_key_check", []).unwrap().is_empty());
        db.run("INSERT INTO integration_instances(type,name,config,secret_ref,created) VALUES('truenas','nas','{}','x',1)", []).unwrap();
        assert!(db.run("INSERT INTO integration_instances(type,name,config,secret_ref,created) VALUES('autre','b','{}','x',1)", []).is_err());
        // Les liens servent encore : un Proxmox retiré libère ses machines.
        db.run("DELETE FROM integration_instances WHERE id=7", []).unwrap();
        assert!(db.one("SELECT host_instance AS h FROM machines", []).unwrap().unwrap()["h"].is_null());
        drop(db);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
