// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Un faux dashboard, en mémoire : il vérifie les signatures, puis change ses
//! machines imaginaires. Fermer le programme les remet à zéro.
use crate::account::{Account, CODE, SIGNER, random};
use crate::{now, shift, templates};
use infra_proto::action::{Action, DASHBOARD};
use infra_proto::dockerman;
use infra_proto::envelope::Envelope;
use infra_proto::signers::Signers;
use infra_proto::state::{Move, Moves, container_move, mark};
use infra_proto::verify::{VerifyError, verify_envelope};
use infra_proto::webauthn::sha256;
use infra_proto::{hex, service, unb64};
use serde_json::{Value, json};
use std::collections::HashMap;

type Res = Result<Value, String>;

struct Job {
    machine: String,
    action: Action,
    start: i64,
    done: Option<Value>,
}

pub struct State {
    d: Value,
    account: Account,
    jobs: HashMap<String, Job>,
    logs: HashMap<String, Vec<Value>>,
    /// Nonces déjà vus.
    used: HashMap<String, i64>,
    pending: HashMap<String, Value>,
    /// Compose de chaque stack changée ici, par `machine/stack`.
    files: HashMap<String, String>,
    /// Images choisies, par empreinte.
    pub pngs: HashMap<String, Vec<u8>>,
    next: i64,
    out: bool,
    pub version: u64,
    moves: Moves,
    /// VM en train de changer : le résultat arrive quelques secondes après.
    later: Vec<(i64, String, bool)>,
    /// Usages des clés, du plus récent au plus ancien.
    uses: Vec<Value>,
}

fn list(v: &mut Value) -> &mut Vec<Value> {
    if !v.is_array() {
        *v = json!([]);
    }
    v.as_array_mut().unwrap_or_else(|| unreachable!())
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// Ces dockers viennent d'être mis à jour.
fn current(images: &mut Value, machine: &str, hit: impl Fn(&Value) -> bool) {
    for i in list(images) {
        let l = list(&mut i["outdated"]);
        let before = l.len();
        l.retain(|u| u["machine"] != machine || !hit(u));
        if before > 0 && l.is_empty() {
            i["status"] = json!("current");
        }
    }
}

fn container(name: &str, image: &str, stack: &str, port: Option<(i64, i64)>) -> Value {
    json!({"digests": [], "exit_code": 0, "health": null, "id": &hex(&sha256(name.as_bytes()))[..12], "image": image, "image_id": "", "local_image": false, "mounts": [], "name": name, "network_mode": format!("{stack}_default"), "powers": [],
        "networks": [{"ip": "172.30.0.2", "name": format!("{stack}_default")}], "ports": port.map(|(a, b)| json!({"ip": "0.0.0.0", "private": b, "proto": "tcp", "public": a})).into_iter().collect::<Vec<_>>(),
        "project": stack, "restarts": 0, "service": name, "started_at": null, "state": "running", "status": "Up 2 seconds", "restart_policy": "unless-stopped", "cpu_milli": 0, "mem_max": 0, "size": 120_000_000, "usage": {"cpu_permille": 4, "mem": 60_000_000, "mem_limit": 8_000_000_000_i64, "net": 0}, "working_dir": format!("/opt/{stack}")})
}

/// Modèle d'Unraid d'un docker de l'aperçu.
const TEMPLATE: &str = r#"<?xml version="1.0"?>
<Container version="2"><Name>SearXNG</Name><Repository>searxng/searxng</Repository><Network>bridge</Network><Privileged>false</Privileged><WebUI>http://[IP]:[PORT:8080]</WebUI><Icon></Icon><ExtraParams>--memory=1g</ExtraParams><PostArgs></PostArgs>
<Config Name="Page web" Target="8080" Default="8080" Mode="tcp" Description="Le port de sa page." Type="Port" Display="always" Required="true" Mask="false">8090</Config>
<Config Name="Réglages" Target="/etc/searxng" Default="/mnt/user/appdata/searxng" Mode="rw" Description="" Type="Path" Display="always" Required="true" Mask="false">/mnt/user/appdata/searxng</Config>
<Config Name="BASE_URL" Target="BASE_URL" Default="" Mode="" Description="Son adresse, vue de ton navigateur." Type="Variable" Display="always" Required="false" Mask="false">https://recherche.example.com</Config>
<Config Name="Clé" Target="SEARXNG_SECRET" Default="" Mode="" Description="" Type="Variable" Display="always" Required="false" Mask="true">inventee</Config>
<Config Name="Langue" Target="LANG" Default="fr" Mode="" Description="" Type="Variable" Display="advanced" Required="false" Mask="false">fr</Config></Container>"#;

/// Conteneurs décrits par un compose, lu comme le fait l'agent.
fn services(compose: &str, stack: &str) -> Vec<Value> {
    let l = service::read(compose).unwrap_or_default();
    let one = l.len() == 1;
    l.iter()
        .map(|x| {
            let num = |t: &str| t.rsplit(':').next().and_then(|t| t.parse::<i64>().ok());
            let name = if one { stack.to_owned() } else { format!("{stack}-{}-1", x.name) };
            let mut c = container(&name, &x.image, stack, x.ports.first().and_then(|p| Some((num(&p.host)?, num(&p.inside)?))));
            c["service"] = json!(x.name);
            c["mounts"] = x.folders.iter().map(|f| json!({"source": f.host, "destination": f.inside, "rw": !f.ro, "type": "bind"})).collect();
            c
        })
        .collect()
}

/// Compose inventé pour des conteneurs qui n'en ont pas dans l'aperçu.
fn compose_of(l: &[Value]) -> String {
    let mut t = "services:\n".to_owned();
    for c in l {
        let n = s(&c["service"]).to_owned();
        let n = if n.is_empty() { s(&c["name"]).to_owned() } else { n };
        t += &format!("  {n}:\n    image: {}\n    restart: {}\n", s(&c["image"]), s(&c["restart_policy"]).replace("no", "\"no\""));
        let ports: Vec<String> = c["ports"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| !p["public"].is_null())
            .map(|p| format!("      - \"{}:{}\"\n", p["public"], p["private"]))
            .collect();
        if !ports.is_empty() {
            t += &format!("    ports:\n{}", ports.concat());
        }
        t += &format!("    volumes:\n      - ./{n}:/config\n    environment:\n      TZ: America/Toronto\n");
        if n.contains("db") || n == "notes" {
            t += "      DB_PASSWORD: ${DB_PASSWORD}\n";
        }
    }
    t
}

fn fingerprint(key: &str) -> String {
    let h = hex(&sha256(key.as_bytes()));
    h.as_bytes()[..32].chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(":")
}

fn public(l: &Value, creds: &Value) -> Value {
    l.as_array()
        .into_iter()
        .flatten()
        .map(|k| {
            let mut v = json!({"id": k["id"], "type": k["type"], "max_level": k["max_level"], "fingerprint": fingerprint(s(&k["public_key"])), "credential": creds[s(&k["id"])], "label": k["id"]});
            if !k["allow"].is_null() || !k["until"].is_null() || k["blocked"] == true {
                v["rights"] = json!({"allow": k["allow"], "until": k["until"], "blocked": k["blocked"] == true});
            }
            v
        })
        .collect()
}

impl State {
    pub fn new(data: &str, account: Account) -> Self {
        let mut d: Value = serde_json::from_str(data).unwrap_or_default();
        let at = d["session"]["now"].as_i64().unwrap_or(0);
        shift(&mut d, at, now() - at);
        d["overview"]["version"] = json!(env!("CARGO_PKG_VERSION"));
        d["overview"]["verified"] = json!([env!("CARGO_PKG_VERSION")]);
        d["overview"]["icons"] = json!({});
        let rel: Value = serde_json::from_str(include_str!("../../../deploy/versions.json")).unwrap_or_default();
        let agent = json!({"version": env!("CARGO_PKG_VERSION"), "sha256": "0".repeat(64), "minisig": "signature de test"});
        d["releases"] = json!({
            "source": "url", "key": true, "auto": true, "test": false, "testing": false, "withdrawn": [], "checked": now() - 5400, "error": null, "latest": env!("CARGO_PKG_VERSION"), "releases": rel["releases"],
            "dashboard": {"version": env!("CARGO_PKG_VERSION"), "can": true, "docker": false, "last": null},
            "agents": {"x86_64": agent, "aarch64": agent},
        });
        for m in list(&mut d["overview"]["machines"]) {
            // Des agents en retard, pour la page « Versions ».
            m["live"]["data"]["health"]["version"] = json!("0.6.1");
            m["live"]["data"]["health"]["copy_first"] = json!(true);
            // Chaque cœur, et le détail de chaque docker.
            let sys = &mut m["live"]["data"]["system"];
            if let (Some(n), Some(p), "services" | "media") = (sys["cpus"].as_i64(), sys["cpu_permille"].as_i64(), m["id"].as_str().unwrap_or("")) {
                m["live"]["data"]["system"]["cores"] = (0..n).map(|i| (p + (i * 137 % 23 - 11) * p / 14).clamp(2, 980)).collect();
            }
            for s in list(&mut m["live"]["data"]["stacks"]["stacks"]) {
                for u in list(&mut s["containers"]).iter_mut().map(|c| &mut c["usage"]).filter(|u| u.is_object()) {
                    let n = u["net"].as_i64().unwrap_or(0);
                    (u["rx"], u["tx"], u["read"], u["write"]) = (json!(n * 8 / 10), json!(n / 5), json!(n / 3), json!(n / 7 + 4000));
                }
            }
            if m["id"] == "services" {
                // Un docker lancé à la main, et une stack écrite hors des dossiers suivis.
                let mut alone = container("portainer", "portainer/portainer-ce:2", "", Some((9000, 9000)));
                for k in ["project", "service", "working_dir"] {
                    alone[k] = Value::Null;
                }
                m["live"]["data"]["stacks"]["other"] = json!([alone, container("outils-dozzle-1", "amir20/dozzle:latest", "outils", Some((8088, 8080)))]);
            }
            if m["id"] == "tower" {
                m["live"]["data"]["health"]["unraid_edit"] = json!(true);
                let mut c = container("SearXNG", "searxng/searxng", "", Some((8090, 8080)));
                for k in ["project", "service", "working_dir"] {
                    c[k] = Value::Null;
                }
                c["unraid"] = json!(true);
                m["live"]["data"]["stacks"] = json!({"stacks": [], "other": [c], "docker_error": null});
            }
        }
        // Un docker d'Unraid en retard, un autre lancé à la main, et une version plus récente.
        for (image, m, c) in [("searxng/searxng", "tower", "SearXNG"), ("portainer/portainer-ce:2", "services", "portainer")] {
            let u = json!([{"machine": m, "stack": null, "container": c, "digests": [], "local": false, "unraid": m == "tower"}]);
            list(&mut d["updates"]["images"]).insert(0, json!({"image": image, "status": "update", "newer": null, "error": null, "outdated": u, "uses": u}));
        }
        for i in list(&mut d["updates"]["images"]) {
            for u in list(&mut i["uses"]).iter_mut().filter(|u| u["unraid"].is_null()) {
                u["unraid"] = json!(false);
            }
            if i["image"] == "ghcr.io/example/photos:2" {
                i["newer"] = json!("3");
                i["sure"] = json!(false);
            }
        }
        let (jobs, logs, used, pending, files, pngs) = Default::default();
        let mut me =
            Self { d, account, jobs, logs, used, pending, files, pngs, next: 100, out: true, version: 0, moves: Moves::new(), later: vec![], uses: vec![] };
        me.show_account();
        me.trust();
        me
    }

    /// Recopie le compte dans ce que l'interface lit.
    fn show_account(&mut self) {
        let a = &self.account.0;
        let se = &mut self.d["session"];
        se["signers"] = public(&a["signers"]["signers"], &a["credentials"]);
        for k in list(&mut se["signers"]) {
            if let Some(l) = a["labels"][s(&k["id"])].as_str() {
                k["label"] = json!(l);
            }
        }
        se["signers_doc"] = a["signers"].clone();
        se["passkeys"] = a["passkeys"].as_array().into_iter().flatten().map(|p| json!({"id": p["id"], "label": p["label"], "created": p["created"]})).collect();
        let lang = if a["lang"] == "en" { "en" } else { "fr" };
        se["lang"] = json!(lang);
        self.d["state"] = json!({"setup": !self.account.ready(), "code": CODE, "lang": lang, "reset": null, "terminal": true});
    }

    /// Les machines connaissent déjà les clés, comme après un enrôlement.
    fn trust(&mut self) {
        let l = public(&self.account.0["signers"]["signers"], &Value::Null);
        for m in list(&mut self.d["overview"]["machines"]) {
            m["live"]["data"]["health"]["signers"] = l.clone();
        }
    }

    /// Même vérification que l'agent, et chaque nonce ne sert qu'une fois.
    fn verify(&mut self, env: &Value, who: &str) -> Result<Action, String> {
        let env: Envelope = serde_json::from_value(env.clone()).map_err(|_| "sign_needed")?;
        let mut signers: Signers = serde_json::from_value(self.account.0["signers"].clone()).map_err(|_| "bad_value")?;
        // Chaque machine applique ses propres règles.
        if let Some(p) = self.machine(who).ok().and_then(|m| serde_json::from_value(m["live"]["data"]["health"]["policy"].clone()).ok()) {
            signers.policy = p;
        }
        let (key, r) = (env.proof.key_id().to_owned(), verify_envelope(&env, &signers, who, now()));
        let shown = Action::parse(&env.action).unwrap_or_else(|_| Action::new(who, "", "", Value::Null, "", 0));
        let n = self.uses.len() + 1;
        self.uses.insert(0, json!({"id": n, "key": key, "at": now(), "ip": "192.0.2.50", "device": "Mozilla/5.0 (X11; Linux x86_64) Chrome/140", "machine": if who == DASHBOARD { "" } else { who }, "action": shown.action, "target": shown.target, "result": if r.is_ok() { "done" } else { "refused" }}));
        self.uses.truncate(500);
        let a = r
            .map_err(|e| match e {
                VerifyError::NotGranted | VerifyError::LevelTooLow => "key_rights",
                VerifyError::KeyClosed => "key_closed",
                _ => "sign_invalid",
            })?
            .action;
        self.used.retain(|_, t| now() - *t < 600);
        if self.used.insert(a.nonce.clone(), now()).is_some() {
            return Err("sign_replay".into());
        }
        Ok(a)
    }

    /// Enveloppe portée par l'en-tête, prévue pour cette action et cette cible.
    fn verify_header(&mut self, h: &str, who: &str, action: &str, target: &str) -> Result<(), String> {
        let env = unb64(h).and_then(|b| serde_json::from_slice(&b).ok()).ok_or("sign_needed")?;
        let a = self.verify(&env, who)?;
        if a.action == action && a.target.split('?').next() == Some(target) { Ok(()) } else { Err("sign_invalid".into()) }
    }

    /// Le même calcul d'état que le vrai dashboard.
    fn overview(&self) -> Value {
        let mut o = self.d["overview"].clone();
        let (mut m, mut i) = (o["machines"].take(), o["integrations"].take());
        mark(&mut m, &mut i, &self.moves, &Value::Null, now());
        (o["machines"], o["integrations"]) = (m, i);
        o
    }

    fn machine(&mut self, id: &str) -> Result<&mut Value, String> {
        list(&mut self.d["overview"]["machines"]).iter_mut().find(|m| m["id"] == id).ok_or_else(|| "unknown_machine".into())
    }

    fn id(&mut self) -> i64 {
        self.next += 1;
        self.next
    }

    fn log(&mut self, e: Value) {
        let l = list(&mut self.d["audit"]["entries"]);
        let mut e = e;
        e["seq"] = json!(l.len() + 1);
        e["ts"] = json!(now());
        e["actor"] = json!("admin");
        e["ip"] = json!("192.0.2.50");
        l.insert(0, e);
        self.d["audit"]["chain"]["count"] = json!(self.d["audit"]["entries"].as_array().map_or(0, Vec::len));
    }

    fn own_log(&mut self, id: &str, a: &Action, result: &str) {
        let l = self.logs.entry(id.into()).or_default();
        l.push(json!({"seq": l.len() + 1, "ts": now(), "action": a.action, "target": a.target, "nonce": a.nonce, "key": SIGNER, "result": result}));
    }

    pub fn api(&mut self, method: &str, path: &str, auth: &str, b: &Value) -> Res {
        let segs: Vec<&str> = path.split('/').collect();
        match (method, segs.as_slice()) {
            ("GET", ["state"]) => return Ok(self.d["state"].clone()),
            ("POST", ["setup", "start"]) => return self.account.setup_start(b),
            ("POST", ["setup", "passkey"]) => {
                let r = self.account.setup_passkey(b)?;
                if self.account.ready() {
                    self.out = false;
                    self.show_account();
                    self.trust();
                }
                return Ok(r);
            }
            ("POST", ["login", "password"]) => return self.account.login_password(s(&b["password"])),
            ("POST", ["login", "passkey"]) => {
                self.account.login_passkey(b)?;
                self.out = false;
                self.log(json!({"action": "login", "target": "", "result": "done"}));
                return Ok(json!({}));
            }
            ("POST", ["recover", ..]) => return Err("Aperçu : supprime apercu-dashboard.json, à côté du programme, pour recommencer.".into()),
            _ if self.out => return Err("login".into()),
            _ => {}
        }
        if method == "GET" {
            if let ["machines", id, "v1", "containers" | "stacks" | "audit" | "templates", ..] = segs.as_slice() {
                let target = path.split_once("/v1/").map(|p| format!("/v1/{}", p.1)).unwrap_or_default();
                self.verify_header(auth, id, "read", &target)?;
            }
            return self.read(&segs);
        }
        let r = self.write(method, &segs, auth, b)?;
        self.version += 1;
        Ok(r)
    }

    fn read(&mut self, segs: &[&str]) -> Res {
        self.d["session"]["now"] = json!(now());
        match segs {
            ["keys"] => {
                let mut o = json!({});
                for u in self.uses.iter().rev() {
                    o[s(&u["key"])] = u.clone();
                }
                Ok(o)
            }
            ["keys", k, "uses"] => Ok(json!(self.uses.iter().filter(|u| u["key"] == *k).take(100).collect::<Vec<_>>())),
            ["machines", id, "v1", "jobs", job] => {
                let id = (*id).to_owned();
                self.job(&id, job)
            }
            ["machines", _, "v1", kind, name, "data"] => {
                // Des restes plausibles : de quoi montrer chaque cas.
                let i = |k: &str, n: String, size: u64, why: &str, care: bool| json!({"key": format!("{k}:{n}"), "kind": k, "name": n, "size": size, "more": false, "why": why, "care": care});
                Ok(json!({"items": [
                    i("volume", format!("{name}_data"), 1_288_490_188, "", false),
                    i("dir", if *kind == "stacks" { format!("/opt/{name}") } else { format!("/opt/{name}/config") }, 48_234_496, "", false),
                    i("dir", format!("/srv/{name}"), 734_003_200, "", true),
                    i("dir", "/srv/medias".into(), 812_437_000_000, "utilisé aussi par lecteur", false),
                    i("image", format!("ghcr.io/example/{name}:latest"), 214_748_364, "", false),
                ]}))
            }
            ["machines", id, "v1", "containers", name, "logs"] => {
                let t = now();
                let _ = self.machine(id)?;
                Ok(
                    json!({"logs": (0..12).map(|i| format!("[{}] {name} : {}\n", t - (12 - i) * 37, ["requête GET /health 200", "tâche terminée en 41 ms", "nouvelle connexion", "cache rafraîchi"][usize::try_from(i % 4).unwrap_or(0)])).collect::<String>()}),
                )
            }
            ["machines", id, "v1", at @ ..] if matches!(at, ["templates", ..] | ["containers", _, "template"]) => {
                let mut v = json!({});
                if let ["containers", name, _] = at {
                    let text = self.files.get(&format!("{id}/{name}.xml")).map_or(TEMPLATE, String::as_str);
                    v = dockerman::parse(text).ok_or("modèle illisible")?.view();
                    v["sha256"] = json!(hex(&sha256(text.as_bytes())));
                }
                let old = TEMPLATE.replace("<Name>SearXNG</Name>", "<Name>Ancien-jeu</Name>").replace("searxng/searxng", "example/ancien-jeu:2");
                match at {
                    ["templates"] => {
                        v["saved"] = json!([
                            {"id": "a1", "name": "Ancien-jeu", "image": "example/ancien-jeu:2", "used": false, "old": false},
                            {"id": "b2", "name": "SearXNG", "image": "searxng/searxng", "used": true, "old": false},
                            {"id": "c3", "name": "Vieux", "image": "example/vieux", "used": false, "old": true},
                        ]);
                    }
                    ["templates", id] => {
                        let text = if *id == "a1" { old.as_str() } else { TEMPLATE };
                        v = dockerman::parse(text).ok_or("modèle illisible")?.view();
                        v["sha256"] = json!(hex(&sha256(text.as_bytes())));
                        v["from"] = json!(id);
                    }
                    _ => {}
                }
                v["networks"] = json!(["bridge", "host", "none", "br0", "proxy"]);
                v["roots"] = json!([]);
                v["pass"] = json!("apercu");
                Ok(v)
            }
            ["machines", _, "v1", "folders", at] => {
                let at = unb64(at).and_then(|b| String::from_utf8(b).ok()).unwrap_or_default();
                let l: &[&str] = match at.as_str() {
                    "/mnt" => &["cache", "disk1", "disk2", "user"],
                    "/mnt/user" => &["appdata", "documents", "films", "photos", "series", "telechargements"],
                    "/mnt/user/appdata" => &["adguard", "jellyfin", "notes", "photos", "portainer", "searxng"],
                    "/mnt/user/appdata/jellyfin" => &["config", "cache"],
                    "/mnt/user/films" => &["Animation", "Documentaires"],
                    a if a.starts_with("/mnt/user/") => return Ok(json!({"missing": true, "dirs": []})),
                    _ => return Err("seulement les dossiers de /mnt".into()),
                };
                Ok(json!({"dirs": l, "cut": false}))
            }
            ["machines", id, "v1", kind @ ("stacks" | "containers"), name, "compose"] => {
                let key = format!("{id}/{name}");
                let l = self.machine(id)?["live"]["data"]["stacks"].clone();
                if *kind == "containers" {
                    let all = l["other"].as_array().cloned().unwrap_or_default();
                    let c = all.iter().find(|c| c["name"] == *name).ok_or("ce conteneur vient d'une stack : change la stack")?;
                    let mine: Vec<Value> =
                        if c["project"].is_null() { vec![c.clone()] } else { all.iter().filter(|x| x["project"] == c["project"]).cloned().collect() };
                    let names: Vec<&Value> = mine.iter().map(|c| &c["name"]).collect();
                    let stack = c["project"].as_str().unwrap_or(name);
                    return Ok(json!({"compose": compose_of(&mine), "hidden": [], "lost": [], "stack": stack, "containers": names}));
                }
                let x = l["stacks"].as_array().into_iter().flatten().find(|x| x["name"] == *name).ok_or("stack inconnue")?;
                let text = self.files.get(&key).cloned().unwrap_or_else(|| compose_of(x["containers"].as_array().map_or(&[], Vec::as_slice)));
                Ok(json!({"compose": text, "file": x["file"], "hidden": []}))
            }
            ["machines", id, "waiting"] => {
                Ok(json!({"state": if self.pending.get(*id).is_some_and(|p| p["asked"].as_i64().is_some_and(|t| now() - t > 5)) { "ready" } else { "absent" }}))
            }
            ["machines", _, "v1", "containers", _, "stats"] => Ok(
                json!({"cpu_permille": 64, "mem": 412_000_000, "mem_limit": 8_000_000_000_i64, "net_rx": 9_100_000_000_i64, "net_tx": 31_000_000_000_i64, "io_read": 1_200_000_000, "io_write": 340_000_000}),
            ),
            ["machines", id, "v1", "audit"] => Ok(json!({"entries": self.logs.get(*id).cloned().unwrap_or_default()})),
            ["templates"] => Ok(self.d["templates"]["templates"].as_array().into_iter().flatten().cloned().map(templates::describe).collect()),
            ["overview"] => Ok(self.overview()),
            [one] if self.d.get(one).is_some() => Ok(self.d[*one].clone()),
            _ => Err("not_found".into()),
        }
    }

    // --- actions ------------------------------------------------------------

    fn start(&mut self, id: &str, env: &Value) -> Result<Action, String> {
        let a = self.verify(env, id)?;
        let known = self.machine(id)?;
        if known["live"]["data"]["health"]["actions_enabled"] != true {
            return Err("agent : machine en lecture seule".into());
        }
        self.log(json!({"action": "relay", "what": a.action, "target": format!("{id}/{}", a.target), "nonce": a.nonce, "result": "accepted"}));
        self.own_log(id, &a, "accepted");
        if let Some(op) = container_move(&a.action).filter(|_| a.action.starts_with("container.")) {
            self.moves.insert(format!("{id}/{}", a.target), Move { op, at: now(), job: a.nonce.clone() });
        }
        Ok(a)
    }

    fn job(&mut self, id: &str, job: &str) -> Res {
        let j = self.jobs.get(job).filter(|j| j.machine == id).ok_or("not_found")?;
        if let Some(d) = &j.done {
            return Ok(d.clone());
        }
        let (a, start) = (j.action.clone(), j.start);
        if now() - start < 3 {
            return Ok(json!({"job": job, "state": "running", "output": "simulation en cours…\n"}));
        }
        let r = self.apply(id, &a);
        self.moves.retain(|_, m| m.job != a.nonce);
        let v = match &r {
            Ok(out) => json!({"job": job, "state": "done", "result": {}, "output": out}),
            Err(e) => json!({"job": job, "state": "failed", "result": {"error": e}, "output": ""}),
        };
        self.own_log(id, &a, if r.is_ok() { "done" } else { "failed" });
        if let Some(j) = self.jobs.get_mut(job) {
            j.done = Some(v.clone());
        }
        self.version += 1;
        Ok(v)
    }

    /// Effet d'une action sur la machine imaginaire. Renvoie la sortie montrée.
    fn apply(&mut self, id: &str, a: &Action) -> Result<String, String> {
        let t = a.target.clone();
        let was = self.files.get(&format!("{id}/{t}.xml")).cloned().unwrap_or_else(|| TEMPLATE.into());
        let m = self.machine(id)?;
        let data = &mut m["live"]["data"];
        let stacks = list(&mut data["stacks"]["stacks"]);
        let stack = stacks.iter().position(|x| x["name"] == t.as_str());
        let set = |x: &mut Value, state: &str, status: &str| {
            x["state"] = json!(state);
            x["status"] = json!(status);
            x["health"] = Value::Null;
            x["exit_code"] = json!(0);
        };
        match a.action.as_str() {
            "container.remove" => {
                for x in stacks.iter_mut() {
                    list(&mut x["containers"]).retain(|c| c["name"] != t.as_str());
                }
                list(&mut data["stacks"]["other"]).retain(|c| c["name"] != t.as_str());
                Ok(format!("{t}\n"))
            }
            "stack.remove" => {
                stacks.remove(stack.ok_or("stack inconnue")?);
                self.files.remove(&format!("{id}/{t}"));
                Ok(format!(" Container {t}  Removed\n Network {t}_default  Removed\n"))
            }
            "container.restart" | "container.start" | "container.stop" | "container.limits" | "container.update" => {
                let mut other = std::mem::take(list(&mut data["stacks"]["other"]));
                let r = data["stacks"]["stacks"]
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                    .flat_map(|x| list(&mut x["containers"]))
                    .chain(other.iter_mut())
                    .find(|c| c["name"] == t.as_str());
                let Some(c) = r else {
                    data["stacks"]["other"] = json!(other);
                    return Err("conteneur inconnu".into());
                };
                match a.action.as_str() {
                    "container.stop" => {
                        set(c, "exited", "Exited (0) 1 second ago");
                        c["usage"] = Value::Null;
                    }
                    "container.limits" => {
                        for (k, to) in [("cpu_milli", "cpu_milli"), ("memory", "mem_max"), ("restart", "restart_policy")] {
                            if !a.params[k].is_null() {
                                c[to] = a.params[k].clone();
                            }
                        }
                    }
                    _ => {
                        set(c, "running", "Up 1 second");
                        if c["usage"].is_null() {
                            c["usage"] = json!({"cpu_permille": 9, "mem": 80_000_000, "mem_limit": 8_000_000_000_i64, "net": 1200});
                        }
                    }
                }
                data["stacks"]["other"] = json!(other);
                if a.action == "container.update" {
                    current(&mut self.d["updates"]["images"], id, |u| u["container"] == t.as_str());
                }
                Ok(format!("{t}\n"))
            }
            "image.load" => Ok("Loaded image: apercu/mon-image:1\n".into()),
            "stack.pull" => Ok(format!("{t} : images téléchargées\n")),
            "stack.up" | "stack.down" | "stack.update" => {
                let up = a.action != "stack.down";
                let x = &mut stacks[stack.ok_or("stack inconnue")?];
                let mut out = String::new();
                for c in list(&mut x["containers"]) {
                    set(c, if up { "running" } else { "exited" }, if up { "Up 1 second" } else { "Exited (0) 1 second ago" });
                    out += &format!(" Container {}  {}\n", s(&c["name"]), if up { "Started" } else { "Stopped" });
                }
                if a.action == "stack.update" {
                    current(&mut self.d["updates"]["images"], id, |u| u["stack"] == t.as_str());
                }
                Ok(out)
            }
            "stack.version" => {
                let (from, to) = (s(&a.params["from"]), s(&a.params["to"]));
                let image = infra_proto::service::retag(from, to).ok_or("version invalide")?;
                for c in list(&mut stacks[stack.ok_or("stack inconnue")?]["containers"]).iter_mut().filter(|c| c["image"] == from) {
                    c["image"] = json!(image);
                }
                if let Some(f) = self.files.get_mut(&format!("{id}/{t}")) {
                    *f = infra_proto::service::bump(f, from, to).ok_or("version absente du compose")?;
                }
                for i in list(&mut self.d["updates"]["images"]).iter_mut().filter(|i| i["image"] == from) {
                    i["image"] = json!(image);
                    i["newer"] = Value::Null;
                }
                Ok(format!(" Container {t}  Started\n"))
            }
            "template.deploy" => {
                let text = s(&a.params["compose"]);
                let flat: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                if a.params["allow_dangerous"] != true && (flat.contains("privileged:true") || flat.contains("docker.sock")) {
                    return Err("refusé sans signature critique : options dangereuses (privileged ou docker.sock)".into());
                }
                let made = services(text, &t);
                if made.is_empty() {
                    return Err("compose invalide".into());
                }
                let new = json!({"name": t, "file": format!("/opt/{t}/compose.yml"), "containers": made});
                let gone = a.params["adopt"].clone();
                list(&mut data["stacks"]["other"]).retain(|c| !gone.as_array().is_some_and(|g| g.contains(&c["name"])));
                let stacks = list(&mut data["stacks"]["stacks"]);
                match stack {
                    Some(_) if a.params["replace"] != true => return Err("/opt : cette stack existe déjà".into()),
                    Some(i) => stacks[i] = new,
                    None => stacks.push(new),
                }
                self.files.insert(format!("{id}/{t}"), text.to_owned());
                Ok(format!(" Network {t}_default  Created\n Container {t}  Started\n"))
            }
            "unraid.docker" => {
                let form = serde_json::from_value(a.params["form"].clone()).map_err(|_| "cases illisibles")?;
                let key = format!("{id}/{t}.xml");
                let new = a.params["new"] == true;
                let other = list(&mut data["stacks"]["other"]);
                if new == other.iter().any(|c| c["name"] == t.as_str()) {
                    return Err(if new { "ce nom est déjà pris" } else { "conteneur inconnu" }.into());
                }
                let old = if new && !a.params["from"].is_string() { None } else { dockerman::parse(&was) };
                let (node, risks) = dockerman::build(old.as_ref(), &t, &form)?;
                let bad = risks
                    .iter()
                    .any(|r| !matches!(r, dockerman::Risk::Path(p) if p.to_lowercase().starts_with(&format!("/mnt/user/appdata/{}", t.to_lowercase()))));
                if bad && a.params["allow_dangerous"] != true {
                    return Err("refusé sans signature critique : un accès de plus à Unraid (privilégié, réseau host, appareil ou dossier)".into());
                }
                let port = form.fields.iter().find(|f| f.kind == "Port").and_then(|f| Some((f.value.as_ref()?.parse().ok()?, f.target.parse().ok()?)));
                let mut c = container(&t, &node.image(), "", port);
                for k in ["project", "service", "working_dir"] {
                    c[k] = Value::Null;
                }
                c["unraid"] = json!(true);
                other.retain(|c| c["name"] != t.as_str());
                other.push(c);
                self.files.insert(key, node.text());
                Ok(format!("{t} : refait par Unraid avec sa nouvelle config\n"))
            }
            "agent.update" => {
                data["health"]["version"] = json!(env!("CARGO_PKG_VERSION"));
                Ok(String::new())
            }
            "apt.upgrade" => {
                let n = data["system"]["apt"]["count"].as_i64().unwrap_or(0);
                data["system"]["apt"] = json!({"checked": now(), "count": 0, "packages": [], "security": 0, "update_ok": true});
                Ok(format!("{n} mis à jour, 0 nouvellement installés, 0 à enlever.\n"))
            }
            "system.reboot" => {
                data["system"]["uptime"] = json!(20);
                data["health"]["uptime"] = json!(5);
                Ok("redémarrage dans 5 s\n".into())
            }
            "parity.check" | "parity.pause" | "parity.resume" => {
                let p = &mut data["parity"];
                let (start, pause) = (a.action == "parity.check", a.action == "parity.pause");
                if (p["running"] == true) == start || (!start && (p["paused"] == true) == pause) {
                    return Err("impossible dans l'état actuel".into());
                }
                if start {
                    p["permille"] = json!(0);
                }
                p["running"] = json!(true);
                p["paused"] = json!(pause);
                p["paused_at"] = if pause { json!(now()) } else { Value::Null };
                Ok(format!(
                    "mdcmd {}\n",
                    if start {
                        "check NOCORRECT"
                    } else if pause {
                        "nocheck pause"
                    } else {
                        "check resume"
                    }
                ))
            }
            "image.prune" => Ok("3 images supprimées, 1.2 Go libérés\n".into()),
            "agent.config" => {
                for (k, v) in a.params.as_object().into_iter().flatten() {
                    data["health"]["config"][k] = v.clone();
                }
                Ok(String::new())
            }
            "signers.update" => {
                let l = public(&a.params["signers"], &Value::Null);
                data["health"]["signers"] = l;
                data["health"]["policy"] = a.params["policy"].clone();
                Ok(String::new())
            }
            _ => Err("Pas simulé dans l'aperçu.".into()),
        }
    }

    /// Allumer ou éteindre une VM imaginaire, et la machine qu'elle contient.
    fn power(&mut self, b: &Value) -> Res {
        let a = self.verify(b, DASHBOARD)?;
        if a.action != "guest.power" {
            return Err("sign_invalid".into());
        }
        let op = match s(&a.params["do"]) {
            "start" => "start",
            "shutdown" => "stop",
            _ => "restart",
        };
        let mut out = Vec::new();
        for g in a.params["guests"].as_array().into_iter().flatten() {
            let at = format!("{}/{}", a.target, g["vmid"]);
            self.moves.insert(format!("vm:{at}"), Move { op, at: now(), job: String::new() });
            self.later.push((now() + 4, at, op != "stop"));
            out.push(json!({"vmid": g["vmid"], "name": g["name"], "state": "done"}));
        }
        self.log(json!({"action": "guest.power", "target": a.target, "nonce": a.nonce, "result": "done"}));
        Ok(json!({"results": out}))
    }

    /// À appeler chaque seconde : termine les démarrages et les arrêts.
    pub fn tick(&mut self) {
        let (done, left): (Vec<_>, Vec<_>) = std::mem::take(&mut self.later).into_iter().partition(|x| x.0 <= now());
        self.later = left;
        for (_, at, on) in done {
            self.moves.remove(&format!("vm:{at}"));
            let view = self.overview();
            let o = &mut self.d["overview"];
            for (i, seen) in list(&mut o["integrations"]).iter_mut().zip(view["integrations"].as_array().into_iter().flatten()) {
                let id = i["id"].to_string();
                if seen["type"] == "opnsense" && seen["at"] == at.as_str() {
                    i["live"]["ok"] = json!(on);
                    i["live"]["error"] = if on { Value::Null } else { json!("délai dépassé") };
                }
                i["live"]["last_ok"] = json!(now() - i64::from(on));
                for x in i["live"]["data"]["guests"].as_array_mut().into_iter().flatten().filter(|x| format!("{id}/{}", x["vmid"]) == at) {
                    x["status"] = json!(if on { "running" } else { "stopped" });
                    x["uptime"] = json!(i64::from(on));
                }
            }
            for (m, seen) in list(&mut o["machines"]).iter_mut().zip(view["machines"].as_array().into_iter().flatten()) {
                if seen["at"] == at.as_str() {
                    let l = &mut m["live"];
                    l["ok"] = json!(on);
                    l["error"] = if on { Value::Null } else { json!("délai dépassé") };
                    if on {
                        l["last_ok"] = json!(now());
                        l["data"]["system"]["uptime"] = json!(1);
                    }
                }
            }
            self.version += 1;
        }
    }

    // --- réglages -----------------------------------------------------------

    fn write(&mut self, method: &str, segs: &[&str], auth: &str, b: &Value) -> Res {
        let ok = || Ok(json!({}));
        let gone = |l: &mut Value, i: &str| list(l).retain(|x| x["id"].as_i64() != i.parse().ok());
        match (method, segs) {
            ("POST", ["machines", id, "action"]) => {
                let a = self.start(id, b)?;
                let n = a.nonce.clone();
                self.jobs.insert(n.clone(), Job { machine: (*id).into(), action: a, start: now(), done: None });
                return Ok(json!({"job": n, "state": "running"}));
            }
            ("POST", ["machines", id, "release"]) => {
                let env = unb64(auth).and_then(|b| serde_json::from_slice(&b).ok()).ok_or("sign_needed")?;
                let a = self.start(id, &env)?;
                let n = a.nonce.clone();
                self.jobs.insert(n.clone(), Job { machine: (*id).into(), action: a, start: now(), done: None });
                return Ok(json!({"job": n, "state": "running"}));
            }
            ("POST", ["releases", "check"]) => {
                self.d["releases"]["checked"] = json!(now());
                return ok();
            }
            ("POST", ["machines", id, "restart", name]) => {
                let a = Action::new(id, "container.restart", name, json!({}), &random(), now());
                let n = a.nonce.clone();
                self.jobs.insert(n.clone(), Job { machine: (*id).into(), action: a, start: now(), done: None });
                return Ok(json!({"job": n, "state": "running"}));
            }
            ("POST", ["machines", id, "blob"]) => {
                // Le fichier n'est pas gardé : seule la signature compte ici.
                let env = unb64(auth).and_then(|b| serde_json::from_slice(&b).ok()).ok_or("sign_needed")?;
                let a = self.start(id, &env)?;
                if a.action != "image.load" {
                    return Err("L'envoi de ce fichier n'est pas simulé dans l'aperçu.".into());
                }
                let n = a.nonce.clone();
                self.jobs.insert(n.clone(), Job { machine: (*id).into(), action: a, start: now(), done: None });
                return Ok(json!({"job": n, "state": "running"}));
            }
            ("POST", ["power"]) => return self.power(b),
            ("POST", ["machines", id, "ssh", "prepare"]) => {
                let u = self.machine(id)?["live"]["data"]["health"]["config"]["ssh_user"].clone();
                if u.is_null() {
                    return Err("ssh_disabled".into());
                }
                return Ok(json!({"terminal": "apercu", "params": {"user": u, "pubkey": "ssh-ed25519 AAAA-cle-de-test"}}));
            }
            ("POST", ["machines", _, "shell"]) => return Ok(json!({"terminal": "unraid", "params": {"ticket": "0".repeat(64)}})),
            ("POST", ["machines", _, "shell", _]) => return Ok(json!({"terminal": "docker", "params": {"ticket": "0".repeat(64)}})),
            ("POST", ["machines", id, "ssh"]) => {
                self.start(id, &b["envelope"])?;
                return ok();
            }
            ("PUT", ["ui"]) => {
                return match serde_json::from_value::<infra_proto::layout::Ui>(b.clone()) {
                    Ok(u) if u.valid() => {
                        self.d["session"]["ui"] = json!(u);
                        Ok(json!({}))
                    }
                    _ => Err("bad_value".into()),
                };
            }
            ("POST", ["alerts", i, "ack"]) => {
                for l in ["/overview/alerts", "/alerts"] {
                    for x in self.d.pointer_mut(l).into_iter().flat_map(list).filter(|x| x["id"].as_i64() == i.parse().ok()) {
                        x["acked"] = json!(now());
                    }
                }
                return ok();
            }
            ("POST", ["updates", "check"]) => {
                self.d["updates"]["checked"] = json!(now());
                return ok();
            }
            ("POST", ["password"]) => {
                self.account.change_password(s(&b["current"]), s(&b["new"]))?;
                self.out = true;
                return ok();
            }
            ("POST", ["logout"]) | ("DELETE", ["sessions", "all"]) => {
                self.out = true;
                return ok();
            }
            ("DELETE", ["sessions", i]) => {
                gone(&mut self.d["sessions"], i);
                return ok();
            }
            _ => {}
        }
        let path = segs.join("/");
        self.verify_header(auth, DASHBOARD, "dash.config", &format!("{method} /api/{path}"))?;
        let r = self.config(method, segs, b)?;
        self.log(json!({"action": "config", "target": format!("{method} /api/{}", segs.join("/")), "result": "done"}));
        Ok(r)
    }

    fn config(&mut self, method: &str, segs: &[&str], b: &Value) -> Res {
        let n = self.id();
        let gone = |l: &mut Value, i: &str| list(l).retain(|x| x["id"].as_i64() != i.parse().ok());
        let named = ["machines", "integrations", "groups", "probes", "channels"].contains(&segs[0])
            && method != "DELETE"
            && segs.len() < 3
            && !(method == "PATCH" && segs[0] == "channels");
        if named && s(&b["name"]).trim().is_empty() {
            return Err("bad_name".into());
        }
        let o = &mut self.d["overview"];
        match (method, segs) {
            ("POST", ["machines"]) => {
                let id = s(&b["id"]);
                if !infra_proto::action::valid_name(id) {
                    return Err("bad_name".into());
                }
                if list(&mut o["machines"]).iter().any(|m| m["id"] == id) {
                    return Err("exists".into());
                }
                let mut p = b.clone();
                p["asked"] = json!(now());
                self.pending.insert(id.into(), p);
                return Ok(
                    json!({"command": format!("INFRA_TOKEN=JETON-DE-TEST infra-agent enroll --ca SHA256:… --listen {}:{} --from 192.0.2.10 --mode {}", s(&b["address"]), b["port"], s(&b["mode"])), "install": "perl -e '…commande de test, sans effet…'", "online": format!("curl … agent.sh … sh \"$f\" {}  # commande de test, sans effet", "ABCD-EFGH-JKMN-PQRS"), "expires": now() + 900}),
                );
            }
            ("POST", ["machines", id, "connect"]) if self.pending.contains_key(*id) => return Ok(json!({"code": "314 159", "info": {}})),
            ("POST", ["machines", id, "confirm"]) => {
                let p = self.pending.remove(*id).ok_or("expired")?;
                if b["ok"] == true {
                    let l = list(&mut o["machines"]);
                    let mut m = l.iter().find(|m| m["mode"] == p["mode"]).or(l.first()).cloned().unwrap_or_default();
                    for k in ["id", "name", "address", "port", "mode"] {
                        m[k] = p[k].clone();
                    }
                    if m["mode"] == "linux" {
                        // Celle-là n'a ni Docker, ni apt.
                        m["live"]["data"]["stacks"] = json!({"stacks": [], "other": [], "docker_error": null, "docker": "absent"});
                        m["live"]["data"]["system"]["os"] = json!("Fedora Linux 43 (Server Edition)");
                        m["live"]["data"]["system"]["apt"] = Value::Null;
                        (m["host_instance"], m["vmid"]) = (Value::Null, Value::Null);
                    } else if m["mode"] != "unraid" {
                        m["live"]["data"]["stacks"]["stacks"] = json!([]);
                    }
                    m["live"]["data"]["health"]["agent"] = p["id"].clone();
                    if m["mode"] == "proxmox" {
                        m["live"]["data"]["system"]["hostname"] = json!("pve1");
                        m["live"]["data"]["system"]["cores"] = json!([120, 64, 310, 45, 88, 702, 21, 150, 33, 97, 260, 41]);
                        m["live"]["data"]["health"]["mode"] = json!("proxmox");
                        m["live"]["data"]["health"]["actions_enabled"] = json!(false);
                        m["live"]["data"]["health"]["remote_update"] = json!(false);
                        (m["host_instance"], m["vmid"], m["group_id"]) = (Value::Null, Value::Null, Value::Null);
                    }
                    l.push(m);
                }
            }
            ("PATCH", ["machines", id]) => {
                let m = self.machine(id)?;
                for k in ["name", "thresholds", "ssh_port", "host_instance", "vmid", "group_id"] {
                    m[k] = b[k].clone();
                }
            }
            ("DELETE", ["machines", id]) => list(&mut o["machines"]).retain(|m| m["id"] != *id),
            ("POST", ["fingerprint"]) => return Ok(json!({"fingerprint": hex(&sha256(s(&b["url"]).as_bytes()))})),
            ("POST", ["integrations", "test"]) => {}
            ("POST", ["integrations"]) => {
                let l = list(&mut o["integrations"]);
                let nas = (b["type"] == "truenas").then(|| serde_json::from_str(include_str!("truenas.json")).unwrap_or_default());
                let mut i = nas.or_else(|| l.iter().find(|i| i["type"] == b["type"]).cloned()).ok_or("bad_type")?;
                i["live"]["last_ok"] = json!(now());
                i["id"] = json!(n);
                i["name"] = b["name"].clone();
                i["config"] = b["config"].clone();
                l.push(i);
                return Ok(json!({"id": n}));
            }
            ("PATCH", ["integrations", i]) => {
                for x in list(&mut o["integrations"]).iter_mut().filter(|x| x["id"].as_i64() == i.parse().ok()) {
                    x["active"] = json!(i64::from(b["active"] != false));
                    for k in ["name", "config", "group_id"] {
                        x[k] = b[k].clone();
                    }
                    x["config"]["limits"] = b["limits"].clone();
                }
            }
            ("PUT", ["integrations", i, "power"]) => {
                for x in list(&mut o["integrations"]).iter_mut().filter(|x| x["id"].as_i64() == i.parse().ok()) {
                    x["config"]["power"] = json!(!s(&b["secret"]).is_empty());
                }
            }
            ("DELETE", ["integrations", i]) => gone(&mut o["integrations"], i),
            ("POST", ["groups"]) => {
                list(&mut o["groups"]).push(json!({"id": n, "name": b["name"], "type": b["type"], "color": b["color"].as_i64().unwrap_or(0)}));
                return Ok(json!({"id": n}));
            }
            ("PATCH", ["groups", i]) => {
                for x in list(&mut o["groups"]).iter_mut().filter(|x| x["id"].as_i64() == i.parse().ok()) {
                    for k in ["name", "color"] {
                        x[k] = b[k].clone();
                    }
                }
            }
            ("PUT", ["icons"]) => {
                let k = s(&b["key"]);
                let icon = if let Some(p) = b["png"].as_str() {
                    let png = unb64(p).filter(|p| p.starts_with(b"\x89PNG") && p.len() <= 150 * 1024).ok_or("bad_image")?;
                    let sha = hex(&sha256(&png));
                    self.pngs.insert(sha.clone(), png);
                    format!("x:{sha}")
                } else {
                    s(&b["icon"]).to_owned()
                };
                if icon.is_empty() {
                    o["icons"].as_object_mut().map(|m| m.remove(k));
                } else {
                    o["icons"][k] = json!(icon);
                }
            }
            ("POST", ["icons", "fetch"]) => return Err("Pas simulé dans l'aperçu : aucune connexion ne sort d'ici.".into()),
            ("DELETE", ["groups", i]) => gone(&mut o["groups"], i),
            ("POST", ["probes"]) => {
                if !s(&b["url"]).starts_with("http") {
                    return Err("bad_url".into());
                }
                list(&mut o["probes"]).push(json!({"id": n, "name": b["name"], "url": b["url"], "status": b["status"], "active": 1, "live": {"ok": true, "error": null, "last_ok": now(), "data": {"ms": 57}}}));
            }
            ("PATCH", ["probes", i]) => {
                for x in list(&mut o["probes"]).iter_mut().filter(|x| x["id"].as_i64() == i.parse().ok()) {
                    x["active"] = json!(i64::from(b["active"] != false));
                    for k in ["name", "url", "status", "fingerprint"] {
                        x[k] = b[k].clone();
                    }
                }
            }
            ("DELETE", ["probes", i]) => gone(&mut o["probes"], i),
            ("POST", ["channels"]) => {
                list(&mut self.d["channels"]).push(json!({"id": n, "type": b["type"], "name": b["name"], "config": {}, "min_severity": b["min_severity"], "active": 1, "last_error": null, "has_secret": 1}));
            }
            ("PATCH", ["channels", i]) => {
                for x in list(&mut self.d["channels"]).iter_mut().filter(|x| x["id"].as_i64() == i.parse().ok()) {
                    x["min_severity"] = b["min_severity"].clone();
                    x["active"] = json!(i64::from(b["active"] != false));
                }
            }
            ("POST", ["channels", _, "test"]) => {}
            ("DELETE", ["channels", i]) => gone(&mut self.d["channels"], i),
            ("PUT", ["links", m, c]) => {
                let l: infra_proto::layout::Link = serde_json::from_value(b.clone()).map_err(|_| "bad_value")?;
                if !l.valid() {
                    return Err("bad_url".into());
                }
                o["links"][format!("{m}/{c}")] = json!(l);
            }
            ("PUT", ["settings"]) => {
                for k in ["quiet", "daily_hour", "intervals"].into_iter().filter(|k| b.get(*k).is_some()) {
                    self.d["session"]["settings"][k] = b[k].clone();
                }
                if b["lang"].is_string() {
                    self.account.0["lang"] = b["lang"].clone();
                    self.account.save();
                    self.show_account();
                }
            }
            ("POST", ["templates"]) => {
                let l = list(&mut self.d["templates"]["templates"]);
                let old = l.iter().find(|x| !b["id"].is_null() && x["id"] == b["id"]).map(|x| s(&x["yaml"]).to_owned()).unwrap_or_default();
                let r = b["import"].as_str().map_or_else(|| templates::store(b, &old), templates::import);
                let (name, yaml) = r.map_err(|e| e.to_string())?;
                if l.iter().any(|x| x["name"] == name.as_str() && x["id"] != b["id"]) {
                    return Err("exists".into());
                }
                let i = b["id"].as_i64().unwrap_or(n);
                l.retain(|x| x["id"].as_i64() != Some(i));
                l.push(json!({"id": i, "name": name, "updated": now(), "yaml": yaml}));
                return Ok(json!({"id": i}));
            }
            ("DELETE", ["templates", i]) => gone(&mut self.d["templates"]["templates"], i),
            ("POST", ["backup"]) => return Ok(json!({"path": "Sauvegarde simulée : aucun fichier écrit."})),
            ("POST", ["passkeys", "start"]) => {
                return Ok(self.account.creation(if b["signature"] == true { "admin (signature)" } else { "admin (connexion)" }));
            }
            ("POST", ["passkeys", "finish"]) => {
                let r = self.account.passkey_finish(b, now())?;
                self.show_account();
                return Ok(r);
            }
            ("DELETE", ["passkeys", i]) => {
                let l = &mut self.account.0["passkeys"];
                if list(l).len() < 2 {
                    return Err("last_passkey".into());
                }
                gone(l, i);
                self.account.save();
                self.show_account();
            }
            ("PUT", ["signers"]) => {
                let a = self.verify(&b["envelope"], DASHBOARD)?;
                if a.action != "signers.update" {
                    return Err("sign_invalid".into());
                }
                let new: Signers = serde_json::from_value(a.params.clone()).map_err(|_| "bad_value")?;
                new.validate()?;
                for (k, v) in b["credentials"].as_object().into_iter().flatten() {
                    self.account.0["credentials"][k] = v.clone();
                }
                for (k, v) in b["labels"].as_object().into_iter().flatten() {
                    self.account.0["labels"][k] = v.clone();
                }
                self.account.0["signers"] = a.params;
                self.account.save();
                self.show_account();
            }
            _ => return Err("Pas simulé dans l'aperçu.".into()),
        }
        Ok(json!({}))
    }
}
