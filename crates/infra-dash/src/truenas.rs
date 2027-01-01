// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! TrueNAS, en lecture seule, par son API (JSON-RPC dans un WebSocket).
//! Un agent ne conviendrait pas : TrueNAS efface à chaque mise à jour ce qu'on
//! ajoute à son système. Une courte connexion par relevé, puis plus rien.
use futures_util::{SinkExt, StreamExt};
use hyper_util::rt::TokioIo;
use infra_common::http::{BoxError, Trust, open_socket};
use infra_common::util::now;
use serde_json::{Map, Value, json};
use std::time::Duration;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

/// Tout ce que le dashboard sait demander. Rien d'autre ne part vers TrueNAS.
const READS: [&str; 8] = ["system.info", "pool.query", "disk.query", "disk.temperatures", "alert.list", "app.query", "update.status", "core.subscribe"];

const LIVE: &str = "reporting.realtime";

/// Une liste d'apps avec leurs notices peut être longue ; au-delà, ce n'est plus normal.
const MOST: usize = 8 << 20;

/// Température et mise à jour : relues moins souvent. Une lecture peut réveiller
/// un disque, et la mise à jour demande à Internet.
const WARM: i64 = 300;
const NEWS: i64 = 3600;

type Ws = WebSocketStream<TokioIo<infra_common::hyper::upgrade::Upgraded>>;

struct Link {
    ws: Ws,
    id: u64,
    /// Ce que TrueNAS envoie tout seul après un abonnement.
    live: Option<Value>,
}

/// Ce que TrueNAS répond à une demande refusée ou inconnue.
#[derive(Debug)]
enum Fail {
    /// La connexion marche encore : cette donnée manque, c'est tout.
    Said(String),
    Cut(BoxError),
}

impl From<Fail> for BoxError {
    fn from(f: Fail) -> Self {
        match f {
            Fail::Said(s) => s.into(),
            Fail::Cut(e) => e,
        }
    }
}

impl Link {
    /// Ouvre, entre, et rend les droits en trop de la clé.
    async fn open(base: &str, trust: &Trust, secret: &str) -> Result<(Self, Vec<String>), BoxError> {
        let (user, key) = secret.split_once(':').ok_or("bad_secret")?;
        // TrueNAS annule lui-même une clé envoyée sans chiffrement.
        let host = base.trim_end_matches('/').strip_prefix("https://").ok_or("bad_url")?;
        let io = open_socket(&format!("https://{host}/api/current"), trust).await?;
        let cfg = WebSocketConfig::default().max_message_size(Some(MOST)).max_frame_size(Some(MOST));
        let ws = WebSocketStream::from_raw_socket(TokioIo::new(io), Role::Client, Some(cfg)).await;
        let mut l = Self { ws, id: 0, live: None };
        let login = json!([{"mechanism": "API_KEY_PLAIN", "username": user, "api_key": key, "login_options": {"user_info": true}}]);
        let r = l.ask("auth.login_ex", login).await?;
        match r["response_type"].as_str() {
            Some("SUCCESS") => {}
            Some("AUTH_ERR" | "DENIED") => return Err("key_refused".into()),
            Some("EXPIRED") => return Err("key_expired".into()),
            Some("OTP_REQUIRED") => return Err("key_otp".into()),
            _ => return Err("réponse TrueNAS inattendue".into()),
        }
        let extra = extra_roles(&r["user_info"]["privilege"])?;
        Ok((l, extra))
    }

    async fn ask(&mut self, method: &str, params: Value) -> Result<Value, Fail> {
        let cut = |e: &str| Fail::Cut(e.into());
        self.id += 1;
        let id = self.id;
        let ask = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        self.ws.send(Message::Text(ask.into())).await.map_err(|_| cut("connexion coupée par TrueNAS"))?;
        loop {
            let mut v = self.next().await.map_err(Fail::Cut)?;
            if v["id"] != id {
                continue;
            }
            if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
                let why = e["data"]["reason"].as_str().or(e["message"].as_str()).unwrap_or("refusé");
                return Err(Fail::Said(format!("{method} : {}", short(why, 200))));
            }
            return Ok(v["result"].take());
        }
    }

    /// Le prochain message. Un évènement est gardé de côté au passage.
    async fn next(&mut self) -> Result<Value, BoxError> {
        loop {
            let m = timeout(Duration::from_secs(15), self.ws.next()).await.map_err(|_| "délai dépassé")?;
            let t = match m {
                Some(Ok(Message::Text(t))) => t,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                _ => return Err("connexion coupée par TrueNAS".into()),
            };
            let mut v: Value = serde_json::from_str(&t).map_err(|_| "réponse TrueNAS inattendue")?;
            if v["method"] == "collection_update" && v["params"]["collection"].as_str().is_some_and(|c| c.starts_with(LIVE)) {
                self.live = Some(v["params"]["fields"].take());
            }
            return Ok(v);
        }
    }

    async fn read(&mut self, method: &str, params: Value) -> Result<Value, Fail> {
        if !READS.contains(&method) {
            return Err(Fail::Said("lecture inconnue".into()));
        }
        self.ask(method, params).await
    }

    /// Une donnée en plus : son absence n'empêche pas le reste.
    async fn maybe(&mut self, method: &str, params: Value) -> Result<Option<Value>, BoxError> {
        match self.read(method, params).await {
            Ok(v) => Ok(Some(v)),
            Err(Fail::Said(_)) => Ok(None),
            Err(Fail::Cut(e)) => Err(e),
        }
    }

    /// Processeur, mémoire et réseau : TrueNAS les envoie toutes les deux secondes.
    async fn now(&mut self) -> Value {
        let go = async {
            while self.live.is_none() {
                self.next().await.ok()?;
            }
            self.live.take()
        };
        tokio::select! { v = go => v.unwrap_or_default(), () = sleep(Duration::from_secs(8)) => Value::Null }
    }

    async fn close(mut self) {
        let _ = timeout(Duration::from_secs(2), self.ws.close(None)).await;
    }
}

/// Les droits d'une clé qui dépassent la lecture. Sans réponse claire, la clé est
/// refusée : on ne suppose jamais qu'elle est inoffensive.
fn extra_roles(p: &Value) -> Result<Vec<String>, BoxError> {
    let l = set(&p["roles"]).ok_or("no_roles")?;
    let roles: Vec<&str> = l.iter().filter_map(Value::as_str).collect();
    if roles.is_empty() || roles.len() != l.len() {
        return Err("no_roles".into());
    }
    let mut out: Vec<String> = roles.iter().filter(|r| !r.ends_with("_READ") && **r != "READONLY_ADMIN").map(|r| (*r).to_owned()).collect();
    if p["web_shell"] != false {
        out.push("web_shell".into());
    }
    out.sort();
    Ok(out)
}

/// TrueNAS écrit un ensemble `{"$set": […]}`, ou une simple liste selon la version.
fn set(v: &Value) -> Option<&Vec<Value>> {
    v.as_array().or_else(|| v["$set"].as_array())
}

fn short(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= n { s.to_owned() } else { format!("{}…", s.chars().take(n).collect::<String>()) }
}

/// Un texte court, ou rien.
fn word(v: &Value, n: usize) -> Value {
    v.as_str().map_or(Value::Null, |s| json!(short(s, n)))
}

/// « {"$date": millisecondes} » → secondes.
fn date(v: &Value) -> Option<i64> {
    v["$date"].as_i64().map(|ms| ms / 1000)
}

/// « <b>…</b> » : TrueNAS met du HTML dans ses alertes. Seul le texte sert.
fn plain(s: &str) -> String {
    let (mut out, mut tag) = (String::new(), false);
    for c in s.chars() {
        match c {
            '<' => tag = true,
            '>' if tag => {
                tag = false;
                out.push(' ');
            }
            c if !tag => out.push(if c.is_control() { ' ' } else { c }),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn pool(p: &Value) -> Value {
    let s = &p["scan"];
    json!({
        "name": word(&p["name"], 64), "status": word(&p["status"], 32), "healthy": p["healthy"] == true, "warning": p["warning"] == true,
        "detail": word(&p["status_detail"], 300), "size": p["size"].as_f64(), "used": p["allocated"].as_f64(),
        "scan": s.is_object().then(|| json!({"what": word(&s["function"], 16), "state": word(&s["state"], 16), "pct": s["percentage"].as_f64(),
            "errors": s["errors"].as_i64(), "end": date(&s["end_time"]), "left": s["total_secs_left"].as_i64()})),
    })
}

fn disk(d: &Value, temps: &Value) -> Value {
    let n = d["name"].as_str().unwrap_or("");
    json!({"name": short(n, 32), "model": word(&d["model"], 64), "size": d["size"].as_f64(), "type": word(&d["type"], 16), "pool": word(&d["pool"], 64), "temp": temps[n].as_f64()})
}

/// Le moment présent. Selon la version, le processeur entier s'appelle `cpu` ou `average`.
fn live(v: &Value) -> Value {
    let (c, m) = (&v["cpu"], &v["memory"]);
    let all = if c["cpu"].is_object() { &c["cpu"] } else { &c["average"] };
    let ifs: Vec<Value> = v["interfaces"]
        .as_object()
        .into_iter()
        .flatten()
        .take(32)
        .map(|(n, i)| json!({"name": short(n, 32), "up": i["link_state"] == "LINK_STATE_UP", "in": i["received_bytes_rate"].as_f64(), "out": i["sent_bytes_rate"].as_f64()}))
        .collect();
    let sum = |k: &str| ifs.iter().filter_map(|i| i[k].as_f64()).reduce(|a, b| a + b);
    let (total, free, arc) = (m["physical_memory_total"].as_f64(), m["physical_memory_available"].as_f64(), m["arc_size"].as_f64());
    json!({
        "cpu": all["usage"].as_f64().filter(|p| (0.0..=100.0).contains(p)), "cpu_temp": all["temp"].as_f64().filter(|t| *t > 0.0),
        "memory": total.filter(|t| *t > 0.0).zip(free).map(|(t, f)| {
            // Le cache de ZFS se rend tout seul : il ne compte pas comme pris.
            json!({"total": t, "used": (t - f - arc.unwrap_or(0.0)).clamp(0.0, t), "arc": arc})
        }),
        "net": {"in": sum("in"), "out": sum("out")}, "ifs": ifs,
    })
}

const RANK: [&str; 7] = ["INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL", "ALERT", "EMERGENCY"];

/// Ses alertes encore ouvertes, à partir de « WARNING ».
fn alerts(l: &Value) -> Vec<Value> {
    let it = l.as_array().into_iter().flatten().filter(|a| a["dismissed"] != true);
    it.filter_map(|a| {
        let rank = RANK.iter().position(|r| a["level"] == *r).filter(|r| *r >= 2)?;
        let text = a["formatted"].as_str().or(a["text"].as_str())?;
        let id = a["uuid"].as_str().or(a["id"].as_str()).unwrap_or("");
        Some(json!({"id": short(id, 64), "kind": word(&a["klass"], 64), "rank": rank, "level": RANK[rank], "text": short(&plain(text), 300), "at": date(&a["datetime"])}))
    })
    .take(50)
    .collect()
}

fn apps(l: &Value) -> Vec<Value> {
    let it = l.as_array().into_iter().flatten().take(100);
    it.map(|a| {
        json!({"name": word(&a["name"], 64), "state": word(&a["state"], 16), "version": word(&a["human_version"], 64),
            "update": a["upgrade_available"] == true || a["image_updates_available"] == true})
    })
    .collect()
}

/// Bouton « Tester » : bonne clé, et **rien de plus** que la lecture.
pub async fn test(base: &str, trust: &Trust, secret: &str) -> Result<Value, BoxError> {
    let (mut l, extra) = Link::open(base, trust, secret).await?;
    if !extra.is_empty() {
        l.close().await;
        // FULL_ADMIN contient tous les autres : le dire suffit.
        let some = if extra.iter().any(|e| e == "FULL_ADMIN") { vec!["FULL_ADMIN".to_owned()] } else { extra.into_iter().take(8).collect() };
        return Err(format!("write_rights:{}", some.join(", ")).into());
    }
    l.read("system.info", json!([])).await?;
    l.read("pool.query", json!([])).await?;
    l.close().await;
    Ok(json!({"ok": true, "warnings": []}))
}

/// Un relevé, et ses courbes. `old` : le relevé précédent.
pub async fn collect(base: &str, trust: &Trust, secret: &str, old: &Map<String, Value>) -> Result<(Value, Vec<(String, f64)>), BoxError> {
    let (mut l, extra) = Link::open(base, trust, secret).await?;
    // La clé a pu recevoir des droits depuis son ajout.
    if !extra.is_empty() {
        l.close().await;
        return Err(format!("write_rights:{}", extra.into_iter().take(8).collect::<Vec<_>>().join(", ")).into());
    }
    let subscribed = l.maybe("core.subscribe", json!([LIVE])).await?.is_some();
    let i = l.read("system.info", json!([])).await?;
    let pools: Vec<Value> = l.read("pool.query", json!([])).await?.as_array().ok_or("réponse TrueNAS inattendue")?.iter().take(64).map(pool).collect();
    let was = |k: &str| old.get(k).cloned().unwrap_or_default();
    let again = |k: &str, every: i64| was(k).as_i64().is_none_or(|t| now() - t >= every);
    let (mut temps, mut temps_at) = (was("temps"), was("temps_at"));
    if again("temps_at", WARM) {
        temps = l.maybe("disk.temperatures", json!([])).await?.unwrap_or_default();
        temps_at = json!(now());
    }
    let disks = l.maybe("disk.query", json!([[], {"extra": {"pools": true}}])).await?;
    let disks: Vec<Value> = disks.iter().flat_map(|d| d.as_array().into_iter().flatten()).take(256).map(|d| disk(d, &temps)).collect();
    // Seules les températures des disques connus sont gardées.
    let temps: Map<String, Value> = disks.iter().filter_map(|d| Some((d["name"].as_str()?.to_owned(), d["temp"].clone()))).collect();
    let bells = l.maybe("alert.list", json!([])).await?.map(|a| alerts(&a));
    let apps = l.maybe("app.query", json!([])).await?.map(|a| apps(&a)).unwrap_or_default();
    let (mut update, mut update_at) = (was("update"), was("update_at"));
    if again("update_at", NEWS) {
        update = l.maybe("update.status", json!([])).await?.map(|u| word(&u["status"]["new_version"]["version"], 64)).unwrap_or_default();
        update_at = json!(now());
    }
    let live = if subscribed { live(&l.now().await) } else { Value::Null };
    l.close().await;

    let mut curves = Vec::new();
    let mut metric = |k: String, v: Option<f64>| curves.extend(v.map(|v| (k, v)));
    let part = |u: &Value, t: &Value| Some(u.as_f64()? * 100.0 / t.as_f64().filter(|t| *t > 0.0)?);
    metric("cpu".into(), live["cpu"].as_f64());
    metric("mem".into(), part(&live["memory"]["used"], &live["memory"]["total"]));
    metric("netin".into(), live["net"]["in"].as_f64());
    metric("netout".into(), live["net"]["out"].as_f64());
    for p in &pools {
        metric(format!("pool:{}", p["name"].as_str().unwrap_or("")), part(&p["used"], &p["size"]));
    }
    for d in &disks {
        metric(format!("temp:{}", d["name"].as_str().unwrap_or("")), d["temp"].as_f64());
    }
    let all = json!({
        "system": {"version": word(&i["version"], 64), "hostname": word(&i["hostname"], 64), "cpu": word(&i["model"], 96), "cores": i["cores"].as_i64(),
            "memory": i["physmem"].as_f64(), "load": i["loadavg"][0].as_f64(), "uptime": i["uptime_seconds"].as_f64().map(|u| u as i64)},
        "cpu": live["cpu"], "cpu_temp": live["cpu_temp"], "memory": live["memory"], "net": live["net"], "ifs": live["ifs"],
        "pools": pools, "disks": disks, "alerts": bells, "apps": apps, "temps": temps, "temps_at": temps_at, "update": update, "update_at": update_at,
    });
    Ok((all, curves))
}

#[cfg(test)]
mod tests {
    use super::*;
    use infra_common::{tls, tokio_rustls::TlsAcceptor, x509};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[test]
    fn only_reading_keys() {
        let p = |roles: Value, shell: Value| extra_roles(&json!({"roles": roles, "web_shell": shell}));
        assert!(p(json!({"$set": ["READONLY_ADMIN", "POOL_READ"]}), json!(false)).unwrap().is_empty());
        assert!(p(json!(["POOL_READ", "ALERT_LIST_READ"]), json!(false)).unwrap().is_empty());
        assert_eq!(p(json!(["POOL_READ", "POOL_WRITE"]), json!(false)).unwrap(), ["POOL_WRITE"]);
        assert_eq!(p(json!({"$set": ["FULL_ADMIN"]}), json!(true)).unwrap(), ["FULL_ADMIN", "web_shell"]);
        // Rien de clair : refusée.
        assert_eq!(p(json!(["READONLY_ADMIN"]), Value::Null).unwrap(), ["web_shell"]);
        for bad in [json!([]), json!({}), Value::Null, json!([1]), json!("READONLY_ADMIN"), json!({"$set": []})] {
            assert!(p(bad, json!(false)).is_err());
        }
        assert!(READS.iter().all(|m| !m.ends_with("update") && !m.ends_with("delete") && !m.ends_with("create")));
    }

    #[test]
    fn what_truenas_says() {
        assert_eq!(plain("Pool <b>tank</b> is\n<a href=\"x\">full</a>"), "Pool tank is full");
        let l = alerts(&json!([
            {"uuid": "a", "level": "CRITICAL", "klass": "SMART", "formatted": "<i>sda</i> meurt", "text": "x", "dismissed": false, "datetime": {"$date": 5000}},
            {"uuid": "b", "level": "WARNING", "text": "w", "dismissed": true},
            {"uuid": "c", "level": "INFO", "text": "i", "dismissed": false},
            {"uuid": "d", "level": "<b>", "text": "i"},
        ]));
        assert_eq!(l.len(), 1);
        assert_eq!((&l[0]["text"], &l[0]["at"], &l[0]["rank"]), (&json!("sda meurt"), &json!(5), &json!(4)));
        let v = live(
            &json!({"cpu": {"cpu": {"usage": 12.5, "temp": 41.0}}, "memory": {"physical_memory_total": 100, "physical_memory_available": 30, "arc_size": 50},
            "interfaces": {"enp1s0": {"link_state": "LINK_STATE_UP", "received_bytes_rate": 10.0, "sent_bytes_rate": 5.0}, "enp2s0": {"link_state": "LINK_STATE_DOWN"}}}),
        );
        assert_eq!((&v["cpu"], &v["memory"]["used"], &v["net"]["in"]), (&json!(12.5), &json!(20.0), &json!(10.0)));
        assert!(live(&Value::Null)["memory"].is_null());
        assert_eq!(short("éééé", 2), "éé…");
    }

    const FULL: &str = "infra-ro:1-lecture";

    /// Une imitation de TrueNAS : vrai TLS, vrai WebSocket. Rend son adresse, son
    /// empreinte, et la liste de ce qu'on lui demande.
    async fn fake(roles: Value, old_version: bool) -> (String, Trust, Arc<Mutex<Vec<String>>>) {
        let k = x509::Key::generate();
        let cert = x509::issue_root(&k, "truenas", "test", now() - 60, now() + 3600).unwrap();
        let pkcs8 = k.pkcs8.clone();
        let cfg = tls::own_server(&cert, &pkcs8).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("https://{}", tcp.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = tcp.accept().await {
                let Ok(s) = TlsAcceptor::from(cfg.clone()).accept(s).await else { continue };
                let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { continue };
                while let Some(Ok(Message::Text(t))) = ws.next().await {
                    let q: Value = serde_json::from_str(&t).unwrap();
                    let m = q["method"].as_str().unwrap();
                    log.lock().unwrap().push(m.to_owned());
                    let r = match m {
                        "auth.login_ex" if q["params"][0]["api_key"] == "1-lecture" => {
                            json!({"response_type": "SUCCESS", "user_info": {"privilege": {"roles": roles, "web_shell": false}}})
                        }
                        "auth.login_ex" => json!({"response_type": "AUTH_ERR"}),
                        "system.info" => {
                            json!({"version": "25.10.1", "hostname": "nas", "physmem": 100, "model": "N100", "cores": 4, "loadavg": [0.5], "uptime_seconds": 60.5})
                        }
                        "pool.query" => json!([{"name": "tank", "status": "DEGRADED", "healthy": false, "size": 200, "allocated": 50, "scan": null}]),
                        "disk.query" => {
                            json!([{"name": "sda", "model": "WD", "size": 200, "type": "HDD", "pool": "tank", "serial": "SECRET", "passwd": "SECRET"}])
                        }
                        "disk.temperatures" => json!({"sda": 38, "sdz": 1}),
                        "alert.list" => json!([]),
                        "core.subscribe" if !old_version => {
                            let e = json!({"jsonrpc": "2.0", "method": "collection_update", "params": {"msg": "added", "collection": LIVE,
                                "fields": {"cpu": {"cpu": {"usage": 7.0}}, "memory": {"physical_memory_total": 100, "physical_memory_available": 60, "arc_size": 10}}}});
                            ws.send(Message::Text(e.to_string().into())).await.unwrap();
                            json!("abonnement")
                        }
                        _ => {
                            let e = json!({"jsonrpc": "2.0", "id": q["id"], "error": {"code": -32601, "message": "Method does not exist"}});
                            ws.send(Message::Text(e.to_string().into())).await.unwrap();
                            continue;
                        }
                    };
                    ws.send(Message::Text(json!({"jsonrpc": "2.0", "id": q["id"], "result": r}).to_string().into())).await.unwrap();
                }
            }
        });
        (at, Trust::Pinned(x509::fingerprint(&cert)), asked)
    }

    #[tokio::test]
    async fn reads_an_imitation() {
        let (at, trust, asked) = fake(json!({"$set": ["READONLY_ADMIN", "POOL_READ"]}), false).await;
        test(&at, &trust, FULL).await.unwrap();
        let (v, curves) = collect(&at, &trust, FULL, &Map::new()).await.unwrap();
        assert_eq!((&v["pools"][0]["status"], &v["disks"][0]["temp"], &v["cpu"]), (&json!("DEGRADED"), &json!(38.0), &json!(7.0)));
        assert_eq!((&v["memory"]["used"], &v["system"]["uptime"]), (&json!(30.0), &json!(60)));
        assert!(!v.to_string().contains("SECRET") && v["temps"]["sdz"].is_null());
        assert!(curves.contains(&("pool:tank".into(), 25.0)) && curves.contains(&("mem".into(), 30.0)));
        // Juste après : ni les températures ni la mise à jour ne sont redemandées.
        asked.lock().unwrap().clear();
        let (again, _) = collect(&at, &trust, FULL, v.as_object().unwrap()).await.unwrap();
        assert_eq!(again["disks"][0]["temp"], 38.0);
        let l = asked.lock().unwrap().clone();
        assert!(!l.iter().any(|m| m == "disk.temperatures" || m == "update.status"));
        assert!(l.iter().all(|m| m == "auth.login_ex" || READS.contains(&m.as_str())), "{l:?}");
    }

    #[tokio::test]
    async fn refuses_what_it_should() {
        let why = |r: Result<Value, BoxError>| r.unwrap_err().to_string();
        // Une clé qui peut écrire : refusée, et rien d'autre n'est demandé.
        let (at, trust, asked) = fake(json!(["READONLY_ADMIN", "POOL_WRITE"]), false).await;
        assert_eq!(why(test(&at, &trust, FULL).await), "write_rights:POOL_WRITE");
        assert!(collect(&at, &trust, FULL, &Map::new()).await.unwrap_err().to_string().starts_with("write_rights"));
        assert!(asked.lock().unwrap().iter().all(|m| m == "auth.login_ex"));
        let (at, trust, asked) = fake(json!(["READONLY_ADMIN"]), true).await;
        assert_eq!(why(test(&at, &trust, "infra-ro:fausse").await), "key_refused");
        // Mauvais certificat, ou sans chiffrement : la clé ne part pas.
        asked.lock().unwrap().clear();
        assert!(test(&at, &Trust::Pinned("ab".repeat(32)), FULL).await.is_err());
        assert_eq!(why(test(&at.replace("https", "http"), &trust, FULL).await), "bad_url");
        assert!(asked.lock().unwrap().is_empty());
        // Une version qui ne connaît pas tout donne quand même l'essentiel.
        let (v, _) = collect(&at, &trust, FULL, &Map::new()).await.unwrap();
        assert!(v["cpu"].is_null() && v["pools"][0]["name"] == "tank");
    }
}
