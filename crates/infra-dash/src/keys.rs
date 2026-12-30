// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Qui s'est servi de quelle clé : date, adresse, appareil, action et résultat,
//! refus compris. Une adresse jamais vue, ou des refus répétés, donnent une
//! alerte. Rien ici ne donne un droit : les machines vérifient elles-mêmes.
use crate::app::App;
use infra_common::http::BoxError;
use infra_common::util::now;
use infra_common::warn;
use infra_proto::envelope::Envelope;
use serde_json::{Value, json};

/// Refus en 10 minutes avant une alerte.
const MANY: i64 = 5;
const WINDOW: i64 = 600;

/// D'où vient une demande.
#[derive(Clone)]
pub struct Who {
    pub ip: String,
    pub session: i64,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Outcome {
    Done,
    /// La clé était bonne, l'action n'a pas marché.
    Failed,
    Refused,
}

/// Clé annoncée par une enveloppe. Pas encore vérifiée.
pub fn claimed(env: &Envelope) -> &str {
    env.proof.key_id()
}

fn device(app: &App, session: i64) -> String {
    let r = app.db.one("SELECT agent FROM sessions WHERE id=?1", [session]).ok().flatten();
    r.and_then(|r| r["agent"].as_str().map(str::to_owned)).unwrap_or_default()
}

/// Note un usage. `machine` vide : le dashboard lui-même.
pub fn used(app: &App, who: &Who, key: &str, machine: &str, action: &str, target: &str, how: Outcome) {
    if let Err(e) = write(app, who, key, machine, action, target, how) {
        warn!("usage de clé non noté", "error": e.to_string());
    }
}

fn write(app: &App, who: &Who, key: &str, machine: &str, action: &str, target: &str, how: Outcome) -> Result<(), BoxError> {
    // Un nom inventé ne remplit pas la base.
    if app.signers()?.get(key).is_none() {
        return Ok(());
    }
    let (ip, dev, t) = (&who.ip, device(app, who.session), now());
    let known =
        app.db.one("SELECT COUNT(*) AS n, COALESCE(SUM(ip=?2),0) AS here FROM key_uses WHERE key=?1 AND result<>'refused'", (key, ip))?.unwrap_or_default();
    let cut = |s: &str| s.chars().take(200).collect::<String>();
    let result = match how {
        Outcome::Done => "done",
        Outcome::Failed => "failed",
        Outcome::Refused => "refused",
    };
    app.db.run(
        "INSERT INTO key_uses(key,at,ip,device,machine,action,target,result) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        (key, t, ip, &dev, cut(machine), cut(action), cut(target), result),
    )?;
    let name = label(app, key);
    if how == Outcome::Refused {
        let n = app.db.one("SELECT COUNT(*) AS n FROM key_uses WHERE key=?1 AND result='refused' AND at>?2", (key, t - WINDOW))?.unwrap_or_default();
        // Une seule alerte par série : au cinquième, puis tous les vingt.
        if n["n"].as_i64().is_some_and(|n| n == MANY || (n > MANY && n % 20 == 0)) {
            let ti = app.tr(format!("Clé « {name} » : refus répétés"), format!("Key \"{name}\": repeated refusals"));
            let bo = app.tr(
                format!("{} refus en 10 minutes, le dernier depuis {ip}. Si ce n'est pas toi, bloque ou change cette clé.", n["n"]),
                format!("{} refusals in 10 minutes, the last one from {ip}. If this is not you, block or change this key.", n["n"]),
            );
            crate::alerts::event(app, "dashboard", crate::alerts::HIGH, &ti, &bo, "/settings/security");
        }
    } else if known["n"].as_i64() > Some(0) && known["here"] == 0 {
        let ti = app.tr(format!("Clé « {name} » utilisée depuis une nouvelle adresse"), format!("Key \"{name}\" used from a new address"));
        let bo = app.tr(
            format!("{ip} — {dev}. Si ce n'est pas toi, bloque ou change cette clé."),
            format!("{ip} — {dev}. If this is not you, block or change this key."),
        );
        crate::alerts::event(app, "dashboard", crate::alerts::HIGH, &ti, &bo, "/settings/security");
    }
    Ok(())
}

/// Nom donné à la clé, sinon son identifiant.
pub fn label(app: &App, key: &str) -> String {
    app.db.setting("signer_labels").and_then(|l| l[key].as_str().map(str::to_owned)).unwrap_or_else(|| key.to_owned())
}

/// Dernier usage de chaque clé.
pub fn last(app: &App) -> Result<Value, BoxError> {
    let l = app.db.all("SELECT key,at,ip,device,machine,action,target,result FROM key_uses WHERE id IN (SELECT MAX(id) FROM key_uses GROUP BY key)", [])?;
    Ok(Value::Object(l.into_iter().filter_map(|r| Some((r["key"].as_str()?.to_owned(), r.clone()))).collect()))
}

/// Historique d'une clé, du plus récent au plus ancien.
pub fn history(app: &App, key: &str, before: i64) -> Result<Value, BoxError> {
    let l = app
        .db
        .all("SELECT id,at,ip,device,machine,action,target,result FROM key_uses WHERE key=?1 AND (?2=0 OR id<?2) ORDER BY id DESC LIMIT 100", (key, before))?;
    Ok(json!(l))
}
