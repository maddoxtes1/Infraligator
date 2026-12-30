// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le catalogue Apps d'Unraid, lu seulement quand quelqu'un l'ouvre et gardé en
//! mémoire. Le même fichier que celui de Community Applications.
use crate::app::App;
use infra_common::http::{BoxError, get_public};
use infra_common::util::now;
use infra_proto::catalog::Catalog;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const FEED: &str = "https://raw.githubusercontent.com/Squidly271/AppFeed/master/applicationFeed.json";
/// 26 Mo fin 2026.
const MAX: usize = 80 << 20;
const FRESH: i64 = 12 * 3600;

static KEPT: Mutex<Option<(i64, Arc<Catalog>)>> = Mutex::const_new(None);

/// Le verrou tient pendant la lecture : deux personnes n'en lancent qu'une.
async fn catalog(app: &App) -> Result<Arc<Catalog>, BoxError> {
    let mut k = KEPT.lock().await;
    if let Some((at, c)) = &*k
        && now() - at < FRESH
    {
        return Ok(c.clone());
    }
    let from = app.cfg.apps.as_deref().unwrap_or(FEED);
    let read = async {
        let raw = if from.starts_with('/') {
            std::fs::read(from)?
        } else {
            tokio::time::timeout(Duration::from_secs(180), get_public(from, MAX)).await.map_err(|_| "délai dépassé")??.body
        };
        let c = tokio::task::spawn_blocking(move || Catalog::read(&raw)).await?.map_err(|_| "catalogue illisible")?;
        if c.apps.is_empty() { Err("catalogue vide".into()) } else { Ok(Arc::new(c)) }
    };
    match read.await {
        Ok(c) => {
            *k = Some((now(), c.clone()));
            Ok(c)
        }
        // L'ancien vaut mieux que rien.
        Err(e) => k.as_ref().map(|k| k.1.clone()).ok_or(e),
    }
}

pub async fn search(app: &App, q: &str, cat: &str) -> Result<Value, BoxError> {
    Ok(catalog(app).await?.search(q, cat, 60))
}

pub async fn view(app: &App, id: &str) -> Result<Value, BoxError> {
    catalog(app).await?.view(id.parse()?).ok_or_else(|| "not_found".into())
}
