// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! État partagé, appels à l'API et signatures.
use crate::js;
use crate::text::{explain, t};
use infra_proto::action::{Action, DASHBOARD, Level, MAX_LIFETIME, required_level, requires_direct};
use infra_proto::envelope::{Delegation, DirectSig, Envelope, Proof, SignedDelegation};
use infra_proto::layout::{Links, Ui};
use infra_proto::signers::{Policy, Signer, Signers};
use infra_proto::unb64;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use wasm_bindgen::prelude::*;

pub type Res<T> = Result<T, String>;

/// Ce que la fenêtre de signature affiche, et par où revient la réponse.
#[derive(Clone)]
pub struct Ask {
    pub docs: Vec<String>,
    /// Vide : déblocage de 15 minutes plutôt qu'une action.
    pub actions: Vec<(Action, Level)>,
    /// Clés qui ont le droit de tout signer ici : (identifiant, nom).
    pub keys: Vec<(String, String)>,
    pub reply: Callback<Res<Signed>>,
}

impl Ask {
    /// Document à signer, à l'heure du clic : la fenêtre a pu rester ouverte plus
    /// longtemps que ne vit une action. Rien d'autre ne change.
    fn fresh(&self, i: usize) -> Res<String> {
        let Some((a, _)) = self.actions.get(i) else { return self.docs.get(i).cloned().ok_or_else(|| "wrong_action".into()) };
        let mut a = a.clone();
        a.iat = now();
        a.exp = a.iat + MAX_LIFETIME;
        a.canonical().map_err(|_| "bad_value".into())
    }
}

/// Une action à signer.
pub struct Wanted {
    pub agent: String,
    pub action: String,
    pub target: String,
    pub params: Value,
    pub policy: Policy,
}

#[derive(Clone)]
pub enum Signed {
    /// Un document et sa signature par action, dans l'ordre.
    Direct(Vec<(String, DirectSig)>),
    /// Enveloppe complète venue de `infra-sign`.
    Cli(Envelope),
}

#[derive(Clone, Copy)]
pub struct App {
    pub session: RwSignal<Value>,
    pub view: RwSignal<Value>,
    pub path: RwSignal<String>,
    pub toast: RwSignal<Option<String>>,
    pub ask: RwSignal<Option<Ask>>,
    pub modal: RwSignal<Option<ViewFn>>,
    /// Une requête lancée par un bouton est en cours.
    pub busy: RwSignal<bool>,
    /// Une passkey est demandée : numéro de la demande, ou 0.
    pub wait: RwSignal<u32>,
    pub delegated_until: RwSignal<i64>,
    /// Accueil et apparence, enregistrés un peu après chaque changement.
    pub ui: RwSignal<Ui>,
    /// Panneau « Apparence » ouvert.
    pub looking: RwSignal<bool>,
    /// Terminaux ouverts : ils survivent aux changements de page.
    pub terms: RwSignal<Vec<crate::term::Term>>,
    /// Fenêtres de config flottantes.
    pub panes: RwSignal<Vec<crate::win::Pane>>,
}

thread_local! {
    static DELEGATION: RefCell<Option<SignedDelegation>> = const { RefCell::new(None) };
    static FEEDS: RefCell<HashMap<String, (ArcRwSignal<Value>, f64)>> = RefCell::default();
    static WAITS: Cell<u32> = const { Cell::new(0) };
    static SKEW: RefCell<i64> = const { RefCell::new(0) };
}

pub fn app() -> App {
    expect_context()
}

/// Heure du serveur, calculée une fois à l'ouverture : l'horloge d'un téléphone
/// peut être décalée de plus que la tolérance des signatures.
pub fn now() -> i64 {
    js::now() as i64 + SKEW.with_borrow(|s| *s)
}

pub fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        v => v.to_string(),
    }
}

/// Appel brut. `headers` : objet JSON.
pub async fn call(method: &str, path: &str, headers: Value, body: Option<String>) -> Res<Value> {
    let r = js::text(js::http(method, path, &headers.to_string(), body).await).map_err(|_| "network".to_owned())?;
    reply(&r)
}

pub fn reply(r: &str) -> Res<Value> {
    let r: Value = serde_json::from_str(r).map_err(|_| "network".to_owned())?;
    let mut r = r;
    match r["status"].as_i64() {
        Some(200..=299) => Ok(r["body"].take()),
        _ => Err(r["body"]["error"].as_str().unwrap_or("network").to_owned()),
    }
}

/// Version de cette interface, livrée avec le dashboard.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

impl App {
    pub fn new() -> Self {
        let loc = window().location();
        Self {
            session: RwSignal::new(Value::Null),
            view: RwSignal::new(Value::Null),
            path: RwSignal::new(loc.pathname().unwrap_or_default()),
            toast: RwSignal::new(None),
            ask: RwSignal::new(None),
            modal: RwSignal::new(None),
            busy: RwSignal::new(false),
            wait: RwSignal::new(0),
            delegated_until: RwSignal::new(0),
            ui: RwSignal::new(Ui::default()),
            looking: RwSignal::new(false),
            terms: RwSignal::default(),
            panes: RwSignal::default(),
        }
    }

    pub fn go(&self, to: &str) {
        if let Ok(h) = window().history() {
            let _ = h.push_state_with_url(&JsValue::NULL, "", Some(to));
        }
        self.modal.set(None);
        self.path.set(to.into());
        window().scroll_to_with_x_and_y(0.0, 0.0);
    }

    pub fn say(&self, s: impl Into<String>) {
        let (t, s) = (self.toast, s.into());
        t.set(Some(s.clone()));
        set_timeout(
            move || {
                if t.get_untracked().as_deref() == Some(&s) {
                    t.set(None)
                }
            },
            std::time::Duration::from_secs(6),
        );
    }

    pub fn close(&self) {
        self.modal.set(None);
    }

    /// Lance une tâche de bouton : une seule à la fois, erreur affichée.
    pub fn run(&self, f: impl Future<Output = Res<()>> + 'static) {
        if self.busy.get_untracked() {
            return;
        }
        let me = *self;
        self.busy.set(true);
        spawn_local(async move {
            let r = f.await;
            me.busy.set(false);
            if let Err(e) = r {
                me.failed(&e);
            }
        });
    }

    pub fn failed(&self, e: &str) {
        if e == "login" {
            let _ = window().location().reload();
        }
        self.say(explain(e));
    }

    fn headers(&self) -> Value {
        json!({"x-csrf": self.session.with_untracked(|s| text_of(&s["csrf"])), "x-activity": "1", "content-type": "application/json"})
    }

    pub async fn get(&self, path: &str) -> Res<Value> {
        call("GET", path, self.headers(), None).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Res<Value> {
        call("POST", path, self.headers(), Some(body.to_string())).await
    }

    pub async fn delete(&self, path: &str) -> Res<Value> {
        call("DELETE", path, self.headers(), None).await
    }

    /// Changement de configuration : signé par la clé de session de 15 minutes,
    /// et lié à cette requête exacte (méthode, chemin, contenu).
    pub async fn config(&self, method: &str, path: &str, body: Value) -> Res<Value> {
        let raw = body.to_string();
        let sha = js::text(js::sha256(&raw).await)?;
        let env = self.sign(DASHBOARD, "dash.config", &format!("{method} {path}"), json!({"sha256": sha}), &Policy::default()).await?;
        let mut h = self.headers();
        h[infra_proto::AUTH_HEADER] = json!(js::encode(&json!(env).to_string()));
        let r = call(method, path, h, Some(raw)).await?;
        self.refresh().await;
        Ok(r)
    }

    pub async fn refresh(&self) {
        let h = json!({"x-csrf": self.session.with_untracked(|s| text_of(&s["csrf"]))});
        match call("GET", "/api/overview", h, None).await {
            Ok(v) => {
                self.follow(&text_of(&v["version"]));
                if self.view.with_untracked(|o| *o != v) {
                    self.view.set(v);
                }
            }
            Err(e) if e == "login" => self.failed(&e),
            Err(_) => {}
        }
    }

    /// Le dashboard a changé de version : un onglet resté ouvert se recharge, dès
    /// que rien n'est en cours. Une seule fois par version, jamais en boucle.
    fn follow(&self, server: &str) {
        let busy = || {
            self.busy.get_untracked()
                || self.terms.with_untracked(|l| !l.is_empty())
                || self.panes.with_untracked(|l| !l.is_empty())
                || document().query_selector(".modal,.editing,input:focus,textarea:focus").ok().flatten().is_some()
        };
        if !server.is_empty() && server != VERSION && js::recall("reloaded") != server && !busy() {
            js::remember("reloaded", server);
            let _ = window().location().reload();
        }
    }

    pub async fn load_session(&self) -> Res<()> {
        let s = call("GET", "/api/session", json!({"x-activity": "1"}), None).await?;
        SKEW.set(s["now"].as_i64().unwrap_or(0) - js::now() as i64);
        // Une forme d'une autre version : on repart de l'accueil d'origine.
        let mut ui = serde_json::from_value(s["ui"].clone()).ok().filter(Ui::valid).unwrap_or_default();
        ui.upgrade();
        self.ui.set(ui);
        self.session.set(s);
        Ok(())
    }

    /// Lecture partagée entre les blocs, relancée au plus toutes les `age` secondes.
    pub fn feed(&self, path: &str, age: f64) -> ArcRwSignal<Value> {
        let t = js::now();
        let (s, old) = FEEDS.with_borrow_mut(|f| {
            if f.len() > 400 {
                f.retain(|_, x| t - x.1 < 300.0);
            }
            let e = f.entry(path.to_owned()).or_insert_with(|| (ArcRwSignal::new(Value::Null), 0.0));
            let old = t - e.1 >= age;
            if old {
                e.1 = t;
            }
            (e.0.clone(), old)
        });
        if old {
            let (me, path, out) = (*self, path.to_owned(), s.clone());
            spawn_local(async move {
                if let Ok(v) = call("GET", &path, me.quiet(), None).await
                    && out.with_untracked(|o| *o != v)
                {
                    out.set(v);
                }
            });
        }
        s
    }

    /// Une lecture automatique ne compte pas comme une activité.
    fn quiet(&self) -> Value {
        json!({"x-csrf": self.session.with_untracked(|s| text_of(&s["csrf"]))})
    }

    /// Change l'accueil ou l'apparence, puis l'enregistre peu après.
    pub fn change_ui(&self, f: impl FnOnce(&mut Ui)) {
        let me = *self;
        self.ui.update(f);
        let mine = self.ui.get_untracked();
        set_timeout(
            move || {
                // Un changement plus récent s'en chargera.
                if me.ui.with_untracked(|u| *u != mine) {
                    return;
                }
                spawn_local(async move {
                    if let Err(e) = call("PUT", "/api/ui", me.headers(), Some(json!(mine).to_string())).await {
                        me.failed(&e);
                    }
                });
            },
            std::time::Duration::from_millis(700),
        );
    }

    pub fn links(&self) -> Links {
        self.view.with(|v| serde_json::from_value(v["links"].clone()).unwrap_or_default())
    }

    // --- signatures ---------------------------------------------------------

    /// Signe une action. Courante : clé de session. Sensible ou critique :
    /// passkey à chaque fois, après affichage de l'action exacte.
    pub async fn sign(&self, agent: &str, action: &str, target: &str, params: Value, policy: &Policy) -> Res<Envelope> {
        let l = self.sign_all(vec![Wanted { agent: agent.into(), action: action.into(), target: target.into(), params, policy: policy.clone() }]).await?;
        l.into_iter().next().ok_or_else(|| "unknown_action".into())
    }

    /// Plusieurs actions d'un coup : une seule fenêtre, qui les montre toutes.
    pub async fn sign_all(&self, list: Vec<Wanted>) -> Res<Vec<Envelope>> {
        let mut out: Vec<Option<Envelope>> = Vec::new();
        let mut ask: Vec<(usize, String, Action, Level)> = Vec::new();
        for (i, w) in list.into_iter().enumerate() {
            let level = required_level(&w.action, &w.params, &w.policy).ok_or("unknown_action")?;
            let direct = requires_direct(&w.action, level);
            // La clé de session d'abord : l'action porte l'heure de sa signature.
            let delegation = if direct { None } else { Some(self.delegation(&w, level).await?) };
            let a = Action::new(&w.agent, &w.action, &w.target, w.params, &js::nonce(), now());
            let doc = a.canonical().map_err(|_| "bad_value")?;
            out.push(match delegation {
                Some(delegation) => {
                    let signature = js::text(js::session_sign(&doc).await)?;
                    Some(Envelope { action: doc, proof: Proof::Delegated { delegation, signature } })
                }
                None => {
                    ask.push((i, doc, a, level));
                    None
                }
            });
        }
        if !ask.is_empty() {
            let keys = self.able(|k| ask.iter().all(|x| k.may(&x.2.agent, &x.2.action, &x.2.params, x.3)));
            match self.dialog(keys, ask.iter().map(|x| x.1.clone()).collect(), ask.iter().map(|x| (x.2.clone(), x.3)).collect()).await? {
                Signed::Direct(l) if l.len() == ask.len() => {
                    for ((i, ..), (doc, s)) in ask.into_iter().zip(l) {
                        out[i] = Some(Envelope { action: doc, proof: Proof::Direct(s) });
                    }
                }
                Signed::Cli(e) if ask.len() == 1 => {
                    // La bonne action, aux heures près (rafraîchies par l'outil).
                    let (i, _, a, _) = &ask[0];
                    let mut b = Action::parse(&e.action).map_err(|_| "wrong_action")?;
                    (b.iat, b.exp) = (a.iat, a.exp);
                    if b != *a {
                        return Err("wrong_action".into());
                    }
                    out[*i] = Some(e);
                }
                _ => return Err("wrong_action".into()),
            }
        }
        out.into_iter().collect::<Option<Vec<_>>>().ok_or_else(|| "wrong_action".into())
    }

    /// Clés de ce navigateur qui conviennent : ni bloquées, ni terminées.
    fn able(&self, f: impl Fn(&Signer) -> bool) -> Vec<(String, String)> {
        let l = self.signers().map(|s| s.signers).unwrap_or_default();
        let here = self.sign_passkeys();
        let name = |id: &str| {
            self.session.with_untracked(|s| {
                s["signers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|k| k["id"] == id)
                    .map(|k| text_of(&k["label"]))
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| id.to_owned())
            })
        };
        l.iter().filter(|k| !k.closed(now()) && here.iter().any(|h| h.0 == k.id) && f(k)).map(|k| (k.id.clone(), name(&k.id))).collect()
    }

    /// Toutes les clés à phrase secrète, pour en changer une.
    pub fn phrase_keys(&self) -> Vec<(String, String)> {
        self.able(|_| true)
    }

    /// Une clé de ce navigateur peut gérer les autres.
    pub fn can_manage(&self, p: &Policy) -> bool {
        !p.critical_requires_cli && !self.able(Signer::full).is_empty()
    }

    /// Clé qui a débloqué les 15 minutes en cours.
    pub fn unlocked_by(&self) -> Option<String> {
        DELEGATION.with_borrow(|d| d.as_ref().map(|d| d.sig.key_id().to_owned()))
    }

    pub fn forget_delegation(&self) {
        DELEGATION.set(None);
        self.delegated_until.set(0);
    }

    async fn delegation(&self, w: &Wanted, level: Level) -> Res<SignedDelegation> {
        let keys = self.able(|k| k.may(&w.agent, &w.action, &w.params, level));
        // La clé qui a débloqué ces 15 minutes n'a peut-être pas ce droit-là.
        if self.delegated_until.get_untracked() > now() + 20
            && let Some(d) = DELEGATION.with_borrow(Clone::clone)
            && keys.iter().any(|k| k.0 == d.sig.key_id())
        {
            return Ok(d);
        }
        let key = js::text(js::session_new().await)?;
        let d = Delegation::new(&key, &js::nonce(), now());
        let doc = d.canonical().map_err(|_| "bad_value")?;
        let Signed::Direct(l) = self.dialog(keys, vec![doc], vec![]).await? else { return Err("wrong_action".into()) };
        let (delegation, sig) = l.into_iter().next().ok_or("wrong_action")?;
        let s = SignedDelegation { delegation, sig };
        DELEGATION.set(Some(s.clone()));
        self.delegated_until.set(d.exp);
        Ok(s)
    }

    /// Oublie la clé de 15 minutes et ferme tous les terminaux.
    pub fn lock(&self) {
        self.forget_delegation();
        crate::term::close_all(*self);
    }

    async fn dialog(&self, keys: Vec<(String, String)>, docs: Vec<String>, actions: Vec<(Action, Level)>) -> Res<Signed> {
        let ask = self.ask;
        // Les fenêtres flottantes laissent lancer deux choses à la fois. Une demande
        // ne remplace jamais celle déjà à l'écran : on signerait autre chose que ce
        // qu'on vient de lire.
        if ask.with_untracked(Option::is_some) {
            return Err(t("Réponds d'abord à la signature déjà ouverte, puis recommence.", "First answer the signature already open, then start again.").into());
        }
        let slot: Rc<RefCell<Option<Resolve>>> = Rc::default();
        let s2 = slot.clone();
        let p = leptos::web_sys::js_sys::Promise::new(&mut |ok, _| *s2.borrow_mut() = Some(ok));
        let out = RwSignal::new_local(None::<Res<Signed>>);
        let resolve = StoredValue::new_local(slot.borrow_mut().take());
        let reply = Callback::new(move |r: Res<Signed>| {
            ask.set(None);
            out.set(Some(r));
            resolve.with_value(|f| {
                if let Some(f) = f {
                    let _ = f.call0(&JsValue::NULL);
                }
            });
        });
        ask.set(Some(Ask { docs, actions, keys, reply }));
        let _ = wasm_bindgen_futures::JsFuture::from(p).await;
        out.get_untracked().unwrap_or_else(|| Err("cancelled".into()))
    }

    /// Clés de signature de type passkey : (identifiant, credential).
    pub fn sign_passkeys(&self) -> Vec<(String, String)> {
        self.session.with_untracked(|s| {
            s["signers"].as_array().into_iter().flatten().filter_map(|k| Some((k["id"].as_str()?.to_owned(), k["credential"].as_str()?.to_owned()))).collect()
        })
    }

    /// Attend une passkey, en le montrant à l'écran tout du long.
    pub async fn passkey(&self, f: impl Future<Output = Result<JsValue, JsValue>>) -> Res<Value> {
        let n = WAITS.get() + 1;
        WAITS.set(n);
        self.wait.set(n);
        let r = js::text(f.await);
        // Une demande remplacée par une autre ne cache pas la nouvelle.
        if self.wait.get_untracked() == n {
            self.wait.set(0);
        }
        serde_json::from_str(&r?).map_err(|_| "bad_passkey".into())
    }

    pub async fn passkey_sign(&self, q: &Ask) -> Res<Vec<(String, DirectSig)>> {
        let mut out = Vec::new();
        for i in 0..q.docs.len() {
            let d = q.fresh(i)?;
            let s = self.passkey_one(&d, &q.keys).await?;
            out.push((d, s));
        }
        Ok(out)
    }

    async fn passkey_one(&self, doc: &str, able: &[(String, String)]) -> Res<DirectSig> {
        let keys: Vec<(String, String)> = self.sign_passkeys().into_iter().filter(|k| able.iter().any(|a| a.0 == k.0)).collect();
        let allow: Vec<&str> = keys.iter().map(|k| k.1.as_str()).collect();
        let ch = js::text(js::sha256_b64(doc).await)?;
        let rp = self.session.with_untracked(|s| text_of(&s["rp_id"]));
        let r = self.passkey(js::passkey_get(&rp, &ch, &json!(allow).to_string())).await?;
        let g = |k: &str| text_of(&r[k]);
        let key_id = keys.iter().find(|k| k.1 == g("credential")).ok_or("bad_passkey")?.0.clone();
        Ok(DirectSig::Webauthn { key_id, authenticator_data: g("authenticator_data"), client_data_json: g("client_data_json"), signature: g("signature") })
    }

    /// Accès par IP : code à 6 chiffres et phrase secrète au lieu des passkeys.
    pub fn by_code(&self) -> bool {
        self.session.with_untracked(|s| s["mode"] == "code")
    }

    /// Clé de signature, toujours chiffrée. La phrase secrète reste ici.
    async fn sealed_key(&self, key: &str, phrase: &str) -> Res<Value> {
        let salt = self
            .session
            .with_untracked(|s| s["signers"].as_array().into_iter().flatten().find(|k| k["id"] == key).map(|k| text_of(&k["salt"])))
            .unwrap_or_default();
        let proof = js::text(js::password_proof(phrase, &salt).await)?;
        self.post("/api/sign-key", json!({"key": key, "phrase": proof})).await
    }

    pub async fn phrase_sign(&self, q: &Ask, key: &str, phrase: &str) -> Res<Vec<(String, DirectSig)>> {
        let key_id = key.to_owned();
        let sealed = self.sealed_key(key, phrase).await?;
        let docs = (0..q.docs.len()).map(|i| q.fresh(i)).collect::<Res<Vec<_>>>()?;
        let mut ch = Vec::new();
        for d in &docs {
            ch.push(js::text(js::sha256_b64(d).await)?);
        }
        let rp = self.session.with_untracked(|s| text_of(&s["rp_id"]));
        let r: Vec<Value> = serde_json::from_str(&js::text(js::key_sign(&sealed.to_string(), &rp, &json!(ch).to_string()).await)?).unwrap_or_default();
        Ok(docs
            .into_iter()
            .zip(&r)
            .map(|(d, r)| {
                let s = DirectSig::Webauthn {
                    key_id: key_id.clone(),
                    authenticator_data: text_of(&r["authenticator_data"]),
                    client_data_json: text_of(&r["client_data_json"]),
                    signature: text_of(&r["signature"]),
                };
                (d, s)
            })
            .collect())
    }

    pub async fn change_password(&self, current: &str, otp: &str, new: &str) -> Res<()> {
        if new.chars().count() < 12 {
            return Err("password_short".into());
        }
        let old = self.session.with_untracked(|s| text_of(&s["salt"]));
        let current = js::text(js::password_proof(current, &old).await)?;
        let salt = js::new_salt();
        let new = js::text(js::password_proof(new, &salt).await)?;
        self.post("/api/password", json!({"password": current, "otp": otp, "new": new, "salt": salt})).await.map(|_| ())
    }

    pub async fn change_phrase(&self, key: &str, current: &str, new: &str) -> Res<()> {
        if new.chars().count() < 12 {
            return Err("password_short".into());
        }
        let sealed = self.sealed_key(key, current).await?;
        let r: Value = serde_json::from_str(&js::text(js::key_reseal(&sealed.to_string(), new, &js::new_salt()).await)?).unwrap_or_default();
        self.post("/api/phrase", r).await?;
        self.load_session().await
    }

    pub fn machine(&self, id: &str) -> Option<Value> {
        self.view.with(|v| v["machines"].as_array().into_iter().flatten().find(|m| m["id"] == id).cloned())
    }

    /// Politique annoncée par la machine : décide seulement de la fenêtre à
    /// montrer. C'est l'agent qui tranche.
    pub async fn fresh_policy(&self, id: &str) -> Policy {
        // Les règles viennent peut-être de changer : la page peut avoir du retard.
        self.refresh().await;
        self.policy(id)
    }

    /// Le nom à montrer d'une version d'Infraligator : en test, ou vérifiée.
    pub fn release(&self, v: &str) -> String {
        let known: Option<Vec<String>> = self.view.with(|x| serde_json::from_value(x["verified"].clone()).ok());
        infra_proto::version::name(v, known.as_deref())
    }

    /// Vérifiée (`true`), en test (`false`), ou `None` : version d'avant les
    /// builds, ou aucune liste lue.
    pub fn known(&self, v: &str) -> Option<bool> {
        infra_proto::version::split(v)?;
        self.view.with(|x| x["verified"].as_array().map(|l| l.iter().any(|x| x == v)))
    }

    pub fn policy(&self, id: &str) -> Policy {
        self.view.with_untracked(|v| {
            v["machines"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|m| m["id"] == id)
                .and_then(|m| serde_json::from_value(m["live"]["data"]["health"]["policy"].clone()).ok())
                .unwrap_or_default()
        })
    }

    pub async fn send(&self, id: &str, action: &str, target: &str, params: Value) -> Res<Value> {
        let env = self.sign(id, action, target, params, &self.fresh_policy(id).await).await?;
        self.post(&format!("/api/machines/{id}/action"), json!(env)).await
    }

    /// Lecture protégée sur un agent (journaux, statistiques, audit).
    pub async fn read(&self, id: &str, path: &str) -> Res<Value> {
        let env = self.sign(id, "read", path, json!({}), &self.fresh_policy(id).await).await?;
        let mut h = self.headers();
        h[infra_proto::AUTH_HEADER] = json!(js::encode(&json!(env).to_string()));
        call("GET", &format!("/api/machines/{id}{path}"), h, None).await
    }

    pub fn signers(&self) -> Res<Signers> {
        self.session.with_untracked(|s| serde_json::from_value(s["signers_doc"].clone())).map_err(|_| "bad_value".into())
    }
}

type Resolve = leptos::web_sys::js_sys::Function;

pub fn parse_cli(s: &str) -> Option<Envelope> {
    serde_json::from_slice(&unb64(s.trim())?).ok()
}
