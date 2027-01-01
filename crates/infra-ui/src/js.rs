// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Fonctions de `glue.js`. Les erreurs du navigateur deviennent du texte.
use wasm_bindgen::prelude::*;

#[wasm_bindgen(module = "/src/glue.js")]
extern "C" {
    pub fn nonce() -> String;
    pub fn encode(s: &str) -> String;
    pub fn now() -> f64;
    /// Le navigateur, tel qu'il se présente.
    pub fn agent() -> String;
    pub fn device() -> String;
    pub fn utc_offset() -> i32;
    pub fn when(t: f64, lang: &str) -> String;
    pub fn file_name(id: &str) -> String;
    pub fn file_size(id: &str) -> f64;
    /// Garde le fichier choisi dans la case `from` sous un autre nom.
    pub fn file_keep(from: &str, to: &str);
    pub fn file_drop(id: &str);
    /// Date ISO en secondes ; NaN si illisible.
    pub fn stamp(s: &str) -> f64;
    pub fn day(s: f64) -> String;
    pub fn events(cb: &Closure<dyn FnMut(String)>);
    pub fn push_state() -> String;
    pub fn remember(k: &str, v: &str);
    pub fn recall(k: &str) -> String;
    pub fn look(s: &str);
    fn steps(el: &leptos::web_sys::Element) -> Vec<f64>;
    pub fn hold(el: &leptos::web_sys::Element, id: i32);
    pub fn narrow() -> bool;
    pub fn clock(lang: &str) -> String;
    /// À poser à côté de cet élément : le petit menu.
    pub fn place(at: &str);
    pub fn reveal(at: &str);
    pub fn coarse() -> bool;
    fn frame_of(el: &leptos::web_sys::Element) -> Vec<f64>;
    fn under_at(x: f64, y: f64) -> Vec<f64>;
    fn span_of(el: &leptos::web_sys::Element) -> Vec<f64>;
    #[wasm_bindgen(catch)]
    pub async fn sha256(s: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn sha256_b64(s: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn http(method: &str, url: &str, headers: &str, body: Option<String>) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn passkey_create(options: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn passkey_get(rp: &str, challenge: &str, allow: &str) -> Result<JsValue, JsValue>;
    /// Abandonne la demande de passkey en cours, s'il y en a une.
    pub fn passkey_stop();
    pub fn new_salt() -> String;
    #[wasm_bindgen(catch)]
    pub async fn password_proof(password: &str, salt: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn key_create(rp: &str, challenge: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn key_sign(sealed: &str, rp: &str, challenges: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn key_reseal(sealed: &str, password: &str, salt: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn session_new() -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn session_sign(s: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn file_text(id: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn tar_names(id: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn file_sha(id: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn file_send(id: &str, url: &str, headers: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn push_subscribe(key: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn copy(s: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn term_open(id: &str, url: &str, cb: &Closure<dyn FnMut(String)>) -> Result<JsValue, JsValue>;
    pub fn term_close(id: &str);
    pub fn term_focus(id: &str);
    /// Descend les journaux à leur dernière ligne.
    pub fn log_end(id: &str);
    #[wasm_bindgen(catch)]
    pub async fn image_file(id: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    pub async fn image_data(kind: &str, data: &str) -> Result<JsValue, JsValue>;
    pub fn save_file(name: &str, text: &str);
    pub fn image_url(data: &str) -> String;
}

/// Résultat texte d'une promesse. Le nom de l'erreur (`NotAllowedError`…)
/// sert de code, traduit par `explain`.
pub fn text(r: Result<JsValue, JsValue>) -> Result<String, String> {
    r.map(|v| v.as_string().unwrap_or_default()).map_err(|e| {
        let name = js_get(&e, "name");
        if name.is_empty() || name == "Error" || name == "TypeError" { js_get(&e, "message") } else { name }
    })
}

fn js_get(e: &JsValue, k: &str) -> String {
    leptos::web_sys::js_sys::Reflect::get(e, &k.into()).ok().and_then(|v| v.as_string()).unwrap_or_default()
}

/// Bord gauche et largeur d'un élément à l'écran.
pub fn span(el: &leptos::web_sys::Element) -> Option<(f64, f64)> {
    let v = span_of(el);
    Some((*v.first()?, *v.get(1).filter(|w| **w > 0.0)?))
}

/// Pas de la grille de l'accueil, en pixels.
pub fn grid(el: &leptos::web_sys::Element) -> Option<(f64, f64)> {
    let v = steps(el);
    Some((*v.first().filter(|w| **w > 1.0)?, *v.get(1).filter(|h| **h > 1.0)?))
}

/// Gauche, haut, largeur et hauteur à l'écran.
pub fn frame(el: &leptos::web_sys::Element) -> Option<[f64; 4]> {
    frame_of(el).try_into().ok().filter(|f: &[f64; 4]| f[2] > 1.0 && f[3] > 1.0)
}

/// Le bloc sous ce point : son numéro, et le cadre de sa grille.
pub fn under(x: f64, y: f64) -> Option<(u32, [f64; 4])> {
    let v = under_at(x, y);
    let id = u32::try_from(v.first().map(|i| *i as i64)?).ok()?;
    Some((id, v.get(1..5)?.try_into().ok()?))
}
