// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Installation, connexion et récupération.
use crate::core::{App, Res, app, call, text_of};
use crate::js;
use crate::text::{explain, lang, set_lang, t};
use crate::widgets::{Text, button, check, field, select};
use leptos::prelude::*;
use serde_json::{Value, json};

async fn public(path: &str, body: Value) -> Res<Value> {
    call("POST", path, json!({"content-type": "application/json"}), Some(body.to_string())).await
}

async fn create(a: App, o: &Value) -> Res<Value> {
    a.passkey(js::passkey_create(&o.to_string())).await
}

/// Clé à ajouter dans une application de codes (Google Authenticator,
/// Vaultwarden…) : en image pour un téléphone, en texte pour le reste.
fn otp_key(v: &Value) -> impl IntoView + use<> {
    let rows: Vec<String> = v["qr"].as_array().into_iter().flatten().map(text_of).collect();
    let n = rows.len() + 8;
    let mut d = String::new();
    for (y, l) in rows.iter().enumerate() {
        for (x, _) in l.chars().enumerate().filter(|c| c.1 == '1') {
            d.push_str(&format!("M{} {}h1v1h-1z", x + 4, y + 4));
        }
    }
    let label = t("Code QR à scanner", "QR code to scan");
    view! {
        <p>{t("Avec Google Authenticator ou une application du même genre : scanne cette image.", "With Google Authenticator or a similar app: scan this image.")}</p>
        <svg class="qr" viewBox=format!("0 0 {n} {n}") role="img" aria-label=label shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path d=d fill="#000"/></svg>
        <p>{t("Avec Bitwarden ou Vaultwarden : colle cette clé dans « Clé d'authentification (TOTP) ».", "With Bitwarden or Vaultwarden: paste this key into \"Authenticator key (TOTP)\".")}</p>
        <pre id="totp">{text_of(&v["secret"])}</pre>
    }
}

/// Deux passkeys dans le même gestionnaire : permis, avec ce que ça coûte.
pub fn same_place() -> impl IntoView {
    view! {
        <p class="muted small">{t("Tu n'as qu'un seul endroit, comme Bitwarden ? Ça marche aussi : enregistre-la comme un nouvel identifiant, sans remplacer celle qui y est déjà. Mais quelqu'un qui ouvre ce gestionnaire aura alors les deux : n'y garde pas le mot de passe du dashboard.", "Only have one place, such as Bitwarden? That works too: save it as a new login, without replacing the one already there. But anyone who opens that manager will then have both: do not keep the dashboard password in it.")}</p>
    }
}

fn recovery(next: RwSignal<Value>) -> impl IntoView {
    let saved = RwSignal::new(false);
    view! {
        <h1>{t("Clé de récupération", "Recovery key")}</h1>
        <p>{t("Les sauvegardes sont chiffrées avec cette clé. Elle n'est montrée qu'une fois : range-la dans ton gestionnaire de mots de passe.", "Backups are encrypted with this key. It is shown only once: store it in your password manager.")}</p>
        <pre id="recovery">{next.with(|n| text_of(&n["recovery_key"]))}</pre>
        {check(t("Je l'ai rangée", "I have stored it"), saved)}
        <button type="button" class="primary" disabled=move || !saved.get() on:click=move |_| { let _ = window().location().set_href("/welcome"); }>{t("Ouvrir le dashboard", "Open the dashboard")}</button>
    }
}

/// Accès par adresse IP : mot de passe et code à 6 chiffres.
pub fn setup_code() -> impl IntoView {
    let a = app();
    let (code, pw, pw2, otp, lg) = (Text::default(), Text::default(), Text::default(), Text::default(), RwSignal::new(lang().to_owned()));
    let (phrase, phrase2) = (Text::default(), Text::default());
    // 0 : compte, 1 : application de codes, 2 : clé de récupération.
    let step = RwSignal::new(0);
    let next = RwSignal::new(Value::Null);
    let start = move || async move {
        if pw.get_untracked() != pw2.get_untracked() {
            return Err(t("Les deux mots de passe sont différents.", "The two passwords are different.").into());
        }
        if phrase.get_untracked() != phrase2.get_untracked() {
            return Err(t("Les deux phrases secrètes sont différentes.", "The two passphrases are different.").into());
        }
        if [pw, phrase].iter().any(|p| p.get_untracked().chars().count() < 12) {
            return Err("password_short".into());
        }
        if pw.get_untracked() == phrase.get_untracked() {
            return Err(t("La phrase secrète doit être différente du mot de passe.", "The passphrase must differ from the password.").into());
        }
        let salt = js::new_salt();
        let proof = js::text(js::password_proof(&pw.get_untracked(), &salt).await)?;
        // La phrase en dernier : c'est elle qui fermera la clé de signature.
        let phrase_salt = js::new_salt();
        let phrase = js::text(js::password_proof(&phrase.get_untracked(), &phrase_salt).await)?;
        let r = public(
            "/api/setup/start",
            json!({"code": code.get_untracked(), "password": proof, "salt": salt, "phrase": phrase, "phrase_salt": phrase_salt, "lang": lg.get_untracked()}),
        )
        .await?;
        // La clé de signature naît ici ; le serveur ne la verra que chiffrée.
        let k = js::text(js::key_create(&text_of(&r["rp_id"]), &text_of(&r["challenge"])).await)?;
        let k: Value = serde_json::from_str(&k).map_err(|_| "bad_value")?;
        next.set(json!({"show": r, "key": k}));
        step.set(1);
        Ok(())
    };
    let finish = move || async move {
        let mut b = next.with_untracked(|n| n["key"].clone());
        b["code"] = json!(code.get_untracked());
        b["otp"] = json!(otp.get_untracked());
        next.set(public("/api/setup/code", b).await?);
        for f in [pw, pw2, phrase, phrase2] {
            f.set(String::new());
        }
        step.set(2);
        Ok(())
    };
    view! {
        <div class="center"><div class="card">
            {move || match step.get() {
                0 => view! {
                    <h1>{t("Installation", "Setup")}</h1>
                    <p class="muted">{t("Le code est affiché à la fin de l'installation. Pour le revoir, tape « infra-dash admin setup-code » sur le serveur. Avec Docker, il est dans les journaux.", "The code is shown at the end of the installation. To see it again, type \"infra-dash admin setup-code\" on the server. With Docker, it is in the logs.")}</p>
                    <p class="note">{t("Tu ouvres le dashboard par son adresse IP. Ça marche, mais ce n'est pas recommandé : pas de passkey possible, et tu devras taper un code et une phrase secrète. Pour utiliser un nom, relance install.sh avant de créer ton compte.", "You are opening the dashboard by its IP address. It works, but it is not recommended: passkeys are not possible, and you will have to type a code and a passphrase. To use a name, run install.sh again before creating your account.")}</p>
                    {select("Langue / Language", lg, vec![("fr".into(), "Français".into()), ("en".into(), "English".into())])}
                    {field(t("Code d'installation", "Setup code"), code, "text", "XXXX-XXXX-XXXX-XXXX")}
                    {field(t("Mot de passe (12 caractères ou plus)", "Password (12 characters or more)"), pw, "password", "")}
                    {field(t("Encore une fois", "Once more"), pw2, "password", "")}
                    {field(t("Phrase secrète pour les actions", "Passphrase for actions"), phrase, "password", "")}
                    {field(t("Phrase secrète, encore une fois", "Passphrase, once more"), phrase2, "password", "")}
                    <p class="muted small">{t("Elle sera demandée avant chaque action importante sur tes machines. Range-la bien : personne ne peut la retrouver à ta place.", "It will be asked before every important action on your machines. Store it safely: nobody can recover it for you.")}</p>
                    {button(t("Continuer", "Continue"), "primary", start)}
                }.into_any(),
                1 => view! {
                    <h1>{t("Code à 6 chiffres", "6-digit code")}</h1>
                    {next.with(|n| otp_key(&n["show"]))}
                    {field(t("Code affiché par l'application", "Code shown by the app"), otp, "otp", "123456")}
                    {button(t("Terminer", "Finish"), "primary", finish)}
                }.into_any(),
                _ => recovery(next).into_any(),
            }}
            {move || a.busy.get().then(|| view! { <p class="muted small">"…"</p> })}
        </div></div>
    }
}

/// Un champ de connexion, qui prend le curseur dès qu'il apparaît.
fn ready(label: &'static str, v: Text, otp: bool) -> impl IntoView {
    let me = NodeRef::<leptos::html::Input>::new();
    set_timeout(move || drop(me.try_get_untracked().flatten().map(|i| i.focus())), std::time::Duration::from_millis(60));
    let (kind, name, auto) = if otp { ("text", "otp", "one-time-code") } else { ("password", "password", "current-password") };
    view! {
        <label class="field"><span>{label}</span>
            <input type=kind id=name name=name autocomplete=auto inputmode=otp.then_some("numeric") node_ref=me prop:value=v on:input:target=move |e| v.set(e.target().value()) />
        </label>
    }
}

/// Mot de passe oublié, avec un code donné par la console du serveur.
fn forgotten(by_code: bool) -> impl IntoView {
    let (code, new, new2) = (Text::default(), Text::default(), Text::default());
    let go = move || async move {
        let (n, c) = (new.get_untracked(), code.get_untracked());
        if n != new2.get_untracked() {
            return Err(t("Les deux mots de passe sont différents.", "The two passwords are different.").into());
        }
        if n.chars().count() < 12 {
            return Err("password_short".into());
        }
        let b = if by_code {
            let salt = js::new_salt();
            json!({"code": c, "new": js::text(js::password_proof(&n, &salt).await)?, "salt": salt})
        } else {
            json!({"code": c, "new": n})
        };
        public("/api/recover/password", b).await?;
        let _ = window().location().reload();
        Ok(())
    };
    view! {
        <h1>{t("Mot de passe oublié", "Forgotten password")}</h1>
        {field(t("Code donné par « infra-dash admin reset-password »", "Code given by \"infra-dash admin reset-password\""), code, "text", "")}
        {field(t("Nouveau mot de passe (12 caractères ou plus)", "New password (12 characters or more)"), new, "password", "")}
        {field(t("Encore une fois", "Once more"), new2, "password", "")}
        <p class="muted small">{if by_code { t("Toutes les sessions sont fermées. Tes codes à 6 chiffres et ta phrase secrète ne changent pas.", "All sessions are closed. Your 6-digit codes and your passphrase do not change.") } else { t("Toutes les sessions sont fermées. Tes passkeys ne changent pas.", "All sessions are closed. Your passkeys do not change.") }}</p>
        {button(t("Changer le mot de passe", "Change the password"), "primary", go)}
    }
}

pub fn login_code(st: &Value) -> impl IntoView {
    let a = app();
    let (pw, otp, code) = (Text::default(), Text::default(), Text::default());
    let salt = StoredValue::new(text_of(&st["salt"]));
    let recover = RwSignal::new(false);
    let lost = RwSignal::new(false);
    let fresh = RwSignal::new(None::<Value>);
    let err = RwSignal::new(None::<String>);
    let (can_reset, forgot) = (st["reset"] == "login", st["reset"] == "password");
    // Le mot de passe, puis le code. Rien n'est vérifié entre les deux : dire
    // tout de suite si le mot de passe est bon aiderait à le deviner.
    let second = RwSignal::new(false);
    set_lang(st["lang"].as_str().unwrap_or("fr"));
    let go = move || async move {
        err.set(None);
        let r: Res<()> = async {
            let proof = js::text(js::password_proof(&pw.get_untracked(), &salt.get_value()).await)?;
            public("/api/login/code", json!({"password": proof, "otp": otp.get_untracked(), "utc_offset": js::utc_offset()})).await?;
            let _ = window().location().reload();
            Ok(())
        }
        .await;
        if r.is_err() {
            otp.set(String::new());
        }
        err.set(r.err().map(|e| explain(&e)));
        Ok(())
    };
    let start = move || async move {
        fresh.set(Some(public("/api/recover/start", json!({"code": code.get_untracked()})).await?));
        Ok(())
    };
    let finish = move || async move {
        public("/api/recover/finish", json!({"code": code.get_untracked(), "otp": otp.get_untracked()})).await?;
        a.say(t("Nouveaux codes enregistrés : connecte-toi avec le prochain.", "New codes registered: log in with the next one."));
        otp.set(String::new());
        recover.set(false);
        Ok(())
    };
    view! {
        <div class="center"><div class="card">
            {move || if lost.get() {
                forgotten(true).into_any()
            } else if recover.get() {
                view! {
                    <h1>{t("Codes perdus", "Lost codes")}</h1>
                    {move || match fresh.get() {
                        None => view! {
                            {field(t("Code donné par « infra-dash admin reset-login »", "Code given by \"infra-dash admin reset-login\""), code, "text", "")}
                            {button(t("Continuer", "Continue"), "primary", start)}
                        }.into_any(),
                        Some(v) => view! {
                            {otp_key(&v)}
                            {field(t("Code affiché par l'application", "Code shown by the app"), otp, "otp", "123456")}
                            {button(t("Terminer", "Finish"), "primary", finish)}
                        }.into_any(),
                    }}
                }.into_any()
            } else {
                view! {
                    <div>
                        <h1>"Infraligator"</h1>
                        {move || if second.get() { view! {
                            <form on:submit=move |e| { e.prevent_default(); a.run(go()); }>
                                {ready(t("Code à 6 chiffres", "6-digit code"), otp, true)}
                                <div class="row"><button class="primary" disabled=a.busy>{t("Se connecter", "Log in")}</button>
                                    <button type="button" class="link" on:click=move |_| { otp.set(String::new()); err.set(None); second.set(false) }>{t("Retour au mot de passe", "Back to password")}</button></div>
                            </form>
                        }.into_any() } else { view! {
                            <form on:submit=move |e| { e.prevent_default(); if !pw.with_untracked(String::is_empty) { second.set(true) } }>
                                {ready(t("Mot de passe", "Password"), pw, false)}
                                <button class="primary">{t("Continuer", "Continue")}</button>
                            </form>
                        }.into_any() }}
                        {move || err.get().map(|e| view! { <p class="note bad" role="alert">{e}</p> })}
                        {can_reset.then(|| view! { <p><button type="button" class="link" on:click=move |_| recover.set(true)>{t("Codes perdus", "Lost codes")}</button></p> })}
                        {forgot.then(|| view! { <p><button type="button" class="link" on:click=move |_| lost.set(true)>{t("Mot de passe oublié", "Forgotten password")}</button></p> })}
                    </div>
                }.into_any()
            }}
        </div></div>
    }
}

pub fn setup(st: &Value) -> impl IntoView + use<> {
    let a = app();
    let st = st.clone();
    let (code, pw, pw2, lg) = (Text::default(), Text::default(), Text::default(), RwSignal::new(lang().to_owned()));
    // 0 : compte, 1 : première passkey, 2 : seconde, 3 : clé de récupération.
    let step = RwSignal::new(0);
    let next = RwSignal::new(Value::Null);
    let start = move || async move {
        if pw.get_untracked() != pw2.get_untracked() {
            return Err(t("Les deux mots de passe sont différents.", "The two passwords are different.").into());
        }
        let r = public("/api/setup/start", json!({"code": code.get_untracked(), "password": pw.get_untracked(), "lang": lg.get_untracked()})).await?;
        next.set(r);
        step.set(1);
        Ok(())
    };
    let key = move || async move {
        let mut c = create(a, &next.get_untracked()).await?;
        c["code"] = json!(code.get_untracked());
        let r = public("/api/setup/passkey", c).await?;
        if r["next"].is_object() {
            next.set(r["next"].clone());
            step.set(2);
        } else {
            next.set(r);
            step.set(3);
        }
        Ok(())
    };
    view! {
        <div class="center"><div class="card">
            {move || match step.get() {
                0 => view! {
                    <h1>{t("Installation", "Setup")}</h1>
                    <p class="muted">{t("Le code est affiché à la fin de l'installation. Pour le revoir, tape « infra-dash admin setup-code » sur le serveur. Avec Docker, il est dans les journaux.", "The code is shown at the end of the installation. To see it again, type \"infra-dash admin setup-code\" on the server. With Docker, it is in the logs.")}</p>
                    {crate::device::link(&st)}
                    {select("Langue / Language", lg, vec![("fr".into(), "Français".into()), ("en".into(), "English".into())])}
                    {field(t("Code d'installation", "Setup code"), code, "text", "XXXX-XXXX-XXXX-XXXX")}
                    {field(t("Mot de passe (12 caractères ou plus)", "Password (12 characters or more)"), pw, "password", "")}
                    {field(t("Encore une fois", "Once more"), pw2, "password", "")}
                    {button(t("Continuer", "Continue"), "primary", start)}
                }.into_any(),
                1 => view! {
                    <h1>{t("Passkey n° 1 : connexion", "Passkey 1: login")}</h1>
                    <p>{t("Elle servira à ouvrir le dashboard, avec ton mot de passe. Garde-la sur ton téléphone ou ton PC.", "It will open the dashboard, along with your password. Keep it on your phone or PC.")}</p>
                    {button(t("Créer la passkey de connexion", "Create the login passkey"), "primary", key)}
                }.into_any(),
                2 => view! {
                    <h1>{t("Passkey n° 2 : signature", "Passkey 2: signing")}</h1>
                    <p>{t("C'est elle qui autorise les actions sur tes machines. Le plus sûr est de la garder ailleurs que la première, si possible sur une clé matérielle.", "This one authorises actions on your machines. The safest is to keep it somewhere other than the first, ideally on a hardware key.")}</p>
                    {same_place()}
                    {button(t("Créer la passkey de signature", "Create the signing passkey"), "primary", key)}
                }.into_any(),
                _ => recovery(next).into_any(),
            }}
            {move || a.busy.get().then(|| view! { <p class="muted small">"…"</p> })}
        </div></div>
    }
}

pub fn login(st: &Value) -> impl IntoView + use<> {
    let a = app();
    let st = st.clone();
    let (pw, code) = (Text::default(), Text::default());
    let recover = RwSignal::new(false);
    let lost = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let (can_reset, forgot) = (st["reset"] == "login", st["reset"] == "password");
    set_lang(st["lang"].as_str().unwrap_or("fr"));
    let go = move || async move {
        err.set(None);
        let r: Res<()> = async {
            let r = public("/api/login/password", json!({"password": pw.get_untracked()})).await?;
            let mut s = a.passkey(js::passkey_get(&text_of(&r["rp_id"]), &text_of(&r["challenge"]), &r["allow"].to_string())).await?;
            s["pending"] = r["pending"].clone();
            s["utc_offset"] = json!(js::utc_offset());
            public("/api/login/passkey", s).await?;
            let _ = window().location().reload();
            Ok(())
        }
        .await;
        err.set(r.err().map(|e| explain(&e)));
        Ok(())
    };
    let reset = move || async move {
        let o = public("/api/recover/start", json!({"code": code.get_untracked()})).await?;
        let mut c = create(a, &o).await?;
        c["code"] = json!(code.get_untracked());
        public("/api/recover/finish", c).await?;
        a.say(t("Nouvelle passkey enregistrée : connecte-toi.", "New passkey registered: log in."));
        recover.set(false);
        Ok(())
    };
    view! {
        <div class="center"><div class="card">
            {move || if lost.get() {
                forgotten(false).into_any()
            } else if recover.get() {
                view! {
                    <h1>{t("Passkey perdue", "Lost passkey")}</h1>
                    {field(t("Code donné par « infra-dash admin reset-login »", "Code given by \"infra-dash admin reset-login\""), code, "text", "")}
                    {button(t("Créer une nouvelle passkey de connexion", "Create a new login passkey"), "primary", reset)}
                }.into_any()
            } else {
                view! {
                    <form on:submit=move |e| { e.prevent_default(); a.run(go()); }>
                        <h1>"Infra"</h1>
                        {field(t("Mot de passe", "Password"), pw, "password", "")}
                        <button class="primary" disabled=a.busy>{t("Continuer avec ma passkey", "Continue with my passkey")}</button>
                        {move || err.get().map(|e| view! { <p class="note bad" role="alert">{e}</p> })}
                        {can_reset.then(|| view! { <p><button type="button" class="link" on:click=move |_| recover.set(true)>{t("Passkey perdue", "Lost passkey")}</button></p> })}
                        {forgot.then(|| view! { <p><button type="button" class="link" on:click=move |_| lost.set(true)>{t("Mot de passe oublié", "Forgotten password")}</button></p> })}
                        {crate::device::link(&st)}
                    </form>
                }.into_any()
            }}
        </div></div>
    }
}
