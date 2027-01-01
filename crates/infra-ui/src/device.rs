// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! « Ajouter cet appareil » : installe une fois l'autorité du dashboard, pour
//! que le navigateur reconnaisse son nom interne et accepte les passkeys.
use crate::js;
use crate::text::t;
use leptos::prelude::*;
use serde_json::Value;

const FILE: &str = "/api/infraligator.crt";

fn guess() -> &'static str {
    let ua = js::agent();
    [("Android", "android"), ("iPhone", "ios"), ("iPad", "ios"), ("Windows", "windows"), ("Macintosh", "mac")]
        .into_iter()
        .find(|(k, _)| ua.contains(k))
        .map_or("linux", |x| x.1)
}

/// Ce qu'il faut taper sur le serveur, jamais sur l'appareil : la commande à coller vient de là, jamais
/// de cette page, que le navigateur ne peut pas encore vérifier.
fn ask(on: &'static str) -> impl IntoView {
    view! { <pre>{format!("infra-dash device {on}")}</pre> }
}

fn file() -> impl IntoView {
    view! { <p><a class="btn primary" href=FILE download="infraligator.crt">{t("Télécharger le certificat", "Download the certificate")}</a></p> }
}

fn steps(on: &str) -> AnyView {
    match on {
        "windows" => view! {
            <ol>
                <li>{t("Sur ton PC : menu Démarrer, tape PowerShell, clic droit dessus, « Exécuter en tant qu'administrateur ».", "On your PC: Start menu, type PowerShell, right-click it, \"Run as administrator\".")}</li>
                <li>{t("Copie toute la ligne affichée par le serveur et colle-la dans cette fenêtre PowerShell, puis Entrée.", "Copy the whole line printed by the server, paste it into that PowerShell window, then press Enter.")}</li>
                <li>{t("Ferme complètement le navigateur, puis rouvre-le.", "Close the browser completely, then open it again.")}</li>
            </ol>
        }.into_any(),
        "android" => view! {
            {file()}
            <ol>
                <li>{t("Réglages › Sécurité › Autres paramètres de sécurité › Installer depuis le stockage › Certificat CA. Les noms changent un peu selon le téléphone : cherche « certificat CA » dans les réglages.", "Settings › Security › More security settings › Install from storage › CA certificate. Names vary by phone: search \"CA certificate\" in the settings.")}</li>
                <li>{t("Choisis « infraligator.crt ».", "Choose \"infraligator.crt\".")}</li>
                <li>{t("Dans « Certificats de confiance », onglet « Utilisateur », ouvre Infraligator et compare l'empreinte SHA-256. Si elle est différente, supprime-le.", "In \"Trusted credentials\", \"User\" tab, open Infraligator and compare the SHA-256 fingerprint. If it differs, remove it.")}</li>
                <li>{t("Ferme le navigateur, puis rouvre-le.", "Close the browser, then open it again.")}</li>
            </ol>
        }.into_any(),
        "ios" => view! {
            {file()}
            <ol>
                <li>{t("Ouvre cette page dans Safari et accepte le téléchargement du profil.", "Open this page in Safari and accept the profile download.")}</li>
                <li>{t("Réglages › Profil téléchargé › Plus de détails : compare l'empreinte SHA-256, puis touche Installer seulement si c'est la même.", "Settings › Profile Downloaded › More Details: compare the SHA-256 fingerprint, then tap Install only if it is the same.")}</li>
                <li>{t("Réglages › Général › Informations › Réglages des certificats : active Infraligator.", "Settings › General › About › Certificate Trust Settings: turn on Infraligator.")}</li>
            </ol>
        }.into_any(),
        "mac" => view! {
            <ol>
                <li>{t("Sur ton Mac, ouvre l'application Terminal.", "On your Mac, open the Terminal app.")}</li>
                <li>{t("Copie toute la ligne affichée par le serveur et colle-la dans ce Terminal. Il demande le mot de passe du Mac.", "Copy the whole line printed by the server and paste it into that Terminal. It asks for the Mac's password.")}</li>
                <li>{t("Ferme complètement le navigateur, puis rouvre-le.", "Close the browser completely, then open it again.")}</li>
            </ol>
        }.into_any(),
        _ => view! {
            <ol>
                <li>{t("Pour Chrome : installe le paquet « libnss3-tools », puis copie toute la ligne affichée par le serveur et colle-la dans un terminal de cet ordinateur, sans root.", "For Chrome: install the \"libnss3-tools\" package, then copy the whole line printed by the server and paste it into a terminal on this computer, not as root.")}</li>
                <li>{t("Pour Firefox : télécharge le certificat, puis Paramètres › Vie privée › Certificats › Autorités › Importer. Compare l'empreinte SHA-256 avant d'accepter.", "For Firefox: download the certificate, then Settings › Privacy › Certificates › Authorities › Import. Compare the SHA-256 fingerprint before accepting.")}</li>
            </ol>
            {file()}
        }.into_any(),
    }
}

pub fn page() -> impl IntoView {
    let on = RwSignal::new(guess());
    let tabs = [("windows", "Windows"), ("android", "Android"), ("ios", "iPhone, iPad"), ("mac", "Mac"), ("linux", "Linux")];
    view! {
        <div class="center"><div class="card device">
            <h1>{t("Ajouter cet appareil", "Add this device")}</h1>
            <p>{t("Une seule fois par appareil. Ensuite, le navigateur reconnaît le dashboard et accepte les passkeys.", "Once per device. After that, the browser recognises the dashboard and accepts passkeys.")}</p>
            <div class="row" role="group" aria-label=t("Type d'appareil", "Kind of device")>{tabs.into_iter().map(|(k, n)| view! { <button type="button" class:primary=move || on.get() == k aria-pressed=move || (on.get() == k).to_string() on:click=move |_| on.set(k)>{n}</button> }).collect_view()}</div>
            <h2>{t("1. Sur le serveur", "1. On the server")}</h2>
            <p>{t("Dans le terminal du serveur (la Debian où le dashboard est installé), en root, pas sur cet appareil :", "In the server's terminal (the Debian where the dashboard is installed), as root, not on this device:")}</p>
            {move || ask(on.get())}
            <p class="muted small">{t("Il affiche quoi coller, ou l'empreinte à comparer.", "It prints what to paste, or the fingerprint to compare.")}</p>
            <h2>{t("2. Sur cet appareil", "2. On this device")}</h2>
            {move || steps(on.get())}
            <p class="muted small">{t("Ce certificat ne vaut que pour l'adresse de ce dashboard. Il ne permet pas d'imiter un autre site.", "This certificate is only valid for this dashboard's address. It cannot be used to imitate another site.")}</p>
            <h2>{t("3. C'est fini", "3. Done")}</h2>
            <p><a class="btn" href="/">{t("Ouvrir le dashboard", "Open the dashboard")}</a></p>
        </div></div>
    }
}

/// Le lien vers cette page, là où une passkey est demandée.
pub fn link(st: &Value) -> Option<impl IntoView + use<>> {
    (st["device"] == true).then(|| {
        view! { <p class="small"><a href="/device">{t("Le navigateur affiche « non sécurisé » ? Ajoute d'abord cet appareil.", "Does the browser say \"not secure\"? Add this device first.")}</a></p> }
    })
}
