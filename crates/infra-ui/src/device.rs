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

/// Ce qu'il faut taper sur le serveur : la commande à coller vient de là, jamais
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
                <li>{t("Sur le serveur, en root, tape :", "On the server, as root, type:")}{ask("windows")}</li>
                <li>{t("Copie la longue ligne affichée et colle-la dans PowerShell, sur ce PC. Pas besoin d'être administrateur.", "Copy the long line it prints and paste it into PowerShell on this PC. No administrator rights needed.")}</li>
                <li>{t("Windows montre une empreinte (sha1) et demande si tu es d'accord : réponds Oui si c'est la même que la ligne SHA-1 du serveur.", "Windows shows a thumbprint (sha1) and asks for confirmation: answer Yes if it matches the server's SHA-1 line.")}</li>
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
            {file()}
            <ol>
                <li>{t("Ouvre le fichier : il s'ajoute au Trousseau d'accès.", "Open the file: it is added to Keychain Access.")}</li>
                <li>{t("Ouvre Infraligator dans le Trousseau, compare l'empreinte SHA-256, puis choisis « Toujours approuver » seulement si c'est la même.", "Open Infraligator in Keychain Access, compare the SHA-256 fingerprint, then choose \"Always Trust\" only if it is the same.")}</li>
                <li>{t("Ferme complètement le navigateur, puis rouvre-le.", "Close the browser completely, then open it again.")}</li>
            </ol>
        }.into_any(),
        _ => view! {
            <ol>
                <li>{t("Pour Chrome, avec le paquet « libnss3-tools » : sur le serveur, en root, tape la ligne ci-dessous, puis colle ce qu'elle affiche dans le terminal de cet ordinateur.", "For Chrome, with the \"libnss3-tools\" package: on the server, as root, type the line below, then paste what it prints into this computer's terminal.")}{ask("linux")}</li>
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
            <h2>{t("1. Les empreintes", "1. The fingerprints")}</h2>
            <p>{t("Sur le serveur, en root, tape ", "On the server, as root, type ")}<code>"infra-dash device"</code>{t(". Garde ces deux lignes sous les yeux : c'est à elles que tu compareras ce que ton appareil montre.", ". Keep these two lines in sight: you will compare them with what your device shows.")}</p>
            <h2>{t("2. Le certificat", "2. The certificate")}</h2>
            <div class="row" role="group" aria-label=t("Type d'appareil", "Kind of device")>{tabs.into_iter().map(|(k, n)| view! { <button type="button" class:primary=move || on.get() == k aria-pressed=move || (on.get() == k).to_string() on:click=move |_| on.set(k)>{n}</button> }).collect_view()}</div>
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
