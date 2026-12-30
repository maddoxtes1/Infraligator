// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Images des dockers, stacks, machines, catégories et templates : un logo
//! fourni, un dessin, un fichier ou un lien. Sans choix, le logo de l'image Docker.
use crate::core::{App, text_of};
use crate::js;
use crate::text::t;
use crate::widgets::{Text, button, field, free, open_modal, x_head};
use leptos::prelude::*;
use serde_json::json;

const LOGOS: &str = "actual-budget adguard-home adminer alpine-linux ansible arch-linux audiobookshelf authelia authentik bazarr beszel bitwarden bookstack borg caddy calibre-web changedetection cleanuparr cloudflare cockpit code-server coolify crafty-controller crowdsec dashy ddns-updater debian-linux deluge docker dockge dozzle draw-io duplicati elasticsearch emby esphome excalidraw fedora filebrowser firefly-iii flaresolverr forgejo freshrss frigate gitea gitlab glance glances gluetun go gotify grafana graylog grocy guacamole headscale heimdall homarr home-assistant homebox homebridge homepage huginn immich influxdb jackett java jdownloader jellyfin jellyseerr jenkins joplin karakeep kavita keycloak kibana kodi komga komodo kopia kubernetes lidarr linkwarden linux loki maintainerr mariadb matrix mealie metabase minecraft miniflux minio mongodb mosquitto mumble mysql n8n navidrome netbird netbox netdata nextcloud nginx-proxy-manager nginx nocodb node-red nodejs ntfy nzbget obsidian octoprint odoo ollama ombi onlyoffice open-webui opensearch openvpn opnsense overseerr owncloud paperless-ngx passbolt pfsense pgadmin photoprism php phpmyadmin pi-hole piwigo plex plex-anime-downloader portainer postgres privatebin profilarr prometheus prowlarr proxmox pterodactyl python qbittorrent rabbitmq radarr raspberry-pi readarr recyclarr redis requestrr restic rocket-chat rocky-linux romm ruby rust rustdesk sabnzbd scrutiny seafile searxng shlink sonarqube sonarr speedtest-tracker stirling-pdf stremio synapse syncthing synology tailscale tandoor-recipes tautulli tdarr teamspeak technitium telegraf traccar traefik transmission trilium truenas ubuntu-linux unbound unifi unmanic unraid uptime-kuma valheim valkey vaultwarden victoriametrics vikunja vscode wallabag watchtower whisparr wikijs windows-11 wireguard wordpress zabbix zigbee2mqtt";

/// Dessins : (nom, tracé, mots pour chercher).
const DRAWN: [(&str, &str, &str); 24] = [
    ("server", "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01", "serveur machine server"),
    ("box", "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9", "docker conteneur container boite"),
    ("layers", "M12 3l9 5-9 5-9-5zM3 13l9 5 9-5", "stack pile groupe group"),
    ("folder", "M3 6h6l2 2h10v11H3z", "dossier categorie folder"),
    (
        "disk",
        "M12 4c5 0 8 1.5 8 3v10c0 1.5-3 3-8 3s-8-1.5-8-3V7c0-1.5 3-3 8-3zM4 7c0 1.5 3 3 8 3s8-1.5 8-3M4 12c0 1.5 3 3 8 3s8-1.5 8-3",
        "disque stockage nas base storage database",
    ),
    ("film", "M4 5h16v14H4zM8 5v14M16 5v14M4 12h16", "film video serie movie"),
    ("music", "M9 18V6l10-2v12M9 18a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0zM19 16a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0z", "musique music audio"),
    ("photo", "M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M15.5 9h.01", "photo image"),
    ("book", "M4 5c3-1 6-1 8 1 2-2 5-2 8-1v13c-3-1-6-1-8 1-2-2-5-2-8-1zM12 6v13", "livre book notes"),
    ("house", "M4 11l8-7 8 7v9h-5v-6H9v6H4z", "maison domotique home"),
    ("cloud", "M7 18a4 4 0 0 1 0-8 6 6 0 0 1 11-1 4.5 4.5 0 0 1 0 9z", "nuage cloud"),
    ("shield", "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6z", "securite pare-feu firewall vpn"),
    ("lock", "M6 11h12v9H6zM8 11V8a4 4 0 0 1 8 0v3", "cadenas mot de passe lock password"),
    ("globe", "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18", "site web internet"),
    ("network", "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4", "reseau network"),
    ("chat", "M4 5h16v11H10l-5 4v-4H4z", "message discussion chat"),
    ("mail", "M4 6h16v12H4zM4 7l8 6 8-6", "courriel mail"),
    ("game", "M7 8h10a4 4 0 0 1 4 4v2a3 3 0 0 1-5.5 1.7L15 15H9l-.5.7A3 3 0 0 1 3 14v-2a4 4 0 0 1 4-4zM8 10v3M6.5 11.5h3M16 11.5h.01", "jeu game"),
    ("download", "M12 4v11M7 11l5 5 5-5M4 20h16", "telechargement download torrent"),
    ("chart", "M4 4v16h16M8 16v-5M12 16V8M16 16v-3", "statistiques graphique surveillance chart monitoring"),
    ("robot", "M5 9h14v10H5zM12 9V5M12 4h.01M9 13h.01M15 13h.01M9 16h6", "robot ia bot ai"),
    ("bulb", "M9 18h6M10 21h4M8 14a6 6 0 1 1 8 0c-1 1-1 2-1 4H9c0-2 0-3-1-4z", "idee test lab idea"),
    ("star", "M12 3l2.7 5.7 6.3.8-4.6 4.3 1.2 6.2L12 17l-5.6 3 1.2-6.2L3 9.5l6.3-.8z", "etoile favori star"),
    ("gear", "M4 7h10M18 7h2M4 17h2M10 17h10M14 4v6M8 14v6", "reglages outils tools settings"),
];

fn logos() -> impl Iterator<Item = &'static str> {
    LOGOS.split(' ')
}

fn flat(s: &str) -> String {
    s.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase()
}

/// Logo fourni qui va avec cette image Docker (`louislam/uptime-kuma:1`).
pub fn auto(image: &str) -> String {
    let path = image.split('@').next().unwrap_or("");
    let parts: Vec<&str> = path.split('/').collect();
    let last = parts.last().and_then(|l| l.split(':').next()).unwrap_or("");
    let owner = if parts.len() > 1 { parts[parts.len() - 2] } else { "" };
    let whole = |s: &str| logos().find(|l| s.len() > 1 && flat(l) == flat(s));
    // « serveur-plex-anime-downloader-1 » : un logo de plusieurs mots trouvé en entier, le plus long.
    let inside = format!("-{}-", last.to_lowercase().replace('_', "-"));
    let long = || logos().filter(|l| l.contains('-') && inside.contains(&format!("-{l}-"))).max_by_key(|l| l.len());
    let hit = whole(last)
        .or_else(long)
        .or_else(|| whole(owner).filter(|_| !owner.contains('.')))
        // « postgres-alpine », « paperless-ngx » : le début du nom suffit.
        .or_else(|| last.match_indices('-').rev().find_map(|(i, _)| whole(&last[..i])))
        .or_else(|| last.split('-').find_map(whole));
    hit.map(|l| format!("l:{l}")).unwrap_or_default()
}

/// Image inconnue (faite sur place, sans nom) : le nom du docker aide.
pub fn auto_for(image: &str, name: &str) -> String {
    Some(auto(image)).filter(|i| !i.is_empty()).unwrap_or_else(|| auto(name))
}

pub fn drawn(name: &str) -> String {
    format!("g:{name}")
}

fn show(icon: &str) -> AnyView {
    match icon.split_once(':') {
        Some(("l", n)) if logos().any(|l| l == n) => view! { <img src=format!("/logos/{n}.png") alt="" loading="lazy" /> }.into_any(),
        Some(("x", sha)) => view! { <img src=format!("/api/icons/{sha}") alt="" loading="lazy" /> }.into_any(),
        Some((_, n)) => {
            let d = DRAWN.iter().find(|g| g.0 == n).unwrap_or(&DRAWN[1]).1;
            view! { <svg viewBox="0 0 24 24"><path d=d /></svg> }.into_any()
        }
        None => view! { <svg viewBox="0 0 24 24"><path d=DRAWN[1].1 /></svg> }.into_any(),
    }
}

/// L'image fournie pour cette image Docker. Jamais celle d'un site inconnu.
pub fn of_image(image: &str) -> AnyView {
    view! { <span class="ico" aria-hidden="true">{show(&auto(image))}</span> }.into_any()
}

/// L'image choisie pour `key`, sinon `fallback`.
pub fn icon(a: App, key: String, fallback: String) -> impl IntoView {
    let i = Memo::new(move |_| a.view.with(|v| v["icons"][&key].as_str().map(str::to_owned)).unwrap_or_else(|| fallback.clone()));
    view! { <span class="ico" aria-hidden="true">{move || i.with(|i| show(i))}</span> }
}

/// Une image qu'on peut changer en cliquant dessus.
pub fn icon_button(a: App, key: String, fallback: String, name: String, done: fn(App)) -> AnyView {
    if key.is_empty() {
        return icon(a, key, fallback).into_any();
    }
    let k = key.clone();
    let label = format!("{} {name}", t("Changer l'image de", "Change the picture of"));
    view! { <button type="button" class="ico-btn" title=label.clone() aria-label=label on:click=move |_| pick(a, k.clone(), name.clone(), done)>{icon(a, key, fallback)}</button> }.into_any()
}

/// Galerie, fichier ou lien. `done` : ce qui se passe après.
pub fn pick(a: App, key: String, name: String, done: fn(App)) {
    let (find, url) = free(|| (Text::default(), Text::default()));
    let key = free(|| StoredValue::new(key));
    let save = move |mut b: serde_json::Value| async move {
        b["key"] = json!(key.get_value());
        a.config("PUT", "/api/icons", b).await?;
        done(a);
        Ok(())
    };
    let tile = move |i: String, n: String| {
        let j = i.clone();
        view! { <button type="button" class="tile" title=n.clone() aria-label=n disabled=a.busy on:click=move |_| a.run(save(json!({"icon": j.clone()})))><span class="ico" aria-hidden="true">{show(&i)}</span></button> }
    };
    open_modal(a, move || {
        view! {
            {x_head(format!("{} {name}", t("Image de", "Picture of")), move || done(a))}
            <div class="row filters"><input type="search" placeholder=t("Chercher un logo", "Search for a logo") aria-label=t("Chercher un logo", "Search for a logo") prop:value=find on:input:target=move |e| find.set(e.target().value()) /></div>
            <div class="tiles">{move || { let f = flat(&find.get()); view! {
                {DRAWN.iter().filter(|g| flat(g.2).contains(&f)).map(|g| tile(format!("g:{}", g.0), g.2.split(' ').next().unwrap_or("").to_owned())).collect_view()}
                {logos().filter(|l| flat(l).contains(&f)).map(|l| tile(format!("l:{l}"), l.to_owned())).collect_view()}
            } }}</div>
            <div class="two"><label class="field"><span>{t("Un fichier de ton PC (PNG, JPG ou WebP)", "A file from your PC (PNG, JPG or WebP)")}</span><input type="file" id="iconfile" accept="image/png,image/jpeg,image/webp" /></label>
                {button(t("Prendre ce fichier", "Use this file"), "", move || async move { let p = js::text(js::image_file("iconfile").await)?; save(json!({"png": p})).await })}</div>
            <div class="two">{field(t("Ou un lien vers une image", "Or a link to a picture"), url, "url", "https://example.com/logo.png")}
                {button(t("Télécharger une fois", "Download once"), "", move || async move {
                    let r = a.config("POST", "/api/icons/fetch", json!({"url": url.get_untracked().trim()})).await?;
                    let p = js::text(js::image_data(&text_of(&r["type"]), &text_of(&r["data"])).await)?;
                    save(json!({"png": p})).await
                })}</div>
            <p class="muted small">{t("L'image est redessinée en petit, puis gardée par le dashboard. Un lien n'est suivi qu'une fois, et jamais vers ton réseau.", "The picture is redrawn small, then kept by the dashboard. A link is followed only once, and never to your own network.")}</p>
            <div class="row">{button(t("Remettre l'image d'origine", "Back to the original picture"), "link", move || save(json!({"icon": ""})))}</div>
        }
    });
}

/// Image d'une machine d'après son système.
pub fn for_machine(mode: &str, os: &str) -> String {
    let os = os.to_lowercase();
    let known = [
        ("debian", "debian-linux"),
        ("ubuntu", "ubuntu-linux"),
        ("alpine", "alpine-linux"),
        ("arch", "arch-linux"),
        ("fedora", "fedora"),
        ("rocky", "rocky-linux"),
    ];
    if mode == "unraid" {
        return "l:unraid".into();
    }
    if mode == "proxmox" {
        return "l:proxmox".into();
    }
    known.iter().find(|k| os.contains(k.0)).map_or_else(|| drawn("server"), |k| format!("l:{}", k.1))
}
