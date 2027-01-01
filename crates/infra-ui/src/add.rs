// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Fenêtre « Ajouter une machine » : une commande à lancer, un code à comparer.
use crate::core::{App, Res, text_of};
use crate::editor::slug;
use crate::js;
use crate::parts::arr;
use crate::text::{explain, t, word};
use crate::widgets::{Text, button, check, field, free, open_modal, select, sleep, x_head};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

/// Les systèmes proposés : (choix, image, nom, type pour l'agent). Entre Linux, le
/// nom ne sert qu'à se retrouver : l'agent regarde lui-même ce que la machine a.
/// Sans type : rien à installer, il se relie par son API.
fn systems() -> [(&'static str, &'static str, &'static str, &'static str); 11] {
    [
        ("debian", "l:debian-linux", "Debian", "debian"),
        ("ubuntu", "l:ubuntu-linux", "Ubuntu", "debian"),
        ("omv", "", "OpenMediaVault", "debian"),
        ("fedora", "l:fedora", "Fedora", "linux"),
        ("rhel", "l:rocky-linux", "Rocky Linux, AlmaLinux, RHEL", "linux"),
        ("arch", "l:arch-linux", "Arch Linux", "linux"),
        ("suse", "", "openSUSE", "linux"),
        ("unraid", "l:unraid", "Unraid", "unraid"),
        ("proxmox-api", "l:proxmox", "Proxmox", ""),
        ("opnsense", "l:opnsense", "OPNsense", ""),
        ("other", "l:linux", t("Autre Linux", "Other Linux"), "other"),
    ]
}

/// Le type que l'agent connaît. « proxmox » est déjà un type.
fn mode_of(choice: &str) -> &'static str {
    systems().iter().find(|s| s.0 == choice).map_or("proxmox", |s| s.3)
}

fn plain_linux(choice: &str) -> bool {
    ["debian", "linux", "other"].contains(&mode_of(choice))
}

/// Rocky, AlmaLinux et RHEL n'ont pas Docker dans leurs paquets.
fn offers_docker(choice: &str) -> bool {
    plain_linux(choice) && choice != "rhel"
}

// --- machine -----------------------------------------------------------------

#[derive(Clone, Copy)]
struct New {
    id: Text,
    name: Text,
    addr: Text,
    mode: Text,
    port: Text,
    again: RwSignal<bool>,
    /// SSH préparé par la même commande, et avec quel compte.
    ssh: RwSignal<bool>,
    /// Docker installé par la même commande, s'il manque.
    docker: RwSignal<bool>,
    who: Text,
    /// VM Proxmox choisie : (instance, numéro, nom).
    vm: RwSignal<Option<(i64, i64, String)>>,
    /// (commande unique, commande si le fichier est déjà là).
    /// (depuis Internet, donnée par le dashboard, programme déjà là)
    cmd: RwSignal<Option<(Option<String>, Option<String>, String)>>,
    code: RwSignal<Option<String>>,
    err: RwSignal<Option<String>>,
    seen: RwSignal<&'static str>,
    /// L'agent va sur ce Proxmox.
    pve: RwSignal<Option<i64>>,
    /// (code seul, adresse du plugin Unraid une fois publié)
    plug: RwSignal<(String, Option<String>)>,
}

/// `kind` : `new`, `pve`, ou le système choisi (voir `systems`). `vm` : VM Proxmox déjà choisie.
pub fn machine(a: App, kind: &'static str, vm: Option<(i64, Value)>) {
    free(|| {
        let s = |v: &str| RwSignal::new(v.to_owned());
        let n = New {
            id: s(""),
            name: s(""),
            addr: s(""),
            mode: s(if systems().iter().any(|x| x.0 == kind) { kind } else { "debian" }),
            port: s("8130"),
            again: RwSignal::new(false),
            ssh: RwSignal::new(false),
            docker: RwSignal::new(false),
            who: RwSignal::new("infra".into()),
            vm: RwSignal::new(None),
            pve: RwSignal::new(None),
            cmd: RwSignal::new(None),
            code: RwSignal::new(None),
            err: RwSignal::new(None),
            seen: RwSignal::new("absent"),
            plug: RwSignal::new(Default::default()),
        };
        let kind = RwSignal::new(if kind == "pve" { "pve" } else { "new" });
        if let Some((i, g)) = vm {
            choose(n, i, &g);
        }
        let auto = StoredValue::new(String::new());
        Effect::new(move |_| {
            let v = slug(&n.name.get());
            if n.id.with_untracked(|i| *i == auto.get_value()) {
                n.id.set(v.clone());
                auto.set_value(v);
            }
        });
        open_modal(a, move || {
            view! {
                <div class="tpl-head">{x_head(t("Ajouter une machine", "Add a machine"), move || a.close())}</div>
                <div class="tabs">{[("new", t("Par son adresse", "By its address")), ("pve", t("Depuis Proxmox", "From Proxmox"))].map(|(k, n)| view! { <button type="button" class:on=move || kind.get() == k on:click=move |_| kind.set(k)>{n}</button> }).collect_view()}</div>
                {move || if kind.get() == "pve" && n.cmd.with(Option::is_none) { guests(a).into_any() } else { steps(a, n).into_any() }}
            }
        });
    });
}

/// L'agent en lecture seule sur un hôte Proxmox, à côté de sa clé API.
pub fn on_proxmox(a: App, i: &Value) {
    let old = a.view.with_untracked(|v| arr(&v["machines"]).find(|m| m["mode"] == "proxmox" && m["host_instance"] == i["id"]).cloned());
    let host = text_of(&i["config"]["url"]);
    let host = host.split("://").last().unwrap_or("").split('/').next().unwrap_or("");
    let host = host.rsplit_once(':').map_or(host, |x| x.0).trim_matches(['[', ']']).to_owned();
    free(|| {
        let s = |v: String| RwSignal::new(v);
        let known = |k: &str| old.as_ref().map(|m| text_of(&m[k]));
        let name = known("name").unwrap_or_else(|| format!("{} (agent)", text_of(&i["name"])));
        let n = New {
            id: s(known("id").unwrap_or_else(|| slug(&name))),
            name: s(name),
            // L'agent veut une adresse IP, pas un nom.
            addr: s(known("address").unwrap_or_else(|| if host.parse::<std::net::IpAddr>().is_ok() { host } else { String::new() })),
            mode: s("proxmox".into()),
            port: s(known("port").unwrap_or_else(|| "8130".into())),
            again: RwSignal::new(old.is_some()),
            ssh: RwSignal::new(false),
            docker: RwSignal::new(false),
            who: s("infra".into()),
            vm: RwSignal::new(None),
            pve: RwSignal::new(i["id"].as_i64()),
            cmd: RwSignal::new(None),
            code: RwSignal::new(None),
            err: RwSignal::new(None),
            seen: RwSignal::new("absent"),
            plug: RwSignal::new(Default::default()),
        };
        open_modal(a, move || {
            view! {
                <div class="tpl-head">{x_head(t("Agent sur Proxmox", "Agent on Proxmox"), move || a.close())}</div>
                <p class="note">{t("Il lit seulement la charge, la mémoire et les disques de ce serveur. Aucune action ni aucun terminal n'est possible par lui, même si le dashboard est piraté.", "It only reads this server's load, memory and disks. No action and no terminal is possible through it, even if the dashboard is hacked.")}</p>
                {steps(a, n)}
            }
        });
    });
}

/// Type probable d'une VM : un seul bouton est mis en avant.
fn kind_of(g: &Value) -> &'static str {
    let os = crate::pages::os_of(g).to_lowercase();
    let has = |l: &[&str]| l.iter().any(|w| os.contains(w));
    if has(&["opnsense"]) {
        "opnsense"
    } else if has(&["unraid"]) {
        "unraid"
    } else if has(&["openmediavault", "omv"]) {
        "omv"
    } else if has(&["fedora"]) {
        "fedora"
    } else if has(&["centos", "rocky", "almalinux", "rhel"]) {
        "rhel"
    } else if has(&["archlinux"]) {
        "arch"
    } else if has(&["opensuse"]) {
        "suse"
    } else if has(&["alpine", "gentoo", "nixos"]) {
        "other"
    } else if has(&["ubuntu"]) {
        "ubuntu"
    } else if has(&["debian"]) {
        "debian"
    } else {
        ""
    }
}

/// Relier une VM que Proxmox connaît déjà : son type choisit la suite.
pub fn relate(a: App, i: i64, g: Value) {
    // Un Proxmox dans une VM se relie comme un autre : par la page Machines.
    let kinds = systems().into_iter().filter(|s| s.0 != "proxmox-api").map(|(k, img, n, _)| {
        let how = match k {
            "unraid" => t("Une commande à lancer dans son terminal", "One command to run in its terminal"),
            "opnsense" => t("Rien à installer : une clé en lecture seule", "Nothing to install: a read-only key"),
            _ => t("Une commande à lancer sur la machine", "One command to run on the machine"),
        };
        (k, img, n, how)
    });
    let kinds: Vec<_> = kinds.collect();
    let likely = kind_of(&g);
    open_modal(a, move || {
        let g = g.clone();
        view! {
            {x_head(format!("{} {}", t("Relier", "Connect"), text_of(&g["name"])), move || a.close())}
            <p class="muted">{t("Qu'est-ce qui tourne dessus ?", "What runs on it?")}</p>
            <div class="grid shelf" id="kinds">{kinds.clone().into_iter().map(|(k, img, n, h)| { let g = g.clone(); view! {
                <button type="button" class="part-of pick-kind" class:primary=k == likely data-k=k on:click=move |_| match k {
                    "opnsense" => crate::pages::wall_from(a, i, &g),
                    k => machine(a, k, Some((i, g.clone()))),
                }>{crate::images::icon(a, String::new(), if img.is_empty() { crate::images::drawn("server") } else { img.into() })}<span class="grow"><b>{n}</b>{(k == likely).then(|| view! { <span class="small">{t(" · sans doute", " · probably")}</span> })}<br /><span class="small">{h}</span></span></button> } }).collect_view()}</div>
        }
    });
}

fn choose(n: New, i: i64, g: &Value) {
    let name = text_of(&g["name"]);
    let ip = text_of(&g["ip"]);
    n.addr.set(if ip.is_empty() { text_of(&g["near"]) } else { ip });
    n.vm.set(Some((i, g["vmid"].as_i64().unwrap_or(0), name.clone())));
    n.name.set(name);
}

/// Les VM que le dashboard voit chez Proxmox et ne suit pas encore.
fn guests(a: App) -> impl IntoView {
    let (l, any) = a.view.with_untracked(|v| {
        let ours: Vec<String> = arr(&v["machines"]).chain(arr(&v["integrations"])).filter_map(|m| m["at"].as_str().map(str::to_owned)).collect();
        let pve: Vec<&Value> = arr(&v["integrations"]).filter(|i| i["type"] == "proxmox").collect();
        let l: Vec<(i64, Value)> = pve
            .iter()
            .flat_map(|i| arr(&i["live"]["data"]["guests"]).map(|g| (i["id"].as_i64().unwrap_or(0), g.clone())))
            .filter(|(i, g)| !ours.contains(&format!("{i}/{}", g["vmid"])))
            .collect();
        (l, !pve.is_empty())
    });
    let empty = l.is_empty();
    view! {
        <p class="muted">{t("Choisis une VM ou un conteneur qui existe déjà. Son nom et, si possible, son adresse se remplissent tout seuls.", "Pick a VM or container that already exists. Its name and, if possible, its address fill in by themselves.")}</p>
        {(!any).then(|| view! { <p class="note">{t("Aucun Proxmox n'est relié. ", "No Proxmox is connected. ")}<button type="button" class="link" on:click=move |_| crate::pages::edit_instance(a, None, "proxmox")>{t("Relier un Proxmox", "Connect a Proxmox")}</button></p> })}
        {(any && empty).then(|| view! { <p class="note">{t("Toutes tes VM sont déjà dans le dashboard.", "All your VMs are already in the dashboard.")}</p> })}
        <div class="grid shelf">{l.into_iter().map(|(i, g)| {
            let (vm, name, ip) = (g["vmid"].as_i64().unwrap_or(0), text_of(&g["name"]), text_of(&g["ip"]));
            let label = name.clone();
            view! { <div class="part-of card-of"><div class="strong">{name.clone()}</div>
                <p class="small muted">{format!("{} {vm} · {} · {}", if g["type"] == "lxc" { "LXC" } else { "VM" }, text_of(&g["node"]), word(&text_of(&g["status"])))}{(!ip.is_empty()).then(|| format!(" · {ip}"))}</p>
                <div class="row foot"><button type="button" class="primary" aria-label=format!("{} {label}", t("Choisir", "Pick")) on:click=move |_| relate(a, i, g.clone())>{t("Choisir", "Pick")}</button></div></div> }
        }).collect_view()}</div>
    }
}

fn steps(a: App, n: New) -> impl IntoView {
    let copy = move |c: String| {
        spawn_local(async move {
            let _ = js::copy(&c).await;
            a.say(t("Copié", "Copied"));
        });
    };
    view! {
        <div class="tpl even"><div class="side-by"><h3>{t("1. La machine", "1. The machine")}</h3>
            {move || n.vm.get().map(|v| view! { <p class="note">"Proxmox : "<b>{format!("{} {}", v.1, v.2)}</b></p> })}
            <fieldset disabled=move || n.cmd.with(Option::is_some)>
            {field(t("Nom affiché", "Display name"), n.name, "text", "Médias")}
            {field(t("Adresse IP", "IP address"), n.addr, "text", "192.0.2.10")}
            <p class="small muted">{t("Celle que le serveur du dashboard peut joindre.", "The one the dashboard's server can reach.")}</p>
            {n.pve.get_untracked().is_none().then(|| {
                // Une VM déjà choisie a son propre chemin vers OPNsense.
                let vm = n.vm.with_untracked(Option::is_some);
                select(t("Système", "System"), n.mode, systems().iter().filter(|s| !vm || !s.3.is_empty()).map(|s| (s.0.to_owned(), s.2.to_owned())).collect())
            })}
            {move || (mode_of(&n.mode.get()) == "linux").then(|| view! { <p class="small muted">{t("Son pare-feu est souvent fermé au départ : ouvre le port de l'agent, pour l'adresse du dashboard seulement. Les mises à jour du système ne sont pas encore montrées.", "Its firewall is often closed at first: open the agent's port, for the dashboard's address only. System updates are not shown yet.")}</p> })}
            {move || plain_linux(&n.mode.get()).then(|| view! {
                {check(t("Installer aussi SSH, pour le terminal du dashboard", "Also install SSH, for the dashboard's terminal"), n.ssh)}
                {move || n.ssh.get().then(|| view! {
                    {field(t("Compte du terminal", "Terminal account"), n.who, "text", "infra")}
                    <p class="small muted">{t("Le compte est créé s'il n'existe pas, et le serveur SSH installé s'il manque (il faut alors Internet). Aucun mot de passe n'est accepté : seul le dashboard y entre, avec ta clé à chaque fois. « su - » y demande ensuite le mot de passe root.", "The account is created if it does not exist, and the SSH server installed if missing (this needs the Internet). No password is accepted: only the dashboard gets in, with your key each time. \"su -\" then asks for the root password.")}</p>
                })}
            })}
            {move || offers_docker(&n.mode.get()).then(|| view! {
                {check(t("Installer aussi Docker, s'il n'y est pas", "Also install Docker, if it is not there"), n.docker)}
                {move || n.docker.get().then(|| view! { <p class="small muted">{t("Avec les paquets signés de ton système, sans rien ajouter d'autre. Il faut Internet sur la machine, et quelques minutes. S'il y est déjà, rien n'est touché.", "With your system's own signed packages, adding nothing else. The machine needs the Internet, and a few minutes. If it is already there, nothing is touched.")}</p> })}
            })}
            <details><summary>{t("Options avancées", "Advanced options")}</summary>
                {field(t("Identifiant (minuscules, chiffres, tirets)", "Identifier (lowercase, digits, dashes)"), n.id, "text", "medias")}{field("Port", n.port, "number", "8130")}
                {check(t("Cette machine existe déjà : l'enrôler de nouveau", "This machine already exists: enrol it again"), n.again)}</details>
            </fieldset>
            {move || n.cmd.with(Option::is_none).then(|| match n.mode.get().as_str() {
                k @ ("proxmox-api" | "opnsense") => {
                    let k = if k == "opnsense" { "opnsense" } else { "proxmox" };
                    view! { <p class="note">{t("Rien à installer dessus : il se relie par son API, avec une clé en lecture seule.", "Nothing to install on it: it connects through its API, with a read-only key.")}</p>
                        <button type="button" class="primary" on:click=move |_| crate::pages::edit_instance(a, None, k)>{t("Continuer", "Continue")}</button> }.into_any()
                }
                _ => button(t("Créer la commande", "Create the command"), "primary", move || create(a, n)).into_any(),
            })}
        </div><div>
            <section class="part-of"><h3>{t("2. Une seule commande à lancer sur la machine", "2. A single command to run on the machine")}</h3>
            {move || match n.cmd.get() {
                None => view! { <p class="muted small">{t("Elle reçoit l'agent du dashboard, vérifie son empreinte, l'installe et le relie. La machine n'a pas besoin d'Internet.", "It gets the agent from the dashboard, checks its fingerprint, installs it and connects it. The machine does not need the Internet.")}</p> }.into_any(),
                Some((net, one, plain)) => { let c = net.clone().or(one.clone()).unwrap_or_else(|| plain.clone()); let near = one.clone().filter(|_| net.is_some()); let (c2, p2) = (c.clone(), plain.clone()); view! {
                    <pre id="enroll">{c}</pre>
                    <div class="row between"><span class="muted small">{t("En root. Elle marche une seule fois, pendant 15 minutes.", "As root. It works once, for 15 minutes.")}</span><button type="button" on:click=move |_| copy(c2.clone())>{t("Copier", "Copy")}</button></div>
                    {net.is_some().then(|| view! { <p class="small muted">{t("C'est la même commande sur toutes tes machines : seul le code change. Elle prend la version publiée du projet et vérifie son empreinte.", "It is the same command on all your machines: only the code changes. It takes the project's published version and checks its fingerprint.")}</p> })}
                    {near.map(|c| { let c2 = c.clone(); view! { <details><summary>{t("Cette machine n'a pas Internet", "This machine has no Internet")}</summary><p class="small">{t("Celle-ci reçoit le même programme du dashboard.", "This one gets the same program from the dashboard.")}</p><pre id="enroll-near">{c}</pre><button type="button" on:click=move |_| copy(c2.clone())>{t("Copier", "Copy")}</button></details> } })}
                    {(net.is_none() && one.is_none()).then(|| view! { <p class="note">{t("Copie d'abord le programme infra-agent sur la machine : ce dashboard ne l'a pas à côté de lui.", "First copy the infra-agent program to the machine: this dashboard does not have it alongside.")}</p> })}
                    {(n.mode.get_untracked() == "unraid").then(|| plugin(a, n))}
                    {one.is_some().then(|| view! { <details><summary>{t("Le programme est déjà sur la machine", "The program is already on the machine")}</summary><pre id="enroll-plain">{plain}</pre><button type="button" on:click=move |_| copy(p2.clone())>{t("Copier", "Copy")}</button></details> })}
                    {move || n.code.with(Option::is_none).then(|| view! { <p class="small" role="status">{match n.seen.get() {
                        "sent" => t("Programme envoyé, installation en cours…", "Program sent, installing…"),
                        "ready" => t("La machine répond, liaison en cours…", "The machine answers, connecting…"),
                        _ if n.mode.get() == "proxmox" => t("En attente du Proxmox… Si son pare-feu est fermé, ouvre le port de l'agent, pour l'adresse du dashboard seulement.", "Waiting for Proxmox… If its firewall is closed, open the agent's port, for the dashboard's address only."),
                        _ => t("En attente de la machine… Le pare-feu doit laisser le dashboard joindre son port.", "Waiting for the machine… The firewall must let the dashboard reach its port."),
                    }}</p> })}
                    {move || n.err.get().map(|e| view! { <p class="note bad">{e}</p>{button(t("Réessayer", "Try again"), "", move || async move { n.err.set(None); watch(a, n); Ok(()) })} })}
                }.into_any() }
            }}</section>
            <section class="part-of"><h3>{t("3. Compare les deux codes", "3. Compare the two codes")}</h3>
            {move || n.code.get().map_or_else(|| view! { <p class="muted small">{t("Ils apparaissent tout seuls, ici et sur la machine.", "They show up by themselves, here and on the machine.")}</p> }.into_any(), |c| view! {
                <p class="small">{t("La machine affiche aussi un code dans son terminal. S'ils sont différents, quelqu'un intercepte la connexion.", "The machine also shows a code in its terminal. If they differ, someone is intercepting the connection.")}</p>
                <div class="code" id="pair">{c}</div>
                <div class="row between">
                    {button(t("Ils sont différents", "They differ"), "danger", move || async move { a.config("POST", &format!("/api/machines/{}/confirm", n.id.get_untracked()), json!({"ok": false})).await?; a.close(); a.say(t("Enrôlement annulé. Lance aussi « infra-agent uninstall » sur la machine.", "Enrolment cancelled. Also run \"infra-agent uninstall\" on the machine.")); Ok(()) })}
                    {button(t("Ils sont identiques", "They match"), "primary", move || confirm(a, n))}
                </div> }.into_any())}</section>
        </div></div>
        <div class="tpl-foot"><button type="button" on:click=move |_| a.close()>{t("Fermer", "Close")}</button></div>
    }
}

/// Unraid : la commande installe le plugin. S'il y est déjà, son code suffit.
fn plugin(a: App, n: New) -> impl IntoView {
    let (code, url) = n.plug.get_untracked();
    let c = code.clone();
    view! {
        <p class="small muted">{t("Sur Unraid, elle installe le plugin Infraligator : il apparaît dans l'onglet Plugins.", "On Unraid, it installs the Infraligator plugin: it shows up in the Plugins tab.")}</p>
        <details><summary>{t("Avec le plugin, sans terminal", "With the plugin, without a terminal")}</summary>
            {url.map(|u| view! { <p class="small">{t("Onglet Plugins, « Install Plugin », colle cette adresse :", "Plugins tab, \"Install Plugin\", paste this address:")}</p><pre id="plugin-url">{u}</pre> })}
            <p class="small">{t("Dans Unraid : Réglages (Settings), Infraligator. Colle ce code, puis « Relier » :", "In Unraid: Settings, Infraligator. Paste this code, then \"Connect\":")}</p>
            <pre id="plugin-code">{code}</pre>
            <button type="button" on:click=move |_| { let c = c.clone(); spawn_local(async move { let _ = js::copy(&c).await; a.say(t("Copié", "Copied")); }) }>{t("Copier", "Copy")}</button>
        </details>
        <details><summary>{t("Le dashboard ne la joint pas ?", "The dashboard cannot reach it?")}</summary>
            <p class="small">{t("Si le dashboard est sur un autre réseau, Unraid a besoin d'une route pour lui répondre. Unraid l'oublie au redémarrage : mets-la aussi à la fin de /boot/config/go. Exemple : ip route add 192.0.2.0/24 via 198.51.100.1", "If the dashboard is on another network, Unraid needs a route to answer it. Unraid forgets it on reboot: also put it at the end of /boot/config/go. Example: ip route add 192.0.2.0/24 via 198.51.100.1")}</p>
        </details>
    }
}

async fn create(a: App, n: New) -> Res<()> {
    let b = json!({"id": n.id.get_untracked(), "name": n.name.get_untracked(), "address": n.addr.get_untracked().trim(), "mode": mode_of(&n.mode.get_untracked()), "port": n.port.get_untracked().parse::<i64>().unwrap_or(0), "reenroll": n.again.get_untracked(),
        "docker": n.docker.get_untracked() && offers_docker(&n.mode.get_untracked()),
        "terminal": if n.ssh.get_untracked() && plain_linux(&n.mode.get_untracked()) { n.who.get_untracked().trim().to_owned() } else { String::new() }});
    let r = a.config("POST", "/api/machines", b).await?;
    n.plug.set((text_of(&r["code"]), r["plugin"].as_str().map(str::to_owned)));
    n.cmd.set(Some((r["online"].as_str().map(str::to_owned), r["install"].as_str().map(str::to_owned), text_of(&r["command"]))));
    watch(a, n);
    Ok(())
}

/// Guette la machine et s'y relie dès qu'elle est prête : rien à cliquer.
fn watch(a: App, n: New) {
    spawn_local(async move {
        let id = n.id.get_untracked();
        for _ in 0..400 {
            // Fenêtre fermée, ou une autre ouverte à la place.
            if a.modal.with_untracked(Option::is_none) || js_gone() {
                return;
            }
            match a.get(&format!("/api/machines/{id}/waiting")).await {
                Ok(r) => {
                    let s = match r["state"].as_str() {
                        Some("ready") => "ready",
                        Some("sent") => "sent",
                        _ => "absent",
                    };
                    if s != "absent" || n.seen.get_untracked() != "sent" {
                        n.seen.set(s);
                    }
                    if s == "ready" {
                        match a.config("POST", &format!("/api/machines/{id}/connect"), json!({})).await {
                            Ok(r) => n.code.set(Some(text_of(&r["code"]))),
                            Err(e) => n.err.set(Some(explain(&e))),
                        }
                        return;
                    }
                }
                Err(e) if e == "network" => {}
                Err(e) => return n.err.set(Some(explain(&e))),
            }
            sleep(2000).await;
        }
    });
}

/// La commande n'est plus à l'écran : inutile de continuer à guetter.
fn js_gone() -> bool {
    document().get_element_by_id("enroll").is_none()
}

async fn confirm(a: App, n: New) -> Res<()> {
    let id = n.id.get_untracked();
    a.config("POST", &format!("/api/machines/{id}/confirm"), json!({"ok": true})).await?;
    if let Some(i) = n.pve.get_untracked() {
        let b = json!({"name": n.name.get_untracked(), "ssh_port": 22, "thresholds": {}, "host_instance": i, "vmid": null, "group_id": null});
        a.config("PATCH", &format!("/api/machines/{id}"), b).await?;
    }
    // Reliée à sa VM : le dashboard pourra l'allumer et l'éteindre.
    if let Some((i, vm, _)) = n.vm.get_untracked().filter(|_| !n.again.get_untracked()) {
        let b = json!({"name": n.name.get_untracked(), "ssh_port": 22, "thresholds": {}, "host_instance": i, "vmid": vm, "group_id": null});
        a.config("PATCH", &format!("/api/machines/{id}"), b).await?;
    }
    a.go(&format!("/machines/{id}"));
    Ok(())
}
