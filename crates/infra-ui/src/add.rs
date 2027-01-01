// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Fenêtre « Ajouter une machine » : une commande à lancer, un code à comparer.
use crate::core::{App, Res, text_of};
use crate::editor::slug;
use crate::js;
use crate::parts::arr;
use crate::text::{explain, t, word};
use crate::widgets::{Text, button, check, field, free, open_modal, sleep, x_head};
use crate::win::Pane;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

/// Un système proposé. Entre Linux, le nom ne sert qu'à se retrouver : l'agent
/// regarde lui-même ce que la machine a.
struct Os {
    choice: &'static str,
    image: &'static str,
    name: &'static str,
    /// Type pour l'agent. Vide : rien à installer, il se relie par son API.
    mode: &'static str,
    folder: &'static str,
}

fn systems() -> [Os; 11] {
    let os = |choice, image, name, mode, folder| Os { choice, image, name, mode, folder };
    [
        os("debian", "l:debian-linux", "Debian", "debian", "linux"),
        os("ubuntu", "l:ubuntu-linux", "Ubuntu", "debian", "linux"),
        os("fedora", "l:fedora", "Fedora", "linux", "linux"),
        os("rhel", "l:rocky-linux", "Rocky Linux, AlmaLinux, RHEL", "linux", "linux"),
        os("arch", "l:arch-linux", "Arch Linux", "linux", "linux"),
        os("suse", "g:server", "openSUSE", "linux", "linux"),
        os("other", "l:linux", t("Autre Linux", "Other Linux"), "other", "linux"),
        os("unraid", "l:unraid", "Unraid", "unraid", "nas"),
        os("omv", "g:server", "OpenMediaVault", "debian", "nas"),
        os("opnsense", "l:opnsense", "OPNsense", "", "wall"),
        os("proxmox-api", "l:proxmox", "Proxmox", "", "virt"),
    ]
}

/// Les dossiers du menu : (nom court, image, titre).
fn folders() -> [(&'static str, &'static str, &'static str); 5] {
    [
        ("linux", "l:linux", "Linux"),
        ("windows", "l:windows-11", "Windows"),
        ("nas", "g:disk", "NAS"),
        ("wall", "g:shield", t("Pare-feu", "Firewall")),
        ("virt", "g:layers", t("Virtualisation", "Virtualization")),
    ]
}

/// Pas encore possibles : montrés, mais rien à cliquer.
const LATER: [(&str, &str, &str); 3] =
    [("Windows 11", "l:windows-11", "windows"), ("Windows Server", "l:windows-11", "windows"), ("TrueNAS", "l:truenas", "nas")];

/// Bouton « + Ajouter » de la page Machines : un dossier par sorte de système, un
/// seul ouvert à la fois. Une catégorie n'est pas une machine : elle reste à part.
pub fn menu(a: App, category: fn(App)) -> AnyView {
    let (open, folder) = (RwSignal::new(false), RwSignal::new(""));
    let pic = move |i: &str| crate::images::icon(a, String::new(), i.to_owned());
    let item = move |k: &'static str, img: &str, name: &'static str, hint: &'static str| {
        let go = move |_| {
            open.set(false);
            match k {
                "proxmox-api" => crate::pages::edit_instance(a, None, "proxmox"),
                "opnsense" => crate::pages::edit_instance(a, None, k),
                _ => machine(a, k, None),
            }
        };
        view! { <button type="button" data-k=k on:click=go>{pic(img)}<span class="grow"><b>{name}</b>{(!hint.is_empty()).then(|| view! { <span class="muted small">{hint}</span> })}</span></button> }.into_any()
    };
    let inside = move |f: &'static str| {
        let hint = |o: &Os| if o.mode.is_empty() { t("Par son API, avec une clé en lecture seule", "Through its API, with a read-only key") } else { "" };
        let mut l: Vec<AnyView> = systems().iter().filter(|o| o.folder == f).map(|o| item(o.choice, o.image, o.name, hint(o))).collect();
        let later = LATER.iter().filter(|x| x.2 == f).map(|(n, img, _)| view! { <div class="later">{pic(img)}<span class="grow"><b>{*n}</b><span class="muted small">{t("Pas encore possible", "Not possible yet")}</span></span></div> });
        l.extend(later.map(IntoAny::into_any));
        l
    };
    let names = |f: &str| {
        let own: Vec<&str> = systems().iter().filter(|o| o.folder == f).map(|o| o.name).collect();
        match own.len() {
            0 => t("Pas encore possible", "Not possible yet").to_owned(),
            1..=3 => own.join(", "),
            _ => format!("{}…", own[..3].join(", ")),
        }
    };
    view! {
        <button type="button" class="primary" aria-expanded=move || open.get().to_string() on:click=move |_| { folder.set(""); open.update(|o| *o = !*o) }>{t("+ Ajouter", "+ Add")}</button>
        {move || open.get().then(|| view! { <div class="behind" on:click=move |_| open.set(false)></div><div class="pop kinds folders">
            {folders().map(|(f, img, n)| view! {
                <button type="button" class="dir" data-f=f aria-expanded=move || (folder.get() == f).to_string() on:click=move |_| folder.update(|x| *x = if *x == f { "" } else { f })>
                    {pic(img)}<span class="grow"><b>{n}</b><span class="muted small">{names(f)}</span></span><svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 6l6 6-6 6" /></svg></button>
                {move || (folder.get() == f).then(|| view! { <div class="in-dir">{inside(f)}</div> })}
            }).collect_view()}
            <hr />
            <button type="button" on:click=move |_| { open.set(false); category(a) }>{pic("g:folder")}<span class="grow"><b>{t("Une catégorie", "A category")}</b><span class="muted small">{t("Pour ranger tes machines", "To arrange your machines")}</span></span></button>
        </div> })}
    }
    .into_any()
}

/// Le type que l'agent connaît. « proxmox » est déjà un type.
fn mode_of(choice: &str) -> &'static str {
    systems().iter().find(|s| s.choice == choice).map_or("proxmox", |s| s.mode)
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
    /// Sa fenêtre, une fois ouverte.
    pane: StoredValue<Option<Pane>>,
}

impl New {
    fn close(self, a: App) {
        if let Some(p) = self.pane.get_value() {
            p.close(a);
        }
    }
}

/// `kind` : le système choisi (voir `systems`). `vm` : VM Proxmox déjà choisie.
pub fn machine(a: App, kind: &'static str, vm: Option<(i64, Value)>) {
    free(|| {
        let s = |v: &str| RwSignal::new(v.to_owned());
        let n = New {
            id: s(""),
            name: s(""),
            addr: s(""),
            mode: s(if systems().iter().any(|x| x.choice == kind) { kind } else { "debian" }),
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
            pane: StoredValue::new(None),
        };
        // Choisir une VM remplit le nom et l'adresse : inutile sans Proxmox relié.
        let (from, any) = (RwSignal::new(false), a.view.with_untracked(|v| arr(&v["integrations"]).any(|i| i["type"] == "proxmox")) && vm.is_none());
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
        // Pas encore dans le dashboard : elle n'a pas de terminal à ouvrir d'ici.
        crate::win::open(
            a,
            String::new(),
            || t("Ajouter une machine", "Add a machine").to_owned(),
            String::new,
            true,
            move |p| {
                n.pane.set_value(Some(p));
                view! {
                    {move || (any && n.cmd.with(Option::is_none)).then(|| view! { <div class="tabs">{[(false, t("Par son adresse", "By its address")), (true, t("Depuis Proxmox", "From Proxmox"))].map(|(k, n)| view! { <button type="button" class:on=move || from.get() == k on:click=move |_| from.set(k)>{n}</button> }).collect_view()}</div> })}
                    {move || if from.get() { guests(a, n, from).into_any() } else { steps(a, n).into_any() }}
                }
            },
        );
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
            pane: StoredValue::new(None),
        };
        let key = format!("pve/{}", i["id"]);
        crate::win::open(
            a,
            key,
            || t("Agent sur Proxmox", "Agent on Proxmox").to_owned(),
            String::new,
            true,
            move |p| {
                n.pane.set_value(Some(p));
                view! {
                    <p class="note">{t("Il lit seulement la charge, la mémoire et les disques de ce serveur. Aucune action ni aucun terminal n'est possible par lui, même si le dashboard est piraté.", "It only reads this server's load, memory and disks. No action and no terminal is possible through it, even if the dashboard is hacked.")}</p>
                    {steps(a, n)}
                }
            },
        );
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
    let kinds = systems().into_iter().filter(|s| s.choice != "proxmox-api").map(|Os { choice: k, image: img, name: n, .. }| {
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
                }>{crate::images::icon(a, String::new(), img.into())}<span class="grow"><b>{n}</b>{(k == likely).then(|| view! { <span class="small">{t(" · sans doute", " · probably")}</span> })}<br /><span class="small">{h}</span></span></button> } }).collect_view()}</div>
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
fn guests(a: App, n: New, from: RwSignal<bool>) -> impl IntoView {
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
        {(!any).then(|| view! { <p class="note">{t("Aucun Proxmox n'est relié. ", "No Proxmox is connected. ")}<button type="button" class="link" on:click=move |_| { n.close(a); crate::pages::edit_instance(a, None, "proxmox") }>{t("Relier un Proxmox", "Connect a Proxmox")}</button></p> })}
        {(any && empty).then(|| view! { <p class="note">{t("Toutes tes VM sont déjà dans le dashboard.", "All your VMs are already in the dashboard.")}</p> })}
        <div class="grid shelf">{l.into_iter().map(|(i, g)| {
            let (vm, name, ip) = (g["vmid"].as_i64().unwrap_or(0), text_of(&g["name"]), text_of(&g["ip"]));
            let label = name.clone();
            view! { <div class="part-of card-of"><div class="strong">{name.clone()}</div>
                <p class="small muted">{format!("{} {vm} · {} · {}", if g["type"] == "lxc" { "LXC" } else { "VM" }, text_of(&g["node"]), word(&text_of(&g["status"])))}{(!ip.is_empty()).then(|| format!(" · {ip}"))}</p>
                <div class="row foot"><button type="button" class="primary" aria-label=format!("{} {label}", t("Choisir", "Pick")) on:click=move |_| {
                    // Un pare-feu n'a pas d'agent : il a son propre chemin.
                    if kind_of(&g) == "opnsense" {
                        n.close(a);
                        return crate::pages::wall_from(a, i, &g);
                    }
                    choose(n, i, &g);
                    from.set(false);
                }>{t("Choisir", "Pick")}</button></div></div> }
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
    let at = Memo::new(move |_| if n.code.with(Option::is_some) { 3 } else { 1 + u8::from(n.cmd.with(Option::is_some)) });
    let stages = [t("La machine", "The machine"), t("La commande", "The command"), t("Les deux codes", "The two codes")];
    view! {
        <ol class="stages">{(1u8..).zip(stages).map(|(i, name)| view! { <li class:done=move || { at.get() > i } aria-current=move || (at.get() == i).then_some("step")><span>{move || if at.get() > i { "✓".to_owned() } else { i.to_string() }}</span>{name}</li> }).collect_view()}</ol>
        {move || (at.get() == 1).then(|| view! {
            {move || systems().into_iter().find(|s| s.choice == n.mode.get()).map(|s| view! { <p class="which">{crate::images::icon(a, String::new(), s.image.into())}<b>{s.name}</b>{n.vm.get().map(|v| view! { <span class="muted small">{format!("Proxmox : {} {}", v.1, v.2)}</span> })}</p> })}
            <div class="two">{field(t("Nom affiché", "Display name"), n.name, "text", "Médias")}
                {field(t("Adresse IP", "IP address"), n.addr, "text", "192.0.2.10")}</div>
            <p class="small muted">{t("Celle que le serveur du dashboard peut joindre.", "The one the dashboard's server can reach.")}</p>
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
            {n.pve.get_untracked().is_none().then(|| {
                // Sans type, il se relie par son API : le menu y mène tout droit.
                let of = move |f: &str| systems().into_iter().filter(|s| s.folder == f && !s.mode.is_empty()).collect::<Vec<_>>();
                view! { <label class="field"><span>{t("Système", "System")}</span><select prop:value=n.mode on:change:target=move |e| n.mode.set(e.target().value())>
                    {folders().into_iter().filter(|f| !of(f.0).is_empty()).map(|f| view! { <optgroup label=f.2>{of(f.0).into_iter().map(|s| view! { <option value=s.choice selected=move || n.mode.get_untracked() == s.choice>{s.name}</option> }).collect_view()}</optgroup> }).collect_view()}
                </select></label> }
            })}
                {field(t("Identifiant (minuscules, chiffres, tirets)", "Identifier (lowercase, digits, dashes)"), n.id, "text", "medias")}{field("Port", n.port, "number", "8130")}
                {check(t("Cette machine existe déjà : l'enrôler de nouveau", "This machine already exists: enrol it again"), n.again)}</details>
            <div class="tpl-foot row between"><button type="button" on:click=move |_| n.close(a)>{t("Annuler", "Cancel")}</button>{button(t("Créer la commande", "Create the command"), "primary", move || create(a, n))}</div>
        })}
        {move || (at.get() == 2).then(|| view! {
            <section class="stage"><h3>{t("Lance cette commande sur la machine", "Run this command on the machine")}</h3>
            {move || match n.cmd.get() {
                None => ().into_any(),
                Some((net, one, plain)) => { let c = net.clone().or(one.clone()).unwrap_or_else(|| plain.clone()); let near = one.clone().filter(|_| net.is_some()); let (c2, p2) = (c.clone(), plain.clone()); view! {
                    <pre id="enroll">{c}</pre>
                    <div class="row between"><span class="muted small">{t("Colle-la telle quelle, sans ajouter « sudo » : elle le demande seule si tu n'es pas root. Elle marche une seule fois, pendant 15 minutes.", "Paste it as is, without adding \"sudo\": it asks by itself if you are not root. It works once, for 15 minutes.")}</span><button type="button" on:click=move |_| copy(c2.clone())>{t("Copier", "Copy")}</button></div>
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
        })}
        {move || n.code.get().map(|c| view! {
            <section class="stage"><h3>{t("Compare les deux codes", "Compare the two codes")}</h3>
                <p class="small">{t("La machine affiche aussi un code dans son terminal. S'ils sont différents, quelqu'un intercepte la connexion.", "The machine also shows a code in its terminal. If they differ, someone is intercepting the connection.")}</p>
                <div class="code" id="pair">{c}</div>
                <div class="row between">
                    {button(t("Ils sont différents", "They differ"), "danger", move || async move { a.config("POST", &format!("/api/machines/{}/confirm", n.id.get_untracked()), json!({"ok": false})).await?; n.close(a); a.say(t("Enrôlement annulé. Lance aussi « infra-agent uninstall » sur la machine.", "Enrolment cancelled. Also run \"infra-agent uninstall\" on the machine.")); Ok(()) })}
                    {button(t("Ils sont identiques", "They match"), "primary", move || confirm(a, n))}
                </div></section>
        })}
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
            // Fenêtre fermée. Réduite, elle guette encore.
            if !n.pane.get_value().is_some_and(|p| p.alive(a)) {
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
                            Ok(r) => {
                                n.code.set(Some(text_of(&r["code"])));
                                // Réduite entre-temps : les codes sont à comparer maintenant.
                                if let Some(p) = n.pane.get_value() {
                                    p.show();
                                }
                            }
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
    n.close(a);
    a.go(&format!("/machines/{id}"));
    Ok(())
}
