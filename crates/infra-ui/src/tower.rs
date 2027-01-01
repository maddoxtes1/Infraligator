// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Changer ou ajouter un docker d'Unraid, avec les mêmes cases que sa page
//! Docker. C'est Unraid qui le refait : il reste modifiable là-bas aussi.
use crate::core::{App, Res, Wanted, now, text_of};
use crate::editor::{Step, Tar, keep_tar, no_sha, not_in_file, open_tar, send_tar, status, tar_target};
use crate::js;
use crate::text::{bytes, explain, t};
use crate::widgets::{Text, badge, button, check, field, finish_to, free, open_modal, select, x_head};
use crate::win::Pane;
use infra_proto::action::valid_container;
use infra_proto::dockerman::{Field, Form};
use leptos::prelude::*;
use serde_json::{Value, json};
use std::collections::HashMap;

/// Une ligne : un port, un dossier, une variable, une étiquette ou un appareil.
type Flag = RwSignal<bool>;

#[derive(Clone, Copy)]
struct Row {
    n: u32,
    /// Sa place dans le modèle d'Unraid. Aucune : ajoutée ici.
    i: Option<usize>,
    kind: &'static str,
    name: Text,
    target: Text,
    value: Text,
    mode: Text,
    hidden: Flag,
    /// Le mot de passe gardé sur Unraid est remplacé par ce qui est tapé.
    typed: Flag,
    /// Valeur d'Unraid quand la case est vide, et explication de l'auteur.
    usual: StoredValue<String>,
    about: StoredValue<String>,
    /// Rangée par l'auteur dans les options avancées.
    more: bool,
    /// Écrite ici, sans modèle : on montre aussi sa clé.
    own: bool,
    /// L'auteur dit qu'il la faut.
    must: bool,
}

#[derive(Clone, Copy)]
struct Ed {
    a: App,
    /// Sa fenêtre, une fois ouverte.
    pane: StoredValue<Option<Pane>>,
    host: Text,
    new: Flag,
    name: Text,
    image: Text,
    network: Text,
    webui: Text,
    icon: Text,
    privileged: Flag,
    start: Flag,
    rows: RwSignal<Vec<Row>>,
    seq: StoredValue<u32>,
    sha: StoredValue<String>,
    /// Paramètres en plus, écrits dans Unraid : gardés, jamais changés d'ici.
    extra: StoredValue<bool>,
    nets: RwSignal<Vec<String>>,
    roots: RwSignal<Vec<String>>,
    /// Machine et laissez-passer pour lire ses noms de dossiers.
    pass: RwSignal<(String, String)>,
    /// La ligne dont la liste de dossiers est ouverte, et ce qu'on a déjà lu.
    browse: RwSignal<Option<u32>>,
    dirs: RwSignal<HashMap<String, Res<Value>>>,
    step: RwSignal<Step>,
    out: Text,
    /// Image prise dans un fichier du PC.
    tar: RwSignal<Option<Tar>>,
    /// Template d'Unraid d'où viennent les cases.
    from: StoredValue<String>,
    /// App du catalogue d'où viennent les cases.
    app: RwSignal<Value>,
}

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn words(v: &Value) -> Vec<String> {
    arr(v).map(text_of).collect()
}

/// Cette machine sait changer les dockers d'Unraid, et l'accepte.
pub fn able(m: &Value) -> bool {
    let h = &m["live"]["data"]["health"];
    m["state"] == "active"
        && h["unraid_edit"] == true
        && h["actions_enabled"] == true
        && h["config"]["templates_enabled"] != false
        && crate::docker::off(m).is_none()
}

fn hosts(a: App) -> Vec<(String, String)> {
    a.view.with_untracked(|v| arr(&v["machines"]).filter(|m| able(m)).map(|m| (text_of(&m["id"]), text_of(&m["name"]))).collect())
}

const KINDS: [&str; 5] = ["Port", "Path", "Variable", "Label", "Device"];

fn title(kind: &str) -> &'static str {
    match kind {
        "Port" => t("Ports", "Ports"),
        "Path" => t("Dossiers", "Folders"),
        "Variable" => t("Variables", "Variables"),
        "Label" => t("Étiquettes Docker", "Docker labels"),
        _ => t("Appareils", "Devices"),
    }
}

fn plus(kind: &str) -> &'static str {
    match kind {
        "Port" => t("+ Port", "+ Port"),
        "Path" => t("+ Dossier", "+ Folder"),
        "Variable" => t("+ Variable", "+ Variable"),
        "Label" => t("+ Étiquette", "+ Label"),
        _ => t("+ Appareil", "+ Device"),
    }
}

impl Ed {
    fn blank(a: App, host: &str) -> Self {
        Self {
            pane: StoredValue::new(None),
            a,
            host: RwSignal::new(host.to_owned()),
            new: RwSignal::new(true),
            name: Text::default(),
            image: Text::default(),
            network: RwSignal::new("bridge".into()),
            webui: Text::default(),
            icon: Text::default(),
            privileged: Flag::default(),
            start: RwSignal::new(true),
            rows: RwSignal::default(),
            seq: StoredValue::new(0),
            sha: StoredValue::default(),
            extra: StoredValue::new(false),
            nets: RwSignal::default(),
            roots: RwSignal::default(),
            pass: RwSignal::default(),
            browse: RwSignal::default(),
            dirs: RwSignal::default(),
            step: RwSignal::new(Step::Edit),
            out: Text::default(),
            tar: RwSignal::default(),
            from: StoredValue::default(),
            app: RwSignal::default(),
        }
    }

    fn row(self, kind: &'static str, v: &Value) -> Row {
        self.seq.update_value(|n| *n += 1);
        let s = |k: &str| RwSignal::new(text_of(&v[k]));
        let mode = match text_of(&v["mode"]) {
            m if m.is_empty() && kind == "Port" => "tcp".into(),
            m if m.is_empty() && kind == "Path" => "rw".into(),
            m => m,
        };
        Row {
            n: self.seq.get_value(),
            i: v["i"].as_u64().and_then(|i| usize::try_from(i).ok()),
            kind,
            name: s("name"),
            target: s("target"),
            value: s("value"),
            mode: RwSignal::new(mode),
            hidden: RwSignal::new(v["hidden"] == true),
            // Une valeur cachée du catalogue est publique : elle se tape ici.
            typed: RwSignal::new(v["i"].is_null()),
            usual: StoredValue::new(text_of(&v["usual"])),
            about: StoredValue::new(text_of(&v["about"])),
            more: v["more"] == true,
            own: v["target"].is_null(),
            must: v["must"] == true,
        }
    }

    fn load(self, v: &Value) {
        self.name.set(text_of(&v["name"]));
        self.image.set(text_of(&v["image"]));
        self.network.set(text_of(&v["network"]));
        self.webui.set(text_of(&v["webui"]));
        self.icon.set(text_of(&v["icon"]));
        self.privileged.set(v["privileged"] == true);
        self.sha.set_value(text_of(&v["sha256"]));
        self.extra.set_value(v["extra"] == true);
        self.from.set_value(text_of(&v["from"]));
        self.app.set(v["app"].clone());
        if v["networks"].is_array() {
            self.places(v);
        }
        let l = arr(&v["fields"]).filter_map(|f| Some(self.row(KINDS.into_iter().find(|k| f["kind"] == *k)?, f))).collect();
        self.rows.set(l);
    }

    fn places(self, v: &Value) {
        self.nets.set(words(&v["networks"]));
        self.roots.set(words(&v["roots"]));
        self.pass.set((self.host.get_untracked(), text_of(&v["pass"])));
        self.dirs.set(HashMap::new());
    }

    fn form(self) -> Form {
        let s = |x: Text| x.get_untracked().trim().to_owned();
        let fields = self.rows.with_untracked(|l| {
            l.iter()
                // Un appareil du catalogue laissé vide ne sert à rien.
                .filter(|r| r.i.is_some() || r.kind != "Device" || r.own || !r.value.with_untracked(|v| v.trim().is_empty()))
                .map(|r| {
                    let secret = r.hidden.get_untracked();
                    // Un mot de passe déjà gardé ne revient jamais ici : sans
                    // rien de tapé, on demande à Unraid de garder le sien.
                    let keep = secret && r.i.is_some() && !r.typed.get_untracked();
                    let target = s(r.target);
                    let name = Some(s(r.name)).filter(|n| !n.is_empty()).unwrap_or_else(|| match r.kind {
                        "Device" => t("Appareil", "Device").into(),
                        _ => target.clone(),
                    });
                    let value = if r.kind == "Variable" || r.kind == "Label" { r.value.get_untracked() } else { s(r.value) };
                    Field { i: r.i, kind: r.kind.into(), name, target, value: (!keep).then_some(value), mode: s(r.mode), hidden: secret }
                })
                .collect()
        });
        Form { image: s(self.image), network: s(self.network), webui: s(self.webui), icon: s(self.icon), privileged: self.privileged.get_untracked(), fields }
    }

    async fn apply(self, danger: bool) -> Res<()> {
        let (a, id) = (self.a, self.host.get_untracked());
        let (new, name) = (self.new.get_untracked(), self.name.get_untracked().trim().to_owned());
        if !a.machine(&id).is_some_and(|m| able(&m)) {
            return Err(t("Choisis une machine.", "Choose a machine.").into());
        }
        if name.len() < 2 || !valid_container(&name) {
            return Err(
                t("Nom : deux lettres ou chiffres au moins, sans espace ni accent.", "Name: at least two letters or digits, no spaces or accents.").into()
            );
        }
        let form = self.form();
        if let Some(r) = self.rows.with_untracked(|l| l.iter().find(|r| r.must && r.kind != "Label" && s_empty(r)).copied()) {
            return Err(format!("{} : {}", t("À remplir", "To fill in"), r.name.get_untracked()));
        }
        // Ce qui donne des droits est déjà écrit au-dessus du bouton : une seule signature.
        let danger = danger || (new && !self.warns().is_empty());
        let mut p = json!({"form": form});
        if new {
            p["new"] = true.into();
            p["start"] = self.start.get_untracked().into();
            let from = self.from.get_value();
            if !from.is_empty() {
                p["from"] = from.into();
                p["sha256"] = self.sha.get_value().into();
            }
        } else {
            p["sha256"] = self.sha.get_value().into();
        }
        if danger {
            p["allow_dangerous"] = true.into();
        }
        let first = match self.send(&id, &name, p).await {
            Ok(j) => j,
            Err(e) => {
                self.step.set(Step::Edit);
                return Err(e);
            }
        };
        self.out.set(String::new());
        self.step.set(Step::Work(if new { t("Installation en cours…", "Installing…") } else { t("Remplacement en cours…", "Replacing…") }));
        let r = finish_to(a, &id, first, move |j| self.out.set(text_of(&j["output"]))).await;
        a.refresh().await;
        match r {
            Ok(j) => {
                self.out.set(text_of(&j["output"]));
                self.drop_tar();
                // La suite est un changement : on relit ce qu'Unraid a gardé, avant de dire que c'est fini.
                if let Ok(v) = a.read(&id, &format!("/v1/containers/{name}/template")).await {
                    self.new.set(false);
                    if let Some(p) = self.pane.get_value() {
                        p.key.set(key_of(&id, &name));
                    }
                    self.load(&v);
                }
                self.step.set(Step::Done(j["result"]["warn"].as_str().map(str::to_owned)));
            }
            Err(e) => {
                let e = explain(&e);
                self.step.set(match e.split_once("refusé sans signature critique :") {
                    Some((_, w)) => Step::Risk(w.trim().to_owned()),
                    None => Step::Failed(e),
                });
            }
        }
        Ok(())
    }
}

/// Une case qu'il faut remplir, et qui est vide.
fn s_empty(r: &Row) -> bool {
    r.value.with_untracked(|v| v.trim().is_empty()) && r.usual.with_value(String::is_empty) && !(r.hidden.get_untracked() && r.i.is_some())
}

impl Ed {
    fn drop_tar(self) {
        if let Some(x) = self.tar.get_untracked() {
            js::file_drop(&x.id);
            self.tar.set(None);
        }
    }

    /// L'image du PC d'abord s'il y en a une, avec la même signature que le reste.
    async fn send(self, id: &str, name: &str, mut p: Value) -> Res<Value> {
        let a = self.a;
        let image = self.image.get_untracked().trim().to_owned();
        let Some(x) = self.tar.get_untracked().filter(|x| x.names.contains(&image)) else {
            return a.send(id, "unraid.docker", name, p).await;
        };
        let sha = x.sha.get_untracked();
        if sha.is_empty() {
            return Err(no_sha());
        }
        p["local"] = true.into();
        let policy = a.fresh_policy(id).await;
        let want = |action: &str, target: String, params: Value| Wanted { agent: id.into(), action: action.into(), target, params, policy: policy.clone() };
        let install = || want("unraid.docker", name.to_owned(), p.clone());
        let mut l = a.sign_all(vec![want("image.load", tar_target(&x.file), json!({"sha256": sha})), install()]).await?;
        // Une signature ne vaut que deux minutes : un gros fichier peut les dépasser.
        let late = now() + 100;
        if !send_tar(a, self.step, id, &x, &l[0]).await?(&image) {
            return Err(not_in_file(&image));
        }
        let env = if now() < late { l.pop() } else { a.sign_all(vec![install()]).await?.pop() }.ok_or("wrong_action")?;
        a.post(&format!("/api/machines/{id}/action"), json!(env)).await
    }

    /// Ce que ce docker pourra faire sur Unraid, en clair. La machine le revérifie.
    fn warns(self) -> Vec<String> {
        let mut l = vec![];
        if self.privileged.get() {
            l.push(t("Mode privilégié : les mêmes pouvoirs qu'Unraid lui-même.", "Privileged mode: the same powers as Unraid itself.").to_owned());
        }
        if self.extra.get_value() {
            l.push(t("Des paramètres en plus, gardés dans ce template d'Unraid.", "Extra parameters, kept in this Unraid template.").into());
        }
        if self.network.with(|n| n == "host") {
            l.push(t("Réseau « host » : il voit tout le réseau d'Unraid.", "\"host\" network: it sees all of Unraid's network.").into());
        }
        let name = self.name.with(|n| n.trim().to_lowercase());
        let roots = self.roots.get();
        self.rows.with(|rows| {
            for r in rows {
                let v = r.value.with(|v| v.trim().trim_end_matches('/').to_owned());
                let v = if v.is_empty() && !r.value.with(|v| v.trim().is_empty()) { "/".to_owned() } else { v };
                if v.is_empty() {
                    continue;
                }
                if r.kind == "Device" {
                    l.push(format!("{} {v}", t("Accès à l'appareil", "Access to the device")));
                }
                if r.kind != "Path" {
                    continue;
                }
                let own = ["/mnt/user/appdata/", "/mnt/cache/appdata/"]
                    .iter()
                    .any(|d| v.to_lowercase().strip_prefix(d).is_some_and(|x| x.split('/').next() == Some(&name)));
                if own || roots.iter().any(|d| v == *d || v.starts_with(&format!("{}/", d.trim_end_matches('/')))) {
                    continue;
                }
                let all = match v.as_str() {
                    "/" | "/mnt" | "/mnt/user" | "/mnt/user0" => t(" : tout ce qu'il y a sur Unraid", ": everything on Unraid"),
                    x if x.starts_with("/boot") => t(" : la clé USB d'Unraid et ses mots de passe", ": Unraid's flash drive and its passwords"),
                    x if x.ends_with("docker.sock") => t(" : il commande tous les dockers, donc Unraid", ": it controls every container, hence Unraid"),
                    _ => "",
                };
                let rw = if r.mode.with(|m| m.starts_with("ro")) { t("Lire", "Read") } else { t("Lire et changer", "Read and change") };
                l.push(format!("{rw} {v}{all}"));
            }
        });
        l
    }
}

/// La même config ne s'ouvre qu'une fois.
fn key_of(machine: &str, name: &str) -> String {
    format!("unraid/{machine}/{name}")
}

/// Changer un docker d'Unraid.
pub fn edit(a: App, machine: String, name: String) {
    if crate::win::front(a, &key_of(&machine, &name), None) {
        return;
    }
    a.run(async move {
        let v = a.read(&machine, &format!("/v1/containers/{name}/template")).await?;
        let e = free(|| Ed::blank(a, &machine));
        e.new.set(false);
        free(|| e.load(&v));
        if v["old"] == true {
            return Err(t(
                "Ce docker a un modèle trop ancien : ouvre-le dans Unraid et clique une fois sur « Apply ».",
                "This container's template is too old: open it in Unraid and click \"Apply\" once.",
            )
            .into());
        }
        show(e);
        Ok(())
    });
}

/// En ajouter un.
pub fn create(a: App, on: &str) {
    let host = best(a, on);
    a.run(async move {
        let v = a.read(&host, "/v1/templates").await?;
        let e = free(|| Ed::blank(a, &host));
        e.places(&v);
        show(e);
        Ok(())
    });
}

/// Pour mettre un texte tapé dans une adresse.
fn escape(s: &str) -> String {
    s.bytes().take(60).map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Le catalogue Community Applications : chercher, choisir, puis les cases.
pub fn apps(a: App, on: &str) {
    let on = free(|| StoredValue::new(on.to_owned()));
    let v = free(|| RwSignal::new(None::<Value>));
    let err = free(Text::default);
    let (q, cat) = free(|| (Text::default(), Text::default()));
    let turn = free(|| StoredValue::new(0_u32));
    let find = move || {
        turn.update_value(|n| *n += 1);
        let me = turn.get_value();
        leptos::task::spawn_local(async move {
            // Une seule demande quand on tape vite.
            crate::widgets::sleep(if v.with_untracked(Option::is_some) { 250 } else { 0 }).await;
            if turn.get_value() != me {
                return;
            }
            let u = format!("/api/apps?q={}&cat={}", escape(&q.get_untracked()), escape(&cat.get_untracked()));
            let r = a.get(&u).await;
            if turn.get_value() == me {
                match r {
                    Ok(x) => {
                        err.set(String::new());
                        v.set(Some(x));
                    }
                    Err(e) => err.set(explain(&e)),
                }
            }
        });
    };
    find();
    open_modal(a, move || {
        view! {
            <div class="tpl-head">{x_head(t("Apps d'Unraid", "Unraid apps"), move || a.close())}</div>
            <div class="row apps-top"><input type="search" id="appq" class="grow" placeholder=t("Chercher une app", "Search for an app") aria-label=t("Chercher une app", "Search for an app") prop:value=q on:input:target=move |x| { q.set(x.target().value()); find(); } />
                <select aria-label=t("Catégorie", "Category") on:change:target=move |x| { cat.set(x.target().value()); find(); }><option value="">{t("Toutes les catégories", "All categories")}</option>
                    {move || { let now = cat.get_untracked(); words(&v.with(|v| v.as_ref().map(|v| v["cats"].clone()).unwrap_or_default())).into_iter().map(|c| { let on = c == now; view! { <option value=c.clone() selected=on>{c.clone()}</option> } }).collect_view() }}</select></div>
            <p class="muted small">{t("Le catalogue Community Applications, le même que dans Unraid. Il vient d'Internet et tout le monde peut y publier : regarde qui a fait une app avant de l'installer. Les plugins n'y sont pas.", "The Community Applications catalogue, the same as in Unraid. It comes from the Internet and anyone can publish in it: look at who made an app before installing it. Plugins are not included.")}</p>
            {move || { let e = err.get(); (!e.is_empty()).then(|| view! { <p class="note bad">{t("Catalogue impossible à lire : ", "The catalogue could not be read: ")}{e}</p>{button(t("Réessayer", "Try again"), "", move || async move { find(); Ok(()) })} }) }}
            {move || (v.with(Option::is_none) && err.with(String::is_empty)).then(|| view! { <p class="note"><i class="turn" aria-hidden="true">"↻"</i>" "{t("Lecture du catalogue…", "Reading the catalogue…")}</p> })}
            <div class="grid shelf apps">{move || v.with(|v| v.as_ref().map(|v| arr(&v["apps"]).cloned().collect::<Vec<_>>()).unwrap_or_default()).into_iter().map(|x| {
                let id = x["id"].to_string();
                let name = text_of(&x["name"]);
                let picture = crate::images::of_image(&text_of(&x["image"]));
                view! { <div class="part-of card-of"><div class="who">{picture}<div><div class="strong">{name.clone()}</div><div class="muted small">{t("par ", "by ")}{text_of(&x["author"])}</div></div></div>
                    <p class="small">{text_of(&x["about"])}</p>
                    <div class="row tight">{(x["official"] == true).then(|| badge("good", t("Image officielle", "Official image")))}{(x["beta"] == true).then(|| badge("", t("Bêta", "Beta")))}{(x["privileged"] == true).then(|| badge("warning", t("Mode privilégié", "Privileged mode")))}{(x["extra"] == true).then(|| badge("", t("Demande des paramètres en plus", "Needs extra parameters")))}</div>
                    <div class="row foot"><button type="button" class="primary" aria-label=format!("{} {name}", t("Choisir", "Choose")) on:click=move |_| pick(a, on.get_value(), id.clone())>{t("Choisir", "Choose")}</button></div></div> }
            }).collect_view()}</div>
            {move || v.with(|v| v.as_ref().map(|v| { let n = arr(&v["apps"]).count(); let all = v["total"].as_u64().unwrap_or(0); if all == 0 { t("Aucune app trouvée.", "No app found.").to_owned() } else if all > n as u64 { format!("{n} {} {all}. {}", t("sur", "of"), t("Précise ta recherche pour voir les autres.", "Refine your search to see the others.")) } else { String::new() } })).map(|s| view! { <p class="muted small">{s}</p> })}
        }
    });
}

/// Le premier Unraid qui sait le faire, ou celui de la page.
fn best(a: App, on: &str) -> String {
    let l = hosts(a);
    l.iter().find(|h| h.0 == on).or(l.first()).map(|h| h.0.clone()).unwrap_or_default()
}

fn pick(a: App, on: String, id: String) {
    a.run(async move {
        let host = best(a, &on);
        let x = a.get(&format!("/api/apps/{id}")).await?;
        let v = a.read(&host, "/v1/templates").await?;
        let e = free(|| Ed::blank(a, &host));
        free(|| {
            e.places(&v);
            e.load(&x);
        });
        show(e);
        Ok(())
    });
}

/// Les templates déjà gardés sur Unraid : dockers installés et enlevés.
pub fn kept(a: App, on: &str) {
    let mut hosts = hosts(a);
    if hosts.iter().any(|h| h.0 == on) {
        hosts.retain(|h| h.0 == on);
    }
    a.run(async move {
        let many = hosts.len() > 1;
        let mut l = vec![];
        for (id, name) in hosts {
            let v = a.read(&id, "/v1/templates").await?;
            l.extend(arr(&v["saved"]).map(|x| (id.clone(), name.clone(), x.clone())));
        }
        l.sort_by_key(|x| (x.2["used"] == true, text_of(&x.2["name"]).to_lowercase()));
        let l = free(|| StoredValue::new(l));
        let q = free(Text::default);
        open_modal(a, move || {
            view! {
                <div class="tpl-head">{x_head(t("Templates gardés sur Unraid", "Templates kept on Unraid"), move || a.close())}</div>
                <p class="muted">{t("Unraid garde les cases de tes dockers, même enlevés. Ses mots de passe restent sur Unraid.", "Unraid keeps the boxes of your containers, even removed ones. Their passwords stay on Unraid.")}</p>
                <input type="search" placeholder=t("Chercher", "Search") aria-label=t("Chercher", "Search") prop:value=q on:input:target=move |x| q.set(x.target().value()) />
                <div class="grid shelf apps">{move || { let f = q.with(|q| q.trim().to_lowercase()); l.get_value().into_iter().filter(|x| format!("{} {}", text_of(&x.2["name"]), text_of(&x.2["image"])).to_lowercase().contains(&f)).map(|(host, at, x)| {
                    let (id, name, image) = (text_of(&x["id"]), text_of(&x["name"]), text_of(&x["image"]));
                    let (used, old) = (x["used"] == true, x["old"] == true);
                    let picture = crate::images::of_image(&image);
                    view! { <div class="part-of card-of"><div class="who">{picture}<div class="strong">{name.clone()}</div></div>
                        <p class="muted small mono">{image}</p>{many.then(|| view! { <p class="small">{at}</p> })}
                        {used.then(|| badge("good", t("Déjà installé", "Already installed")))}
                        {old.then(|| view! { <p class="small muted">{t("Trop ancien : ouvre-le une fois dans Unraid.", "Too old: open it once in Unraid.")}</p> })}
                        {(!old).then(|| view! { <div class="row foot"><button type="button" class:primary=!used aria-label=format!("{} {name}", t("Choisir", "Choose")) on:click=move |_| {
                            let (host, id) = (host.clone(), id.clone());
                            a.run(async move {
                                let v = a.read(&host, &format!("/v1/templates/{id}")).await?;
                                let e = free(|| Ed::blank(a, &host));
                                free(|| e.load(&v));
                                // Un deuxième du même docker : il lui faut son propre nom.
                                if used { e.name.set(String::new()); }
                                show(e);
                                Ok(())
                            });
                        }>{if used { t("En faire un autre", "Make another one") } else { t("Choisir", "Choose") }}</button></div> })}</div> }
                }).collect_view() }}</div>
                {l.with_value(Vec::is_empty).then(|| view! { <p class="muted">{t("Aucun template sur cet Unraid.", "No template on this Unraid.")}</p> })}
            }
        });
        Ok(())
    });
}

/// Ce que dit le catalogue de cette app.
fn about(e: Ed) -> impl IntoView {
    move || {
        let x = e.app.get();
        x.is_object().then(|| {
            let s = |k: &str| text_of(&x[k]);
            let (about, note, asks) = (s("about"), s("note"), s("asks"));
            let link = |k: &str, n: &'static str| { let u = s(k); (!u.is_empty()).then(|| view! { <a href=u target="_blank" rel="noopener noreferrer">{n}" ↗"</a> }) };
            view! { <section class="part-of"><p class="small">{t("Par ", "By ")}<b>{s("author")}</b>". "{about}</p>
                {(!note.is_empty()).then(|| view! { <p class="small"><b>{t("À savoir : ", "Good to know: ")}</b>{note}</p> })}
                <div class="row">{link("project", t("Son projet", "Its project"))}{link("support", t("Aide", "Support"))}</div>
                {(!asks.is_empty()).then(|| view! { <div class="note"><b>{t("Cette app demande des paramètres en plus, qui ne sont jamais appliqués d'ici :", "This app needs extra parameters, which are never applied from here:")}</b><pre class="why">{asks}</pre>
                    <p class="small">{t("Sans eux, elle peut mal marcher. Après l'installation, ajoute-les toi-même dans Unraid : clique sur le docker, « Edit », « Advanced View », « Extra Parameters ».", "Without them, it may not work well. After installing, add them yourself in Unraid: click the container, \"Edit\", \"Advanced View\", \"Extra Parameters\".")}</p></div> })}
            </section> }
        })
    }
}

/// L'image prise dans un fichier du PC, à la place d'Internet.
fn tar_box(e: Ed) -> impl IntoView {
    move || {
        let x = e.tar.get()?;
        let (id, sha) = (x.id.clone(), x.sha);
        let right = {
            let n = x.names.clone();
            Memo::new(move |_| e.image.with(|i| n.iter().any(|n| n == i.trim())))
        };
        Some(view! { <section class="part-of tarfile"><div class="row between"><b>{x.file}" "<span class="muted small">{bytes(x.size)}</span></b>
        <button type="button" class="link" on:click=move |_| { js::file_drop(&id); e.tar.set(None); e.image.set(String::new()); }>{t("Enlever ce fichier", "Remove this file")}</button></div>
        {(x.names.len() > 1).then(|| view! { <p class="small">{t("Ce fichier contient plusieurs images. Laquelle ?", "This file holds several images. Which one?")}</p><div class="row">{x.names.iter().map(|n| { let (n1, n2, n3) = (n.clone(), n.clone(), n.clone()); view! { <button type="button" class="chip" aria-pressed=move || e.image.with(|i| *i == n1).to_string() on:click=move |_| e.image.set(n2.clone())>{n3}</button> } }).collect_view()}</div> })}
        {move || (!right.get()).then(|| view! { <p class="note bad">{t("Le nom de l'image a changé : ce fichier ne sera pas utilisé.", "The image name has changed: this file will not be used.")}</p> })}
        <p class="small muted">{t("Envoyée seulement à Unraid, sans Internet, quand tu signes. Pour la mettre à jour, importe un nouveau fichier. Empreinte SHA-256 :", "Sent only to Unraid, without the Internet, when you sign. To update it, import a new file. SHA-256 fingerprint:")}</p>
        <div class="value mono">{move || sha.with(|s| if s.is_empty() { t("calcul en cours…", "computing…").to_owned() } else { s.clone() })}</div>
        <p class="small">{t("Une image peut contenir n'importe quel programme : choisis seulement un fichier que tu connais.", "An image can hold any program: only choose a file you know.")}</p></section> })
    }
}

/// Une case toute simple, avec son explication.
fn cell(label: &'static str, v: Text, hint: impl Into<String>) -> impl IntoView {
    let hint = hint.into();
    view! { <label class="field"><span>{label}</span><input prop:value=v placeholder=hint autocomplete="off" spellcheck="false" on:input:target=move |x| v.set(x.target().value()) /></label> }
}

/// La case d'un dossier d'Unraid : la choisir ouvre la liste.
fn place(e: Ed, r: Row, hint: String) -> impl IntoView {
    let open = move || e.browse.set(Some(r.n));
    view! { <label class="field"><span>{t("Dossier sur Unraid", "Folder on Unraid")}</span><input class="dir" prop:value=r.value placeholder=hint autocomplete="off" spellcheck="false" on:focus=move |_| open() on:click=move |_| open()
    on:keydown=move |k| { if k.key() == "Escape" && e.browse.get_untracked().is_some() { k.stop_propagation(); e.browse.set(None); } }
    on:input:target=move |x| { r.value.set(x.target().value()); open(); } /></label> }
}

/// Le dossier à montrer pour ce texte, et le début du nom tapé à la suite.
fn cut(v: &str) -> (String, String) {
    let v = v.trim();
    if v != "/mnt" && !v.starts_with("/mnt/") {
        return ("/mnt/user".into(), String::new());
    }
    match v.rsplit_once('/') {
        Some(("", _)) => ("/mnt".into(), String::new()),
        Some((d, n)) => (d.trim_end_matches('/').to_owned(), n.to_owned()),
        None => ("/mnt/user".into(), String::new()),
    }
}

impl Ed {
    /// Lit un dossier une seule fois. Sans signature : celle des cases suffit.
    fn look(self, at: String) {
        let (host, pass) = self.pass.get_untracked();
        if pass.is_empty() || host != self.host.get_untracked() || self.dirs.with_untracked(|d| d.contains_key(&at)) {
            return;
        }
        leptos::task::spawn_local(async move {
            let r = self.a.get(&format!("/api/machines/{host}/v1/folders?at={}&pass={pass}", infra_proto::b64(at.as_bytes()))).await;
            self.dirs.update(|d| {
                d.insert(at, r);
            });
        });
    }

    /// Une nouvelle signature, quand le laissez-passer a trop vieilli ou que la machine a changé.
    fn unlock(self) {
        let (a, host) = (self.a, self.host.get_untracked());
        a.run(async move {
            let v = a.read(&host, "/v1/templates").await?;
            self.places(&v);
            Ok(())
        });
    }
}

/// Les dossiers d'Unraid sous la case, comme sur sa page Docker.
fn folders(e: Ed, r: Row) -> impl IntoView {
    let open = Memo::new(move |_| e.browse.get() == Some(r.n));
    let at = Memo::new(move |_| r.value.with(|v| cut(v)));
    let dir = Memo::new(move |_| at.get().0);
    Effect::new(move |_| {
        e.pass.track();
        if open.get() {
            e.look(dir.get());
        }
    });
    let go = move |to: String| r.value.set(format!("{to}/"));
    let crumbs = move || {
        let d = dir.get();
        let mut to = String::new();
        d.split('/')
            .skip(1)
            .map(|p| {
                to = format!("{to}/{p}");
                let to = to.clone();
                view! { <span>"/"</span><button type="button" class="link" on:click=move |_| go(to.clone())>{p.to_owned()}</button> }
            })
            .collect_view()
    };
    // Le dossier habituel de ce docker : il n'y a rien à chercher.
    let own = move || {
        let n = e.name.with(|n| n.trim().to_lowercase());
        let to = format!("/mnt/user/appdata/{n}");
        (n.len() > 1 && valid_container(&n) && !r.value.with(|v| v.trim().starts_with(&to))).then(|| {
            let put = to.clone();
            view! { <button type="button" class="own" on:click=move |_| { r.value.set(put.clone()); e.browse.set(None); }>{t("Prendre ", "Use ")}<b>{to}</b>{t(", son propre dossier", ", its own folder")}</button> }
        })
    };
    let list = move || {
        let (d, typed) = at.get();
        let stale = e.pass.with(|p| p.1.is_empty() || e.host.with(|h| *h != p.0));
        let got = e.dirs.with(|l| l.get(&d).cloned());
        if stale || matches!(&got, Some(Err(x)) if x.contains("lecture à signer")) {
            return view! { <p class="row">{t("La liste des dossiers est fermée.", "The folder list is locked.")}<button type="button" on:click=move |_| e.unlock()>{t("L'ouvrir (signature)", "Open it (signature)")}</button></p> }.into_any();
        }
        let v = match got {
            None => return view! { <p class="muted small">{t("Lecture…", "Reading…")}</p> }.into_any(),
            Some(Err(x)) => return view! { <p class="note bad">{explain(&x)}</p> }.into_any(),
            Some(Ok(v)) => v,
        };
        let low = typed.to_lowercase();
        let mut l: Vec<String> = words(&v["dirs"]).into_iter().filter(|n| n.to_lowercase().contains(&low)).collect();
        l.sort_by_key(|n| !n.to_lowercase().starts_with(&low));
        let there = l.contains(&typed);
        let elsewhere = r.value.with(|v| !v.trim().is_empty() && !v.trim().starts_with("/mnt"));
        // Un disque absent ne se crée pas : le dossier serait en mémoire vive.
        let says = if elsewhere {
            t(
                "Ce chemin n'est pas dans le stockage d'Unraid. Choisis plutôt un dossier ici.",
                "This path is not in Unraid's storage. Choose a folder here instead.",
            )
            .to_owned()
        } else if d == "/mnt" || (v["missing"] == true && d.matches('/').count() < 3) {
            t("Ouvre « user » : tous tes partages y sont.", "Open \"user\": all your shares are there.").to_owned()
        } else if !typed.is_empty() && !there && v["cut"] != true {
            format!("« {typed} » {}", t("n'existe pas encore : il sera créé à l'installation.", "does not exist yet: it will be created when installing."))
        } else if v["missing"] == true {
            t("Ce dossier n'existe pas encore : il sera créé à l'installation.", "This folder does not exist yet: it will be created when installing.")
                .to_owned()
        } else {
            t(
                "Clique pour ouvrir un dossier. Pour en créer un, écris son nom à la suite, dans la case.",
                "Click to open a folder. To create one, type its name after the path, in the box.",
            )
            .to_owned()
        };
        view! {
            {(!l.is_empty()).then(|| view! { <div class="names">{l.into_iter().map(|n| { let to = format!("{d}/{n}"); view! { <button type="button" on:click=move |_| go(to.clone())>{n}</button> } }).collect_view()}</div> })}
            {(v["cut"] == true).then(|| view! { <p class="muted small">{t("Il y en a trop pour tout montrer : écris le nom complet.", "Too many to show them all: type the full name.")}</p> })}
            <p class="small says">{says}</p>
        }.into_any()
    };
    move || {
        open.get().then(|| {
            view! { <div class="dirs"><div class="row between"><div class="crumbs mono">{crumbs}</div>{move || r.value.with(|v| v.trim().starts_with("/mnt/")).then(|| view! { <button type="button" class="primary" on:click=move |_| { r.value.update(|v| if v.len() > 1 { *v = v.trim_end_matches('/').to_owned(); }); e.browse.set(None); }>{t("Prendre ce dossier", "Use this folder")}</button> })}</div>{own}{list}</div> }
        })
    }
}

fn line(e: Ed, r: Row) -> impl IntoView {
    let usual = r.usual.get_value();
    let own = r.own;
    let must = r.must.then(|| t("à remplir", "to fill in"));
    let pick = move |l: &[(&str, &str)]| {
        let mut l: Vec<(String, String)> = l.iter().map(|(k, n)| ((*k).to_owned(), (*n).to_owned())).collect();
        let now = r.mode.get_untracked();
        if !now.is_empty() && l.iter().all(|x| x.0 != now) {
            l.push((now.clone(), now));
        }
        l
    };
    let about = r.about.get_value();
    // Avec un nom, quatre cases : le nom en haut, les deux valeurs dessous, en large.
    let two = r.kind == "Path" || (r.kind == "Port" && !own);
    view! { <div class="line" class:two=two class:port=r.kind == "Port">
        {(r.kind != "Port" || !own).then(|| cell(t("Nom", "Name"), r.name, ""))}
        {match r.kind {
            "Port" => view! {
                {cell(t("Port sur Unraid", "Port on Unraid"), r.value, usual)}
                {cell(t("Port dans le docker", "Port in the container"), r.target, "8080")}
                {select(t("Type", "Type"), r.mode, pick(&[("tcp", "TCP"), ("udp", "UDP")]))}
            }.into_any(),
            "Path" => view! {
                {place(e, r, if own { "/mnt/user/appdata/mon-app".to_owned() } else if usual.is_empty() { must.unwrap_or("").to_owned() } else { usual })}
                {cell(t("Dossier dans le docker", "Folder in the container"), r.target, "/config")}
                {select(t("Accès", "Access"), r.mode, pick(&[("rw", t("Lire et écrire", "Read and write")), ("ro", t("Lire", "Read only"))]))}
            }.into_any(),
            "Device" => cell(t("Appareil", "Device"), r.value, "/dev/dri").into_any(),
            _ => view! {
                {own.then(|| cell(t("Clé", "Key"), r.target, "TZ"))}
                {move || if r.hidden.get() && r.i.is_some() && !r.typed.get() { view! {
                    <div class="field"><span>{t("Valeur", "Value")}</span><div class="row tight">{badge("", t("Cachée, gardée sur Unraid", "Hidden, kept on Unraid"))}
                        <button type="button" class="link small" on:click=move |_| { r.value.set(String::new()); r.typed.set(true); }>{t("Changer", "Change")}</button></div></div>
                }.into_any() } else {
                    let (hide, usual) = (r.hidden.get(), Some(r.usual.get_value()).filter(|u| !u.is_empty()).unwrap_or_else(|| must.unwrap_or("").to_owned()));
                    view! { <label class="field"><span>{t("Valeur", "Value")}</span><input type=if hide { "password" } else { "text" } prop:value=r.value placeholder=usual autocomplete=if hide { "new-password" } else { "off" } spellcheck="false" on:input:target=move |x| r.value.set(x.target().value()) /></label> }.into_any()
                }}
                {(own && r.kind == "Variable").then(|| check(t("Cacher", "Hide"), r.hidden))}
            }.into_any(),
        }}
        <button type="button" class="link" on:click=move |_| e.rows.update(|l| l.retain(|x| x.n != r.n))>{t("Retirer", "Remove")}</button>
        {(r.kind == "Path").then(|| folders(e, r))}
        {(!about.is_empty() && about.len() < 400).then(|| view! { <p class="muted small wide">{about}</p> })}
    </div> }
}

fn part(e: Ed, kind: &'static str) -> impl IntoView {
    let has = Memo::new(move |_| e.rows.with(|l| l.iter().any(|r| r.kind == kind)));
    // Les étiquettes et les appareils servent rarement : juste un bouton.
    view! { <section class="part-of"><div class="row between"><h3>{title(kind)}</h3>
            <button type="button" on:click=move |_| { let r = free(|| e.row(kind, &Value::Null)); e.rows.update(|l| l.push(r)); }>{plus(kind)}</button></div>
        {move || has.get().then(|| view! {
            <For each=move || e.rows.with(|l| l.iter().filter(|r| r.kind == kind && !r.more).copied().collect::<Vec<_>>()) key=|r| r.n let(r)>{line(e, r)}</For>
            {move || { let l = e.rows.with(|l| l.iter().filter(|r| r.kind == kind && r.more).copied().collect::<Vec<_>>()); (!l.is_empty()).then(|| view! { <details><summary>{t("Options avancées", "Advanced options")}</summary>{l.into_iter().map(|r| line(e, r)).collect_view()}</details> }) }}
        })}
    </section> }
}

fn show(e: Ed) {
    let a = e.a;
    let l = hosts(a);
    let where_to = l.iter().find(|h| h.0 == e.host.get_untracked()).map(|h| h.1.clone()).unwrap_or_default();
    let title = move || {
        if e.new.get() {
            format!("{}{where_to}", t("Nouveau docker sur ", "New container on "))
        } else {
            format!("{}{}", t("Config de ", "Settings of "), e.name.get())
        }
    };
    let key = if e.new.get_untracked() { String::new() } else { key_of(&e.host.get_untracked(), &e.name.get_untracked()) };
    crate::win::open(
        a,
        key,
        title,
        move || e.host.get(),
        false,
        move |p| {
            e.pane.set_value(Some(p));
            let (l, one) = (l.clone(), l.len() < 2);
            // Plusieurs peuvent être ouvertes : chacune a son propre champ de fichier.
            let utar = format!("utar-{}", p.n);
            view! {
                <div class="tpl ed uform" on:focusin=move |x| { if event_target::<leptos::web_sys::Element>(&x).closest(".dirs, .dir").ok().flatten().is_none() { e.browse.set(None); } }>
                    <div class="side-by">
                        {about(e)}
                        {(e.new.get_untracked() && !one).then(|| select("Unraid", e.host, l))}
                        <label class="field"><span>{t("Nom", "Name")}</span><input id="uname" prop:value=e.name placeholder="mon-app" autocomplete="off" spellcheck="false" disabled=move || !e.new.get() on:input:target=move |x| e.name.set(x.target().value()) /></label>
                        <div class="with-file">{cell(t("Image Docker", "Docker image"), e.image, "linuxserver/heimdall:latest")}
                            <label class="btn pickfile">{t("Fichier .tar", ".tar file")}<input type="file" id=utar.clone() accept=".tar,.tar.gz,.tgz" title=t("Prendre l'image dans un fichier de ton PC, au lieu d'Internet", "Take the image from a file on your PC, instead of the Internet") on:change:target=move |x| {
                                let kept = keep_tar(a, &utar);
                                x.target().set_value("");
                                if let Some(k) = kept { a.run(async move {
                                    let k = open_tar(a, k).await?;
                                    e.drop_tar();
                                    // Une nouvelle version du même docker garde son nom d'image.
                                    if !k.names.contains(&e.image.get_untracked()) { e.image.set(k.names[0].clone()); }
                                    e.tar.set(Some(k));
                                    Ok(())
                                }); }
                            } /></label></div>
                        {tar_box(e)}
                        {move || { let mut l = e.nets.get(); let now = e.network.get_untracked(); if !now.is_empty() && !l.contains(&now) { l.insert(0, now); } select(t("Réseau", "Network"), e.network, l.into_iter().filter(|n| n != "none").map(|n| (n.clone(), n)).collect()) }}
                        {field(t("Adresse de son site", "Its web page"), e.webui, "text", "http://[IP]:[PORT:8080]/")}
                        <p class="muted small">{t("[IP] et [PORT:8080] sont remplacés par Unraid.", "[IP] and [PORT:8080] are filled in by Unraid.")}</p>
                        {field(t("Adresse de son logo", "Its logo address"), e.icon, "text", "https://…/logo.png")}
                        {move || e.new.get().then(|| check(t("Démarrer avec Unraid", "Start with Unraid"), e.start))}
                        {check(t("Mode privilégié", "Privileged mode"), e.privileged)}
                        {move || e.privileged.get().then(|| view! { <p class="note bad">{t("Ce docker aura les mêmes pouvoirs qu'Unraid lui-même. Une signature critique sera demandée.", "This container will have the same powers as Unraid itself. A critical signature will be required.")}</p> })}
                        {move || (!e.new.get() && e.extra.get_value()).then(|| view! { <p class="note">{t("Ce docker a des paramètres en plus, écrits dans Unraid. Ils sont gardés tels quels, et ne se changent que là-bas.", "This container has extra parameters, written in Unraid. They are kept as they are, and can only be changed there.")}</p> })}
                    </div>
                    <div>{KINDS.into_iter().map(|k| part(e, k)).collect_view()}
                        <p class="muted small">{t("Sans signature critique, un docker n'a accès qu'à son dossier dans appdata", "Without a critical signature, a container can only reach its own appdata folder")}{move || { let r = e.roots.get(); (!r.is_empty()).then(|| format!("{}{}", t(", et à ", ", and "), r.join(", "))) }}"."</p>
                    </div>
                </div>
                <div class="tpl-foot">{move || { let l = if e.new.get() { e.warns() } else { vec![] }; (!l.is_empty()).then(|| view! { <div class="note bad" id="warns"><b>{t("Ce docker aura des droits en plus sur Unraid. Une signature critique sera demandée :", "This container will have extra rights on Unraid. A critical signature will be required:")}</b><ul class="says">{l.into_iter().map(|w| view! { <li>{w}</li> }).collect_view()}</ul></div> }) }}{status(e.step, e.out, move || e.apply(true))}<div class="row between"><button type="button" on:click=move |_| p.close(a)>{t("Fermer", "Close")}</button>
                    {move || (!matches!(e.step.get(), Step::Work(_))).then(|| button(if e.new.get() { t("Installer", "Install") } else { t("Appliquer et redémarrer", "Apply and restart") }, "primary", move || e.apply(false)))}</div></div>
            }
        },
    );
}
