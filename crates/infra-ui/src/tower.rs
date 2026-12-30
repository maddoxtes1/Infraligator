// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Changer ou ajouter un docker d'Unraid, avec les mêmes cases que sa page
//! Docker. C'est Unraid qui le refait : il reste modifiable là-bas aussi.
use crate::core::{App, Res, text_of};
use crate::editor::{Step, status};
use crate::text::{explain, t};
use crate::widgets::{Text, badge, button, check, field, finish_to, free, open_modal, select, x_head};
use infra_proto::action::valid_container;
use infra_proto::dockerman::{Field, Form};
use leptos::prelude::*;
use serde_json::{Value, json};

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
}

#[derive(Clone, Copy)]
struct Ed {
    a: App,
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
    step: RwSignal<Step>,
    out: Text,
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
            step: RwSignal::new(Step::Edit),
            out: Text::default(),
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
            typed: Flag::default(),
            usual: StoredValue::new(text_of(&v["usual"])),
            about: StoredValue::new(text_of(&v["about"])),
            more: v["more"] == true,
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
        self.places(v);
        let l = arr(&v["fields"]).filter_map(|f| Some(self.row(KINDS.into_iter().find(|k| f["kind"] == *k)?, f))).collect();
        self.rows.set(l);
    }

    fn places(self, v: &Value) {
        self.nets.set(words(&v["networks"]));
        self.roots.set(words(&v["roots"]));
    }

    fn form(self) -> Form {
        let s = |x: Text| x.get_untracked().trim().to_owned();
        let fields = self.rows.with_untracked(|l| {
            l.iter()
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
        let mut p = json!({"form": self.form()});
        if new {
            p["new"] = true.into();
            p["start"] = self.start.get_untracked().into();
        } else {
            p["sha256"] = self.sha.get_value().into();
        }
        if danger {
            p["allow_dangerous"] = true.into();
        }
        let first = a.send(&id, "unraid.docker", &name, p).await?;
        self.out.set(String::new());
        self.step.set(Step::Work(if new { t("Installation en cours…", "Installing…") } else { t("Remplacement en cours…", "Replacing…") }));
        let r = finish_to(a, &id, first, move |j| self.out.set(text_of(&j["output"]))).await;
        a.refresh().await;
        match r {
            Ok(j) => {
                self.out.set(text_of(&j["output"]));
                self.step.set(Step::Done(j["result"]["warn"].as_str().map(str::to_owned)));
                // La suite est un changement : on relit ce qu'Unraid a gardé.
                if let Ok(v) = a.read(&id, &format!("/v1/containers/{name}/template")).await {
                    self.new.set(false);
                    self.load(&v);
                }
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

/// Changer un docker d'Unraid.
pub fn edit(a: App, machine: String, name: String) {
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
    let l = hosts(a);
    let host = l.iter().find(|h| h.0 == on).or(l.first()).map(|h| h.0.clone()).unwrap_or_default();
    a.run(async move {
        let v = a.read(&host, "/v1/templates").await?;
        let e = free(|| Ed::blank(a, &host));
        e.places(&v);
        show(e);
        Ok(())
    });
}

/// Une case toute simple, avec son explication.
fn cell(label: &'static str, v: Text, hint: impl Into<String>) -> impl IntoView {
    let hint = hint.into();
    view! { <label class="field"><span>{label}</span><input prop:value=v placeholder=hint autocomplete="off" spellcheck="false" on:input:target=move |x| v.set(x.target().value()) /></label> }
}

fn line(e: Ed, r: Row) -> impl IntoView {
    let usual = r.usual.get_value();
    let own = r.i.is_none();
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
                {cell(t("Dossier sur Unraid", "Folder on Unraid"), r.value, if own { "/mnt/user/appdata/mon-app".to_owned() } else { usual })}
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
                    let (hide, usual) = (r.hidden.get(), r.usual.get_value());
                    view! { <label class="field"><span>{t("Valeur", "Value")}</span><input type=if hide { "password" } else { "text" } prop:value=r.value placeholder=usual autocomplete=if hide { "new-password" } else { "off" } spellcheck="false" on:input:target=move |x| r.value.set(x.target().value()) /></label> }.into_any()
                }}
                {(own && r.kind == "Variable").then(|| check(t("Cacher", "Hide"), r.hidden))}
            }.into_any(),
        }}
        <button type="button" class="link" on:click=move |_| e.rows.update(|l| l.retain(|x| x.n != r.n))>{t("Retirer", "Remove")}</button>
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
    open_modal(a, move || {
        let where_to = l.iter().find(|h| h.0 == e.host.get_untracked()).map(|h| h.1.clone()).unwrap_or_default();
        let (l, one) = (l.clone(), l.len() < 2);
        view! {
            <div class="tpl-head">{x_head(move || if e.new.get() { format!("{}{where_to}", t("Nouveau docker sur ", "New container on ")) } else { format!("{}{}", t("Config de ", "Settings of "), e.name.get_untracked()) }, move || a.close())}</div>
            <div class="tpl ed uform">
                <div class="side-by">
                    {(e.new.get_untracked() && !one).then(|| select("Unraid", e.host, l))}
                    <label class="field"><span>{t("Nom", "Name")}</span><input id="uname" prop:value=e.name placeholder="mon-app" autocomplete="off" spellcheck="false" disabled=move || !e.new.get() on:input:target=move |x| e.name.set(x.target().value()) /></label>
                    {cell(t("Image Docker", "Docker image"), e.image, "linuxserver/heimdall:latest")}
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
            <div class="tpl-foot">{status(e.step, e.out, move || e.apply(true))}<div class="row between"><button type="button" on:click=move |_| a.close()>{t("Fermer", "Close")}</button>
                {move || (!matches!(e.step.get(), Step::Work(_))).then(|| button(if e.new.get() { t("Installer", "Install") } else { t("Appliquer et redémarrer", "Apply and restart") }, "primary", move || e.apply(false)))}</div></div>
        }
    });
}
