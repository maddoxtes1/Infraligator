// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! La seule page pour créer et changer un docker, une stack ou un template :
//! le compose à gauche, le même en cases à droite. Écrire d'un côté met l'autre
//! à jour tout de suite. C'est la machine qui contrôle vraiment ce qui s'installe.
use crate::core::{App, Res, Wanted, now, text_of};
use crate::js;
use crate::machine::{MAX_FILE, send_blob};
use crate::parts::arr;
use crate::text::{bytes, explain, t};
use crate::widgets::{Text, area, badge, button, check, field, finish, finish_to, free, open_modal, select, x_head};
use crate::win::{Pane, term_button};
use infra_proto::action::valid_name;
use infra_proto::service::{self, Folder, Port, Service, Var, looks_secret};
use infra_proto::{compose, valid_env_key};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Flag = RwSignal<bool>;

/// Image choisie dans un fichier du PC. Un docker s'en sert quand son image
/// porte un des noms du fichier ; elle part avec l'installation.
#[derive(Clone)]
pub struct Tar {
    pub id: String,
    pub file: String,
    pub size: f64,
    /// Empreinte, vide pendant son calcul.
    pub sha: Text,
    pub names: Vec<String>,
}

/// Garde le fichier choisi, tout de suite : la case se vide juste après.
pub fn keep_tar(a: App, from: &str) -> Option<Tar> {
    let (file, size) = (js::file_name(from), js::file_size(from));
    if file.is_empty() {
        return None;
    }
    if !TARS.iter().any(|x| file.to_lowercase().ends_with(x)) {
        a.say(t("Choisis une image Docker (.tar), faite avec « docker save ».", "Choose a Docker image (.tar), made with \"docker save\"."));
        return None;
    }
    if size > MAX_FILE {
        a.say(t("Ce fichier dépasse 2 Go.", "This file is over 2 GB."));
        return None;
    }
    let id = format!("tar-{}", number());
    js::file_keep(from, &id);
    Some(Tar { id, file, size, sha: free(|| text("")), names: vec![] })
}

/// Lit les noms des images dans le fichier, et commence le calcul de son empreinte.
pub async fn open_tar(a: App, mut x: Tar) -> Res<Tar> {
    let r = js::text(js::tar_names(&x.id).await).and_then(|x| serde_json::from_str::<Vec<String>>(&x).map_err(|_| "bad_tar".to_owned()));
    x.names = match r {
        Ok(l) if !l.is_empty() => l,
        r => {
            js::file_drop(&x.id);
            return Err(r.err().unwrap_or_else(|| {
                t(
                    "Cette image n'a pas de nom. Refais le fichier avec « docker save NOM:VERSION ».",
                    "This image has no name. Make the file again with \"docker save NAME:VERSION\".",
                )
                .into()
            }));
        }
    };
    let (id, sha) = (x.id.clone(), x.sha);
    spawn_local(async move {
        match js::text(js::file_sha(&id).await) {
            Ok(s) => sha.set(s),
            Err(x) => a.failed(&x),
        }
    });
    Ok(x)
}

/// Un nom de fichier que l'action accepte.
pub fn tar_target(f: &str) -> String {
    let n: String = f.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).take(60).collect();
    Some(n.trim_start_matches(['.', '-', '_']).to_owned()).filter(|n| !n.is_empty()).unwrap_or_else(|| "image.tar".into())
}

/// Envoie un fichier déjà signé. Vrai si la machine y a trouvé cette image ; un agent
/// qui ne le dit pas n'empêche rien, il refusera lui-même ensuite.
pub async fn send_tar(a: App, step: RwSignal<Step>, id: &str, x: &Tar, env: &infra_proto::envelope::Envelope) -> Res<impl Fn(&str) -> bool + use<>> {
    step.set(Step::Work(t("Envoi de l'image à la machine…", "Sending the image to the machine…")));
    let first = send_blob(a, id, &x.id, env).await?;
    step.set(Step::Work(t("Image reçue. Docker la lit…", "Image received. Docker is reading it…")));
    let l = finish(a, id, first).await?["result"]["images"].clone();
    Ok(move |n: &str| !l.is_array() || arr(&l).any(|x| *x == *n))
}

pub fn no_sha() -> String {
    t("L'empreinte d'un fichier se calcule encore : attends un instant.", "A file's fingerprint is still being computed: wait a moment.").into()
}

pub fn not_in_file(n: &str) -> String {
    format!("{} {n}", t("La machine n'a pas trouvé cette image dans le fichier :", "The machine did not find this image in the file:"))
}

/// Une ligne du formulaire. `raw` : écrite d'une façon que les cases ne montrent pas.
#[derive(Clone, Copy)]
struct Line {
    n: usize,
    /// Machine et conteneur ; nom et valeur pour une variable.
    a: Text,
    b: Text,
    /// UDP, lecture seule, ou valeur cachée.
    on: Flag,
    /// Nom sous lequel la machine garde la valeur cachée.
    key: Text,
    raw: StoredValue<String>,
}

#[derive(Clone, Copy)]
struct Cells {
    n: usize,
    /// Son nom actuel dans le YAML.
    was: StoredValue<String>,
    name: Text,
    /// Le nom suit l'image tant qu'on n'y a pas touché.
    auto: StoredValue<bool>,
    image: Text,
    restart: Text,
    cpus: Text,
    memory: Text,
    ports: RwSignal<Vec<Line>>,
    folders: RwSignal<Vec<Line>>,
    vars: RwSignal<Vec<Line>>,
    more: StoredValue<Vec<String>>,
    locked: bool,
}

#[derive(Clone, PartialEq)]
enum Mode {
    /// Pas encore installé.
    New,
    /// Stack suivie par la machine.
    Stack,
    /// Lancés à la main : une stack prendra leur place.
    Adopt,
    /// Identifiant, s'il est déjà enregistré.
    Template(Option<i64>),
}

#[derive(Clone, PartialEq)]
pub enum Step {
    Edit,
    Work(&'static str),
    Done(Option<String>),
    Failed(String),
    /// La machine demande une signature critique, et dit pourquoi.
    Risk(String),
}

#[derive(Clone, Copy)]
struct Ed {
    a: App,
    /// Plusieurs peuvent être ouvertes : chacune a ses propres champs de fichier.
    n: usize,
    /// Sa fenêtre, une fois ouverte.
    pane: StoredValue<Option<Pane>>,
    mode: RwSignal<Mode>,
    host: Text,
    name: Text,
    auto: StoredValue<bool>,
    about: Text,
    /// Ports à ouvrir et autres choses à faire dans le pare-feu.
    notes: Text,
    text: Text,
    fault: RwSignal<Option<(usize, &'static str)>>,
    cells: RwSignal<Vec<Cells>>,
    tab: RwSignal<usize>,
    /// Valeurs cachées tapées ici : (valeur, à inventer). Jamais dans le YAML.
    values: RwSignal<BTreeMap<String, (Text, Flag)>>,
    /// Valeurs que la machine a déjà.
    have: RwSignal<BTreeSet<String>>,
    /// Celles qu'elle devra ranger ailleurs que dans le compose.
    moved: StoredValue<Vec<String>>,
    /// Dockers à remplacer, et l'accord donné pour chacun.
    adopt: RwSignal<Vec<(String, Flag)>>,
    lost: StoredValue<Vec<String>>,
    step: RwSignal<Step>,
    out: Text,
    tars: RwSignal<Vec<Tar>>,
}

fn number() -> usize {
    thread_local!(static N: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
    N.set(N.get() + 1);
    N.get()
}

fn text(s: &str) -> Text {
    RwSignal::new(s.to_owned())
}

impl Line {
    fn new(a: &str, b: &str, on: bool, key: &str, raw: &str) -> Self {
        Self { n: number(), a: text(a), b: text(b), on: RwSignal::new(on), key: text(key), raw: StoredValue::new(raw.to_owned()) }
    }
}

impl Cells {
    fn new(s: &Service) -> Self {
        Self {
            n: number(),
            was: StoredValue::new(s.name.clone()),
            name: text(&s.name),
            auto: StoredValue::new(false),
            image: text(&s.image),
            restart: text(&s.restart),
            cpus: text(&s.cpus),
            memory: text(&s.memory),
            ports: RwSignal::new(s.ports.iter().map(|p| Line::new(&p.host, &p.inside, p.udp, "", &p.raw)).collect()),
            folders: RwSignal::new(s.folders.iter().map(|f| Line::new(&f.host, &f.inside, f.ro, "", &f.raw)).collect()),
            vars: RwSignal::new(s.vars.iter().map(|v| Line::new(&v.name, &v.value, !v.hidden.is_empty(), &v.hidden, &v.raw)).collect()),
            more: StoredValue::new(s.more.clone()),
            locked: s.locked,
        }
    }

    /// Une ligne encore incomplète n'est pas écrite dans le YAML.
    fn service(self) -> Service {
        let g = |s: Text| s.with_untracked(|s| s.trim().to_owned());
        let l = |l: RwSignal<Vec<Line>>| l.get_untracked();
        Service {
            name: self.was.get_value(),
            image: g(self.image),
            restart: g(self.restart),
            cpus: g(self.cpus).replace(',', "."),
            memory: g(self.memory),
            ports: l(self.ports)
                .into_iter()
                .map(|x| Port { host: g(x.a), inside: g(x.b), udp: x.on.get_untracked(), raw: x.raw.get_value() })
                .filter(|p| !p.raw.is_empty() || !p.inside.is_empty())
                .collect(),
            folders: l(self.folders)
                .into_iter()
                .map(|x| Folder { host: g(x.a), inside: g(x.b), ro: x.on.get_untracked(), raw: x.raw.get_value() })
                .filter(|p| !p.raw.is_empty() || !p.inside.is_empty())
                .collect(),
            vars: l(self.vars)
                .into_iter()
                .map(|x| {
                    let hide = x.on.get_untracked();
                    let (hidden, value) = if hide { (g(x.key), String::new()) } else { (String::new(), x.b.get_untracked()) };
                    Var { name: g(x.a), value, hidden, raw: x.raw.get_value() }
                })
                .filter(|v| !v.raw.is_empty() || !v.name.is_empty())
                .collect(),
            more: self.more.get_value(),
            locked: self.locked,
        }
    }
}

/// Nom de stack à partir d'une image ou d'un nom libre.
pub fn slug(s: &str) -> String {
    let last = s.rsplit('/').next().unwrap_or(s).split([':', '@']).next().unwrap_or("");
    let mut out = String::new();
    for c in last.trim().to_lowercase().chars() {
        let c = match c {
            'a'..='z' | '0'..='9' => c,
            'à' | 'â' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            _ => '-',
        };
        if !(c == '-' && (out.is_empty() || out.ends_with('-'))) {
            out.push(c);
        }
    }
    out.trim_end_matches('-').chars().take(40).collect::<String>().trim_end_matches('-').to_owned()
}

/// Prévenir tôt : c'est la machine qui contrôle vraiment, et refuse.
fn risks(text: &str) -> Vec<&'static str> {
    let flat: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| l.chars().filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'')).chain(['\n']))
        .collect();
    [
        ("privileged:true", t("accès total à la machine (privileged)", "full access to the machine (privileged)")),
        ("docker.sock", t("contrôle de tout Docker (docker.sock)", "control of all of Docker (docker.sock)")),
        ("network_mode:host", t("réseau de la machine (host)", "the machine's network (host)")),
        ("pid:host", t("programmes de la machine (pid: host)", "the machine's programs (pid: host)")),
        ("cap_add:", t("droits système en plus (cap_add)", "extra system rights (cap_add)")),
        ("-/:/", t("tout le disque de la machine", "the machine's whole disk")),
        ("-/etc", t("réglages de la machine (/etc)", "the machine's settings (/etc)")),
    ]
    .into_iter()
    .filter(|(k, _)| flat.contains(k))
    .map(|x| x.1)
    .collect()
}

pub fn why(code: &str) -> &'static str {
    match code {
        "tab" => t("une tabulation : mets des espaces", "a tab: use spaces instead"),
        "indent" => t("le décalage au début de la ligne ne va pas", "the spaces at the start of the line are wrong"),
        "colon" => t("il manque « : », ou ce qui suit", "a \":\" is missing, or what follows it"),
        "quote" => t("un guillemet n'est pas refermé", "a quote is not closed"),
        "bracket" => t("un crochet ou une accolade n'est pas refermé", "a bracket is not closed"),
        "double" => t("ce nom est écrit deux fois", "this name is written twice"),
        "services" => t("il manque « services: » en haut", "\"services:\" is missing at the top"),
        _ => t("illisible", "unreadable"),
    }
}

/// Ce qui est désactivé sur une machine n'est pas proposé : ni bouton, ni choix.
pub fn allows(m: &Value) -> bool {
    let h = &m["live"]["data"]["health"];
    h["actions_enabled"] == true && h["config"]["templates_enabled"] != false && crate::docker::off(m).or_else(|| crate::docker::no_compose(m)).is_none()
}

/// Machines où l'on peut installer quelque chose.
pub fn hosts(a: App) -> Vec<(String, String)> {
    a.view.with_untracked(|v| arr(&v["machines"]).filter(|m| m["state"] == "active" && allows(m)).map(|m| (text_of(&m["id"]), text_of(&m["name"]))).collect())
}

/// Une machine absente de la liste faute de Compose : on dit laquelle et pourquoi.
fn missing(a: App) -> Option<String> {
    let l: Vec<String> =
        a.view.with_untracked(|v| arr(&v["machines"]).filter(|m| crate::docker::no_compose(m).is_some()).map(|m| text_of(&m["name"])).collect());
    (!l.is_empty()).then(|| {
        format!(
            "{}{}",
            l.join(", "),
            t(" n'est pas dans la liste : Docker Compose n'y est pas installé.", " is not in the list: Docker Compose is not installed there.")
        )
    })
}

/// Les dossiers où cette machine range ses stacks.
fn roots_of(a: App, machine: &str) -> Vec<String> {
    a.view
        .with(|v| arr(&v["machines"]).find(|m| m["id"] == machine).map(|m| arr(&m["live"]["data"]["health"]["config"]["stack_roots"]).map(text_of).collect()))
        .unwrap_or_default()
}

fn has_stack(a: App, machine: &str, stack: &str) -> bool {
    a.machine(machine).is_some_and(|m| arr(&m["live"]["data"]["stacks"]["stacks"]).any(|s| s["name"] == stack))
}

/// L'agent sait lire et réécrire un compose (0.4.0 et plus).
pub fn able(a: App, machine: &str) -> bool {
    a.machine(machine).is_some_and(|m| since(&text_of(&m["live"]["data"]["health"]["version"]), (0, 4)))
}

/// Cette version, ou une plus récente.
pub fn since(v: &str, from: (u32, u32)) -> bool {
    let mut n = v.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
    (n.next().unwrap_or(0), n.next().unwrap_or(0)) >= from
}

/// Pourquoi rien ne peut être changé sur cette machine, s'il y a une raison.
fn blocked(a: App, machine: &str) -> Option<&'static str> {
    let m = a.machine(machine)?;
    let h = &m["live"]["data"]["health"];
    if let Some(w) = crate::docker::off(&m).or_else(|| crate::docker::no_compose(&m)) {
        Some(w)
    } else if !able(a, machine) {
        Some(t("Mets d'abord infra-agent à jour sur cette machine (0.4.0 ou plus).", "First update infra-agent on this machine (0.4.0 or later)."))
    } else if h["actions_enabled"] != true {
        Some(t("Cette machine est en lecture seule.", "This machine is read-only."))
    } else if h["config"]["templates_enabled"] == false {
        Some(t(
            "Cette machine refuse les installations : coche « Autoriser l'installation de dockers » dans sa Config, page Machines.",
            "This machine refuses installs: tick \"Allow installing containers\" in its Settings, on the Machines page.",
        ))
    } else {
        None
    }
}

impl Ed {
    fn new(a: App, mode: Mode, host: &str) -> Self {
        Self {
            a,
            n: number(),
            pane: StoredValue::new(None),
            auto: StoredValue::new(mode == Mode::New),
            mode: RwSignal::new(mode),
            host: text(host),
            name: text(""),
            about: text(""),
            notes: text(""),
            text: text(""),
            fault: RwSignal::new(None),
            cells: RwSignal::default(),
            tab: RwSignal::new(0),
            values: RwSignal::default(),
            have: RwSignal::default(),
            moved: StoredValue::default(),
            adopt: RwSignal::default(),
            lost: StoredValue::default(),
            step: RwSignal::new(Step::Edit),
            out: text(""),
            tars: RwSignal::default(),
        }
    }

    fn now(self) -> Option<Cells> {
        let n = self.tab.get();
        self.cells.with(|l| l.iter().find(|c| c.n == n).or(l.first()).copied())
    }

    /// L'onglet du docker cliqué : par son nom, ou parce que le sien le contient.
    fn pick(self, on: &str) {
        let c = self.cells.with_untracked(|l| {
            let by = |f: &dyn Fn(&str) -> bool| l.iter().find(|c| c.was.with_value(|w| f(w))).copied();
            by(&|w| w == on).or_else(|| by(&|w| on.contains(w)))
        });
        if let Some(c) = c {
            self.tab.set(c.n);
        }
    }

    /// Une seule machine, sauf pour un template.
    fn machine(self) -> String {
        if self.mode.with(|m| matches!(m, Mode::Template(_))) { String::new() } else { self.host.get() }
    }

    /// Le dossier de la stack sur la machine, quand il est certain.
    fn home(self) -> Option<String> {
        let name = self.name.with(|n| n.trim().to_owned());
        let roots = roots_of(self.a, &self.machine());
        let sure = roots.len() == 1 || self.mode.with(|m| *m == Mode::New);
        roots.first().filter(|_| sure && valid_name(&name)).map(|r| format!("{}/{name}", r.trim_end_matches('/')))
    }

    /// Le YAML vient de changer : les cases suivent.
    fn yaml_changed(self) {
        match self.text.with_untracked(|x| service::read(x)) {
            Err(f) => self.fault.set(Some((f.line, f.why))),
            Ok(l) => {
                self.fault.set(None);
                let old = self.cells.get_untracked();
                if old.len() == l.len() && old.iter().zip(&l).all(|(c, s)| c.service() == *s) {
                    return;
                }
                let at = old.iter().position(|c| c.n == self.tab.get_untracked()).unwrap_or(0);
                // Un conteneur inchangé garde ses cases, et le curseur.
                let new: Vec<Cells> = free(|| l.iter().map(|s| old.iter().find(|c| c.service() == *s).copied().unwrap_or_else(|| Cells::new(s))).collect());
                self.tab.set(new.get(at).or(new.first()).map_or(0, |c| c.n));
                if self.auto.get_value()
                    && let Some(c) = new.first()
                {
                    self.name.set(slug(&c.was.get_value()));
                }
                self.cells.set(new);
            }
        }
    }

    /// Une case vient de changer : seules ses lignes du YAML bougent.
    fn cells_changed(self, c: Cells) {
        if let Some(y) = self.text.with_untracked(|x| service::write(x, &c.service())) {
            self.text.set(y);
        }
    }

    fn rename(self, c: Cells, to: &str) {
        let old = c.was.get_value();
        if old == to {
            return;
        }
        if let Some(y) = self.text.with_untracked(|x| service::rename(x, &old, to)) {
            self.text.set(y);
            c.was.set_value(to.to_owned());
        }
    }

    fn image_changed(self, c: Cells) {
        self.cells_changed(c);
        let s = c.image.with_untracked(|i| slug(i));
        if s.is_empty() {
            return;
        }
        if c.auto.get_value() {
            self.rename(c, &s);
            c.name.set(c.was.get_value());
        }
        if self.auto.get_value() && self.cells.with_untracked(|l| l.first().is_some_and(|f| f.n == c.n)) {
            self.name.set(s);
        }
    }

    /// Cache les mots de passe d'un texte collé : ils passent dans les cases.
    fn conceal(self) {
        let (y, found) = self.text.with_untracked(|x| service::conceal(x));
        if found.is_empty() {
            return;
        }
        for (k, v) in found {
            self.value(&k).0.set(v);
        }
        self.text.set(y);
        self.yaml_changed();
        self.a.say(t("Mots de passe trouvés : ils sont maintenant cachés.", "Passwords found: they are now hidden."));
    }

    fn value(self, k: &str) -> (Text, Flag) {
        if let Some(v) = self.values.with_untracked(|v| v.get(k).copied()) {
            return v;
        }
        let v = free(|| (text(""), RwSignal::new(false)));
        self.values.update(|m| {
            m.insert(k.to_owned(), v);
        });
        v
    }

    fn free_key(self, name: &str, service: &str) -> String {
        let taken = |k: &str| {
            self.text.with_untracked(|x| x.contains(&format!("${{{k}")) || x.contains(&format!("${k}"))) || self.have.with_untracked(|h| h.contains(k))
        };
        service::free_key(name, service, taken)
    }

    fn hide(self, c: Cells, l: Line, on: bool) {
        if on {
            let k = self.free_key(&l.a.get_untracked(), &c.was.get_value());
            let v = self.value(&k);
            v.0.set(l.b.get_untracked());
            v.1.set(false);
            l.b.set(String::new());
            l.key.set(k);
        } else {
            let v = self.value(&l.key.get_untracked());
            l.b.set(v.0.get_untracked());
            v.0.set(String::new());
            l.key.set(String::new());
        }
        l.on.set(on);
        self.cells_changed(c);
    }

    /// Nom de variable fini d'être tapé.
    fn named(self, c: Cells, l: Line) {
        let n = l.a.get_untracked();
        let kept = self.have.with_untracked(|h| h.contains(&l.key.get_untracked()));
        if l.on.get_untracked() && !kept && !n.trim().is_empty() {
            let old = self.value(&l.key.get_untracked());
            // Le nom de la valeur gardée suit celui de la variable.
            l.key.set(String::new());
            self.cells_changed(c);
            let k = self.free_key(&n, &c.was.get_value());
            self.values.update(|m| {
                m.insert(k.clone(), old);
            });
            l.key.set(k);
            self.cells_changed(c);
        } else if !l.on.get_untracked() && looks_secret(&n) && !l.b.with_untracked(|v| v.contains("${")) {
            self.hide(c, l, true);
        }
    }

    /// Valeurs `${NOM}` du texte : (nom, valeur par défaut).
    fn holes(self) -> Vec<(String, String)> {
        self.text.with(|x| compose::scan(x).vars)
    }

    fn ready(self) -> Res<()> {
        if let Some((l, w)) = self.fault.get_untracked() {
            return Err(format!("{} {l} : {}", t("YAML, ligne", "YAML, line"), why(w)));
        }
        let l = self.cells.get_untracked();
        if l.is_empty() {
            return Err(t("Il n'y a pas encore de docker ici.", "There is no container here yet.").into());
        }
        let build = self.text.with_untracked(|x| x.contains("build:"));
        if let Some(c) = l.iter().find(|c| c.image.with_untracked(|i| i.trim().is_empty())).filter(|_| !build) {
            self.tab.set(c.n);
            return Err(format!("{} « {} ».", t("Écris l'image Docker de", "Type the Docker image of"), c.was.get_value()));
        }
        Ok(())
    }

    /// Paramètres signés. Les valeurs cachées n'y sont que si elles viennent d'être tapées.
    async fn params(self, danger: bool) -> Res<Value> {
        let text = self.text.get_untracked();
        let used = compose::scan(&text).vars;
        let (mut secrets, mut values, mut invent) = (Vec::new(), Map::new(), Vec::new());
        for (k, default) in &used {
            let (v, made) = self.values.with_untracked(|m| m.get(k).map(|v| (v.0.get_untracked(), v.1.get_untracked()))).unwrap_or_default();
            let kept = self.have.with_untracked(|h| h.contains(k));
            if !v.is_empty() {
                values.insert(k.clone(), json!(v));
            } else if made {
                invent.push(k.clone());
            } else if !self.moved.with_value(|m| m.contains(k)) {
                if kept || !default.is_empty() {
                    continue;
                }
                return Err(format!("{} {k}, {}", t("Écris une valeur pour", "Type a value for"), t("ou clique « Inventer ».", "or click \"Make up\".")));
            }
            secrets.push(k.clone());
        }
        let sha = js::text(js::sha256(&text).await)?;
        let adopt: Vec<String> = self.adopt.with_untracked(|l| l.iter().map(|x| x.0.clone()).collect());
        Ok(json!({
            "compose": text, "sha256": sha, "secrets": secrets, "values": values, "invent": invent, "salt": js::nonce(),
            "replace": self.mode.with_untracked(|m| *m == Mode::Stack), "allow_dangerous": danger, "adopt": adopt,
        }))
    }

    /// Signe, envoie, et suit jusqu'à la fin sans fermer la fenêtre.
    async fn apply(self, danger: bool) -> Res<()> {
        let a = self.a;
        self.ready()?;
        let (id, name) = (self.host.get_untracked(), self.name.get_untracked().trim().to_owned());
        if id.is_empty() {
            return Err(t("Choisis une machine.", "Choose a machine.").into());
        }
        if let Some(w) = blocked(a, &id) {
            return Err(w.into());
        }
        if !valid_name(&name) {
            return Err("bad_name".into());
        }
        let mode = self.mode.get_untracked();
        if mode == Mode::New && has_stack(a, &id, &name) {
            return Err(t("Ce nom est déjà pris sur cette machine.", "This name is already used on this machine.").into());
        }
        if self.adopt.with_untracked(|l| l.iter().any(|x| !x.1.get_untracked())) {
            return Err(t("Coche d'abord chaque docker à remplacer.", "First tick each container to replace.").into());
        }
        let p = self.params(danger).await?;
        let first = match send_all(self, &id, &name, p).await {
            Ok(j) => j,
            Err(e) => {
                self.step.set(Step::Edit);
                return Err(e);
            }
        };
        self.out.set(String::new());
        self.step.set(Step::Work(if mode == Mode::New {
            t("Installation en cours…", "Installing…")
        } else {
            t("Remplacement en cours…", "Replacing…")
        }));
        let r = finish_to(a, &id, first, move |j| self.out.set(text_of(&j["output"]))).await;
        a.refresh().await;
        match r {
            Ok(j) => {
                self.out.set(text_of(&j["output"]));
                // Tout est maintenant gardé par la machine : la suite est un changement.
                self.have.set(compose::scan(&self.text.get_untracked()).vars.into_iter().map(|v| v.0).collect());
                // Vidées sur place : les cases ouvertes gardent les mêmes.
                self.values.with_untracked(|m| {
                    for v in m.values() {
                        v.0.set(String::new());
                        v.1.set(false);
                    }
                });
                self.tars.update(|l| l.drain(..).for_each(|x| js::file_drop(&x.id)));
                self.moved.set_value(vec![]);
                self.adopt.update(Vec::clear);
                self.auto.set_value(false);
                self.mode.set(Mode::Stack);
                if let Some(p) = self.pane.get_value() {
                    p.key.set(key_of(&id, &name));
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

    async fn save_template(self) -> Res<()> {
        self.ready()?;
        let mut b = json!({"name": self.name.get_untracked().trim(), "description": self.about.get_untracked(), "compose": self.text.get_untracked(), "notes": self.notes.with_untracked(|n| n.lines().map(str::to_owned).collect::<Vec<_>>())});
        if let Mode::Template(Some(i)) = self.mode.get_untracked() {
            b["id"] = json!(i);
        }
        let r = self.a.config("POST", "/api/templates", b).await?;
        if let Mode::Template(_) = self.mode.get_untracked() {
            self.mode.set(Mode::Template(r["id"].as_i64()));
        }
        self.a.say(t("Template enregistré", "Template saved"));
        Ok(())
    }
}

// --- ouvertures --------------------------------------------------------------------

const EMPTY: &str = "services:\n  app:\n    image: \"\"\n    restart: unless-stopped\n";

/// Nouveau docker. `on` : machine déjà choisie, sinon la première.
pub fn create(a: App, on: &str) {
    let on = if on.is_empty() { hosts(a).first().map(|h| h.0.clone()).unwrap_or_default() } else { on.to_owned() };
    let e = free(|| Ed::new(a, Mode::New, &on));
    e.text.set(EMPTY.into());
    e.yaml_changed();
    e.name.set(String::new());
    e.cells.with_untracked(|l| l.iter().for_each(|c| c.auto.set_value(true)));
    show(e);
}

pub fn new_template(a: App) {
    let e = free(|| Ed::new(a, Mode::Template(None), ""));
    e.auto.set_value(true);
    e.text.set(EMPTY.into());
    e.yaml_changed();
    e.name.set(String::new());
    e.cells.with_untracked(|l| l.iter().for_each(|c| c.auto.set_value(true)));
    show(e);
}

/// Installe un template, ou l'ouvre pour le changer.
pub fn template(a: App, x: &Value, edit: bool) {
    let on = hosts(a).first().map(|h| h.0.clone()).unwrap_or_default();
    let e = free(|| Ed::new(a, if edit { Mode::Template(x["id"].as_i64()) } else { Mode::New }, &on));
    e.auto.set_value(false);
    e.name.set(text_of(&x["name"]));
    e.about.set(text_of(&x["description"]));
    e.notes.set(arr(&x["notes"]).map(text_of).collect::<Vec<_>>().join("\n"));
    e.text.set(text_of(&x["compose"]));
    e.yaml_changed();
    show(e);
}

/// Config d'une stack suivie. `on` : conteneur à montrer d'abord.
pub fn stack(a: App, machine: String, name: String, on: Option<String>) {
    read(a, Mode::Stack, machine, name, on);
}

/// Config d'un docker lancé à la main.
pub fn container(a: App, machine: String, name: String) {
    read(a, Mode::Adopt, machine, name.clone(), Some(name));
}

/// La même config ne s'ouvre qu'une fois.
fn key_of(machine: &str, name: &str) -> String {
    format!("docker/{machine}/{name}")
}

fn read(a: App, mode: Mode, machine: String, name: String, on: Option<String>) {
    if crate::win::front(a, &key_of(&machine, &name), on.clone()) {
        return;
    }
    a.run(async move {
        if !able(a, &machine) {
            return Err(
                t("Mets d'abord infra-agent à jour sur cette machine (0.4.0 ou plus).", "First update infra-agent on this machine (0.4.0 or later).").into()
            );
        }
        let kind = if mode == Mode::Stack { "stacks" } else { "containers" };
        let r = a.read(&machine, &format!("/v1/{kind}/{name}/compose")).await?;
        let all = |k: &str| arr(&r[k]).map(text_of).collect::<Vec<_>>();
        let e = free(|| Ed::new(a, mode.clone(), &machine));
        e.name.set(r["stack"].as_str().map_or(name, str::to_owned));
        e.text.set(text_of(&r["compose"]));
        e.moved.set_value(all("hidden"));
        e.have.set(compose::scan(&e.text.get_untracked()).vars.into_iter().map(|v| v.0).chain(all("hidden")).collect());
        e.lost.set_value(all("lost"));
        e.adopt.set(free(|| all("containers").into_iter().map(|c| (c, RwSignal::new(false))).collect()));
        e.yaml_changed();
        if let Some(on) = on {
            e.pick(&on);
        }
        show(e);
        Ok(())
    });
}

// --- écran -------------------------------------------------------------------------

/// Identifiant d'un élément de cette fenêtre-ci.
fn own(e: Ed, id: &str) -> String {
    format!("{id}-{}", e.n)
}

fn input(label: &'static str, v: Text, hint: &'static str, on: impl Fn() + 'static) -> impl IntoView {
    view! { <label class="field"><span>{label}</span><input prop:value=v placeholder=hint autocomplete="off" spellcheck="false" on:input:target=move |e| { v.set(e.target().value()); on(); } /></label> }
}

fn tick(label: &'static str, v: Flag, on: impl Fn() + 'static) -> impl IntoView {
    view! { <label class="check"><input type="checkbox" prop:checked=v on:change:target=move |e| { v.set(e.target().checked()); on(); } />{label}</label> }
}

fn section(
    e: Ed,
    c: Cells,
    title: &'static str,
    help: AnyView,
    add: &'static str,
    l: RwSignal<Vec<Line>>,
    cells: fn(Ed, Cells, Line) -> AnyView,
    more: AnyView,
) -> impl IntoView {
    view! {
        <section class="part-of">
            <div class="row between"><h3>{title}</h3><span class="row tight">{more}<button type="button" on:click=move |_| l.update(|l| l.push(free(|| Line::new("", "", false, "", ""))))>{add}</button></span></div>
            <p class="small muted">{help}</p>
            <For each=move || l.get() key=|r| r.n let(r)>
                <div class="line">{if r.raw.with_value(String::is_empty) { cells(e, c, r) } else { view! { <code class="grow">{r.raw.get_value()}</code><span class="muted small">{t("se change dans le YAML", "changed in the YAML")}</span> }.into_any() }}
                    <button type="button" class="link" on:click=move |_| { l.update(|l| l.retain(|x| x.n != r.n)); e.cells_changed(c); }>{t("Enlever", "Remove")}</button></div>
            </For>
        </section>
    }
}

/// Case d'une valeur cachée : tapée, inventée, ou déjà gardée par la machine.
fn hidden(e: Ed, k: String, label: &'static str) -> AnyView {
    let (v, made) = e.value(&k);
    let kept = {
        let k = k.clone();
        move || e.have.with(|h| h.contains(&k))
    };
    let tpl = move || e.mode.with(|m| matches!(m, Mode::Template(_)));
    view! {
        <label class="field"><span>{label}</span>
            <input type="password" autocomplete="new-password" aria-label=k prop:value=v disabled=move || made.get() || tpl()
                placeholder=move || if tpl() { t("demandé à chaque installation", "asked at each install") } else if made.get() { t("inventé par la machine", "made up by the machine") } else if kept() { t("gardé par la machine, inchangé", "kept by the machine, unchanged") } else { t("à remplir", "to fill in") }
                on:input:target=move |x| v.set(x.target().value()) /></label>
        {move || (!tpl()).then(|| view! { <button type="button" class="link" on:click=move |_| { v.set(String::new()); made.update(|m| *m = !*m); }>{if made.get() { t("Ne pas inventer", "Do not make up") } else { t("Inventer", "Make up") }}</button> })}
    }.into_any()
}

fn ports(e: Ed, c: Cells, r: Line) -> AnyView {
    let on = move || e.cells_changed(c);
    view! {
        {input(t("Port sur la machine", "Port on the machine"), r.a, "8080", on)}{input(t("Port dans le conteneur", "Port in the container"), r.b, "80", on)}
        {tick("UDP", r.on, on)}
    }
    .into_any()
}

fn folders(e: Ed, c: Cells, r: Line) -> AnyView {
    let on = move || e.cells_changed(c);
    view! {
        {input(t("Dossier sur la machine", "Folder on the machine"), r.a, t("vide : à côté de la stack", "empty: next to the stack"), on)}{input(t("Dossier dans le conteneur", "Folder in the container"), r.b, "/config", on)}
        {tick(t("Lecture seule", "Read-only"), r.on, on)}
    }.into_any()
}

fn vars(e: Ed, c: Cells, r: Line) -> AnyView {
    view! {
        <label class="field"><span>{t("Nom", "Name")}</span><input prop:value=r.a placeholder="TZ" autocomplete="off" spellcheck="false" on:input:target=move |x| { r.a.set(x.target().value()); e.cells_changed(c); } on:change=move |_| e.named(c, r) /></label>
        {move || if r.on.get() { hidden(e, r.key.get(), t("Valeur cachée", "Hidden value")) } else { input(t("Valeur", "Value"), r.b, "", move || e.cells_changed(c)).into_any() }}
        <label class="check"><input type="checkbox" prop:checked=r.on disabled=move || r.a.with(|n| n.trim().is_empty()) on:change:target=move |x| e.hide(c, r, x.target().checked()) />{t("Cacher", "Hide")}</label>
    }.into_any()
}

fn cells(e: Ed, c: Cells) -> AnyView {
    let on = move || e.cells_changed(c);
    let more = c.more.get_value();
    let policy = c.restart.get_untracked();
    let mut l: Vec<(String, String)> = [
        ("unless-stopped", t("Toujours, sauf si je l'arrête", "Always, unless I stop it")),
        ("always", t("Toujours", "Always")),
        ("on-failure", t("Seulement après une erreur", "Only after an error")),
        ("no", t("Jamais", "Never")),
        ("", t("Jamais (rien d'écrit)", "Never (nothing written)")),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .into();
    if !l.iter().any(|x| x.0 == policy) {
        l.push((policy.clone(), policy));
    }
    if c.locked {
        return view! { <p class="note">{t("Ce docker est écrit d'une façon que les cases ne savent pas changer : modifie-le dans le YAML.", "This container is written in a way the boxes cannot change: edit it in the YAML.")}</p> }.into_any();
    }
    view! {
        <div class="two"><div class="with-file">{input(t("Image Docker", "Docker image"), c.image, "louislam/uptime-kuma:1", move || e.image_changed(c))}
            {move || (!e.mode.with(|m| matches!(m, Mode::Template(_)))).then(|| view! { <label class="btn pickfile">{t("Fichier .tar", ".tar file")}<input type="file" id=own(e, "tar") accept=".tar,.tar.gz,.tgz" title=t("Prendre l'image dans un fichier de ton PC, au lieu d'Internet", "Take the image from a file on your PC, instead of the Internet") on:change:target=move |x| { image_file(e, c, &own(e, "tar")); x.target().set_value(""); } /></label> })}</div>
            <label class="field"><span>{t("Nom du docker", "Container name")}</span><input prop:value=c.name autocomplete="off" spellcheck="false" on:input:target=move |x| { let v = x.target().value(); c.auto.set_value(v.is_empty()); c.name.set(v.clone()); e.rename(c, v.trim()); } /></label></div>
        {tar(e, c)}
        {section(e, c, "Ports", t("Le port de la machine mène au port du conteneur.", "The machine port leads to the container port.").into_any(), t("+ Port", "+ Port"), c.ports, ports, ().into_any())}
        {section(e, c, t("Dossiers", "Folders"), view! { {t("Ce que le docker garde sur la machine.", "What the container keeps on the machine.")}{move || e.home().map(|d| view! { " "{t("Ici, « ./ » est le dossier ", "Here, \"./\" is the folder ")}<code>{d}</code>"." })} }.into_any(), t("+ Dossier", "+ Folder"), c.folders, folders, term_button(e.a, Signal::derive(move || e.machine()), t("Vérifier dans le terminal", "Check in the terminal")).into_any())}
        {section(e, c, "Variables", t("« Cacher » : la valeur est gardée par la machine, et ne se relit plus d'ici.", "\"Hide\": the value is kept by the machine, and can no longer be read from here.").into_any(), t("+ Variable", "+ Variable"), c.vars, vars, ().into_any())}
        <section class="part-of"><h3>{t("Limites", "Limits")}</h3>
            <label class="field"><span>{t("Redémarrer tout seul", "Restart by itself")}</span><select prop:value=c.restart on:change:target=move |x| { c.restart.set(x.target().value()); on(); }>{l.into_iter().map(|(k, n)| { let k2 = k.clone(); view! { <option value=k selected=move || c.restart.with_untracked(|r| *r == k2)>{n}</option> } }).collect_view()}</select></label>
            <div class="two">{input(t("Cœurs au plus", "Cores at most"), c.cpus, t("sans limite, sinon 1.5", "no limit, or 1.5"), on)}{input(t("Mémoire au plus", "Memory at most"), c.memory, t("sans limite, sinon 512m", "no limit, or 512m"), on)}</div></section>
        {(!more.is_empty()).then(|| view! { <p class="small muted">{t("Aussi dans le YAML, gardé tel quel : ", "Also in the YAML, kept as is: ")}{more.join(", ")}</p> })}
    }.into_any()
}

fn yaml(e: Ed) -> impl IntoView {
    let lines = Memo::new(move |_| e.text.with(|x| x.split('\n').count()));
    let numbers = move || {
        let bad = e.fault.get().map(|f| f.0);
        (1..=lines.get()).map(|i| view! { <span class:bad={bad == Some(i)}>{i}</span> }).collect_view()
    };
    view! {
        <div class="yaml"><div class="gut" id=own(e, "gut") aria-hidden="true">{numbers}</div>
            <textarea id=own(e, "yaml") wrap="off" spellcheck="false" autocomplete="off" aria-label="YAML" prop:value=e.text
                on:scroll:target=move |x| if let Some(g) = document().get_element_by_id(&own(e, "gut")) { g.set_scroll_top(x.target().scroll_top()) }
                on:input:target=move |x| { e.text.set(x.target().value()); e.yaml_changed(); }
                on:change=move |_| e.conceal()></textarea></div>
        {move || e.fault.get().map(|(l, w)| view! { <p class="note bad" role="status">{format!("{} {l} : {}", t("Ligne", "Line"), why(w))}</p> })}
    }
}

const TARS: [&str; 3] = [".tar", ".tar.gz", ".tgz"];

/// Fichier compose, ou image `.tar` pour le docker affiché.
fn picked(e: Ed) {
    let a = e.a;
    let id = own(e, "blob");
    let (n, z) = (js::file_name(&id).to_lowercase(), js::file_size(&id));
    if n.is_empty() {
        return;
    }
    if TARS.iter().any(|x| n.ends_with(x)) {
        if let Some(c) = untrack(move || e.now()) {
            image_file(e, c, &id);
        }
        return;
    }
    if ![".yml", ".yaml", ".txt"].iter().any(|x| n.ends_with(x)) {
        return a.say(t("Choisis un compose (.yml) ou une image Docker (.tar).", "Choose a compose file (.yml) or a Docker image (.tar)."));
    }
    if z > 65536.0 {
        return a.say(t("Ce fichier est trop gros pour un compose.", "This file is too big for a compose file."));
    }
    js::file_keep(&id, "compose");
    a.run(async move {
        let y = js::text(js::file_text("compose").await)?;
        js::file_drop("compose");
        e.text.set(y.replace("\r\n", "\n"));
        e.yaml_changed();
        e.conceal();
        Ok(())
    });
}

/// L'image de ce docker vient d'un fichier : son nom va dans la case et le YAML.
fn image_file(e: Ed, c: Cells, from: &str) {
    let a = e.a;
    let Some(x) = keep_tar(a, from) else { return };
    a.run(async move {
        let x = open_tar(a, x).await?;
        let first = x.names[0].clone();
        // Le nouveau fichier remplace celui qui portait déjà ces noms.
        e.tars.update(|l| {
            l.retain(|o| !o.names.iter().any(|n| x.names.contains(n)));
            l.push(x);
        });
        c.image.set(first);
        e.image_changed(c);
        Ok(())
    });
}

/// Le fichier d'où vient l'image de ce docker, s'il y en a un.
fn tar(e: Ed, c: Cells) -> impl IntoView {
    let mine = Memo::new(move |_| {
        let i = c.image.get();
        e.tars.with(|l| l.iter().find(|x| x.names.iter().any(|n| *n == i.trim())).map(|x| x.id.clone()))
    });
    move || {
        let id = mine.get()?;
        let x = e.tars.with_untracked(|l| l.iter().find(|x| x.id == id).cloned())?;
        let sha = x.sha;
        Some(view! { <section class="part-of tarfile"><div class="row between"><b>{x.file}" "<span class="muted small">{bytes(x.size)}</span></b>
        <button type="button" class="link" on:click=move |_| { js::file_drop(&id); e.tars.update(|l| l.retain(|x| x.id != id)); c.image.set(String::new()); e.cells_changed(c); }>{t("Enlever ce fichier", "Remove this file")}</button></div>
        {(x.names.len() > 1).then(|| view! { <p class="small">{t("Ce fichier contient plusieurs images. Laquelle ?", "This file holds several images. Which one?")}</p><div class="row">{x.names.iter().map(|n| { let (n1, n2, n3) = (n.clone(), n.clone(), n.clone()); view! { <button type="button" class="chip" aria-pressed=move || c.image.with(|i| *i == n1).to_string() on:click=move |_| { c.image.set(n2.clone()); e.image_changed(c); }>{n3}</button> } }).collect_view()}</div> })}
        <p class="small muted">{t("Envoyée seulement à la machine choisie, sans Internet, quand tu signes l'installation. Empreinte SHA-256 :", "Sent only to the chosen machine, without the Internet, when you sign the install. SHA-256 fingerprint:")}</p>
        <div class="value mono">{move || sha.with(|s| if s.is_empty() { t("calcul en cours…", "computing…").to_owned() } else { s.clone() })}</div>
        <p class="small">{t("Une image peut contenir n'importe quel programme : choisis seulement un fichier que tu connais.", "An image can hold any program: only choose a file you know.")}</p></section> })
    }
}

/// Fichiers dont une image sert vraiment.
fn files(e: Ed) -> Res<Vec<(Tar, String)>> {
    let used: Vec<String> = e.cells.with_untracked(|l| l.iter().map(|c| c.image.with_untracked(|i| i.trim().to_owned())).collect());
    let list: Vec<Tar> = e.tars.with_untracked(|l| l.iter().filter(|x| x.names.iter().any(|n| used.contains(n))).cloned().collect());
    if list.iter().any(|x| x.sha.with_untracked(String::is_empty)) {
        return Err(no_sha());
    }
    Ok(list.into_iter().map(|x| (x.clone(), tar_target(&x.file))).collect())
}

/// Envoie les images, puis l'installation : une seule signature pour le tout.
/// La machine revérifie l'empreinte signée avant de donner un fichier à Docker.
async fn send_all(e: Ed, id: &str, name: &str, p: Value) -> Res<Value> {
    let (a, list) = (e.a, files(e)?);
    let policy = a.fresh_policy(id).await;
    let want =
        |action: &str, target: &str, params: Value| Wanted { agent: id.into(), action: action.into(), target: target.into(), params, policy: policy.clone() };
    let load = |x: &(Tar, String)| want("image.load", &x.1, json!({"sha256": x.0.sha.get_untracked()}));
    let mut l: Vec<Wanted> = list.iter().map(load).collect();
    l.push(want("template.deploy", name, p.clone()));
    let signed = a.sign_all(l).await?;
    // Une signature ne vaut que deux minutes : un gros fichier peut les dépasser.
    let late = now() + 100;
    for (x, env) in list.iter().zip(&signed) {
        let env = if now() < late { env.clone() } else { a.sign_all(vec![load(x)]).await?.remove(0) };
        let got = send_tar(a, e.step, id, &x.0, &env).await?;
        // La machine a le dernier mot sur ce que contenait le fichier.
        let used = |n: &str| e.cells.with_untracked(|l| l.iter().any(|c| c.image.with_untracked(|i| i.trim() == n)));
        if let Some(n) = x.0.names.iter().find(|n| !got(n) && used(n)) {
            return Err(not_in_file(n));
        }
    }
    let env = if now() < late { signed.into_iter().last() } else { a.sign_all(vec![want("template.deploy", name, p)]).await?.pop() }.ok_or("wrong_action")?;
    a.post(&format!("/api/machines/{id}/action"), json!(env)).await
}

pub fn status<F: Future<Output = Res<()>> + 'static>(step: RwSignal<Step>, out: Text, allow: impl Fn() -> F + Copy + Send + Sync + 'static) -> impl IntoView {
    view! { <div id="step" role="status">{move || match step.get() {
        Step::Edit => ().into_any(),
        Step::Work(w) => view! { <p class="note"><i class="turn" aria-hidden="true">"↻"</i>" "{w}</p> }.into_any(),
        Step::Done(None) => view! { <p>{badge("good", t("C'est en marche.", "It is running."))}</p> }.into_any(),
        Step::Done(Some(w)) => view! { <p class="note bad">{w}</p> }.into_any(),
        Step::Failed(w) => {
            // La dernière partie dit où en est la machine : c'est le plus utile.
            let (why, end) = w.rsplit_once("\n\n").map_or((w.clone(), String::new()), |(a, b)| (a.to_owned(), b.to_owned()));
            view! { <div class="note bad" role="alert"><b>{t("Ça n'a pas marché. ", "It did not work. ")}{end}</b>{hint(&w).map(|n| view! { <p>{n}</p> })}<pre class="why">{why}</pre></div> }.into_any()
        }
        Step::Risk(w) => view! { <div class="note bad"><b>{t("La machine refuse : ", "The machine refuses: ")}</b>{w}<p>{t("Accepte seulement si tu sais pourquoi ce docker en a besoin.", "Accept only if you know why this container needs it.")}</p>{button(t("Autoriser et signer", "Allow and sign"), "danger", allow)}</div> }.into_any(),
    }}
    {move || (!out.with(String::is_empty)).then(|| view! { <details><summary>{t("Ce que Docker a répondu", "What Docker answered")}</summary><pre>{out}</pre></details> })}</div> }
}

/// Les échecs les plus courants, en clair.
fn hint(e: &str) -> Option<&'static str> {
    let l = e.to_lowercase();
    let has = |k: &[&str]| k.iter().any(|k| l.contains(k));
    if has(&["port is already allocated", "address already in use"]) {
        Some(t("Ce port est déjà pris sur cette machine. Choisis-en un autre.", "This port is already used on this machine. Pick another one."))
    } else if has(&["manifest unknown", "pull access denied", "repository does not exist", "not found: manifest"]) {
        Some(t(
            "Cette image n'existe pas, ou elle est privée. Vérifie son nom et sa version.",
            "This image does not exist, or it is private. Check its name and version.",
        ))
    } else if has(&["dial tcp", "no such host", "i/o timeout", "connection refused", "client.timeout", "proxyconnect", "temporary failure", "context deadline"])
    {
        Some(t(
            "La machine n'arrive pas à télécharger l'image : elle n'a sûrement pas accès à Internet. Ouvre-lui le registre dans ton pare-feu, ou importe l'image avec un fichier .tar.",
            "The machine cannot download the image: it probably has no Internet access. Open the registry for it in your firewall, or import the image as a .tar file.",
        ))
    } else {
        None
    }
}

fn show(e: Ed) {
    let a = e.a;
    let l = hosts(a);
    let is = move |m: Mode| e.mode.with(|x| *x == m);
    let tpl = move || e.mode.with(|m| matches!(m, Mode::Template(_)));
    let risky = free(|| Memo::new(move |_| e.text.with(|x| risks(x))));
    // `${NOM}` ailleurs que dans une variable entière.
    let loose = free(|| {
        Memo::new(move |_| {
            e.cells.track();
            let own: Vec<String> = e.text.with(|x| service::read(x)).unwrap_or_default().into_iter().flat_map(|s| s.vars).map(|v| v.hidden).collect();
            e.holes().into_iter().filter(|h| !own.contains(&h.0) && valid_env_key(&h.0)).collect::<Vec<_>>()
        })
    });
    let title = move || match e.mode.get() {
        Mode::New => t("Nouveau docker", "New container").to_owned(),
        Mode::Template(None) => t("Nouveau template", "New template").to_owned(),
        Mode::Template(_) => format!("Template {}", e.name.get()),
        _ => format!("{} {}", t("Config de", "Settings of"), e.name.get()),
    };
    let key =
        if matches!(e.mode.get_untracked(), Mode::Stack | Mode::Adopt) { key_of(&e.host.get_untracked(), &e.name.get_untracked()) } else { String::new() };
    crate::win::open(
        a,
        key,
        title,
        move || e.machine(),
        false,
        move |p| {
            e.pane.set_value(Some(p));
            // Un autre docker de la même stack, cliqué dans la liste : son onglet.
            Effect::new(move |_| {
                if let Some(on) = p.part.get() {
                    e.pick(&on);
                }
            });
            let l = l.clone();
            view! {
                {(is(Mode::New) && !tpl()).then(|| missing(a)).flatten().map(|w| view! { <p class="note">{w}</p> })}
                {move || (!tpl()).then(|| blocked(a, &e.host.get()).map(|w| view! { <p class="note bad">{w}</p> }))}
                {move || is(Mode::Adopt).then(|| view! { <div class="note" id="adopt"><b>{t("Lancé à la main. ", "Started by hand. ")}</b>{t("Pour le changer d'ici, il est recréé avec la même config, et ses dossiers restent. Si le nouveau ne démarre pas, l'ancien revient.", "To change it from here, it is recreated with the same settings, and its folders stay. If the new one does not start, the old one comes back.")}
                    {e.adopt.get().into_iter().map(|(n, ok)| check(format!("{} « {n} »", t("D'accord pour remplacer", "OK to replace")), ok)).collect_view()}
                    {e.lost.with_value(|l| (!l.is_empty()).then(|| view! { <p class="small">{t("Ne sera pas gardé : ", "Will not be kept: ")}{l.join(" ; ")}</p> }))}</div> })}
                <div class="tpl ed">
                    <div class="side-by">
                        <div class="row between"><h3>"YAML"</h3><span class="row tight">
                            <label class="btn pickfile">{t("Importer", "Import")}<input type="file" id=own(e, "blob") accept=".yml,.yaml,.txt,.tar,.tar.gz,.tgz" title=t("Un compose (.yml) ou une image Docker (.tar)", "A compose file (.yml) or a Docker image (.tar)") on:change:target=move |x| { picked(e); x.target().set_value(""); } /></label>
                            <button type="button" on:click=move |_| spawn_local(async move { let _ = js::copy(&e.text.get_untracked()).await; a.say(t("Copié", "Copied")); })>{t("Copier", "Copy")}</button></span></div>
                        {yaml(e)}
                        {move || (!risky.with(Vec::is_empty)).then(|| view! { <div class="note bad" role="alert"><b>{t("À vérifier : ", "Check this: ")}</b>{risky.get().join(", ")}</div> })}
                    </div>
                    <div>
                        <div class="two">
                            <label class="field"><span>{move || if tpl() { t("Nom du template", "Template name") } else { t("Nom de la stack", "Stack name") }}</span><input id="stack" prop:value=e.name autocomplete="off" spellcheck="false" placeholder="mon-app" disabled=move || is(Mode::Stack) on:input:target=move |x| { let v = x.target().value(); e.auto.set_value(v.is_empty()); e.name.set(v); } /></label>
                            {move || if tpl() { field(t("Description", "Description"), e.about, "text", "").into_any() } else if is(Mode::New) { select("Machine", e.host, l.clone()).into_any() } else { view! { <label class="field"><span>"Machine"</span><input disabled=true prop:value=a.machine(&e.host.get()).map(|m| text_of(&m["name"])) /></label> }.into_any() }}
                        </div>
                        {move || if tpl() { area(t("À ouvrir dans le pare-feu, une ligne par règle (rappelé à l'installation)", "To open in the firewall, one rule per line (shown again when installing)"), e.notes).into_any() } else { e.notes.with(|n| (!n.is_empty()).then(|| view! { <div class="note"><b>{t("À ouvrir dans le pare-feu :", "To open in the firewall:")}</b>{n.lines().map(|l| view! { <div>{l.to_owned()}</div> }).collect_view()}</div> })).into_any() }}
                        <div class="tabs">{move || { let one = e.cells.with(Vec::len) < 2; e.cells.get().into_iter().map(|c| view! { <button type="button" class:on=move || e.now().is_some_and(|x| x.n == c.n) class:off=one on:click=move |_| e.tab.set(c.n)>{c.name}</button> }).collect_view() }}
                            <button type="button" disabled=move || e.fault.with(Option::is_some) on:click=move |_| {
                                let n = (2..).map(|i| format!("app{i}")).find(|n| e.cells.with_untracked(|l| l.iter().all(|c| c.was.with_value(|w| w != n)))).unwrap_or_default();
                                if let Some(y) = e.text.with_untracked(|x| service::add(x, &n)) { e.auto.set_value(false); e.text.set(y); e.yaml_changed(); if let Some(c) = e.cells.with_untracked(|l| l.last().copied()) { c.auto.set_value(true); e.tab.set(c.n); } }
                            }>{t("+ Docker dans cette stack", "+ Container in this stack")}</button>
                            {move || (e.cells.with(Vec::len) > 1).then(|| view! { <button type="button" class="link push" on:click=move |_| if let Some(c) = untrack(move || e.now()) && let Some(y) = e.text.with_untracked(|x| service::remove(x, &c.was.get_value())) { e.text.set(y); e.yaml_changed(); }>{t("Enlever ce docker", "Remove this container")}</button> })}</div>
                        <fieldset disabled=move || e.fault.with(Option::is_some)>
                            <For each=move || e.now() key=|c| c.n let(c)>{cells(e, c)}</For>
                            {move || (!loose.with(Vec::is_empty)).then(|| view! { <section class="part-of"><h3>{t("Autres valeurs du YAML", "Other values in the YAML")}</h3>
                                {loose.get().into_iter().map(|(k, d)| view! { <div class="line"><code class="grow">{k.clone()}{(!d.is_empty()).then(|| format!(" = {d}"))}</code>{hidden(e, k, t("Valeur", "Value"))}</div> }).collect_view()}</section> })}
                        </fieldset>
                    </div>
                </div>
                <div class="tpl-foot">{status(e.step, e.out, move || e.apply(true))}<div class="row between"><button type="button" on:click=move |_| p.close(a)>{t("Fermer", "Close")}</button><span class="row">
                    {move || if tpl() { view! {
                        {button(t("Enregistrer", "Save"), "primary", move || e.save_template())}
                    }.into_any() } else { let wait = matches!(e.step.get(), Step::Work(_)); view! {
                        {button(t("Garder comme template", "Keep as a template"), "", move || e.save_template())}
                        {(!wait).then(|| button(if is(Mode::New) { t("Installer", "Install") } else { t("Appliquer et redémarrer", "Apply and restart") }, "primary", move || e.apply(false)))}
                    }.into_any() }}</span></div></div>
            }
        },
    );
}

// --- templates ---------------------------------------------------------------------

/// La liste des templates : installer, changer, supprimer.
pub fn shelf(a: App) {
    let v = free(|| RwSignal::new(None::<Vec<Value>>));
    spawn_local(async move {
        match a.get("/api/templates").await {
            Ok(l) => v.set(Some(l.as_array().cloned().unwrap_or_default())),
            Err(e) => a.failed(&e),
        }
    });
    open_modal(a, move || {
        view! {
            <div class="tpl-head">{x_head(t("Tes templates", "Your templates"), move || a.close())}</div>
            <div class="row between"><p class="muted">{t("Un docker ou une stack préparé une fois, à réinstaller quand tu veux.", "A container or stack prepared once, to install again whenever you like.")}</p>
                <span class="row tight"><label class="btn pickfile">{t("Importer", "Import")}<input type="file" id="tplfile" accept=".yml,.yaml" on:change=move |_| a.run(async move {
                    if js::file_size("tplfile") > 65536.0 { return Err(t("Ce fichier est trop gros pour un template.", "This file is too big for a template.").into()); }
                    let y = js::text(js::file_text("tplfile").await)?;
                    a.config("POST", "/api/templates", json!({"import": y})).await?;
                    a.say(t("Template importé", "Template imported"));
                    shelf(a);
                    Ok(())
                }) /></label>
                <button type="button" class="primary" on:click=move |_| new_template(a)>{t("Nouveau template", "New template")}</button></span></div>
            <div class="grid shelf">{move || v.get().unwrap_or_default().into_iter().map(|x| {
                let (id, name) = (x["id"].to_string(), text_of(&x["name"]));
                let image = arr(&x["images"]).next().map(text_of).unwrap_or_default();
                let (x1, x2, n2, n3, y) = (x.clone(), x.clone(), name.clone(), name.clone(), text_of(&x["yaml"]));
                view! { <div class="part-of card-of"><div class="who">{crate::images::icon_button(a, format!("tpl:{id}"), crate::images::auto(&image), name.clone(), shelf)}<div class="strong">{name}</div></div>
                    <p class="small">{text_of(&x["description"])}</p><p class="muted small mono">{arr(&x["images"]).map(text_of).collect::<Vec<_>>().join(", ")}</p>
                    <div class="row foot">
                        <button type="button" class="primary" on:click=move |_| template(a, &x1, false)>{t("Installer", "Install")}</button>
                        <button type="button" on:click=move |_| template(a, &x2, true)>{t("Modifier", "Edit")}</button>
                        <button type="button" class="link" on:click=move |_| js::save_file(&format!("{n3}.yml"), &y)>{t("Exporter", "Export")}</button>
                        <button type="button" class="link" on:click=move |_| { let (id, n) = (id.clone(), n2.clone()); crate::widgets::erase(a, format!("{} {n} ?", t("Supprimer le template", "Delete the template")), n, || view! { <p>{t("Les dockers déjà installés avec lui restent.", "Containers already installed from it stay.")}</p> }, move || { let id = id.clone(); async move { a.config("DELETE", &format!("/api/templates/{id}"), json!({})).await?; shelf(a); Ok(()) } }) }>{t("Supprimer", "Delete")}</button>
                    </div></div> }
            }).collect_view()}</div>
            {move || v.with(|v| v.as_ref().is_some_and(Vec::is_empty)).then(|| view! { <p class="muted">{t("Pas encore de template.", "No templates yet.")}</p> })}
            <p></p>
        }
    });
}
