// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Accueil en blocs et apparence : même forme et mêmes règles dans le
//! navigateur et dans le dashboard. Rien ici n'est une adresse ni un secret :
//! c'est pour ça que la session suffit à l'enregistrer. Les adresses des sites
//! ([`Link`]) sont à part, et leur changement est signé.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const COLS: u16 = 12;
/// Hauteur la plus grande d'un bloc.
pub const MAX_H: u16 = 40;
/// « auto » suit le réglage clair ou sombre de l'appareil.
pub const THEMES: &[&str] = &["auto", "brume", "rose", "ciel", "lavande", "menthe", "sable", "nuit", "prune", "ocean"];
pub const HOURS: &[u16] = &[1, 3, 24, 168, 720, 8760];

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ui {
    pub look: Look,
    /// Vide : l'accueil d'origine, adapté à ce qui est branché.
    pub homes: Vec<Home>,
}

/// Les choix numérotés vont de 0 à 2 ; 1 est le milieu.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Look {
    pub theme: String,
    /// `#rrggbb`, ou vide pour la couleur du thème.
    pub accent: String,
    pub corners: u8,
    pub space: u8,
    pub text: u8,
    pub font: u8,
    pub back: u8,
}

impl Default for Look {
    fn default() -> Self {
        Self { theme: "auto".into(), accent: String::new(), corners: 1, space: 1, text: 1, font: 0, back: 0 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Home {
    pub name: String,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub id: u32,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    /// Vide : le nom de ce qu'il montre.
    pub title: String,
    pub color: u8,
    /// 0 ombre, 1 trait, 2 sans fond.
    pub frame: u8,
    pub bare: bool,
    /// Entre les données : 0 rien, 1 un contour autour de chacune, 2 une ligne.
    /// Avant la 0.10.3 : seulement avec ou sans contour.
    #[serde(default, deserialize_with = "lines")]
    pub lines: u8,
    /// Avant la 0.10, un bloc avait des morceaux rangés tout seuls. Ils
    /// deviennent des données ([`Block::upgrade`]).
    #[serde(default)]
    pub side: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Part>,
    #[serde(default)]
    pub data: Vec<Datum>,
}

/// Une donnée posée dans un bloc. Sa grille a deux colonnes par colonne du
/// bloc, et [`Block::rows`] lignes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Datum {
    pub id: u32,
    /// D'où elle vient : `agent:…`, `box:machine/docker`, `proxmox:…`, `opnsense:…`, `truenas:…` ou `all`.
    pub src: String,
    pub key: String,
    pub view: View,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    /// Vide : son nom à elle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub hours: u16,
    /// Graphique : les autres machines montrées avec la première.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub with: Vec<String>,
    /// Listes : les informations montrées. Absent : les plus utiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<Vec<String>>,
    /// Listes : les lignes cachées. Une nouvelle apparaît donc toute seule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    /// 0 comme le bloc, 1 contour, 2 ligne dessous, 3 ligne à droite, 4 rien.
    #[serde(default, skip_serializing_if = "none")]
    pub edge: u8,
    /// Listes : sans les images devant les noms.
    #[serde(default, skip_serializing_if = "not")]
    pub bare: bool,
    /// Un morceau d'avant la 0.10, avec tous ses réglages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<Part>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn not(b: &bool) -> bool {
    !b
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn none(n: &u8) -> bool {
    *n == 0
}

fn lines<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Any {
        Old(bool),
        New(u8),
    }
    Ok(match Any::deserialize(d)? {
        Any::Old(b) => b.into(),
        Any::New(n) => n,
    })
}

/// Les façons de montrer une donnée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum View {
    Bar,
    Ring,
    Chart,
    Num,
    Text,
    Tag,
    List,
    Rich,
    Cards,
    Bars,
    /// Une liste : un petit graphique par ligne. `Chart` les met toutes ensemble.
    Waves,
    Sum,
}

impl View {
    /// Largeur et hauteur d'une donnée neuve.
    pub fn size(self) -> (u16, u16) {
        match self {
            Self::Bar => (6, 2),
            Self::Ring => (5, 4),
            Self::Chart | Self::Waves => (8, 6),
            Self::Num | Self::Tag => (4, 2),
            Self::Text => (6, 1),
            Self::List | Self::Bars => (8, 5),
            Self::Rich | Self::Cards => (8, 6),
            Self::Sum => (6, 3),
        }
    }
}

impl Datum {
    pub fn new(id: u32, src: &str, key: &str, view: View, at: (u16, u16, u16, u16)) -> Self {
        let (x, y, w, h) = at;
        Self {
            id,
            src: src.into(),
            key: key.into(),
            view,
            x,
            y,
            w,
            h,
            name: String::new(),
            hours: 24,
            with: vec![],
            bare: false,
            cols: None,
            off: vec![],
            text: String::new(),
            edge: 0,
            part: None,
        }
    }

    fn hits(&self, o: &Self) -> bool {
        self.x < o.x + o.w && o.x < self.x + self.w && self.y < o.y + o.h && o.y < self.y + self.h
    }

    fn valid(&self, cols: u16) -> bool {
        self.id > 0
            && !self.src.is_empty()
            && plain(&self.src, 200)
            && !self.key.is_empty()
            && plain(&self.key, 200)
            && (1..=cols).contains(&self.w)
            && self.x <= cols - self.w
            && (1..=120).contains(&self.h)
            && self.y <= 120
            && plain(&self.name, 80)
            && HOURS.contains(&self.hours)
            && self.with.len() <= 11
            && self.with.iter().all(|s| !s.is_empty() && plain(s, 200))
            && self.cols.iter().flatten().all(|c| plain(c, 40))
            && self.cols.as_ref().is_none_or(|c| c.len() <= 20)
            && self.off.len() <= 500
            && self.off.iter().all(|k| plain(k, 300))
            && note(&self.text)
            && self.edge <= 4
            && self.part.as_ref().is_none_or(Part::valid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Machines,
    Docker,
    Disks,
    Chart,
    Alerts,
    Updates,
    Network,
    Sites,
    Unraid,
    Apps,
    Log,
    Clock,
    Note,
}

pub const KINDS: &[Kind] = &[
    Kind::Machines,
    Kind::Docker,
    Kind::Disks,
    Kind::Chart,
    Kind::Alerts,
    Kind::Updates,
    Kind::Network,
    Kind::Sites,
    Kind::Unraid,
    Kind::Apps,
    Kind::Log,
    Kind::Clock,
    Kind::Note,
];

/// Ce qu'un clic ouvre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Click {
    /// Comme réglé sur la page du conteneur.
    #[default]
    Auto,
    Config,
    Site,
    Ask,
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub kind: Kind,
    /// Ce qui est caché : une nouvelle machine apparaît donc toute seule.
    pub off: Vec<String>,
    /// Pour chaque stat, ses affichages : 0 barre, 1 cercle, 2 graph, 3 texte.
    pub show: Vec<Vec<u8>>,
    pub click: Click,
    pub each: BTreeMap<String, Click>,
    pub hours: u16,
    /// 0 normal, 1 par nom, 2 le plus utilisé d'abord.
    pub sort: u8,
    pub note: String,
    /// Sans les images devant les noms.
    #[serde(default, skip_serializing_if = "not")]
    pub bare: bool,
}

impl Kind {
    /// Nombre de stats réglables.
    pub fn stats(self) -> usize {
        match self {
            Self::Machines | Self::Chart => 3,
            Self::Docker => 2,
            Self::Disks | Self::Unraid => 1,
            _ => 0,
        }
    }

    /// Largeur et hauteur d'un nouveau bloc.
    pub fn size(self) -> (u16, u16) {
        match self {
            Self::Machines => (6, 6),
            Self::Docker | Self::Disks | Self::Log | Self::Sites => (4, 5),
            Self::Chart => (5, 5),
            Self::Apps => (6, 2),
            Self::Clock | Self::Note | Self::Alerts | Self::Updates => (3, 2),
            Self::Network | Self::Unraid => (3, 3),
        }
    }
}

impl Part {
    pub fn new(kind: Kind) -> Self {
        let show = match kind {
            Kind::Machines => vec![vec![0]; 3],
            Kind::Docker => vec![vec![]; 2],
            Kind::Chart => vec![vec![2], vec![], vec![]],
            Kind::Disks | Kind::Unraid => vec![vec![0]],
            _ => vec![],
        };
        Self { kind, off: vec![], show, click: Click::Auto, each: BTreeMap::new(), hours: 24, sort: 0, note: String::new(), bare: false }
    }
}

impl Block {
    pub fn new(id: u32, kind: Kind, x: u16, y: u16, w: u16, h: u16, color: u8) -> Self {
        Self { id, x, y, w, h, title: String::new(), color, frame: 0, bare: false, lines: 0, side: false, parts: vec![Part::new(kind)], data: vec![] }
    }

    /// Bloc vide, à remplir.
    pub fn blank(id: u32, x: u16, y: u16, w: u16, h: u16) -> Self {
        Self { parts: vec![], ..Self::new(id, Kind::Note, x, y, w, h, 0) }
    }

    /// Colonnes de sa grille.
    pub fn cols(&self) -> u16 {
        self.w * 2
    }

    /// Lignes de sa grille : trois par ligne de l'accueil, moins le titre.
    pub fn rows(&self) -> u16 {
        self.h * 3 - 3
    }

    /// Lignes vraiment affichées. Plus que [`Self::rows`] quand le bloc est trop
    /// petit pour tout montrer : son contenu défile alors.
    pub fn lines(&self) -> u16 {
        self.rows().max(self.bottom())
    }

    fn bottom(&self) -> u16 {
        self.data.iter().map(|d| d.y + d.h).max().unwrap_or(0)
    }

    /// Range ses données : `first` garde sa place, les autres descendent
    /// seulement si elles se touchent. Rien ne remonte tout seul : un vide
    /// laissé exprès reste. Le bloc grandit s'il le faut.
    pub fn tidy(&mut self, first: u32) {
        self.pack(first);
        self.h = self.h.max(self.need());
    }

    /// Change ses données, puis range. Un bloc déjà plus petit que son contenu
    /// garde sa taille : c'est voulu, il défile.
    pub fn edit(&mut self, first: u32, f: impl FnOnce(&mut Self)) {
        let short = self.h < self.need();
        f(self);
        if short { self.pack(first) } else { self.tidy(first) }
    }

    /// Change sa taille. Ses données gardent leurs proportions en largeur, et
    /// celles qui touchent le bas le suivent : pas de vide qui apparaît.
    pub fn size(&mut self, w: u16, h: u16) {
        let (cols, rows) = (self.cols(), self.rows());
        (self.w, self.h) = (w, h);
        let (new, tall) = (self.cols(), self.rows());
        for d in &mut self.data {
            let to = |v: u16| (v * new + cols / 2) / cols;
            let end = to(d.x + d.w).max(1);
            d.x = to(d.x).min(end - 1);
            d.w = end - d.x;
            if d.y + d.h == rows && !matches!(d.view, View::Bar | View::Num | View::Text | View::Tag) {
                d.h = tall.saturating_sub(d.y).max(d.h.min(3));
            }
        }
        // Trop petit pour tout montrer : le contenu défile.
        self.pack(0);
    }

    /// Ce qui sépare une donnée des autres, une fois le réglage du bloc
    /// appliqué : comme [`Datum::edge`], 0 pour rien.
    pub fn edge(&self, d: &Datum) -> u8 {
        match (d.edge, self.lines) {
            (0, 1) => 1,
            // La dernière n'a rien à séparer.
            (0, 2) if self.data.iter().any(|o| o.y >= d.y + d.h) => 2,
            (0 | 4, _) => 0,
            (n, _) => n,
        }
    }

    /// Range ses données sans toucher à la hauteur du bloc.
    pub fn pack(&mut self, first: u32) {
        let cols = self.cols();
        let mut order: Vec<usize> = (0..self.data.len()).collect();
        order.sort_by_key(|i| (self.data[*i].id != first, self.data[*i].y, self.data[*i].x));
        let mut done: Vec<Datum> = Vec::new();
        for i in order {
            let mut d = self.data[i].clone();
            d.w = d.w.clamp(1, cols);
            d.x = d.x.min(cols - d.w);
            d.h = d.h.max(1);
            while done.iter().any(|o| o.hits(&d)) {
                d.y += 1;
            }
            (self.data[i].x, self.data[i].y, self.data[i].w, self.data[i].h) = (d.x, d.y, d.w, d.h);
            done.push(d);
        }
    }

    /// Hauteur qu'il faut pour tout montrer.
    pub fn need(&self) -> u16 {
        (self.bottom() + 3).div_ceil(3).max(2)
    }

    /// Première place libre pour une donnée de cette taille.
    pub fn room(&self, w: u16, h: u16) -> (u16, u16, u16, u16) {
        let w = w.min(self.cols());
        (0..)
            .flat_map(|y| (0..=self.cols() - w).map(move |x| (x, y, w, h)))
            .find(|(x, y, w, h)| !self.data.iter().any(|d| d.x < x + w && *x < d.x + d.w && d.y < y + h && *y < d.y + d.h))
            .unwrap_or((0, 0, w, h))
    }

    /// Un bloc d'avant la 0.10 : ses morceaux deviennent des données, à la même
    /// place. `next` est le premier numéro libre.
    fn upgrade(&mut self, next: &mut u32) {
        let parts = std::mem::take(&mut self.parts);
        let n = u16::try_from(parts.len()).unwrap_or(1).max(1);
        let (cols, side) = (self.cols(), std::mem::take(&mut self.side) && n <= self.w);
        self.h = self.h.max(if side || n == 1 { 2 } else { n + 1 });
        let rows = self.rows();
        for (i, p) in (0u16..).zip(parts) {
            // Le reste de la division va au dernier : rien ne reste vide.
            let cut = |all: u16| (all / n * i, if i + 1 == n { all - all / n * i } else { all / n });
            let ((x, w), (y, h)) = if side { (cut(cols), (0, rows)) } else { ((0, cols), cut(rows)) };
            self.data.push(Datum { part: Some(p), ..Datum::new(*next, "all", "part", View::List, (x, y, w, h)) });
            *next += 1;
        }
    }

    fn hits(&self, o: &Self) -> bool {
        self.x < o.x + o.w && o.x < self.x + self.w && self.y < o.y + o.h && o.y < self.y + self.h
    }
}

/// Accueil d'origine : seulement les blocs qui auront quelque chose à montrer.
pub fn first_blocks(network: bool, unraid: bool) -> Vec<Block> {
    // Les colonnes finissent à la même hauteur, pour remplir l'écran.
    let mut l = vec![
        Block::new(1, Kind::Machines, 0, 0, 6, 5, 0),
        Block::new(2, Kind::Docker, 6, 0, 3, 5, 2),
        Block::new(3, Kind::Alerts, 9, 0, 3, 3, 3),
        Block::new(4, Kind::Updates, 9, 3, 3, 3, 4),
        Block::new(5, Kind::Clock, 9, 6, 3, 4, 0),
        Block::new(6, Kind::Disks, 0, 5, 4, 5, 1),
        Block::new(7, Kind::Chart, 4, 5, 5, 5, 0),
    ];
    if network {
        l[4] = Block::new(5, Kind::Network, 9, 6, 3, 4, 0);
    }
    if unraid {
        (l[2].h, l[3].h, l[4].h, l[5].h, l[6].h) = (2, 2, 3, 6, 6);
        (l[3].y, l[4].y) = (2, 4);
        let mut b = Block::new(8, Kind::Unraid, 9, 7, 3, 4, 0);
        b.parts[0].show = vec![vec![1]];
        l.push(b);
    }
    settle(&mut l, 0);
    l
}

/// Range les blocs sans chevauchement : `first` garde sa place, les autres
/// s'écartent (de côté si possible, sinon vers le bas), puis tout remonte.
/// L'ordre de la liste ne change pas : le bloc tenu à la souris reste le même.
pub fn settle(list: &mut [Block], first: u32) {
    let mut order: Vec<usize> = (0..list.len()).collect();
    order.sort_by_key(|i| (list[*i].id != first, list[*i].y, list[*i].x));
    let mut done: Vec<Block> = Vec::new();
    for i in &order {
        let mut b = list[*i].clone();
        b.w = b.w.clamp(1, COLS);
        b.x = b.x.min(COLS - b.w);
        if done.iter().any(|o| o.hits(&b)) {
            let free = (0..=COLS - b.w).filter(|x| {
                let t = Block { x: *x, ..b.clone() };
                !done.iter().any(|o| o.hits(&t))
            });
            if let Some(x) = free.min_by_key(|x| x.abs_diff(b.x)) {
                b.x = x;
            }
        }
        while done.iter().any(|o| o.hits(&b)) {
            b.y += 1;
        }
        done.push(b);
    }
    done.sort_by_key(|b| (b.y, b.x));
    let mut up: Vec<Block> = Vec::new();
    for mut b in done {
        while b.y > 0 && !up.iter().any(|o| o.hits(&Block { y: b.y - 1, ..b.clone() })) {
            b.y -= 1;
        }
        up.push(b);
    }
    for b in list {
        if let Some(n) = up.iter().find(|n| n.id == b.id) {
            (b.x, b.y, b.w) = (n.x, n.y, n.w);
        }
    }
}

/// Première place libre pour un bloc de cette taille, de haut en bas.
pub fn spot(list: &[Block], w: u16, h: u16) -> (u16, u16) {
    let w = w.clamp(1, COLS);
    let fits = |x, y| {
        let b = Block::blank(0, x, y, w, h);
        !list.iter().any(|o| o.hits(&b))
    };
    (0..=1000).flat_map(|y| (0..=COLS - w).map(move |x| (x, y))).find(|(x, y)| fits(*x, *y)).unwrap_or((0, 1000))
}

fn plain(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(char::is_control)
}

fn color(s: &str) -> bool {
    s.is_empty() || (s.len() == 7 && s.starts_with('#') && s.bytes().skip(1).all(|c| c.is_ascii_hexdigit()))
}

fn note(s: &str) -> bool {
    s.len() <= 2000 && !s.chars().any(|c| c.is_control() && c != '\n')
}

impl Home {
    pub fn upgrade(&mut self) {
        let mut next = self.blocks.iter().flat_map(|b| &b.data).map(|d| d.id).max().unwrap_or(0).saturating_add(1);
        for b in &mut self.blocks {
            b.upgrade(&mut next);
        }
        settle(&mut self.blocks, 0);
    }
}

impl Ui {
    /// Met une forme d'avant à celle d'aujourd'hui, sans rien perdre.
    pub fn upgrade(&mut self) {
        self.homes.iter_mut().filter(|h| h.blocks.iter().any(|b| !b.parts.is_empty())).for_each(Home::upgrade);
    }

    /// Tout ce qui sort de ces bornes est refusé, jamais corrigé en silence.
    pub fn valid(&self) -> bool {
        let l = &self.look;
        THEMES.contains(&l.theme.as_str())
            && color(&l.accent)
            && [l.corners, l.space, l.text, l.font, l.back].iter().all(|v| *v <= 2)
            && self.homes.len() <= 12
            && self.homes.iter().all(Home::valid)
    }
}

impl Home {
    fn valid(&self) -> bool {
        let mut ids: Vec<u32> = self.blocks.iter().map(|b| b.id).collect();
        ids.sort_unstable();
        ids.dedup();
        let mut data: Vec<u32> = self.blocks.iter().flat_map(|b| &b.data).map(|d| d.id).collect();
        let n = data.len();
        data.sort_unstable();
        data.dedup();
        data.len() == n
            && n <= 600
            && !self.name.trim().is_empty()
            && plain(&self.name, 80)
            && self.blocks.len() <= 60
            && ids.len() == self.blocks.len()
            && self.blocks.iter().all(Block::valid)
    }
}

impl Block {
    fn valid(&self) -> bool {
        self.id > 0
            && (2..=COLS).contains(&self.w)
            && self.x <= COLS - self.w
            && (2..=MAX_H).contains(&self.h)
            && self.y <= 1000
            && plain(&self.title, 80)
            && self.color <= 4
            && self.frame <= 2
            && self.lines <= 2
            && self.parts.len() <= 6
            && self.data.len() <= 60
            && self.data.iter().all(|d| d.valid(self.cols()))
            && self.parts.iter().all(Part::valid)
    }
}

impl Part {
    fn valid(&self) -> bool {
        self.off.len() <= 500
            && self.off.iter().chain(self.each.keys()).all(|k| plain(k, 300))
            && self.each.len() <= 500
            && self.show.len() == self.kind.stats()
            && self.show.iter().all(|s| s.len() <= 4 && s.iter().enumerate().all(|(i, v)| *v <= 3 && !s[..i].contains(v)))
            && HOURS.contains(&self.hours)
            && self.sort <= 2
            && note(&self.note)
    }
}

/// Trafic d'un serveur Unraid. Les cartes d'une agrégation (`bond0`) sont déjà
/// comptées dans elle.
pub fn ports_total(ports: &[serde_json::Value], k: &str) -> f64 {
    let name = |p: &serde_json::Value| p["name"].as_str().unwrap_or("").to_owned();
    let bond = ports.iter().any(|p| name(p).starts_with("bond") && p["up"] == true);
    ports.iter().filter(|p| name(p).starts_with(if bond { "bond" } else { "eth" })).filter_map(|p| p[k].as_f64()).sum()
}

/// Site d'un conteneur, et ce que fait un clic dessus. Clé : `machine/conteneur`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub url: String,
    pub click: Click,
}

pub type Links = BTreeMap<String, Link>;

impl Link {
    pub fn valid(&self) -> bool {
        (self.url.is_empty() || web_url(&self.url)) && self.click != Click::Auto
    }
}

/// Seulement `http://` ou `https://`, sans identifiants : jamais `javascript:`,
/// ni `https://banque.example@pirate.example`.
pub fn web_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    s.len() <= 500
        && !host.is_empty()
        && !host.starts_with(':')
        && host.bytes().all(|c| c.is_ascii_alphanumeric() || b".-:[]_".contains(&c))
        && s.bytes().all(|c| c.is_ascii_graphic() && !b"\"'<>\\`".contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ui(blocks: Vec<Block>) -> Ui {
        Ui { homes: vec![Home { name: "Principal".into(), blocks }], ..Ui::default() }
    }

    fn apart(l: &[Block]) -> bool {
        l.iter().enumerate().all(|(i, a)| a.x + a.w <= COLS && l[i + 1..].iter().all(|b| !a.hits(b)))
    }

    #[test]
    fn first_home_is_valid_and_tidy() {
        for (n, u) in [(false, false), (true, false), (false, true), (true, true)] {
            let l = first_blocks(n, u);
            assert!(apart(&l), "{l:?}");
            assert!(ui(l).valid());
        }
        assert!(Ui::default().valid());
        for k in KINDS {
            let (w, h) = k.size();
            assert!(ui(vec![Block::new(1, *k, 0, 0, w, h, 0)]).valid(), "{k:?}");
        }
    }

    #[test]
    fn settle_never_overlaps() {
        // Suite pseudo-aléatoire fixe : déplacements et tailles en tous sens.
        let mut n = 7u32;
        let mut r = move |m: u16| {
            n = n.wrapping_mul(1_103_515_245).wrapping_add(12345);
            u16::try_from((n >> 16) % u32::from(m)).unwrap_or(0)
        };
        let mut l = first_blocks(true, true);
        for _ in 0..500 {
            let i = usize::from(r(8));
            let order: Vec<u32> = l.iter().map(|b| b.id).collect();
            (l[i].w, l[i].h) = (2 + r(11), 2 + r(8));
            (l[i].x, l[i].y) = (r(12), r(20));
            let id = l[i].id;
            settle(&mut l, id);
            assert!(apart(&l), "{l:?}");
            assert!(l.iter().any(|b| b.y == 0));
            assert_eq!(order, l.iter().map(|b| b.id).collect::<Vec<_>>());
        }
    }

    #[test]
    fn old_blocks_keep_everything() {
        for side in [false, true] {
            for n in 1..=6 {
                for (w, h) in [(2, 2), (4, 5), (12, 12)] {
                    let mut b = Block::new(3, Kind::Docker, 0, 0, w, h, 2);
                    b.side = side;
                    b.parts = KINDS[..n].iter().map(|k| Part::new(*k)).collect();
                    let old = b.parts.clone();
                    let mut u = ui(vec![b, Block::new(4, Kind::Clock, 0, 20, 3, 2, 0)]);
                    assert!(u.valid());
                    // Ce qui est enregistré se lit encore.
                    let mut u2: Ui = serde_json::from_str(&serde_json::to_string(&u).unwrap()).unwrap();
                    assert_eq!(u, u2);
                    u.upgrade();
                    assert!(u.valid(), "{u:?}");
                    assert!(apart(&u.homes[0].blocks));
                    let b = &u.homes[0].blocks[0];
                    assert_eq!(b.data.iter().filter_map(|d| d.part.clone()).collect::<Vec<_>>(), old);
                    assert!(b.parts.is_empty() && b.need() <= b.h, "{b:?}");
                    let mut t = b.clone();
                    t.tidy(0);
                    assert_eq!(&t, b, "déjà rangé");
                    u2.upgrade();
                    u2.upgrade();
                    assert_eq!(u, u2);
                }
            }
        }
        // Écrit par la 0.9 : sans `data`.
        let old = r#"{"id":1,"x":0,"y":0,"w":4,"h":3,"title":"","color":0,"frame":0,"bare":false,"side":false,"parts":[]}"#;
        assert!(serde_json::from_str::<Block>(old).unwrap().data.is_empty());
    }

    #[test]
    fn data_never_overlap_and_the_block_grows() {
        let mut n = 11u32;
        let mut r = move |m: u16| {
            n = n.wrapping_mul(1_103_515_245).wrapping_add(12345);
            u16::try_from((n >> 16) % u32::from(m)).unwrap_or(0)
        };
        let mut b = Block::blank(1, 0, 0, 4, 2);
        for i in 1..=8 {
            let at = b.room(1 + r(8), 1 + r(5));
            b.data.push(Datum::new(i, "all", "x", View::Text, at));
            assert!(b.data.iter().filter(|d| d.id != i).all(|d| !d.hits(b.data.last().unwrap())));
            b.tidy(i);
        }
        for _ in 0..500 {
            let i = usize::from(r(8));
            (b.data[i].x, b.data[i].y, b.data[i].w, b.data[i].h) = (r(9), r(12), 1 + r(10), 1 + r(5));
            b.w = 2 + r(6);
            let held = (b.data[i].id, b.data[i].y);
            b.tidy(held.0);
            assert_eq!(b.data[i].y, held.1);
            for (k, d) in b.data.iter().enumerate() {
                assert!(d.x + d.w <= b.cols() && d.y + d.h <= b.rows());
                assert!(b.data[k + 1..].iter().all(|o| !d.hits(o)));
            }
            b.h = 2;
        }
    }

    #[test]
    fn bad_data_are_refused() {
        let mut b = Block::blank(1, 0, 0, 4, 4);
        b.data.push(Datum::new(1, "agent:nas", "cpu", View::Bar, (0, 0, 8, 2)));
        let good = ui(vec![b]);
        assert!(good.valid());
        let bad = |f: &dyn Fn(&mut Datum)| {
            let mut u = good.clone();
            f(&mut u.homes[0].blocks[0].data[0]);
            assert!(!u.valid(), "{u:?}");
        };
        bad(&|d| d.w = 9);
        bad(&|d| d.with = vec!["agent:nas".into(); 12]);
        bad(&|d| d.with = vec![String::new()]);
        bad(&|d| d.w = 0);
        bad(&|d| d.x = u16::MAX);
        bad(&|d| d.h = u16::MAX);
        bad(&|d| d.y = u16::MAX);
        bad(&|d| d.id = 0);
        bad(&|d| d.src.clear());
        bad(&|d| d.key = "a\u{0}".into());
        bad(&|d| d.name = "a".repeat(81));
        bad(&|d| d.hours = 2);
        bad(&|d| d.cols = Some(vec![String::new(); 21]));
        bad(&|d| d.off = vec!["a".repeat(301)]);
        bad(&|d| d.text = "a".repeat(2001));
        bad(&|d| d.part = Some(Part { hours: 5, ..Part::new(Kind::Note) }));
        let mut u = good.clone();
        let d = u.homes[0].blocks[0].data[0].clone();
        u.homes[0].blocks[0].data.push(d);
        assert!(!u.valid(), "deux fois le même numéro");
        assert!(serde_json::from_str::<View>("\"script\"").is_err());
    }

    #[test]
    fn bad_layouts_are_refused() {
        let good = ui(first_blocks(true, true));
        let bad = |f: &dyn Fn(&mut Ui)| {
            let mut u = good.clone();
            f(&mut u);
            assert!(!u.valid(), "{u:?}");
        };
        bad(&|u| u.look.theme = "x\"><script>".into());
        bad(&|u| u.look.accent = "red;}".into());
        bad(&|u| u.look.accent = "#12345é".into());
        bad(&|u| u.look.back = 3);
        bad(&|u| u.homes[0].name = " ".into());
        bad(&|u| u.homes[0].blocks[0].w = 0);
        bad(&|u| u.homes[0].blocks[0].x = 7);
        bad(&|u| u.homes[0].blocks[0].x = u16::MAX);
        bad(&|u| u.homes[0].blocks[1].id = 1);
        bad(&|u| u.homes[0].blocks[0].title = "a\u{7}".into());
        bad(&|u| u.homes[0].blocks[0].parts[0].show = vec![vec![0, 0], vec![], vec![]]);
        bad(&|u| u.homes[0].blocks[0].parts[0].show.push(vec![]));
        bad(&|u| u.homes[0].blocks[0].parts[0].hours = 5);
        bad(&|u| u.homes[0].blocks[0].parts[0].note = "a".repeat(2001));
        bad(&|u| u.homes = vec![u.homes[0].clone(); 13]);
        assert!(serde_json::from_str::<Ui>(r#"{"look":{},"homes":[],"x":1}"#).is_err());
    }

    #[test]
    fn a_small_block_scrolls() {
        let mut b = Block::blank(1, 0, 0, 4, 2);
        b.data.push(Datum::new(1, "all", "a", View::Text, (0, 0, 8, 9)));
        assert_eq!((b.lines(), b.need()), (9, 4));
        b.edit(1, |b| b.data.push(Datum::new(2, "all", "b", View::Text, (0, 8, 8, 3))));
        assert_eq!((b.h, b.data[1].y, b.lines()), (2, 9, 12));
        b.h = b.need();
        assert_eq!((b.h, b.lines()), (5, 12));
        b.edit(1, |b| b.data[0].h = 11);
        assert_eq!((b.h, b.lines()), (6, 15));
    }

    #[test]
    fn data_follow_the_size_of_their_block() {
        let mut b = Block::blank(1, 0, 0, 4, 4);
        b.data = vec![
            Datum::new(1, "all", "a", View::Bar, (0, 0, 4, 2)),
            Datum::new(2, "all", "b", View::Bar, (4, 0, 4, 2)),
            Datum::new(3, "all", "c", View::Chart, (0, 2, 8, 7)),
        ];
        let first = b.clone();
        for (w, h) in [(7, 6), (5, 4), (2, 3), (12, 9), (3, 2)] {
            let mut c = first.clone();
            c.size(w, h);
            assert!((0..3).all(|i| (0..i).all(|j| !c.data[i].hits(&c.data[j]))), "{w}x{h}");
            // Aucun vide à droite ni entre les deux premières.
            assert_eq!((c.data[1].x, c.data[1].x + c.data[1].w, c.data[2].w), (c.data[0].w, c.cols(), c.cols()), "{w}x{h}");
            if h > 2 {
                assert_eq!(c.data[2].y + c.data[2].h, c.rows(), "{w}x{h}");
            }
            c.size(4, 4);
            assert!(c.data[2].h >= 3);
        }
    }

    #[test]
    fn edges_follow_the_block_or_not() {
        let mut b = Block::blank(1, 0, 0, 4, 4);
        b.data = vec![Datum::new(1, "all", "a", View::Bar, (0, 0, 8, 2)), Datum::new(2, "all", "b", View::Bar, (0, 2, 8, 2))];
        let all = |b: &Block| b.data.iter().map(|d| b.edge(d)).collect::<Vec<_>>();
        assert_eq!(all(&b), [0, 0]);
        b.lines = 1;
        assert_eq!(all(&b), [1, 1]);
        b.lines = 2;
        assert_eq!(all(&b), [2, 0]);
        (b.data[0].edge, b.data[1].edge) = (4, 3);
        assert_eq!(all(&b), [0, 3]);
        // Un accueil d'avant la 0.10.3 disait seulement avec ou sans contour.
        let mut v = serde_json::to_value(&b).unwrap();
        v["lines"] = serde_json::json!(true);
        assert_eq!(serde_json::from_value::<Block>(v.clone()).unwrap().lines, 1);
        v["lines"] = serde_json::json!(300);
        assert!(serde_json::from_value::<Block>(v).is_err());
    }

    #[test]
    fn new_blocks_fill_the_gaps() {
        let mut l = vec![Block::blank(1, 0, 0, 6, 4), Block::blank(2, 6, 0, 6, 2)];
        assert_eq!(spot(&l, 6, 2), (6, 2));
        assert_eq!(spot(&l, 6, 3), (6, 2));
        assert_eq!(spot(&l, 7, 2), (0, 4));
        l.clear();
        assert_eq!(spot(&l, 40, 2), (0, 0));
    }

    #[test]
    fn bonded_ports_count_once() {
        let l = serde_json::json!([{"name": "bond0", "up": true, "rx": 5}, {"name": "eth0", "up": true, "rx": 5}, {"name": "eth1", "rx": 0}]);
        let l = l.as_array().unwrap();
        assert!((ports_total(l, "rx") - 5.0).abs() < 0.01 && (ports_total(&l[1..], "rx") - 5.0).abs() < 0.01);
    }

    #[test]
    fn only_plain_web_addresses() {
        for ok in ["https://jellyfin.example.com", "http://192.0.2.4:8096/web/?a=b#c", "http://[2001:db8::1]:80/"] {
            assert!(web_url(ok), "{ok}");
        }
        for no in [
            "",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            " https://a.example",
            "https://",
            "https:///x",
            "https://:80",
            "//a.example",
            "data:text/html,x",
            "https://a.example@b.example",
            "https://a.example/\"onclick",
            "https://a.example/\n",
            "https://a.example\\@b.example",
            "https://é.example",
        ] {
            assert!(!web_url(no), "{no}");
        }
        assert!(Link { url: String::new(), click: Click::Config }.valid());
        assert!(!Link { url: "javascript:1".into(), click: Click::Site }.valid());
    }
}
