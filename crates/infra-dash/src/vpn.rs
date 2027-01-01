// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! VPN WireGuard pour ouvrir le dashboard de l'extérieur, installé et réglé par
//! une seule commande lancée en root sur le serveur. Il ne mène qu'au dashboard
//! et au DNS qui connaît son nom : ni au reste du réseau, ni à Internet. Le
//! dashboard lui-même n'y touche pas : il ne peut pas ajouter un appareil.
use crate::qr;
use infra_common::http::BoxError;
use infra_common::util::{mkdir, now, random, write_atomic};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::io::{IsTerminal, Write as _};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::process::{Command, Stdio};

/// Clés et liste des appareils : root seulement.
const DIR: &str = "/etc/infra-dash-vpn";
const ENV: &str = "/etc/infra-dash.env";
const RUN: &str = "/run/infra-dash-vpn";
const UNITS: &str = "/etc/systemd/system";
const LINK: &str = "infra-vpn";
const VPN: &str = "infra-dash-vpn.service";
const DNS: &str = "infra-dash-dns.service";
const PORT: u16 = 51820;

const VPN_UNIT: &str = "[Unit]
Description=Infraligator : VPN WireGuard vers le dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/infra-dash vpn up
ExecStop=/usr/local/bin/infra-dash vpn down
RuntimeDirectory=infra-dash-vpn
RuntimeDirectoryMode=0755
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_NETLINK AF_UNIX AF_INET

[Install]
WantedBy=multi-user.target
";

const DNS_UNIT: &str = "[Unit]
Description=Infraligator : DNS du VPN
Requires=infra-dash-vpn.service
PartOf=infra-dash-vpn.service
After=infra-dash-vpn.service

[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/run/infra-dash-vpn/dns.conf
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
MemoryMax=64M
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
";

#[derive(Serialize, Deserialize)]
struct Device {
    name: String,
    public: String,
    /// Deuxième secret, en plus des clés, propre à chaque appareil.
    psk: String,
    ip: Ipv4Addr,
    created: i64,
}

#[derive(Serialize, Deserialize)]
struct Vpn {
    private: String,
    public: String,
    /// Adresse du serveur dans le VPN : la première d'un /24.
    ip: Ipv4Addr,
    /// Ce que les appareils appellent : adresse ou nom, sans le port.
    host: String,
    port: u16,
    devices: Vec<Device>,
}

/// Où le dashboard écoute et sous quel nom, d'après ses réglages.
#[derive(Debug, PartialEq)]
struct Site {
    name: String,
    listen: SocketAddrV4,
}

fn site(env: &str) -> Result<Site, BoxError> {
    let get = |k: &str| env.lines().rev().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").trim();
    let listen: SocketAddrV4 = get("INFRA_DASH_LISTEN").parse().map_err(|_| "adresse IPv4 du dashboard introuvable dans /etc/infra-dash.env")?;
    if listen.ip().is_loopback() {
        return Err("ce dashboard n'écoute que sur sa propre machine : le VPN ne peut pas y mener".into());
    }
    let name = get("INFRA_DASH_ORIGIN").strip_prefix("https://").unwrap_or("");
    let name = name.split(':').next().unwrap_or("");
    if !valid_host(name) || name.parse::<Ipv4Addr>().is_ok() {
        return Err("le VPN demande un dashboard ouvert par un nom (choix 1 de l'installateur), pas par une adresse IP".into());
    }
    Ok(Site { name: name.to_ascii_lowercase(), listen })
}

/// Nom ou adresse IPv4. Ces caractères seuls : il finit dans des fichiers de réglage.
fn valid_host(h: &str) -> bool {
    h.len() <= 100
        && h.split('.').all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
        // Que des chiffres et des points : une vraie adresse, sinon une faute de frappe.
        && (h.parse::<Ipv4Addr>().is_ok() || h.bytes().any(|c| c.is_ascii_alphabetic()))
}

/// « adresse » ou « adresse:port ».
fn endpoint(s: &str, port: u16) -> Result<(String, u16), BoxError> {
    let (h, p) = match s.split_once(':') {
        Some((h, p)) => (h, p.parse().ok().filter(|p| *p != 0)),
        None => (s, Some(port)),
    };
    match p {
        Some(p) if valid_host(h) => Ok((h.to_ascii_lowercase(), p)),
        _ => Err("adresse IPv4 ou nom attendu, avec le port si ce n'est pas 51820 (exemple : vpn.exemple.com)".into()),
    }
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.chars().count() <= 30 && n.chars().all(|c| c.is_alphanumeric() || " -_'.".contains(c)) && n.trim() == n
}

fn file(path: &str) -> std::path::PathBuf {
    Path::new(DIR).join(path)
}

fn load() -> Result<Option<Vpn>, BoxError> {
    match std::fs::read(file("vpn.json")) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).map_err(|_| "/etc/infra-dash-vpn/vpn.json est abîmé")?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn save(v: &Vpn) -> Result<(), BoxError> {
    Ok(write_atomic(&file("vpn.json"), &serde_json::to_vec_pretty(v)?, 0o600)?)
}

fn command(args: &[&str]) -> Command {
    let mut c = Command::new(args[0]);
    // « pct enter » et systemd n'ont pas le même PATH.
    c.args(&args[1..]).env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL", "C");
    c
}

/// Lance une commande du système. Les secrets passent par l'entrée, jamais dans
/// les arguments, que tous les comptes de la machine peuvent lire.
fn sh(args: &[&str], input: &str) -> Result<String, BoxError> {
    let mut p = command(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("{} : {e}", args[0]))?;
    if let Some(mut i) = p.stdin.take() {
        // Une commande qui finit sans tout lire donne sa propre erreur plus bas.
        let _ = i.write_all(input.as_bytes());
    }
    let o = p.wait_with_output()?;
    if !o.status.success() {
        return Err(format!("{} : {}", args[..args.len().min(3)].join(" "), String::from_utf8_lossy(&o.stderr).trim()).into());
    }
    Ok(String::from_utf8(o.stdout)?.trim().to_owned())
}

/// Un petit réseau au hasard, pour ne pas tomber sur celui de la maison ou du
/// café où se trouve l'appareil.
fn network(routes: &str, pick: impl Fn() -> [u8; 2]) -> Result<Ipv4Addr, BoxError> {
    (0..100)
        .map(|_| pick())
        .map(|[a, b]| (100 + a % 100, b))
        .find(|(a, _)| !routes.contains(&format!("10.{a}.")))
        .map(|(a, b)| Ipv4Addr::new(10, a, b, 1))
        .ok_or_else(|| "aucun réseau libre trouvé pour le VPN".into())
}

fn free_ip(v: &Vpn) -> Option<Ipv4Addr> {
    let [a, b, c, _] = v.ip.octets();
    (2..=254).map(|d| Ipv4Addr::new(a, b, c, d)).find(|ip| v.devices.iter().all(|x| x.ip != *ip))
}

fn wg_conf(v: &Vpn) -> String {
    let mut s = format!("[Interface]\nPrivateKey={}\nListenPort={PORT}\n", v.private);
    for d in &v.devices {
        let _ = write!(s, "[Peer]\nPublicKey={}\nPresharedKey={}\nAllowedIPs={}/32\n", d.public, d.psk, d.ip);
    }
    s
}

/// Du VPN, on n'atteint que le dashboard et le DNS. Une table à part : les
/// autres règles de la machine ne changent pas.
fn nft(v: &Vpn, s: &Site) -> String {
    let (ip, port) = (v.ip, s.listen.port());
    let to = if s.listen.ip().is_unspecified() { format!("redirect to :{port}") } else { format!("dnat ip to {}", s.listen) };
    format!(
        "table inet infra_dash_vpn
delete table inet infra_dash_vpn
table inet infra_dash_vpn {{
  chain nat {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname \"{LINK}\" ip daddr {ip} tcp dport {port} {to}
  }}
  chain entree {{
    type filter hook input priority filter; policy accept;
    iifname \"{LINK}\" jump vpn
    iifname != {{ \"{LINK}\", \"lo\" }} ct original ip daddr {ip} drop
  }}
  chain vpn {{
    ct state established,related accept
    ct original ip daddr {ip} ct original proto-dst {port} ct status dnat meta l4proto tcp accept
    ip daddr {ip} meta l4proto {{ tcp, udp }} th dport 53 accept
    drop
  }}
  chain passage {{
    type filter hook forward priority filter; policy accept;
    iifname \"{LINK}\" drop
    oifname \"{LINK}\" drop
  }}
  chain sortie {{
    type filter hook output priority filter; policy accept;
    oifname \"{LINK}\" ct state != {{ established, related }} drop
  }}
}}
"
    )
}

/// Le nom du dashboard mène à l'adresse du VPN. Le reste va au DNS du serveur :
/// un téléphone envoie toutes ses questions au DNS du VPN.
fn dns_conf(v: &Vpn, s: &Site) -> String {
    format!(
        "listen-address={}\nbind-interfaces\nno-hosts\nhost-record={n},{}\nlocal=/{n}/\ndomain-needed\nbogus-priv\nlog-facility=-\n",
        v.ip,
        v.ip,
        n = s.name
    )
}

/// Ce que l'appareil reçoit. Sans espaces : le QR code doit rester lisible.
fn device_conf(v: &Vpn, d: &Device, private: &str) -> String {
    format!(
        "[Interface]\nPrivateKey={private}\nAddress={}/32\nDNS={}\n[Peer]\nPublicKey={}\nPresharedKey={}\nAllowedIPs={}/32\nEndpoint={}:{}\n",
        d.ip, v.ip, v.public, d.psk, v.ip, v.host, v.port
    )
}

/// Deux lignes du dessin par ligne de texte, en noir sur blanc quelle que soit
/// la couleur du terminal.
fn draw(g: &[Vec<bool>]) -> String {
    let n = g.len() + 8;
    let on = |x: usize, y: usize| x >= 4 && y >= 4 && g.get(y - 4).and_then(|l| l.get(x - 4)).copied().unwrap_or(false);
    let mut s = String::new();
    for y in (0..n).step_by(2) {
        s.push_str("\x1b[30;107m");
        s.extend((0..n).map(|x| match (on(x, y), on(x, y + 1)) {
            (true, true) => '█',
            (true, false) => '▀',
            (false, true) => '▄',
            _ => ' ',
        }));
        s.push_str("\x1b[0m\n");
    }
    s
}

/// Met le système dans l'état voulu. Relancé sans danger : les appareils déjà
/// connectés le restent.
fn up(v: &Vpn) -> Result<(), BoxError> {
    let s = site(&std::fs::read_to_string(ENV)?)?;
    // Les règles d'abord : l'interface n'est jamais ouverte sans elles.
    sh(&["nft", "-f", "-"], &nft(v, &s))?;
    if sh(&["ip", "link", "show", LINK], "").is_err() {
        sh(&["ip", "link", "add", LINK, "type", "wireguard"], "")?;
    }
    sh(&["wg", "syncconf", LINK, "/dev/stdin"], &wg_conf(v))?;
    sh(&["ip", "address", "replace", &format!("{}/24", v.ip), "dev", LINK], "")?;
    sh(&["ip", "link", "set", LINK, "up"], "")?;
    write_atomic(&Path::new(RUN).join("dns.conf"), dns_conf(v, &s).as_bytes(), 0o644)?;
    Ok(())
}

fn down() {
    let _ = sh(&["ip", "link", "del", LINK], "");
    let _ = sh(&["nft", "delete", "table", "inet", "infra_dash_vpn"], "");
}

fn install() -> Result<(), BoxError> {
    let there = |p: &str| ["/usr/bin", "/usr/sbin"].iter().any(|d| Path::new(d).join(p).exists());
    if !["wg", "nft", "ip", "dnsmasq"].iter().all(|p| there(p)) {
        if !there("apt-get") {
            return Err("installe wireguard-tools, nftables, iproute2 et dnsmasq, puis relance : seul apt est géré ici".into());
        }
        println!("Installation de WireGuard et du DNS, depuis les dépôts du système…");
        for a in [
            &["apt-get", "update", "-qq"][..],
            &["apt-get", "install", "-y", "-qq", "--no-install-recommends", "wireguard-tools", "nftables", "iproute2", "dnsmasq-base"],
        ] {
            if !command(a).env("DEBIAN_FRONTEND", "noninteractive").stdout(Stdio::null()).status()?.success() {
                return Err("apt n'a pas pu installer les programmes : lis son message plus haut".into());
            }
        }
    }
    if sh(&["ip", "link", "show", LINK], "").is_ok() {
        return Ok(());
    }
    sh(&["ip", "link", "add", LINK, "type", "wireguard"], "").map_err(|e| {
        format!(
            "ce système ne sait pas créer de VPN WireGuard ({e}).\nSi c'est un conteneur, tape ceci sur l'hôte Proxmox, puis relance :\n  modprobe wireguard && echo wireguard > /etc/modules-load.d/wireguard.conf"
        )
    })?;
    sh(&["ip", "link", "del", LINK], "").map(drop)
}

fn start() -> Result<(), BoxError> {
    write_atomic(&Path::new(UNITS).join(VPN), VPN_UNIT.as_bytes(), 0o644)?;
    write_atomic(&Path::new(UNITS).join(DNS), DNS_UNIT.as_bytes(), 0o644)?;
    sh(&["systemctl", "daemon-reload"], "")?;
    sh(&["systemctl", "enable", "-q", VPN, DNS], "")?;
    for u in [VPN, DNS] {
        if sh(&["systemctl", "restart", u], "").is_err() {
            let why = sh(&["journalctl", "-u", u, "-n", "5", "--no-pager", "-o", "cat"], "").unwrap_or_default();
            return Err(format!("{u} n'a pas démarré :\n{why}").into());
        }
    }
    // dnsmasq démarre, puis s'arrête s'il ne peut pas écouter.
    std::thread::sleep(std::time::Duration::from_secs(1));
    sh(&["systemctl", "is-active", DNS], "").map(drop).map_err(|_| format!("le DNS du VPN s'est arrêté : journalctl -u {DNS}").into())
}

/// Un appareil de plus ou de moins, sans couper les autres.
fn apply(v: &Vpn) -> Result<(), BoxError> {
    if sh(&["systemctl", "is-active", VPN], "").is_ok() { up(v) } else { start() }
}

fn off() -> Result<(), BoxError> {
    let _ = sh(&["systemctl", "disable", "-q", "--now", DNS, VPN], "");
    down();
    for u in [VPN, DNS] {
        let _ = std::fs::remove_file(Path::new(UNITS).join(u));
    }
    let _ = sh(&["systemctl", "daemon-reload"], "");
    // Nos deux fichiers seulement.
    for f in ["vpn.json", "lock"] {
        let _ = std::fs::remove_file(file(f));
    }
    let _ = std::fs::remove_dir(DIR);
    if file("vpn.json").exists() {
        return Err("les clés du VPN n'ont pas pu être effacées : /etc/infra-dash-vpn".into());
    }
    Ok(())
}

fn setup(to: &str) -> Result<Vpn, BoxError> {
    let s = site(&std::fs::read_to_string(ENV).map_err(|_| "installe d'abord le dashboard")?)?;
    let old = load()?;
    let (host, port) = endpoint(to, old.as_ref().map_or(PORT, |v| v.port))?;
    install()?;
    let fresh = old.is_none();
    let v = match old {
        Some(v) => Vpn { host, port, ..v },
        None => {
            let private = sh(&["wg", "genkey"], "")?;
            let public = sh(&["wg", "pubkey"], &private)?;
            Vpn { private, public, ip: network(&sh(&["ip", "-4", "route", "show", "table", "all"], "")?, random)?, host, port, devices: vec![] }
        }
    };
    save(&v)?;
    if let Err(e) = start() {
        if fresh {
            let _ = off();
        }
        return Err(e);
    }
    println!("\nVPN en marche. Il mène seulement à https://{}, à rien d'autre de ton réseau.", s.name);
    if v.host.parse().is_ok_and(|a: Ipv4Addr| a.is_private()) {
        println!("Avec l'adresse {}, il marche seulement chez toi. Pour dehors : infra-dash vpn setup TON-ADRESSE-PUBLIQUE", v.host);
    } else {
        let me = if s.listen.ip().is_unspecified() { "ce serveur".into() } else { s.listen.ip().to_string() };
        println!("À faire sur ton routeur : rediriger le port UDP {} vers {me}, port UDP {PORT}. N'ouvre jamais le {}.", v.port, s.listen.port());
    }
    if !v.devices.is_empty() {
        println!("Sur les appareils déjà ajoutés, mets « {}:{} » comme adresse du serveur (Endpoint).", v.host, v.port);
    }
    Ok(v)
}

fn add(name: &str) -> Result<(), BoxError> {
    let mut v = load()?.ok_or("installe d'abord le VPN : infra-dash vpn")?;
    if !valid_name(name) {
        return Err("nom attendu : 30 caractères au plus, lettres, chiffres, espaces ou tirets".into());
    }
    if v.devices.iter().any(|d| d.name.to_lowercase() == name.to_lowercase()) {
        return Err(format!("« {name} » existe déjà : choisis un autre nom, ou retire-le d'abord").into());
    }
    let s = site(&std::fs::read_to_string(ENV)?)?;
    let private = sh(&["wg", "genkey"], "")?;
    let d = Device {
        name: name.into(),
        public: sh(&["wg", "pubkey"], &private)?,
        psk: sh(&["wg", "genpsk"], "")?,
        ip: free_ip(&v).ok_or("déjà 253 appareils : retires-en un")?,
        created: now(),
    };
    let conf = device_conf(&v, &d, &private);
    v.devices.push(d);
    save(&v)?;
    if let Err(e) = apply(&v) {
        // Jamais montré, donc inutilisable : pas de trace dans la liste.
        v.devices.pop();
        save(&v)?;
        return Err(e);
    }
    println!("\n« {name} » est ajouté. Installe l'app WireGuard dessus, puis :\n");
    if let Some(g) = qr::encode(&conf) {
        println!("Téléphone : touche +, puis « Scanner un QR code ».\n\n{}", draw(&g));
    }
    println!("Ordinateur : « Ajouter un tunnel vide », efface tout, colle ces lignes, et nomme-le infraligator :\n\n{conf}");
    println!("Active ensuite le tunnel, et ouvre https://{n} (la première fois : https://{n}/device, pour le certificat).", n = s.name);
    println!("Ce texte est la clé de cet appareil : ne l'envoie à personne. Il n'est pas gardé ici et ne sera plus montré.");
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        ask("\nAppuie sur Entrée quand c'est fait : l'écran sera effacé. ")?;
        print!("\x1b[2J\x1b[3J\x1b[H");
    }
    Ok(())
}

fn remove(name: &str) -> Result<(), BoxError> {
    let mut v = load()?.ok_or("le VPN n'est pas installé")?;
    let n = v.devices.len();
    v.devices.retain(|d| d.name.to_lowercase() != name.to_lowercase());
    if v.devices.len() == n {
        return Err(format!("aucun appareil « {name} »").into());
    }
    save(&v)?;
    apply(&v).map_err(|e| format!("retiré de la liste, mais le VPN n'a pas redémarré ({e}) : vérifie avec systemctl status {VPN}"))?;
    println!("« {name} » ne peut plus se connecter au VPN.");
    Ok(())
}

fn ago(s: i64) -> String {
    match s {
        ..180 => "connecté il y a moins de 3 minutes".into(),
        180..7200 => format!("vu il y a {} minutes", s / 60),
        7200..172_800 => format!("vu il y a {} heures", s / 3600),
        _ => format!("vu il y a {} jours", s / 86400),
    }
}

fn list(v: &Vpn) -> Result<(), BoxError> {
    let seen = sh(&["wg", "show", LINK, "latest-handshakes"], "").map_err(|_| format!("le VPN est arrêté : systemctl start {VPN}"))?;
    println!("\nServeur : {}:{}", v.host, v.port);
    if v.devices.is_empty() {
        println!("Aucun appareil.");
    }
    for d in &v.devices {
        let at = seen.lines().filter_map(|l| l.split_once('\t')).find(|(k, _)| *k == d.public).and_then(|(_, t)| t.parse::<i64>().ok());
        let at = at.filter(|t| *t > 0).map_or("jamais connecté".into(), |t| ago(now() - t));
        println!("  {}  {}  {at}", d.name, d.ip);
    }
    Ok(())
}

fn ask(q: &str) -> Result<String, BoxError> {
    print!("{q}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    if std::io::stdin().read_line(&mut s)? == 0 {
        return Err("arrêté".into());
    }
    Ok(s.trim().to_owned())
}

/// Sans argument : tout se fait en répondant à des questions.
fn menu() -> Result<(), BoxError> {
    if !std::io::stdin().is_terminal() {
        return Err("lance « infra-dash vpn » dans un terminal, ou donne une action (infra-dash help)".into());
    }
    if load()?.is_none() {
        let s = site(&std::fs::read_to_string(ENV).map_err(|_| "installe d'abord le dashboard")?)?;
        println!("\nVPN WireGuard : ouvre https://{} de n'importe où, sans mettre le dashboard sur Internet.", s.name);
        println!("Il ne donne accès qu'au dashboard. Ni au reste de ton réseau, ni à Internet.\n");
        println!("Quelle adresse tes appareils vont-ils appeler ?");
        println!("  De dehors : l'adresse IP publique de ta maison, ou un nom qui la suit (DDNS).");
        println!("  Juste pour essayer chez toi : {}", s.listen.ip());
        setup(&ask("Adresse : ")?)?;
        add(&ask("\nNom du premier appareil (exemple : Téléphone) : ")?)?;
    }
    loop {
        let Some(v) = load()? else { return Ok(()) };
        println!(
            "\n  1) Ajouter un appareil\n  2) Voir les appareils\n  3) Retirer un appareil\n  4) Changer l'adresse du serveur\n  5) Désinstaller le VPN\n  0) Quitter"
        );
        let r = match ask("Ton choix [0] : ")?.as_str() {
            "1" => add(&ask("Nom de l'appareil : ")?),
            "2" => list(&v),
            "3" => list(&v).and_then(|()| remove(&ask("Nom à retirer : ")?)),
            "4" => setup(&ask(&format!("Adresse [{}:{}] : ", v.host, v.port))?).map(drop),
            "5" => confirm_off(),
            "" | "0" => return Ok(()),
            _ => Err("un chiffre de 0 à 5 est attendu".into()),
        };
        if let Err(e) = r {
            println!("Erreur : {e}");
        }
    }
}

fn confirm_off() -> Result<(), BoxError> {
    if ask("Tous les appareils perdront l'accès par le VPN, et seront à refaire. Tape « oui » : ")? != "oui" {
        return Err("rien n'a changé".into());
    }
    off()?;
    println!("VPN désinstallé. Les programmes du système (wireguard-tools, dnsmasq-base) restent.");
    Ok(())
}

pub fn run(what: &str, arg: &str) -> Result<(), BoxError> {
    if std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m)).ok() != Some(0) {
        return Err("à lancer en root".into());
    }
    // Lancés par systemd, pendant qu'une autre commande tient déjà le verrou.
    match what {
        "up" => return up(&load()?.ok_or("le VPN n'est pas installé")?),
        "down" => {
            down();
            return Ok(());
        }
        _ => {}
    }
    mkdir(DIR.as_ref(), 0o700)?;
    let lock = std::fs::File::create(file("lock"))?;
    lock.try_lock().map_err(|_| "une autre commande « infra-dash vpn » est déjà ouverte")?;
    let r = match what {
        "" => menu(),
        "setup" => setup(arg).map(drop),
        "add" => add(arg),
        "remove" => remove(arg),
        "list" => load()?.ok_or_else(|| "le VPN n'est pas installé".into()).and_then(|v| list(&v)),
        "off" => confirm_off(),
        _ => Err("action attendue : setup ADRESSE, add NOM, list, remove NOM ou off".into()),
    };
    // Rien installé : rien à laisser derrière.
    if !file("vpn.json").exists() {
        let _ = std::fs::remove_file(file("lock"));
        let _ = std::fs::remove_dir(DIR);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vpn() -> Vpn {
        let d = |n: &str, i| Device { name: n.into(), public: format!("pub-{n}"), psk: format!("psk-{n}"), ip: Ipv4Addr::new(10, 123, 45, i), created: 0 };
        Vpn {
            private: "priv".into(),
            public: "pub".into(),
            ip: Ipv4Addr::new(10, 123, 45, 1),
            host: "vpn.example.com".into(),
            port: 51820,
            devices: vec![d("a", 2), d("b", 4)],
        }
    }

    #[test]
    fn only_a_named_dashboard() {
        let env = |l: &str, o: &str| format!("INFRA_DASH_LISTEN={l}\nINFRA_DASH_DATA=/x\nINFRA_DASH_ORIGIN={o}\n");
        let s = site(&env("192.0.2.10:443", "https://infraligator.internal")).unwrap();
        assert_eq!(s, Site { name: "infraligator.internal".into(), listen: "192.0.2.10:443".parse().unwrap() });
        for (l, o) in [
            ("192.0.2.10:443", "https://192.0.2.10"),
            ("192.0.2.10:443", ""),
            ("127.0.0.1:8140", "https://infraligator.internal"),
            ("[::1]:443", "https://infraligator.internal"),
            ("192.0.2.10:443", "https://a b"),
        ] {
            assert!(site(&env(l, o)).is_err(), "{l} {o}");
        }
    }

    #[test]
    fn nothing_slips_into_the_settings() {
        assert_eq!(endpoint("VPN.example.com", 51820).unwrap(), ("vpn.example.com".into(), 51820));
        assert_eq!(endpoint("192.0.2.1:4000", 51820).unwrap(), ("192.0.2.1".into(), 4000));
        for e in ["", "a\nDNS=1", "a:0", "a:99999", "a b", "a;b", "é.com", "2001:db8::1", "a..b", "192.0.2", "192.0.2.300", "-a"] {
            assert!(endpoint(e, 51820).is_err(), "{e:?}");
        }
        for n in ["Téléphone", "PC de Max", "iPad-2", "l'ordi"] {
            assert!(valid_name(n), "{n}");
        }
        for n in ["", " a", "a\n", "a\x1b[2J", "a\u{202e}b", "0123456789012345678901234567890"] {
            assert!(!valid_name(n), "{n:?}");
        }
    }

    #[test]
    fn network_and_addresses() {
        let n = std::cell::Cell::new(0);
        let pick = || {
            n.set(n.get() + 1);
            [n.get(), 7]
        };
        assert_eq!(network("10.101.0.0/24 dev eth0\n10.102.3.0/24 dev eth1", pick).unwrap(), Ipv4Addr::new(10, 103, 7, 1));
        let mut v = vpn();
        assert_eq!(free_ip(&v), Some(Ipv4Addr::new(10, 123, 45, 3)), "une place libérée resert");
        v.devices.clear();
        assert_eq!(free_ip(&v), Some(Ipv4Addr::new(10, 123, 45, 2)));
    }

    #[test]
    fn each_file() {
        let (v, s) = (vpn(), Site { name: "infra.internal".into(), listen: "192.0.2.10:443".parse().unwrap() });
        let w = wg_conf(&v);
        assert!(w.contains("[Peer]\nPublicKey=pub-b\nPresharedKey=psk-b\nAllowedIPs=10.123.45.4/32\n"));
        let d = device_conf(&v, &v.devices[0], "secret");
        assert!(d.contains("AllowedIPs=10.123.45.1/32\n") && d.contains("Endpoint=vpn.example.com:51820\n") && !d.contains("PrivateKey=priv\n"));
        assert!(nft(&v, &s).contains("dnat ip to 192.0.2.10:443"));
        let any = Site { listen: "0.0.0.0:443".parse().unwrap(), ..s };
        assert!(nft(&v, &any).contains("redirect to :443"));
        assert!(dns_conf(&v, &any).contains("host-record=infra.internal,10.123.45.1\nlocal=/infra.internal/\n"));
    }

    /// De vraies clés et un nom long : le QR code doit encore exister.
    #[test]
    fn fits_in_a_qr_code() {
        let mut v = vpn();
        v.public = "k".repeat(44);
        v.devices[0].psk = "k".repeat(44);
        v.devices[0].ip = Ipv4Addr::new(10, 199, 255, 254);
        v.host = "un-nom-assez-long.maison.exemple.com".into();
        let g = qr::encode(&device_conf(&v, &v.devices[0], &"k".repeat(44))).unwrap();
        assert_eq!(draw(&g).lines().count(), (g.len() + 8).div_ceil(2));
    }
}
