// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! infra-agent : le service posé sur chaque machine. Sans argument, il liste ses commandes.
#![forbid(unsafe_code)]

mod chain;
mod compose_check;
mod config;
mod docker;
mod enroll;
mod erase;
mod exec;
mod folders;
mod install;
mod mask;
mod nolink;
mod nonces;
mod plugin;
mod privileged;
mod recipe;
mod server;
mod shell;
mod sshkeys;
mod stacks;
mod system;
mod tower;
mod unraid;

use config::{Config, Mode};
use infra_common::http::BoxError;
use infra_common::warn;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP: &str = "infra-agent — agent du dashboard d'infra

  enroll --token T --ca SHA256:… --listen IP:8130 --from IP [--mode debian|linux|unraid|proxmox|other] [--force]
                       relie cette machine au dashboard (root)
  join CODE [--port N] [--force]
                       pareil, avec le code affiché par le dashboard (root)
                       (jeton et code acceptés aussi par INFRA_TOKEN et INFRA_CODE)
                       (--docker avec l'un ou l'autre : installe aussi Docker, s'il manque)
  signers show         empreintes des clés autorisées à signer
  signers reset        oublie toutes les clés (root) ; il faut ensuite réenrôler
  sshd-setup USER      active le terminal web pour USER (root) ; --create : le crée,
                       et installe le serveur SSH, s'ils manquent
  update FICHIER|-     installe une version plus récente, signée par le projet (root)
  audit verify         vérifie la chaîne du journal d'audit
  install | uninstall  installe ou retire le service (root)
  plugin …             page et boutons du plugin Unraid
  run | actions | apt-refresh | docker-join | keys USER FP   (lancés par systemd et sshd)
  version

  --config CHEMIN      défaut : /etc/infra-agent/config.json
";

struct Cli(Vec<String>);

impl Cli {
    fn opt(&self, name: &str) -> Option<&str> {
        self.0.iter().position(|a| a == name).and_then(|i| self.0.get(i + 1)).map(String::as_str)
    }
    /// Mieux vaut l'environnement : « ps » montre les arguments à tous les comptes.
    fn secret(&self, name: &str, var: &str) -> Option<String> {
        std::env::var(var).ok().or_else(|| self.opt(name).map(str::to_owned))
    }
    fn need(&self, name: &str) -> Result<&str, BoxError> {
        self.opt(name).ok_or_else(|| format!("{name} manquant").into())
    }
    fn arg(&self, i: usize) -> &str {
        self.0.get(i).map_or("", String::as_str)
    }
}

fn root() -> Result<(), BoxError> {
    if config::is_root() { Ok(()) } else { Err("à lancer en root".into()) }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli(std::env::args().skip(1).collect());
    match go(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

async fn go(cli: &Cli) -> Result<(), BoxError> {
    let mode = match cli.opt("--mode") {
        None => install::detect(),
        Some("debian") => Mode::Debian,
        Some("linux") => Mode::Linux,
        Some("unraid") => Mode::Unraid,
        Some("other") => Mode::Other,
        Some("proxmox") => Mode::Proxmox,
        Some(_) => return Err("mode inconnu".into()),
    };
    let path = cli.opt("--config").map_or_else(|| install::etc_dir(mode).join("config.json"), PathBuf::from);
    let etc = path.parent().unwrap_or(Path::new("/")).to_path_buf();
    match (cli.arg(0), cli.arg(1)) {
        ("run", _) => server::run(&path).await,
        ("actions", _) => {
            root()?;
            let cfg = Config::load(&path)?;
            if cfg.mode == Mode::Proxmox {
                return Err("aucune action sur un hôte Proxmox".into());
            }
            actions(&cfg, &path, &etc).await
        }
        ("apt-refresh", _) => {
            root()?;
            privileged::apt_refresh(&Config::load(&path)?).await
        }
        ("docker-join", _) => {
            root()?;
            install::docker_join(Config::load(&path)?.mode).await
        }
        ("keys", user) => {
            if let Some(k) = sshkeys::take(&Config::load(&path)?, user, cli.arg(2)) {
                println!("{k}");
            }
            Ok(())
        }
        ("enroll", _) => {
            let system = cli.opt("--config").is_none();
            if system {
                root()?;
            }
            let mode = if system { install::settle(mode, install::detect()) } else { mode };
            enroll::run(enroll::Args {
                token: cli.secret("--token", "INFRA_TOKEN").ok_or("--token manquant")?,
                ca: cli.need("--ca")?.into(),
                listen: cli.need("--listen")?.parse()?,
                from: Some(cli.need("--from")?.parse()?),
                mode,
                etc,
                terminal: cli.opt("--terminal").map(str::to_owned),
                docker: cli.0.iter().any(|a| a == "--docker"),
                force: cli.0.iter().any(|a| a == "--force"),
                system,
            })
            .await
        }
        // Même commande partout : seul le code change. Tout le reste vient de la
        // connexion, une fois le code prouvé des deux côtés.
        ("join", _) => {
            root()?;
            let code = std::env::var("INFRA_CODE").unwrap_or_else(|_| cli.arg(1).to_owned());
            let port = cli.opt("--port").map_or(Ok(8130), str::parse)?;
            let any = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
            // Sans IPv6 sur la machine, seulement IPv4.
            let listen = if std::net::TcpListener::bind(any).is_ok() { any } else { (std::net::Ipv4Addr::UNSPECIFIED, port).into() };
            enroll::run(enroll::Args {
                token: infra_common::enroll::join_token(&code).ok_or("code illisible : 16 signes, comme ABCD-EFGH-JKMN-PQRS")?,
                ca: String::new(),
                listen,
                from: None,
                mode,
                etc,
                terminal: cli.opt("--terminal").map(str::to_owned),
                docker: cli.0.iter().any(|a| a == "--docker"),
                force: cli.0.iter().any(|a| a == "--force"),
                system: true,
            })
            .await
        }
        ("signers", "show") => enroll::print_signers(&etc),
        ("signers", "reset") => {
            root()?;
            let mut s = config::load_signers(&etc)?;
            s.signers.clear();
            infra_common::util::write_atomic(&etc.join("signers.json"), &serde_json::to_vec_pretty(&s)?, 0o644)?;
            println!("Toutes les clés sont retirées : plus aucune action signée n'est acceptée.\nRelance l'enrôlement (« enroll --force ») pour en remettre.");
            Ok(())
        }
        ("update", from) if !from.is_empty() => {
            root()?;
            println!("Version {} installée.", infra_proto::version::name::<&str>(&privileged::local_update(&Config::load(&path)?, from).await?, None));
            Ok(())
        }
        ("sshd-setup", user) => {
            root()?;
            let cfg = Config::load(&path)?;
            if cli.0.iter().any(|a| a == "--create") {
                install::sshd_install(cfg.mode, user).await?;
            }
            install::sshd_setup(&cfg, &path, user).await?;
            install::must("systemctl", &["restart", "infra-agent"]).await
        }
        ("audit", "verify") => match infra_common::audit::Audit::verify(&Config::load(&path)?.log_dir) {
            Ok(n) => {
                println!("Chaîne intacte ({n} entrées).");
                Ok(())
            }
            Err(n) => Err(format!("chaîne rompue à l'entrée {n}").into()),
        },
        ("install", _) => {
            root()?;
            install::install(mode).await
        }
        ("uninstall", _) => {
            root()?;
            install::uninstall(mode, cli.0.iter().any(|a| a == "--plugin")).await
        }
        ("plugin", _) => plugin::command(&path, cli.0.get(1..).unwrap_or_default()).await,
        ("version", _) => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            print!("{HELP}");
            Ok(())
        }
    }
}

/// Traite les actions déposées par le service réseau, puis s'arrête. Chaque
/// fichier est retiré avant d'être exécuté : jamais deux fois.
async fn actions(cfg: &Config, path: &Path, etc: &Path) -> Result<(), BoxError> {
    let spool = cfg.state_dir.join("spool");
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        for e in std::fs::read_dir(&spool)?.flatten() {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let raw = privileged::take_spooled(&p);
            let id = p.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_owned();
            // Config relue à chaque fois : elle a pu changer par une action.
            let (cfg, path, etc) = (Config::load(path)?, path.to_path_buf(), etc.to_path_buf());
            tasks.spawn(async move {
                let ctx = privileged::Ctx { cfg: &cfg, config_path: &path, etc: &etc };
                let r = match raw {
                    Ok(raw) => privileged::run_spooled(&ctx, &id, &raw).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = r {
                    warn!("action refusée", "id": id, "error": e.to_string());
                    privileged::refuse(&cfg, &id, &e.to_string());
                }
            });
        }
        if tokio::time::timeout(std::time::Duration::from_millis(400), tasks.join_next()).await.is_ok_and(|t| t.is_none()) && tasks.is_empty() {
            let left = std::fs::read_dir(&spool)?.flatten().any(|e| e.path().extension().is_some_and(|x| x == "json"));
            if !left {
                return Ok(());
            }
        }
    }
}
