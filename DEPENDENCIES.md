# Dépendances directes d'Infraligator

Liste fermée : `scripts/check-deps.sh` échoue si une autre crate apparaît. `cargo deny` vérifie chaque jour les failles, les licences et les sources.

| Crate | Où | Pourquoi |
|---|---|---|
| `tokio` | agent, dashboard | Réseau, processus, minuteries |
| `hyper`, `hyper-util` | agent, dashboard | HTTP/1.1 sans framework |
| `rustls`, `tokio-rustls` | agent, dashboard | TLS et mTLS |
| `ring` | partout sauf navigateur | Toute la cryptographie |
| `libc` | agent | Constantes du système pour ouvrir un dossier sans suivre de lien (déjà là par `tokio`) |
| `serde`, `serde_json` | partout | JSON |
| `base64` | partout | base64url |
| `rusqlite` | dashboard | SQLite, compilé dedans |
| `russh` | dashboard, option `ssh-terminal` | Terminal web |
| `tokio-tungstenite`, `futures-util` | dashboard | WebSocket : terminal web, et API de TrueNAS |
| `leptos`, `wasm-bindgen`, `wasm-bindgen-futures` | navigateur | Interface |

Budget (nombre total de crates) : agent 46, dashboard 76 sans terminal et 111 avec, `infra-sign` 19, interface 172 (dans le navigateur, jamais sur le serveur).

Pour les tests seulement, hors des programmes livrés : `libfuzzer-sys`, dans l'espace de travail séparé `fuzz/`.

Chaque version est publiée avec la liste de ses composants (CycloneDX).

## Programmes du système

`infra-dash vpn`, si on s'en sert, installe `wireguard-tools`, `nftables`, `iproute2` et `dnsmasq-base` depuis les dépôts signés de Debian ou Ubuntu. Leurs mises à jour suivent celles du système.

## Fichiers copiés dans le dépôt

| Fichier | Version | SHA-256 |
|---|---|---|
| `crates/infra-ui/static/vendor/xterm.js` | @xterm/xterm 6.0.0 (MIT) | `3fd3d0046d2604ea5860235e2f96625a2fab158dcf3d4cfb0f7c1655559a5d9a` |
| `crates/infra-ui/static/vendor/xterm.css` | @xterm/xterm 6.0.0 (MIT) | `854a7c0fb70e8b1a083c16797ab827299fb18744f5ad34f227b48337e33293c6` |
| `crates/infra-ui/static/vendor/addon-fit.js` | @xterm/addon-fit 0.11.0 (MIT) | `aa22c5f28e4d64118ac0e7d60276b3384188e59dd104c96e43760d6e2cedd771` |
| `crates/infra-ui/static/vendor/nunito.woff2` | Nunito, @fontsource-variable/nunito 6.0.1 (OFL 1.1, licence dans `nunito-OFL.txt`) | `392ceb65b76c2fb3b67c410d5944b2c95d2feec1bebc18ca5d6c8600b66b1789` |

Les logos de `crates/infra-ui/static/logos` viennent de [homarr-labs/dashboard-icons](https://github.com/homarr-labs/dashboard-icons) (Apache-2.0), réduits en petits PNG : voir `LICENSE.md` dans ce dossier. Le navigateur ne va jamais les chercher ailleurs. Seule exception : `plex-anime-downloader.png`, fourni par l'auteur.

Les lignes `sourceMappingURL` ont été retirées. Le reste est identique au paquet npm.
