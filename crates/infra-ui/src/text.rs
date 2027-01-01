// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Français et anglais. Changer de langue recharge la page : pas besoin de
//! rendre chaque mot réactif.
use std::sync::atomic::{AtomicBool, Ordering};

static EN: AtomicBool = AtomicBool::new(false);

pub fn set_lang(l: &str) {
    EN.store(l == "en", Ordering::Relaxed);
}

pub fn lang() -> &'static str {
    t("fr", "en")
}

pub fn t(fr: &'static str, en: &'static str) -> &'static str {
    if EN.load(Ordering::Relaxed) { en } else { fr }
}

pub fn bytes(n: f64) -> String {
    let u = if lang() == "en" { ["B", "KB", "MB", "GB", "TB"] } else { ["o", "Ko", "Mo", "Go", "To"] };
    let (mut n, mut i) = (n, 0);
    while n >= 1000.0 && i < 4 {
        n /= 1024.0;
        i += 1;
    }
    if i == 0 || n >= 100.0 { format!("{n:.0} {}", u[i]) } else { format!("{n:.1} {}", u[i]) }
}

pub fn span(s: i64) -> String {
    let d = t("j", "d");
    match s {
        ..60 => format!("{} s", s.max(0)),
        60..3600 => format!("{} min", s / 60),
        3600..86400 => format!("{} h {:02}", s / 3600, s / 60 % 60),
        _ => format!("{} {d} {} h", s / 86400, s / 3600 % 24),
    }
}

/// L'image n'a pas de shell. Un agent d'avant rend le message de Docker tel quel.
pub fn no_shell(e: &str) -> bool {
    e == "no_shell" || e.starts_with("OCI runtime exec failed") && e.contains("/bin/sh") && (e.contains("no such file") || e.contains("not found"))
}

/// Code d'erreur du serveur ou du navigateur → phrase.
pub fn explain(e: &str) -> String {
    // Réponse d'une machine : elle a vérifié la clé elle-même.
    let e = match e.strip_prefix("signature refusée : ") {
        Some("NotGranted" | "LevelTooLow") => "key_rights",
        Some("KeyClosed" | "UnknownKey") => "key_closed",
        _ if no_shell(e) => "no_shell",
        _ => e,
    };
    if e == "délai dépassé" {
        return t("Pas de réponse (délai dépassé). C'est le serveur du dashboard qui appelle, pas ton PC : l'adresse doit être celle que lui peut joindre, et le pare-feu doit le laisser passer.", "No answer (timed out). The dashboard's server is calling, not your PC: use an address it can reach, and the firewall must let it through.").into();
    }
    let (code, more) = e.split_once(':').map_or((e, ""), |(a, b)| (a, b.trim()));
    let s = match code {
        "failed to lookup address information" => t(
            "Le dashboard ne trouve pas ce serveur : il n'a pas accès à Internet ou au DNS. Vérifie son réseau et son pare-feu.",
            "The dashboard cannot find this server: it has no access to the Internet or DNS. Check its network and firewall.",
        ),
        "no_release" => t("Aucune version n'est encore publiée.", "No version has been published yet."),
        "release_unreachable" => t("Le dossier des versions est vide ou illisible.", "The release folder is empty or unreadable."),
        "no_release_key" | "bad_release_signature" => {
            t("La signature n'est pas celle du projet : rien n'a été installé.", "The signature is not the project's: nothing was installed.")
        }
        "bad_release_list" => t("La liste des versions est illisible.", "The release list is unreadable."),
        "test_release" => t(
            "Le site ne propose qu'une version en test, et ce dashboard n'en veut pas : elle est ignorée.",
            "The site only offers a test version, and this dashboard does not want those: it was ignored.",
        ),
        "older_release_list" => t(
            "Le site a donné une liste plus vieille que celle déjà connue : elle est ignorée.",
            "The site served an older list than the one already known: it was ignored.",
        ),
        "no_update_helper" => t("Ce dashboard se met à jour sur son serveur.", "This dashboard is updated on its server."),
        "network" => t("Le dashboard ne répond pas.", "The dashboard is not responding."),
        "bad_password" => t("Mot de passe incorrect.", "Wrong password."),
        "bad_login" => t("Mot de passe ou code incorrect.", "Wrong password or code."),
        "bad_phrase" => t("Phrase secrète incorrecte.", "Wrong passphrase."),
        "bad_otp" => t(
            "Ce code n'est pas le bon. Vérifie aussi que l'heure du serveur et du téléphone est juste.",
            "That code is not right. Also check that the server's and the phone's clocks are correct.",
        ),
        "otp_used" => {
            t("Ce code a déjà servi : attends le prochain (30 secondes au plus).", "This code was already used: wait for the next one (30 seconds at most).")
        }
        "bad_passkey" => t("Cette passkey n'est pas acceptée.", "This passkey is not accepted."),
        "same_passkey" => t("Il faut deux passkeys différentes.", "The two passkeys must be different."),
        "password_short" => t("Il faut au moins 12 caractères.", "At least 12 characters are needed."),
        "bad_code" => t("Code incorrect ou expiré.", "Wrong or expired code."),
        "no_password" => t(
            "Root n'a pas de mot de passe sur cet Unraid. Mets-en un d'abord : dans Unraid, Utilisateurs, root.",
            "Root has no password on this Unraid. Set one first: in Unraid, Users, root.",
        ),
        "bad_user" => t(
            "Nom de compte invalide : lettres minuscules, chiffres et tirets, et pas root.",
            "Invalid account name: lowercase letters, digits and dashes, and not root.",
        ),
        "no_shell" => t(
            "Ce docker n'a pas de terminal : son image ne contient aucun shell où taper des commandes. C'est voulu par ceux qui l'ont faite, et rien n'est brisé. Ses journaux restent lisibles.",
            "This container has no terminal: its image holds no shell to type commands in. Its makers chose so, and nothing is broken. Its logs can still be read.",
        ),
        "box_powers" => t(
            "Pas de terminal ici : ce docker peut commander toute la machine. Passe par le terminal de la machine.",
            "No terminal here: this container can control the whole machine. Use the machine's terminal.",
        ),
        "bad_tar" => t(
            "Ce fichier n'est pas une image Docker. Fais-le avec « docker save NOM:VERSION -o fichier.tar ».",
            "This file is not a Docker image. Make it with \"docker save NAME:VERSION -o file.tar\".",
        ),
        "expired" | "token_expired" | "setup_restart" => t("C'est expiré : recommence.", "This has expired: start again."),
        "wait" => return format!("{} {} s.", t("Trop d'essais. Réessaie dans", "Too many attempts. Try again in"), more),
        "https_required" => t("Le dashboard doit être ouvert en HTTPS, par un nom de domaine.", "The dashboard must be opened over HTTPS, with a domain name."),
        "origin_invalid" => {
            t("Ouvre le dashboard par son nom de domaine, pas par une adresse IP.", "Open the dashboard by its domain name, not an IP address.")
        }
        "cancelled" => t("Annulé.", "Cancelled."),
        "NotAllowedError" => t(
            "Ta passkey n'a pas répondu oui : demande fermée, refusée ou trop longue. Tu peux réessayer.",
            "Your passkey did not approve: the request was closed, refused or took too long. You can try again.",
        ),
        "AbortError" => t("Demande arrêtée. Tu peux réessayer.", "Request stopped. You can try again."),
        "TimeoutError" => {
            t("Aucune réponse de ta passkey. Recharge la page, puis recommence.", "No answer from your passkey. Reload the page, then start again.")
        }
        "SecurityError" => t(
            "Le navigateur refuse les passkeys sur cette page. Le plus souvent, il ne fait pas confiance au certificat : une exception (« Accepter le risque ») ne suffit pas, il faut un certificat valable ou importer l'autorité qui l'a signé. Vérifie aussi que l'adresse est la bonne, puis recharge la page.",
            "The browser refuses passkeys on this page. Most often, it does not trust the certificate: an exception (\"Accept the risk\") is not enough; use a valid certificate or import the authority that signed it. Also check the address, then reload the page.",
        ),
        "InvalidStateError" => t("Cette clé est déjà enregistrée.", "This key is already registered."),
        "key_rights" => t("Cette clé n'a pas cette permission ici.", "This key does not have this permission here."),
        "key_closed" => t("Cette clé est bloquée ou terminée.", "This key is blocked or expired."),
        "no_right" => t("Coche au moins une permission.", "Tick at least one permission."),
        "bad_date" => t("Choisis une date à venir.", "Choose a date in the future."),
        "phrase_differs" => t("Les deux phrases ne sont pas pareilles.", "The two passphrases are not the same."),
        "no_critical_signer" => t(
            "Il doit toujours rester une clé qui peut tout faire, sans date de fin ni blocage.",
            "There must always be one key that can do everything, with no end date and not blocked.",
        ),
        "sole_key" => {
            return format!(
                "{} {more}. {}",
                t("Ces machines ne répondent pas ou sont trop anciennes :", "These machines do not answer or are too old:"),
                t(
                    "elles ne connaîtraient plus aucune clé. Allume-les ou mets-les à jour d'abord, ou ajoute une deuxième clé qui peut tout faire.",
                    "they would no longer know any key. Turn them on or update them first, or add a second key that can do everything.",
                )
            );
        }
        "sign_needed" | "sign_invalid" => t("Signature refusée par le dashboard.", "The dashboard refused the signature."),
        "sign_replay" => t("Signature déjà utilisée : recommence.", "Signature already used: try again."),
        "wrong_action" => t("Ce texte signe une autre action.", "This text signs a different action."),
        "write_rights" => return format!("{} {more}", t("Refusé : cette clé a plus de droits que la lecture :", "Refused: this key can do more than read:")),
        "key_refused" => t(
            "TrueNAS refuse cette clé. Vérifie le nom du compte, et que la clé est bien à lui.",
            "TrueNAS refuses this key. Check the account name, and that the key belongs to it.",
        ),
        "key_expired" => {
            t("Cette clé est expirée ou annulée dans TrueNAS : crée-en une nouvelle.", "This key is expired or revoked in TrueNAS: create a new one.")
        }
        "key_otp" => t(
            "Ce compte demande un code à usage unique. Prends un compte réservé au dashboard, sans ce code.",
            "This account asks for a one-time code. Use an account reserved for the dashboard, without it.",
        ),
        "no_roles" => t("Refusé : TrueNAS ne dit pas clairement ce que cette clé peut faire.", "Refused: TrueNAS does not clearly say what this key can do."),
        "no_power_right" => t("Cette clé n'a pas le droit VM.PowerMgmt.", "This key lacks the VM.PowerMgmt right."),
        "power_off" => t("La clé d'alimentation n'est pas réglée pour ce Proxmox.", "No power key is set for this Proxmox."),
        "secret_needed" => t("Adresse ou certificat changé : ressaisis aussi le secret.", "Address or certificate changed: enter the secret again too."),
        "bad_secret" => t(
            "Secret mal formé (Proxmox : utilisateur@realm!nom=valeur ; OPNsense : clé:secret ; TrueNAS : utilisateur:clé).",
            "Malformed secret (Proxmox: user@realm!name=value; OPNsense: key:secret; TrueNAS: user:key).",
        ),
        "bad_url" => t("Adresse invalide.", "Invalid address."),
        "bad_address" => t("Adresse IP invalide.", "Invalid IP address."),
        "bad_template" => return format!("{} {more}", t("Ce fichier n'est pas un template :", "This file is not a template:")),
        "bad_yaml" => {
            let (n, w) = more.split_once(' ').unwrap_or((more, ""));
            return format!("{} {n} : {}", t("YAML, ligne", "YAML, line"), crate::editor::why(w));
        }
        "no_service" => t("Il n'y a aucun conteneur dans ce texte.", "There is no container in this text."),
        "bad_image" => t("Cette image est illisible ou trop grande.", "This picture is unreadable or too big."),
        "not_public" => t(
            "Ce lien mène à ton réseau privé : le dashboard ne le suit pas. Télécharge l'image, puis choisis le fichier.",
            "This link leads to your private network: the dashboard does not follow it. Download the picture, then choose the file.",
        ),
        "not_found_host" => {
            t("Ce site est introuvable, ou le dashboard n'a pas accès à Internet.", "This site cannot be found, or the dashboard has no Internet access.")
        }
        "too_large" => t("C'est trop gros.", "It is too big."),
        "unknown_machine" => t("Cette machine n'existe plus.", "This machine no longer exists."),
        "bad_name" => t("Nom invalide.", "Invalid name."),
        "bad_fingerprint" => t("Empreinte de certificat invalide.", "Invalid certificate fingerprint."),
        "bad_value" => return format!("{} {more}", t("Valeur invalide.", "Invalid value.")),
        "min_levels" => t("Une règle porte sur une action inconnue.", "A rule targets an unknown action."),
        "missing_value" => return format!("{} {more}", t("Valeur manquante :", "Missing value:")),
        "exists" => t("Ce nom existe déjà.", "This name already exists."),
        "last_passkey" => t("C'est la dernière passkey de connexion.", "This is the last login passkey."),
        "intercepted" => t(
            "La machine n'a pas prouvé qu'elle connaît le jeton : possible interception, ou mauvais jeton.",
            "The machine did not prove it knows the token: possible interception, or wrong token.",
        ),
        "host_key_changed" => t(
            "La clé SSH de la machine a changé : connexion refusée. Si tu n'as pas réinstallé cette machine ou son serveur SSH, quelqu'un se fait peut-être passer pour elle. Sinon, retire-la et ajoute-la de nouveau.",
            "The machine's SSH key has changed: connection refused. If you did not reinstall this machine or its SSH server, someone may be impersonating it. Otherwise, remove it and add it again.",
        ),
        "host_key_unknown" => t(
            "Le dashboard ne connaît pas encore la clé SSH de cette machine : connexion refusée par prudence. Attends une minute, puis reconnecte. Si ça continue, lance « infra-agent sshd-setup infra --create » sur la machine, en root.",
            "The dashboard does not know this machine's SSH key yet: connection refused to be safe. Wait a minute, then reconnect. If it persists, run \"infra-agent sshd-setup infra --create\" on the machine, as root.",
        ),
        "ssh_timeout" => {
            return format!(
                "{} {more} {}",
                t("Aucune réponse de", "No answer from"),
                t(
                    "après 10 secondes. Le plus souvent, un pare-feu bloque : il doit laisser le serveur du dashboard joindre ce port en TCP. Vérifie ensuite que le port SSH est le bon dans la config de la machine.",
                    "after 10 seconds. Most often, a firewall is blocking: it must let the dashboard's server reach this port over TCP. Then check that the SSH port is right in the machine's config.",
                )
            );
        }
        "ssh_closed" => {
            return format!(
                "{more} {}",
                t(
                    "refuse la connexion : aucun serveur SSH n'y écoute, ou un pare-feu la rejette. Sur la machine, en root : « systemctl status ssh ». Vérifie aussi le port SSH dans la config de la machine.",
                    "refuses the connection: no SSH server is listening there, or a firewall rejects it. On the machine, as root: \"systemctl status ssh\". Also check the SSH port in the machine's config.",
                )
            );
        }
        "ssh_unreachable" => {
            return format!(
                "{} {more}. {}",
                t("Le serveur du dashboard n'a pas de chemin vers", "The dashboard's server has no route to"),
                t("Vérifie l'adresse, le réseau et le pare-feu.", "Check the address, the network and the firewall.")
            );
        }
        "ssh_silent" => {
            return format!(
                "{} {more} {}",
                t("Le port", "Port"),
                t(
                    "est ouvert, mais aucun serveur SSH n'y répond. Vérifie le port SSH dans la config de la machine, puis « systemctl status ssh » dessus, en root.",
                    "is open, but no SSH server answers there. Check the SSH port in the machine's config, then \"systemctl status ssh\" on it, as root.",
                )
            );
        }
        "ssh_broken" => t(
            "La connexion SSH a été coupée avant d'être prête. Le détail est dans le journal du serveur : « journalctl -u infra-dash ».",
            "The SSH connection was cut before it was ready. The details are in the server's log: \"journalctl -u infra-dash\".",
        ),
        "ssh_refused" => t(
            "La machine répond, mais elle a refusé la clé à usage unique. Pour remettre sa configuration SSH en place, lance « infra-agent sshd-setup infra --create » dessus, en root, avec le nom du compte du terminal si ce n'est pas « infra ».",
            "The machine answers, but it refused the one-time key. To put its SSH configuration back, run \"infra-agent sshd-setup infra --create\" on it, as root, with the terminal account's name if it is not \"infra\".",
        ),
        "term_idle" => t("Fermé après 15 minutes sans rien taper.", "Closed after 15 minutes without typing."),
        "term_max" => t("Fermé : une session dure 2 heures au plus.", "Closed: a session lasts 2 hours at most."),
        "term_logout" => t("Fermé : ta session du dashboard est terminée. Reconnecte-toi.", "Closed: your dashboard session has ended. Log in again."),
        "term_lost" => t("La connexion avec le dashboard a été coupée.", "The connection to the dashboard was lost."),
        "ssh_disabled" => t("Aucun utilisateur SSH n'est réglé pour cette machine.", "No SSH user is set for this machine."),
        "tls_required" => t("Un mot de passe ne part jamais sans TLS.", "A password is never sent without TLS."),
        "denied" => t("Notifications refusées par le navigateur.", "Notifications are blocked by the browser."),
        _ => return e.to_owned(),
    };
    s.to_owned()
}

/// Traduit un état connu, sinon rend le mot d'origine.
pub fn word(w: &str) -> String {
    let s = match w {
        "open" => t("ouvert", "open"),
        "closed" => t("fermé", "closed"),
        "running" => t("en marche", "running"),
        "exited" | "stopped" => t("arrêté", "stopped"),
        "restarting" => t("redémarre", "restarting"),
        "created" => t("créé", "created"),
        "paused" => t("en pause", "paused"),
        "healthy" => t("sain", "healthy"),
        "unhealthy" => t("en mauvaise santé", "unhealthy"),
        "starting" => t("démarre", "starting"),
        "done" => t("terminé", "done"),
        "failed" => t("échec", "failed"),
        "accepted" => t("accepté", "accepted"),
        "refused" => t("refusé", "refused"),
        "online" => t("en ligne", "online"),
        "offline" => t("hors ligne", "offline"),
        "lecture" => t("lecture", "read"),
        "courant" => t("courant", "routine"),
        "sensible" => t("sensible", "sensitive"),
        "critique" => t("critique", "critical"),
        _ => w,
    };
    s.to_owned()
}

/// État d'une machine, tel que le dashboard l'a décidé (`infra_proto::state`).
pub fn power_word(p: &str) -> &'static str {
    match p {
        "on" => t("en marche", "running"),
        "off" => t("arrêtée", "off"),
        "starting" => t("démarrage…", "starting…"),
        "stopping" => t("arrêt…", "stopping…"),
        "restarting" => t("redémarrage…", "restarting…"),
        "mute" => t("injoignable", "unreachable"),
        "wall" => t("attend le pare-feu", "waiting for the firewall"),
        "new" => t("à enrôler", "to enrol"),
        _ => t("en attente", "waiting"),
    }
}

/// Le même, vu d'un docker : c'est sa machine qui est arrêtée ou muette.
pub fn host_word(p: &str) -> &'static str {
    match p {
        "off" => t("VM arrêtée", "VM off"),
        "starting" => t("la VM démarre…", "VM starting…"),
        "stopping" => t("la VM s'arrête…", "VM stopping…"),
        "restarting" => t("la VM redémarre…", "VM restarting…"),
        "mute" => t("pas de réponse", "no answer"),
        "wall" => t("attend le pare-feu", "waiting for the firewall"),
        _ => t("en attente", "waiting"),
    }
}

/// Une demande en cours sur un docker ou une VM.
pub fn move_word(op: &str) -> &'static str {
    power_word(match op {
        "start" => "starting",
        "stop" => "stopping",
        _ => "restarting",
    })
}

pub fn action_name(a: &str) -> &str {
    match a {
        "container.restart" => t("Redémarrer le conteneur", "Restart container"),
        "container.start" => t("Démarrer le conteneur", "Start container"),
        "container.stop" => t("Arrêter le conteneur", "Stop container"),
        "container.remove" => t("Supprimer le conteneur", "Delete the container"),
        "stack.remove" => t("Supprimer la stack", "Delete the stack"),
        "container.limits" => t("Changer les limites du conteneur", "Change container limits"),
        "guest.power" => t("Allumer ou éteindre des machines", "Turn machines on or off"),
        "stack.pull" => t("Télécharger les images", "Pull images"),
        "stack.up" => t("Démarrer la stack", "Start stack"),
        "stack.update" => t("Mettre à jour la stack", "Update stack"),
        "stack.version" => t("Changer la version d'une image", "Change an image version"),
        "unraid.docker" => t("Changer ou ajouter un docker d'Unraid", "Change or add an Unraid container"),
        "container.update" => t("Mettre à jour le docker", "Update the container"),
        "stack.down" => t("Arrêter la stack", "Stop stack"),
        "image.prune" => t("Supprimer les vieilles images", "Remove old images"),
        "image.load" => t("Charger une image", "Load an image"),
        "template.deploy" => t("Installer ou changer une stack", "Install or change a stack"),
        "apt.upgrade" => t("Mettre à jour le système", "Upgrade the system"),
        "agent.config" => t("Changer les réglages de l'agent", "Change agent settings"),
        "system.reboot" => t("Redémarrer la machine", "Reboot the machine"),
        "parity.check" => t("Vérifier la parité", "Check parity"),
        "parity.pause" => t("Mettre la parité en pause", "Pause parity"),
        "parity.resume" => t("Reprendre la parité", "Resume parity"),
        "agent.update" => t("Mettre à jour l'agent", "Update the agent"),
        "signers.update" => t("Changer les clés autorisées à signer", "Change the keys allowed to sign"),
        "ssh.open" => t("Ouvrir un terminal", "Open a terminal"),
        "host.shell" => t("Ouvrir le terminal d'Unraid", "Open the Unraid terminal"),
        "container.shell" => t("Ouvrir un terminal dans un docker", "Open a terminal in a container"),
        _ => a,
    }
}
