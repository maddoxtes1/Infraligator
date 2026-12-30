// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! `infra-sign` : signe une action depuis un terminal. Il montre ce qu'il
//! signe **sans passer par le dashboard** : même un dashboard piraté ne peut
//! pas faire signer autre chose que ce qui est affiché ici.
#![forbid(unsafe_code)]

use infra_proto::action::{ACTIONS, Action, Level, MAX_LIFETIME, required_level, valid_agent_id, valid_name, valid_nonce};
use infra_proto::envelope::{DirectSig, Envelope, Proof};
use infra_proto::show::{describe, safe};
use infra_proto::signers::Policy;
use infra_proto::version::{from_tag, name, split, tag, twice};
use infra_proto::{PROTOCOL_VERSION, b64, unb64};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Recommandation OWASP pour PBKDF2-HMAC-SHA256.
const ITERATIONS: u32 = 600_000;

const HELP: &str = "infra-sign — signe les actions du dashboard depuis ce PC

  infra-sign keygen [--key FICHIER] [--id NOM]   crée une clé protégée par une phrase de passe
  infra-sign pubkey [--key FICHIER]              affiche l'identifiant et la clé publique
  infra-sign sign   [--key FICHIER] [ACTION]     montre l'action, demande confirmation, signe

  infra-sign release-key [--key FICHIER]         clé de publication, à compiler dans les programmes
  infra-sign release DOSSIER [--key FICHIER]     vérifie puis signe une version à publier
  infra-sign verified DOSSIER [--key FICHIER]    après les essais : la même version, pour tous
  infra-sign withdraw DOSSIER VERSION [--key FICHIER]   retire une version où une faille est trouvée

ACTION est le texte copié depuis le dashboard (sinon lu sur l'entrée standard).
";

fn main() -> ExitCode {
    match go() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

fn go() -> Res<()> {
    let mut key = None;
    let mut id = "infra-sign".to_owned();
    let mut pos = Vec::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key = Some(PathBuf::from(it.next().ok_or("--key : fichier manquant")?)),
            "--id" => id = it.next().ok_or("--id : nom manquant")?,
            _ => pos.push(a),
        }
    }
    let key = match key {
        Some(k) => k,
        None => {
            let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).ok_or("dossier personnel introuvable : utilise --key")?;
            Path::new(&home).join(".infra-sign").join("key.json")
        }
    };
    match pos.first().map(String::as_str) {
        Some("keygen") => keygen(&key, &id),
        Some("pubkey") => {
            let v = load(&key)?;
            println!("identifiant : {}\nclé publique : {}", v["id"].as_str().unwrap_or(""), v["public_key"].as_str().unwrap_or(""));
            Ok(())
        }
        Some("release-key") => {
            println!("{}", minisign_public(&public(&load(&key)?)?));
            Ok(())
        }
        Some("release") => release(&key, Path::new(pos.get(1).ok_or("dossier manquant")?)),
        Some("verified") => {
            let dir = Path::new(pos.get(1).ok_or("dossier manquant")?);
            let v = read_release(dir)?.1;
            again(
                &key,
                dir,
                &name(&v, Some(std::slice::from_ref(&v))),
                "essayée, elle sera proposée à TOUS les dashboards, sans changer un fichier.",
                make_verified,
            )
        }
        Some("withdraw") => {
            let (dir, v) = (Path::new(pos.get(1).ok_or("dossier manquant")?), pos.get(2).ok_or("version manquante")?);
            again(&key, dir, v, "elle ne sera plus proposée, et ceux qui l'ont recevront une alerte. Pour de bon.", |l| withdraw(l, v))
        }
        Some("sign") => sign(&key, pos.get(1).cloned()),
        _ => {
            print!("{HELP}");
            Ok(())
        }
    }
}

fn random<const N: usize>() -> Res<[u8; N]> {
    let mut b = [0; N];
    SystemRandom::new().fill(&mut b).map_err(|_| "pas d'aléa disponible")?;
    Ok(b)
}

fn cipher(pass: &str, salt: &[u8], iterations: u32) -> Res<LessSafeKey> {
    let mut k = [0u8; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(iterations).ok_or("itérations")?, salt, pass.as_bytes(), &mut k);
    Ok(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k).map_err(|_| "clé AES")?))
}

/// Chiffre la clé privée. L'identifiant et la clé publique sont liés au
/// chiffré : les échanger dans le fichier fait échouer l'ouverture.
fn seal(id: &str, pass: &str, seed: &[u8; 32], iterations: u32) -> Res<Value> {
    let public = b64(Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| "clé ed25519")?.public_key().as_ref());
    let (salt, nonce) = (random::<16>()?, random::<12>()?);
    let mut buf = seed.to_vec();
    cipher(pass, &salt, iterations)?
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(format!("{id}|{public}")), &mut buf)
        .map_err(|_| "chiffrement")?;
    Ok(
        json!({"v": 1, "id": id, "public_key": public, "kdf": "pbkdf2-sha256", "iterations": iterations, "salt": b64(&salt), "nonce": b64(&nonce), "secret": b64(&buf)}),
    )
}

fn open(v: &Value, pass: &str) -> Res<Ed25519KeyPair> {
    let f = |k: &str| v[k].as_str().and_then(unb64).ok_or("fichier de clé illisible");
    let n = u32::try_from(v["iterations"].as_u64().unwrap_or(0)).ok().filter(|n| (1..=10_000_000).contains(n)).ok_or("fichier de clé illisible")?;
    let mut buf = f("secret")?;
    let aad = Aad::from(format!("{}|{}", v["id"].as_str().unwrap_or(""), v["public_key"].as_str().unwrap_or("")));
    let nonce = Nonce::try_assume_unique_for_key(&f("nonce")?).map_err(|_| "fichier de clé illisible")?;
    let seed = cipher(pass, &f("salt")?, n)?.open_in_place(nonce, aad, &mut buf).map_err(|_| "phrase de passe incorrecte")?;
    Ok(Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| "clé ed25519")?)
}

fn load(p: &Path) -> Res<Value> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("{} : {e} (lance d'abord « infra-sign keygen »)", p.display()))?;
    Ok(serde_json::from_str(&s)?)
}

fn keygen(p: &Path, id: &str) -> Res<()> {
    if !valid_name(id) {
        return Err("--id : minuscules, chiffres, tirets".into());
    }
    let pass = passphrase("Nouvelle phrase de passe : ")?;
    if pass.chars().count() < 12 {
        return Err("12 caractères au minimum".into());
    }
    if passphrase("Encore une fois : ")? != pass {
        return Err("les deux phrases sont différentes".into());
    }
    let v = seal(id, &pass, &random::<32>()?, ITERATIONS)?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut o = std::fs::OpenOptions::new();
    // create_new : n'écrase jamais une clé existante.
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(p).map_err(|e| format!("{} : {e}", p.display()))?;
    writeln!(f, "{v:#}")?;
    f.sync_all()?;
    println!(
        "Clé créée : {}\nidentifiant : {id}\nclé publique : {}\n\nAjoute-la dans le dashboard : Réglages, puis Clés de signature.",
        p.display(),
        v["public_key"].as_str().unwrap_or("")
    );
    Ok(())
}

/// Lit une phrase de passe sans l'afficher. Sans terminal, lit l'entrée
/// standard telle quelle (scripts).
fn passphrase(prompt: &str) -> Res<String> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        if cfg!(windows) {
            // Aucune bibliothèque de plus : PowerShell sait lire sans écho.
            let script = "$s=Read-Host -AsSecureString;[Console]::OutputEncoding=[Text.Encoding]::UTF8;[Console]::Out.Write((New-Object Net.NetworkCredential('',$s)).Password)";
            let o = Command::new("powershell").args(["-NoProfile", "-Command", script]).stdin(Stdio::inherit()).stderr(Stdio::inherit()).output()?;
            return if o.status.success() { Ok(String::from_utf8(o.stdout)?) } else { Err("saisie impossible".into()) };
        }
        let stty = |a: &str| Command::new("stty").arg(a).stdin(Stdio::inherit()).status().is_ok_and(|s| s.success());
        if !stty("-echo") {
            return Err("impossible de masquer la saisie (stty)".into());
        }
        let mut s = String::new();
        let r = stdin.lock().read_line(&mut s);
        stty("echo");
        eprintln!();
        r?;
        return Ok(s.trim_end_matches(['\r', '\n']).to_owned());
    }
    let mut s = String::new();
    stdin.lock().read_line(&mut s)?;
    eprintln!();
    Ok(s.trim_end_matches(['\r', '\n']).to_owned())
}

/// Contrôle l'action, puis lui redonne 2 minutes à partir de maintenant.
fn prepare(text: &str, now: i64) -> Res<(Action, Level)> {
    let t = text.trim();
    let t = if t.starts_with('{') { t.to_owned() } else { String::from_utf8(unb64(t).ok_or("ce n'est pas une action")?)? };
    let mut a = Action::parse(&t).map_err(|_| "ce n'est pas une action canonique")?;
    if a.v != PROTOCOL_VERSION || !valid_agent_id(&a.agent) || !valid_nonce(&a.nonce) {
        return Err("action invalide".into());
    }
    let level = required_level(&a.action, &a.params, &Policy::default())
        .ok_or_else(|| format!("action inconnue : {} (connues : {})", safe(&a.action), ACTIONS.iter().map(|x| x.0).collect::<Vec<_>>().join(", ")))?;
    (a.iat, a.exp) = (now, now + MAX_LIFETIME);
    Ok((a, level))
}

fn sign(p: &Path, arg: Option<String>) -> Res<()> {
    let key = load(p)?;
    let text = match arg {
        Some(a) => a,
        None => {
            eprintln!("Colle l'action copiée depuis le dashboard, puis Entrée :");
            let mut s = String::new();
            std::io::stdin().lock().read_line(&mut s)?;
            s
        }
    };
    let clock = || SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_secs()).ok()).unwrap_or(0);
    let (a, level) = prepare(&text, clock())?;
    eprintln!("\nTu vas signer :\n\n{}", describe(&a, level));
    eprint!("Écris « {} » pour confirmer : ", safe(&a.target));
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    if s.trim() != a.target {
        return Err("annulé, rien n'a été signé".into());
    }
    let k = open(&key, &passphrase("Phrase de passe : ")?)?;
    // La validité part de la signature, pas du début de la lecture.
    let (a, _) = prepare(&a.canonical().map_err(|_| "action")?, clock())?;
    let action = a.canonical().map_err(|_| "action")?;
    let sig = DirectSig::Ed25519 { key_id: key["id"].as_str().unwrap_or("").into(), signature: b64(k.sign(action.as_bytes()).as_ref()) };
    eprintln!("\nSigné, valable 2 minutes. Colle ceci dans le dashboard :\n");
    println!("{}", b64(serde_json::to_string(&Envelope { action, proof: Proof::Direct(sig) })?.as_bytes()));
    Ok(())
}

// --- versions publiées -------------------------------------------------------

fn std64(b: &[u8]) -> String {
    let mut s = b64(b).replace('-', "+").replace('_', "/");
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    s
}

fn public(v: &Value) -> Res<Vec<u8>> {
    Ok(v["public_key"].as_str().and_then(unb64).filter(|k| k.len() == 32).ok_or("fichier de clé illisible")?)
}

fn sha(b: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, b).as_ref().to_vec()
}

/// Format de `minisign` : algorithme, numéro de clé, puis clé ou signature.
fn minisign_public(k: &[u8]) -> String {
    std64(&[b"Ed", &sha(k)[..8], k].concat())
}

fn minisign_sign(k: &Ed25519KeyPair, data: &[u8], comment: &str) -> String {
    let pk = k.public_key().as_ref();
    let sig = k.sign(data);
    let all = k.sign(&[sig.as_ref(), comment.as_bytes()].concat());
    let line = std64(&[b"Ed", &sha(pk)[..8], sig.as_ref()].concat());
    format!("untrusted comment: signature d'une version d'Infraligator\n{line}\ntrusted comment: {comment}\n{}\n", std64(all.as_ref()))
}

/// Ce qu'une signature dit d'un programme. Les autres fichiers sont couverts par
/// la liste signée.
fn comment_of(name: &str, version: &str) -> Option<String> {
    let arch = |a: &str| ["x86_64", "aarch64"].contains(&a);
    if let Some(a) = name.strip_prefix("infra-agent-").filter(|a| arch(a)) {
        return Some(format!("infra-agent {version} {a}"));
    }
    let a = name.strip_prefix("infra-dash-")?.strip_suffix(".tar.gz").filter(|a| arch(a))?;
    Some(format!("infra-dash {version} {a}"))
}

/// Complète `versions.json` : chaque fichier est relu, son empreinte comparée à
/// celle de la liste, puis tout est signé d'un coup.
fn sign_release(dir: &Path, k: &Ed25519KeyPair) -> Res<()> {
    let (mut l, v, names) = read_release(dir)?;
    for n in &names {
        if let Some(c) = comment_of(n, &v) {
            let s = minisign_sign(k, &std::fs::read(dir.join(n))?, &c);
            std::fs::write(dir.join(format!("{n}.minisig")), &s)?;
            l["files"][n]["minisig"] = s.into();
        }
    }
    let text = format!("{l:#}\n");
    std::fs::write(dir.join("versions.json"), &text)?;
    std::fs::write(dir.join("versions.json.minisig"), minisign_sign(k, text.as_bytes(), &format!("infraligator-versions {v}")))?;
    Ok(())
}

fn versions(l: &Value) -> Vec<String> {
    l["releases"].as_array().into_iter().flatten().filter_map(|r| Some(r["version"].as_str()?.to_owned())).collect()
}

fn read_release(dir: &Path) -> Res<(Value, String, Vec<String>)> {
    let l: Value = serde_json::from_slice(&std::fs::read(dir.join("versions.json")).map_err(|e| format!("versions.json : {e}"))?)?;
    let v = l["releases"][0]["version"].as_str().filter(|v| v.bytes().all(|c| c.is_ascii_digit() || c == b'.')).ok_or("version illisible")?.to_owned();
    if twice(versions(&l).iter().map(String::as_str)) {
        return Err("deux builds du même numéro dans la liste : l'ancien passerait pour vérifié. Rien n'est signé".into());
    }
    let mut names = Vec::new();
    for (n, f) in l["files"].as_object().ok_or("liste de fichiers absente")? {
        if n.contains(['/', '\\']) || n.starts_with('.') {
            return Err(format!("nom de fichier refusé : {}", safe(n)).into());
        }
        let d = std::fs::read(dir.join(n)).map_err(|e| format!("{} : {e}", safe(n)))?;
        if f["sha256"].as_str() != Some(&infra_proto::hex(&sha(&d))) || f["size"].as_u64() != Some(d.len() as u64) {
            return Err(format!("{} ne correspond pas à la liste : rien n'est signé", safe(n)).into());
        }
        names.push(n.clone());
    }
    Ok((l, v, names))
}

fn release(p: &Path, dir: &Path) -> Res<()> {
    let key = load(p)?;
    let (l, v, names) = read_release(dir)?;
    let test = l["channel"] == "test";
    if test && split(&v).is_none() {
        return Err("une version en test doit avoir un numéro de build, de 1 à 99".into());
    }
    let shown = name(&v, Some(if test { &[] } else { std::slice::from_ref(&v) }));
    eprintln!("\nTu vas signer la version {shown} d'Infraligator :\n");
    for n in &names {
        eprintln!("  {}  {}", l["files"][n]["sha256"].as_str().unwrap_or(""), safe(n));
    }
    eprintln!("\nCe qui a changé :");
    for x in l["releases"][0]["fr"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        eprintln!("  - {}", safe(x));
    }
    let before: Vec<String> = versions(&l).into_iter().skip(1).filter(|v| split(v).is_some()).map(|v| name(&v, Some(std::slice::from_ref(&v)))).collect();
    if !before.is_empty() {
        eprintln!("\nCette liste dit aussi que ces versions sont vérifiées : {}", before.join(", "));
    }
    let who = if test { "EN TEST : seuls les dashboards qui le demandent la verront." } else { "Tous les dashboards accepteront ces fichiers." };
    eprint!("\n{who} Écris « {shown} » pour confirmer : ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    if s.trim() != shown {
        return Err("annulé, rien n'a été signé".into());
    }
    let k = open(&key, &passphrase("Phrase de passe : ")?)?;
    sign_release(dir, &k)?;
    eprintln!("\nSigné. Tout le contenu de {} peut être publié.", dir.display());
    Ok(())
}

/// Relit une liste déjà signée, la change, et signe **la liste seule** : les
/// fichiers restent ceux que cette clé a signés, à l'octet près.
fn sign_again(dir: &Path, k: &Ed25519KeyPair, change: impl FnOnce(&mut Value) -> Res<()>) -> Res<()> {
    let (list, sig) = (dir.join("versions.json"), dir.join("versions.json.minisig"));
    let data = std::fs::read(&list).map_err(|e| format!("versions.json : {e}"))?;
    let mut l: Value = serde_json::from_slice(&data)?;
    let of = |l: &Value| format!("infraligator-versions {}", l["releases"][0]["version"].as_str().unwrap_or(""));
    // Ed25519 donne toujours la même signature : la refaire suffit à vérifier.
    if std::fs::read_to_string(&sig).ok().as_deref() != Some(&minisign_sign(k, &data, &of(&l))) {
        return Err("cette liste n'est pas signée par ta clé : rien n'est signé".into());
    }
    change(&mut l)?;
    let text = format!("{l:#}\n");
    std::fs::write(&list, &text)?;
    std::fs::write(&sig, minisign_sign(k, text.as_bytes(), &of(&l)))?;
    Ok(())
}

fn make_verified(l: &mut Value) -> Res<()> {
    let was = l.as_object_mut().and_then(|l| l.remove("channel"));
    if was == Some(json!("test")) { Ok(()) } else { Err("cette version n'est pas en test : rien à faire".into()) }
}

fn number(v: &str) -> Vec<u64> {
    v.split('.').filter_map(|x| x.parse().ok()).collect()
}

/// `v` comme il est montré : « beta-0.10.12 », ou « beta-0.10.12.build-02 ». Un build
/// remplacé n'est plus dans la liste : son nom complet suffit.
fn withdraw(l: &mut Value, v: &str) -> Res<()> {
    let all = versions(l);
    let is = |x: &&String| name(x, Some(std::slice::from_ref(*x))) == v || tag(x) == v;
    let v0 = all.iter().find(is).cloned();
    let gone = || from_tag(v).filter(|x| all.first().is_some_and(|a| number(x) < number(a)));
    let v = v0.or_else(gone).ok_or_else(|| format!("la version {} n'est pas dans cette liste", safe(v)))?;
    let l = l.as_object_mut().ok_or("liste illisible")?.entry("withdrawn").or_insert(json!([])).as_array_mut().ok_or("liste illisible")?;
    if !l.iter().any(|x| x == v.as_str()) {
        l.push(v.into());
    }
    Ok(())
}

fn again(p: &Path, dir: &Path, v: &str, what: &str, change: impl FnOnce(&mut Value) -> Res<()>) -> Res<()> {
    let key = load(p)?;
    eprint!("\nVersion {} : {what}\nÉcris « {} » pour confirmer : ", safe(v), safe(v));
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    if s.trim() != v {
        return Err("annulé, rien n'a été signé".into());
    }
    sign_again(dir, &open(&key, &passphrase("Phrase de passe : ")?)?, change)?;
    eprintln!("\nSigné. Publie versions.json et versions.json.minisig.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use infra_common::minisign::verify;
    use infra_common::release::List;
    use infra_proto::signers::Signers;
    use infra_proto::verify::verify_envelope;

    #[test]
    fn key_file() {
        let v = seal("pc", "phrase de passe", &[7; 32], 10).unwrap();
        let k = open(&v, "phrase de passe").unwrap();
        assert_eq!(b64(k.public_key().as_ref()), v["public_key"]);
        assert!(open(&v, "autre").is_err());
        let mut w = v.clone();
        w["id"] = "x".into();
        assert!(open(&w, "phrase de passe").is_err());
    }

    #[test]
    fn signature_accepted_by_agent() {
        let v = seal("pc", "p", &[9; 32], 1).unwrap();
        let k = open(&v, "p").unwrap();
        let old = Action::new("media", "system.reboot", "media", json!({}), "AAAAAAAAAAAAAAAAAAAAAA", 1000);
        let (a, l) = prepare(&old.canonical().unwrap(), 5000).unwrap();
        assert_eq!((a.iat, l), (5000, Level::Critique));
        let action = a.canonical().unwrap();
        let sig = DirectSig::Ed25519 { key_id: "pc".into(), signature: b64(k.sign(action.as_bytes()).as_ref()) };
        let s: Signers = serde_json::from_value(json!({"rp_id": "infra.example.com", "origin": "https://infra.example.com", "signers": [{"id": "pc", "type": "ed25519", "public_key": v["public_key"], "max_level": "critique"}]})).unwrap();
        let env = Envelope { action, proof: Proof::Direct(sig) };
        assert!(verify_envelope(&env, &s, "media", 5010).is_ok());
        assert!(verify_envelope(&env, &s, "other", 5010).is_err());
    }

    #[test]
    fn release_files() {
        let d = std::env::temp_dir().join(b64(&random::<12>().unwrap()));
        std::fs::create_dir(&d).unwrap();
        let k = Ed25519KeyPair::from_seed_unchecked(&[3; 32]).unwrap();
        let pk = minisign_public(k.public_key().as_ref());
        let f = |b: &[u8]| json!({"sha256": infra_proto::hex(&sha(b)), "size": b.len()});
        std::fs::write(d.join("infra-agent-x86_64"), b"agent").unwrap();
        std::fs::write(d.join("agent.sh"), b"script").unwrap();
        let l = json!({"v": 1, "releases": [{"version": "9.8.701", "date": "2026-01-01", "fr": ["Mieux"], "en": ["Better"]}], "files": {"infra-agent-x86_64": f(b"agent"), "agent.sh": f(b"script")}});
        std::fs::write(d.join("versions.json"), l.to_string()).unwrap();
        sign_release(&d, &k).unwrap();
        // Relu par le vrai lecteur, celui du dashboard et de l'agent.
        let read = |n: &str| std::fs::read_to_string(d.join(n)).unwrap();
        let (text, sig) = (read("versions.json"), read("versions.json.minisig"));
        let g = List::open(Some(&pk), text.as_bytes(), &sig).unwrap();
        assert_eq!(g.latest(), "9.8.701");
        assert!(List::open(Some(&pk), text.replace("Better", "Bitter").as_bytes(), &sig).is_err());
        assert!(List::open(Some(&pk), b"script", &g.files["infra-agent-x86_64"].minisig).is_err());
        assert_eq!(g.files["infra-agent-x86_64"].minisig, read("infra-agent-x86_64.minisig"));
        assert_eq!(verify(&pk, b"agent", &g.files["infra-agent-x86_64"].minisig).as_deref(), Some("infra-agent 9.8.701 x86_64"));
        // En test d'abord, puis pour tous : les fichiers et leurs signatures ne bougent pas.
        assert!(!g.testing() && sign_again(&d, &k, make_verified).is_err(), "déjà vérifiée");
        let mut t: Value = serde_json::from_str(&text).unwrap();
        t["channel"] = "test".into();
        std::fs::write(d.join("versions.json"), t.to_string()).unwrap();
        assert!(sign_again(&d, &k, make_verified).is_err(), "marque ajoutée sans signature");
        sign_release(&d, &k).unwrap();
        let list = || List::open(Some(&pk), read("versions.json").as_bytes(), &read("versions.json.minisig")).unwrap();
        let test = list();
        assert!(test.testing());
        assert!(sign_again(&d, &Ed25519KeyPair::from_seed_unchecked(&[4; 32]).unwrap(), make_verified).is_err(), "autre clé");
        sign_again(&d, &k, make_verified).unwrap();
        let all = list();
        assert!(!all.testing() && all.files["infra-agent-x86_64"].minisig == test.files["infra-agent-x86_64"].minisig);
        // Une faille trouvée ensuite : la version est retirée.
        assert!(sign_again(&d, &k, |l| withdraw(l, "1.1.1")).is_err() && list().withdrawn.is_empty());
        sign_again(&d, &k, |l| withdraw(l, "9.8.7")).unwrap();
        sign_again(&d, &k, |l| withdraw(l, "9.8.7")).unwrap();
        assert_eq!(list().withdrawn, ["9.8.701"]);
        // Un build remplacé, absent de la liste. Pas un build à venir.
        for bad in ["beta-9.8.7.build-02", "beta-9.9.0.build-01", "9.8.6"] {
            assert!(sign_again(&d, &k, |l| withdraw(l, bad)).is_err(), "{bad}");
        }
        sign_again(&d, &k, |l| withdraw(l, "beta-9.8.6.build-03")).unwrap();
        assert_eq!(list().withdrawn, ["9.8.701", "9.8.603"]);
        // Deux builds du même numéro : ni signés, ni lus.
        let mut two: Value = serde_json::from_str(&text).unwrap();
        two["releases"].as_array_mut().unwrap().insert(0, json!({"version": "9.8.702", "date": "2026-01-02"}));
        std::fs::write(d.join("versions.json"), two.to_string()).unwrap();
        assert!(sign_release(&d, &k).unwrap_err().to_string().contains("deux builds"));
        let s = minisign_sign(&k, two.to_string().as_bytes(), "infraligator-versions 9.8.702");
        assert_eq!(List::open(Some(&pk), two.to_string().as_bytes(), &s).unwrap_err(), "bad_release_list");
        std::fs::write(d.join("versions.json"), &text).unwrap();
        // Un fichier changé après coup : rien n'est signé.
        std::fs::write(d.join("agent.sh"), b"autre").unwrap();
        assert!(sign_release(&d, &k).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn nothing_hidden() {
        assert_eq!(safe("a\u{1b}[2Kb\u{202e}c"), "a\\u{1b}[2Kb\\u{202e}c");
        let a = Action::new("m", "template.deploy", "x", json!({"compose": "a: 1\n\u{1b}[8mprivileged: true"}), "AAAAAAAAAAAAAAAAAAAAAA", 1);
        let d = describe(&a, Level::Sensible);
        assert!(d.contains("│ a: 1") && d.contains("privileged") && !d.contains('\u{1b}'));
        assert!(prepare("{\"x\":1}", 1).is_err());
        assert!(prepare("%%%", 1).is_err());
    }
}
