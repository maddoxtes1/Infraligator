// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! mTLS de bout en bout avec notre CA : ce qui doit passer et ce qui doit échouer.
use infra_common::http::{Body, Call, Trust, probe_fingerprint, serve};
use infra_common::tls::{self, ReloadableCert};
use infra_common::util::now;
use infra_common::x509::{self, Key, Usage};
use infra_common::{hyper, tokio_rustls};
use std::sync::Arc;

struct Ca {
    key: Key,
    der: Vec<u8>,
}

fn ca() -> Ca {
    let key = Key::generate();
    let der = x509::issue(("Test CA", &key), "Test CA", key.public(), Usage::Ca, &[], &[], now() - 60, now() + 3600).unwrap();
    Ca { key, der }
}

impl Ca {
    fn leaf(&self, usage: Usage, dns: &str, after: i64) -> (Vec<u8>, Vec<u8>) {
        let k = Key::generate();
        let c = x509::issue(("Test CA", &self.key), dns, k.public(), usage, &[dns.into()], &["127.0.0.1".parse().unwrap()], now() - 7200, after).unwrap();
        assert_eq!(x509::info(&c).unwrap().not_after, after);
        assert_eq!(x509::info(&c).unwrap().public, k.public());
        (c, k.pkcs8)
    }
    fn client(&self, leaf: &(Vec<u8>, Vec<u8>)) -> Arc<infra_common::rustls::ClientConfig> {
        tls::mtls_client(&self.der, &leaf.0, &leaf.1).unwrap()
    }
}

async fn spawn(cfg: Arc<infra_common::rustls::ServerConfig>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/x", l.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let a = tokio_rustls::TlsAcceptor::from(cfg.clone());
            tokio::spawn(async move {
                if let Ok(t) = a.accept(s).await {
                    let _ = serve(t, |_| async { hyper::Response::new(Body::from("ok")) }, false).await;
                }
            });
        }
    });
    url
}

#[tokio::test]
async fn mutual_auth() {
    let (good, evil) = (ca(), ca());
    let srv = good.leaf(Usage::Server, "medias.agent.infra", now() + 3600);
    let cert = ReloadableCert::new(&srv.0, &srv.1).unwrap();
    let url = spawn(tls::mtls_server(cert.clone(), &good.der).unwrap()).await;
    let ok = good.leaf(Usage::Client, "dashboard", now() + 3600);
    let go = |cfg, name: &str| {
        let (url, name) = (url.clone(), name.to_owned());
        async move { Call::get(&url).send(&Trust::Mutual(cfg, name)).await.map(|r| r.body) }
    };
    assert_eq!(go(good.client(&ok), "medias.agent.infra").await.unwrap(), b"ok");
    assert_eq!(go(good.client(&ok), "127.0.0.1").await.unwrap(), b"ok");
    // Mauvais nom d'agent.
    assert!(go(good.client(&ok), "autre.agent.infra").await.is_err());
    // Sans certificat client.
    let fp = x509::fingerprint(&srv.0);
    assert!(Call::get(&url).send(&Trust::Pinned(fp)).await.is_err());
    // Certificat d'une autre CA, avec la bonne CA jointe.
    let bad = evil.leaf(Usage::Client, "dashboard", now() + 3600);
    assert!(go(tls::mtls_client(&good.der, &bad.0, &bad.1).unwrap(), "medias.agent.infra").await.is_err());
    // Certificat expiré, et certificat **serveur** d'un agent utilisé comme client.
    assert!(go(good.client(&good.leaf(Usage::Client, "dashboard", now() - 3600)), "medias.agent.infra").await.is_err());
    assert!(go(good.client(&srv), "medias.agent.infra").await.is_err());
    // Le client refuse un serveur d'une autre CA.
    assert!(go(evil.client(&ok), "medias.agent.infra").await.is_err());
    // Remplacement à chaud.
    let new = good.leaf(Usage::Server, "nouveau.agent.infra", now() + 3600);
    cert.replace(&new.0, &new.1).unwrap();
    assert!(go(good.client(&ok), "nouveau.agent.infra").await.is_ok());
}

#[tokio::test]
async fn enrollment_and_pinning() {
    let (good, evil) = (ca(), ca());
    let k = Key::generate();
    let own = x509::issue(("agent", &k), "agent", k.public(), Usage::Server, &[], &[], now() - 60, now() + 600).unwrap();
    let url = spawn(tls::enroll_server(ReloadableCert::new(&own, &k.pkcs8).unwrap(), &x509::fingerprint(&good.der)).unwrap()).await;
    let c = good.leaf(Usage::Client, "dashboard", now() + 600);
    let t = |cfg| Trust::Mutual(cfg, "127.0.0.1".into());
    assert!(Call::get(&url).send(&t(tls::enroll_client(&good.der, &c.0, &c.1).unwrap())).await.is_ok());
    let e = evil.leaf(Usage::Client, "dashboard", now() + 600);
    assert!(Call::get(&url).send(&t(tls::enroll_client(&evil.der, &e.0, &e.1).unwrap())).await.is_err());
    // La bonne CA jointe à un certificat qu'elle n'a pas signé.
    assert!(Call::get(&url).send(&t(tls::enroll_client(&good.der, &e.0, &e.1).unwrap())).await.is_err());

    // Empreinte épinglée d'un service ordinaire.
    let dir = std::env::temp_dir().join(infra_common::util::nonce());
    std::fs::create_dir(&dir).unwrap();
    let pem = |label: &str, der: &[u8]| {
        use std::fmt::Write;
        let b: String = infra_proto::b64(der).replace('-', "+").replace('_', "/");
        let b = format!("{b}{}", "=".repeat((4 - b.len() % 4) % 4));
        let mut s = String::new();
        writeln!(s, "-----BEGIN {label}-----").unwrap();
        for l in b.as_bytes().chunks(64) {
            writeln!(s, "{}", std::str::from_utf8(l).unwrap()).unwrap();
        }
        writeln!(s, "-----END {label}-----").unwrap();
        s
    };
    std::fs::write(dir.join("c.pem"), pem("CERTIFICATE", &own)).unwrap();
    let url = spawn(tls::plain_server(pem("CERTIFICATE", &own).as_bytes(), pem("PRIVATE KEY", &k.pkcs8).as_bytes()).unwrap()).await;
    let fp = probe_fingerprint(&url).await.unwrap();
    assert_eq!(fp, x509::fingerprint(&own));
    assert!(Call::get(&url).send(&Trust::Pinned(fp)).await.is_ok());
    assert!(Call::get(&url).send(&Trust::Pinned("00".repeat(32))).await.is_err());
    assert!(Call::get(&url).send(&Trust::Public).await.is_err());
    // Lecture croisée par openssl : notre DER est du vrai X.509.
    let o = std::process::Command::new("openssl").args(["x509", "-noout", "-text", "-in"]).arg(dir.join("c.pem")).output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success() && text.contains("TLS Web Server Authentication") && text.contains("Digital Signature"), "{text}");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Une première connexion restée sans réponse ne fait pas échouer la lecture.
#[tokio::test]
async fn empreinte_second_essai() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", l.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let muet = l.accept().await.unwrap();
        let second = l.accept().await.is_ok();
        drop(muet);
        second
    });
    // Le serveur coupe la seconde connexion : l'erreur n'est donc plus un délai.
    let e = probe_fingerprint(&url).await.unwrap_err().to_string();
    assert!(srv.await.unwrap() && e != "délai dépassé", "{e}");
}
