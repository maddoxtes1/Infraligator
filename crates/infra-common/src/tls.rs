// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Configurations TLS. mTLS toujours en TLS 1.3 ; TLS 1.2 seulement vers des
//! services externes qui n'ont pas mieux.
use crate::x509;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig, SignatureScheme, version::TLS13};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

// `ring` est le choix du projet (une seule bibliothèque crypto) ; la remarque
// de dépréciation ne vise que l'absence d'échange de clés post-quantique.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

fn key_der(pkcs8: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(pkcs8.to_vec().into())
}

fn roots(ca: &[u8]) -> Result<Arc<RootCertStore>, Error> {
    let mut r = RootCertStore::empty();
    r.add(CertificateDer::from(ca.to_vec()))?;
    Ok(Arc::new(r))
}

/// Certificat serveur remplaçable à chaud (renouvellement sans redémarrage).
#[derive(Debug)]
pub struct ReloadableCert(RwLock<Arc<CertifiedKey>>);

impl ReloadableCert {
    pub fn new(cert: &[u8], pkcs8: &[u8]) -> Result<Arc<Self>, Error> {
        Ok(Arc::new(Self(RwLock::new(Self::load(cert, pkcs8)?))))
    }
    fn load(cert: &[u8], pkcs8: &[u8]) -> Result<Arc<CertifiedKey>, Error> {
        Ok(Arc::new(CertifiedKey::from_der(vec![CertificateDer::from(cert.to_vec())], key_der(pkcs8), &provider())?))
    }
    pub fn replace(&self, cert: &[u8], pkcs8: &[u8]) -> Result<(), Error> {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Self::load(cert, pkcs8)?;
        Ok(())
    }
}

impl rustls::server::ResolvesServerCert for ReloadableCert {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().unwrap_or_else(|e| e.into_inner()).clone())
    }
}

/// Serveur de l'agent : TLS 1.3, certificat client signé par `ca` obligatoire.
pub fn mtls_server(cert: Arc<ReloadableCert>, ca: &[u8]) -> Result<Arc<ServerConfig>, Error> {
    let v = WebPkiClientVerifier::builder_with_provider(roots(ca)?, provider()).build().map_err(|e| Error::General(e.to_string()))?;
    server(cert, v)
}

/// Serveur d'enrôlement : seule l'**empreinte** de la CA est connue. Vide :
/// rien n'est connu, et c'est le jeton qui prouve ensuite qui parle.
pub fn enroll_server(cert: Arc<ReloadableCert>, ca_fingerprint: &str) -> Result<Arc<ServerConfig>, Error> {
    server(cert, Arc::new(CaByFingerprint(ca_fingerprint.to_owned())))
}

fn server(cert: Arc<ReloadableCert>, v: Arc<dyn ClientCertVerifier>) -> Result<Arc<ServerConfig>, Error> {
    let mut c = ServerConfig::builder_with_provider(provider()).with_protocol_versions(&[&TLS13])?.with_client_cert_verifier(v).with_cert_resolver(cert);
    // Pas de reprise de session : chaque connexion refait la vérification mTLS.
    c.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    c.send_tls13_tickets = 0;
    Ok(Arc::new(c))
}

/// Vérifie qu'un certificat serveur vient bien de `ca`, pour `name`.
pub fn check_server_cert(ca: &[u8], cert: &[u8], name: &str) -> Result<(), Error> {
    let v = WebPkiServerVerifier::builder_with_provider(roots(ca)?, provider()).build().map_err(|e| Error::General(e.to_string()))?;
    let name = ServerName::try_from(name.to_owned()).map_err(|_| Error::General("nom invalide".into()))?;
    v.verify_server_cert(&CertificateDer::from(cert.to_vec()), &[], &name, &[], UnixTime::now()).map(|_| ())
}

/// TLS simple pour le dashboard (option, quand il n'est pas derrière un proxy).
pub fn plain_server(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let certs = CertificateDer::pem_slice_iter(cert_pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem)?;
    Ok(Arc::new(ServerConfig::builder_with_provider(provider()).with_protocol_versions(&[&TLS13])?.with_no_client_auth().with_single_cert(certs, key)?))
}

/// Même chose avec un certificat fait par le dashboard lui-même.
pub fn own_server(cert: &[u8], pkcs8: &[u8]) -> Result<Arc<ServerConfig>, Error> {
    let certs = vec![CertificateDer::from(cert.to_vec())];
    Ok(Arc::new(
        ServerConfig::builder_with_provider(provider()).with_protocol_versions(&[&TLS13])?.with_no_client_auth().with_single_cert(certs, key_der(pkcs8))?,
    ))
}

/// Client du dashboard vers un agent : CA privée des deux côtés. La CA est
/// jointe à la chaîne pour que l'enrôlement puisse la reconnaître.
pub fn mtls_client(ca: &[u8], cert: &[u8], pkcs8: &[u8]) -> Result<Arc<ClientConfig>, Error> {
    let v = WebPkiServerVerifier::builder_with_provider(roots(ca)?, provider()).build().map_err(|e| Error::General(e.to_string()))?;
    client_auth(v, ca, cert, pkcs8)
}

/// Client d'enrôlement : l'agent n'a encore qu'un certificat provisoire. Il est
/// accepté puis **capturé** ; l'authenticité vient ensuite du jeton (HMAC).
pub fn enroll_client(ca: &[u8], cert: &[u8], pkcs8: &[u8]) -> Result<Arc<ClientConfig>, Error> {
    client_auth(Arc::new(Capture::default()), ca, cert, pkcs8)
}

fn client_auth(v: Arc<dyn ServerCertVerifier>, ca: &[u8], cert: &[u8], pkcs8: &[u8]) -> Result<Arc<ClientConfig>, Error> {
    let chain = vec![CertificateDer::from(cert.to_vec()), CertificateDer::from(ca.to_vec())];
    let mut c = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(v)
        .with_client_auth_cert(chain, key_der(pkcs8))?;
    c.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(c))
}

/// Client vers un service dont l'empreinte SHA-256 a été confirmée par l'admin.
pub fn pinned_client(fingerprint: &str) -> Result<Arc<ClientConfig>, Error> {
    simple_client(Arc::new(Pinned(fingerprint.to_ascii_lowercase())))
}

/// Client qui ne sert qu'à **lire** une empreinte : ne rien envoyer dessus.
pub fn capture_client() -> Result<(Arc<ClientConfig>, Arc<Capture>), Error> {
    let c = Arc::new(Capture::default());
    Ok((simple_client(c.clone())?, c))
}

fn simple_client(v: Arc<dyn ServerCertVerifier>) -> Result<Arc<ClientConfig>, Error> {
    Ok(Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(v)
            .with_no_client_auth(),
    ))
}

/// Client vers l'internet public, avec les autorités du système.
pub fn public_client() -> Result<Arc<ClientConfig>, Error> {
    static C: OnceLock<Result<Arc<ClientConfig>, Error>> = OnceLock::new();
    C.get_or_init(|| {
        let from_env = std::env::var("SSL_CERT_FILE").ok();
        let paths = from_env.as_deref().into_iter().chain(["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt"]);
        let mut store = RootCertStore::empty();
        for p in paths {
            if let Ok(pem) = std::fs::read(p) {
                store.add_parsable_certificates(CertificateDer::pem_slice_iter(&pem).flatten());
                break;
            }
        }
        if store.is_empty() {
            return Err(Error::General("aucune autorité de certification trouvée sur le système".into()));
        }
        Ok(Arc::new(ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?.with_root_certificates(store).with_no_client_auth()))
    })
    .clone()
}

macro_rules! real_signatures {
    () => {
        // La possession de la clé privée est toujours prouvée.
        fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            verify_tls12_signature(m, c, d, &provider().signature_verification_algorithms)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature(m, c, d, &provider().signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            provider().signature_verification_algorithms.supported_schemes()
        }
    };
}

#[derive(Debug)]
struct Pinned(String);

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if x509::fingerprint(end) == self.0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
        }
    }
    real_signatures!();
}

#[derive(Debug, Default)]
pub struct Capture(Mutex<Option<String>>);

impl Capture {
    pub fn fingerprint(&self) -> Option<String> {
        self.0.lock().ok()?.clone()
    }
}

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Ok(mut g) = self.0.lock() {
            *g = Some(x509::fingerprint(end));
        }
        Ok(ServerCertVerified::assertion())
    }
    real_signatures!();
}

#[derive(Debug)]
struct CaByFingerprint(String);

impl ClientCertVerifier for CaByFingerprint {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(&self, end: &CertificateDer<'_>, inter: &[CertificateDer<'_>], now: UnixTime) -> Result<ClientCertVerified, Error> {
        let ca =
            inter.iter().find(|c| self.0.is_empty() || x509::fingerprint(c) == self.0).ok_or(Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let v = WebPkiClientVerifier::builder_with_provider(roots(ca)?, provider()).build().map_err(|e| Error::General(e.to_string()))?;
        v.verify_client_cert(end, &[], now)
    }
    real_signatures!();
}
