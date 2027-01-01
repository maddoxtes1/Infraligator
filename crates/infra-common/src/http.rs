// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! HTTP/1.1 minimal au-dessus de `hyper` : un type de corps, un serveur et un
//! client. Pas de redirections suivies, tailles et délais toujours bornés.
use crate::tls;
use hyper::body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::upgrade::Upgraded;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub enum Body {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl Body {
    pub fn empty() -> Self {
        Self::Full(None)
    }
}
impl<T: Into<Bytes>> From<T> for Body {
    fn from(b: T) -> Self {
        Self::Full(Some(b.into()))
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            Self::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => rx.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b)))),
        }
    }
    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(b) => SizeHint::with_exact(b.as_ref().map_or(0, |b| b.len() as u64)),
            Self::Stream(_) => SizeHint::default(),
        }
    }
}

/// Morceau suivant d'un corps reçu.
pub async fn next_chunk(body: &mut Incoming) -> Option<Result<Bytes, hyper::Error>> {
    loop {
        match std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await? {
            Ok(f) => {
                if let Ok(d) = f.into_data() {
                    return Some(Ok(d));
                }
            }
            Err(e) => return Some(Err(e)),
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum ReadError {
    TooLarge,
    Broken,
}

pub async fn read_body(mut body: Incoming, limit: usize) -> Result<Vec<u8>, ReadError> {
    if body.size_hint().lower() > limit as u64 {
        return Err(ReadError::TooLarge);
    }
    let mut out = Vec::new();
    while let Some(c) = next_chunk(&mut body).await {
        let c = c.map_err(|_| ReadError::Broken)?;
        if out.len() + c.len() > limit {
            return Err(ReadError::TooLarge);
        }
        out.extend_from_slice(&c);
    }
    Ok(out)
}

pub fn json_response(status: StatusCode, v: &serde_json::Value) -> Response<Body> {
    let mut r = Response::new(Body::from(v.to_string()));
    *r.status_mut() = status;
    r.headers_mut().insert(hyper::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r.headers_mut().insert(hyper::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Sert une connexion. `upgrades` seulement pour le terminal.
pub async fn serve<S, F, Fut>(io: S, handler: F, upgrades: bool) -> Result<(), hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let svc = hyper::service::service_fn(move |r| {
        let f = handler(r);
        async move { Ok::<_, Infallible>(f.await) }
    });
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(20)).max_buf_size(128 * 1024).max_headers(64);
    let c = b.serve_connection(TokioIo::new(io), svc);
    if upgrades { c.with_upgrades().await } else { c.await }
}

// --- client -----------------------------------------------------------------

#[derive(Clone)]
pub enum Trust {
    /// Autorités publiques du système (internet).
    Public,
    /// Empreinte SHA-256 confirmée par l'admin.
    Pinned(String),
    /// Agent : mTLS, avec le nom attendu dans son certificat.
    Mutual(Arc<ClientConfig>, String),
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Result<serde_json::Value, BoxError> {
        Ok(serde_json::from_slice(&self.body)?)
    }
    pub fn header(&self, n: &str) -> Option<&str> {
        self.headers.get(n)?.to_str().ok()
    }
    /// Erreur lisible si le statut n'est pas 2xx (sans recopier de secret).
    pub fn ok(self) -> Result<Self, BoxError> {
        if self.status.is_success() { Ok(self) } else { Err(format!("HTTP {}", self.status.as_u16()).into()) }
    }
}

pub struct Call<'a> {
    pub method: Method,
    pub url: &'a str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Body,
    pub limit: usize,
    pub timeout: Duration,
}

impl<'a> Call<'a> {
    pub fn get(url: &'a str) -> Self {
        Self { method: Method::GET, url, headers: vec![], body: Body::empty(), limit: 8 << 20, timeout: Duration::from_secs(15) }
    }
    pub fn post(url: &'a str, body: impl Into<Body>) -> Self {
        Self { method: Method::POST, body: body.into(), ..Self::get(url) }
    }
    pub fn header(mut self, k: &'static str, v: impl Into<String>) -> Self {
        self.headers.push((k, v.into()));
        self
    }
    pub fn timeout(mut self, s: u64) -> Self {
        self.timeout = Duration::from_secs(s);
        self
    }
    pub async fn send(self, trust: &Trust) -> Result<Reply, BoxError> {
        let t = self.timeout;
        tokio::time::timeout(t, call(self, trust)).await.map_err(|_| "délai dépassé")?
    }
}

/// Découpe une URL : (https, hôte, port, chemin).
pub fn split_url(url: &str) -> Result<(bool, String, u16, String), BoxError> {
    let u: Uri = url.parse()?;
    let https = match u.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("URL http(s) attendue".into()),
    };
    if u.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("identifiants interdits dans l'URL".into());
    }
    let host = u.host().ok_or("hôte manquant")?.trim_matches(['[', ']']).to_owned();
    Ok((https, host, u.port_u16().unwrap_or(if https { 443 } else { 80 }), u.path_and_query().map_or("/".into(), |p| p.as_str().into())))
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub async fn tls_connect(tcp: impl Io + 'static, cfg: Arc<ClientConfig>, name: &str) -> Result<tokio_rustls::client::TlsStream<Box<dyn Io>>, BoxError> {
    let name = ServerName::try_from(name.to_owned())?;
    Ok(tokio_rustls::TlsConnector::from(cfg).connect(name, Box::new(tcp) as Box<dyn Io>).await?)
}

async fn tcp(host: &str, port: u16, via_proxy: bool) -> Result<TcpStream, BoxError> {
    let proxy = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")).ok().filter(|p| via_proxy && !p.is_empty());
    let Some(proxy) = proxy else {
        // Une machine éteinte ne répond rien : ne pas faire attendre toute la durée d'une action.
        let s = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect((host, port))).await.map_err(|_| "délai dépassé")??;
        s.set_nodelay(true)?;
        return Ok(s);
    };
    let (_, ph, pp, _) = split_url(&proxy)?;
    let mut s = TcpStream::connect((ph.as_str(), pp)).await?;
    s.write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes()).await?;
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 8192 {
            return Err("réponse du proxy trop longue".into());
        }
        buf.push(s.read_u8().await?);
    }
    if buf.get(9..12) != Some(b"200") {
        return Err("connexion refusée par le proxy".into());
    }
    Ok(s)
}

/// Adresse d'Internet : ni la maison, ni la machine elle-même, ni un usage réservé.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && o[1] & 0xc0 == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && o[1] & 0xfe == 18))
        }
        // Seulement 2000::/3, sans les plages qui cachent une adresse IPv4.
        IpAddr::V6(a) => {
            let s = a.segments();
            s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0x0db8)) && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

/// Lit une adresse donnée par l'utilisateur, sans jamais toucher au réseau de la
/// maison : https sur le port 443, certificat public valable, adresse vérifiée
/// **puis** utilisée telle quelle (le nom n'est pas redemandé au DNS).
pub async fn get_public(url: &str, limit: usize) -> Result<Reply, BoxError> {
    let mut url = url.to_owned();
    for _ in 0..4 {
        let (https, host, port, path) = split_url(&url).map_err(|_| "bad_url")?;
        let low = host.to_ascii_lowercase();
        let local = [".local", ".internal", ".lan", ".home", ".arpa", ".localhost"].iter().any(|e| low.trim_end_matches('.').ends_with(e));
        if !https || port != 443 || !host.contains('.') || host.parse::<IpAddr>().is_ok() || local {
            return Err("not_public".into());
        }
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port)).await.map(Iterator::collect).unwrap_or_default();
        if found.iter().any(|a| !is_public(a.ip())) {
            return Err("not_public".into());
        }
        let proxied = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")).is_ok_and(|p| !p.is_empty());
        let s = if proxied { tcp(&host, port, true).await? } else { TcpStream::connect(found.first().ok_or("not_found_host")?).await? };
        let tls = tls_connect(s, tls::public_client()?, &host).await?;
        let r = exchange(tls, &host, &path, Method::GET, vec![], Body::empty(), limit).await?;
        if !r.status.is_redirection() {
            return r.ok();
        }
        let to = r.header("location").unwrap_or("").to_owned();
        url = if to.starts_with('/') && !to.starts_with("//") { format!("https://{host}{to}") } else { to };
    }
    Err("bad_url".into())
}

/// Une connexion prête : son autorité et le chemin demandé.
async fn dial(url: &str, trust: &Trust) -> Result<(Box<dyn Io>, String, String), BoxError> {
    let (https, host, port, path) = split_url(url)?;
    let io: Box<dyn Io> = match (https, trust) {
        (false, Trust::Mutual(..)) => return Err("mTLS obligatoire".into()),
        (false, _) => Box::new(tcp(&host, port, false).await?),
        (true, Trust::Public) => Box::new(tls_connect(tcp(&host, port, true).await?, tls::public_client()?, &host).await?),
        (true, Trust::Pinned(fp)) => Box::new(tls_connect(tcp(&host, port, false).await?, tls::pinned_client(fp)?, &host).await?),
        (true, Trust::Mutual(cfg, name)) => Box::new(tls_connect(tcp(&host, port, false).await?, cfg.clone(), name).await?),
    };
    let h = if host.contains(':') { format!("[{host}]") } else { host };
    let authority = if port == if https { 443 } else { 80 } { h } else { format!("{h}:{port}") };
    Ok((io, authority, path))
}

async fn call(c: Call<'_>, trust: &Trust) -> Result<Reply, BoxError> {
    let (io, authority, path) = dial(c.url, trust).await?;
    exchange(io, &authority, &path, c.method, c.headers, c.body, c.limit).await
}

/// Une connexion HTTP devenue un simple tuyau, pour un terminal.
pub fn io(u: Upgraded) -> TokioIo<Upgraded> {
    TokioIo::new(u)
}

/// Comme [`exchange`], mais garde la connexion ouverte après un « 101 ».
pub async fn dial_upgrade(
    io: impl Io + 'static,
    authority: &str,
    path: &str,
    method: Method,
    headers: Vec<(&'static str, String)>,
    body: String,
) -> Result<Upgraded, BoxError> {
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(conn.with_upgrades());
    let mut req = Request::builder().method(method).uri(path).header("host", authority).header("connection", "Upgrade");
    if !body.is_empty() {
        req = req.header("content-type", "application/json");
    }
    for (k, v) in headers {
        req = req.header(HeaderName::from_static(k), HeaderValue::from_str(&v)?);
    }
    let res = tx.send_request(req.body(if body.is_empty() { Body::empty() } else { Body::from(body) })?).await?;
    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Ok(hyper::upgrade::on(res).await?);
    }
    let v: serde_json::Value = read_body(res.into_body(), 64 * 1024).await.ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    Err(v["error"].as_str().or(v["message"].as_str()).unwrap_or("connexion refusée").to_owned().into())
}

/// Ouvre un tuyau vers un agent, en mTLS.
pub async fn open_pipe(url: &str, trust: &Trust, headers: Vec<(&'static str, String)>) -> Result<Upgraded, BoxError> {
    open(url, trust, "infra-shell", headers).await
}

/// Ouvre un WebSocket vers un service, avec la même confiance que ses autres appels.
pub async fn open_socket(url: &str, trust: &Trust) -> Result<Upgraded, BoxError> {
    // Cette clé ne protège rien : elle évite qu'un vieux proxy rejoue une réponse.
    let key = format!("{}==", infra_proto::b64(&crate::util::random::<16>()));
    open(url, trust, "websocket", vec![("sec-websocket-version", "13".into()), ("sec-websocket-key", key.replace('-', "+").replace('_', "/"))]).await
}

async fn open(url: &str, trust: &Trust, what: &str, mut headers: Vec<(&'static str, String)>) -> Result<Upgraded, BoxError> {
    // Sans ce nom, le serveur d'en face ne donne jamais la connexion.
    headers.push(("upgrade", what.into()));
    let go = async {
        let (io, authority, path) = dial(url, trust).await?;
        dial_upgrade(io, &authority, &path, Method::GET, headers, String::new()).await
    };
    tokio::time::timeout(Duration::from_secs(40), go).await.map_err(|_| "délai dépassé")?
}

/// Une requête, une réponse, puis fermeture. Sert aussi au socket Docker.
pub async fn exchange(
    io: impl Io + 'static,
    authority: &str,
    path: &str,
    method: Method,
    headers: Vec<(&'static str, String)>,
    body: Body,
    limit: usize,
) -> Result<Reply, BoxError> {
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    let conn = tokio::spawn(conn);
    let mut req = Request::builder().method(method).uri(path).header("host", authority).header("user-agent", "infraligator");
    for (k, v) in headers {
        req = req.header(HeaderName::from_static(k), HeaderValue::from_str(&v)?);
    }
    let r = async {
        let res = tx.send_request(req.body(body)?).await?;
        let (parts, b) = res.into_parts();
        let body = read_body(b, limit).await.map_err(|e| if e == ReadError::TooLarge { "réponse trop grande" } else { "réponse interrompue" })?;
        Ok(Reply { status: parts.status, headers: parts.headers, body })
    }
    .await;
    conn.abort();
    r
}

/// Lit l'empreinte du certificat d'un service, sans rien lui envoyer.
pub async fn probe_fingerprint(url: &str) -> Result<String, BoxError> {
    let (https, host, port, _) = split_url(url)?;
    if !https {
        return Err("URL https attendue".into());
    }
    let read = || async {
        let (cfg, cap) = tls::capture_client()?;
        let _s = tls_connect(tcp(&host, port, false).await?, cfg, &host).await?;
        cap.fingerprint().ok_or_else(|| BoxError::from("aucun certificat reçu"))
    };
    // Un service qui redémarre peut laisser une connexion sans réponse : un second essai.
    if let Ok(r) = tokio::time::timeout(Duration::from_secs(5), read()).await {
        return r;
    }
    tokio::time::timeout(Duration::from_secs(8), read()).await.map_err(|_| "délai dépassé")?
}

pub fn query<'a>(q: Option<&'a str>, key: &str) -> Option<&'a str> {
    q?.split('&').find_map(|p| p.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        let ok = |s: &str| is_public(s.parse().unwrap());
        for a in ["1.1.1.1", "140.82.121.4", "100.128.0.1", "2606:4700::1111", "2001:4860:4860::8888"] {
            assert!(ok(a), "{a}");
        }
        for a in [
            "10.0.0.1",
            "172.16.3.4",
            "172.31.0.9",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.2.1",
            "192.0.0.8",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001:0:a::1",
            "2001:db8::1",
            "ff02::1",
        ] {
            assert!(!ok(a), "{a}");
        }
    }

    #[tokio::test]
    async fn never_reaches_home() {
        for u in [
            "http://example.com/a.png",
            "https://127.0.0.1/a",
            "https://[::1]/a",
            "https://localhost/a",
            "https://nas.local/a",
            "https://nas.lan./a",
            "https://routeur/a",
            "https://example.com:8006/a",
            "https://a@example.com/",
            "https://2130706433/a",
            "file:///etc/passwd",
            "",
        ] {
            let e = get_public(u, 10).await.map(|_| ()).unwrap_err().to_string();
            assert!(matches!(e.as_str(), "not_public" | "bad_url"), "{u} : {e}");
        }
    }
}
