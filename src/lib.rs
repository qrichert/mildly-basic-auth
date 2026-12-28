//! Transparent password-wall reverse proxy.
//!
//! [`build_app`] assembles the whole service: a reverse proxy to the
//! configured upstream, wrapped by the authentication gate. The binary
//! (`main.rs`) and the integration tests both build on this single seam.

// The only duplicate crate versions come from transitive dependencies we
// don't control (WebSocket libs pulled by the proxy, `windows-sys`), so
// `multiple_crate_versions` here is pure noise under the `clippy::cargo`
// gate.
#![allow(clippy::multiple_crate_versions)]

mod config;
mod gate;

pub use config::{Config, ConfigError};

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::header::{SEC_WEBSOCKET_KEY, UPGRADE};
use axum::middleware::from_fn_with_state;
use axum_reverse_proxy::{ProxyPolicy, ReverseProxy, XForwardedFor};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_rustls::builderstates::WantsSchemes;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rustls::crypto::{CryptoProvider, aws_lc_rs};

/// Build the application: the reverse proxy wrapped by the gate.
///
/// Mount at `/` so every path goes through the gate before reaching
/// the proxy. The proxy strips hop-by-hop headers in both directions
/// while preserving the WebSocket upgrade handshake.
///
/// # Panics
///
/// The regular proxy initializes TLS even for HTTP upstreams. If your
/// application enables both `aws-lc-rs` and `ring` in `rustls`, or
/// enables `custom-provider`, call [`CryptoProvider::install_default`]
/// before building the app. Otherwise `rustls` panics because it cannot
/// select a provider.
///
/// Also panics if the provider is incompatible with the default TLS
/// versions in `rustls`.
pub fn build_app(config: Config) -> Router {
    // Honor the application's provider. The AWS-LC fallback applies
    // only to WebSocket upgrades and leaves the process default alone.
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()));
    let tls = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(provider)
        .expect("the TLS provider must support the default protocol versions");
    build_app_with_upgrade_tls(config, tls)
}

fn build_app_with_upgrade_tls(config: Config, tls: HttpsConnectorBuilder<WantsSchemes>) -> Router {
    let policy = ProxyPolicy::new()
        // Keep the existing `Via` identity for loop detection.
        .with_via("proxy")
        // The gate already sanitized the forwarding headers. Don't
        // add client IPs even if the server provides `ConnectInfo`.
        .with_x_forwarded_for(XForwardedFor::Preserve);

    let upstream = config.upstream();
    let regular = ReverseProxy::new("/", upstream).with_policy(policy.clone());
    let proxy = if upstream.starts_with("https://") {
        // HTTP/2 drops `Connection` and `Upgrade`. Keep upgrades out of
        // the ordinary client's pool, where TLS can negotiate HTTP/2.
        let regular = Arc::new(regular);
        let upgrades = Arc::new(
            ReverseProxy::new_with_client("/", upstream, upgrade_client(tls)).with_policy(policy),
        );
        Router::new().fallback(move |request: Request| async move {
            // Leave handshake validation to the proxy.
            let headers = request.headers();
            let proxy = if headers.contains_key(UPGRADE) && headers.contains_key(SEC_WEBSOCKET_KEY)
            {
                upgrades
            } else {
                regular
            };
            proxy.proxy_request(request).await
        })
    } else {
        regular.into()
    };
    proxy.layer(from_fn_with_state(config, gate::gate))
}

fn upgrade_client(
    tls: HttpsConnectorBuilder<WantsSchemes>,
) -> Client<hyper_rustls::HttpsConnector<HttpConnector>, axum::body::Body> {
    // Let the TLS wrapper handle the scheme. Match the proxy's TCP
    // settings for low latency and long-lived WebSocket connections.
    let mut tcp = HttpConnector::new();
    tcp.enforce_http(false);
    tcp.set_nodelay(true);
    tcp.set_keepalive(Some(Duration::from_secs(60)));
    tcp.set_connect_timeout(Some(Duration::from_secs(10)));
    let connector = tls.https_only().enable_http1().wrap_connector(tcp);
    // A successful upgrade consumes its connection. Don't pool failed
    // handshakes either.
    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .build(connector)
}

#[cfg(test)]
mod tests {
    use rustls::{AlertDescription, ClientConfig, RootCertStore, ServerConfig};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    #[tokio::test]
    async fn websocket_upgrade_uses_http1_when_tls_upstream_prefers_http2() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = format!("https://{}", upstream.local_addr().unwrap());
        let (acceptor, tls) = loopback_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/chat", listener.local_addr().unwrap());
        let config = Config::from_values("hunter2", &target).unwrap();
        let app =
            build_app_with_upgrade_tls(config, HttpsConnectorBuilder::new().with_tls_config(tls));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        // Bound both sides so a lost handshake or stalled tunnel fails
        // the test instead of leaving a socket waiting forever.
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(serve_websocket(upstream, acceptor), open_websocket(&url));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn websocket_upgrade_rejects_an_untrusted_upstream_certificate() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = format!("https://{}", upstream.local_addr().unwrap());
        let (acceptor, _) = loopback_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/chat", listener.local_addr().unwrap());
        let app = build_app(Config::from_values("hunter2", &target).unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        // A 502 alone could also mean the proxy never reached TLS.
        let handshake = async {
            let (socket, _) = upstream.accept().await.unwrap();
            let error = acceptor.accept(socket).await.unwrap_err();
            assert!(matches!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::AlertReceived(AlertDescription::UnknownCA))
            ));
        };
        let ((), response) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(handshake, request_websocket_upgrade(&url))
        })
        .await
        .unwrap();
        assert_eq!(response.status(), 502);
    }

    /// Trust only the ephemeral loopback certificate in this test.
    fn loopback_tls() -> (TlsAcceptor, ClientConfig) {
        let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert = key.cert.der().clone();
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = Arc::new(aws_lc_rs::default_provider());
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                key.signing_key.serialize_der().try_into().unwrap(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        (TlsAcceptor::from(Arc::new(server)), client)
    }

    /// Use the handshake key and accept value from RFC 6455 §1.3.
    async fn serve_websocket(upstream: TcpListener, acceptor: TlsAcceptor) {
        let (socket, _) = upstream.accept().await.unwrap();
        let tls = acceptor.accept(socket).await.unwrap();
        assert_ne!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let mut stream = BufReader::new(tls);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut headers).await.unwrap(), 0);
        }
        assert!(headers.starts_with("GET /chat HTTP/1.1\r\n"));
        let headers = headers.to_ascii_lowercase();
        assert!(headers.contains("\r\nconnection: upgrade\r\n"));
        assert!(headers.contains("\r\nupgrade: websocket\r\n"));
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\n\
                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            )
            .await
            .unwrap();
        // A masked empty ping from the client requires an empty pong.
        let mut ping = [0; 6];
        stream.read_exact(&mut ping).await.unwrap();
        assert_eq!(ping, [0x89, 0x80, 1, 2, 3, 4]);
        stream.write_all(&[0x8a, 0]).await.unwrap();
        stream.shutdown().await.unwrap();
    }

    async fn open_websocket(url: &str) {
        let response = request_websocket_upgrade(url).await;
        assert_eq!(response.status(), 101);
        let mut stream = response.upgrade().await.unwrap();
        stream.write_all(&[0x89, 0x80, 1, 2, 3, 4]).await.unwrap();
        let mut pong = [0; 2];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(pong, [0x8a, 0]);
    }

    async fn request_websocket_upgrade(url: &str) -> reqwest::Response {
        reqwest::Client::new()
            .get(url)
            .header("cookie", format!("mba={}", blake3::hash(b"hunter2")))
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .unwrap()
    }
}
