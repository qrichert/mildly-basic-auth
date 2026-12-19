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

use axum::Router;
use axum::middleware::from_fn_with_state;
use axum_reverse_proxy::{ProxyPolicy, ReverseProxy, XForwardedFor};

/// Build the application: the reverse proxy wrapped by the gate.
///
/// Mount at `/` so every path goes through the gate before reaching
/// the proxy. The proxy strips hop-by-hop headers in both directions
/// while preserving the WebSocket upgrade handshake.
pub fn build_app(config: Config) -> Router {
    let policy = ProxyPolicy::new()
        // Keep the existing `Via` identity for loop detection.
        .with_via("proxy")
        // The gate already sanitized the forwarding headers. Don't
        // add client IPs even if the server provides `ConnectInfo`.
        .with_x_forwarded_for(XForwardedFor::Preserve);

    // `config.upstream()` is borrowed only for this statement; `config`
    // is then moved into the gate's state below.
    let proxy: Router = ReverseProxy::new("/", config.upstream())
        .with_policy(policy)
        .into();
    proxy.layer(from_fn_with_state(config, gate::gate))
}
