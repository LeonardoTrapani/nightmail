//! Check every serving path in this slot. No client headers travel to Node, and no dependency response travels back.

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, Version, header::CACHE_CONTROL};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::time::{Instant, timeout_at};

use crate::proxy::{self, Proxy};
use crate::routes::Owned;

pub(crate) const DEADLINE: Duration = Duration::from_secs(2);
const HEALTH_BYTES: usize = 4096;

pub async fn probe(proxy: &Proxy, owned: Option<&Owned>, peer: SocketAddr) -> Response {
    // A pass-through server has no Rust pool and cannot certify the two-hop origin.
    let ready = if let Some(owned) = owned {
        let end = Instant::now() + DEADLINE;
        if !proxy.has_upstream() {
            owned.db.ready(end).await
        } else {
            let (database, node) = tokio::join!(
                owned.db.ready(end),
                timeout_at(end, health(proxy, peer, owned.settings.multi_tenant)),
            );
            database && matches!(node, Ok(true)) && Instant::now() < end
        }
    } else {
        false
    };
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, [(CACHE_CONTROL, "no-store")], ()).into_response()
}

#[derive(Deserialize)]
struct Health<'a> {
    status: &'a str,
    service: &'a str,
    database: &'a str,
    #[serde(rename = "multiTenant")]
    multi_tenant: bool,
}

async fn health(proxy: &Proxy, peer: SocketAddr, expected_multi_tenant: bool) -> bool {
    // As for a hostless HTTP/1.0 client, forward sends HTTP/1.1 with Host taken from the configured upstream.
    let Ok(request) = Request::get("/health/ready")
        .version(Version::HTTP_10)
        .body(Body::empty())
    else {
        return false;
    };
    let response = proxy::forward(proxy, peer, request).await;
    if response.status() != StatusCode::OK {
        return false;
    }
    let Ok(body) = to_bytes(response.into_body(), HEALTH_BYTES).await else {
        return false;
    };
    matches!(
        serde_json::from_slice::<Health<'_>>(&body),
        Ok(Health {
            status: "ok",
            service: "nightmail",
            database: "ok",
            multi_tenant,
        }) if multi_tenant == expected_multi_tenant
    )
}
