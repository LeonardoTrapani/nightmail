//! Nightmail's Rust API server. It answers the requests its route table owns; every other one passes through to the
//! TypeScript API (api/src/server.ts).

mod admit;
mod auth;
mod cdp;
mod clock;
mod config;
mod db;
mod dispatch;
mod emails;
mod guard;
mod health;
mod html;
mod html_screen;
mod log;
mod origin;
mod outbound;
mod proxy;
mod readiness;
mod reads;
mod respond;
mod routes;
mod send;
mod sends;
mod server;
mod writes;

use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout_at};

// The listener, requests that outlive their clients and the pool share this budget.
const DRAIN: Duration = Duration::from_secs(10);
const RUNTIME_STOP: Duration = Duration::from_millis(250);

fn main() -> ExitCode {
    log::init(env::var("DEPLOY_SHA").ok().as_deref());
    // Once for the process: the database's TLS (db.rs) runs on it.
    tokio_rustls::rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let ended = match env::args_os().nth(1) {
        None => serve(),
        Some(command) if command == "--check-statements" => check_statements(),
        Some(command) if command == "--parity-ledger" => parity_ledger(),
        Some(_) => Err("ARGUMENT_INVALID".into()),
    };
    match ended {
        Ok(()) => ExitCode::SUCCESS,
        Err(Stopped { code, field }) => {
            tracing::error!(code, field);
            ExitCode::FAILURE
        }
    }
}

/// Why the process ended, and the variable behind it.
struct Stopped {
    code: &'static str,
    field: Option<&'static str>,
}

impl From<&'static str> for Stopped {
    fn from(code: &'static str) -> Self {
        Self { code, field: None }
    }
}

impl From<config::Invalid> for Stopped {
    fn from(invalid: config::Invalid) -> Self {
        Self {
            code: "CONFIG_INVALID",
            field: Some(invalid.0),
        }
    }
}

fn serve() -> Result<(), Stopped> {
    let config = config::Config::load(|name| env::var_os(name))?;
    let limits = server::Limits::new(config::max_connections(|name| env::var_os(name))?);
    block_on(run(config, limits))
}

fn block_on(work: impl Future<Output = Result<(), Stopped>>) -> Result<(), Stopped> {
    let runtime = tokio::runtime::Runtime::new().map_err(|_| "STARTUP_FAILED")?;
    let ended = runtime.block_on(work);
    // Let aborted tasks release their sockets. A blocking DNS lookup must not hold the process open.
    runtime.shutdown_timeout(RUNTIME_STOP);
    ended
}

/// Has Postgres check every statement against the schema DATABASE_URL holds.
fn check_statements() -> Result<(), Stopped> {
    let connection = config::Connection::load(|name| env::var_os(name))?
        .ok_or(config::Invalid("DATABASE_URL"))?;
    block_on(async {
        let database = db::Database::new(&connection).ok_or("STARTUP_FAILED")?;
        database.check().await.map_err(|failed| {
            println!("{failed}");
            "STATEMENT_REFUSED".into()
        })
    })
}

/// Prints gateway/api/PARITY.md.
fn parity_ledger() -> Result<(), Stopped> {
    let text = std::fs::read_to_string(routes::OPENAPI).map_err(|_| "OPENAPI_UNREADABLE")?;
    let openapi = serde_json::from_str(&text).map_err(|_| "OPENAPI_UNREADABLE")?;
    print!("{}", routes::ledger(&openapi));
    Ok(())
}

/// Validate the authority the connector will use, including the configured port before bind.
fn origin_upstream(
    config: &config::Config,
    origin: &origin::Origin,
) -> Result<SocketAddr, config::Invalid> {
    let settings = config
        .owned
        .as_ref()
        .ok_or(config::Invalid("DATABASE_URL"))?;
    if settings.sends {
        return Err(config::Invalid("NIGHTMAIL_RS_SENDS"));
    }
    if settings.hosted_sends.is_enabled() && (origin.reads_only() || origin.is_shadow()) {
        return Err(config::Invalid("NIGHTMAIL_RS_HOSTED_SENDS"));
    }
    if settings.dispatch_mode.is_enabled() && (origin.reads_only() || origin.is_shadow()) {
        return Err(config::Invalid("NIGHTMAIL_RS_DISPATCH"));
    }
    // No DNS or IPv6 zone identifiers: the HTTP connector must see the same loopback literal.
    let authority = config.upstream.as_str();
    let upstream = authority
        .parse::<SocketAddr>()
        .map_err(|_| config::Invalid("NIGHTMAIL_TS_UPSTREAM"))?;
    if authority.contains('%') || !upstream.ip().is_loopback() || upstream == config.listen {
        return Err(config::Invalid("NIGHTMAIL_TS_UPSTREAM"));
    }
    Ok(upstream)
}

async fn run(config: config::Config, limits: server::Limits) -> Result<(), Stopped> {
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| "STARTUP_FAILED")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "STARTUP_FAILED")?;
    let origin = origin::Origin::load()?;
    let upstream = origin
        .as_ref()
        .map(|origin| origin_upstream(&config, origin))
        .transpose()?;
    // In the hosted slot let a send already at Node finish its response before replacing
    // the front. Bound the total below the slot's three-minute stop grace.
    let drain = if origin.is_some() {
        config.header_timeout.clamp(DRAIN, Duration::from_secs(150))
    } else {
        DRAIN
    };
    let proxy = proxy::Proxy::new(&config).with_origin(origin);
    let owned = match config.owned {
        Some(settings) => Some(Arc::new(
            routes::Owned::new(settings).ok_or("STARTUP_FAILED")?,
        )),
        None => None,
    };
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|_| "LISTEN_FAILED")?;
    let address = listener.local_addr().map_err(|_| "LISTEN_FAILED")?;
    // PORT=0: the kernel chose the actual port.
    if upstream == Some(address) {
        return Err(config::Invalid("NIGHTMAIL_TS_UPSTREAM").into());
    }
    let (stopping, shutdown) = watch::channel(());
    let dispatcher = match owned.as_ref().and_then(|o| {
        o.settings
            .dispatch
            .as_ref()
            .map(|cfg| (Arc::clone(o), cfg.clone()))
    }) {
        Some((owned, cfg)) => Some(
            dispatch::DispatchRuntime::start(owned, cfg, shutdown.clone())
                .await
                .map_err(|_| Stopped::from("STARTUP_FAILED"))?,
        ),
        None => None,
    };
    tracing::info!(code = "API_READY", port = address.port());
    let mut end = Instant::now();
    let stop = async {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
        end = Instant::now() + drain;
        // No new periodic writes. A write in flight finishes alongside the HTTP drain.
        drop(stopping);
    };
    let serve = server::serve(
        listener,
        routes::router(proxy, owned.clone()),
        stop,
        drain,
        limits,
    );
    let Some(owned) = owned else {
        serve.await;
        return Ok(());
    };

    let jit = owned.start();
    tokio::join!(
        serve,
        owned.db.sweep_every(shutdown.clone()),
        health::flush_every(&owned, shutdown),
    );
    if let Some(dispatcher) = dispatcher {
        dispatcher.shutdown(end).await;
    }
    if let Some(task) = jit {
        task.abort();
        if let Ok(Err(error)) = timeout_at(end, task).await
            && !error.is_cancelled()
        {
            tracing::warn!(code = "DATABASE_JIT_UNKNOWN");
        }
    }
    // The router is gone. Only answers that survived a disconnect and best-effort dispatcher wakes
    // can still hold an Owned clone. Give them the rest of the same drain before taking the last batch.
    let pending = async {
        while Arc::strong_count(&owned) > 1 {
            sleep(Duration::from_millis(10)).await;
        }
    };
    if timeout_at(end, pending).await.is_err() {
        tracing::warn!(code = "REQUEST_TASK_DRAIN_EXPIRED");
    }
    owned.db.drain(end).await;
    owned.health.flush_final(&owned.db).await;
    owned.db.close();
    Ok(())
}
