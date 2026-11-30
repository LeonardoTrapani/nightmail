//! Nightmail's Rust API server. It answers the requests its route table owns; every other one passes through to the
//! TypeScript API (api/src/server.ts).

#[cfg(all(feature = "lab-loopback-classifier", not(debug_assertions)))]
compile_error!(
    "lab-loopback-classifier accepts a loopback classifier and must never be in a release build: use --profile lab"
);

mod admit;
mod auth;
// The hosted screen's classifier client: the send flow that uses it comes next.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "used by the hosted screened send flow, a later step"
    )
)]
mod classify;
mod clock;
mod config;
mod db;
mod emails;
mod guard;
mod health;
mod log;
mod proxy;
mod respond;
mod routes;
// The hosted screened send's pure part: the classifier client, the statements and the route that use it come next.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "used by the hosted screened route, a later step")
)]
mod screen;
mod send;
mod server;

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

const DRAIN: Duration = Duration::from_secs(10);

fn main() -> ExitCode {
    log::init(env::var("DEPLOY_SHA").ok().as_deref());
    #[cfg(feature = "lab-loopback-classifier")]
    {
        let message = "this binary accepts a loopback classifier and must never run in production";
        eprintln!("LAB_LOOPBACK_CLASSIFIER_BUILD: {message}");
        log::write(
            "error",
            vec![
                ("code", "LAB_LOOPBACK_CLASSIFIER_BUILD".into()),
                ("message", message.into()),
            ],
        );
    }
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
    // A lookup of the upstream's name may still hold a blocking thread; it must not delay the exit.
    runtime.shutdown_background();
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

async fn run(config: config::Config, limits: server::Limits) -> Result<(), Stopped> {
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| "STARTUP_FAILED")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "STARTUP_FAILED")?;
    let proxy = proxy::Proxy::new(&config);
    let owned = match config.owned {
        Some(settings) => Some(Arc::new(
            routes::Owned::new(settings).ok_or("STARTUP_FAILED")?,
        )),
        None => None,
    };
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|_| "LISTEN_FAILED")?;
    let port = listener.local_addr().map_err(|_| "LISTEN_FAILED")?.port();
    // Ends with the runtime: nothing is written on the way out, as with the Node server.
    if let Some(owned) = &owned {
        tokio::spawn(health::flush_every(owned.clone()));
        let swept = owned.clone();
        tokio::spawn(async move { swept.db.sweep_every().await });
        drop(owned.start());
    }
    tracing::info!(code = "API_READY", port);
    let stop = async {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
    };
    server::serve(listener, routes::router(proxy, owned), stop, DRAIN, limits).await;
    Ok(())
}
