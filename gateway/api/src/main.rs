//! Nightmail's Rust API server. It owns no route yet: every request passes through to the TypeScript API (api/src/server.ts).

mod config;
mod log;
mod proxy;
mod server;

use std::env;
use std::process::ExitCode;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

const DRAIN: Duration = Duration::from_secs(10);

fn main() -> ExitCode {
    log::init(env::var("DEPLOY_SHA").ok().as_deref());
    let config = match config::Config::load(|name| env::var_os(name)) {
        Ok(config) => config,
        Err(invalid) => {
            tracing::error!(code = "CONFIG_INVALID", field = invalid.0);
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(_) => {
            tracing::error!(code = "STARTUP_FAILED");
            return ExitCode::FAILURE;
        }
    };
    let ended = runtime.block_on(run(config));
    // A lookup of the upstream's name may still hold a blocking thread; it must not delay the exit.
    runtime.shutdown_background();
    match ended {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            tracing::error!(code);
            ExitCode::FAILURE
        }
    }
}

async fn run(config: config::Config) -> Result<(), &'static str> {
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| "STARTUP_FAILED")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "STARTUP_FAILED")?;
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|_| "LISTEN_FAILED")?;
    let port = listener.local_addr().map_err(|_| "LISTEN_FAILED")?.port();
    tracing::info!(code = "API_READY", port);
    let stop = async {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
    };
    server::serve(listener, proxy::router(&config), stop, DRAIN).await;
    Ok(())
}
