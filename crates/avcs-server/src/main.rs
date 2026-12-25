//! `avcs-server`: settings come from the environment, see the README.

use std::process::ExitCode;
use std::sync::Arc;

use avcs_server::config::Config;
use avcs_server::{http, repos::Repos, upkeep};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("avcs-server: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let config = Config::read(|name| std::env::var(name).ok())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let (data, roots) = (config.data.clone(), config.roots.clone());
    // Listen only when everything is checked.
    let repos = tokio::task::spawn_blocking(move || Repos::open(&data, &roots))
        .await
        .map_err(|e| e.to_string())??;
    let repos = Arc::new(repos);
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|e| format!("{}: {e}", config.listen))?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    println!(
        "avcs-server listening at http://{address}  (data: {})",
        config.data.display()
    );
    tokio::spawn(upkeep::run(repos.clone(), config.pack_after));
    let stop = async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    http::serve(listener, repos, config.read, config.proxies, stop)
        .await
        .map_err(|e| e.to_string())
}
