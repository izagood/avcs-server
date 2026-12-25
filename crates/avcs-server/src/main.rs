//! `avcs-server`: settings come from the environment, see the README.

use std::process::ExitCode;
use std::sync::Arc;

use avcs_server::config::Config;
use avcs_server::{http, repos::Repos, upkeep};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

fn main() -> ExitCode {
    // Before there are threads, as this starts the program once more.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    limit_arenas();
    serve()
}

/// Have glibc keep freed memory in two arenas instead of eight for each core: large answers are
/// made on many threads, and each arena keeps what it needed most. glibc reads this setting only
/// when a program starts, so the program is replaced by itself, as the same process. What the
/// operator has set stays.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn limit_arenas() {
    use std::os::unix::process::CommandExt;
    const ARENAS: &str = "MALLOC_ARENA_MAX";
    let tunables = std::env::var_os("GLIBC_TUNABLES").unwrap_or_default();
    let is_tuned = tunables
        .to_string_lossy()
        .contains("glibc.malloc.arena_max");
    if is_tuned || std::env::var_os(ARENAS).is_some() {
        return;
    }
    let mut args = std::env::args_os();
    let failed = std::env::current_exe().map(|program| {
        let mut again = std::process::Command::new(&program);
        again.arg0(args.next().unwrap_or(program.into()));
        // Returns only if it fails.
        again.args(args).env(ARENAS, "2").exec()
    });
    let (Ok(e) | Err(e)) = failed;
    eprintln!("avcs-server warning: start it with {ARENAS}=2, or it may take much memory: {e}");
}

#[tokio::main]
async fn serve() -> ExitCode {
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
