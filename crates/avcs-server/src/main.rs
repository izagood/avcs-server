//! `avcs-server`: settings come from the environment, see the README. `avcs-server adopt` takes over
//! repositories that another program made.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use avcs_server::config::Config;
use avcs_server::repos::{self, Decisions, Repos};
use avcs_server::{http, upkeep};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

fn main() -> ExitCode {
    // Before there are threads, as this starts the program once more.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    limit_arenas();
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match &args[..] {
        [] => serve(),
        // They are about one repository, so others are not to go by them.
        ["adopt", "--decisions", file, name] => match read_decisions(file) {
            Ok(decisions) => adopt(&[name], &decisions),
            Err(e) => {
                eprintln!("avcs-server: {file}: {e}");
                ExitCode::FAILURE
            }
        },
        ["adopt", names @ ..] if !names.is_empty() && !names.iter().any(|n| n.starts_with('-')) => {
            adopt(names, &Decisions::default())
        }
        _ => {
            eprintln!(
                "usage: avcs-server\n       avcs-server adopt <org>/<repo>...\n       \
                 avcs-server adopt --decisions <file> <org>/<repo>"
            );
            ExitCode::FAILURE
        }
    }
}

fn read_decisions(file: &str) -> Result<Decisions, String> {
    Decisions::parse(&std::fs::read_to_string(file).map_err(|e| e.to_string())?)
}

/// Take over repositories, one after the other. One that fails does not keep the others from it.
fn adopt(names: &[&str], decisions: &Decisions) -> ExitCode {
    let config = match Config::read(|name| std::env::var(name).ok()) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("avcs-server: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut code = ExitCode::SUCCESS;
    for name in names {
        println!("{name}: checking");
        let start = Instant::now();
        match repos::adopt(&config.data, &config.roots, name, decisions) {
            Ok(()) => {
                let seconds = start.elapsed().as_secs();
                println!("{name}: will be served from the next start on ({seconds} s)");
            }
            Err(e) => {
                eprintln!("{name}: not taken over: {e}");
                code = ExitCode::FAILURE;
            }
        }
    }
    code
}

/// Have glibc keep freed memory in two arenas instead of eight for each core: large answers are
/// made on many threads, and each arena keeps what it needed most. glibc reads this setting only
/// when a program starts, so the program is replaced by itself, as the same process. What the
/// operator has set stays. A mark tells that this was done, as glibc takes its own settings away
/// from a program with rights of its own.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn limit_arenas() {
    use std::os::unix::process::CommandExt;
    const ARENAS: &str = "MALLOC_ARENA_MAX";
    const DONE: &str = "AVCS_SERVER_STARTED_AGAIN";
    let tunables = std::env::var_os("GLIBC_TUNABLES").unwrap_or_default();
    let is_tuned = tunables
        .to_string_lossy()
        .contains("glibc.malloc.arena_max");
    if is_tuned || std::env::var_os(ARENAS).is_some() {
        return;
    }
    if std::env::var_os(DONE).is_some() {
        eprintln!(
            "avcs-server warning: {ARENAS} has no effect, so it may take much memory: \
             start it without setuid, setgid and file capabilities"
        );
        return;
    }
    let mut args = std::env::args_os();
    let failed = std::env::current_exe().map(|program| {
        let mut again = std::process::Command::new(&program);
        again.arg0(args.next().unwrap_or(program.into()));
        // Returns only if it fails.
        again.args(args).env(ARENAS, "2").env(DONE, "1").exec()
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
    let open = repos.clone();
    let stop = async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        open.stop_packing();
    };
    http::serve(listener, repos, config.read, config.proxies, stop)
        .await
        .map_err(|e| e.to_string())
}
