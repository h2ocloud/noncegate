//! `noncegate`: the single-binary NonceGate guardrail proxy.
//!
//! ```text
//! noncegate [serve]            load .env, validate the configuration and serve the proxy
//! noncegate watch-telegram ..  isolated Telegram anomaly watcher (the only code that talks to Telegram)
//! noncegate verify-ledger [P]  verify the hash chain of a ledger file and print the result as JSON
//! noncegate --version | --help
//! ```

use noncegate::config::{load_dotenv, ConfigError, Settings};
use noncegate::{app, warn, VERSION};
use std::process::ExitCode;

const HELP: &str = "NonceGate (Rust single binary)

USAGE:
    noncegate [serve]                 run the guardrail proxy (configuration comes from the environment / .env)
    noncegate watch-telegram [OPTS]   run the isolated Telegram anomaly watcher (see `watch-telegram --help`)
    noncegate verify-ledger [PATH]    verify a ledger's hash chain (default: GUARDRAIL_LEDGER_PATH or data/ledger.sqlite3)
    noncegate --version

Environment: GUARDRAIL_API_TOKEN, GUARDRAIL_MCP_TOKEN, UPSTREAM_LLM_BASE_URL, UPSTREAM_LLM_API_KEY, GUARDRAIL_HOST,
GUARDRAIL_PORT, GUARDRAIL_LEDGER_PATH, ... (same names as the Python build; see rust/README.md).
";

fn serve() -> ExitCode {
    load_dotenv(".env");
    let settings = match Settings::from_process_env() {
        Ok(s) => s,
        Err(ConfigError(msg)) => {
            eprintln!("configuration error: {msg}");
            return ExitCode::from(2);
        }
    };
    if !settings.api_auth_configured() {
        warn!("GUARDRAIL_API_TOKEN is not set (or too short / a placeholder): every API request will be refused. Generate one with: openssl rand -hex 32");
    }
    if !settings.upstream_configured() {
        warn!("UPSTREAM_LLM_BASE_URL is not set: the proxy has nothing to forward to");
    }
    if !settings.is_loopback() {
        warn!("listening on {}, not loopback: anything that can reach this port can try the bearer token", settings.host);
    }
    // Two workers are plenty for a home-lab proxy and keep the idle footprint small; upstream calls and
    // detection work runs on its own two guard threads (see app.rs).
    let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(64).enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(app::serve(settings)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

fn verify_ledger(path: Option<&str>) -> ExitCode {
    load_dotenv(".env");
    let path = path.map(String::from).or_else(|| std::env::var("GUARDRAIL_LEDGER_PATH").ok()).unwrap_or_else(|| "data/ledger.sqlite3".into());
    if path != ":memory:" && !std::path::Path::new(&path).exists() {
        eprintln!("no ledger at {path}");
        return ExitCode::from(2);
    }
    match noncegate::ledger::Ledger::open(&path, true).and_then(|l| l.verify_chain()) {
        Ok(result) => {
            println!("{}", noncegate::jsonx::compact(&result));
            if result["ok"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("cannot verify the ledger: {e}");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => serve(),
        Some("--version" | "-V" | "version") => {
            println!("noncegate {VERSION}");
            ExitCode::SUCCESS
        }
        Some("--help" | "-h" | "help") => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        #[cfg(feature = "telegram")]
        Some("watch-telegram") => ExitCode::from(noncegate::watcher::run(&args[1..]).clamp(0, 255) as u8),
        Some("verify-ledger") => verify_ledger(args.get(1).map(String::as_str)),
        Some(other) => {
            eprintln!("unknown command {other:?}\n\n{HELP}");
            ExitCode::from(2)
        }
    }
}
