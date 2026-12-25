//! `limes remote-worker`: scans one internal zone for a Limes server somewhere else. Reads no configuration of the
//! application: the machine has no database address and no key of the instance.

use limes_pipeline::remote::{LocalNetworks, RemoteTools};
use limes_remote::agent::{self, State};
use std::io::{BufRead, IsTerminal, Read};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

const STATE_FILE: &str = "LIMES_REMOTE_STATE_FILE";
const NETWORKS: &str = "LIMES_REMOTE_NETWORKS";
const DEFAULT_WORK_DIR: &str = "limes-remote-work";
const MAX_TOKEN_BYTES: u64 = 1024;

fn setting(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn absolute(name: &str, value: String) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(format!("{name}: expected an absolute path"))
    }
}

fn state_file() -> Result<PathBuf, String> {
    absolute(
        STATE_FILE,
        setting(STATE_FILE).ok_or(format!("{STATE_FILE} is not set"))?,
    )
}

/// From a prompt without echo, or one line of stdin: never from an argument, which other users of the machine can see.
fn read_token() -> Result<String, String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return rpassword::prompt_password("Enrolment token: ").map_err(|error| error.to_string());
    }
    let mut line = String::new();
    stdin
        .lock()
        .take(MAX_TOKEN_BYTES)
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    Ok(line.trim().to_owned())
}

pub async fn enrol(server: &str) -> Result<(), String> {
    let path = state_file()?;
    let token = read_token()?;
    let worker = agent::enrol(server, &token, &path)
        .await
        .map_err(|error| error.to_string())?;
    println!("enrolled as {worker}; an administrator must approve it before it gets work");
    Ok(())
}

pub async fn run() -> Result<(), String> {
    let state = State::load(&state_file()?).map_err(|error| error.to_string())?;
    let tools_dir = setting("LIMES_TOOLS_DIR").ok_or("LIMES_TOOLS_DIR is not set")?;
    let tools = RemoteTools {
        tools_dir: absolute("LIMES_TOOLS_DIR", tools_dir)?,
        work_dir: match setting("LIMES_WORK_DIR") {
            Some(value) => absolute("LIMES_WORK_DIR", value)?,
            None => std::env::temp_dir().join(DEFAULT_WORK_DIR),
        },
        groma_cache_dir: setting("LIMES_GROMA_CACHE_DIR")
            .map(|value| absolute("LIMES_GROMA_CACHE_DIR", value))
            .transpose()?
            .filter(|path: &PathBuf| Path::is_dir(path)),
    };
    let server = agent::server_addresses(state.server())
        .await
        .map_err(|error| error.to_string())?;
    let networks = setting(NETWORKS)
        .and_then(|text| LocalNetworks::parse(&text, server))
        .ok_or(format!(
            "{NETWORKS}: list the networks this worker may scan, such as 10.1.0.0/22,192.168.5.0/24"
        ))?;
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    tokio::spawn(async move {
        crate::serve::shutdown_signal().await;
        stop.cancel();
    });
    agent::run(&state, &tools, &networks, shutdown)
        .await
        .map_err(|error| error.to_string())
}
