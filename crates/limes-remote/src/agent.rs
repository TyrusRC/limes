//! The worker's side: enrols once, then asks for work, runs it and reports. Its credential is sent only to the server
//! it enrolled with, over verified TLS, and no redirect is followed.

use crate::{ClaimRequest, ClaimResponse, EnrolRequest, EnrolResponse, HeartbeatResponse};
use limes_pipeline::remote::{
    Addresses, Directive, JobControl, LocalNetworks, MAX_REPORT_STARTS, PROTOCOL, RemoteOrder,
    RemoteOutcome, RemoteResult, RemoteTools, Vetting, execute_order,
};
use reqwest::{Client, StatusCode, Url, header, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Uploading a result and waiting until it is stored.
const RESULT_TIMEOUT: Duration = Duration::from_secs(900);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_secs(10);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
/// Below the server's lease: after this long without an answer another worker may have the job.
const SILENCE_LIMIT: Duration = Duration::from_secs(100);
const ATTEMPTS: u32 = 3;
const ATTEMPT_PAUSE: Duration = Duration::from_secs(5);
/// A finished scan is worth waiting for: the server may be restarting or busy with other results.
const DELIVERY_ATTEMPTS: u32 = 20;
const DELIVERY_PAUSE: Duration = Duration::from_secs(15);
// The server must not run out of patience first.
const _: () = assert!(DELIVERY_ATTEMPTS < MAX_REPORT_STARTS as u32);
/// Below what service managers wait before they kill a process.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);
const MAX_STATE_BYTES: u64 = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error(
        "the server address must be https:// (http:// only for a loopback address), without a path"
    )]
    BadServer,
    #[error("the server refused the token or credential")]
    Refused,
    #[error("the worker is waiting for an administrator's approval")]
    NotApproved,
    #[error("the job is no longer this worker's")]
    NotYours,
    #[error("the server speaks another protocol version; install the same Limes version on both")]
    Protocol,
    #[error("the server answered {0}")]
    Status(u16),
    #[error("the server cannot be reached")]
    Unreachable,
    #[error("the worker is shutting down")]
    ShuttingDown,
    #[error("the state file {0}")]
    State(&'static str),
}

/// What enrolment leaves on the machine. `Debug` is not derived: it holds the credential.
#[derive(Serialize, Deserialize)]
pub struct State {
    server: String,
    pub worker: String,
    credential: String,
}

impl State {
    /// Reads the file, which only its owner may be able to read.
    pub fn load(path: &Path) -> Result<Self, AgentError> {
        let file = std::fs::File::open(path)
            .map_err(|_| AgentError::State("cannot be read; enrol this machine first"))?;
        let metadata = file
            .metadata()
            .map_err(|_| AgentError::State("cannot be read"))?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(AgentError::State("must be a file with mode 0600"));
        }
        let mut text = String::new();
        file.take(MAX_STATE_BYTES)
            .read_to_string(&mut text)
            .map_err(|_| AgentError::State("cannot be read"))?;
        serde_json::from_str(&text).map_err(|_| AgentError::State("is damaged"))
    }

    pub fn server(&self) -> &str {
        &self.server
    }
}

/// A server address that may carry a credential.
fn parse_server(raw: &str) -> Result<Url, AgentError> {
    let url = Url::parse(raw.trim()).map_err(|_| AgentError::BadServer)?;
    let is_loopback = url.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    });
    let is_plain = url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    let is_protected = url.scheme() == "https" || (url.scheme() == "http" && is_loopback);
    if url.host_str().is_some() && is_plain && is_protected {
        Ok(url)
    } else {
        Err(AgentError::BadServer)
    }
}

/// The addresses of the control plane, which the worker never scans.
pub async fn server_addresses(server: &str) -> Result<Vec<IpAddr>, AgentError> {
    let url = parse_server(server)?;
    let host = url.host_str().ok_or(AgentError::BadServer)?;
    let port = url.port_or_known_default().unwrap_or(443);
    let found: Vec<IpAddr> = tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
        .await
        .map_err(|_| AgentError::Unreachable)?
        .map(|address| address.ip().to_canonical())
        .collect();
    Ok(found)
}

/// How long the worker waits between and for things; tests shorten it.
#[derive(Clone, Copy)]
struct Pace {
    heartbeat: Duration,
    delivery_pause: Duration,
    shutdown_grace: Duration,
}

#[derive(Clone)]
struct Api {
    client: Client,
    server: Url,
    credential: Option<Arc<str>>,
    pace: Pace,
}

impl Api {
    fn new(server: &str, credential: Option<&str>) -> Result<Self, AgentError> {
        let client = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(concat!("limes-remote-worker/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| AgentError::Unreachable)?;
        Ok(Self {
            client,
            server: parse_server(server)?,
            credential: credential.map(Arc::from),
            pace: Pace {
                heartbeat: HEARTBEAT_INTERVAL,
                delivery_pause: DELIVERY_PAUSE,
                shutdown_grace: SHUTDOWN_GRACE,
            },
        })
    }

    async fn post(
        &self,
        path: &str,
        body: String,
        timeout: Duration,
    ) -> Result<Vec<u8>, AgentError> {
        let url = self
            .server
            .join(&format!("/worker/v1/{path}"))
            .map_err(|_| AgentError::BadServer)?;
        let mut request = self
            .client
            .post(url)
            .timeout(timeout)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
        if let Some(credential) = &self.credential {
            // Marks the header sensitive, so it is not printed either.
            request = request.bearer_auth(credential);
        }
        let mut response = request.send().await.map_err(|_| AgentError::Unreachable)?;
        match response.status() {
            status if status.is_success() => {}
            StatusCode::UNAUTHORIZED => return Err(AgentError::Refused),
            StatusCode::FORBIDDEN => return Err(AgentError::NotApproved),
            StatusCode::CONFLICT => return Err(AgentError::NotYours),
            StatusCode::UPGRADE_REQUIRED => return Err(AgentError::Protocol),
            status => return Err(AgentError::Status(status.as_u16())),
        }
        let mut answer = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| AgentError::Unreachable)?
        {
            if answer.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(AgentError::Unreachable);
            }
            answer.extend_from_slice(&chunk);
        }
        Ok(answer)
    }

    async fn ask<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, AgentError> {
        let body = serde_json::to_string(body).map_err(|_| AgentError::Protocol)?;
        let answer = self.post(path, body, REQUEST_TIMEOUT).await?;
        serde_json::from_slice(&answer).map_err(|_| AgentError::Protocol)
    }

    async fn claim(&self) -> Result<Option<RemoteOrder>, AgentError> {
        let asked = ClaimRequest { protocol: PROTOCOL };
        let answer: ClaimResponse = self.ask("claim", &asked).await?;
        Ok(answer.order)
    }

    async fn heartbeat(&self, job: &str) -> Result<Directive, AgentError> {
        let answer: HeartbeatResponse = self.ask(&format!("{job}/heartbeat"), &()).await?;
        Ok(answer.directive)
    }
}

/// Trades a one-time token for this machine's own credential and stores it in a new file with mode 0600. Returns the
/// worker's name, which the administrator compares before approving it.
pub async fn enrol(server: &str, token: &str, state_file: &Path) -> Result<String, AgentError> {
    let api = Api::new(server, None)?;
    // Before the token is spent: a file that cannot be written would lose the credential.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(state_file)
        .map_err(|_| AgentError::State("exists already or cannot be created"))?;
    let stored = async {
        let asked = EnrolRequest {
            protocol: PROTOCOL,
            token: token.trim().to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        let answer: EnrolResponse = api.ask("enroll", &asked).await?;
        let state = State {
            server: api.server.to_string(),
            worker: answer.worker,
            credential: answer.credential,
        };
        let text =
            serde_json::to_string(&state).map_err(|_| AgentError::State("cannot be written"))?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| AgentError::State("cannot be written"))?;
        Ok(state.worker)
    }
    .await;
    if stored.is_err() {
        let _ = std::fs::remove_file(state_file);
    }
    stored
}

/// Works until `shutdown` is cancelled or the server refuses the credential.
pub async fn run(
    state: &State,
    tools: &RemoteTools,
    networks: &LocalNetworks,
    shutdown: CancellationToken,
) -> Result<(), AgentError> {
    let api = Api::new(&state.server, Some(&state.credential))?;
    tracing::info!(worker = %state.worker, "remote worker started");
    let mut is_waiting = false;
    while !shutdown.is_cancelled() {
        let pause = match api.claim().await {
            Ok(Some(order)) => {
                run_job(&api, tools, networks, &order, &shutdown).await;
                continue;
            }
            Ok(None) => POLL_INTERVAL,
            Err(error @ (AgentError::Refused | AgentError::Protocol)) => return Err(error),
            Err(AgentError::NotApproved) => {
                if !is_waiting {
                    tracing::info!(worker = %state.worker, "waiting for an administrator's approval");
                }
                is_waiting = true;
                POLL_INTERVAL
            }
            Err(error) => {
                tracing::warn!(%error, "asking for work failed; trying again");
                RETRY_INTERVAL
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => {}
            () = sleep(pause) => {}
        }
    }
    Ok(())
}

/// Asks for one job and runs it. Returns whether there was one. For tests and one-shot use.
pub async fn run_once(
    state: &State,
    tools: &RemoteTools,
    networks: &LocalNetworks,
) -> Result<bool, AgentError> {
    let api = Api::new(&state.server, Some(&state.credential))?;
    let Some(order) = api.claim().await? else {
        return Ok(false);
    };
    run_job(&api, tools, networks, &order, &CancellationToken::new()).await;
    Ok(true)
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn run_job(
    api: &Api,
    tools: &RemoteTools,
    networks: &LocalNetworks,
    order: &RemoteOrder,
    shutdown: &CancellationToken,
) {
    let job = format!("jobs/{}/{}", order.job_id(), order.attempt());
    tracing::info!(job, "scan started");
    let control = JobControl::new(shutdown);
    let is_lost = Arc::new(AtomicBool::new(false));
    // Until the result is delivered: sending and storing it can take longer than the lease.
    let _heartbeat = AbortOnDrop(tokio::spawn(keep_alive(
        api.clone(),
        job.clone(),
        control.clone(),
        is_lost.clone(),
    )));
    let vetting = Asking {
        api: api.clone(),
        job: job.clone(),
        control: control.clone(),
    };
    let result = execute_order(tools, networks, order, &control, vetting).await;
    if is_lost.load(Ordering::SeqCst) {
        tracing::warn!(job, "the job was lost; reporting nothing");
        return;
    }
    match deliver(api, &job, &result, shutdown).await {
        Ok(()) => tracing::info!(job, outcome = ?result.outcome, "scan reported"),
        Err(error) => tracing::warn!(job, %error, "the result could not be delivered"),
    }
}

/// Sends the result, again while the server is away or busy. After `shutdown` it tries nothing new, and what is under way
/// gets a short time to end: the server gives the job to another worker, or to this one once it is back.
async fn deliver(
    api: &Api,
    job: &str,
    result: &RemoteResult,
    shutdown: &CancellationToken,
) -> Result<(), AgentError> {
    let path = format!("{job}/result");
    let mut body = serde_json::to_string(result).map_err(|_| AgentError::Protocol)?;
    let mut is_reduced = result.steps.is_empty();
    for attempt in 1..=DELIVERY_ATTEMPTS {
        let grace_over = async {
            shutdown.cancelled().await;
            sleep(api.pace.shutdown_grace).await;
        };
        let answer = tokio::select! {
            answer = api.post(&path, body.clone(), RESULT_TIMEOUT) => answer,
            () = grace_over => return Err(AgentError::ShuttingDown),
        };
        match answer {
            Ok(_) => return Ok(()),
            Err(AgentError::Status(413)) if !is_reduced => {
                let failed = RemoteResult {
                    steps: Vec::new(),
                    outcome: RemoteOutcome::Failed {
                        error: "the result is too large to send".to_owned(),
                        is_permanent: true,
                    },
                };
                body = serde_json::to_string(&failed).map_err(|_| AgentError::Protocol)?;
                is_reduced = true;
            }
            Err(error @ (AgentError::Unreachable | AgentError::Status(408 | 429 | 500..))) => {
                tracing::warn!(job, %error, attempt, "delivering the result failed");
                tokio::select! {
                    () = shutdown.cancelled() => return Err(AgentError::ShuttingDown),
                    () = sleep(api.pace.delivery_pause) => {}
                }
            }
            Err(error) => return Err(error),
        }
    }
    Err(AgentError::Unreachable)
}

async fn keep_alive(api: Api, job: String, control: JobControl, is_lost: Arc<AtomicBool>) {
    let mut last_answer = Instant::now();
    loop {
        sleep(api.pace.heartbeat).await;
        match api.heartbeat(&job).await {
            Ok(Directive::Continue) => last_answer = Instant::now(),
            Ok(Directive::Stop) => {
                control.request_stop();
                return;
            }
            Ok(Directive::Lost) | Err(AgentError::Refused | AgentError::NotApproved) => break,
            Err(error) => {
                tracing::warn!(%error, "a heartbeat failed");
                if last_answer.elapsed() + api.pace.heartbeat > SILENCE_LIMIT {
                    break;
                }
            }
        }
    }
    is_lost.store(true, Ordering::SeqCst);
    control.lose_lease();
}

/// Vets each batch with the server. Without an answer the scan ends: going on would scan nothing and report success.
struct Asking {
    api: Api,
    job: String,
    control: JobControl,
}

impl Vetting for Asking {
    async fn vet(&mut self, addresses: &[IpAddr]) -> Vec<IpAddr> {
        let asked = Addresses {
            addresses: addresses.to_vec(),
        };
        for attempt in 1..=ATTEMPTS {
            let answer: Result<Addresses, _> =
                self.api.ask(&format!("{}/vet", self.job), &asked).await;
            match answer {
                Ok(allowed) => return allowed.addresses,
                Err(error) => tracing::warn!(%error, attempt, "vetting a batch failed"),
            }
            sleep(ATTEMPT_PAUSE).await;
        }
        self.control.request_stop();
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_only_travels_over_tls_or_loopback() {
        for good in [
            "https://limes.example.com",
            "https://10.0.0.1:8443/",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(parse_server(good).is_ok(), "{good}");
        }
        for bad in [
            "http://limes.example.com",
            "http://10.0.0.1",
            "http://localhost.example.com",
            "https://user:pw@limes.example.com",
            "https://limes.example.com/path",
            "https://limes.example.com/?a=b",
            "ftp://127.0.0.1",
            "limes.example.com",
            "",
        ] {
            assert!(parse_server(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_job_is_kept_until_its_result_is_delivered() {
        use axum::{Router, routing::post};
        use std::sync::atomic::AtomicUsize;
        let (beats, late_beats) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (counted, seen) = (beats.clone(), beats.clone());
        let late = late_beats.clone();
        let app = Router::new()
            .route(
                "/worker/v1/jobs/7/1/heartbeat",
                post(async move || {
                    counted.fetch_add(1, Ordering::SeqCst);
                    r#"{"directive":"continue"}"#
                }),
            )
            .route(
                "/worker/v1/jobs/7/1/result",
                post(async move || {
                    let before = seen.load(Ordering::SeqCst);
                    sleep(Duration::from_millis(400)).await;
                    late.store(seen.load(Ordering::SeqCst) - before, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut api = Api::new(&server, Some("x")).unwrap();
        api.pace.heartbeat = Duration::from_millis(50);
        // Refused by the worker itself, so there is a result at once and no tool runs.
        let order: RemoteOrder = serde_json::from_value(serde_json::json!({
            "project_id": 1, "run_id": 1, "scan_job_id": 1, "queue_job_id": 7, "attempt": 1, "stage": "network",
            "profile": {"level": "standard", "protocols": [], "tags": [], "severities": [], "timeout_hours": null},
            "root": "10.0.0.0/24", "is_address_root": true, "web_only": false, "hosts": [],
            "dns_names": [], "identity_groups": [], "service_urls": [], "crawled_urls": [],
            "unidentified_ports": [], "web_ports": {}, "tls_ports": {}, "groma_ports": "80", "nuclei_rate": 1
        }))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let tools = RemoteTools {
            tools_dir: dir.path().to_owned(),
            work_dir: dir.path().to_owned(),
            groma_cache_dir: None,
        };
        let networks = LocalNetworks::parse("10.0.0.0/8", Vec::new()).unwrap();
        run_job(&api, &tools, &networks, &order, &CancellationToken::new()).await;
        assert!(late_beats.load(Ordering::SeqCst) >= 2);
        let after = beats.load(Ordering::SeqCst);
        sleep(Duration::from_millis(200)).await;
        assert!(
            beats.load(Ordering::SeqCst) <= after + 1,
            "it stops afterwards"
        );
    }

    /// A server whose result endpoint gives `answers` in turn and then the last one again; `None` never answers.
    async fn result_server(
        answers: Vec<Option<u16>>,
    ) -> (Api, Arc<std::sync::atomic::AtomicUsize>) {
        use axum::{Router, routing::post};
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let app = Router::new().route(
            "/worker/v1/j/result",
            post(async move || {
                let call = counted.fetch_add(1, Ordering::SeqCst);
                match answers[call.min(answers.len() - 1)] {
                    Some(status) => StatusCode::from_u16(status).unwrap(),
                    None => std::future::pending().await,
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut api = Api::new(&server, Some("x")).unwrap();
        api.pace.delivery_pause = Duration::from_millis(10);
        (api, calls)
    }

    fn some_result() -> RemoteResult {
        RemoteResult {
            steps: vec![Default::default()],
            outcome: RemoteOutcome::Completed,
        }
    }

    #[tokio::test]
    async fn a_busy_server_is_asked_again_and_a_refusal_is_final() {
        let going = CancellationToken::new();
        // Too large only at the third try: the reduced result still goes out.
        let answers = vec![Some(503), Some(429), Some(413), Some(204)];
        let (api, calls) = result_server(answers).await;
        deliver(&api, "j", &some_result(), &going).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        let (api, calls) = result_server(vec![Some(409)]).await;
        let refused = deliver(&api, "j", &some_result(), &going).await;
        assert!(matches!(refused, Err(AgentError::NotYours)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let (api, calls) = result_server(vec![Some(503)]).await;
        assert!(deliver(&api, "j", &some_result(), &going).await.is_err());
        let calls = calls.load(Ordering::SeqCst);
        assert_eq!(calls, usize::try_from(DELIVERY_ATTEMPTS).unwrap());
    }

    #[tokio::test]
    async fn a_shutdown_ends_the_delivery() {
        // Once while it waits for the next try, once while the server does not answer.
        for answer in [Some(503), None] {
            let (mut api, calls) = result_server(vec![answer]).await;
            api.pace.delivery_pause = Duration::from_secs(600);
            api.pace.shutdown_grace = Duration::from_millis(50);
            let shutdown = CancellationToken::new();
            let stop = shutdown.clone();
            tokio::spawn(async move {
                while calls.load(Ordering::SeqCst) == 0 {
                    sleep(Duration::from_millis(5)).await;
                }
                stop.cancel();
            });
            let result = some_result();
            let delivery = deliver(&api, "j", &result, &shutdown);
            let ended = tokio::time::timeout(Duration::from_secs(10), delivery).await;
            assert!(matches!(ended, Ok(Err(AgentError::ShuttingDown))));
        }
        // A result that is ready when the shutdown comes is still sent once.
        let (api, calls) = result_server(vec![Some(204)]).await;
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        deliver(&api, "j", &some_result(), &shutdown).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_state_file_others_can_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let text = r#"{"server":"https://a.example/","worker":"remote:x","credential":"c"}"#;
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(State::load(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(State::load(&path).unwrap().worker, "remote:x");
    }
}
