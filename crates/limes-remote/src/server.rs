//! The endpoints of the workers. Order of checks: host, cookie and origin refusal, per-address limit, credential, then
//! the body is read. Errors are a fixed code and never say why a credential was refused.

use crate::{ClaimRequest, ClaimResponse, EnrolRequest, EnrolResponse, HeartbeatResponse};
use axum::{
    Router,
    body::to_bytes,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use limes_auth::{
    KeyedRateLimiter,
    client_ip::{Cidr, client_ip, request_origin, with_origin},
    request_guard,
};
use limes_db::{
    DbError, record_audit_event_with_detail,
    zones::{self, Enrolment, RemoteWorker},
};
use limes_pipeline::remote::{
    Addresses, Gateway, GatewayError, MAX_RESULT_BYTES, PROTOCOL, RemoteResult,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_BODY_BYTES: usize = 128 * 1024;
/// Enrolling and asking for work.
const MAX_SMALL_BODY_BYTES: usize = 4 * 1024;
const BODY_TIMEOUT: Duration = Duration::from_secs(15);
const RESULT_TIMEOUT: Duration = Duration::from_secs(300);
/// Results read and stored at the same time, which bounds the memory they take.
const RESULTS_AT_ONCE: usize = 2;
/// How long a result waits for a slot before the worker is told to try again.
const SLOT_PATIENCE: Duration = Duration::from_secs(30);
/// Per client address, before any credential is looked at. Generous, because workers behind one router or one proxy
/// that is not trusted share an address.
const REQUESTS_PER_ADDRESS: usize = 1200;
const ENROLMENTS_PER_ADDRESS: usize = 20;
const REQUESTS_PER_WORKER: usize = 240;
const WINDOW: Duration = Duration::from_secs(60);
const ENROL_PATH: &str = "/worker/v1/enroll";
const MAX_VERSION_CHARS: usize = 50;

#[derive(Clone)]
struct ServerState {
    gateway: Gateway,
    allowed_hosts: Arc<Vec<String>>,
    trusted_proxies: Arc<Vec<Cidr>>,
    addresses: Arc<KeyedRateLimiter>,
    enrolments: Arc<KeyedRateLimiter>,
    workers: Arc<KeyedRateLimiter>,
    /// The workers that are sending a result.
    sending: Arc<Mutex<HashSet<i64>>>,
    results: Arc<Semaphore>,
}

/// The router that serves `/worker/v1/*`. The app must be served with connection info.
pub fn router(gateway: Gateway, allowed_hosts: Vec<String>, trusted_proxies: Vec<Cidr>) -> Router {
    let state = ServerState {
        gateway,
        allowed_hosts: Arc::new(allowed_hosts),
        trusted_proxies: Arc::new(trusted_proxies),
        addresses: Arc::new(KeyedRateLimiter::new(REQUESTS_PER_ADDRESS, WINDOW)),
        enrolments: Arc::new(KeyedRateLimiter::new(ENROLMENTS_PER_ADDRESS, WINDOW)),
        workers: Arc::new(KeyedRateLimiter::new(REQUESTS_PER_WORKER, WINDOW)),
        sending: Arc::default(),
        results: Arc::new(Semaphore::new(RESULTS_AT_ONCE)),
    };
    Router::new()
        .route(ENROL_PATH, post(enrol))
        .route("/worker/v1/claim", post(claim))
        .route("/worker/v1/jobs/{job}/{attempt}/heartbeat", post(heartbeat))
        .route("/worker/v1/jobs/{job}/{attempt}/vet", post(vet))
        .route("/worker/v1/jobs/{job}/{attempt}/result", post(result))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

/// A refusal: a status and a short code.
struct Refused(StatusCode, &'static str);

const UNAUTHORISED: Refused = Refused(StatusCode::UNAUTHORIZED, "unauthorized");
const BAD_REQUEST: Refused = Refused(StatusCode::BAD_REQUEST, "bad_request");
const RATE_LIMITED: Refused = Refused(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
const UNAVAILABLE: Refused = Refused(StatusCode::SERVICE_UNAVAILABLE, "unavailable");

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "error": self.1 }).to_string();
        (self.0, [(header::CONTENT_TYPE, "application/json")], body).into_response()
    }
}

impl From<DbError> for Refused {
    fn from(error: DbError) -> Self {
        tracing::error!(%error, "a remote worker request failed");
        UNAVAILABLE
    }
}

impl From<GatewayError> for Refused {
    fn from(error: GatewayError) -> Self {
        match error {
            GatewayError::NotYours => Self(StatusCode::CONFLICT, "not_yours"),
            GatewayError::NotApproved => Self(StatusCode::FORBIDDEN, "not_approved"),
            GatewayError::Internal(error) => {
                tracing::error!(%error, "a remote worker request failed");
                UNAVAILABLE
            }
        }
    }
}

fn json(value: &impl Serialize) -> Result<Response, Refused> {
    let body = serde_json::to_string(value).map_err(|_| UNAVAILABLE)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

async fn guard(State(state): State<ServerState>, request: Request, next: Next) -> Response {
    let mut response = match admit(&state, &request) {
        Ok(peer) => {
            let origin = {
                let text = |name: &str| request.headers().get(name)?.to_str().ok();
                request_origin(
                    peer.ip(),
                    text("x-real-ip"),
                    text("user-agent"),
                    &state.trusted_proxies,
                )
            };
            with_origin(origin, next.run(request)).await
        }
        Err(refused) => refused.into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn admit(state: &ServerState, request: &Request) -> Result<SocketAddr, Refused> {
    let headers = request.headers();
    let text = |name: header::HeaderName| headers.get(name)?.to_str().ok();
    if !text(header::HOST)
        .is_some_and(|host| request_guard::is_allowed_host(&state.allowed_hosts, host))
    {
        return Err(Refused(StatusCode::MISDIRECTED_REQUEST, "bad_host"));
    }
    // No browser has business here.
    if headers.contains_key(header::COOKIE) || headers.contains_key(header::ORIGIN) {
        return Err(UNAUTHORISED);
    }
    // Without a peer address there is nothing to count against: fail closed.
    let ConnectInfo(peer) = *request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .ok_or(UNAVAILABLE)?;
    let real_ip = headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok());
    let address = client_ip(peer.ip(), real_ip, &state.trusted_proxies);
    let address = address.to_string();
    let is_enrolment = request.uri().path() == ENROL_PATH;
    if !state.addresses.allow(&address) || (is_enrolment && !state.enrolments.allow(&address)) {
        return Err(RATE_LIMITED);
    }
    Ok(peer)
}

async fn authenticate(state: &ServerState, headers: &HeaderMap) -> Result<RemoteWorker, Refused> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(request_guard::bearer_token)
        .ok_or(UNAUTHORISED)?;
    zones::authenticate_worker(state.gateway.pool(), token)
        .await?
        .ok_or(UNAUTHORISED)
}

async fn read<T: DeserializeOwned>(
    request: Request,
    max_bytes: usize,
    timeout: Duration,
) -> Result<T, Refused> {
    let body = tokio::time::timeout(timeout, to_bytes(request.into_body(), max_bytes))
        .await
        .map_err(|_| Refused(StatusCode::REQUEST_TIMEOUT, "timeout"))?
        .map_err(|_| Refused(StatusCode::PAYLOAD_TOO_LARGE, "too_large"))?;
    serde_json::from_slice(&body).map_err(|_| BAD_REQUEST)
}

fn check_protocol(protocol: u32) -> Result<(), Refused> {
    if protocol == PROTOCOL {
        Ok(())
    } else {
        Err(Refused(StatusCode::UPGRADE_REQUIRED, "protocol"))
    }
}

async fn enrol(State(state): State<ServerState>, request: Request) -> Result<Response, Refused> {
    let asked: EnrolRequest = read(request, MAX_SMALL_BODY_BYTES, BODY_TIMEOUT).await?;
    check_protocol(asked.protocol)?;
    let version: String = asked
        .version
        .chars()
        .filter(char::is_ascii_graphic)
        .take(MAX_VERSION_CHARS)
        .collect();
    let credential = limes_crypto::new_worker_token().map_err(|_| UNAVAILABLE)?;
    let mut transaction = state.gateway.pool().begin().await.map_err(DbError::from)?;
    let enrolled = match zones::enrol(&mut transaction, &asked.token, &credential, &version).await?
    {
        Enrolment::Enrolled(enrolled) => enrolled,
        Enrolment::Refused(known) => {
            tracing::warn!("an enrolment token was refused");
            if let Some(known) = known {
                record_audit_event_with_detail(
                    &mut *transaction,
                    None,
                    Some(known.project_id),
                    "remote_worker_token_refused",
                    &known.label,
                    &serde_json::json!({ "reason": known.reason }),
                )
                .await?;
                transaction.commit().await.map_err(DbError::from)?;
            }
            return Err(UNAUTHORISED);
        }
    };
    record_audit_event_with_detail(
        &mut *transaction,
        None,
        Some(enrolled.project_id),
        "remote_worker_enrolled",
        &enrolled.name,
        &serde_json::json!({ "label": enrolled.label }),
    )
    .await?;
    transaction.commit().await.map_err(DbError::from)?;
    json(&EnrolResponse {
        worker: enrolled.name,
        credential: credential.token,
    })
}

/// The worker behind the headers, approved and within its own budget. Workers share a source address when a proxy is
/// not declared as trusted, so each is counted by its id.
async fn admitted_worker(
    state: &ServerState,
    headers: &HeaderMap,
) -> Result<RemoteWorker, Refused> {
    let worker = authenticate(state, headers).await?;
    if !state.workers.allow(&worker.id.to_string()) {
        return Err(RATE_LIMITED);
    }
    if !worker.is_approved {
        return Err(GatewayError::NotApproved.into());
    }
    Ok(worker)
}

/// Looks the worker up once more. Reading a body can take minutes, in which it may have been revoked.
async fn still_admitted(state: &ServerState, headers: &HeaderMap) -> Result<RemoteWorker, Refused> {
    let worker = authenticate(state, headers).await?;
    if !worker.is_approved {
        return Err(GatewayError::NotApproved.into());
    }
    Ok(worker)
}

async fn claim(
    State(state): State<ServerState>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, Refused> {
    admitted_worker(&state, &headers).await?;
    let asked: ClaimRequest = read(request, MAX_SMALL_BODY_BYTES, BODY_TIMEOUT).await?;
    check_protocol(asked.protocol)?;
    let worker = still_admitted(&state, &headers).await?;
    json(&ClaimResponse {
        order: state.gateway.claim(&worker).await?,
    })
}

async fn heartbeat(
    State(state): State<ServerState>,
    Path((job, attempt)): Path<(i64, i32)>,
    headers: HeaderMap,
) -> Result<Response, Refused> {
    let worker = admitted_worker(&state, &headers).await?;
    json(&HeartbeatResponse {
        directive: state.gateway.heartbeat(&worker, job, attempt).await?,
    })
}

async fn vet(
    State(state): State<ServerState>,
    Path((job, attempt)): Path<(i64, i32)>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, Refused> {
    admitted_worker(&state, &headers).await?;
    let asked: Addresses = read(request, MAX_BODY_BYTES, BODY_TIMEOUT).await?;
    let worker = still_admitted(&state, &headers).await?;
    json(&Addresses {
        addresses: state
            .gateway
            .vet(&worker, job, attempt, &asked.addresses)
            .await?,
    })
}

/// The one result a worker may be sending; the place is free again when this is dropped.
struct Upload {
    sending: Arc<Mutex<HashSet<i64>>>,
    worker_id: i64,
}

impl Upload {
    fn begin(state: &ServerState, worker_id: i64) -> Result<Self, Refused> {
        let is_first = state
            .sending
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .insert(worker_id);
        if !is_first {
            return Err(Refused(StatusCode::TOO_MANY_REQUESTS, "busy"));
        }
        Ok(Self {
            sending: Arc::clone(&state.sending),
            worker_id,
        })
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        if let Ok(mut sending) = self.sending.lock() {
            sending.remove(&self.worker_id);
        }
    }
}

async fn slot(slots: &Arc<Semaphore>, patience: Duration) -> Result<OwnedSemaphorePermit, Refused> {
    tokio::time::timeout(patience, Arc::clone(slots).acquire_owned())
        .await
        .map_err(|_| Refused(StatusCode::SERVICE_UNAVAILABLE, "busy"))?
        .map_err(|_| UNAVAILABLE)
}

/// Everything that can refuse a result is asked before it takes one of the few slots and any of its body is read.
async fn result(
    State(state): State<ServerState>,
    Path((job, attempt)): Path<(i64, i32)>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, Refused> {
    let worker = admitted_worker(&state, &headers).await?;
    let upload = Upload::begin(&state, worker.id)?;
    state.gateway.begin_report(&worker, job, attempt).await?;
    let slot = slot(&state.results, SLOT_PATIENCE).await?;
    let reported: RemoteResult = read(request, MAX_RESULT_BYTES, RESULT_TIMEOUT).await?;
    let worker = still_admitted(&state, &headers).await?;
    // On its own task: a worker that hangs up cannot leave a result half stored. The task holds the places, so hanging up
    // does not make room for another result while this one is still being stored either.
    let gateway = state.gateway.clone();
    let storing = async move {
        let _places = (upload, slot);
        gateway.report(&worker, job, attempt, reported).await
    };
    tokio::spawn(storing).await.map_err(|_| UNAVAILABLE)??;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn waiting_for_a_slot_ends() {
        let slots = Arc::new(Semaphore::new(1));
        let taken = slot(&slots, Duration::from_millis(10)).await;
        assert!(taken.is_ok());
        let refused = slot(&slots, Duration::from_millis(10)).await;
        assert!(matches!(
            refused,
            Err(Refused(StatusCode::SERVICE_UNAVAILABLE, "busy"))
        ));
        drop(taken);
        assert!(slot(&slots, Duration::from_millis(10)).await.is_ok());
    }
}
