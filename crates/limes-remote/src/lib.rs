//! Remote workers over HTTPS. The worker opens every connection; nothing connects to it.
//!
//! [`server`] is mounted by `limes serve` at `/worker/v1` when `LIMES_REMOTE_WORKERS=true`. [`agent`] is
//! `limes remote-worker`. What a job may do, and what is believed of a result, is decided in
//! `limes_pipeline::remote`; this crate only authenticates and carries messages.

pub mod agent;
pub mod server;

use limes_pipeline::remote::{Directive, RemoteOrder};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Serialize, Deserialize)]
struct EnrolRequest {
    protocol: u32,
    token: String,
    version: String,
}

#[derive(Serialize, Deserialize)]
struct EnrolResponse {
    /// The name an administrator compares before approving.
    worker: String,
    credential: String,
}

#[derive(Serialize, Deserialize)]
struct ClaimRequest {
    protocol: u32,
}

#[derive(Serialize, Deserialize)]
struct ClaimResponse {
    order: Option<RemoteOrder>,
}

#[derive(Serialize, Deserialize)]
struct HeartbeatResponse {
    directive: Directive,
}

#[derive(Serialize, Deserialize)]
struct Addresses {
    addresses: Vec<IpAddr>,
}
