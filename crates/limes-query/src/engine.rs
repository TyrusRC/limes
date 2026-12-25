//! One call, whichever interface it came from: admit it through the per-token limits, resolve the project (not a
//! member means not found), check the four write keys for write operations, run the body and write the audit
//! event. A call whose audit event cannot be written returns nothing.

use limes_auth::client_ip::with_origin;
use std::{future::Future, sync::Arc};

use limes_core::role::Role;
use limes_db::{record_audit_event, scans::RunTrigger};
use serde_json::Value;
use sqlx::PgPool;

use crate::{
    Caller,
    failure::ToolFailure,
    limits::{LimitConfig, Limits},
    scope::{ProjectAccess, Scope, resolve_project},
    shared::Shared,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Read,
    Write,
}

/// Which interface a call came from. It names the audit action and the text of write results.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Surface {
    Mcp,
    Api,
}

impl Surface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::Api => "api",
        }
    }

    /// The suffix of a write result, for example "(via API)".
    pub fn label(self) -> &'static str {
        match self {
            Self::Mcp => "(via MCP)",
            Self::Api => "(via API)",
        }
    }

    pub fn trigger(self) -> RunTrigger {
        match self {
            Self::Mcp => RunTrigger::Mcp,
            Self::Api => RunTrigger::Api,
        }
    }
}

#[derive(Clone)]
pub struct Engine {
    pool: PgPool,
    limits: Arc<Limits>,
    writes_enabled: bool,
    remote_workers: bool,
}

impl Engine {
    /// `writes_enabled` is the instance switch: without it no token can use a write operation.
    pub fn new(pool: PgPool, writes_enabled: bool, limits: LimitConfig) -> Self {
        Self::with_limits(pool, writes_enabled, Limits::new(limits))
    }

    /// An engine that counts against `limits`, which other engines (the other interface) share.
    pub fn with_limits(pool: PgPool, writes_enabled: bool, limits: Arc<Limits>) -> Self {
        Self {
            pool,
            limits,
            writes_enabled,
            remote_workers: false,
        }
    }

    /// An engine for one interface with the budget and switches that all of them share.
    pub fn with_shared(pool: PgPool, writes_enabled: bool, shared: &Shared) -> Self {
        Self {
            remote_workers: shared.remote_workers,
            ..Self::with_limits(pool, writes_enabled, shared.limits.clone())
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The four keys of plan item 19: the instance switch, a `read_write` token, a project role of at least
    /// standard, and a global role that is not auditor.
    fn check_write(&self, caller: &Caller, access: &ProjectAccess) -> Result<(), ToolFailure> {
        let is_auditor =
            !caller.is_global_admin && caller.global_role.as_deref() == Some("auditor");
        let allowed = self.writes_enabled
            && caller.scope.allows_writes()
            && access.role.allows(Role::Standard)
            && !is_auditor;
        if allowed {
            Ok(())
        } else {
            Err(ToolFailure::Forbidden)
        }
    }

    /// Runs `body` for `caller`. `surface` and `operation` name the audit action.
    pub async fn call<F, Fut>(
        &self,
        caller: &Caller,
        surface: Surface,
        operation: &str,
        kind: Kind,
        project: Option<&str>,
        body: F,
    ) -> Result<Value, ToolFailure>
    where
        F: FnOnce(Scope) -> Fut,
        Fut: Future<Output = Result<Value, ToolFailure>>,
    {
        let work = self.call_and_audit(caller, surface, operation, kind, project, body);
        match caller.origin.clone() {
            Some(origin) => with_origin(origin, work).await,
            None => work.await,
        }
    }

    async fn call_and_audit<F, Fut>(
        &self,
        caller: &Caller,
        surface: Surface,
        operation: &str,
        kind: Kind,
        project: Option<&str>,
        body: F,
    ) -> Result<Value, ToolFailure>
    where
        F: FnOnce(Scope) -> Fut,
        Fut: Future<Output = Result<Value, ToolFailure>>,
    {
        let Some(_slot) = self.limits.admit(&caller.public_id, kind == Kind::Write) else {
            tracing::warn!(operation, token = %caller.public_id, surface = surface.as_str(), "rate limit reached");
            return Err(ToolFailure::RateLimited);
        };
        let (project_id, outcome) = self.execute(caller, kind, project, body).await;
        let code = outcome
            .as_ref()
            .err()
            .map_or("ok", |failure| failure.code());
        let audited = record_audit_event(
            &self.pool,
            Some(caller.user_id),
            project_id,
            &format!("{}.{operation}", surface.as_str()),
            &format!("{} {code}", caller.public_id),
        )
        .await;
        if let Err(error) = audited {
            tracing::error!(%error, operation, "call could not be audited, so it returns nothing");
            return Err(ToolFailure::Internal);
        }
        outcome
    }

    async fn execute<F, Fut>(
        &self,
        caller: &Caller,
        kind: Kind,
        project: Option<&str>,
        body: F,
    ) -> (Option<i64>, Result<Value, ToolFailure>)
    where
        F: FnOnce(Scope) -> Fut,
        Fut: Future<Output = Result<Value, ToolFailure>>,
    {
        let access = match project {
            Some(slug) => match resolve_project(&self.pool, caller, slug).await {
                Ok(access) => Some(access),
                Err(failure) => return (None, Err(failure)),
            },
            None => None,
        };
        let project_id = access.as_ref().map(|access| access.project.id);
        if kind == Kind::Write {
            let checked = match access.as_ref() {
                Some(access) => self.check_write(caller, access),
                None => Err(ToolFailure::Internal),
            };
            if let Err(failure) = checked {
                tracing::info!(token = %caller.public_id, "write refused");
                return (project_id, Err(failure));
            }
        }
        let scope = Scope {
            pool: self.pool.clone(),
            caller: caller.clone(),
            project: access,
            remote_workers: self.remote_workers,
        };
        (project_id, body(scope).await)
    }
}
