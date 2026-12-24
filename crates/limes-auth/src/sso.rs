//! Single sign-on glue: a provider that is discovered lazily and refreshed periodically ([`OidcService`]), and the
//! rules that turn a verified provider identity into a local account ([`resolve_account`]).
//!
//! Account resolution order (plan section 7, item 10):
//! 1. an existing (issuer, subject) link;
//! 2. link an existing account by email, only when enabled, the provider says the email is verified, the domain is
//!    allowed, the account is active, is not a global admin and has no identity at this issuer yet;
//! 3. create an account, only when enabled and under the same email rules.
//!
//! Signing in never links to a global admin, and it promotes one only through the groups mapping ([`crate::groups`]),
//! which is off by default. A new account has no password, and without the mapping no global role and no project
//! membership, so it can see nothing until a project admin adds it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use limes_crypto::hash_token;
use limes_db::{DbError, account_links, oidc_identities, record_audit_event, users};
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::groups::{self, GroupMapping};
use crate::oidc::{
    Identity, OidcError, OidcProvider, OidcSettings, PendingLogin, ProviderEndpoints, StoredLogin,
};
use crate::transport::HttpTransport;

/// Provider metadata and keys are fetched again after this long, so a rotated signing key is picked up.
const DISCOVERY_MAX_AGE: Duration = Duration::from_secs(60 * 60);
const MAX_EMAIL_BYTES: usize = 254;
const MAX_USERNAME_BYTES: usize = 150;
const FALLBACK_USERNAME_HASH_CHARS: usize = 16;

const LOGIN_SUCCESS_ACTION: &str = "sso_login_success";
const LOGIN_FAILURE_ACTION: &str = "sso_login_failure";
const LINKED_ACTION: &str = "sso_account_linked";
/// The provider sent a pointer to the groups instead of the groups, so the user got no rights from them.
const GROUPS_OMITTED_ACTION: &str = "sso_groups_omitted";
const PROVISIONED_ACTION: &str = "sso_account_provisioned";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the web layer needs from an OpenID Connect provider, without the transport type.
pub trait SsoFlow: Send + Sync {
    /// The URL to send the browser to and the secrets to keep until the callback.
    fn begin(&self) -> BoxFuture<'_, Result<(String, StoredLogin), OidcError>>;
    fn complete(
        &self,
        stored: StoredLogin,
        returned_state: String,
        code: String,
    ) -> BoxFuture<'_, Result<Identity, OidcError>>;
}

struct Discovered<T> {
    at: Instant,
    provider: Arc<OidcProvider<T>>,
}

/// A provider that discovers itself on first use and again every hour. When a refresh fails the previous copy
/// keeps serving, so a short provider outage does not stop sign-ins that are already possible.
pub struct OidcService<T> {
    transport: T,
    settings: OidcSettings,
    discovered: Mutex<Option<Discovered<T>>>,
    refreshing: Mutex<()>,
}

impl<T: HttpTransport + Clone + Send + 'static> OidcService<T> {
    pub fn new(transport: T, settings: OidcSettings) -> Self {
        Self {
            transport,
            settings,
            discovered: Mutex::new(None),
            refreshing: Mutex::new(()),
        }
    }

    async fn cached(&self) -> Option<(Arc<OidcProvider<T>>, bool)> {
        let discovered = self.discovered.lock().await;
        discovered.as_ref().map(|current| {
            (
                current.provider.clone(),
                current.at.elapsed() < DISCOVERY_MAX_AGE,
            )
        })
    }

    /// The cache lock is only held to read or store the copy, never across the network, so a slow provider
    /// cannot block sign-ins that a cached copy can serve. One refresh runs at a time.
    async fn provider(&self) -> Result<Arc<OidcProvider<T>>, OidcError> {
        let stale = match self.cached().await {
            Some((provider, true)) => return Ok(provider),
            Some((provider, false)) => Some(provider),
            None => None,
        };
        let refresh = match (&stale, self.refreshing.try_lock()) {
            (_, Ok(guard)) => guard,
            (Some(provider), Err(_)) => return Ok(provider.clone()),
            (None, Err(_)) => self.refreshing.lock().await,
        };
        // Another caller may have finished the refresh while this one waited.
        if let Some((provider, true)) = self.cached().await {
            return Ok(provider);
        }
        let result = OidcProvider::discover(self.transport.clone(), self.settings.clone()).await;
        let outcome = match result {
            Ok(provider) => {
                let provider = Arc::new(provider);
                *self.discovered.lock().await = Some(Discovered {
                    at: Instant::now(),
                    provider: provider.clone(),
                });
                Ok(provider)
            }
            Err(error) => stale.ok_or(error),
        };
        drop(refresh);
        outcome
    }
}

impl<T: HttpTransport + Clone + Send + 'static> SsoFlow for OidcService<T> {
    fn begin(&self) -> BoxFuture<'_, Result<(String, StoredLogin), OidcError>> {
        Box::pin(async move {
            let (url, pending) = self.provider().await?.begin();
            Ok((url.to_string(), pending.into_stored()))
        })
    }

    fn complete(
        &self,
        stored: StoredLogin,
        returned_state: String,
        code: String,
    ) -> BoxFuture<'_, Result<Identity, OidcError>> {
        Box::pin(async move {
            self.provider()
                .await?
                .complete(PendingLogin::from_stored(stored), &returned_state, code)
                .await
        })
    }
}

/// Makes provider connections from settings that can change while the server runs. Every transport is one.
pub trait SsoConnector: Send + Sync {
    /// A sign-in flow; nothing is fetched until it is first used.
    fn connect(&self, settings: OidcSettings) -> Arc<dyn SsoFlow>;
    /// Fetches and checks the discovery document and key set. No secret is sent.
    fn discover(
        &self,
        settings: OidcSettings,
    ) -> BoxFuture<'_, Result<ProviderEndpoints, OidcError>>;
}

impl<T: HttpTransport + Clone + Send + Sync + 'static> SsoConnector for T {
    fn connect(&self, settings: OidcSettings) -> Arc<dyn SsoFlow> {
        Arc::new(OidcService::new(self.clone(), settings))
    }

    fn discover(
        &self,
        settings: OidcSettings,
    ) -> BoxFuture<'_, Result<ProviderEndpoints, OidcError>> {
        let transport = self.clone();
        Box::pin(async move {
            let provider = OidcProvider::discover(transport, settings).await?;
            Ok(provider.endpoints().clone())
        })
    }
}

/// The operator's choices for who may sign in through the provider.
#[derive(Debug, Clone, Default)]
pub struct SsoPolicy {
    pub link_by_email: bool,
    pub auto_provision: bool,
    /// Lowercase domains (exact match, no subdomains). Empty means any domain.
    pub allowed_email_domains: Vec<String>,
    /// Rights from the provider's groups; `None` when the mapping is off.
    pub groups: Option<GroupMapping>,
}

/// Why sign-in was refused. Shown to nobody; the audit log and logs get the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoDenied {
    UnknownAccount,
    AccountInactive,
    EmailNotVerified,
    EmailInvalid,
    DomainNotAllowed,
    EmailBelongsToAnotherAccount,
    PrivilegedAccount,
    AlreadyLinked,
    Conflict,
    Internal,
}

impl SsoDenied {
    pub fn code(self) -> &'static str {
        match self {
            Self::UnknownAccount => "unknown_account",
            Self::AccountInactive => "account_inactive",
            Self::EmailNotVerified => "email_not_verified",
            Self::EmailInvalid => "email_invalid",
            Self::DomainNotAllowed => "domain_not_allowed",
            Self::EmailBelongsToAnotherAccount => "email_in_use",
            Self::PrivilegedAccount => "privileged_account",
            Self::AlreadyLinked => "already_linked",
            Self::Conflict => "conflict",
            Self::Internal => "internal",
        }
    }
}

impl From<DbError> for SsoDenied {
    fn from(error: DbError) -> Self {
        match error {
            DbError::Conflict => Self::Conflict,
            _ => Self::Internal,
        }
    }
}

/// A plausible address: one `@`, non-empty local part and domain, printable ASCII-or-unicode without whitespace
/// or control characters, within the column limit.
pub(crate) fn email_parts(email: &str) -> Option<(&str, &str)> {
    if email.is_empty()
        || email.len() > MAX_EMAIL_BYTES
        || email.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let (local, domain) = email.rsplit_once('@')?;
    (!local.is_empty() && !domain.is_empty() && !local.contains('@')).then_some((local, domain))
}

/// The verified email to act on, after the domain allow-list.
fn usable_email<'a>(policy: &SsoPolicy, identity: &'a Identity) -> Result<&'a str, SsoDenied> {
    let email = identity.email.as_deref().ok_or(SsoDenied::EmailInvalid)?;
    if !identity.email_verified {
        return Err(SsoDenied::EmailNotVerified);
    }
    let (_, domain) = email_parts(email).ok_or(SsoDenied::EmailInvalid)?;
    if !policy.allowed_email_domains.is_empty()
        && !policy
            .allowed_email_domains
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(domain))
    {
        return Err(SsoDenied::DomainNotAllowed);
    }
    Ok(email)
}

/// `users.username` allows letters, digits and `_ . @ + -`.
fn username_for(email: &str, identity: &Identity) -> String {
    let fits = email.len() <= MAX_USERNAME_BYTES
        && email
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@+-".contains(&byte));
    if fits {
        return email.to_owned();
    }
    let digest = hash_token(&format!("{}\0{}", identity.issuer, identity.subject));
    format!("sso-{}", &digest[..FALLBACK_USERNAME_HASH_CHARS])
}

/// Resolves the provider identity to an active local account, linking or creating one only as the policy allows.
/// Success and refusal are both written to the audit log (a refusal with its reason code).
pub async fn resolve_account(
    pool: &PgPool,
    policy: &SsoPolicy,
    identity: &Identity,
) -> Result<users::User, SsoDenied> {
    match resolve(pool, policy, identity).await {
        Ok((user, how)) => {
            if let Some(mapping) = &policy.groups {
                if identity.are_groups_omitted {
                    record_audit_event(
                        pool,
                        Some(user.id),
                        None,
                        GROUPS_OMITTED_ACTION,
                        &user.username,
                    )
                    .await?;
                }
                groups::apply(pool, mapping, &user, &identity.groups).await?;
            }
            if let Some(name) = &identity.name {
                users::set_display_name(pool, user.id, name).await?;
            }
            record_audit_event(
                pool,
                Some(user.id),
                None,
                LOGIN_SUCCESS_ACTION,
                how.as_str(),
            )
            .await
            .map_err(|_| SsoDenied::Internal)?;
            Ok(user)
        }
        Err(reason) => {
            // The refusal is the answer; if the audit write also fails there is nothing more to do.
            let _ = record_audit_event(pool, None, None, LOGIN_FAILURE_ACTION, reason.code()).await;
            Err(reason)
        }
    }
}

#[derive(Clone, Copy)]
enum Resolution {
    Existing,
    Linked,
    Provisioned,
}

impl Resolution {
    fn as_str(self) -> &'static str {
        match self {
            Self::Existing => "existing",
            Self::Linked => "linked",
            Self::Provisioned => "provisioned",
        }
    }
}

async fn resolve(
    pool: &PgPool,
    policy: &SsoPolicy,
    identity: &Identity,
) -> Result<(users::User, Resolution), SsoDenied> {
    if let Some(user) =
        oidc_identities::find_user(pool, &identity.issuer, &identity.subject).await?
    {
        return if user.is_active {
            Ok((user, Resolution::Existing))
        } else {
            Err(SsoDenied::AccountInactive)
        };
    }
    if !policy.link_by_email && !policy.auto_provision {
        return Err(SsoDenied::UnknownAccount);
    }
    let email = usable_email(policy, identity)?;

    let existing = users::find_by_email(pool, email).await?;
    match existing {
        Some(user) if policy.link_by_email => link(pool, identity, user).await,
        Some(_) => Err(SsoDenied::EmailBelongsToAnotherAccount),
        None if policy.auto_provision => provision(pool, identity, email).await,
        None => Err(SsoDenied::UnknownAccount),
    }
}

async fn link(
    pool: &PgPool,
    identity: &Identity,
    user: users::User,
) -> Result<(users::User, Resolution), SsoDenied> {
    if !user.is_active {
        return Err(SsoDenied::AccountInactive);
    }
    if user.is_global_admin || users::global_role(pool, user.id).await?.is_some() {
        return Err(SsoDenied::PrivilegedAccount);
    }
    if oidc_identities::has_link_for_issuer(pool, user.id, &identity.issuer).await? {
        return Err(SsoDenied::AlreadyLinked);
    }
    let mut transaction = pool.begin().await.map_err(DbError::from)?;
    oidc_identities::link(
        &mut *transaction,
        user.id,
        &identity.issuer,
        &identity.subject,
    )
    .await?;
    record_audit_event(
        &mut *transaction,
        Some(user.id),
        None,
        LINKED_ACTION,
        "email",
    )
    .await?;
    // The account now signs in through the provider, so a password link still under way is void.
    account_links::delete_for_user(&mut *transaction, user.id).await?;
    transaction.commit().await.map_err(DbError::from)?;
    Ok((user, Resolution::Linked))
}

async fn provision(
    pool: &PgPool,
    identity: &Identity,
    email: &str,
) -> Result<(users::User, Resolution), SsoDenied> {
    let username = username_for(email, identity);
    let mut transaction = pool.begin().await.map_err(DbError::from)?;
    let user = users::create(
        &mut *transaction,
        &users::NewUser {
            username: &username,
            email: Some(email),
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await?;
    oidc_identities::link(
        &mut *transaction,
        user.id,
        &identity.issuer,
        &identity.subject,
    )
    .await?;
    record_audit_event(
        &mut *transaction,
        Some(user.id),
        None,
        PROVISIONED_ACTION,
        "auto",
    )
    .await?;
    transaction.commit().await.map_err(DbError::from)?;
    Ok((user, Resolution::Provisioned))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(email: Option<&str>, verified: bool) -> Identity {
        Identity {
            issuer: "https://idp.example.com".into(),
            subject: "sub-1".into(),
            email: email.map(str::to_owned),
            email_verified: verified,
            name: None,
            groups: Vec::new(),
            are_groups_omitted: false,
        }
    }

    fn policy(domains: &[&str]) -> SsoPolicy {
        SsoPolicy {
            link_by_email: true,
            auto_provision: true,
            allowed_email_domains: domains.iter().map(|d| (*d).to_owned()).collect(),
            groups: None,
        }
    }

    #[test]
    fn an_email_must_be_present_verified_and_in_an_allowed_domain() {
        let ok = identity(Some("a@example.org"), true);
        assert_eq!(usable_email(&policy(&[]), &ok), Ok("a@example.org"));
        assert_eq!(
            usable_email(&policy(&["example.org"]), &ok),
            Ok("a@example.org")
        );
        assert_eq!(
            usable_email(&policy(&["other.org"]), &ok),
            Err(SsoDenied::DomainNotAllowed)
        );
        // A suffix match must not pass: "evilexample.org" is not "example.org".
        let lookalike = identity(Some("a@evilexample.org"), true);
        assert_eq!(
            usable_email(&policy(&["example.org"]), &lookalike),
            Err(SsoDenied::DomainNotAllowed)
        );
        let unverified = identity(Some("a@example.org"), false);
        assert_eq!(
            usable_email(&policy(&[]), &unverified),
            Err(SsoDenied::EmailNotVerified)
        );
        assert_eq!(
            usable_email(&policy(&[]), &identity(None, true)),
            Err(SsoDenied::EmailInvalid)
        );
        for bad in [
            "",
            "no-at",
            "@example.org",
            "a@",
            "a b@example.org",
            "a@b@c.org",
        ] {
            assert_eq!(
                usable_email(&policy(&[]), &identity(Some(bad), true)),
                Err(SsoDenied::EmailInvalid),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn usernames_come_from_the_email_or_a_stable_hash() {
        let who = identity(None, false);
        assert_eq!(username_for("a.b+c@example.org", &who), "a.b+c@example.org");
        let odd = username_for("é@example.org", &who);
        assert!(odd.starts_with("sso-") && odd.len() == 4 + FALLBACK_USERNAME_HASH_CHARS);
        assert_eq!(odd, username_for("é@example.org", &who));
    }
}
