use crate::transport::{HttpTransport, MAX_RESPONSE_BYTES, TransportError};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openidconnect::core::{
    CoreClient, CoreJsonWebKeySet, CoreJwsSigningAlgorithm, CoreProviderMetadata, CoreResponseType,
};
use openidconnect::http::{Request, Response};
use openidconnect::{
    AsyncHttpClient, AuthenticationFlow, AuthorizationCode, ClaimsVerificationError, ClientId,
    ClientSecret, ConfigurationError, CsrfToken, DiscoveryError, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    RequestTokenError, Scope, TokenResponse, url::Url,
};
use std::future::Future;
use std::pin::Pin;
use subtle::ConstantTimeEq;

const MIN_RSA_BITS: usize = 2048;
/// The only ID-token signature algorithms we accept; `none` and HS* are never in this list.
const ALLOWED_ALGORITHMS: [CoreJwsSigningAlgorithm; 2] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
];

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Messages are fixed text on purpose: they never carry tokens, codes or response bodies. The underlying error
/// stays available as the `source`.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("invalid OIDC settings: {0}")]
    Settings(&'static str),
    #[error("provider discovery failed")]
    Discovery(#[source] DiscoveryError<TransportError>),
    #[error("provider metadata refused: {0}")]
    Metadata(&'static str),
    #[error("provider key set refused: {0}")]
    Keys(&'static str),
    #[error("state does not match")]
    StateMismatch,
    #[error("token request failed")]
    TokenRequest(
        #[source]
        RequestTokenError<
            TransportError,
            openidconnect::StandardErrorResponse<openidconnect::core::CoreErrorResponseType>,
        >,
    ),
    #[error("provider has no token endpoint")]
    NoTokenEndpoint(#[source] ConfigurationError),
    #[error("token response has no ID token")]
    MissingIdToken,
    #[error("ID token refused")]
    IdToken(#[source] ClaimsVerificationError),
    #[error("ID token audience refused: {0}")]
    Audience(&'static str),
    #[error("ID token claim refused: {0}")]
    Claim(&'static str),
}

/// Longest `sub` and `iss` the database accepts (`oidc_identities`).
const MAX_SUBJECT_BYTES: usize = 255;
const MAX_ISSUER_BYTES: usize = 500;

#[derive(Clone)]
pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_url: String,
    /// Asked for on top of `openid`.
    pub extra_scopes: Vec<String>,
    /// The ID-token claim that lists the user's groups; `None` reads no groups.
    pub groups_claim: Option<String>,
    pub claims: ClaimMapping,
}

/// Which ID-token claims hold the email and the name, when they are not the standard `email` and `name`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimMapping {
    pub email: Option<String>,
    pub name: Option<String>,
    /// Treat the mapped email claim as verified. Without this a claim other than `email` counts as verified only
    /// when it holds the same address as `email` and the provider says that one is verified.
    pub trust_email: bool,
}

/// The endpoints a provider published in its discovery document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderEndpoints {
    pub authorization: String,
    pub token: String,
    pub jwks: String,
    pub userinfo: Option<String>,
}

/// Longest display name kept from the name claim.
const MAX_NAME_CHARS: usize = 200;

/// The values to keep server-side between the redirect and the callback. Single use: [`OidcProvider::complete`]
/// consumes it.
pub struct PendingLogin {
    state: CsrfToken,
    nonce: Nonce,
    pkce_verifier: PkceCodeVerifier,
}

/// The values of a [`PendingLogin`] as text, so they can be kept in a session row between the redirect and the
/// callback. They are secrets (the PKCE verifier and nonce): `Debug` shows nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredLogin {
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

impl std::fmt::Debug for StoredLogin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StoredLogin(..)")
    }
}

impl PendingLogin {
    pub fn into_stored(self) -> StoredLogin {
        StoredLogin {
            state: self.state.secret().clone(),
            nonce: self.nonce.secret().clone(),
            pkce_verifier: self.pkce_verifier.secret().clone(),
        }
    }

    pub fn from_stored(stored: StoredLogin) -> Self {
        Self {
            state: CsrfToken::new(stored.state),
            nonce: Nonce::new(stored.nonce),
            pkce_verifier: PkceCodeVerifier::new(stored.pkce_verifier),
        }
    }
}

/// Who the provider says signed in. Only meaningful for a token that passed every check. The email is the
/// provider's claim; it may be used only when `email_verified` is true.
#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    /// For display only; the provider's users can usually choose it.
    pub name: Option<String>,
    /// From the configured groups claim; empty when there is none.
    pub groups: Vec<String>,
    /// The provider left the groups out of the token and named another place to get them (Entra ID does this for
    /// members of many groups). `groups` is then empty although the user has groups.
    pub are_groups_omitted: bool,
}

pub struct OidcProvider<T> {
    transport: T,
    client: Client,
    client_id: ClientId,
    extra_scopes: Vec<Scope>,
    groups_claim: Option<String>,
    claims: ClaimMapping,
    endpoints: ProviderEndpoints,
}

impl<T: HttpTransport> OidcProvider<T> {
    pub fn endpoints(&self) -> &ProviderEndpoints {
        &self.endpoints
    }

    /// Runs discovery (which also fetches the key set) and checks what the provider published.
    pub async fn discover(transport: T, settings: OidcSettings) -> Result<Self, OidcError> {
        let issuer = IssuerUrl::new(settings.issuer)
            .map_err(|_| OidcError::Settings("issuer is not a url"))?;
        let redirect_url = RedirectUrl::new(settings.redirect_url)
            .map_err(|_| OidcError::Settings("redirect url is not a url"))?;
        let http = Guarded(&transport);
        let metadata = CoreProviderMetadata::discover_async(issuer, &http)
            .await
            .map_err(OidcError::Discovery)?;
        require_https(metadata.authorization_endpoint().url())?;
        require_https(metadata.jwks_uri().url())?;
        let token_endpoint = metadata
            .token_endpoint()
            .ok_or(OidcError::Metadata("no token endpoint"))?;
        require_https(token_endpoint.url())?;
        reject_weak_rsa_keys(metadata.jwks())?;
        let endpoints = ProviderEndpoints {
            authorization: metadata.authorization_endpoint().to_string(),
            token: token_endpoint.to_string(),
            jwks: metadata.jwks_uri().to_string(),
            userinfo: metadata.userinfo_endpoint().map(ToString::to_string),
        };

        let client_id = ClientId::new(settings.client_id);
        let client = CoreClient::from_provider_metadata(
            metadata,
            client_id.clone(),
            settings.client_secret.map(ClientSecret::new),
        )
        .set_redirect_uri(redirect_url);
        Ok(Self {
            transport,
            client,
            client_id,
            extra_scopes: settings.extra_scopes.into_iter().map(Scope::new).collect(),
            groups_claim: settings.groups_claim,
            claims: settings.claims,
            endpoints,
        })
    }

    /// The URL to send the browser to, and what to remember for the callback.
    pub fn begin(&self) -> (Url, PendingLogin) {
        let (challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = self
            .client
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scopes(self.extra_scopes.iter().cloned())
            .set_pkce_challenge(challenge)
            .url();
        (
            url,
            PendingLogin {
                state,
                nonce,
                pkce_verifier,
            },
        )
    }

    /// Handles the callback: checks `state`, exchanges the code and verifies the ID token.
    pub async fn complete(
        &self,
        pending: PendingLogin,
        returned_state: &str,
        code: String,
    ) -> Result<Identity, OidcError> {
        let state_matches: bool = pending
            .state
            .secret()
            .as_bytes()
            .ct_eq(returned_state.as_bytes())
            .into();
        if !state_matches {
            return Err(OidcError::StateMismatch);
        }
        let http = Guarded(&self.transport);
        let response = self
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(OidcError::NoTokenEndpoint)?
            .set_pkce_verifier(pending.pkce_verifier)
            .request_async(&http)
            .await
            .map_err(OidcError::TokenRequest)?;
        let id_token = response.id_token().ok_or(OidcError::MissingIdToken)?;
        let verifier = self
            .client
            .id_token_verifier()
            .set_allowed_algs(ALLOWED_ALGORITHMS)
            // The crate refuses extra audiences by default; we accept them only together with our own azp check.
            .set_other_audience_verifier_fn(|_| true);
        let claims = id_token
            .claims(&verifier, &pending.nonce)
            .map_err(OidcError::IdToken)?;
        self.check_authorized_party(
            claims.audiences().len(),
            claims.authorized_party().map(|party| party.as_str()),
        )?;
        let issuer = claims.issuer().to_string();
        let subject = claims.subject().to_string();
        if subject.is_empty() || subject.len() > MAX_SUBJECT_BYTES {
            return Err(OidcError::Claim("sub length"));
        }
        if issuer.len() > MAX_ISSUER_BYTES {
            return Err(OidcError::Claim("iss length"));
        }
        // The token's signature and claims are verified above, so its payload can be read again for claims the
        // crate does not know.
        let payload = payload_of(&id_token.to_string());
        let (groups, are_groups_omitted) = self
            .groups_claim
            .as_deref()
            .map(|claim| groups_in(&payload, claim))
            .unwrap_or_default();
        let standard_email = claims.email().map(|email| email.as_str().to_owned());
        let standard_verified = claims.email_verified().unwrap_or(false);
        let (email, email_verified) = match self.claims.email.as_deref() {
            None | Some("email") => (standard_email, standard_verified),
            Some(claim) => {
                let mapped = text_claim(&payload, claim);
                let is_verified = mapped.is_some()
                    && (self.claims.trust_email
                        || (standard_verified
                            && mapped
                                .as_deref()
                                .zip(standard_email.as_deref())
                                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))));
                (mapped, is_verified)
            }
        };
        let name = text_claim(&payload, self.claims.name.as_deref().unwrap_or("name"))
            .map(|name| {
                name.chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_NAME_CHARS)
                    .collect::<String>()
                    .trim()
                    .to_owned()
            })
            .filter(|name| !name.is_empty());
        Ok(Identity {
            issuer,
            subject,
            email,
            email_verified,
            name,
            groups,
            are_groups_omitted,
        })
    }

    /// The crate leaves `azp` to us: with several audiences it must be present, and whenever present it must be us.
    fn check_authorized_party(
        &self,
        audience_count: usize,
        authorized_party: Option<&str>,
    ) -> Result<(), OidcError> {
        match authorized_party {
            Some(party) if party == self.client_id.as_str() => Ok(()),
            Some(_) => Err(OidcError::Audience("azp is not this client")),
            None if audience_count > 1 => Err(OidcError::Audience("azp missing")),
            None => Ok(()),
        }
    }
}

/// Adapts a transport to the crate's HTTP client trait. A named type, not a closure, so the returned future is
/// `Send` for every lifetime (closures are not general enough for that).
struct Guarded<'a, T>(&'a T);

impl<'a, 'c, T: HttpTransport> AsyncHttpClient<'c> for Guarded<'a, T> {
    type Error = TransportError;
    type Future =
        Pin<Box<dyn Future<Output = Result<Response<Vec<u8>>, TransportError>> + Send + 'c>>;

    fn call(&'c self, request: Request<Vec<u8>>) -> Self::Future {
        Box::pin(call(self.0, request))
    }
}

/// One provider call: through the transport, with the response size capped again here so no transport can exceed it.
async fn call<T: HttpTransport>(
    transport: &T,
    request: Request<Vec<u8>>,
) -> Result<Response<Vec<u8>>, TransportError> {
    let response = transport.send(request).await?;
    if response.body().len() > MAX_RESPONSE_BYTES {
        return Err(TransportError::TooLarge);
    }
    Ok(response)
}

/// The claims of an already verified ID token.
fn payload_of(verified_token: &str) -> serde_json::Value {
    verified_token
        .split('.')
        .nth(1)
        .and_then(|part| URL_SAFE_NO_PAD.decode(part).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn text_claim(payload: &serde_json::Value, claim: &str) -> Option<String> {
    payload.get(claim)?.as_str().map(str::to_owned)
}

/// The groups a verified ID token names under `claim`: a list of texts, or one text. Anything else, or no such
/// claim, is no groups, which gives no rights. The second value is true when the token says that the claim exists but
/// was left out (`_claim_names`, OpenID Connect Core 5.6.2).
fn groups_in(payload: &serde_json::Value, claim: &str) -> (Vec<String>, bool) {
    match payload.get(claim) {
        Some(serde_json::Value::String(group)) => (vec![group.clone()], false),
        Some(serde_json::Value::Array(groups)) => (
            groups
                .iter()
                .filter_map(|group| group.as_str().map(str::to_owned))
                .collect(),
            false,
        ),
        _ => {
            let is_elsewhere = payload
                .get("_claim_names")
                .is_some_and(|names| names.get(claim).is_some());
            (Vec::new(), is_elsewhere)
        }
    }
}

fn require_https(url: &Url) -> Result<(), OidcError> {
    match url.scheme() {
        "https" => Ok(()),
        _ => Err(OidcError::Metadata("endpoints must be https")),
    }
}

/// The crate accepts any RSA modulus size, so we refuse the whole key set if it holds a weak key.
fn reject_weak_rsa_keys(keys: &CoreJsonWebKeySet) -> Result<(), OidcError> {
    for key in keys.keys() {
        let json = serde_json::to_value(key).map_err(|_| OidcError::Keys("unreadable key"))?;
        if json["kty"] != "RSA" {
            continue;
        }
        let bits = json["n"].as_str().and_then(modulus_bits).unwrap_or(0);
        if bits < MIN_RSA_BITS {
            return Err(OidcError::Keys("RSA key shorter than 2048 bits"));
        }
    }
    Ok(())
}

/// Bit length of a base64url big-endian modulus, ignoring leading zero bytes.
fn modulus_bits(encoded: &str) -> Option<usize> {
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let first = bytes.iter().position(|byte| *byte != 0)?;
    let leading_zero_bits = bytes[first].leading_zeros() as usize;
    Some((bytes.len() - first) * 8 - leading_zero_bits)
}
