use crate::transport::{HttpTransport, MAX_RESPONSE_BYTES, TransportError};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openidconnect::core::{
    CoreClient, CoreJsonWebKeySet, CoreJwsSigningAlgorithm, CoreProviderMetadata, CoreResponseType,
};
use openidconnect::http::{Request, Response};
use openidconnect::{
    AuthenticationFlow, AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret,
    ConfigurationError, CsrfToken, DiscoveryError, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RequestTokenError,
    TokenResponse, url::Url,
};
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
}

pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_url: String,
}

/// The values to keep server-side between the redirect and the callback. Single use: [`OidcProvider::complete`]
/// consumes it.
pub struct PendingLogin {
    state: CsrfToken,
    nonce: Nonce,
    pkce_verifier: PkceCodeVerifier,
}

/// Who the provider says signed in. Only meaningful for a token that passed every check.
#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
}

pub struct OidcProvider<T> {
    transport: T,
    client: Client,
    client_id: ClientId,
}

impl<T: HttpTransport> OidcProvider<T> {
    /// Runs discovery (which also fetches the key set) and checks what the provider published.
    pub async fn discover(transport: T, settings: OidcSettings) -> Result<Self, OidcError> {
        let issuer = IssuerUrl::new(settings.issuer)
            .map_err(|_| OidcError::Settings("issuer is not a url"))?;
        let redirect_url = RedirectUrl::new(settings.redirect_url)
            .map_err(|_| OidcError::Settings("redirect url is not a url"))?;
        let http = |request| call(&transport, request);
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
        let http = |request| call(&self.transport, request);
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
        Ok(Identity {
            issuer: claims.issuer().to_string(),
            subject: claims.subject().to_string(),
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
