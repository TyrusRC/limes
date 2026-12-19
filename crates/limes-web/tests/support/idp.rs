//! A fake OpenID Connect provider that lives inside the test process. It answers the discovery document, the key
//! set and the token endpoint through `HttpTransport`, so the real flow code runs against it without a socket and
//! without relaxing any network rule: production code keeps using `GuardedTransport`, which refuses everything
//! this fake would need.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::http::{Request, Response, StatusCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use limes_auth::{HttpTransport, TransportError};
use rand_core::OsRng;
use rsa::{
    RsaPrivateKey,
    pkcs1v15::SigningKey,
    signature::{SignatureEncoding, Signer},
    traits::PublicKeyParts,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const ISSUER: &str = "https://idp.example.com";
pub const CLIENT_ID: &str = "limes-web";
pub const CLIENT_SECRET: &str = "client-secret-for-tests";
pub const REDIRECT_URL: &str = "https://limes.example.com/login/oidc/callback";

fn key(slot: usize) -> &'static RsaPrivateKey {
    static KEYS: OnceLock<[RsaPrivateKey; 2]> = OnceLock::new();
    &KEYS.get_or_init(|| {
        [
            RsaPrivateKey::new(&mut OsRng, 2048).unwrap(),
            RsaPrivateKey::new(&mut OsRng, 2048).unwrap(),
        ]
    })[slot]
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Grant {
    nonce: String,
    challenge: String,
    claims: Value,
}

/// How the next ID tokens are made wrong, if at all.
#[derive(Default)]
pub struct Sabotage {
    pub other_signing_key: bool,
    pub unsigned: bool,
    pub wrong_nonce: bool,
}

#[derive(Default)]
pub struct FakeIdp {
    grants: Mutex<HashMap<String, Grant>>,
    pub sabotage: Mutex<Sabotage>,
    pub token_requests: Mutex<Vec<String>>,
}

impl FakeIdp {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The user "signs in at the provider": remembers what the authorize URL asked for and returns the code the
    /// provider would put in the callback. `claims` are merged over the standard ones (for example `sub`, `email`).
    pub fn grant(&self, authorize_url: &str, claims: Value) -> String {
        assert!(authorize_url.starts_with(&format!("{ISSUER}/authorize?")));
        let query = authorize_url.split_once('?').unwrap().1;
        let param = |name: &str| {
            form_urlencoded::parse(query.as_bytes())
                .find(|(key, _)| key == name)
                .unwrap_or_else(|| panic!("authorize URL has no {name}"))
                .1
                .into_owned()
        };
        assert_eq!(param("response_type"), "code");
        assert_eq!(param("client_id"), CLIENT_ID);
        assert_eq!(param("redirect_uri"), REDIRECT_URL);
        assert_eq!(param("code_challenge_method"), "S256");
        let code = format!("code-{}", self.grants.lock().unwrap().len() + 1);
        self.grants.lock().unwrap().insert(
            code.clone(),
            Grant {
                nonce: param("nonce"),
                challenge: param("code_challenge"),
                claims,
            },
        );
        code
    }

    fn id_token(&self, grant: &Grant) -> String {
        let sabotage = self.sabotage.lock().unwrap();
        let mut claims = json!({
            "iss": ISSUER, "sub": "subject-1", "aud": CLIENT_ID,
            "exp": now() + 300, "iat": now(),
            "nonce": if sabotage.wrong_nonce { "not-the-nonce" } else { grant.nonce.as_str() },
        });
        for (name, value) in grant.claims.as_object().unwrap() {
            claims[name] = value.clone();
        }
        let alg = if sabotage.unsigned { "none" } else { "RS256" };
        let header = json!({"alg": alg, "typ": "JWT", "kid": "k1"});
        let signing_input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let signature = if sabotage.unsigned {
            Vec::new()
        } else {
            let signing_key = key(usize::from(sabotage.other_signing_key));
            SigningKey::<Sha256>::new(signing_key.clone())
                .sign(signing_input.as_bytes())
                .to_vec()
        };
        format!("{signing_input}.{}", B64.encode(signature))
    }

    fn token_endpoint(&self, body: &[u8]) -> Result<Response<Vec<u8>>, TransportError> {
        let form: HashMap<String, String> = form_urlencoded::parse(body)
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        let field = |name: &str| form.get(name).cloned().unwrap_or_default();
        let grant = self.grants.lock().unwrap().remove(&field("code"));
        let Some(grant) = grant else {
            return Ok(respond(
                StatusCode::BAD_REQUEST,
                &json!({"error": "invalid_grant"}),
            ));
        };
        let verifier_hash = B64.encode(Sha256::digest(field("code_verifier").as_bytes()));
        if field("grant_type") != "authorization_code"
            || field("redirect_uri") != REDIRECT_URL
            || verifier_hash != grant.challenge
        {
            return Ok(respond(
                StatusCode::BAD_REQUEST,
                &json!({"error": "invalid_grant"}),
            ));
        }
        self.token_requests.lock().unwrap().push(field("code"));
        Ok(respond(
            StatusCode::OK,
            &json!({
                "access_token": "access", "token_type": "Bearer", "expires_in": 3600,
                "id_token": self.id_token(&grant),
            }),
        ))
    }
}

fn respond(status: StatusCode, body: &Value) -> Response<Vec<u8>> {
    let mut response = Response::new(body.to_string().into_bytes());
    *response.status_mut() = status;
    response
}

#[derive(Clone)]
pub struct FakeTransport(pub Arc<FakeIdp>);

impl HttpTransport for FakeTransport {
    async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, TransportError> {
        let uri = request.uri().to_string();
        let path = uri
            .strip_prefix(ISSUER)
            .ok_or(TransportError::Refused("not the fake provider"))?;
        match (request.method().as_str(), path) {
            ("GET", "/.well-known/openid-configuration") => Ok(respond(
                StatusCode::OK,
                &json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/authorize"),
                    "token_endpoint": format!("{ISSUER}/token"),
                    "jwks_uri": format!("{ISSUER}/jwks"),
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                }),
            )),
            ("GET", "/jwks") => {
                let public = key(0);
                Ok(respond(
                    StatusCode::OK,
                    &json!({"keys": [{
                        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
                        "n": B64.encode(public.n().to_bytes_be()),
                        "e": B64.encode(public.e().to_bytes_be()),
                    }]}),
                ))
            }
            ("POST", "/token") => self.0.token_endpoint(request.body()),
            _ => Err(TransportError::Refused("no such fake endpoint")),
        }
    }
}
