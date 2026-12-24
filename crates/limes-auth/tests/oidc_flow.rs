//! The whole code flow against canned provider responses and locally generated keys; no network.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, KeyInit, Mac};
use limes_auth::{
    ClaimMapping, HttpTransport, Identity, OidcError, OidcProvider, OidcSettings, TransportError,
};
use openidconnect::http::{Request, Response};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as EcSignature, SigningKey as EcKey};
use p256::elliptic_curve::Generate;

use rsa::PrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigner;
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const ISSUER: &str = "https://idp.example.com";
const CLIENT_ID: &str = "limes-client";
const CLIENT_SECRET: &str = "client-secret-for-tests";

struct Canned(Mutex<HashMap<String, Vec<u8>>>);

impl Canned {
    fn new(discovery: Vec<u8>, jwks: &Value) -> Self {
        let canned = Self(Mutex::default());
        canned.set("/.well-known/openid-configuration", discovery);
        canned.set("/jwks", jwks.to_string().into_bytes());
        canned
    }

    fn set(&self, path: &str, body: Vec<u8>) {
        self.0
            .lock()
            .unwrap()
            .insert(format!("{ISSUER}{path}"), body);
    }
}

impl HttpTransport for &Canned {
    async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, TransportError> {
        let body = self
            .0
            .lock()
            .unwrap()
            .get(&request.uri().to_string())
            .cloned();
        let body = body.ok_or(TransportError::Refused("no canned response"))?;
        Ok(Response::new(body))
    }
}

fn discovery_document() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/authorize"),
        "token_endpoint": format!("{ISSUER}/token"),
        "jwks_uri": format!("{ISSUER}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
    })
}

fn rsa_key(bits: usize) -> &'static PrivateKey {
    static KEYS: OnceLock<Mutex<HashMap<usize, &'static PrivateKey>>> = OnceLock::new();
    let mut keys = KEYS.get_or_init(Mutex::default).lock().unwrap();
    keys.entry(bits)
        .or_insert_with(|| Box::leak(Box::new(PrivateKey::new(&mut rand::rng(), bits).unwrap())))
}

fn rsa_jwks(key: &PrivateKey) -> Value {
    json!({"keys": [{
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
        "n": B64.encode(key.n().to_be_bytes()), "e": B64.encode(key.e().to_be_bytes()),
    }]})
}

fn ec_jwks(key: &EcKey) -> Value {
    let point = key.verifying_key().to_sec1_point(false);
    json!({"keys": [{
        "kty": "EC", "use": "sig", "alg": "ES256", "kid": "k1", "crv": "P-256",
        "x": B64.encode(point.x().unwrap()), "y": B64.encode(point.y().unwrap()),
    }]})
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims(nonce: &str) -> Value {
    json!({
        "iss": ISSUER, "sub": "user-1", "aud": CLIENT_ID,
        "exp": now() + 300, "iat": now(), "nonce": nonce,
    })
}

fn jwt(alg: &str, claims: &Value, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    let header = json!({"alg": alg, "typ": "JWT", "kid": "k1"});
    let signing_input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let signature = sign(signing_input.as_bytes());
    format!("{signing_input}.{}", B64.encode(signature))
}

fn rs256(key: &PrivateKey, claims: &Value) -> String {
    jwt("RS256", claims, |input| {
        RsaSigner::<Sha256>::new(key.clone()).sign(input).to_vec()
    })
}

fn es256(key: &EcKey, claims: &Value) -> String {
    jwt("ES256", claims, |input| {
        let signature: EcSignature = key.sign(input);
        signature.to_bytes().to_vec()
    })
}

fn hs256(claims: &Value) -> String {
    jwt("HS256", claims, |input| {
        let mut mac = Hmac::<Sha256>::new_from_slice(CLIENT_SECRET.as_bytes()).unwrap();
        mac.update(input);
        mac.finalize().into_bytes().to_vec()
    })
}

fn unsigned(claims: &Value) -> String {
    jwt("none", claims, |_| Vec::new())
}

fn query(url: &openidconnect::url::Url, name: &str) -> String {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .unwrap()
        .1
        .into_owned()
}

/// What the canned provider serves for one login attempt.
struct Scenario {
    discovery: Vec<u8>,
    jwks: Value,
}

impl Scenario {
    fn rsa() -> Self {
        Self::with_jwks(rsa_jwks(rsa_key(2048)))
    }

    fn with_jwks(jwks: Value) -> Self {
        Self {
            discovery: discovery_document().to_string().into_bytes(),
            jwks,
        }
    }

    /// Discovers, begins and completes a login; `id_token` builds the token from the nonce of the request.
    async fn login(self, id_token: impl FnOnce(&str) -> String) -> Result<Identity, OidcError> {
        self.login_with(Default::default(), id_token).await
    }

    async fn login_with(
        self,
        mapping: ClaimMapping,
        id_token: impl FnOnce(&str) -> String,
    ) -> Result<Identity, OidcError> {
        let canned = Canned::new(self.discovery, &self.jwks);
        let settings = OidcSettings {
            issuer: ISSUER.into(),
            client_id: CLIENT_ID.into(),
            client_secret: Some(CLIENT_SECRET.into()),
            redirect_url: "https://limes.example.com/callback".into(),
            extra_scopes: vec!["groups".into()],
            groups_claim: Some("groups".into()),
            claims: mapping,
        };
        let provider = OidcProvider::discover(&canned, settings).await?;
        let (url, pending) = provider.begin();
        assert_eq!(query(&url, "code_challenge_method"), "S256");
        let token_response = json!({
            "access_token": "at", "token_type": "Bearer", "expires_in": 3600,
            "id_token": id_token(&query(&url, "nonce")),
        });
        canned.set("/token", token_response.to_string().into_bytes());
        provider
            .complete(pending, &query(&url, "state"), "code".into())
            .await
    }
}

async fn rsa_login(edit_claims: impl FnOnce(&mut Value)) -> Result<Identity, OidcError> {
    Scenario::rsa()
        .login(|nonce| {
            let mut claims = claims(nonce);
            edit_claims(&mut claims);
            rs256(rsa_key(2048), &claims)
        })
        .await
}

fn expected_identity() -> Identity {
    Identity {
        issuer: ISSUER.into(),
        subject: "user-1".into(),
        email: None,
        email_verified: false,
        name: None,
        groups: Vec::new(),
        are_groups_omitted: false,
    }
}

#[tokio::test]
async fn a_valid_rs256_token_passes() {
    assert_eq!(rsa_login(|_| {}).await.unwrap(), expected_identity());
}

#[tokio::test]
async fn groups_are_read_from_the_configured_claim_only() {
    for (claim, value, wanted) in [
        ("groups", json!(["a", 7, "b c"]), vec!["a", "b c"]),
        ("groups", json!("only"), vec!["only"]),
        ("groups", json!({"a": true}), vec![]),
        ("roles", json!(["a"]), vec![]),
    ] {
        let identity = rsa_login(|claims| claims[claim] = value).await.unwrap();
        assert_eq!(identity.groups, wanted);
        assert!(!identity.are_groups_omitted);
    }
    let elsewhere = rsa_login(|claims| claims["_claim_names"] = json!({"groups": "src1"}))
        .await
        .unwrap();
    assert!(elsewhere.groups.is_empty() && elsewhere.are_groups_omitted);
}

#[tokio::test]
async fn a_valid_es256_token_passes() {
    let key = EcKey::generate();
    let identity = Scenario::with_jwks(ec_jwks(&key))
        .login(|nonce| es256(&key, &claims(nonce)))
        .await
        .unwrap();
    assert_eq!(identity, expected_identity());
}

#[tokio::test]
async fn hs256_signed_with_the_client_secret_is_refused() {
    let result = Scenario::rsa().login(|nonce| hs256(&claims(nonce))).await;
    assert!(matches!(result, Err(OidcError::IdToken(_))));
}

#[tokio::test]
async fn alg_none_is_refused() {
    let result = Scenario::rsa()
        .login(|nonce| unsigned(&claims(nonce)))
        .await;
    assert!(matches!(result, Err(OidcError::IdToken(_))));
}

#[tokio::test]
async fn a_token_signed_by_another_key_is_refused() {
    let result = Scenario::rsa()
        .login(|nonce| rs256(rsa_key(1024), &claims(nonce)))
        .await;
    assert!(matches!(result, Err(OidcError::IdToken(_))));
}

#[tokio::test]
async fn the_wrong_issuer_is_refused() {
    let result = rsa_login(|claims| claims["iss"] = json!("https://evil.example.com")).await;
    assert!(matches!(result, Err(OidcError::IdToken(_))));
}

#[tokio::test]
async fn the_wrong_audience_is_refused() {
    let result = rsa_login(|claims| claims["aud"] = json!("another-client")).await;
    assert!(matches!(result, Err(OidcError::IdToken(_))));
}

#[tokio::test]
async fn a_missing_or_wrong_nonce_is_refused() {
    let wrong = rsa_login(|claims| claims["nonce"] = json!("not-the-nonce")).await;
    let missing = rsa_login(|claims| {
        claims.as_object_mut().unwrap().remove("nonce");
    })
    .await;
    assert!(matches!(wrong, Err(OidcError::IdToken(_))));
    assert!(matches!(missing, Err(OidcError::IdToken(_))));
}

#[tokio::test]
async fn an_expired_token_is_refused() {
    let result = rsa_login(|claims| claims["exp"] = json!(now() - 10)).await;
    assert!(matches!(result, Err(OidcError::IdToken(_))));
}

#[tokio::test]
async fn several_audiences_need_an_azp_equal_to_the_client_id() {
    let audiences = json!([CLIENT_ID, "other-api"]);
    let without_azp = rsa_login(|claims| claims["aud"] = audiences.clone()).await;
    assert!(matches!(without_azp, Err(OidcError::Audience(_))));

    let wrong_azp = rsa_login(|claims| {
        claims["aud"] = audiences.clone();
        claims["azp"] = json!("other-client");
    })
    .await;
    assert!(matches!(wrong_azp, Err(OidcError::Audience(_))));

    let right_azp = rsa_login(|claims| {
        claims["aud"] = audiences.clone();
        claims["azp"] = json!(CLIENT_ID);
    })
    .await;
    assert_eq!(right_azp.unwrap(), expected_identity());
}

#[tokio::test]
async fn a_short_rsa_key_in_the_key_set_is_refused() {
    let result = Scenario::with_jwks(rsa_jwks(rsa_key(1024)))
        .login(|_| String::new())
        .await;
    assert!(matches!(result, Err(OidcError::Keys(_))));
}

#[tokio::test]
async fn an_oversized_discovery_document_is_refused() {
    let mut document = discovery_document();
    document["padding"] = json!("x".repeat(40 * 1024));
    let scenario = Scenario {
        discovery: document.to_string().into_bytes(),
        jwks: rsa_jwks(rsa_key(2048)),
    };
    let result = scenario.login(|_| String::new()).await;
    assert!(matches!(result, Err(OidcError::Discovery(_))));
}

#[tokio::test]
async fn a_discovery_document_for_another_issuer_is_refused() {
    let mut document = discovery_document();
    document["issuer"] = json!("https://evil.example.com");
    let scenario = Scenario {
        discovery: document.to_string().into_bytes(),
        jwks: rsa_jwks(rsa_key(2048)),
    };
    let result = scenario.login(|_| String::new()).await;
    assert!(matches!(result, Err(OidcError::Discovery(_))));
}

#[tokio::test]
async fn a_cleartext_endpoint_in_discovery_is_refused() {
    let mut document = discovery_document();
    document["authorization_endpoint"] = json!("http://idp.example.com/authorize");
    let scenario = Scenario {
        discovery: document.to_string().into_bytes(),
        jwks: rsa_jwks(rsa_key(2048)),
    };
    let result = scenario.login(|_| String::new()).await;
    assert!(matches!(result, Err(OidcError::Metadata(_))));
}

#[tokio::test]
async fn a_callback_with_the_wrong_state_is_refused_before_any_token_call() {
    let canned = Canned::new(
        discovery_document().to_string().into_bytes(),
        &rsa_jwks(rsa_key(2048)),
    );
    let settings = OidcSettings {
        issuer: ISSUER.into(),
        client_id: CLIENT_ID.into(),
        client_secret: None,
        redirect_url: "https://limes.example.com/callback".into(),
        extra_scopes: Vec::new(),
        groups_claim: None,
        claims: Default::default(),
    };
    let provider = OidcProvider::discover(&canned, settings).await.unwrap();
    let (_, pending) = provider.begin();
    let result = provider
        .complete(pending, "forged-state", "code".into())
        .await;
    assert!(matches!(result, Err(OidcError::StateMismatch)));
}

#[tokio::test]
async fn email_claims_are_passed_on_and_unverified_by_default() {
    let verified = rsa_login(|claims| {
        claims["email"] = json!("user@example.org");
        claims["email_verified"] = json!(true);
    })
    .await
    .unwrap();
    assert_eq!(verified.email.as_deref(), Some("user@example.org"));
    assert!(verified.email_verified);

    let unmarked = rsa_login(|claims| claims["email"] = json!("user@example.org"))
        .await
        .unwrap();
    assert!(!unmarked.email_verified);
}

#[tokio::test]
async fn an_oversized_subject_is_refused() {
    let result = rsa_login(|claims| claims["sub"] = json!("s".repeat(256))).await;
    assert!(matches!(result, Err(OidcError::Claim(_))));
    let longest = rsa_login(|claims| claims["sub"] = json!("s".repeat(255))).await;
    assert!(longest.is_ok());
}

/// Signs in with `mapping`; the token carries `extra` on top of the usual claims.
async fn mapped_login(mapping: ClaimMapping, extra: Value) -> Identity {
    Scenario::rsa()
        .login_with(mapping, |nonce| {
            let mut claims = claims(nonce);
            for (key, value) in extra.as_object().unwrap() {
                claims[key.as_str()] = value.clone();
            }
            rs256(rsa_key(2048), &claims)
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn a_mapped_email_claim_is_verified_only_when_it_is_the_verified_address_or_trusted() {
    let mapping = |trust_email| ClaimMapping {
        email: Some("mail".into()),
        name: Some("nick".into()),
        trust_email,
    };
    let other = json!({"mail": "a@example.org", "email": "b@example.org", "email_verified": true,
                       "nick": " Ada\u{7} ", "name": "ignored"});
    let identity = mapped_login(mapping(false), other.clone()).await;
    assert_eq!(identity.email.as_deref(), Some("a@example.org"));
    assert!(!identity.email_verified);
    assert_eq!(identity.name.as_deref(), Some("Ada"));
    assert!(mapped_login(mapping(true), other).await.email_verified);

    let same = json!({"mail": "A@example.org", "email": "a@example.org", "email_verified": true});
    assert!(mapped_login(mapping(false), same).await.email_verified);

    // No mapped claim is no email, whatever is trusted.
    let missing = json!({"email": "a@example.org", "email_verified": true});
    let identity = mapped_login(mapping(true), missing).await;
    assert!(identity.email.is_none() && !identity.email_verified);
}
