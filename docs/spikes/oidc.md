# Spike: OIDC with `openidconnect` and the guarded HTTP layer

Crate `crates/limes-auth`; 15 flow tests plus 3 transport tests, none touch the network.

## Versions
- `openidconnect` 4.1.0 on `oauth2` 5.0.0, built with `default-features = false` (no reqwest client of its own).
- RSA verification inside the crate uses `rsa` 0.9.10, which carries RUSTSEC-2023-0071 (Marvin timing attack, no fix
  yet). `cargo audit`/`cargo deny` must ignore it explicitly, with this note as the reason. Verification uses only
  the public key, so the leaking operation (private-key decryption) is not reachable. `cargo deny` was not
  available here, so the licence and advisory checks were not run.

## Outbound HTTP
`HttpTransport` is a small trait; `GuardedTransport` implements it with `limes-net`: https only, public addresses
only, pinned connection, no redirects, 10 s deadline, 32 KB cap. The crate's `AsyncHttpClient` is a closure over the
trait, so discovery, JWKS and token calls all pass through it. `limes-net` gained `pinned_post` (same rules as
`pinned_get`) because the token endpoint needs a POST form body. `call` re-checks the 32 KB cap after any transport.

## What the crate verifies for us
Issuer exact match (token and discovery document), `aud` contains the client id, signature against the JWKS key
chosen by `kid` and algorithm, `exp`, nonce (constant time, missing nonce refused), PKCE S256 challenge generation,
JWE refused, HS* refused for public clients.

## What we add
- Algorithms limited to RS256 and ES256 (`alg: none` and HS256 are refused, including HS256 signed with our own
  client secret).
- RSA modulus >= 2048 bits: the crate never checks; we scan the JWKS after discovery and refuse the whole set.
- Responses capped at 32 KB, discovery endpoints must be https, `state` compared in constant time before the code is
  exchanged, single-use `PendingLogin`.
- `azp`: the crate ignores it and rejects extra audiences by default. We accept extra audiences only with our own
  check: `azp` required when `aud` has several entries, and equal to the client id whenever present.

## Pitfalls
- The key set is fetched once, at discovery. Production needs a refresh on an unknown `kid` (rate limited) and
  periodic re-discovery; the spike does not have it.
- No clock leeway (invariant 8 wants 60 s) and no `nbf`/`iat` bounds: the crate checks `exp` strictly; add leeway
  through `set_time_fn` and an `iat` verifier.
- `at_hash` is not checked; the access token is not used for anything yet.
- The `crit` header and `jwk`/`jku`/`x5u` handling are not covered by tests; the crate ignores the key-bearing
  headers, but `crit` support must be confirmed before M1.
- Typed errors from the crate are kept as `source` only; display text is fixed so logs never carry token content.
- `JsonWebKeySet` parsing silently drops keys it cannot read, so a malformed weak key is dropped, not rejected.
- A plain `GuardedTransport` test against a real TLS server is not in this spike (needs a certificate fixture).

## Verdict
GO. The crate does the protocol work and its HTTP and algorithm hooks are enough to enforce our rules; the extra
checks are about 60 lines. Open items for M1: key refresh, clock leeway, `crit`, advisory ignore for `rsa`.
