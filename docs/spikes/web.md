# Spike M0(c): Askama + htmx + strict CSP page skeleton

Crate: `crates/limes-web` (library only, no server binary yet).

## Versions
- axum 0.8.9, askama 0.16.1, tower-http 0.7.1 (`fs`, `limit`), tower 0.5.3 and http-body-util (tests only).
- htmx 2.0.11 (0BSD), vendored as `static/htmx.min.js` from the official npm tarball. The tarball's sha512
  matched the registry `dist.integrity`; both hashes are recorded in `static/README.md`.
- `askama_web` was not needed: `Template::render()` into `Html(String)` is five lines and keeps one dependency less.

## Organisation
- `templates/base.html` is the layout (`title` and `content` blocks); pages `{% extends %}` it.
  `overview.html` is the page, `greeting.html` is the htmx fragment (no layout, no `<html>`).
- `src/pages.rs`: routes, view-model structs, `render()`. `src/security.rs`: Host allow-list and headers.
- Layer order (outer to inner): security headers, Host check, body limit (64 KiB), routes. Rejections
  (400, 421, 413) therefore carry the security headers too.
- Headers: the exact CSP of the task, nosniff, `Referrer-Policy: same-origin` (`no-referrer` makes browsers send `Origin: null`), COOP `same-origin`,
  restrictive Permissions-Policy, `Cache-Control: no-store` on `text/html` only (assets stay cacheable).
- Host: port stripped, case-insensitive, exact match against the list, no wildcard. Missing or unparsable is 400,
  unknown is 421.
- Tests (11): headers on page, fragment and assets; exact CSP; no inline script, `<style>`, `style=` or `on*=`;
  fragment is not a document; Host rejection; hostile input escaped (unit test on the template and via the route);
  name length cap; body limit.

## Pitfalls
- htmx injects an inline `<style>` for indicators and reads config from `<meta name="htmx-config">`. The meta sets
  `includeIndicatorStyles:false`, `allowEval:false`, `allowScriptTags:false`, `selfRequestsOnly:true`, which keeps
  `style-src 'self'` and `script-src 'self'` valid. Indicator styling must live in our own CSS.
- Askama escapes `<`, `>`, `"`, `'`, `&` as numeric entities (`&#60;`, `&#34;`, `&#39;`), so tests must match those
  forms, not `&lt;`.
- Template path: Askama resolves `path = "..."` against the crate-local `templates/` directory (not the workspace
  root as ARCHITECTURE-PLAN §2 sketches); the plan layout should be adjusted to `crates/limes-web/templates`.
  Templates are compile-time inputs, so editing one recompiles the crate.
- `ServeDir` is anchored with `CARGO_MANIFEST_DIR`, fine for dev and tests; production needs a configured path or
  embedded assets (decide in M1).
- Compile time: axum + askama + tower-http added about 10 s to a clean build of the crate. Cargo.lock now holds
  tower-http 0.6 (via reqwest) and 0.7; `cargo deny` duplicate policy may need a skip entry.

## Go / no-go
GO. The stack meets the CSP with no inline code, escaping is on by default, and the header, Host and body-limit
layers are small and testable with `oneshot` without network. Open items for M1: asset path config, CSRF token,
the `|safe` CI grep from the plan.
