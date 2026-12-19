# Security model

What is built, and how it is protected.

- **Outbound requests (SSRF).** `limes-net` allows http(s) only, no URL credentials, no internal names (single
  label, `.local`, `.internal`, ...), and requires every resolved address to be public. Reserved ranges include
  private, loopback, link-local, IPv4-mapped, NAT64 (`64:ff9b::/96`), 6to4, Teredo and unique-local; only IPv6
  `2000::/3` is accepted. Connections are pinned to the vetted address, redirects are not followed, TLS
  verification is always on.
- **Scope gate.** Before each scan stage the worker re-checks the assets: they must be in the project, have a
  scannable scope tier, be a domain or host, and resolve to public addresses only. Any failure, including a DNS
  error, refuses the job (fail closed). Scanners run as subprocesses with argument arrays, an explicit environment
  and absolute binary paths.
- **Network scanner (groma).** groma runs only as `groma scan --safe --offline` (a unit test asserts both flags in every
  argv, and that `--auth`, `--compliance`, `--webhook` and the flags that enable credentialed audits or default-credential
  checks can never be built). `--safe` skips default-credential checks, SNMP community guessing, the other UDP probes,
  active YAML probes, client-first service probes, SMB negotiate and the FTP anonymous-login check; limited to banner
  reads, HTTP GETs and TLS handshakes. `--offline` means no NVD lookups and no automatic check updates from the worker.
  Limes never runs default-credential checks and never passes credentials to groma. Targets are the addresses vetted by
  the scope gate (public only), never hostnames groma would resolve itself. groma's report is read from the job directory
  only if it is a regular file of at most 16 MiB, parsed whole, bounded and sanitised like every other tool output.
  nmap, when the fallback is enabled, runs `-n -Pn -sV` on the open ports groma could not identify, with no scripts.
- **Secrets at rest.** The secret key file (base64, 32 bytes) is required at start-up; config refuses placeholders
  and weak keys and redacts secrets in `Debug`. `limes-crypto` provides AES-256-GCM sealing with key ids; the
  login form's CSRF token is signed with a key derived from the secret key.
- **Passwords and sessions.** Argon2id (19 MiB, 2 iterations), constant-time-style verification for unknown users,
  login throttling per address, username and network. Session ids are stored hashed; idle timeout 12 h, absolute
  7 days; a password reset ends the user's sessions. CSRF tokens on state-changing requests, Host allow-list, CSP
  and other hardening headers, `__Host-` Secure cookie off loopback.
- **Roles.** Per-project `read_only` < `standard` < `admin`, plus a global admin. Every route declares a policy and
  every project query is scoped by project; unauthorized access is denied by default.
- **Audit.** `audit_events` is append-only (a database trigger refuses updates and deletes). Recorded: logins and
  failures, user creation, password resets, asset changes, finding changes, membership changes.
- **Container.** Non-root, read-only root filesystem, all capabilities dropped, no-new-privileges, no Python or
  shell tooling beyond the base image, Postgres not published to the host, HTTP bound to loopback by default.

## Out of scope / not built
OIDC login and the MCP server are not enabled in the running server; there is no per-worker identity, no remote
workers, no automatic data retention, and no WAF or header-read timeout (put a reverse proxy in front, see
`docs/web-deployment.md`). Scan targets are third-party systems: only scan assets you are authorised to test.
The container isolates the scanners from the host but a compromised scanner can still reach the network the
worker can reach; run the worker on a network without access to internal services.

## Verifying alert webhooks

Every webhook request carries three headers: `x-limes-timestamp` (Unix seconds of this attempt), `x-limes-delivery`
(the delivery id, the same across retries) and `x-limes-signature` (`sha256=` and the hex HMAC-SHA256 of the string
`{timestamp}.{delivery}.{body}` under the integration's signing secret, which must be at least 32 characters).
A receiver must recompute the signature over the raw body with a constant-time comparison, reject a timestamp more
than 5 minutes from its own clock, and remember delivery ids it has already processed for that long, so a captured
request cannot be replayed. The endpoint URL and the signing secret are stored encrypted and never shown again.
