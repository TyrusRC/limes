# Security model

What is built, and how it is protected.

- **Outbound requests (SSRF).** `limes-net` allows http(s) only, no URL credentials, no internal names (single
  label, `.local`, `.internal`, ...), and requires every resolved address to be public. Reserved ranges include
  private, loopback, link-local, IPv4-mapped, NAT64 (`64:ff9b::/96`), 6to4, Teredo and unique-local; only IPv6
  `2000::/3` is accepted. Connections are pinned to the vetted address, redirects are not followed, TLS
  verification is always on.
- **Scope gate.** Before each scan stage the worker re-checks the assets: they must be in the project, have a
  scannable scope tier and, for names, resolve to public addresses only. Any failure, including a DNS
  error, refuses the job (fail closed). Active scanners never follow a redirect to another host: httpx runs with `-fhr`
  (same host only, never `-fr`) and katana with `-dr`, with or without secret headers; tests assert both argv forms.
  Residual risk: the tools resolve names themselves, so DNS rebinding between the gate's check and the tool's own
  lookup is not closed in-process. Production deployments should filter the worker's egress at the network level
  (block private, loopback, link-local and cloud-metadata ranges). The Compose file keeps the worker on a separate
  network from the web service; it only reaches postgres. Scanners run as subprocesses with argument arrays, an explicit environment
  and absolute binary paths.
- **Address and network targets.** Only an address or network a person declared or accepted as owned (`owned_host`,
  not retired) **and a project admin confirmed Limes may scan** is scanned. Adding, accepting or upgrading alone does
  not authorise one, and what the API or MCP adds stays a candidate until a person accepts it. Scans of an address or
  network honour **address and range exclusions only**: an excluded hostname that resolves to a scanned address does not
  keep that address out, so exclude the address.
  This is read again at every stage, for manual and scheduled runs, so rejecting it stops a run. A network is at most a
  /24 (IPv4) or /120 (IPv6), and every address in it must be public (private, loopback, link-local and metadata,
  reserved and multicast ranges are refused). Exclusion rules apply per address, as do addresses or sub-networks a
  person rejected or retired. Only the port stages (network, nmap), web probe and checks run; the scanners are
  given the vetted addresses. An address found by a network scan can be scanned only while an approved network covers
  it. Nothing is removed or closed on an address that was left out, did not answer the port scan or was not reported
  completely. Project secret headers are not sent to addresses (a secret set on that asset is). Scheduled scans of
  addresses and networks are off until a person turns one on.
- **WAF audit** (`waf.audit` jobs, per-project switch, off by default, changes and runs audited). The worker checks the
  switch, the asset's tier, the exclusion rules and the resolved addresses before each service. It uses the guarded
  client only, sends no header, body or credential, one fixed harmless query, one request per second, at most one run
  an hour. Origin checks connect only to public `ip` assets that are approved for scanning (as for an address target),
  outside rejected or retired networks, with TLS verification on.
- **Exclusion rules.** Per-project hostname, `*.` subdomain, address and range rules are read by the same gate and
  outrank tier and authorisation; a rule that cannot be read or parsed refuses the job. Name-based scanners resolve for
  themselves, so a host with any excluded address is dropped from their stages, and a partly excluded host never counts
  as covered. As with the public-address check, a DNS answer that changes between vetting and the tool's own lookup is
  not caught for those scanners.
- **Who approves active testing.** Nothing is actively tested before a person said so. Hosts under a root domain that a
  person added are owned. Anything else, and everything added through the API or MCP, is a candidate until a person
  decides. A project admin can turn **automatic approval** on (off by default, audited, as is every asset it approves):
  then a host name under an owned root domain is approved without review, whoever adds it. That is the admin's standing
  approval for the names under those roots; it never covers addresses, networks, root domains or names outside them.
- **Targets outside the root domains are web-only.** A person may authorise testing of a host outside the owned roots (a
  co-brand host on a customer's domain, a demo app on a hosting platform) with a statement that they are authorised;
  the statement is audited. The addresses behind such a host are shared or belong to someone else, so the pipeline, not
  the page, enforces the limit: the stages run are DNS lookups, web probe, checks, crawl, web vulnerability scan and
  known CVEs (HTTP templates against the web services found on the host).
  Discovery and both port-scan stages are never planned for it and the scope gate refuses them at claim time, whatever
  queued the job. Only the host itself is in scope: names below it are dropped from tool output, and vigil's detectors
  that contact third parties are off. The secret headers of the project's scan identity are not sent to it; a secret set
  as that host's own override is. Whether a host is outside is decided on every stage from the current owned roots.
- **Shared hosting.** A platform domain (`vercel.app`, `workers.dev`, `pages.dev`, `lovable.app`, `netlify.app`,
  `github.io` and others, listed in `limes-core/src/shared_hosting.rs`) and the names under it are refused as root
  domains, in every way to add one, and the platform's own domain is never scanned. A root of that kind stored by an
  earlier version is scanned web-only.
- **Scan identity (secret headers).** A project admin sets a User-Agent and request headers under Scan identity.
  Secret values are sealed with AES-GCM, bound to the project and row id, and the page, audit trail and every log show
  only the name, that it is set and (for values of 32 or more characters) the last four characters. The worker opens
  them at job start and hands them over only as follows: katana reads a `0600` `@file` in `job_dir/secrets/` that is
  deleted when the job ends (success, failure or stop); httpx has no file option, so its `-H` values are inline (visible
  in the process table to the same OS user while it runs, an accepted exposure) and the stored argv is redacted; vigil
  reads them from its documented `--config` YAML (`headers`, `user_agent`) and nuclei from a `-H` file, both `0600` in the
  same secrets directory. groma, nmap,
  subfinder, dnsx and gau never receive an identity. Hosts with a per-asset override are scanned in their own tool
  invocation, so a header meant for one host is not sent to another; redirects stay on the same host (`-fhr`, `-dr`,
  vigil's default scope). A group with a secret header is confined to ports 80 and 443: a port the network stage
  opened for it is not vetted to receive the secret, so such a group's probe gets no extra ports at all and its
  crawl, CVE scan and web vulnerability scan target lists drop any URL on another port. The redactor is seeded with every secret value and its URL-encoded, JSON-escaped and base64
  forms, so a tool that echoes a header has it removed from stored output. Without the instance secret key a project
  that has secret headers does not scan. vigil always runs with `--safe --no-oob`
  (a test asserts the argv): no check that stores data, locks accounts, loads the target or contacts a third party
  (cloud storage, package registries, takeover candidates, out-of-band callbacks), so the headers go to the scanned
  hosts only. vigil's report directory, which can quote request headers, is deleted when the stage ends on every
  path, and stale `secrets` and `vigil-out*` directories are removed when a worker starts. Header names that carry
  credentials (`Authorization`, `Cookie`, names containing token, secret, key, auth, password or session) can only be saved
  as secrets. Known exposure: while httpx runs, its inline `-H` values are readable in `/proc/<pid>/cmdline` by
  the same OS user (and by others unless `/proc` is mounted with `hidepid=2`). Run the worker as a dedicated user, in a
  container or with `hidepid`, so nothing else on the host can read it. Even if a tool echoes a secret, the redactor
  removes its raw, URL-encoded (upper and lower case hex, and `+` for space), JSON-escaped (Go and serde forms) and
  base64 forms from its output, and every parsed finding and fact field is redacted again after decoding.
- **Network scanner (groma).** groma runs only as `groma scan --safe --offline` (a unit test asserts both flags in every
  argv, and that `--auth`, `--compliance`, `--webhook` and the flags that enable credentialed audits or default-credential
  checks can never be built). `--safe` skips default-credential checks, SNMP community guessing, the other UDP probes,
  active YAML probes, client-first service probes, SMB negotiate and the FTP anonymous-login check; limited to banner
  reads, HTTP GETs and TLS handshakes. `--offline` means no NVD lookups and no automatic check updates from the worker.
  Limes never runs default-credential checks and never passes credentials to groma. Targets are the addresses vetted by
  the scope gate (public only), never hostnames groma would resolve itself. groma's report is read from the job directory
  only if it is a regular file of at most 16 MiB, parsed whole, bounded and sanitised like every other tool output.
  nmap (on unless `LIMES_NMAP=false`) runs an unprivileged connect scan (`--unprivileged -sT -n -Pn -sV`) on the open ports groma did not fully identify, with only the
  scripts `rdp-enum-encryption`, `smtp-commands`, `ssh-hostkey`, `ssh2-enum-algos` and `ssl-cert`, their output
  treated as hostile text. `--script` alone does not limit nmap: `-sV` also runs every script of the `version`
  category. Limes therefore gives nmap a private `--datadir` whose `script.db` lists only those five, so no other
  script (MQTT subscription, industrial-control queries) can run; output of any other script id is dropped. The
  script files and version probes are the installed nmap's, so its categories are not re-checked after an upgrade.
  nmap is never run on ports groma reports as `not_probed` (printers and industrial control), on 102, 1883, 8883 and
  44818, or on a service named `mqtt`.
- **CVE scanner (nuclei).** The argv is fixed and asserted by a unit test: signed templates only (`-dut`), one protocol
  per run (`http`, and at maximum and custom level `dns`, `ssl` and `tcp`; never javascript, code, file or
  headless),
  no redirects (`-dr`), no interactsh callbacks (`-ni`, unless the project set its own out-of-band server, below), no private or local addresses (`-lna`), no updates (`-duc`),
  a fixed request rate (`LIMES_NUCLEI_RATE`, 50 per second), and none of the flags that run code or a browser, fuzz,
  read the environment or upload results. Templates and nuclei are pinned by version and SHA-256. The image build
  keeps only templates that provably send every request to the probed service (`scripts/unsafe-templates.awk`, which
  drops what it cannot classify), because nuclei would attach the scan identity to the others. The exception is the
  short list in `scripts/allowed-templates.txt`: reviewed official templates that only `GET` a fixed list of dotenv
  paths on the probed service, each pinned by SHA-256 so a changed file stops the build. Destructive templates
  (they change or run something on the target, try default logins, flood or fuzz) are excluded by id and tag at every
  level and custom selection (the one exception is the reviewed list under "Templates with side effects"): the image build removes them (`scripts/intrusive-templates.awk`,
  `scripts/denied-templates.txt`), and nuclei is given the same tags and ids. The list may not be complete. The rules read tags and
  request text, so a template that writes through an ordinary `POST` and says nothing about it can pass; add its id to
  the list. Not covered: a template
  that builds an `@Host:` annotation at run time, from an answer of the scanned service or with an encoding function.
  The scope gate runs again before each batch of services. Findings on hosts outside the scope are dropped.
- **The custom templates.** A release of `TyrusRC/custom-nuclei-templates`, signed in that repository's CI, is pinned
  by tag and SHA-256; its certificate is committed as `scripts/nuclei-user.crt`, and the worker names it to nuclei in
  `NUCLEI_USER_CERTIFICATE`, so `-dut` stays. Without the certificate they are not run and count for nothing. The same
  filters as for the official templates apply (web templates only; default logins, command execution and file writes
  are dropped, and `scripts/denied-templates.txt` names those the rules cannot see). Its network templates are not
  shipped.
- **Network templates.** They send raw bytes that no filter can judge, so only the reviewed list
  `scripts/network-templates.txt` ships, each pinned by SHA-256. They run at `maximum` and `custom` level, one run per
  port, only against hosts the network scan found that port open on (nuclei connects to the port of its input; IPv6 address targets are left out), with
  no scan identity, never outside the owned roots, and with the same restricted environment as the `ssl` run.
- **Out-of-band server.** Off by default, set per project by a project admin (audited; the token is sealed). It must be
  an `https` origin on a public address (a host name of letters, digits, dots and hyphens, or a bracketed IPv6
  address), checked when saved and again before each run. nuclei resolves the name and follows the server's answers on
  its own: the check does not pin the address, so a name that changes its answer (DNS rebinding) or a server that
  redirects can make the worker's nuclei connect to an internal address. Set only a server you operate or trust. Only
  the templates of `scripts/oob-templates.txt` wait for a callback: each was read (GET only, fetch this URL, nothing
  run or written), and the image build moves them to `oob/`, deletes every other template that names interactsh and
  fails if a listed one changed or another file names it. They run in a separate web pass with no secret identity
  header, so a target that forwards a request cannot hand the secret to the server; every other run keeps `-ni`. A
  bundle without the build's `.oob-reviewed` file gets no server. The token reaches nuclei in a `0600` `-config`
  file, not the argument vector. The pass belongs to `maximum` and `custom` runs. A remote worker gets neither the
  server nor the token, and refuses an order that names one. nuclei talks to that server itself, outside the scope gate, and targets contact it too. nuclei ignores an
  unreachable server silently, so these templates never count as coverage.
- **Templates with side effects.** `scripts/gated-templates.txt` is a short reviewed list of default-login templates
  (a failed login can lock an account). The image build puts them in `gated/`, outside every directory a level runs,
  and fails if one is missing or could contact another service. Only a `maximum` scan (started by a person or by a
  schedule) runs them, never `light`, `standard` or `custom`, and never against a host outside the owned roots or an
  address or network target (the same service would be tried again by address). Each
  has its own nuclei run with that one file, `-retries 0`, only the `default-login` tag lifted, and the scan identity's
  non-secret headers only. The limit is one attempt per project, service (`host:port`) and template: the worker records it in
  `gated_template_runs` before nuclei starts, so a crash, retry or failed run never repeats it. The record is not part
  of coverage: a scan that skips a check never closes its finding, and no scan closes a finding of these templates at
  all. Only a person resolving every finding of
  that attempt (with a note, audited) allows one more run; waiving does not. No fix claim or re-check is offered for
  them. A run that stopped, failed or could not read the result lists the check as "attempted, result unknown". A check
  that found nothing, or whose result was lost because the run stopped, is not run again on that service. Two names
  for one server count as two services. The run page lists what was skipped. Templates that write to the target stay
  excluded.
- **DNS and TLS templates.** `scripts/protocol-templates.awk` keeps a `dns` template only if every query is for the
  target name or a name below it (no resolver list, no trace), and an `ssl` template only if it connects to exactly the
  host and port given. A `dns` run asks the worker's resolvers about the host names that pass the tier and exclusion
  rules of the gate, also those without an address (dangling CNAMEs, mail-only domains); an `ssl` run gets
  `host:port` where a certificate was read, or where the network scan named a TLS service at a current address of the
  host, never a port marked `not_probed`. Neither gets the scan identity, and neither runs for a host outside the owned
  roots. nuclei's `ssl` client fetches the revocation list and issuer URLs written in the target's certificate, outside
  `-lna`; the `ssl` run is therefore given `HTTP_PROXY` and `HTTPS_PROXY` set to a proxy that cannot exist, which stops
  those fetches (checked with nuclei 3.11.1; check again after an update). The `ssl` run's `PATH` holds only the tools
  directory: nuclei's TLS client otherwise falls back to an `openssl` binary, which resolves the name again without
  `-lna`. Residual risk: Go never proxies loopback, so a certificate can still make the worker send a `GET` to any port
  of its own loopback address. Filtering the worker's network egress does not cover loopback; keep nothing
  unauthenticated listening on the worker's loopback (including anything sharing its network namespace).
  nuclei reports a server's TLS refusal like a dial error or a timeout, so a failed probe for one TLS version or cipher
  counts as an answer when every template that asks for none got through on that service. A probe that timed out in
  such a run counts as an answer too.
- **Secrets at rest.** The secret key file (base64, 32 bytes) is required at start-up; config refuses placeholders
  and weak keys and redacts secrets in `Debug`. `limes-crypto` provides AES-256-GCM sealing with key ids; the
  login form's CSRF token is signed with a key derived from the secret key.
- **Passwords and sessions.** Argon2id (19 MiB, 2 iterations), constant-time-style verification for unknown users,
  login throttling per address, username and network. Session ids are stored hashed; idle timeout 12 h, absolute
  7 days; a password reset ends the user's sessions. CSRF tokens on state-changing requests, Host allow-list, CSP
  and other hardening headers, `__Host-` Secure cookie off loopback.
- **Instance pages for auditors.** Workers and Scan tools are read-only and open to global admins and to the global
  `auditor` role. Job payloads are never shown, and a job's project and run are named to an auditor only when they are a
  member of it, so these pages do not reveal other projects. The System, Users, sign-on and audit pages stay global-admin only.
- **User administration.** A global admin creates local accounts, disables and enables them and sets the global role under
  Users. No admin chooses or sees a password: creating or resetting an account gives a one-time link (72 hours for an
  invitation, 24 for a reset) whose 256-bit code is shown once and stored as a SHA-256. The code is in the URL fragment,
  so it reaches no server or proxy log and no `Referer`; opening the page does not use it up, a new link replaces the old
  one, and using it ends the user's sessions. When it replaces a password it also revokes the user's API and MCP tokens, as
  does `limes admin reset-password`. A link is void once the account's global role changes or a provider identity is
  linked to it. Whoever holds the link can set the password, so send it over a trusted
  channel. Disabling an account ends its sessions, revokes its API and MCP tokens for good and voids its link, in one
  transaction, and enabling it repeats this so that nothing old revives; every request also re-checks that the account is active. An admin can also end every session of another
  account without changing its password or tokens. An admin cannot disable, demote, sign out or reset
  themselves, and a database trigger refuses to disable or demote the last active global admin who can sign in (has a
  password or a linked provider identity), also when two admins act on each other at once. That check does not know
  `LIMES_LOCAL_LOGIN=false`: with the password form off, an admin with only a password still counts. The way back in is
  the command line on the server (`docs/configuration.md`).
- **Own account.** A user changes their password with the current one, which counts against the sign-in limits, so a
  stolen session cannot be used to guess it. The change ends the user's other sessions, gives the current one a new id
  and voids an unused link; API tokens keep working. A user can also end their other sessions. Both are audited.
- **Two-step sign-in** (optional, per user, password sign-in only). TOTP (RFC 6238: SHA-1, 6 digits, 30 seconds, one step
  of drift) with ten single-use recovery codes of 80 random bits, stored as SHA-256. The secret is sealed with the
  instance key and bound to its user. A right password then leaves only an anonymous session for five minutes; the code
  turns it into a signed-in one with a new id, and a password change in between voids it. A code works once. Wrong codes
  are limited like passwords but counted apart, so the right password does not reset them. Ten wrong codes in a
  row also lock app codes for that user, in the database and for every address, for 15 minutes; each further one doubles
  the time, up to a day. A right code or an administrator's reset clears the count, which the Users page shows, and
  `totp_locked` is audited. Recovery codes, which cannot be guessed, work during a lock, so someone who knows the password
  cannot keep the owner out. Turning it on needs the
  password; turning it off or replacing the recovery codes needs a code. Another global admin, or `limes admin
  reset-totp` on the server, can reset it. It is not enforced for anyone, API tokens do not use it, and single sign-on
  relies on the provider's own second factor.
- **OIDC sign-in** (optional, `docs/configuration.md`). Authorization-code flow with PKCE (S256), a state and a nonce
  kept server-side for the one login attempt; the session id is rotated at login. ID tokens are verified against the
  provider's keys (RSA keys under 2048 bits are refused) with the exact issuer and the client id as audience. The
  provider is contacted only through the guarded client of `limes-auth` (https, public addresses, pinned, no redirects,
  size-capped). Account resolution order: an existing (issuer, subject) link, then link by verified email (opt-in,
  never a global admin), then create (opt-in, domain allow-list). SSO never links to a global admin, and
  creates or promotes one only through the optional groups mapping (off by default), which reads a configured claim of the
  verified ID token at each sign-in, takes back only rights it gave, never overrides a
  role, demotion or removal made by hand, never removes the last global or project admin and
  audits every change (`sso_global_admin_*`, `sso_project_role_*`, `sso_last_admin_kept`). A sign-in with a password takes these rights back, so an
  account closed at the provider does not keep them through a local password. Without it a new account
  belongs to no project. The user sees a generic failure; the audit trail records
  `sso_login_success`, `sso_login_failure`, `sso_account_linked` and `sso_account_provisioned`.
- **Single sign-on settings** (global admins, `/admin/sso`). The client secret is sealed with the secret box, has no
  field in any page model and is in no audit event or log line; the stored one is reused only for the same issuer and
  client ID, so changing the issuer cannot send it elsewhere. A global admin who chooses the provider and its groups
  mapping controls who can sign in, so treat that role accordingly. Saving and removing are audited
  (`sso_provider_saved`, `sso_provider_removed`).
- **API tokens and MCP** (`limes-auth`, `limes-mcp`). Tokens are `lmk_<id>_<secret>`; only the id and the SHA-256 of
  the token are stored, comparison is constant-time, the secret is shown once, and the token, its user and role are
  re-read on every call. Scope is `read` or `read_write`, lifetime 30, 90 or 365 days. A token that appears in a URL
  is burned; only `Authorization: Bearer` is accepted. MCP is off unless `LIMES_MCP_ENABLED=true`. A project the
  token's user cannot see is `not found`, the same as one that does not exist. A write tool needs the server switch
  (`LIMES_MCP_WRITES_ENABLED`), a `read_write` token, at least the `standard` role and a non-auditor user. Per token:
  60 calls a minute, 10 writes a minute, 4 in flight (and 300 requests a minute per address), all failing closed.
  The `/mcp` route checks `Host` and `Origin`, refuses upgrades and caps bodies at 64 KiB. Every call is audited
  before its data is returned, and the output is windowed, normalised, redacted, capped and marked `untrusted_text`.
- **Findings, checks and the security graph.** Configuration checks (`limes-checks`: TLS, DNS and email, HTTP headers,
  exposed risky ports) are pure functions over stored facts; a missing fact means "unknown", never a finding or a
  pass. `limes-graph` derives edges from stored facts per project (composite foreign keys keep every edge inside one
  project) and evaluates compiled-in combination rules (for example an exposed admin panel on a host with a
  known-exploited CVE) with fixed parameterised SQL, depth and size bounded; combination findings are never scored
  and never make a node a scan target. Waivers always expire, carry a justification, are audited, and rescore the project.
- **Remediation and notes.** Requests, their findings, messages (at most 4000 characters) and notes reference their
  project through composite foreign keys, so a finding, owner or parent from another project is refused by the
  database. Status moves follow a transition table enforced in code and by a database trigger. Standard members create
  and update requests; verifying or closing (won't fix) a request needs the project admin role. A request whose findings
  are all fixed only shows "ready to verify"; a person still verifies. Every create, status change, owner change,
  message and note is an audit event. Remediation rules (project admin, at most 50 per project) only group findings
  into requests: they change no status. The pattern is matched with `*` as the only wildcard, and each rule change,
  automatic addition (no actor) and manual addition or removal is audited.
- **Roles.** Per-project `read_only` < `standard` < `admin`, plus a global admin. Every route declares a policy and
  every project query is scoped by project; unauthorized access is denied by default.
- **Audit.** `audit_events` is append-only (a database trigger refuses updates and deletes). Recorded: logins and
  failures (password and SSO), user creation, disabling, enabling, signing out and global role changes, password links and resets, API token creation, revocation and burning, MCP calls,
  asset and scan changes, retried scan steps and jobs, testing authorisations, automatic approval and what it approved, tags, finding waivers and reopening, remediation changes and notes, membership changes.
  Project admins read the events of their project, global admins those of the instance. The pages and their CSV export
  leave out the name typed in a failed sign-in unless it is a user's, and cells that would start a formula are defused.
- **Audit origin and detail.** Events of web, API and MCP requests also store the client address (the TCP peer;
  `X-Real-IP` only when the peer is in `LIMES_TRUSTED_PROXIES`, as for rate limiting) and the `User-Agent`, cleaned and
  cut to 300 characters. The `User-Agent` is chosen by the client and proves nothing. Changes to roles, members, SSO
  settings, integrations, exclusions and waivers store a `detail` object. Limes puts no stored secret and no integration
  address in it, but it does hold the free text people typed as a waiver justification or exclusion reason, which may
  contain anything, including a secret or personal data, and cannot be erased. The forms say so. In a project's log
  (pages and CSV) the address and agent are shown only for actors who are current members of that project; those of
  global admins and other outsiders, of removed members and of deleted users are left empty, and only the instance log
  shows them. **Privacy and retention:**
  addresses and agents are personal data. The log is append-only, so they are kept as long as the event: 90 days for
  `api.*` and `mcp.*` call records, without limit for everything else, also after the user is deleted (only the link to
  the user is removed). Operators who need a shorter period must cover this in their privacy notice; Limes has no
  option to erase or anonymise them.
- **Container.** Non-root, read-only root filesystem, all capabilities dropped, no-new-privileges, no Python or
  shell tooling beyond the base image, Postgres not published to the host, HTTP bound to loopback by default.

## Vendors

Nobody authorised testing a vendor, so vendors are not assets: their tables have no link to `assets`, runs or
findings, and `scope_rules::active_rules`, which every gate reads, adds each vendor domain and `*.domain` as an
exclusion. Because a vendor domain is an exclusion, only a project admin adds, changes or removes one (other vendor
edits need the standard role), it must be a name under a public suffix (not `co.uk` or a hosting platform), the audit
detail names the domains, and the Exclusions page lists them read-only. A name the project owns or tests cannot be
listed; adding or accepting an owned name under a vendor domain afterwards is allowed with a warning, and stays
excluded. The observer (`limes-pipeline/src/vendor`) reaches the
outside only through `VendorSources`: a DNS record query, the Certificate Transparency feed and
`limes_net::visit_home_page` (one `GET /` on port 443, public addresses only, certificate verified, no body read; one
redirect between a domain and its `www.` name is followed). Checks are off per project until an admin turns them on,
run weekly, and a domain is visited at most once in 20 hours across the whole instance. Limits: an exclusion covers
names, not addresses, so a person who declares a vendor's address as their own can still scan it; and it holds in the
project that lists the vendor, not in another project that declares the same name its own.

## Screenshots

Optional (the `screenshots` compose profile), off per project by default. The browser is the part that reads hostile
input with a large attack surface, so it is assumed it **can be taken over** by a page.

- **What is sent to it.** Only `scheme://name:port/` built from the asset's name and its probed services, after the
  same scope gate as a web probe, checked again before each page. No text a server supplied becomes part of a URL, and
  no scan identity or other secret is sent.
- **What it holds.** Nothing to steal: no secret, no database address, no volume. Its container is non-root, with a
  read-only root, a size-capped `tmpfs`, all capabilities dropped, no-new-privileges and memory, CPU and process limits.
  The browser is [Obscura](https://github.com/h4ckf0r0day/obscura), pinned by version and SHA-256. It has **no
  multi-process sandbox like Chromium's**: a page that exploits its JavaScript engine or renderer has the whole process.
  The container is the only wall around it. Each capture uses a new process and home directory, killed with its group
  after 30 seconds.
- **Where it can go.** Its only network is `render`, which is internal (no route out) and holds only the worker, the
  renderer and the proxy. Neither the database nor the web service is on it. The worker listens on no port.
- **Egress proxy.** A separate container, the only way to the internet. It applies the URL policy of `limes-net` (no
  internal names, no non-public literal in any notation), resolves names itself, refuses a name if any answer is private,
  loopback, link-local (which covers cloud metadata), carrier-grade NAT, IPv4-mapped, NAT64 or otherwise reserved, and
  connects to the address it checked, so DNS rebinding gains nothing. It forwards `CONNECT` and body-less `GET` and
  `HEAD`, one request per connection, refuses port 25, and caps time, bytes and connections.
- **Only the vetted addresses.** The worker sends the addresses the scope gate vetted with the URL. Only the service's
  port, 80 and 443 are passed, and the egress proxy connects only to those addresses, so a name that has moved into an
  excluded or unvetted range gives no picture.
- **Only the host itself.** The browser's proxy is a relay on loopback that passes requests for the page's own host on
  to the egress proxy and drops everything else, so a redirect or a resource elsewhere is not fetched. Obscura also
  refuses private address literals itself; Limes does not rely on that. The relay binds pages, not a taken-over browser,
  which can use the egress proxy to reach any public address. The project's exclusion rules are applied by the gate, not
  by the proxy.
- **What comes back.** The worker treats the answer as hostile: PNG only, at most 1280 by 800, size-capped, decoded and
  encoded again so that only pixels remain, then stored in the database (at most 1.5 MiB each, one per service). It is
  served only to members of the project, as `image/png` with `nosniff`, `private, no-store` and
  `Cross-Origin-Resource-Policy: same-origin`.
- **Residual risks.** A taken-over renderer can return a false picture, reach public addresses through the proxy
  (including the public address of your own server, from that address) and talk to the worker's network interface. A
  browser or kernel flaw that escapes the container is not contained by Limes: keep the pinned browser current, or run
  the renderer on a host of its own. On some Docker versions a container on an internal network can still reach services
  the host binds on that bridge's gateway address: do not bind unauthenticated services on all host addresses, or set
  the bridge option `gateway_mode_ipv4=isolated` (Docker 28). Pages see a visit from the proxy's address.

### Without the renderer container

`LIMES_SCREENSHOT_BROWSER` (off by default, ignored when `LIMES_RENDERER_URL` is set) runs the browser from the worker,
inside a [bubblewrap](https://github.com/containers/bubblewrap) sandbox: `--unshare-all` (user, network, PID, IPC, UTS,
cgroup), `--disable-userns`, `--die-with-parent`, `--new-session`, `--clearenv`, all capabilities dropped. It sees,
read-only, the browser, the `limes` program, `/usr/lib`, fonts and public CA certificates, and writes only to a
`tmpfs`. Limes' configuration, keys, the database socket, home directories and `/etc` beyond that are not there. The
namespace has no network but its own loopback; the one way out is a unix socket to a filter in the worker that lives for
one capture, applies the egress proxy's address rules and reaches the page's own host only. The picture comes back over
a second socket. After 30 seconds the sandbox is killed.

If bubblewrap or unprivileged user namespaces are unavailable, the capture fails; the browser is never run without the
sandbox. Ubuntu 24.04 and later restrict unprivileged user namespaces with AppArmor
(`kernel.apparmor_restrict_unprivileged_userns=1`), so `bwrap` needs a profile that grants `userns`; do not turn the
restriction off for the whole system without weighing that.

This is still weaker than the container: **a browser exploit that also breaks the kernel's namespace isolation reaches
the Limes host** as the worker's user. **Limes sets no memory, CPU or process limit on this browser**: a hostile page
can use up the worker host's memory or start processes until the 30 seconds end. Set the limits on the worker's
service (for systemd, `MemoryMax=`, `CPUQuota=` and `TasksMax=`), or use the container.

## Lookalike domains and leaked credentials

- **Lookalike names are third parties'.** They are kept in their own table, never as assets; the job only has the
  resolver's record queries (no HTTP client, no scanner). A test checks that no asset or scan job comes from them and
  that the scope gate refuses one added by hand as a host.
- **HIBP.** Off by default. The key is the project's own, sealed with the instance key and bound to the project, and no
  page shows it. It is sent only to `haveibeenpwned.com/api/v3/breacheddomain/`, through the guarded client. Records
  are personal data: project admins only (not in the API, MCP or exports), views and changes audited, deleted by
  retention. Alerts and audit events carry no address.

## Internal zones and remote workers

Off by default (`LIMES_REMOTE_WORKERS`). An internal zone is a private network of one project, port-scanned by a remote
worker: a machine inside it that runs `limes remote-worker`. Limes itself still never connects to a private address, and
no public scan can reach one.

**What is protected:** the private network from being scanned without consent, or through Limes by an outsider; the
instance (database, keys, other projects) from a taken-over worker machine; and the truth of the inventory.

**Who is trusted with what**

| Party | May | May not |
|---|---|---|
| Project admin | approve and revoke networks of an existing zone, start and retry scans of them (pages, API and MCP) | create zones, enrol or approve workers |
| Global administrator | create zones and turn them off, create and revoke enrolment tokens, approve and revoke workers | see a token or credential again |
| Remote worker | take jobs of its own zone, report on the attempt it holds | read anything else, choose targets, tools or ports |
| Server, as the worker sees it | ask for port scans inside the networks the worker's own operator listed | anything else |

**Threats and what answers them**

- **Scanning a network without permission.** A network needs an approval by a project admin, for 1 to 365 days (90 by
  default), at most a /22 or /118, and only inside `10/8`, `172.16/12`, `192.168/16`, `100.64/10` and `fc00::/7`.
  Public, loopback and link-local ranges are refused. The database refuses to mark an asset of a zone as authorised for
  ordinary scans, their gate refuses it as well, and jobs of a zone are in a queue local workers never read. The gate
  runs when a job is handed out, at each heartbeat, before each batch of addresses and when the result arrives.
- **Setting things up while nobody looks.** With remote workers off, zones, tokens, networks and workers cannot be added
  or approved and no scan of a zone starts; only revoking and turning a zone off work.
- **Cloud metadata services.** `169.254.169.254` is outside every range above. `100.100.100.200`, `fd00:ec2::/32` and
  `fd20:ce::254` are left out one by one, by the server and again by the worker.
- **A stolen enrolment token.** It works once, for 60 minutes, for one zone, and only its hash is stored. The worker it
  creates gets no job until a global administrator approves it by the name the real machine printed. An unused token can
  be revoked, and turning its zone off ends it for good. A genuine token presented after it was used or ended is refused
  and audited (`remote_worker_token_refused`, at most once an hour for each token). Look at the reason in the event:
  `used` means that two machines had the token, so revoke the worker that is waiting unless the same operator tried
  twice. `expired` (also after a revocation) and `zone_off` are often just the right operator coming too late; if it was
  not, no harm was done, because the token gave no access.
- **A stolen worker credential.** Each worker has its own, stored as a hash on the server and in a file of mode 0600 on
  the worker. The holder can take the jobs of that zone, which reveals its approved networks, and can report false
  results for them. It gives no access to the pages, the API, the database or other zones. Revoking takes effect with
  the next request, and for a result that is being sent, before it is stored. Its running job goes to
  another worker within about half a minute. There is no second factor such as a client certificate: restrict `/worker/v1` to known source
  addresses in the reverse proxy where you can.
- **A taken-over worker.** A job contains addresses, ports and ids; no scan identity, host name or key. The server
  stores a result only for the worker that holds this attempt, once, and reads only port-scan reports for addresses that
  it put in the order itself and that still pass the gate. Reports are parsed by the same code, size-capped and escaped
  like any scanner output. **False results for the worker's own networks cannot be detected.**
- **A taken-over server.** The worker refuses a whole order that is not a port scan or names one address outside
  `LIMES_REMOTE_NETWORKS`, which its operator sets on the machine; it also leaves out its own addresses and the
  server's. It always runs the same scanner with safe options and takes no command, program or file from the server. A
  taken-over server can still have the listed networks port-scanned.
- **Someone on the network path.** The worker connects only to `https://` with normal certificate checks (plain
  `http://` only to loopback), follows no redirect and sends its credential nowhere else. The server refuses to start
  with remote workers on unless `LIMES_COOKIE_SECURE=true`, which declares that TLS is in front of it. Limes cannot
  check that the proxy really is there.
- **Attacks on the endpoint.** The worker opens every connection; it listens on no port. `/worker/v1` checks the host,
  refuses browser requests (cookies, `Origin`), and limits requests per address (1200 a minute, 20 of them enrolments)
  and per worker (240). The credential, the approval and the ownership of the job are checked before a body is read, and
  the credential again afterwards. Bodies and the lists in them are capped, a worker sends one result at a time, and the
  server handles two. **Behind a reverse proxy, set `LIMES_TRUSTED_PROXIES`**: otherwise all clients share the proxy's
  address, and a stranger can use up the budget of every worker. Every refused credential gets the same answer.
- **A worker that disappears.** Without a heartbeat for two minutes the job goes back to the queue, and a late report of
  the old attempt is refused. `limes serve` itself gives such jobs back, so this works without a local worker. A worker
  that cannot reach the server stops its scan. After 24 hours an attempt is over and its result is refused.

Audit events: `zone_created`, `zone_enabled`, `zone_disabled`, `zone_network_approved`, `zone_network_revoked`,
`remote_worker_token_created`, `remote_worker_token_revoked`, `remote_worker_token_refused`, `remote_worker_enrolled`, `remote_worker_approved`, `remote_worker_revoked`.

**Residual risks.** Run the worker as its own unprivileged user on a machine used for nothing else: it can reach the
internal network, and its scanner has no sandbox of its own. Findings about the internal network are stored on the
Limes server and seen by every member of the project. Port scans can disturb fragile devices such as printers and
industrial controllers: exclude them first.

## Out of scope / not built
- **Scanner isolation inside the container.** Scanners run as the same user as the worker, with no further sandbox or
  per-process resource limits (the container limits are the bound). Assume a compromised scanner can read what the
  worker can, including the files holding the database URL and the instance key, and can reach any network the worker
  can reach. Run the worker without access to internal services.
- **Egress filtering.** The Compose file does not filter the worker's outbound traffic (see the DNS rebinding risk under
  Scope gate).
- **Identity of local workers.** Every worker of the instance (`limes worker`) connects straight to Postgres with the
  same database credentials and instance key. Only remote workers have a credential of their own (see below).
- **Raw output storage.** There is no object store for raw tool output. What is kept is described under Retention in
  `docs/operations.md`.
- **WAF, header-read timeout, connection cap and TLS.** `limes serve` has none of these: put a reverse proxy in front
  (`docs/web-deployment.md`).

Scan targets are third-party systems: only scan assets you are authorised to test.

## Issue trackers

GitHub, GitLab and Azure DevOps requests go through the same guarded client as every other integration, so a self-hosted server
must be on a public https address. The access token is sealed like other integration secrets. An edit that changes
where a secret is sent (webhook URL, server, repository, project) requires the secret again. Issue links shown in
Limes are built from the configured server and the issue number, never copied from the tracker's reply.

Azure DevOps renders a work item's description as HTML, so every value put into it is escaped. Its lookup query (WIQL)
holds only the random reference, quoted, and names the project through `@project`; no other input enters a query.

## Verifying alert webhooks

Every webhook request carries three headers: `x-limes-timestamp` (Unix seconds of this attempt), `x-limes-delivery`
(the delivery id, the same across retries) and `x-limes-signature` (`sha256=` and the hex HMAC-SHA256 of the string
`{timestamp}.{delivery}.{body}` under the integration's signing secret, which must be at least 32 characters).
A receiver must recompute the signature over the raw body with a constant-time comparison, reject a timestamp more
than 5 minutes from its own clock, and remember delivery ids it has already processed for that long, so a captured
request cannot be replayed. The endpoint URL and the signing secret are stored encrypted and never shown again.
