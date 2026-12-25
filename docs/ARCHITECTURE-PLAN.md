# Limes in Rust: migration plan

Status: proposal, written 2026-12-17 against `main` at `5bf2eb5`. Read-only research: nothing in `web/` was changed.
Revision 2 (2026-12-17): the user's answers to the open questions are applied (§10), the score model is redesigned
(§4.7), remote-worker readiness is specified (§5.0), and lessons from OASM (open-asm, `github.com/oasm-platform`)
are folded in (§11).
Revision 3 (2026-12-17): the SAST/code-audit stage is removed entirely (mantis and opengrep dropped; vigil covers
client-code exposure, §10 decision 1), and an external attack-surface **security graph** inspired by Wiz's Security
Graph is added (§4.8).
Inputs: the code in `web/`, the earlier research in `docs/` (above all
`superpowers/specs/2026-10-07-phase0-performance-pipeline-design.md`, `…-asm-platform-roadmap-design.md`,
`…-asm-2a-asset-inventory-design.md`, `…-a5b-continuous-monitoring-design.md`, `…-a4-risk-score-design.md`,
`…-near-real-time-design.md`, `…-rich-dashboard-design.md`, `UPGUARD-HELP-DOCS-NOTES.md`, `sso.md`, `mcp.md`), and
crates.io metadata fetched on 2026-12-17.

Decisions the user has already made, which this plan does not reopen:
1. There is no data to keep, so the schema is new and there is no data migration.
2. The UI is rendered on the server in Rust.
3. Celery is replaced by a Rust/tokio worker design.
4. Everything ends up in Rust, with no Python.
5. The Rust code lives in a **new, separate repository**. The Django repository is not carried over (§2).
6. **MVP first:** migrate to parity with simple screens, then add features and UI polish (§9.2 marks MVP vs post-MVP).
7. The rest of the answers are in the decisions table (§10).

---

## 0. Summary of recommendations

| Topic | Recommendation |
|---|---|
| Approach | **A big-bang rewrite in a new repository whose root is the Cargo workspace, with feature parity reached slice by slice.** No strangler. The Django repository stays frozen as the reference implementation and is archived at cut-over; no Django code is copied. |
| MVP | Parity of today's features with plain screens (M0–M7). New features, the two client islands (score chart, graph explorer), remote workers and S3 are post-MVP (§9.2). |
| Web | axum 0.8 + **Askama 0.16** templates + **htmx 2**. Small client-side "islands" only for the score chart and the graph explorer. |
| DB | PostgreSQL 15+ through **sqlx 0.9** (compile-time-checked queries, built-in migrations). No ORM. |
| Datastores | **Postgres plus the filesystem only.** Redis, pgbouncer and django-celery-beat are dropped. No search engine, no columnar store (justified in §4.6). |
| Queue | **A thin custom Postgres queue** (`FOR UPDATE SKIP LOCKED`, leases, LISTEN/NOTIFY wake-ups). `apalis-postgres` 1.2 is the fallback if the M0 spike shows it covers cancel-by-run and per-project caps. |
| Scheduler | A `schedules` table claimed atomically with `UPDATE … WHERE next_run_at <= now() RETURNING`, plus a per-asset `next_due_at`. Safe with several instances and needs no leader. |
| Subprocesses | `tokio::process` with its own process group, a `CancellationToken` per job, and SIGTERM then SIGKILL on the group, with timeouts. Argument lists only. |
| Auth | argon2 passwords. Server-side sessions through tower-sessions with a Postgres store. **openidconnect 4.1** (OIDC with PKCE), driven by our own guarded HTTP client. **OIDC only; no SAML** (broker through an IdP if ever needed). |
| RBAC | One typed policy table. Every route must declare a policy, which is checked by a test that walks the router. A `ProjectScope` token type means a repository query cannot be called without an authorization decision. |
| MCP | **rmcp 3.x** (the official Rust SDK), Streamable HTTP mounted at `/mcp`, plus a `limes mcp-stdio` subcommand. |
| Data model | A unified **Finding** model replaces `Vulnerability` + `RiskCheck` + `TrackedIssue`. **Asset facts** are kept as a current table plus a change-only history table, and change events are derived from the diffs. Composite `(project_id, id)` foreign keys keep every row in its own project at the database level. |
| Scoring | **`limes-score-v2`**: v1's severity points and ceilings kept, now per category with fixed weights, a saturating curve and per-(asset, category) coverage (§4.7). |
| Code audit | **No SAST/code-audit stage.** mantis and opengrep are dropped, and Limes has no secret-pattern scanner of its own. vigil already reports exposed `.git` and source maps, JS-bundle backends (Supabase/Firebase) and vulnerable JS libraries, and Limes ingests those like any other vigil finding (§10). |
| Security graph | **Postgres `graph_nodes` + `graph_edges`** over the existing inventory, with toxic-combination rules as data that raise prioritised attack-path findings. MVP: edges, 5 rules, an attack-path list and a per-asset blast-radius list; the visual explorer is post-MVP (§4.8). |
| Workers | Single host in the MVP. Workers reach the queue only through a `JobSource`/`IngestSink` boundary and share no filesystem with the server, so remote workers can be added later without a redesign (§5.0). |
| Reports | HTML with a print stylesheet; PDF is the browser's print-to-PDF. Scheduled reports are emailed as a link. |
| Effort | About 17–23 engineer-weeks to parity for one experienced Rust developer (§9). |

---

## 1. Inventory: keep, drop, redesign

Sizes: about 57k LOC of Python outside tests and migrations (`limes/` 19k, `api/` 1.8k, `dashboard/` 1.3k, the rest
under 1k each), 89 migrations, 50 templates, about 20 first-party JS files, and 151 test files (27k LOC).

### 1.1 Django apps

| Dir | What it does today | Verdict |
|---|---|---|
| `web/api/` | DRF JSON API: assets, issues, alert rules, ignore, subsidiaries, portfolios, lookalikes, score history, feed, scan Stop | **Redesign** as `limes-web::api` (JSON over axum). Only the endpoints the new UI or MCP actually need are kept. The DataTables protocol is dropped. |
| `web/dashboard/` | Home feed, Overview/stats, live view, Project, ApiToken, McpCallLog, in-app notifications, onboarding, search, bench/seed commands | **Keep the features, rewrite them.** The stats cache goes away; the queries are designed to be cheap instead (§4.5). |
| `web/memberships/` | Project roles, access middleware and DRF permission, AccessAudit | **Keep the semantics exactly** (§7). Reimplemented as a typed policy. |
| `web/sso/` | Hand-rolled OIDC (PKCE, strict JWT validation) | **Keep the semantics**, implemented with `openidconnect` plus our own HTTP client (§3.3). |
| `web/remediation/` | Remediation requests, items, messages, events, notes, overdue task | **Keep.** Notes get typed FKs instead of the polymorphic `target_id`. |
| `web/reporting/` | Report templates, schedules, runs, rendering, export, delivery | **Keep.** HTML plus a print stylesheet (PDF = browser print-to-PDF, no server-side PDF), and XLSX/CSV export. Scheduled delivery emails a link to the report run. |
| `web/scanEngine/` | Engine YAML, proxy, notification, tool settings, alert-rules page | **Redesign.** Engine YAML becomes fixed profiles in code (quick, normal, thorough, passive) with a few per-project overrides. The legacy global `Notification` row (Slack, Lark, Discord, Telegram) is **dropped** and replaced by alert integrations. Proxy settings are kept. |
| `web/startScan/` | All the core models, Assets/Issues/History/Lookalikes pages, management commands | **Redesign** into the new schema (§4). |
| `web/targetApp/` | Empty, kept only for its migrations | **Drop.** |
| `web/static/` (9.4 MB: Bootstrap theme, plugins, SweetAlert, snackbar) | **Drop.** A new small CSS of our own plus htmx (§6). |

### 1.2 `web/limes/` subpackages

| Module | Verdict / target crate |
|---|---|
| `tasks/` (base, runner, control, stages, inventory, persistence, resolution, attribution, intel, notifications) | **Redesign** as `limes-jobs` (queue and runtime), `limes-pipeline` (stage DAG) and `limes-ingest` (upserts). |
| `commands.py`, `tasks/runner.py` | **Port the semantics** into `limes-exec`: argument lists only, process group, timeout, 64 KB tail, writes every 5 s, redaction. The `legacy_argv` `sh -c` path is **dropped**. |
| `pipeline/` (dnsx, crawl argument builders) and `integrations/vigil.py` | **Port** to `limes-scanners` (pure argument builders plus parsers). |
| `integrations/mantis.py` (Python library, run in-process), the `code_audit` stage, `checks/leak.py` (`scan_artifacts`) and the artifact download in `pipeline/crawl.py` | **Drop.** No code-audit stage and no Limes-side secret scanner: vigil covers exposed `.git`, source maps, JS-bundle backends and JS-library CVEs, and its findings are ingested as `source = vigil` (§10 decision 1). |
| `code_search.py` (GitHub code search for owned roots next to a credential; opt-in, provisional) | **Drop.** It reused the dropped secret detectors; revisit only on demand. |
| `checks/` (dns, email, tls, web, network, cloud, api, ai, takeover, mailpolicy, catalogue; `leak` keeps only the HIBP check) | **Port** to `limes-checks`. The catalogue becomes data, loaded into the `finding_definitions` table. |
| `intel/` (crt.sh, InternetDB, RIPEstat, delegation, rate limiter) | **Port** to `limes-intel`. The rate-limit buckets move from Redis to Postgres or memory (§5.7). |
| `ct/` (certspotter supervisor, hook, ingest, match, Cert Spotter API, health) | **Port.** The Python hook becomes `limes ct-hook`, a subcommand of the same static binary. |
| `lookalike/` (dnstwist generator, RDAP, checks) | **Port.** The dnstwist fuzzers are reimplemented in Rust (about 400 LOC) with golden tests against dnstwist output captured once (§8). |
| `feeds/` (KEV, EPSS), `hibp.py` | **Port.** `pycvesearch` (a live cve.circl.lu lookup per CVE in `persistence.py:209`) is **dropped**: CVE metadata comes from the feeds tables. |
| `alerts/` (events, rules, channels, outbound, digest, issue sync, waiver tasks) | **Port** to `limes-alerts`, with an outbox table for delivery (§5.6). |
| `scoring.py`, `risk_detail.py`, `waivers.py`, `issue_groups.py` | **Redesign** `scoring.py` as `limes-score-v2` in `limes-scoring` (pure functions, §4.7). Port the rest to `limes-findings`. |
| `safe_fetch.py`, `scope.py`, `validators.py` | **Port first, with tests first.** They are the security core (§7). |
| `mcp/` | **Port** to `limes-mcp` on rmcp. |
| `monitor.py`, `continuous.py`, `event_queue.py`, `reaper.py`, `dns_delta.py`, `dangling.py` | **Redesign** into the scheduler and job kinds (§5). The Redis event queue becomes jobs with dedupe keys. |
| `sizing.py`, `autoscale.py`, `celery*.py` | **Replace.** Sizing is kept (it reads cgroup v2 limits). The autoscaler and Celery are dropped: tokio semaphores bound the concurrency. |
| `portfolios.py`, `subsidiaries.py`, `tags.py`, `owned_ranges.py`, `api_discovery.py`, `cloud_storage.py`, `exploit.py`, `evidence.py`, `identity.py`, `urlfiles.py`, `search.py`, `health.py` | **Port**, each into the crate that owns its domain. |
| `common_func.py` (whatportis, tldextract), `utilities.py`, `context_processors.py`, `definitions.py`, `init.py`, `db_ops.py`, `fsutil.py` | **Replace.** whatportis becomes the IANA service-names CSV embedded at build time. tldextract becomes the `psl` crate (updated daily on crates.io). The rest is mostly Django glue and is dropped. |

### 1.3 External tools (unchanged, still subprocesses)
subfinder, dnsx, groma (the network lane: port sweep, service fingerprinting and version-matched CVEs;
runs only as `groma scan --safe --offline`), nmap (`-sV` and a named set of safe NSE scripts, only as a follow-up
fallback for the services groma could not identify), httpx, nuclei (signed CVE templates on the probed services),
katana, gau, vigil (the web lane: DAST, runs nuclei internally), certspotter. All are Go, C or Lua, so none adds Python. The image has no `pip`, no
`whatportis --update`, no Python runtime, no mantis and no opengrep. curl is no longer needed: it only downloaded
code artifacts for the dropped code-audit stage, and katana/gau now only discover URLs for vigil. The tools are
baked into the worker image at pinned versions; no worker ever mounts `docker.sock` (§11).

amass is not used: v5 needs a long-running engine with its own database, and subfinder covers passive discovery.
Discovery gaps are closed with limes' own code instead.

---

## 2. Repository and Cargo workspace layout

The Rust code lives in a **new repository**. Its root is the Cargo workspace (no `rust/` subfolder).

```
<new repo>/
  Cargo.toml                 # [workspace], shared [workspace.dependencies], lints (unsafe_code = "forbid")
  Cargo.lock, rust-toolchain.toml, deny.toml, .gitignore, .env.example, LICENSE, README.md
  docs/                      # PLAN.md, TESTMAP.md, operator docs rewritten for the Rust build
  (as built) Dockerfile, compose.yaml, scripts/fetch-tools.sh at the repo root; TLS profile uses Caddy, not nginx
  .github/workflows/         # the CI gates of §8.3
  fixtures/                  # captured tool outputs for parser snapshots (§8.1)
  crates/
    limes-core/              # pure domain: ids, enums (AssetKind, ScopeTier, Role, Severity…), normalisation
                             #   (IDNA, PSL registrable domain, IP/CIDR, reserved ranges), validation, errors.
                             #   No I/O. Most property tests live here.
    limes-db/                # sqlx pool, migrations/ (sqlx migrate), repositories, ProjectScope, query structs
    limes-net/               # guarded HTTP (resolve_vetted, pinned_get, allowlisted_get), outbound URL vetting,
                             #   DNS (hickory), TLS probing helpers
    limes-crypto/            # AES-256-GCM secret box with key ids, token hashing, HMAC signing
    limes-exec/              # subprocess supervisor: process group, timeout, cancel, tail, redaction, 0600 secret files
    limes-scanners/          # per-tool argv builders + streaming parsers (JSONL, nmap XML, vigil and groma JSON)
    limes-checks/            # risk checks (dns/email/tls/web/network/cloud/api/ai/leak/takeover) + catalogue data
    limes-graph/             # security graph: node/edge repos, edge derivation, bounded traversal,
                             #   toxic-combination rules + interpreter, attack paths (§4.8)
    limes-intel/             # crt.sh, InternetDB, RIPEstat, Cert Spotter API, RDAP, KEV/EPSS feeds, HIBP, lookalike fuzzers
    limes-ingest/            # upsert of assets/facts/findings, fingerprinting, diff -> change events
    limes-scoring/           # pure score model (limes-score-v2), categories, forecast
    limes-alerts/            # rules, channels (webhook/Slack/Jira/email), digest, outbox delivery
    limes-jobs/              # queue, leases, scheduler, worker runtime, job-kind registry
    limes-pipeline/          # scan-run DAG (stages), dispatch rules, cadence, CT watch supervisor
    limes-auth/              # users, argon2, sessions, CSRF, OIDC, API tokens, RBAC policy
    limes-web/               # axum routers: html (Askama+htmx), api (JSON), static assets, middleware
    limes-mcp/               # rmcp tool server (HTTP + stdio), redaction, untrusted-text wrapping
    limes-reports/           # report model, HTML/print templates, XLSX/CSV
    limes-testkit/           # test helpers: db fixtures, fake scanner binaries, sample tool outputs
  bins/
    limes/                   # ONE binary, clap subcommands:
                             #   serve | worker --queues scan,io | scheduler | ct-watch | ct-hook
                             #   migrate | admin (create-user, reset-password) | mcp-stdio | seed-bench
  (as built) templates/ and static/ live inside crates/limes-web/ (Askama templates compiled in; static served
  from the crate's directory, so the image copies it to the same path it was built at)
```

What moves from the old repository, and how:

| Item | Into the new repo |
|---|---|
| `rust/` skeleton (workspace `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `crates/limes-core`, `bins/limes`) | Moved to the root, history not kept (one initial commit). `rust/target/` is not moved. |
| `docs/rust-migration/PLAN.md` | `docs/PLAN.md` |
| Tool output samples under `web/tests` fixtures | `fixtures/`, as data only |
| `docs/sso.md`, `docs/mcp.md`, `docs/realtime*.md`, `docs/alerting.md`, `docs/reports.md`, `docs/remediation.md` | Rewritten for the Rust build when the matching milestone lands, not copied |
| `config/nginx`, `docker-compose*.yml`, `.env.example`, `.github/workflows`, `install.sh`, `update.sh`, `LICENSE` | Rewritten (no Redis, no pgbouncer, no Python); LICENSE copied |
| `web/` (Django, templates, static, tests), `scripts/gen_env.py`, `certs/`, `secrets/` | **Not carried over.** The old repository stays the read-only reference (the Django tests are the specification, §8) and is archived at cut-over. |

Rules:
- The dependencies form a DAG: `core` ← `db`/`net`/`crypto` ← domain crates ← `pipeline`/`web`/`mcp` ← `bins/limes`.
- Domain crates never depend on `limes-web`.
- One binary and one image, with the role chosen by subcommand, as today ("same image runs every service").
- A cargo-deny config (licenses, advisories, duplicate versions), `cargo audit` in CI, and `Cargo.lock` committed.
- MSRV is pinned in `rust-toolchain.toml`.

Compose services after the rewrite are `db`, `web` (`limes serve`, which also serves `/mcp` when enabled),
`worker-scan`, `worker-io`, `scheduler`, `proxy` (nginx/TLS profile) and `ct-watch` (profile `realtime`). The
`migrate` one-shot stays (`limes migrate`). Redis, pgbouncer, beat, worker-orch and the separate `mcp` service are
removed.

---

## 3. Framework and crate choices

Versions are from crates.io on 2026-12-17. "Updated" is the date of the last release.

| Concern | Choice (version, updated) | Why / alternatives |
|---|---|---|
| Async runtime | tokio 1.54 (2026-12) | The standard choice. |
| Web | **axum 0.8.9** (2026-04) | tower middleware, extractors, the de-facto standard. actix-web and poem were not needed. |
| Templates | **askama 0.16.1** (2026-09) + askama_web 0.16 | See §3.1. |
| Partial updates | htmx 2.x (vendored file, not a crate). axum-htmx 0.8 (2025-06) is optional for header helpers; about 30 lines of our own code would do the same. | |
| DB | **sqlx 0.9.1** (2026-11), Postgres, rustls | `query!`/`query_as!` are checked at compile time against the migrations (offline mode, `.sqlx/` committed). sea-orm 2.0 was rejected: the core queries (upsert-with-diff, SKIP LOCKED, window functions, partial indexes) are raw SQL anyway. |
| Migrations | `sqlx migrate` (built in) | refinery is not needed. |
| Sessions | **tower-sessions 0.15** (2026-02) + tower-sessions-sqlx-store 0.16 (2026-11) | Server-side sessions in Postgres. The cookie holds only the id. Expiry runs as a job. |
| Login plumbing | Our own (about 200 LOC) on tower-sessions | axum-login 0.19 (2026-11) was considered. Our RBAC is project-scoped and custom, so axum-login would only cover the easy part. Re-evaluate in M1. |
| Passwords | argon2 0.6 (2026-08), Argon2id with OWASP parameters | |
| OIDC | **openidconnect 4.1** (2026-10) | PKCE, nonce, ID-token verification. Its HTTP client is pluggable: we pass `limes-net`'s guarded client so discovery, JWKS and token calls get the SSRF rules (invariant 12). The algorithms are restricted to RS256/ES256. Our own checks stay on top: RSA ≥ 2048 bits, the 32 KB size cap, and `azp` with several audiences (§7). |
| SAML | **Not supported (decided).** samael is 0.0.22 (2026-07), pre-1.0, and binds libxmlsec1 (C). The current product has no SAML either. If it is ever required, broker it through an IdP (Keycloak or Entra) that speaks OIDC to Limes. |
| JWT (only if needed outside openidconnect) | jsonwebtoken 12 (2026-11) | |
| CSRF | Our own: a per-session synchronizer token (htmx sends it via `hx-headers` on `<body>`), plus a `Sec-Fetch-Site`/`Origin` check on unsafe methods | The axum CSRF crates are small and thinly maintained. This is about 60 LOC and easy to test. |
| Rate limiting | tower_governor 0.8 (2025-08) for per-IP limits. In-process keyed buckets (`governor`) for per-token limits. | One web process, so in-memory is correct. With more than one web replica, move the buckets to a Postgres table (§5.7). The limit fails closed by construction: no external store can be "down". |
| HTTP client | reqwest 0.13.5 (2026-09), rustls, `redirect::Policy::none()`, `.resolve(host, vetted_ip)` for pinning, `no_proxy()` | Matches `pinned_get`. |
| DNS | hickory-resolver 0.26 (2026-11) | Also used by the checks (MX, TXT, CAA, NS, DMARC/SPF). |
| Public suffix | psl 2.1.280 (2026-12-16, auto-updated) | Replaces tldextract. Private-domain suffixes are included, as today. |
| Validation | garde 0.23 (2026-05) for form and API DTOs. Our own `limes-core` newtypes (`Hostname`, `PublicIp`, `Slug`) that are valid by construction. | |
| IP/CIDR | ipnet 2.12, idna 1.1 | |
| Crypto | aes-gcm 0.11 (AES-256-GCM, a 96-bit random nonce per value, key id prefix for rotation), sha2, hmac, `rand` (OS CSPRNG), secrecy 0.10 for in-memory secrets | Replaces Fernet. No old ciphertext exists, so nothing has to stay compatible. |
| Subprocess | `tokio::process` + `std::os::unix::process::CommandExt::process_group(0)` + `nix::sys::signal::killpg`; process-wrap 11.1 (2026-12) as a ready-made alternative | §5.3 |
| Cron | croner 5.0 (2026-12) | Parses cron expressions for report schedules and system ticks. |
| Queue | Our own on sqlx. Fallback: **apalis 1.4 / apalis-postgres 1.2** (2026-11/12), both active. Also seen: graphile_worker 0.15 (2026-11). Rejected: sqlxmq (last release 2025-05, low use), underway 0.2 (2025-07, small), pgmq (needs a Postgres extension). | §5.1 |
| MCP | **rmcp 3.15** (2026-12-15), the official `modelcontextprotocol/rust-sdk`, features `server`, `transport-streamable-http-server` and `transport-io` | Replaces `mcp==1.30.0`. The tower layer does bearer auth before rmcp sees the request. |
| Email | lettre (SMTP + rustls) | Digests, remediation requests, report delivery. |
| XLSX | rust_xlsxwriter | Report exports. CSV with the `csv` crate. |
| Config | Plain `serde` struct loaded from env (and an optional TOML file) by our own loader, or figment 0.10 | figment works but its last release was 2024-05. A 100-line loader with explicit `LIMES_*` names, required-secret checks and a refusal of placeholder values (`CHANGE_ME`) is preferred. |
| Observability | tracing 0.1 + tracing-subscriber (JSON logs), `metrics` + a Prometheus exporter on an internal port, optional opentelemetry 0.33 OTLP export | Spans per request and per job, with `project_id`, `run_id` and `job_id` as fields. A redaction layer keeps secret-typed fields (`secrecy::SecretString`) from ever being formatted. |
| Testing | `#[sqlx::test]` (a fresh DB per test), insta 1.49 (snapshot parsers and templates), proptest, testcontainers 0.29 (CI Postgres), wiremock (HTTP fakes) | §8 |

### 3.1 Askama vs Maud (vs MiniJinja)

| | Askama 0.16 | Maud 0.28 | MiniJinja 3.1 |
|---|---|---|---|
| Model | Jinja-like files compiled into Rust structs | A Rust macro DSL, with markup inside Rust code | Jinja interpreted at runtime |
| Type checks | Compile time (missing field = build error) | Compile time | Runtime |
| Escaping | Automatic for `.html` (`|safe` is opt-in and easy to grep) | Automatic (`PreEscaped` is opt-in) | Automatic |
| Porting 50 Django templates | Close to line by line (`{% block %}`, `{% include %}`, filters) | A full rewrite into a DSL | Close to line by line |
| Edit loop | A recompile (incremental, seconds) | A recompile | Hot reload |
| Non-Rust contributors | Can edit HTML files | Have to read Rust | Can edit HTML files |

**Askama is chosen.** It keeps HTML in files with Jinja syntax that the team already knows from Django, it checks
everything at compile time, and it escapes by default. Maud would be equally safe, but it pushes all markup into
Rust and costs more to restyle. MiniJinja gives up compile-time checks, and those checks are the main reason to
render in Rust at all.

Guard rails:
- CI fails on any `|safe` outside an allowlisted set of templates.
- Templates take view-model structs, never DB rows. That keeps fields like `request_headers` out of templates by type.

---

## 4. Data model and storage architecture

### 4.1 Principles
1. **Inventory first.** An asset exists apart from scans. One row per `(project, kind, value)`.
2. **Current state plus change history, not per-scan copies.** Scanners report *observations*. Ingestion compares
   each one with the current value: an unchanged value only moves `last_seen`, a changed value writes one history row
   and one change event. That gives history and "what changed" without storing the same thing again on every run.
3. **One finding model.** Scanner findings (nuclei, vigil), configuration checks (TLS, DNS, email, exposure) and
   graph combinations (§4.8) are the same thing: a *definition* that holds on an *asset* at a *location*. One canonical row per
   fingerprint, with a lifecycle. "Issues" (a definition across assets) are a grouped query, not a separate table.
4. **Every project-owned row carries `project_id`.** Child FKs are composite `(project_id, x_id)` →
   `parent(project_id, id)`, so the database itself refuses a finding whose asset belongs to another project.
5. **JSONB only for evidence and tool-specific payloads.** Anything filtered, sorted, grouped or joined is a column.
6. **Postgres plus a blob store.** Raw tool output, screenshots and crawl artifacts go through an `ArtifactStore`
   trait (filesystem in the MVP, keys `<project>/<run>/<job>/<name>`; S3-compatible post-MVP) with a retention job.
   Rows hold keys and hashes. **Inventory never depends on a blob:** losing or expiring an artifact removes the
   evidence link ("expired" in the UI), never an asset, fact or finding.

Keys are `bigint generated always as identity`. URLs show ids only inside a project slug, and every lookup is
`WHERE project_id = $scope AND id = $id`, so ids being guessable is harmless (IDOR is prevented by scoping, not by
hiding ids). Times are `timestamptz`. Enums are Postgres `text` with `CHECK` constraints, which are easier to
migrate than `CREATE TYPE`, and are mirrored by Rust enums through `sqlx::Type`.

### 4.2 Tables by domain (core columns only)

**Identity and access**
- `users` (id, username unique, email citext unique-when-not-null, password_hash nullable, is_active, is_global_admin, global_role ∈ {pentester, auditor}, created_at, last_login_at)
- `oidc_identities` (user_id, issuer, subject; unique (issuer, subject), unique (user_id, issuer))
- `sessions` (managed by tower-sessions-sqlx-store)
- `projects` (id, slug unique, name, brand_keywords text[], settings jsonb, created_at)
- `project_members` (project_id, user_id, role ∈ {read_only, standard, admin}; PK (project_id, user_id)). A trigger or service check keeps at least one admin per project.
- `api_tokens` (id, public_id char(8) unique, user_id, name, sha256 bytea, scope ∈ {read, read_write}, expires_at, revoked_at, burned_at, last_used_at)
- `audit_log` (id, at, actor_user_id null, actor_name, token_id null, project_id null, action, target_kind, target_id, detail jsonb, outcome). **One table** replaces `AccessAudit`, `McpCallLog` and the remediation and waiver event trails. It is partitioned by month and purged by retention per `action` class (MCP 90 days, access changes kept).

**Inventory**
- `assets` (project_id, id, kind ∈ {root_domain, hostname, ip, cidr, api, storage_bucket, url_endpoint?}, value, parent_id, subsidiary_id, scope_tier ∈ {owned_root, owned_host, co_brand, candidate, rejected}, active_authorized bool, state ∈ {active, missing, stale, retired}, cadence_tier ∈ {crown_jewel, standard, inactive, off}, confidence real, first_seen, last_seen, missed_count, next_check_at, next_scan_at, last_check_at, added_by, decision_reason; unique (project_id, kind, value))
  - Indexes: `(project_id, scope_tier, state)`, `(next_check_at) where cadence_tier <> 'off'`, and a trigram GIN on `value` for search.
- `graph_nodes` and `graph_edges` (§4.8). They hold the attribution graph and the security graph, and replace `AssetFact`, the M2Ms with `IpAddress` and `Port`, and parent chains other than the hostname→root parent.
- `asset_facts` (project_id, id, asset_id, kind ∈ {dns, http, tls, ports, tech, whois, internetdb, cdn, screenshot, api_doc}, key text, value jsonb, value_hash bytea, first_seen, last_seen, source; unique (asset_id, kind, key); `id` exists so a service or technology fact can be a graph node). **The current state.** One row per fact, for example `(http, 'https:443')` or `(tls, '443')`, or `(tech, 'nginx')` whose value holds the version.
- `asset_fact_history` (asset_id, kind, key, value jsonb, valid_from, valid_to, source). Only *changes* are written, so its size grows with churn, not with scan count. Partitioned by `valid_from`, monthly, with a BRIN index.
- `tags`, `asset_tags`, `subsidiaries`, `portfolios` (a saved filter: `filter jsonb` validated against a schema, plus explicit `portfolio_assets` for pins)
- `cert_sightings` (project_id, id, tbs_sha256, cert_sha256, asset_id, names text[] ≤100, other_names int, wildcard, issuer, not_before, not_after, log_uri, entry_index, source, first_seen_at; unique (project_id, tbs_sha256))
- `lookalikes` (project_id, domain, root_asset_id, fuzzers text[], status, dns jsonb, rdap jsonb, ct jsonb, http jsonb, decided_by, decided_at; unique (project_id, domain))

**Findings**
- `finding_definitions` (id text such as `tls.expired_cert`, `cve:CVE-2024-1234` (one definition for a CVE whichever of groma, vigil or nuclei reports it, at location `host:port`, so two tools on the same asset and port are ONE finding), `vigil:exposure.git_config` or `combo.dangling_takeover`, source ∈ {check, nuclei, vigil, nmap, graph, groma}, category ∈ {website, encryption, email, dns, network, vulnerabilities, reputation, brand, leakage}, labels text[] (a closed vocabulary such as `admin_panel`, `login_surface`, `takeover_capable`, `public_bucket`, `database_service`, `dangling_dns`; scanner definitions get labels from a mapping of vigil classes and nuclei tags in code; the combination rules of §4.8 match labels, not definition ids), title, description, why_it_matters, remediation, default_severity, scored bool, provisional bool, informational bool, cwe text[], cve text[], version). Check definitions are seeded from code at start-up. Scanner definitions are upserted the first time they are seen.
- `findings` (project_id, id, asset_id, definition_id, location text (normalised URL path, port, parameter or file:line), fingerprint bytea = sha256(asset_id ‖ definition_id ‖ location), severity smallint, confidence ∈ {verified, likely, unverified}, status ∈ {open, fixed, waived, false_positive, regressed}, first_seen, last_seen, fixed_at, reopened_count, evidence jsonb (latest, capped), last_run_id; unique (project_id, fingerprint))
  - Indexes: `(project_id, status, severity desc)`, `(project_id, definition_id) where status in ('open','regressed')`, `(asset_id) where status = 'open'`.
- `finding_sightings` (finding_id, run_id, seen_at, evidence_hash). Kept for "found again in run N" and the precision stats. Retained 180 days. Partitioned monthly.
- `finding_cves` (finding_id, cve) → `cve_intel` (cve PK, cvss, epss, epss_pct, kev bool, kev_added, updated_at)
- `waivers` (project_id, id, kind ∈ {accepted_risk, false_positive}, scope ∈ {finding, definition_all_assets, definition_selected_assets}, definition_id, finding_id null, justification, requested_by, approver_id, approved_at, expires_at, revoked_at, revoked_by) + `waiver_assets` for the selected scope. A finding is "waived" when it is computed as such (a view joining the active waivers), so a waiver on all assets also covers future ones with no back-fill.
- `notes` (project_id, id, author_id, body, created_at, plus exactly one of finding_id / remediation_id / waiver_id / asset_id, enforced with `CHECK (num_nonnulls(...) = 1)`)
- `remediation_requests`, `remediation_items` (request_id, finding_id), `remediation_messages`. Their events go to `audit_log`.

**Scans and jobs**
- `scan_runs` (project_id, id, root_asset_id, profile, mode ∈ {asm, full, check}, status ∈ {queued, running, cancelling, cancelled, succeeded, partial, failed}, initiated_by, trigger ∈ {manual, cadence, event, mcp}, created_at, started_at, finished_at, error)
- `scan_jobs` (project_id, id, run_id, asset_id, stage, status, attempt, started_at, finished_at, output_dir, error). The domain view of work. Its queue twin is `jobs` (§5.1).
- `command_logs` (job_id, argv_redacted text[], exit_code, duration_ms, timed_out, cancelled, tail text ≤64 KB, started_at)
- `workers` (id, name, kind ∈ {local, remote}, queues text[], slots int, version, labels jsonb, token_public_id null, token_sha256 null, public_key null, last_heartbeat_at, registered_at, revoked_at). MVP: local workers register themselves at start-up; the token and key columns are used only by remote workers (§5.0).
- `worker_join_keys` (id, sha256, created_by, expires_at, used_at, used_by_worker_id). Single-use. Post-MVP, with remote workers.
- `asset_category_coverage` (asset_id, category, status ∈ {assessed, not_applicable}, last_covered_at, job_id; PK (asset_id, category)). Written when a covering job succeeds; read by scoring (§4.7). A missing row means unassessed.
- `schedules` (name PK, cron or interval, next_run_at, last_run_at, last_status, enabled). System ticks and report schedules.

**Events, alerts, reports, config**
- `change_events` (project_id, id, kind, asset_id, finding_id, severity, title, detail jsonb, created_at, immediate bool, coalesce_key, notified_at, digested_at). Partitioned monthly, retained 400 days.
- `alert_rules`, `alert_integrations` (secrets as `bytea` AES-GCM ciphertext; the API shows `is_set` and the last 4 characters), `deliveries` (the outbox: event_id × channel, status, attempts, next_attempt_at, last_error_code)
- `in_app_notifications` + `notification_reads`, `feed_dismissals`
- `score_snapshots` (project_id, date, model_version, score, raw_score, grade, coverage, categories jsonb, top_penalties jsonb; PK (project_id, date)), `asset_scores` (asset_id PK, model_version, score null when unassessed, raw_score, grade, coverage, categories jsonb, updated_at): the current score, maintained by ingestion
- `report_templates`, `report_schedules`, `report_runs` (unique (schedule_id, period_key))
- `proxies`, `scan_identity` (per project, with header values encrypted and a per-asset override table), `feed_state`, `provider_cursors` (provider, key, cursor jsonb, next_allowed_at), `rate_buckets` (only if more than one web replica)

### 4.3 Fingerprinting and dedup rules
- **Asset value normalisation** lives in `limes-core`, the single place: lowercase, IDNA to ASCII, strip the trailing dot,
  reject wildcards and reserved IPs, canonicalise CIDRs. Property tests check that `normalise(normalise(x)) == normalise(x)`.
- **Finding location normalisation** depends on the source:
  - vigil and nuclei: scheme + host + path with the query keys sorted and their values dropped, plus the parameter name;
  - checks: port or record name;
  - graph combinations: the rule id only, so one combination finding exists per (anchor asset, rule) however its
    contributing nodes change; the contributing path lives in `attack_paths` (§4.8).
- **Category and severity per definition.** Scoring counts each definition once per asset at its highest severity,
  the same rule as today's A4 ("the same issue on 50 URLs is one penalty").
- **Fixed only when proven.** At the end of each `scan_job`, open findings on that asset whose `definition.source`
  was **covered by a successful job of that stage** and that were not seen again become `fixed`. A failed or partial
  stage never closes anything. A fixed finding seen again becomes `regressed` (`reopened_count += 1`, "first detected"
  resets as UpGuard does).
- **Coverage is recorded in the same transaction.** A successful job upserts `asset_category_coverage` for each
  category its stage covers on that asset (`assessed`, or `not_applicable` when the stage found nothing to test,
  such as no MX or no HTTP service). Scoring reads only these rows (§4.7).

### 4.4 Ingestion path (one transaction per batch)
1. A parser streams records from the tool output file. A batch holds at most 500 records.
2. `limes-ingest::apply(scope, batch)` runs in **one transaction**:
   - upsert the assets, enforcing the scope gate: a new hostname under an owned root becomes `owned_host`, anything else becomes `candidate`;
   - upsert the facts with `INSERT … ON CONFLICT DO UPDATE … WHERE value_hash IS DISTINCT FROM excluded.value_hash RETURNING (xmax = 0) AS inserted, old_value`. A data-modifying CTE writes the history row and the `change_events` row for real changes only;
   - upsert the findings by fingerprint, giving new, regressed or seen;
   - derive graph nodes and edges from the changed facts (§4.8);
   - enqueue follow-up jobs, including `evaluate_combinations` for the touched assets, in the **same** transaction (an outbox), so a crash can neither lose them nor double them.
3. After commit, `pg_notify('limes_jobs', queue)` wakes the workers, and `asset_scores` are recomputed for the touched assets (cheap and pure: `limes-scoring` over the open findings of N assets).

### 4.5 Read paths (why the dashboard needs no cache)
- **Overview counts.** One query per card with `count(*) FILTER (WHERE …)` on indexed, project-scoped columns. The
  score comes from `asset_scores` plus a P10 percentile over at most a few thousand rows. The phase-0 target (p95 < 500 ms on 200k hosts, 50k findings) is reachable without a cache. If not, a 30 s per-project memo inside the web process (moka) is enough, because one web process is the unit of scale.
- **Issues view.** `GROUP BY definition_id` over `findings WHERE project_id=$1 AND status IN ('open','regressed')`, joined to `finding_definitions` and the waiver view, using the partial index.
- **"What changed" over 30/90 days.** `change_events` by `(project_id, created_at)`.
- **Global search.** A `pg_trgm` GIN on `assets.value`, `findings` (definition title through a join) and `lookalikes.domain`, plus a `tsvector` on `finding_definitions`.

### 4.6 Datastores considered and rejected
| Store | Would buy | Verdict |
|---|---|---|
| Redis | Broker, locks, cache, rate limits, event queue | **Dropped.** Each of these is now a Postgres table, a tokio primitive or in-process memory. That removes a service whose job state was invisible to SQL (a root cause in phase 0) and the "Redis down" failure branches. |
| pgbouncer | Connection fan-in for hundreds of Celery processes | **Dropped.** About 4 Rust processes × a pool of 10–20 connections stays far under `max_connections`. Without it, `LISTEN/NOTIFY`, session advisory locks and prepared statements work normally. |
| OpenSearch / Meilisearch / tantivy | Full-text search | **Rejected.** The searchable corpus is hostnames and finding titles for one organization (at most hundreds of thousands of rows). `pg_trgm` handles substring and fuzzy hostname search, which is what users type. Revisit only if crawled page bodies or JS ever become searchable (tantivy embedded would be the step). |
| ClickHouse / TimescaleDB | Columnar time-series analytics | **Rejected for now.** Change-only history keeps the volume to O(changes). Monthly partitions plus BRIN plus retention cover 1/3/12-month trends. Revisit if `asset_fact_history` passes about 100M rows; TimescaleDB compression is the cheapest step because it is the same database. |
| Graph database (Neo4j) or the Apache AGE extension | Cypher queries over the security graph | **Rejected.** Rules are 1–3-hop patterns and traversals are bounded, which plain SQL and recursive CTEs handle; a second store would break the one-transaction ingest and the composite-FK tenancy (§4.8). |
| Object storage (S3/MinIO) | Artifacts | **Post-MVP.** The filesystem volume behind the `ArtifactStore` trait is the MVP. An S3-compatible backend is needed only when scan workers run on separate hosts (§5.0). |

### 4.7 Score model `limes-score-v2`

The legacy code stamps its model `limes-score-v3` (called v1 in this plan and the A4 design). No snapshot is carried
over, so the Rust series starts at `limes-score-v2` and the legacy string is never written.

**What the legacy model does, and what v2 keeps** (`web/limes/scoring.py`):

| Legacy rule | v2 |
|---|---|
| 950 scale; grades A ≥ 800, B ≥ 600, C ≥ 400, D ≥ 200, F below | **Kept.** |
| Points per distinct issue at its worst severity: critical 200, high 80, medium 25, low 5, info 0 | **Kept** as the severity curve (convex: one critical outweighs about 2.5 highs or 40 lows). |
| One penalty per issue per asset, however many URLs (A4) | **Kept**, keyed by `definition_id`. |
| Ceilings: any critical caps the asset at 599 (C), any high at 799 (B) | **Kept.** This is what makes a severe issue dominate whatever the category weights are. |
| Project score = nearest-rank P10 over owned, assessed assets (weakest link; duplicating the estate changes nothing) | **Kept.** |
| Provisional checks cost 0 | **Kept**, and informational definitions also cost 0. |
| Headline excludes active waivers; raw score keeps them; expiry honoured at read time | **Kept.** A `false_positive` waiver is excluded from the raw score too: it is not a risk. |
| Penalties are a plain sum over all issues on the asset, with no category weights | **Changed.** Eight missing-header lows (40 points) cost half a high, and a TLS medium costs exactly what an exposed-service medium costs. |
| Coverage = share of roots with a fresh DAST baseline; checks freshness tracked apart | **Changed** to per-(asset, category) coverage, so an asset only assessed for email cannot show a clean 950. |

**How other ratings weigh categories** (from their public descriptions, which do not publish exact formulas):
BitSight groups risk vectors into compromised systems, diligence, user behaviour and public disclosures and weighs
compromised systems (malware, botnet traffic) most; SecurityScorecard publishes about ten factors (network security,
DNS health, patching cadence, application security, IP reputation, information leak, and so on) and says its factor
weights come from breach-likelihood correlation; UpGuard derives its score from per-risk severities across its
categories. Limes has no breach-outcome data to fit weights and no botnet telemetry, so its weights are an explicit,
versioned judgement, with exploitable exposure ranked first, hygiene next, and noisy signals last.

**Categories and weights** (`w`, sum 100; a compile-time assertion checks the sum):

| Category | Check groups and sources mapped to it | w | Why |
|---|---|---|---|
| vulnerabilities | nuclei and vigil findings (except vigil's exposure classes), CVEs from service versions | 25 | Directly exploitable; the main ASM signal. |
| network | exposed services and ports (`network.*`), risky protocols | 15 | Exposed management and database ports are a leading breach path. |
| website | `web.*`, `api.*`, `ai.*` checks (headers, exposed admin, misconfig) | 15 | Common, actionable, but mostly hardening. |
| leakage | `leak.*` (HIBP), open cloud storage (`cloud.*`), vigil exposure classes (exposed `.git`, source maps, keys in JS bundles) | 12 | A leaked credential is often a direct compromise; kept below vulnerabilities because many hits are low-impact keys. |
| encryption | `tls.*` | 12 | Expired or weak TLS is visible and fixable; rarely the breach itself. |
| email | `email.*`, `mailpolicy.*` | 8 | Spoofing risk; per-root, so few assets carry it. |
| dns | `dns.*`, `takeover.*` | 8 | Hygiene; takeovers are critical and are caught by the ceiling, not the weight. |
| reputation | IP blocklists | 5 | Noisy on shared, CDN and cloud IPs. |
| brand | lookalike domains | 0 | Shown, never scored: the lookalikes are not the customer's assets. |

**Formulas.** For an asset `a`:
1. `F(a)` = open or regressed findings on `a` whose definition is scored, not provisional and not informational.
   The headline drops findings under any active waiver; the raw score drops only `false_positive` waivers.
2. Effective severity `s'(d)`: the definition's worst severity on `a`, raised one level (capped at critical) when
   it carries a CVE listed in CISA KEV. EPSS is shown but not scored in v2.
3. Confidence factor `k(d)` = 1.0 for verified and likely, 0.5 for unverified.
4. `raw_c(a) = Σ_{d ∈ F(a), cat(d) = c} k(d) · p(s'(d))` with `p` = {critical 200, high 80, medium 25, low 5}.
5. Category subscore `S_c(a) = 100 · exp(−raw_c(a) / τ)` with `τ = 160`. One low gives 97, one medium 86, one high
   61, one critical 29, ten lows 73: many small issues saturate instead of adding up to a critical.
6. `A(a)` = categories with `w_c > 0` whose `asset_category_coverage` row is `assessed` and no older than 30 days;
   `N(a)` = those marked `not_applicable` (for example email on a host with no MX that is not a root, website on a
   host with no HTTP service). Asset coverage `cov(a) = Σ_{A ∪ N} w_c / Σ w_c`.
7. The asset is **scored** only if `cov(a) ≥ 0.5` and `A(a)` is not empty; otherwise its score is `null`
   ("Not assessed"), never 950.
8. `base(a) = 950 · Σ_{c ∈ A(a)} w_c · S_c(a) / (100 · Σ_{c ∈ A(a)} w_c)`.
9. Ceiling: `cap(a)` = 599 if some `d ∈ F(a)` has `s'` critical and `k = 1`, else 799 if high with `k = 1`, else 950.
   Unverified findings never trigger a ceiling.
10. `score(a) = round(min(base(a), cap(a)))`.

For a project: `score = P10_nearest_rank({score(a) : a owned, in scope, scored})`, or "Not assessed" when that set is
empty. Category score `c` = P10 over assets with `c ∈ A(a)` of `950 · S_c(a) / 100`, capped by the same ceiling
computed from category `c` alone. Project coverage = mean `cov(a)` over the owned scorable assets (root domains,
hostnames, IPs), shown next to the score with the count of unscored assets.

**From the unified findings.** One query per recompute: open/regressed `findings` of the touched assets joined to
`finding_definitions` (scored, category), the active-waiver view, `finding_cves`→`cve_intel` (KEV) and
`asset_category_coverage`, grouped by `(asset_id, definition_id)` with `max(severity)`. The rows go into the pure
function `limes_scoring::asset_score(&AssetInput) -> AssetScore`, and the project roll-up is a second pure function
over `asset_scores`. `forecast` is the same function with an extra excluded set. Top penalties are the findings
ordered by their marginal effect on `score(a)`.

**Graph combinations (§4.8) are not scored in v2.** Their definitions have `scored = false`, the same zero-cost
class as provisional and informational ones (invariant 7), so all 13 invariants hold unchanged. That is deliberate:
a combination's constituents are already scored (and already trigger the ceilings), so scoring the combination too
would count the same risk twice, and a combination can span two assets (a bucket and the host that references it),
which would break locality (invariant 6). Combinations act on **priority**, not on the score: they sort first in
Top risks, Issues and the remediation wizard, and they can trigger immediate alerts. A later model version may add a
combination ceiling (a verified critical combination caps its anchor asset at 599); that is a new `model_version`
whose locality invariant would be restated as "a finding changes only its own asset, or the anchor of a combination
it contributes to" (§9.2 P4).

**Versioning.** Weights, `τ`, the curve and the thresholds are constants of the model version. Changing any of them
bumps `model_version`; snapshots store it and the history chart breaks the line at a version change.

**`limes-score-v3`, in shadow.** v2 hides the worst tenth of the assets, leaves out assets it could not assess, and
charges nothing for a finding in an unassessed category. `limes_scoring::v3` is the candidate that answers this. It is
computed from the same rows as v2 and shown on the overview as a preview; the rating, `asset_scores` and
`score_snapshots` stay v2.
- Host: `R = Σ points · confidence · threat` over distinct open unwaived risks (points as in v2; confidence 1, or 0.5
  when unverified; threat 2 for a CVE in KEV, 1.5 from EPSS 0.1 on, else 1), `loss = 1 − exp(−R / 320)`,
  `score = 950 · (1 − loss)`.
- Project: `950 · (1 − mean(loss⁴)^(1/4))` over the live owned hosts, capped at 799 by a confirmed critical and at 599
  by one that is also in KEV. A domain is the same over its hosts; a category is the same over its own risks; the
  project is not built from category scores.
- A name is live when its newest lookup (at most 30 days old) found an address. A dead name with a risk adds its loss
  but is not counted in the divisor, and the mean never exceeds the worst host's loss.
- The gain of a fix is the project scored without that definition.

The constants are a judgement. Before v3 replaces v2, note that the legacy code used the same version string.

**Property tests** (proptest over generated assets and findings):
1. Bounds: `0 ≤ score ≤ 950` for every asset, category and project.
2. Monotonicity: adding a scored open finding never raises any score; fixing or waiving one never lowers the headline.
3. Dedup: the same definition at N locations on one asset scores exactly as N = 1.
4. Ceilings: a verified or likely critical ⇒ the asset is ≤ 599; a high ⇒ ≤ 799.
5. No fake clean: an asset with `cov < 0.5` or no assessed category has score `null`; a project with no scored asset is "Not assessed".
6. Locality: a finding in category `c` changes only `S_c` of its own asset.
7. Zero-cost classes: provisional, informational, `brand` and graph-combination findings never change a score.
8. Duplication invariance: duplicating every asset with its findings leaves the project score unchanged.
9. Immediate recovery: after a verified fix the asset score equals its score before the finding existed.
10. Waiver expiry: once `expires_at` passes, headline and raw agree for that finding.
11. Raw vs headline: `headline ≥ raw` always.
12. Determinism: the result does not depend on input order.
13. Reconciliation: the category counts on Overview add up to the open issues on the Issues page.

### 4.8 Security graph (external attack surface)

**What Wiz does, and what carries over.** From Wiz's public material: its Security Graph models cloud resources,
identities and permissions as nodes and their relations as edges, and attack-path analysis walks that graph for
chains of individually modest issues that reach a valuable asset, ranking paths by impact and pointing at choke
points where one fix breaks many paths ([attack path analysis](https://www.wiz.io/academy/attack-path-analysis)).
A *toxic combination* is several manageable risks that together make one critical issue, such as an internet-exposed
machine with an exploitable vulnerability that can reach sensitive data; the factors combined are network exposure,
vulnerabilities, excessive permissions, unprotected data and lateral movement, and the ranking turns very large
finding counts into a short list of critical paths
([anatomy of a toxic combination](https://wiz.io/blog/the-anatomy-of-a-toxic-combination-of-risk)). Wiz ASM applies
this outside-in: it discovers internet-facing domains, IPs and APIs, validates exposures, and links them to owners
and to what sits behind them ([introducing Wiz ASM](https://www.wiz.io/blog/introducing-wiz-asm)). Wiz also
describes graph-based blast-radius analysis as the impact an incident could have
([incident response](https://wiz.io/blog/wiz-security-graph-enhances-cloud-incident-response)).

Limes sees only the outside, so its graph is an **external attack-surface graph**. Wiz's four context dimensions
map as follows:

| Wiz dimension | Limes external analogue (signals it already collects) |
|---|---|
| Exposure | Owned host or IP that answers from the internet; open ports; no WAF/CDN in front (`cdn` fact); origin IP reachable directly |
| Vulnerability | Findings with CVEs, KEV and EPSS (`cve_intel`), vigil-verified findings |
| Identity | Authentication surface: login forms, admin panels, default credentials, SSO endpoints (definition labels) |
| Data | Storage buckets, database services, data-exposure findings, leaked keys in JS |
| Ownership / business context | Subsidiary, cadence tier `crown_jewel`, tags such as `production` |

**Decision: Postgres only, two tables over the existing inventory.** No graph database and no Apache AGE (§4.6).
AGE would add Cypher, but it is an extension not offered by every managed Postgres, its graphs live outside our
tables (so the composite-FK tenancy and sqlx compile-time checks would not cover them), and our queries do not need
it: rules are 1–3-hop joins and traversals are bounded. A recursive CTE with a depth bound and Postgres's `CYCLE`
clause covers blast radius. Expected size is a few edges per asset (at most a few million rows per instance).

```
graph_nodes (project_id, id, kind ∈ {asset, service, tech, cert, subsidiary, external},
             asset_id null, fact_id null, cert_id null, subsidiary_id null, value text null,
             CHECK exactly one ref is set, or kind = 'external' and value is set,
             composite FKs (project_id, <ref>) → <table>(project_id, id) ON DELETE CASCADE,
             unique (project_id, kind, <ref or value>))
graph_edges (project_id, id, src_node_id, dst_node_id, kind, source, run_id null,
             confidence real CHECK 0..1, evidence jsonb (small, capped), first_seen, last_seen,
             state ∈ {active, ended}, ended_at,
             FK (project_id, src_node_id) and (project_id, dst_node_id) → graph_nodes(project_id, id),
             unique (project_id, src_node_id, dst_node_id, kind))
index (project_id, src_node_id) where state = 'active'; index (project_id, dst_node_id) where state = 'active'
attack_paths (project_id, finding_id, rule_id, rule_version, node_ids bigint[], edge_ids bigint[],
              contributing_finding_ids bigint[], evaluated_at; PK (finding_id))
```

- **Node mapping.** Domains, hostnames, IPs, CIDRs, APIs and storage buckets are `assets` (bucket is a new asset
  kind). A port/service and a technology are `asset_facts` rows (`ports`, `tech`). A certificate is a
  `cert_sightings` row. An owner is a `subsidiaries` row. `external` holds out-of-inventory values (a CNAME target at
  a SaaS provider, a third-party backend). Findings are not nodes: they hang off their asset (and port, through
  `location`), and views attach them as leaves.
- **DNS records are edges, not nodes**: a record is a relation between a name and a target, and the record itself
  stays a `dns` fact. Relations that already have an FK column (`assets.parent_id`, `assets.subsidiary_id`,
  `findings.asset_id`) are **not** copied into edges; views union them in.
- **Edge kinds** (a Rust enum mirrored by a `CHECK`), each with a `propagates` flag that says whether blast radius
  follows it: `resolves_to` (host → IP), `cname`, `ns`, `mx`, `in_cidr`, `in_asn`, `serves` (host or IP → service),
  `runs` (service → tech), `presents_cert` (service → cert), `cert_covers` (cert → host), `fronted_by` (host → CDN/WAF
  tech), `references_backend` (host → bucket or external backend, from vigil's JS-bundle findings) are propagating;
  `shares_cert`, `favicon` and `registrant` are attribution-only (non-propagating, usually lower confidence).
- **Provenance.** Every edge records `source` (tool or check), the run that last saw it, and a confidence. Edges are
  derived in the ingest transaction from the facts that changed (§4.4). An edge is **ended only when proven**: the
  same rule as fixing findings (§4.3) — a successful job of the covering stage no longer reports it. A failed or
  partial stage never ends an edge.
- **Ownership caveat.** The same IP in two projects is two nodes. Nodes and edges are never shared across projects.

**Toxic-combination rules as data.** Rules live in `limes-graph` as embedded TOML compiled into a typed `Rule`
struct at build time, are seeded into `finding_definitions` (`source = graph`, `scored = false`) and are versioned.
A rule names an anchor node kind, `all` conditions, optional `none` conditions, and a hop bound. Each condition is
one of a small allowlisted set — *finding with label L on this node or a neighbour over edge kinds K*, *CVE with KEV
or EPSS ≥ x*, *fact predicate*, *edge exists / does not exist* — and the interpreter turns each into a fixed,
parameterised SQL fragment. There is no user-written rule text and no string-built SQL. Labels come from `finding_definitions.labels` (§4.2)
and from a small technology catalogue in code (for example `waf`, `cdn`, `takeover_capable` providers). Example:

```toml
[[rule]]
id = "combo.exposed_admin_kev_no_waf"
version = 1
severity = "critical"
category = "vulnerabilities"
anchor = "hostname"            # owned, active
all  = [ { finding_label = "admin_panel" },
         { cve = { kev = true }, via = ["serves"] } ]
none = [ { edge = "fronted_by", to_tech_label = "waf" } ]
```

| Rule (MVP) | Matches when | Severity |
|---|---|---|
| `combo.exposed_admin_kev_no_waf` | An owned host exposes an admin panel, the host or one of its services carries a KEV-listed CVE, and nothing fronts it with a WAF/CDN | critical |
| `combo.dangling_takeover` | An owned hostname has a `cname` edge to an external target, an open finding labelled `dangling_dns` (the target does not resolve or is unclaimed), and the target's provider fingerprint is labelled `takeover_capable` | critical |
| `combo.expired_cert_login` | A host tagged `production` or tier `crown_jewel` has an expired or invalid certificate and a login surface | high |
| `combo.public_bucket_linked` | A storage bucket with a `public_bucket` finding is `references_backend`-linked from an active owned host | critical (write), high (read) |
| `combo.exposed_db_exploitable` | An internet-reachable database or management service has a CVE that is KEV-listed or EPSS ≥ 0.1 | critical |

Post-MVP candidates: origin IP answering directly behind a WAF-fronted host (WAF bypass), default credentials plus
admin panel, leaked key in JS plus the backend it opens, and choke-point ranking (the node shared by most paths).

**From rule to attack-path finding.**
1. Ingestion enqueues `evaluate_combinations(project, asset_ids)` with `dedupe_key = 'graph:'||project_id||':'||asset_id`
   for the touched assets and their 1-hop neighbours (a bucket change re-evaluates the hosts that reference it),
   at most 500 anchors per job; a daily `evaluate_all_combinations` tick sweeps each project.
2. A match upserts a finding on the anchor asset (`definition = combo.<rule>`, fingerprint by rule id, §4.3) and
   replaces its `attack_paths` row with the ordered nodes, edges and contributing findings.
3. Combinations read **current** state, so they inherit the "fixed only when proven" rule: a combination becomes
   `fixed` only when re-evaluation shows a condition gone because a constituent was proven fixed or an edge proven
   ended. A `false_positive` waiver on a constituent removes it from matching; an `accepted_risk` waiver does not
   (the risk still exists). The combination itself can be waived like any finding.
4. Combinations raise change events and can be marked immediate in alert rules.
5. **Priority** (shown and sortable, separate from the score): combinations first, then by
   `(severity, KEV, verified, crown_jewel or production, EPSS)`. Scoring is unchanged (§4.7).

**Query API** (all project-scoped, read role; JSON under `/api`, HTML fragments for htmx):
- `GET /p/{slug}/assets/{id}/blast-radius?depth=1..4&kinds=…` — nodes grouped by hop, the edge kind reached by,
  open findings and worst severity per node, combinations touching them. Default depth 2, propagating kinds only,
  confidence ≥ 0.5.
- `GET /p/{slug}/attack-paths` — combination findings with their path, filterable by rule, severity and status.
- `GET /p/{slug}/graph/nodes/{id}/neighbours` — one hop, paginated (feeds the post-MVP explorer).
- MCP read tools `list_attack_paths` and `get_blast_radius` with the same limits and the §7 output pipeline.

**Scoping and safety invariants** (added to §7 as item 26):
- Every node and edge row carries `project_id`, and composite FKs make a cross-project edge impossible in the database.
- Traversals are built only from a `ProjectScope`; the anchor **and** the recursive term both filter
  `project_id = $scope`, which a SQL-level test asserts for every graph query.
- Hard limits: depth ≤ 4, at most 2,000 nodes and 5,000 edges per response (a `truncated` flag is returned),
  `SET LOCAL statement_timeout = '2s'`, edge kinds and depth parsed into enums (no free-form filters, §7 item 5),
  per-user rate limit on graph endpoints.
- Being in the graph never makes anything contactable: `external` nodes and candidate assets stay out of scope, and
  the scope gate (§7 item 14) is unchanged.
- Node labels are attacker-controlled text and are escaped like every other value (§7 item 17).

**MVP vs post-MVP.** MVP (M2 + M4): both tables, edge derivation in ingestion (replacing the old edges table), the
rule interpreter with the five rules above, attack-path findings, the Attack paths page and the blast-radius list on
asset detail. Post-MVP (P3): the graph explorer island, more rules, choke points, per-project rule toggles and
severity overrides, and a scored combination ceiling as a new score model version (P4).

---

## 5. Workers, queue and scheduling

Builds on phase 0 (three queue classes, time limits, acks-late semantics, the reaper, no in-task joins), A5b
(dispatcher and aging) and the near-real-time design (event queue, cooldowns, caps, CT watch).

### 5.0 What "scan workers on another host" means, and the MVP choice
A worker is the process that runs the scanners. Today every worker runs on the same machine as the web app and
the database. "Workers on another host" means running more worker processes on other machines (for example a
bigger box, or a box in another network or country). Those workers **pull** jobs from the central Limes server,
run the tools locally, and send the results back; the server never connects to them.

**MVP: single host.** All workers run in the same compose stack and talk to Postgres directly. But the boundary is
drawn now so that remote workers are an addition later, not a redesign:
- **One job boundary.** Worker code reaches the queue only through a `JobSource` trait (`claim`, `heartbeat`,
  `complete`, `fail`, `cancelled?`) and sends results only through an `IngestSink` trait (`submit_batch`,
  `put_artifact`). MVP implementations call Postgres and the `ArtifactStore` in-process. The post-MVP remote
  implementation is an HTTPS client to `/worker/v1/*` on the server, which runs the same functions on its side.
- **No shared filesystem.** A job's input (targets, profile, settings) travels in the job payload; its output goes
  through `IngestSink`. Nothing on the server reads a worker's `job_dir`, and no worker reads server paths.
- **Ingestion runs on the server side of the boundary.** A worker submits parsed record batches; scope gating,
  upserts and fingerprinting happen in `limes-ingest`, so a remote worker never needs DB credentials.
- **Worker identity.** Every worker has a `workers` row (§4.2) with a heartbeat, queues and slots. Post-MVP, a remote
  worker enrols with a **single-use join key** (created by a global admin, short expiry, stored as a hash), receives
  its own **per-worker token** (same format and hashing as API tokens, revocable) and registers an X25519 public key.
- **Secrets sealed per job.** Post-MVP, the identity-header secrets a job needs are encrypted to the claiming
  worker's public key at claim time and never stored in the payload. In the MVP they are decrypted at job start only
  into the 0600 files of §5.3.
- **Scope stays server-side.** The claim endpoint runs the scope gate (§5.5) before handing out a job.

What the remote step adds later: TLS on the server endpoint, the `/worker/v1` API with per-worker rate limits, the S3
`ArtifactStore`, sealed secrets, and a fleet page with revoke. Estimated 2–3 weeks, post-MVP.

### 5.1 Queue: `jobs` table
```
jobs(id bigint, queue text {scan, io}, kind text, payload jsonb, project_id, run_id null, scan_job_id null,
     priority smallint, run_at timestamptz, status {queued, running, done, failed, cancelled, dead},
     attempts int, max_attempts int, lease_until timestamptz, worker_id text,
     dedupe_key text null, last_error text, created_at, finished_at)
unique (dedupe_key) where status in ('queued','running')       -- idempotent enqueue / event-queue semantics
index (queue, priority desc, run_at) where status = 'queued'
index (run_id) where status in ('queued','running')
```
- **Claim:**
  ```
  WITH c AS (SELECT id FROM jobs WHERE queue=$1 AND status='queued' AND run_at<=now()
             AND NOT project_at_cap(project_id, kind)
             ORDER BY priority DESC, run_at LIMIT $n FOR UPDATE SKIP LOCKED)
  UPDATE jobs SET status='running', lease_until=now()+$lease, worker_id=$w, attempts=attempts+1
  FROM c WHERE jobs.id=c.id RETURNING jobs.*
  ```
  The per-project cap is a cheap count against a partial index. It enforces "the scan class runs at most K jobs per project" and the A5b "automation yields to people" rule, since cadence jobs get a lower priority than manual ones.
- **Wake-ups.** `LISTEN limes_jobs` on one dedicated connection per worker, plus a 5 s poll as a safety net.
- **Leases.** The worker extends the lease every 15 s while the job runs. A reaper tick moves `running` jobs with
  `lease_until < now()` back to `queued` (attempt counted) or to `dead`. This replaces `acks_late` and
  `visibility_timeout`, and the lease, not a 7 h broker timeout, decides how fast a lost job is noticed.
- **Retries.** A per-kind policy: transient failures (network, a timed-out provider, exit codes a parser classifies
  as transient) back off with jitter (30 s × 2^n, capped at 30 min). Permanent errors (parse error, refused by scope)
  fail at once. `max_attempts` defaults to 3 for scan kinds and 5 for io. `dead` jobs show on the System page.
- **Idempotency.** Every job kind writes to its own output dir, and ingestion is an upsert, so re-running is safe (the same rule phase 0 had).
- **The job registry is first-class** (as in OASM): the System page lists jobs by state (`queued` = waiting,
  `running`, `done` = completed, `failed`/`dead`, `cancelled`) with filters by kind, project and worker. A growing
  `queued` backlog with its oldest age is shown as **"no free capacity"**, not as an error, so the operator knows to
  add slots or workers rather than look for a bug.
- **Why custom over apalis-postgres.** Cancel-by-run, per-project caps, dedupe keys, enqueueing inside a domain
  transaction and the lease semantics are the core of this system, not an extra. The code is about 600 LOC of SQL
  and Rust we control, and it can be tested with `#[sqlx::test]`. apalis 1.x is active (1.4.0 released 2026-12-12)
  and stays the fallback: the M0 spike checks whether its Postgres backend can express those five points. If it can,
  adopt it and delete ours.

### 5.2 Worker runtime
- `limes worker --queues scan` uses `SCAN_SLOTS` from the ported `sizing` (cgroup v2 `cpu.max`/`memory.max`, 1.5 GiB per slot, 1 GiB reserve), enforced by a `tokio::Semaphore`. A memory guard pauses claiming above 85% of the cgroup limit, which replaces `MemoryAwareAutoscaler`.
- `limes worker --queues io` runs many concurrent async jobs (HTTP intel, checks, alerts, ingestion, reports), up to 64.
- Job kinds are a Rust enum with `#[serde(tag = "kind")]` payloads. The handler registry is exhaustive at compile time.
- Graceful shutdown: on SIGTERM, stop claiming, let running jobs finish within 30 s, then cancel them (§5.4). Leases cover a hard kill.
- Workers use `JobSource` and `IngestSink` only (§5.0). At start-up a worker upserts its `workers` row; the lease
  heartbeat also refreshes `last_heartbeat_at`, which feeds the Workers page.
- **Streaming partial results.** A job submits a batch every 500 records or every 10 s, whichever comes first, so
  findings and assets appear while a long tool still runs, and a timed-out or cancelled job keeps what it already
  submitted (subject to the stage policy of §5.4).
- **Containers.** Tools are baked into the worker image. The worker runs as a non-root user with all capabilities
  dropped except `NET_RAW` where SYN scanning needs it. It never mounts `docker.sock` (which would make it
  root-equivalent on the host) and never starts containers.

### 5.3 Scanner subprocess supervision (`limes-exec`)
- `Command::new(bin).args(argv)`. Argument lists only: the type is `Vec<OsString>` built by `limes-scanners`, with
  no string-to-shell path anywhere. A CI grep forbids `"sh"` and `"-c"` in argv builders.
- Settings:
  - `process_group(0)`;
  - `kill_on_drop(true)`;
  - `env_clear()` plus an explicit allowlist (PATH limited to approved tools for vigil, HOME, and `HTTPS_PROXY` when a project proxy is set);
  - `current_dir(job_dir)`;
  - stdin null.
- Output: stdout is streamed to `job_dir/stdout.jsonl` and parsed incrementally. stderr goes into a 64 KB ring
  buffer. `command_logs.tail` is flushed at most every 5 s and once at the end (the R7 fix kept).
- **Timeouts.** A per-stage budget from the profile (discovery, network and crawl 2 h; nuclei 2 h per batch of five services; nmap fallback and probe 1 h; DAST 6 h; parsing 15 min). On
  expiry: `killpg(SIGTERM)`, then a 10 s grace, then `killpg(SIGKILL)`, then wait. The result is
  `Outcome::TimedOut`, and the job is either partial (its parsed output is kept) or failed, by stage policy.
- **Secrets.** Header values are decrypted only into `0600` files under `job_dir/secrets/`, passed as `@file`
  arguments, and deleted by a drop guard on every path, including panics. Redaction applies to argv, stdout and stderr
  before anything is stored or logged. The redactor is seeded with every secret value plus its URL-encoded, JSON and
  base64 forms (the MCP redactor's rules).
- **Resource caps.** `setrlimit` (`RLIMIT_NOFILE`, and `RLIMIT_AS` where a tool tolerates it) through `pre_exec`. That
  is the only `unsafe` in the workspace, isolated and reviewed. The container memory limit stays the real bound.

### 5.4 Cancellation (Stop)
1. `POST …/runs/{id}/stop` (standard role) runs one transaction:
   - `scan_runs.status='cancelling'`;
   - `UPDATE jobs SET status='cancelled' WHERE run_id=$1 AND status='queued'`;
   - the matching `scan_jobs` are set to cancelled;
   - `pg_notify('limes_cancel', run_id)`.
2. Each worker keeps `run_id → CancellationToken` for its running jobs. On a notification, **and** on every lease
   heartbeat (which reads `status` back, so a missed NOTIFY costs at most 15 s), it cancels the token. The supervisor
   then does SIGTERM → grace → SIGKILL **on the process group**. That fixes today's gap where `revoke(terminate=True)`
   killed the Celery child but not the tool's process group.
3. The job ends `cancelled` and its partial output is ingested only if the stage allows it. Discovery output does
   count; DAST output does not, so a half-run DAST cannot "fix" anything.
4. When the last job of the run is no longer running, the run becomes `cancelled`. No finalize-time `fixed` marking
   happens for a cancelled run.

### 5.5 Pipeline orchestration without joins
- A run is a small DAG defined in code. **asm:** discovery → resolve → passive intel + checks → probe/screenshot.
  **full:** asm + crawl (katana and gau URL discovery only) → DAST (vigil) per asset. In asm the order is
  discovery → resolve → dns → network (groma) → [nmap_fallback (nmap), on by default] → probe → checks →
  [nuclei, on by default]; in full, nuclei comes after DAST. It takes hours, so nothing waits for it.
- The rule is that **completion of a job enqueues its successors**: when a job finishes it decrements
  `scan_runs.pending_<stage>` with `UPDATE … RETURNING`, and whichever job sees 0 enqueues the next stage, in the same
  transaction. No task ever waits on another, which matches the `test_no_joins` intent by construction.
- Per-asset stages (DAST) are one job per in-scope asset, so a single host can be rescheduled. Batched
  stages (resolve, network, probe) are one job per run.
- **The scope gate runs at job claim time** (`may_attack` / `may_contact` from `limes-net::scope`), not only at
  enqueue. Fail closed: an error means skip, recorded as `refused_scope`.

### 5.6 Scheduling (replaces beat, django-celery-beat, the Redis tick locks and the event zset)
- **System ticks** are rows in `schedules`. `limes scheduler` loops every 1 s and claims due ticks with:
  ```
  UPDATE schedules SET next_run_at = <next per croner/interval>, last_run_at = now()
  WHERE name = ANY($due) AND next_run_at <= now() RETURNING name
  ```
  It then enqueues a job with a `dedupe_key` of `tick:<name>`, so two schedulers cannot double-fire. Ticks:

  | Tick | Every |
  |---|---|
  | `dispatch_due_scans` | 60 s |
  | `monitor_due_assets` | 60 s |
  | `drain_events` | merged into `monitor_due_assets` (no separate 15 s tick) |
  | `enumerate_ranges`, `lookalike_tick`, `poll_ct_api` | 60 s |
  | `reap_leases` | 60 s (was 300 s) |
  | `generate_due_reports` | 15 min |
  | `refresh_feeds`, `age_assets` | 1 h |
  | daily set: `snapshot_scores`, `send_digest`, `expire_waivers`, `remind_waivers`, `remediation_overdue`, `purge_retention`, `hibp_sync`, `generate_lookalikes`, `evaluate_all_combinations` | 24 h, at a configured local time |

- **Per-project and per-asset cadence** is data, not schedule rows: `assets.next_scan_at` (roots, per cadence tier:
  24 h, 7 d, 30 d, off) and `assets.next_check_at` (light monitor checks).
  - `dispatch_due_scans` selects due roots oldest first, skipping roots with a run in flight, and enqueues at most N
    per tick, with `MAX_IN_FLIGHT` and per-project caps from the queue.
  - A5b's "due is measured from the last *start*" rule is kept: `next_scan_at` is set when the run is created.
  - The kill switch `LIMES_CONTINUOUS_SCANS=false` and tier `off` stop all automatic work.
- **Event-driven checks** (CT, new asset, exposure, DNS change): enqueue `check_asset` with
  `dedupe_key = 'check:'||asset_id` (idempotent) and `run_at = now()`, or `now()+1h` / `+24h` for the precertificate
  re-checks.
  - **Cooldown** comes from `assets.last_check_at`.
  - **Burst cap**: a count of `io` jobs of kind `check_asset` per project per hour.
  - **Overflow**: over the queue bound, the request is dropped and counted.

  Every drop is counted in a `counters` table that the Real-time card reads. All the near-real-time caps (1,000 queue,
  200 per project per hour, 15 min cooldown) carry over.
- **Report schedules** use `croner` expressions per `report_schedules` row, and `report_runs (schedule, period_key)`
  stays the idempotency key.

### 5.7 Rate limits on third-party providers
`provider_cursors.next_allowed_at` per provider (crt.sh, InternetDB, RIPEstat, Cert Spotter budget 7/h, HIBP) is
claimed with `UPDATE … WHERE next_allowed_at <= now() RETURNING`. Because Postgres is the only store, the limit holds
across every worker and fails closed.

### 5.8 CT watch
`limes ct-watch` ports `ct/watch.py`:
- it writes the watchlist from the DB and runs pinned certspotter v0.25 with
  `-script /usr/local/bin/limes ct-hook`;
- it restarts certspotter when the watchlist hash changes (at most once per 300 s);
- it ingests the spool every 5 s (at most 600 files per minute, with size and schema caps);
- it writes a heartbeat row (`ct_watch_status`, replacing the Redis key).

`limes ct-hook` is the same binary, takes no DB connection and always exits 0. It reads `JSON_FILENAME` (refused
above 256 KB), validates `TBS_SHA256` as 64 hex characters, and writes `spool/<hash>.json` atomically (temp file,
then rename).

---

## 6. UI plan

### 6.1 Rendering strategy
- **Server-rendered pages** (Askama) for every screen. **htmx** handles filtering, sorting, pagination, drawers,
  inline actions and bulk actions:
  - a list is a page plus a `#results` fragment;
  - filter forms use `hx-get` with `hx-push-url`, so URLs stay shareable and bookmarkable;
  - pages also work without JS.
- **Live updates through SSE** (`axum::response::Sse` + the htmx SSE extension) for the scan-run progress, logs and
  live feed. The earlier "polling, not SSE" decision rested on gunicorn `gthread` threads. A tokio server holds
  thousands of idle streams cheaply, and nginx needs only `proxy_buffering off` on `/events`. A 30 s polling fallback
  stays for hostile proxies.
- **Client-side rendering only where it pays:**
  1. **Score history chart** with 1/3/12-month ranges and click or drag to open "View changes". This is a small
     island on uPlot (about 50 KB, no dependencies), fed by a JSON endpoint. Its HTML fallback is a table.
     *MVP:* a server-rendered inline SVG line plus the table; the uPlot island is post-MVP.
  2. **Graph explorer** over the security graph of §4.8, scoped to one project. It merges the attribution graph
     ("why is this mine?" beyond the parent chain), the asset topology (root → hosts → IPs → services → certs/tech)
     and attack-path highlighting. An island with cytoscape.js, loaded only on that page, fed by the bounded
     neighbours endpoint and expanded one hop at a time. Its HTML fallback is the blast-radius and attack-path lists.
     *MVP:* the lists only; the explorer island is post-MVP.
  3. Nothing else. No SPA framework, no DataTables, no SweetAlert. Native `<dialog>` is used for confirmations and
     drawers.
- **CSP** is strict:
  ```
  default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self';
  frame-ancestors 'none'; base-uri 'none'; form-action 'self'
  ```
  No inline scripts or handlers: htmx with `allowEval=false`, `selfRequestsOnly=true` and `allowScriptTags=false`.
  Alpine.js is not used because it needs `unsafe-eval` unless you use its CSP build.

### 6.2 Information architecture
Top bar:
- project switcher;
- current-portfolio switcher, which filters every page and export;
- global search over assets, issues and lookalikes (a plain search box in the MVP; the `/` command palette is post-MVP);
- notifications bell;
- account menu (profile, API tokens, sign out).

Left rail, grouped:

| Group | Pages |
|---|---|
| **Monitor** | Home (All activity / My tasks), Overview (risk profile), **Attack paths** (§4.8), Issues, Vulnerabilities (CVE view: CVSS, EPSS, KEV, verified), Graph explorer (post-MVP) |
| **Inventory** | Assets (tabs Domains, IPs & ranges, APIs, Certificates; sub-tabs Active / Inactive), Review queue (candidates), Lookalikes |
| **Operate** | Scans (runs, live log), Remediation (Active / Completed / Archived), Waivers |
| **Report** | Reports (Generated / Recurring), Executive summary |
| **Settings** | Project: Members, Alert rules and integrations, Scan identity, Cadence defaults, Subsidiaries and portfolios. Instance (global admin): Users, Profiles, Proxies, System (job registry by state with the backlog/capacity signal, dead jobs, CT watch, feeds), **Workers** (name, local/remote, queues, slots in use, running jobs, last heartbeat; revoke and join keys post-MVP), **Tool catalog** (read-only: each tool, its pinned version, found in the image, the stage that uses it, its timeout and slot cost, last success) |

### 6.3 Key screens and patterns
- **List pattern (every list):** title + one-line explanation → filter bar (chips, with "Apply filters") → bulk-action
  bar when rows are selected → table → pagination. Export (CSV/XLSX) always takes the current filter. Empty, loading
  and error states are consistent.
- **Side drawer:** clicking a row opens an htmx-loaded drawer (`<dialog>`) with evidence and actions (Rescan, Waive,
  Request remediation, Tag, Confirm/Reject). The URL gets `?open=<id>`, so a drawer can be linked.
- **Overview:**
  - score and grade, with a coverage note ("Not assessed", never a fake 950) and the count of unscored assets;
  - open findings by severity (critical / high / medium / low), each linking to the filtered Issues page;
  - history chart with "View changes" (simple SVG in the MVP, §6.1);
  - category cards linking to filtered Issues;
  - Top risks (attack paths first, then by points; first detected);
  - Exposure, Certificates expiring (TLS expiry in 7/30/90 days), Technologies, Discovery sources, Coverage,
    Real-time card.
- **Issues:** grouped by definition, worst first. An expandable row lists the affected assets. The detail shows what
  was detected, why it matters, the remediation, expected vs actual, and first detected per asset. Informational and
  provisional findings are marked and are never scored.
- **Asset detail (page plus drawer):** tabs Overview, Findings, DNS, Ports & services, HTTP/TLS, Technologies,
  **Blast radius**, History, Evidence/Why mine. History renders `asset_fact_history` as a timeline of changes.
  Blast radius is a list grouped by hop: each row shows the node, the edge kind it was reached by, its open findings
  and worst severity, and any attack path through it; depth and edge-kind chips filter it (§4.8 limits).
- **Attack paths:** one row per combination finding, sorted by priority, showing rule, anchor asset and severity. The
  row expands into the path as ordered steps (host → service → finding …) with links to each node and finding, and
  the drawer offers the usual actions (Waive, Request remediation). A banner explains that attack paths rank work
  and do not change the score.
- **Scan run:** a stage timeline (DAG) with per-job status, live tail over SSE, a Stop button, and redacted command lines.
- **Remediation wizard:** a three-step `<form>` (pick findings → assignee, due date, message → review) with the live
  "potential score" from `limes-scoring::forecast` returned as an htmx fragment.
- **Home:** an activity feed (change events, tasks assigned to me, waiver approvals due) with dismiss.

### 6.4 Visual system
- One CSS file with design tokens (CSS custom properties) and light and dark themes from `prefers-color-scheme` plus a
  toggle. Severity and grade colours meet WCAG AA contrast.
- The restyle spec (`2026-10-17-ui-restyle-design.md`) tokens are reused where they still apply.
- Keyboard:
  - focus is trapped inside drawers;
  - `j`/`k` move through lists, `/` opens search (post-MVP; the MVP has a plain search box);
  - live regions are `aria-live="polite"`;
  - motion respects `prefers-reduced-motion`.
- The mobile layout is a collapsible rail, and tables become stacked cards at 390 px.

---

## 7. Security invariants that must survive

Each item lists where it lives today and the tests that cover it now (all under `web/tests/core/`). Each becomes a
Rust test, written **before** the code it covers (§8).

1. **One project-access rule.** Every request is reduced to the set of project slugs it touches: the URL, the `project`/`project_slug` values in the query or body, and the extra resolvers.
   - A project that doesn't exist and a project the user can't see both answer **404**.
   - Reads need any role, writes need `standard`, and the admin-only, global-only and self-service routes are explicit allowlists.
   - Today: `memberships/access.py`, `memberships/policy.py`, `memberships/rules.py`; tests `test_access_matrix.py`, `test_access_roles.py`, `test_access_review*.py`, `test_members.py`.
   - Rust: `Policy` per route through a `route(Policy::…, handler)` helper. A router-walk test fails if any route has no policy. Repositories take a `ProjectScope` that only `authorize()` can build.
2. **A write that names no project is refused** unless its route is allowlisted (`access.py:decide`).
3. **Strict request bodies.**
   - Only JSON, urlencoded and multipart (otherwise 415), with UTF-8 only.
   - JSON must be an object, with no NaN or Infinity, and duplicate keys are rejected.
   - A non-string slug is answered with 404.
   - Request size limits apply (tower-http `RequestBodyLimitLayer`).
   - Tests: `test_access_review.py`.
4. **A project admin is not a global admin.** Engines and profiles, proxies, tools, users, project creation and
   instance notifications need a global admin. The two levels are ANDed: auditor plus project standard still cannot
   start scans. Tests: `test_access_roles.py`.
5. **No client-chosen filter fields.** Filters, sorts and search columns come from per-view allowlists that are Rust
   enums, so `project.members.user.password` cannot be expressed. Tests: `test_sec_datatables_filter.py`.
6. **Explicit output DTOs.** Responses never serialize a DB row. Scan status exposes display fields only (no profile
   internals, output dirs or job ids from other projects). Tests: `test_sec_scan_status.py`.
7. **Redirects.**
   - Login `next` must be a same-site path: it starts with `/`, contains no `//`, backslash or control characters, and is at most 500 characters (`sso/views.py:safe_next`).
   - Notification links reject `javascript:` (including its tab and control-character variants), `data:`, `//`, `/\`, `https:host` and other schemes (`api/serializers.py:safe_redirect_link`).
   - Tests: `test_sso_flow.py`, `test_output_escaping.py`.
8. **OIDC token validation.**
   - Only RS256 and ES256. `none`, HS* and a `crit` header are refused; `jwk`, `jku` and `x5u` are ignored.
   - The key is found by `kid` in the JWKS. With no `kid`, exactly one usable key must exist.
   - RSA keys must be at least 2048 bits. Tokens are at most 32 KB.
   - Exact `iss`. `aud` must contain the client id, and with several audiences `azp` must equal it.
   - `exp` and `iat` are required and `nbf` is checked, each with 60 s of leeway. `sub` is a string of at most 255 characters.
   - The nonce is compared in constant time.
   - Discovery must report the same issuer, https endpoints and S256.
   - Tests: `test_sso_flow.py`.
9. **OIDC flow.**
   - state, nonce and PKCE verifier live in the session for 10 minutes, are single-use and popped on callback; state is compared in constant time.
   - **The session id is rotated at login.**
   - The user sees a generic error; logs get a reason code only.
   - Password login is refused when `LIMES_LOCAL_LOGIN=false` **and** SSO is configured.
10. **SSO account resolution.**
    - The order is: an existing (issuer, sub) link; then link by email (opt-in, `email_verified === true`, a unique non-privileged account); then auto-create (opt-in).
    - SSO **never** creates, links or promotes a superuser, staff or global-admin account. New accounts get only the configured non-admin default role.
    - The domain allowlist needs a verified email. Grants are audited.
    - Tests: `test_sso_review.py`.
11. **Sign-in rate limit** per client IP. `X-Real-IP` is trusted only from the proxy's private address. The limit
    fails closed. The same is **added for password login**.
12. **Outbound calls to the IdP** use the guarded client: https only, no userinfo or backslash in the URL, the host
    vetted as public and pinned, no redirects, 512 KB cap, timeouts. Tests: `test_sso_http.py`.
13. **The SSRF core** (`safe_fetch.py`):
    - `resolve_vetted` requires every A and AAAA answer to be public, against an explicit reserved list including NAT64, 6to4, Teredo, site-local and IPv4-mapped ranges. Internal TLDs and single-label names are refused. A DNS failure is a refusal.
    - `pinned_get`: same host only, no redirects, TLS verification always on, no environment proxies or `.netrc`, no cookies, one deadline.
    - `allowlisted_get`: https:443 only, and a suffix match accepts exactly one label.
    - Tests: `test_safe_fetch.py`.
14. **Scope fails closed** (`scope.py`).
    - `may_contact` requires every resolved IP to be public.
    - `may_attack` requires an inventory asset with an actively scannable tier: `co_brand` only with `active_authorized`; candidate and rejected never.
    - Any error refuses. It is checked **at every active stage, at claim time**.
    - Owned-only active testing. Lookalikes, co-tenants and candidates are never contacted beyond DNS.
    - Tests: `test_scope.py`, `test_stage_scope.py`, `test_stage4_targets.py`.
15. **Secret identity headers.**
    - Encrypted at rest. Passed to tools only through 0600 `@file`s that are deleted on every path, and redacted everywhere.
    - **Redirects never leave the vetted host:** httpx always `-fhr` (same host only, never `-fr`), with or without secret headers; katana always `-dr`. (The curl artifact download is gone with the code-audit stage.)
    - Tests: `test_http_identity.py`, redaction tests, and the no-redirect intent of `test_sec_artifact_redirect.py` applied to the httpx and katana argv.
16. **Outbound alert channels.**
    - The URL is https, at most 500 characters, with no credentials, whitespace or backslash, and not internal. It is re-vetted and pinned at send time, and redirects are not followed.
    - Errors never include the URL.
    - Bodies are HMAC-SHA256 signed (`sha256=…`).
    - Secrets are encrypted and shown masked (`is_set` and the last 4 characters). A secret that fails to decrypt is an error, never treated as "unset".
    - Sends are capped per channel and rule.
    - Tests: `test_alert_review.py`, `test_alert_outbound.py`, `test_alert_channels.py`.
    - The legacy chat senders that follow redirects (`test_sec_legacy_chat.py`) are **removed**, not ported.
17. **Escaping of hostile text.** Hostnames, certificate DNs, titles, banners and tool output are attacker-controlled.
    - Askama autoescapes. No `|safe` on data. No `innerHTML` in the islands (`textContent` only, a lint test). `href` never comes from data without the item 7 checks.
    - Slack mrkdwn escapes `& < >`, and channel text is a single printable line. (Discord, Lark and Telegram are dropped.)
    - Logs use `{:?}` (`Debug`) for untrusted strings.
    - Tests: `test_output_escaping.py`, `test_ux_js_safety.py`, the hostile-name tests on cards.
18. **API and MCP tokens.**
    - Format `lmk_<8-char id>_<43-char secret>`. Only the id and `sha256(token)` are stored, the token is shown once, and comparison is constant-time.
    - Expiry is 30, 90 or 365 days. Scope is `read` or `read_write`.
    - Token, user and role are re-read **on every call**, with no caching.
    - Tests: `test_mcp_tokens.py`, `test_api_tokens_page.py`.
19. **MCP authority.**
    - An unknown project and a project the user isn't in are both `not_found`.
    - A write needs four keys: `LIMES_MCP_WRITES_ENABLED`, a `read_write` token, project role ≥ standard, and the global permission.
    - `add_assets` creates candidates only by default. NUL characters are refused.
    - Tests: `test_mcp_roles.py`, `test_mcp_scoping.py`, `test_mcp_write.py`.
20. **MCP over HTTP.**
    - A token in the URL query is **burned**. Only `Authorization: Bearer` is accepted.
    - Malformed tokens are rejected before any DB work.
    - Per-token limits: 60 calls per minute, 10 writes per minute, at most 4 in flight. Fail closed.
    - Websockets and unknown transports are refused. The Host and Origin checks come first.
    - No access log of query strings.
    - Tests: `test_mcp_http.py`, `test_mcp_fixwave.py`.
21. **MCP output pipeline.** The order is fixed: window → normalise → redact (known secrets and their URL, JSON and
    base64 forms, plus learned labelled values) → cap → mark `untrusted_text`. Write-tool text ends in "(via MCP)".
    Tests: `test_mcp_read_scans.py`, `test_mcp_remediation.py`.
22. **Tags and every other label are project-scoped.** In Rust this is enforced by composite FKs.
23. **Command safety.** Argument lists only. Target-derived values are validated at intake. Destructive vigil flags
    (`--h2-reset`, `--h2-continuation`, `--h2-madeyoureset`, `--redos`, `--mass-assign`, `--proto-pollution-server`)
    can never appear in a built argv, which a unit test asserts. vigil `serve` is never used. groma is only built as
    `groma scan --safe --offline -o <job_dir>/groma.json --ports <spec> <addresses>`: `--safe` and `--offline` are always
    present, and `--auth`, `--compliance`, `--webhook` and the other flags that enable credentialed audits, default-credential
    checks or lookups can never be built (a unit test asserts both). The scan targets are the vetted public addresses.
24. **Untrusted inputs from CT and spool files:** size caps, schema checks, names validated before use, at most 1,000
    SANs, DNs truncated, and the privacy rule (only matches stored).
25. **Gaps today that the rewrite closes by default** (from `test_sec_settings.py` and the review):
    - `__Host-` session cookie with `Secure` (once TLS is on), `HttpOnly` and `SameSite=Lax`;
    - HSTS on the TLS profile;
    - the Host header checked against `LIMES_ALLOWED_HOSTS` (no `*`);
    - start-up refuses the placeholder secrets;
    - the CSP of §6.1;
    - a password-login throttle.
26. **Security graph scoping** (new, §4.8).
    - Nodes and edges carry `project_id` with composite FKs, so no edge crosses projects; infrastructure shared
      between projects is duplicated per project, never merged.
    - Every traversal starts from a `ProjectScope` and filters `project_id` in both the anchor and the recursive term.
    - Depth ≤ 4, at most 2,000 nodes and 5,000 edges per response, a 2 s statement timeout, enum-only filters and a
      per-user rate limit.
    - Combination rules are compiled-in data turned into fixed parameterised SQL; no user-supplied rule text.
    - A graph node is never a scan target by itself: item 14 alone decides what may be contacted.

Every change to authentication, authorization, input handling, outbound fetches or secrets gets an independent review
pass (OWASP Top 10) before merge, as the completion roadmap already required for security-sensitive streams.

---

## 8. Test strategy

**Aim:** port the *intent* of the 151 test files (27k LOC), not their mechanics. The Django tests are the
specification (read from the old repository). For each test file, its behaviours are listed in `docs/TESTMAP.md` with a target Rust test, so
coverage can be traced. That file is created in M0.

### 8.1 Layers
| Layer | Tool | Covers |
|---|---|---|
| Pure units | `cargo test`, proptest | normalisation, PSL, reserved ranges, scope decisions, fingerprints, the 13 scoring invariants of §4.7, CT match, DNS-delta heuristic, lookalike fuzzers, combination-rule interpreter (golden graphs per rule: match, near-miss, waived constituent), argv builders (no destructive flags, no shell) |
| Parsers | insta snapshots over **real captured tool outputs** (subfinder, dnsx, groma JSON, nmap XML, httpx, katana, gau, vigil, certspotter JSON), with samples copied from the old repo's `web/tests` fixtures into `fixtures/` | the tool-output → record mapping |
| DB / ingestion | `#[sqlx::test]` | upsert-with-diff (no history row when the value is unchanged), regressed and fixed rules, coverage-aware fixing, composite-FK cross-project refusal (findings and graph edges), bounded traversal (depth, size and timeout limits; no row from another project ever returned), edge ending only after a successful covering stage, queue claim/lease/reap/dedupe/cancel, scheduler double-fire, per-project caps |
| Supervisor | fake tool binaries in `limes-testkit` (a tiny Rust bin that sleeps, forks a child, floods output, or prints secrets) | a timeout kills the **whole group**, Stop kills the group within 15 s even with NOTIFY dropped, a bounded number of DB writes for 10k lines, redaction in argv, stdout and stderr, secret files deleted on panic |
| HTTP | axum `Router` + `tower::ServiceExt::oneshot` | the **access matrix** (every route × role × project-member/non-member → expected status), strict bodies, CSRF, redirects, escaping of hostile names on every page, CSP header present |
| OIDC | a mock IdP (wiremock + locally generated keys) | every rule in §7 items 8–12, including `alg=none`, HS256, a small RSA key, a `kid` miss, `aud`/`azp`, skew, replayed state |
| MCP | rmcp client in-process | scoping, write keys, token burn, rate limits, redaction order |
| End-to-end smoke | compose with a lab target (an owned local host only, never a third party) and a real tool image | one asm run and one full run complete, Stop works, the Overview renders |

### 8.2 Characterize first (before writing the matching production code)
1. Scope and SSRF: `test_scope.py`, `test_safe_fetch.py`, `test_stage_scope.py`, `test_stage4_targets.py`.
2. Access matrix and roles: `test_access_*.py`, `test_members.py`, `test_mcp_roles.py`, `test_mcp_scoping.py`.
3. OIDC: `test_sso_flow.py`, `test_sso_review.py`, `test_sso_http.py`.
4. Command runner and redaction: the phase-0 runner tests, `test_http_identity.py`, `test_sec_artifact_redirect.py`.
5. Scoring: the v2 property tests (§4.7) replace numeric parity with v1. From `test_scoring.py` and `test_score*.py` only the behaviours v2 keeps are carried over (dedup, ceilings, P10, waivers, "Not assessed"), plus the category reconciliation tests.
6. Lifecycle and cadence: the A5b dispatcher and aging tests, the asset lifecycle, and the CT/event-queue caps (`test_ct_*`, `test_event_*`).
7. Alerts: outbound vetting, signing, masking, immediacy rules, coalescing.

Tests that are dropped with their feature: legacy chat senders (Lark, Telegram, Discord), mantis/code-audit mapping, the artifact download and leak scanner (`test_crawl_artifacts.py`, the `scan_artifacts` tests), DataTables, the old scan wizard, and the Django-specific migration tests.

### 8.3 CI gates
- `cargo fmt --check`, `clippy -D warnings`, `cargo test` (with a Postgres service), `cargo deny check`, `cargo audit`.
- `sqlx prepare --check`.
- The template `|safe` allowlist check. A grep that forbids `sh -c` in argv builders.
- A benchmark job on the seeded dataset (phase-0 seed: 50 roots, 200k hosts, 1M endpoints, 50k findings): Overview p95 < 300 ms. This replaces the 500 ms goal: there is no cache now, but the queries are better.

---

## 9. Migration approach and roadmap

### 9.1 Big-bang over strangler
A strangler (Django and Rust side by side behind nginx, sharing a database or syncing between two) would pay for
itself only when live data and users must keep working during the move. Here:
- **There is no data**, so the main reason for a strangler is gone, and the new schema differs deeply (unified
  findings, facts plus history, a jobs table). Keeping it compatible with Django models would freeze the old design
  into the new one.
- Celery and the Rust queue cannot share work safely: two brokers, two lease models, two cancel paths. Every hybrid
  phase would need glue code that is then thrown away.
- The product is a test deployment with under 20 users, so a cut-over costs nothing.

**Recommendation:** build in the new repository (§2), with `main` protected and one branch per milestone merged
through review. The old Django repository stays untouched as the executable specification and is archived at the
M7 cut-over. Risk control comes from milestones that each end in a running vertical slice, not from coexistence.

### 9.2 Milestones (one experienced Rust developer; parallel work shortens the calendar)

**MVP = M0–M7: today's features migrated, with plain screens.** "Simple" means server-rendered pages, the list and
drawer patterns, no client islands, one host. Items marked *(post-MVP)* inside a milestone are deferred, not cut.

| # | Milestone | Content | Exit criteria | Effort |
|---|---|---|---|---|
| M0 | Foundations and spikes | New repository, workspace, CI gates, config loader, tracing, `limes-core`, `limes-net` (SSRF core), `limes-crypto`. Spikes: (a) custom queue vs apalis-postgres against the 5 requirements; (b) rmcp Streamable HTTP behind our auth layer; (c) Askama + htmx + CSP page skeleton; (d) openidconnect with a custom HTTP client and the alg restriction. TESTMAP.md. | §7 items 13–14 ported and green. Spike decisions recorded. | 2–3 w |
| M1 | Identity and access | Schema part 1 (users, projects, members, sessions, tokens, audit), local login, sessions, CSRF, RBAC policy plus the router-walk test, members page, OIDC | Access-matrix and OIDC suites green. §7 items 1–12 and 25. | 2–3 w |
| M2 | Inventory and ingestion | assets, facts and history, `graph_nodes`/`graph_edges` with edge derivation in ingestion (§4.8), tags, subsidiaries, portfolios. `limes-ingest` with diff-to-events. Manual add with validation. Assets UI (list, drawer, detail tabs), review queue. | Dedup and history property tests. Graph scoping tests (§7 item 26). Asset pages under the access matrix. | 2–3 w |
| M3 | Jobs and pipeline | jobs queue, `JobSource`/`IngestSink` (local impls), `workers` registry, worker runtime, sizing, `limes-exec`, scanners (discovery, resolve, network, probe, crawl, vigil), streaming batches, scan runs, Stop, scheduler, cadence dispatcher, aging, reaper, System and Workers pages, tool catalog | An asm run and a full run on the lab target. The supervisor and cancel suites pass. No stuck runs in 20 concurrent runs (the phase-0 benchmark). | 4–5 w |
| M4 | Findings and scoring | finding definitions (catalogue), the checks crate, unified findings, coverage-aware fixing and `asset_category_coverage`, waivers, CVE feeds (KEV, EPSS), `limes-score-v2`, categories, snapshots, Issues/Vulnerabilities/Overview UI with the SVG history and severity counts; `limes-graph` rule interpreter with the 5 MVP combination rules, `attack_paths`, Attack paths page, blast-radius list (§4.8) | The 13 scoring invariants. Category reconciliation. Golden tests per combination rule. Blast radius p95 < 300 ms at depth 2 on the seed dataset. Overview p95 target. | 4–5 w |
| M5 | Monitoring and real time | monitor checks, event-driven checks, DNS watch, CT watch plus hook, Cert Spotter poller, intel providers with budgets, lookalikes (Rust fuzzers), HIBP, Real-time card, SSE live feed | CT and event-queue suites. A real CT flow on a test root the operator controls. | 2–3 w |
| M6 | Workflow and output | alerts (rules; webhook, Slack, Jira and email channels; outbox; digest), in-app notifications and Home, remediation, reports (HTML/print-to-PDF, XLSX/CSV, schedules, email with a link) | Alert security suite. Report idempotency. | 2–3 w |
| M7 | MCP, hardening, cut-over | rmcp tools (read and write), redaction, rate limits, stdio. Security review pass. Docs rewritten. Compose and Dockerfile without Python. Archive the old repository. | MCP suites green. Independent security review closed. An image with no Python (`! command -v python3`). | 2 w |

**Post-MVP** (in rough order; each is optional and scheduled after cut-over):

| # | Item | Notes |
|---|---|---|
| P1 | UI polish | uPlot score-history island, `/` command palette, `j`/`k` keys, restyle pass |
| P2 | Remote scan workers | `/worker/v1` API, join keys, per-worker tokens, sealed per-job secrets, S3 `ArtifactStore`, fleet page with revoke (§5.0). 2–3 w |
| P3 | Security graph extras | graph explorer island (attribution, topology and attack-path highlighting, §6.1), more combination rules, choke-point ranking, per-project rule toggles and severity overrides (§4.8). About 2 w |
| P4 | Score model tuning | EPSS in scoring, weight review against real data, an optional combination ceiling once rule precision is measured (§4.7); any change ships as a new `model_version` |

Total: about **20–27 weeks of calendar time for one person**, or about 17–23 weeks of focused effort (the security
graph adds about a week to M4; dropping the code-audit stage saves a little in M3). With two people (one on UI and
web, one on pipeline and jobs from M2), about 12–15 weeks.

### 9.3 Risks
| Risk | Mitigation |
|---|---|
| Underestimating the checks and intel surface (`checks/`, `intel/`, `ct/`, `lookalike/` together are a large share of `limes/`) | Port by catalogue entry. Every check carries its own fixture test. Provisional checks can ship after M4 without blocking. |
| Losing detections by dropping the code-audit stage | vigil reports exposed `.git` and source maps, JS-bundle backends and JS-library CVEs; the dropped generic SAST rules were unscorable noise on minified bundles. A key shape vigil misses is added upstream in vigil, not as a Limes scanner. |
| Graph rules produce noisy attack paths | Rules match labelled, current-state findings only; combinations are unscored in v2 (§4.7), every rule has golden tests, and per-project toggles come in P3. |
| Graph queries get expensive on large estates | Depth, size and timeout limits (§7 item 26), partial indexes on active edges, and a blast-radius latency gate in M4. |
| New score weights surprise users | The Overview shows the per-category breakdown and the points each finding costs; weights are versioned constants with a written rationale (§4.7). |
| Remote workers needed earlier than planned | The `JobSource`/`IngestSink` boundary and the no-shared-filesystem rule are built in M3, so P2 adds an HTTP implementation, not a redesign. |
| dnstwist parity | Golden files generated once from dnstwist for 50 seed domains. Our fuzzers must produce a superset or an explained subset. |
| Queue correctness (leases, double-fire, lost cancel) | `#[sqlx::test]` concurrency tests with N claimers. A reaper property test. The apalis fallback. |
| rmcp or MCP spec churn (rmcp is at 3.15 and moves quickly) | Pin the version, keep the tools behind our own trait, and test them through an in-process client. |
| openidconnect's alg and key checks do not cover every invariant | Our own post-checks on the raw header and JWK (key size, `crit`, size cap). The M0 spike confirms this. |
| Compile times as templates grow | Split `limes-web` into html and api modules. Use the mold or lld linker. Askama's incremental builds. |
| Rust skills on the team | Keep the architecture plain (no macros of our own beyond `route`, no generic trait towers). Review checklists. |

---

## 10. Decisions

The open questions of revision 1, answered by the user on 2026-12-17.

| # | Question | Decision | Where |
|---|---|---|---|
| 1 | mantis (SAST) | **SAST (mantis/opengrep) dropped; vigil covers client-code secrets/exposure.** The stage only ever saw crawled client-side files (JS, source maps, exposed `.git`), never customer repositories. No code-audit stage, no Limes secret scanner, no artifact download; vigil findings are ingested (revision 3). | §1.2, §4.7 |
| 2 | SAML | **OIDC only.** SAML, if ever needed, is brokered by an IdP that speaks OIDC. | §3 |
| 3 | Workspace location | **New, separate repository** with the Cargo workspace at its root. The Django tree is not carried over; the old repository is the read-only reference and is archived at cut-over. | §2, §9.1 |
| 4 | Score model | **`limes-score-v2`**: v1's points, ceilings, P10 and grades kept; fixed category weights (vulnerabilities 25, network 15, website 15, leakage 12, encryption 12, email 8, dns 8, reputation 5, brand 0), a saturating per-category curve, KEV bump, confidence factor, per-(asset, category) coverage. | §4.7 |
| 5 | Scan workers on other hosts | **Single host in the MVP.** Workers use a `JobSource`/`IngestSink` boundary, share no filesystem with the server and have an identity row, so remote workers (join key → per-worker token, sealed secrets, S3 artifacts) are a post-MVP addition. | §5.0 |
| 6 | Server-side PDF | **Browser print-to-PDF only.** Scheduled reports are emailed as a link. No typst, no headless Chrome. | §1.1, M6 |
| 7 | Legacy chat channels | **Dropped** (Lark, Telegram, Discord). Webhook, Slack, Jira and email stay. | §1.1, §7 |
| 8 | Retention defaults | **Accepted:** fact history 24 months, finding sightings 180 days, change events 400 days, MCP audit 90 days, raw tool output 30 days. | §4.2 |
| 9 | MVP principle | **Keep it simple: migrate first, then features and UI polish.** MVP = M0–M7 parity with plain screens; P1–P4 after. | §9.2 |
| 10 | Security graph (revision 3) | **Adopt a Wiz-style graph, adapted to the external surface.** Postgres `graph_nodes`/`graph_edges` (no graph DB, no AGE), toxic-combination rules as compiled-in data, attack paths unscored in v2 but ranked first. MVP: edges, 5 rules, attack-path list, blast-radius list; explorer post-MVP. | §4.8, §6, §9.2 |

Decisions since (as built): one `worker` service and one `web` service (no separate scheduler or io worker yet);
the TLS profile is Caddy; secrets come from files (`LIMES_SECRET_KEY_FILE`, `DATABASE_URL_FILE`); the IP guard
treats NAT64 (`64:ff9b::/96`) as non-public; OIDC, the JSON API (`/api/v1`) and MCP (`/mcp`, `limes mcp`) are wired into `limes serve` and switched by configuration (see `docs/MVP-STATUS.md` for what is still open).
Operator docs: `docs/configuration.md`, `docs/operations.md`, `docs/security-model.md`.

Remaining open questions (none blocks M0):
1. **Weights sign-off.** Are the v2 category weights in §4.7 acceptable as the first published version, or should
   any category (for example reputation or leakage) move before M4?
2. **Combination rules.** Are the five MVP rules of §4.8 the right first set, and which tags mark production
   hosts (`production` is proposed)?
3. **Repository name and hosting** for the new repository, and who reviews milestone merges.
4. **Remote workers timing.** Is there a concrete need (another network, a scan-from-region requirement) that would
   move P2 ahead of P1?

---

## 11. Lessons from OASM (open-asm)

OASM (`github.com/oasm-platform`) is an open-source ASM platform with pull-based workers. Each idea is decided here
and, where adopted, folded into the section named.

| OASM idea | Decision | Reason | Where |
|---|---|---|---|
| Workers pull jobs; a single-use join key is exchanged for a per-worker token | **Adapt** | Right model for remote workers; MVP is single-host, so only the identity row and the boundary are built now. | §5.0, §4.2 |
| Job registry as a first-class table with states waiting/running/completed/failed/cancelled | **Adopt** | Already the `jobs` table; now also exposed as a UI page. | §5.1, §6.2 |
| "Backlog means no capacity" | **Adopt** | Turns a growing queue into an actionable capacity signal instead of a suspected bug. | §5.1, §6.2 |
| Connector manifests as data with JSON Schema inputs and schema-rendered UI forms | **Reject** (adapt as a read-only tool catalog) | Tools and profiles are fixed, typed Rust code; user-defined connectors would mean running arbitrary binaries (RCE by configuration) and a generic form engine is UI work the MVP does not need. | §6.2 |
| Resource budgets per connector | **Adapt** | Kept as per-stage timeouts and slot cost in code, shown in the tool catalog. | §5.2, §5.3 |
| Streaming partial findings | **Adopt** | Results appear during long runs and survive a timeout or cancel. | §5.2 |
| Separate blob storage so inventory survives artifact loss | **Adopt** | `ArtifactStore` trait; rows never depend on a blob. Filesystem in the MVP, S3 post-MVP. | §4.1, §4.6 |
| Workspace tenancy enforced in every query | **Adopt** | Already the design: `ProjectScope` plus composite FKs. | §4.1, §7 |
| Secrets sealed to the worker that runs the job | **Adapt** | Needed only for remote workers (post-MVP); MVP decrypts into 0600 files at job start. | §5.0, §5.3 |
| Internal event bus feeding audit, notifications and integrations | **Adapt** | No separate bus: `change_events` plus the outbox, written in the ingest transaction, are the bus; an in-memory bus would lose events on a crash. | §4.4, §5.6 |
| Dashboard: score, severity counts, TLS expiry | **Adopt** | Cheap queries on existing tables; MVP. | §6.3 |
| Dashboard: topology graph | **Adapt** | Merged into the security-graph explorer island; post-MVP. | §4.8, §6.1 |
| Worker fleet page | **Adopt** | Simple list in the MVP; revoke and join keys with remote workers. | §6.2 |
| Tool catalog page | **Adopt** (read-only) | Shows pinned versions and health; no install or configure actions. | §6.2 |
| Workers with `docker.sock` mounted to run tool containers | **Reject** | Root-equivalent on the host. Tools are baked into the image and the worker runs non-root. | §1.3, §5.2 |
