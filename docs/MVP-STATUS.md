# MVP status

An audit of `docs/ARCHITECTURE-PLAN.md` (MVP = M0 to M7, section 7 invariants 1 to 26, section 9.2 exit criteria)
against the code and tests on `main`. Status values: **done**, **partial**, **missing**, **deferred** (a recorded
decision or a plan item marked post-MVP). Evidence is a file or a test name; claims were checked by reading the code
and running the named tests, not taken from commit messages.

Gap items marked "(tracked elsewhere)" are being fixed on other branches and are listed only for completeness.

## Milestones

| # | Milestone | Status | Evidence | Gap |
|---|---|---|---|---|
| M0 | Foundations and spikes | partial | Workspace of 19 crates, CI (`.github/workflows/ci.yml`: fmt, clippy, tests, cargo-deny, cargo-audit, no-Python image check), `limes-config`, `limes-net`, `limes-crypto`; spike write-ups in `docs/spikes/` (jobs, mcp, oidc, web). | `docs/TESTMAP.md` was never created (the plan promised it in M0). The Django-test-to-Rust-test traceability it was meant to give does not exist. |
| M1 | Identity and access | done | `crates/limes-web/tests/access.rs` (`access_matrix_over_role_route_and_method`, `router_walk_every_registered_route_has_a_policy_and_a_matrix_row`, `routes_can_only_be_registered_through_the_policy_router`), `limes-auth/tests/{local_login,oidc_flow,sso,api_tokens}.rs`, `limes-web/tests/{login,sso,members,tokens}.rs`. Local login, sessions, CSRF, members page, OIDC, API tokens, audit events. | None blocking. |
| M2 | Inventory and ingestion | partial | `limes-db` assets, facts and history; `limes-pipeline/src/ingest.rs`; `limes-pipeline/tests/pipeline.rs::history_is_written_only_when_a_fact_changes`; graph edge derivation (`limes-graph/tests/graph.rs`); review queue and manual add (`limes-web/tests/pages.rs`). | No tags, subsidiaries or portfolios anywhere in the schema or UI. No dedup property tests (properties exist only for scoring). No asset detail "drawer" (plain pages instead, which the MVP allows). |
| M3 | Jobs and pipeline | partial | `limes-jobs/tests/queue.rs`, `limes-exec/tests/supervisor.rs`, `limes-pipeline/tests/pipeline.rs` (asm and full runs, stop, crash and lease recovery, retries, scope gate), `limes-scanners` parsers and argv builders. | No System, Workers or tool-catalog pages (a `workers` table exists, nothing reads it in the web crate). The 20-concurrent-runs benchmark has no test. A `limes-ingest` crate does not exist; ingestion lives in `limes-pipeline`. |
| M4 | Findings and scoring | partial | `limes-scoring/tests/{golden,properties}.rs` (scoring invariants), `limes-checks` (tests in `src/tests.rs`), `limes-db/tests/findings.rs`, `limes-graph/tests/rules.rs` (golden tests for the five combination rules), Issues page, Overview with score history. | No Attack paths page and no blast-radius list in the web UI (attack paths come through the API `/attack-paths` and MCP `list_attack_paths`; blast radius only inside the project and asset context briefings of the API and MCP, `limes-query/src/briefing.rs`). The blast-radius p95 target has no test. KEV and EPSS data only arrive through groma's cache (see `docs/configuration.md`); there is no feed downloader. |
| M5 | Monitoring and real time | partial | CT watch and Cert Spotter poller, DNS watch, budgets and backoff (`limes-pipeline/tests/monitor.rs`), monitoring page (`limes-web/tests/pages.rs::monitoring_page_lists_events_...`). | No intel providers, no lookalike domains, no HIBP, no real-time card or SSE live feed. Nothing was tested against a live CT flow. |
| M6 | Workflow and output | partial | Alerts, rules, integrations (webhook, Slack, Jira, email), outbox and digest (`limes-notify/tests/delivery.rs`, `limes-web/tests/alerts.rs`), notifications and Home, remediation (`limes-db/tests/remediation.rs`), reports as printable HTML, CSV and weekly or monthly schedules (`limes-db/tests/reports.rs`). | No XLSX export (CSV only). Report idempotency is covered at the database layer only. |
| M7 | MCP, hardening, cut-over | partial | `limes-mcp/tests/mcp.rs` (29 tests), stdio transport, redaction and rate limits (`limes-query`), Dockerfile and `compose.yaml` without Python (CI step checks `command -v python3`), `docs/security-model.md`, daily retention sweep (`limes-db/tests/retention.rs`, `limes-pipeline/tests/retention.rs`). | No record of the independent security review required by the exit criteria. No MCP write tool for adding assets (see invariant 19). |

## Security invariants (section 7)

| # | Invariant | Status | Evidence | Gap |
|---|---|---|---|---|
| 1 | One project-access rule, 404 for hidden projects, router-walk test | done | `PolicyRouter` (`limes-web/src/routing.rs`), `access.rs` matrix and walk tests, `a_project_the_caller_cannot_see_looks_exactly_like_one_that_does_not_exist`; API and MCP: `every_project_route_answers_alike_for_unknown_and_hidden_projects`, `each_token_sees_only_the_projects_of_its_user` | The walk covers the web router only. `/api/v1` has `every_documented_route_is_served_by_the_router`; `/mcp` is one endpoint with per-tool scoping tests. |
| 2 | A write that names no project is refused unless allowlisted | done | Policies are `Public`, `Authenticated`, `GlobalAdmin` or `ProjectRole`; the walk test fails for a route without a matrix row | None. |
| 3 | Strict request bodies (415, UTF-8, duplicate keys, size) | partial | API: `write_bodies_are_strict`; web: `oversized_bodies_are_rejected_before_any_handler_runs`, `extractor_rejections_show_a_generic_page_without_parser_detail` | The web accepts only urlencoded forms and there is no test that other content types answer 415. |
| 4 | A project admin is not a global admin; the levels are ANDed | done | `/projects` and `/admin/users` are `GlobalAdmin`; MCP and API `the_project_role_and_the_global_role_must_allow_writes`, `writes_need_all_four_keys` | Engines, profiles, proxies and tools do not exist, so only users and project creation are covered. |
| 5 | No client-chosen filter fields | done | `limes-web/src/pages/support.rs::choices_are_allow_listed`, `asset_filters_paging_and_validation`, `findings_filters_detail_waiving_and_reopening` | None. |
| 6 | Explicit output DTOs | done | View structs in `limes-web/src/pages/*`, `limes-query` read models; `errors_never_echo_input_or_internals`, `a_member_reads_every_route_and_other_projects_ids_are_not_found` | No dedicated test that scans a response for unexpected fields. |
| 7 | Redirects: login `next` and notification links | partial | `next_must_be_a_same_site_path`, `next_is_followed_only_for_same_site_paths`, `an_off_site_next_is_ignored` | Alert and report links are built from `LIMES_PUBLIC_URL` plus ids (`limes-notify/src/config.rs`); there is no data-derived `href` to test, so the `javascript:` variants are not exercised. |
| 8 | OIDC token validation | done | `limes-auth/tests/oidc_flow.rs` (alg none and HS256, kid, issuer, audience and azp, nonce, expiry, short RSA key, oversized token and discovery, cleartext endpoint) | None found. |
| 9 | OIDC flow: single-use state, rotation, generic error, local login switch | done | `a_callback_can_only_be_used_once`, `every_failure_gives_the_same_generic_page`, `a_linked_account_signs_in_and_the_session_is_rotated`, `the_login_page_offers_sso_and_hides_the_password_form_when_local_login_is_off` | None. |
| 10 | SSO account resolution, never a global admin | done | `limes-auth/tests/sso.rs` (`global_admins_are_never_linked...`, `provisioning_creates_a_powerless_non_admin_account`, domain list) | None. |
| 11 | Sign-in rate limit per IP, trusted proxy, fails closed | done | `limes-auth/src/{throttle,client_ip}.rs`, `login_requests_are_limited_per_address`, `repeated_failures_are_throttled` | None. |
| 12 | Guarded outbound client for the IdP | done | `limes-web/tests/sso.rs::the_provider_is_only_reached_through_the_transport_it_was_given`, `limes-auth/src/transport.rs`, `limes-net/src/fetch.rs` tests | None. |
| 13 | SSRF core | done | `limes-net` tests (`one_internal_address_among_public_ones_refuses_the_name`, `redirects_are_reported_and_never_followed`, `exactly_one_label_in_front_of_the_suffix_matches`), `limes-core/src/ip.rs` (`special_ipv6_ranges_are_refused`) | None. |
| 14 | Scope fails closed, checked at every active stage | done | `limes-pipeline/tests/pipeline.rs::the_scope_gate_refuses_private_resolutions_and_never_runs_the_tool`, `the_scope_gate_refuses_candidates_and_unauthorised_co_brand_assets`, `limes-scanners/src/scope.rs` | None. |
| 15 | Secret identity headers | done | `0110_scan_identity.sql`, `limes-db/src/scan_identity.rs`, `limes-pipeline/src/identity.rs`; `limes-pipeline/tests/identity.rs` (argv and `@file` contents, redaction, secrets dir gone after success, failure and stop, per-asset override isolation), `limes-db/tests/scan_identity.rs`, `limes-web/tests/scan_identity.rs` and the access matrix rows | The per-asset override table has no web page yet (project defaults only). |
| 16 | Outbound alert channels | done | `limes-notify/tests/delivery.rs` (signature, Slack pin, retries, fail-closed secret, caps), `channels.rs` URL tests, `a_secret_is_sealed_and_only_its_last_four_characters_are_shown` | No test asserts that error text never contains the destination URL. |
| 17 | Escaping of hostile text | done | Askama autoescape, `hostile_text_renders_escaped_on_every_page`, `reports_render_escaped_and_csv_cells_cannot_start_formulas`, strict CSP (`csp_is_exactly_the_specified_policy`) | The plan's `innerHTML` lint test does not exist because there are no client islands; only the vendored `htmx.min.js` runs. |
| 18 | API and MCP tokens | done | `limes-auth/tests/api_tokens.rs`, `limes-crypto/src/api_token.rs`, `limes-web/tests/tokens.rs`, `a_revoked_token_stops_working_inside_a_live_session` | None. |
| 19 | MCP authority (four keys) | partial | `a_read_token_cannot_write_however_senior_its_user_is`, `the_instance_switch_must_be_on_for_any_write`, `the_project_role_and_the_global_role_must_allow_writes` | `add_assets` does not exist; only `start_scan` and `stop_scan` are write tools, so the "candidates only by default" rule has nothing to guard. |
| 20 | MCP over HTTP | done | `a_token_in_the_url_is_burned_and_refused`, `host_origin_upgrade_and_size_are_checked_first`, `calls_are_limited_per_token`, `writes_have_a_tighter_limit_than_reads`, `guessing_token_ids_is_limited_per_address...` | None. |
| 21 | MCP output pipeline | done | `limes-query/src/output.rs` tests (redaction order, cap, `untrusted_text`), `(via MCP)` suffix asserted in `mcp.rs` | None. |
| 22 | Project-scoped labels, composite FKs | done | Composite FKs in `0040_graph.sql` and the inventory, findings and remediation migrations; `the_database_refuses_an_edge_between_projects` | Tags do not exist (see M2). |
| 23 | Command safety | done | `vigil.rs::forbidden_flags_can_never_appear`, `groma.rs::argv_is_exact_and_always_safe_and_offline`, `only_allowlisted_flags_are_built_and_forbidden_ones_never`, `detector_names_reject_injection`, `target.rs` validation tests | None. |
| 24 | Untrusted CT and spool inputs | done | `monitor.rs::hostile_certificates_are_capped_and_cannot_widen_the_scope`, `limes-scanners/src/sanitize.rs`, `hostile_or_wrong_typed_fields_are_neutralised` | None. |
| 25 | Secure defaults (cookie, HSTS, Host check, placeholders, CSP, login throttle) | done | `the_secure_profile_uses_the_host_prefixed_secure_cookie_and_hsts`, `the_host_header_must_be_on_the_allow_list`, `placeholders_are_refused`, `weak_or_malformed_keys_are_refused` | None. |
| 26 | Security graph scoping | done | `limes-graph/src/sql.rs` tests (project filter in anchor and recursive term), `blast.rs` limits (depth 4, 2000 nodes, 5000 edges, 2 s timeout), `a_combination_never_crosses_projects` | The per-user rate limit on graph queries is not implemented; the graph is reachable only through the general API and MCP budgets. |

## Exit criteria (section 9.2)

| Criterion | Status | Note |
|---|---|---|
| M0: invariants 13 and 14 green, spike decisions recorded | done | `docs/spikes/`. |
| M1: access-matrix and OIDC suites green, invariants 1 to 12 and 25 | done | See the table above. |
| M2: property tests, graph scoping tests, asset pages under the matrix | partial | No property tests for dedup. |
| M3: asm and full run on a lab target, supervisor and cancel suites | partial | Covered with fake tools in tests; no lab-target run or concurrency benchmark is recorded. |
| M4: scoring invariants, golden combination tests, p95 targets | partial | Scoring and rule goldens exist; no latency test. |
| M5: CT and event-queue suites, a real CT flow | partial | Suites exist; no real flow. |
| M6: alert security suite, report idempotency | done | `limes-notify/tests`, `limes-web/tests/alerts.rs`, `limes-db/tests/reports.rs`. |
| M7: MCP suites, independent review, image without Python | partial | Suites and the Python check are in CI; no review record. |

## First-run checks

| Check | Result |
|---|---|
| `limes migrate` twice on an empty database | Applies 17 migrations in order, then prints `database is up to date`. Both runs exit 0. |
| `limes check-config` with bad input | Exits 1 with a one-line JSON error naming the variable: placeholder `DATABASE_URL`, empty `LIMES_ALLOWED_HOSTS`, unreadable key file, bad `LIMES_BIND`, `http` OIDC issuer, `LIMES_MCP_WRITES_ENABLED` without MCP. |
| Config variables read in code vs `docs/configuration.md` | Five monitor variables were undocumented; now documented. `LIMES_DOMAIN`, `LIMES_HTTP_PORT`, `LIMES_IMAGE` and `LIMES_TLS_BIND` appear only in compose, as documented. |
| CLI help text | Matches behaviour for every subcommand. |
| First admin | `limes admin create-user --username <name> --global-admin`; the password needs at least 12 characters and is asked twice on a terminal or read from one stdin line. |

## Gaps found

Code defects and omissions that were not fixed here (documentation errors were fixed directly).

1. `bins/limes/src/main.rs:78`: `check-config` loads only `Config::from_env()`. Worker settings (`LIMES_TOOLS_DIR`, `LIMES_GROMA_PORTS`, monitor intervals) are validated only when `limes worker` starts. Suggested fix: also call `limes_pipeline::WorkerConfig::from_env()` behind a flag such as `--worker`.
2. `bins/limes/src/migrate.rs:8`: on an existing database sqlx logs two `relation "_sqlx_migrations" already exists, skipping` notices as JSON `INFO` lines before the plain "database is up to date". Harmless but alarming to a new operator. Suggested fix: silence the `sqlx::postgres::notice` target in the default log filter.
3. `bins/limes/src/main.rs` (`run_admin`): a too-short password is refused only after it is typed twice; the prompt does not say the minimum (12). Suggested fix: print the minimum in the prompt text.
4. `crates/limes-graph/src/blast.rs`: attack paths and blast radius have no web page (M4 scope); only the API and MCP expose them.
5. Missing M2 to M6 scope listed in the milestone table: tags, subsidiaries, portfolios; System and Workers pages; intel providers, lookalikes, HIBP, real-time feed; XLSX; MCP `add_assets`; `docs/TESTMAP.md`.
6. Fixed during the audit: `compose.yaml` passed none of the API, MCP, OIDC, nmap-fallback, port-range or public-URL variables into the containers, so those features could not be switched on with Compose. The common ones are now passed through (default off). SMTP, the OIDC client secret and monitor intervals still need an override file.
7. Tracked elsewhere: dependency upgrades, findings and coverage fixes, dns, vigil CVE handling, issues cursor, unread badge, notes UI, groma cache, nmap pin.
