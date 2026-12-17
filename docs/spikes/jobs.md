# Spike: the job queue (M0 spike a)

**Decision: GO on the custom Postgres queue (`limes-jobs`).** About 300 lines of Rust and 30 of SQL.

## The five requirements of section 5.1, and how each is tested
| Requirement | Mechanism | Test |
|---|---|---|
| Enqueue inside the caller's transaction | `enqueue` takes any executor; the wake-up is `pg_notify` in the same statement | `enqueue_shares_the_callers_transaction`, `committing_an_enqueue_wakes_a_listening_worker` |
| Dedupe keys | Partial unique index on `dedupe_key` for `queued`/`running`, `ON CONFLICT DO NOTHING` | `a_dedupe_key_allows_one_active_job...` |
| Per-project cap | Claim ranks queued jobs per project and adds the running count; claims on one queue are serialised with `pg_advisory_xact_lock`, so the cap is exact | `the_per_project_cap_holds_even_with_concurrent_claimers`, `a_slot_frees_up...` |
| Cancel by run | `cancel_run` cancels queued jobs and flags running ones; the worker learns at its next lease extension | `stop_cancels_queued_jobs_and_tells_running_ones` |
| Leases | `lease_until`, `extend_lease`, `reap` (requeue, `dead` when out of attempts, `cancelled` when flagged) | `an_expired_lease_requeues...`, `only_the_lease_holder...` |

Also covered: priority order, delayed jobs, transient/permanent failure with backoff and jitter, queue isolation,
and eight claimers racing over 200 jobs (every job claimed exactly once, none lost).
The tests were mutation-checked: breaking the cap predicate or the lease-holder check turns them red.

## Why not apalis-postgres
Not prototyped. The custom queue already meets all five points with tests, and the points that matter most
(per-project cap that yields to people, cancel-by-run, transactional enqueue) are domain rules we would have to
bolt onto a generic framework. Revisit only if maintaining the queue becomes a burden.

## Limits and follow-ups
- The advisory lock serialises claims per queue. A claim is one short statement; measure at the M3 benchmark
  (20 concurrent runs) before changing it.
- `project_id` and `run_id` have no foreign keys yet; add them with the tables in M1/M3.
- The worker loop (listen + 5 s poll + heartbeat + reaper tick) is M3; this crate is its storage layer.
- sqlx 0.9.1 with `runtime-tokio`, `postgres`, `migrate`, `macros`, `json`; TLS to the database is a deployment
  setting to enable (`tls-rustls`) when the database is not on the same host.
- Tests need `DATABASE_URL` pointing at a Postgres whose role can create databases (CI uses a service container).
