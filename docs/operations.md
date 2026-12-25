# Operations

## Logs
JSON lines on stderr (`docker compose logs web`). Fields: `timestamp`, `level`, `target`, `fields.message`, plus
event fields such as `error`, `run_id`, `job_id`, `stage`, `worker`, `bind`. Request bodies, headers, cookies and
secrets are never logged. Filter with `LIMES_LOG`.

## Backup and restore
Postgres holds everything except raw scanner output.
```
docker compose exec -T postgres pg_dump -U limes -Fc limes > limes-$(date +%F).dump
docker compose stop web worker
docker compose exec -T postgres pg_restore -U limes -d limes --clean --if-exists < limes-YYYY-MM-DD.dump
docker compose up -d
```
Also back up `./secrets/secret_key`: stored secrets are encrypted with it and cannot be recovered without it.
The job directory (`/work`) is a tmpfs of scratch output; nothing in it needs a backup. If you mount a volume
there instead, it holds per-job scanner output under `<project>/<run>/<job>-<attempt>` and may be backed up or
discarded.

## Upgrades and migrations
```
git pull && docker compose build && docker compose up -d
```
The `migrate` service runs `limes migrate` before `web` and `worker` start. Migrations are forward-only; take a
dump first. `limes migrate` can also be run by hand: `docker compose run --rm migrate`.
For an installation that runs a released image instead of building from source, see `docs/releases.md`.

## Refreshing pinned versions
- Base images: pinned by digest in `Dockerfile` and `compose.yaml`. Get a new digest with
  `docker buildx imagetools inspect <image>:<tag>` and replace the `@sha256:` value.
- Scanner tools: edit the `*_VERSION` and `*_SHA256` build args in `Dockerfile`. The checksum is the linux/amd64
  asset's line in the project's release checksums file. `scripts/fetch-tools.sh` fails on a mismatch or on a
  missing value. Only linux/amd64 is supported. groma's checksum is the content of the `groma_linux_amd64.sha256` asset
  of its release (also shown as the asset digest by `gh release view`); its `.sig` is an Ed25519 signature by the release
  key in groma's `cmd/groma/cmd/update.go`. vigil's checksum is the
  `vigil-linux-amd64` line of `checksums.txt`, whose `.sig` is an Ed25519 signature by the release key in vigil's
  `internal/update/signature.go`; after a bump, compare its detectors with `UNTESTED_TYPES` in
  `crates/limes-scanners/src/vigil.rs`. nmap is the Debian package, pinned by the
  `NMAP_VERSION` build arg (look the version up with `curl 'https://api.ftp-master.debian.org/madison?package=nmap&s=trixie&text=on'`
  after changing the base image). apt takes it from the live archive, so the build fails, on purpose, once a point
  release replaces that version; nmap's own library dependencies are not pinned.
- nuclei templates: `NUCLEI_TEMPLATES_VERSION` and `NUCLEI_TEMPLATES_SHA256`, the `.tar.gz` line of the release's checksums
  file. The build prints how many templates it kept (4,749 of 4,809 for 10.5.4); a much lower number means that the
  templates use YAML that `scripts/unsafe-templates.awk` does not know and drops. The `dns` and `ssl` templates go through
  `scripts/protocol-templates.awk` (for 10.5.4 it drops `fortimanager-certificate` and `deprecated-tls`, which dial a
  fixed port). After a bump of nuclei, also check that an `ssl` run with the dead proxy still fetches no URL from a
  certificate (`docs/security-model.md`). After a bump of nuclei, compare `nuclei -h` with the flags in
  `crates/limes-scanners/src/nuclei.rs`.
- Custom templates: `CUSTOM_TEMPLATES_VERSION` (the release tag of `TyrusRC/custom-nuclei-templates`) and
  `CUSTOM_TEMPLATES_SHA256` (the `signed-templates.tar.gz` line of its `SHA256SUMS`); replace `scripts/nuclei-user.crt`
  with the release's `nuclei-user.crt` if it changed. Read new templates before bumping: add those that change
  something on a target to `scripts/denied-templates.txt`.
- Network templates: after a nuclei templates bump the build fails if a file in `scripts/network-templates.txt`
  changed. Read it again before updating its line.
- Out-of-band templates: `scripts/oob-templates.txt` pins the reviewed ones by content. After a bump the build fails on
  a changed one: read it again. New ones are deleted until listed.
- Screenshot browser: `OBSCURA_VERSION` and `OBSCURA_SHA256` in `Dockerfile`, the `obscura-x86_64-linux.tar.gz` line
  of the release's `SHA256SUMS` (github.com/h4ckf0r0day/obscura). The browser has no sandbox of its own and is young:
  read the release notes, and after a bump check again that every request goes to `--proxy` (run
  `cargo test -p limes --test render_obscura -- --ignored`, see that file). A native install uses the same release.
- Rust: `rust-toolchain.toml` and the `rust:` tag in `Dockerfile` must match.

## Retention
A worker queues a `retention.sweep` job about once a day (one job, whichever worker ticks first); any worker runs it.
It deletes expired rows in batches of 5,000 per statement, so it never holds a long lock, and logs one line per class
(`retention sweep`, fields `class` and `count`). It is idempotent: a second run, or one that was interrupted, finds
only what is left.

| Class | Deleted when |
|---|---|
| `finding_sightings` | older than 180 days |
| `change_events` (with their notifications and deliveries) | older than 400 days |
| `command_logs` | older than 90 days |
| `call_audit`: the `mcp.*` and `api.*` records of `audit_events` | older than 90 days |
| `asset_fact_history` (closed intervals) | ended more than 24 months ago |
| `sent_deliveries` | sent more than 30 days ago |
| `report_runs` | generated more than 400 days ago |
| `expired_sessions` | past their expiry |

Never deleted: the current state of assets, facts and findings, and every other `audit_events` action (sign-ins, token
events, membership and role changes, scan and finding decisions). `audit_events` stays append-only for those: a
database trigger refuses to delete anything except `mcp.*` and `api.*` records at least 30 days old. The periods are
constants (`crates/limes-db/src/retention.rs`), not settings; the plan does not call for overrides. Raw tool output
is not stored beyond `command_logs.tail` (64 KB per call) and the job directory (deleted when a job ends), so there is
no artifact retention to run.

To see what the last sweep did: `docker compose logs worker | grep "retention sweep"`.
