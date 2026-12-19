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

## Refreshing pinned versions
- Base images: pinned by digest in `Dockerfile` and `compose.yaml`. Get a new digest with
  `docker buildx imagetools inspect <image>:<tag>` and replace the `@sha256:` value.
- Scanner tools: edit the `*_VERSION` and `*_SHA256` build args in `Dockerfile`. The checksum is the linux/amd64
  asset's line in the project's release checksums file. `scripts/fetch-tools.sh` fails on a mismatch or on a
  missing value. Only linux/amd64 is supported. groma's checksum is the content of the `groma_linux_amd64.sha256` asset
  of its release (also shown as the asset digest by `gh release view`). nmap is the Debian package, pinned by the
  `NMAP_VERSION` build arg (look the version up with `curl 'https://api.ftp-master.debian.org/madison?package=nmap&s=trixie&text=on'`
  after changing the base image). apt takes it from the live archive, so the build fails, on purpose, once a point
  release replaces that version; nmap's own library dependencies are not pinned.
- Rust: `rust-toolchain.toml` and the `rust:` tag in `Dockerfile` must match.

## Retention
No automatic retention exists yet except expiry of sessions (deleted every 10 minutes by `limes serve`; idle
timeout 12 hours, absolute lifetime 7 days). Findings, scans and the append-only `audit_events` table are kept
until you remove them by hand. The planned retention periods in `ARCHITECTURE-PLAN.md` are not implemented.
