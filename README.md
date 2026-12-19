# Limes

Attack-surface management platform, written in Rust.

Status: early development. See `docs/` for the architecture plan.

## What it does today
- **Inventory:** projects with per-project roles (`read_only`, `standard`, `admin`), root domains, hostnames, IPs and
  networks, a review queue for discovered candidates, and per-asset facts with history.
- **Scans:** a worker pipeline of discovery (subfinder), DNS resolution and records, a network stage (groma: port
  sweep, service fingerprinting, version-matched CVEs, with an optional nmap `-sV` fallback for services groma cannot
  identify), web probing (httpx), crawling (katana, gau) and a web vulnerability scan (vigil), in three modes
  (`asm`, `full`, `check`). Every active stage re-checks that the target is in scope and public.
- **Findings:** configuration checks (TLS, DNS and email, HTTP headers, exposed risky ports), scanner findings and
  security-graph combination rules end up as one finding model with a lifecycle, a score, waivers (accepted risk,
  false positive, always expiring) and an Issues view grouped by definition.
- **Remediation:** requests built from selected findings, with an owner, due date, status, messages and notes.
- **Access:** local accounts, optional OpenID Connect sign-in, API tokens, and an MCP server (stdio and `/mcp`,
  off by default) for read access and, when enabled, starting and stopping scans.

A short walk-through is in `docs/user-guide.md`.

## Quickstart (Docker Compose)
```
git clone <this repository> limes && cd limes
cp .env.example .env
mkdir -p secrets && umask 077
openssl rand -base64 32 > secrets/secret_key          # 32 random bytes, base64
openssl rand -hex 24 > secrets/postgres_password
printf 'postgres://limes:%s@postgres:5432/limes' "$(cat secrets/postgres_password)" > secrets/database_url
docker compose up -d --build
docker compose run --rm web admin create-user --username admin --global-admin   # prompts for a password
```
Open <http://127.0.0.1:8080>, sign in, create a project, add a root domain under Assets (kind `root_domain`),
then start a scan from Scans and watch the run. The server listens on loopback only; for HTTPS see
`docs/web-deployment.md` and the `tls` profile. Only scan assets you are authorised to test.

More: `docs/user-guide.md`, `docs/configuration.md`, `docs/operations.md`, `docs/security-model.md`.

## Develop
```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
See `CONTRIBUTING.md` and `SECURITY.md`.

## License
Limes is dual-licensed.

- **Open source:** AGPL-3.0-or-later (see `LICENSE`). If you modify Limes and let other people use it over a network,
  you must offer them the source of your modified version.
- **Commercial:** if you want to use or modify Limes without the AGPL obligations (for example a private fork run as a
  service for customers), a commercial license is available. Open a GitHub issue titled "Commercial license" on this
  repository and the maintainer will get in touch.

Contributions are accepted under the terms in `CONTRIBUTING.md`.
