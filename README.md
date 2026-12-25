# Limes

Limes is an attack-surface management platform written in Rust. You give it the root domains you own; it discovers
hostnames, addresses and services, scans them, turns the results into scored findings and tracks their fix.

**Goal:** one open-source platform that covers what UpGuard and Tenable Nessus do. This is a goal, not a claim of parity.

**Status: MVP.** The core flows work and are tested. Some planned items are not built yet (for example subsidiaries and
portfolios, a live feed); `docs/MVP-STATUS.md` lists exactly what is done, partial and missing.

## Features
- **Inventory:** projects with per-project roles (`read_only`, `standard`, `admin`), root domains, hostnames, IPs and
  networks, a review queue for discovered candidates, per-asset facts with history and notes, and views
  of the services, ports, technologies, certificates and addresses found, each with filters and a CSV export. A WAF view
  says what is in front of each web service (WAF, CDN only, nothing seen) without sending attack traffic.
- **Address tags:** each scan tags hosts and addresses automatically: public, private, CGNAT or reserved, country,
  network number, and the cloud or CDN provider when its published ranges hold the address. Detected technologies show
  a logo or a generic icon.
- **Scans** (`asm`, `full`, `check`): subfinder discovery, DNS (dnsx), a network stage with groma (port sweep, service
  fingerprints, version-matched CVEs, KEV and EPSS when cached), nmap service detection with safe scripts for ports groma
  does not fully identify, httpx probing, signed nuclei templates for known CVEs, exposed files and technology fingerprints (and, at the maximum level, DNS, TLS and network-service checks), katana and gau crawling, and a vigil web vulnerability scan. Every active stage re-checks
  that the target is in scope and public.
- **Findings:** configuration checks (TLS, DNS and email, HTTP headers, risky ports), scanner findings and
  security-graph combination rules share one lifecycle, a score (`limes-score-v2`), waivers that always expire, and
  views grouped by issue and by CVE.
- **Monitoring:** certificate-transparency watch (Cert Spotter) and DNS change watch per root domain. Off by default per
  project: a lookalike-domain watch (names are resolved in DNS only, never contacted or scanned) and leaked-credential
  checks with the operator's own Have I Been Pwned key (no passwords are stored).
- **Vendors:** a passive outside view of third parties (public DNS, certificate transparency, one visit to the home
  page), with score, history, change alerts, questionnaires and CSV export. Off by default; vendor domains are excluded
  from every scan.
- **Workflow:** remediation requests, alerts (webhook, Slack, Microsoft Teams, Jira, email), in-app notifications, printable reports,
  CSV and Excel exports and scheduled reports.
- **Access:** local accounts, optional OpenID Connect, per-user API tokens, a JSON API (`/api/v1`) and an MCP server
  (`/mcp` and stdio), all off by default.

## Architecture
A Cargo workspace: `bins/limes` is the single binary (`serve`, `worker`, `migrate`, `admin`, `check-config`, `mcp`).
- Web, API and tools: `limes-web` (server-rendered pages, strict CSP, policy router), `limes-api`, `limes-mcp`,
  `limes-query` (the read and write code shared by API and MCP).
- Identity and security: `limes-auth`, `limes-crypto`, `limes-net` (SSRF-safe outbound client), `limes-config`.
- Data: `limes-core`, `limes-db` (Postgres, migrations), `limes-jobs` (queue), `limes-graph`, `limes-scoring`.
- Scanning: `limes-pipeline` (worker, stages, scheduler, monitors), `limes-scanners` (argv builders and parsers),
  `limes-exec` (supervised subprocesses), `limes-checks`.
- Delivery: `limes-notify`.

Scan pipeline: `discovery (subfinder) -> resolve and DNS records (dnsx) -> network (groma) -> nmap -> probe
(httpx) -> checks`, for `full` runs `-> crawl (katana, gau) -> web scan (vigil)`, and last `-> nuclei`. nmap (the distribution package, `LIMES_NMAP=false` leaves it out)
runs only on open ports groma did not fully identify; `LIMES_NUCLEI=false` leaves nuclei out. Results are ingested in batches, findings
are closed only where the scan covered them, and the score is recomputed. The design is in
`docs/ARCHITECTURE-PLAN.md`.

## Install
Two ways, Docker is optional:
- **Docker Compose** (below): builds from a checkout or runs a signed image (`docs/releases.md`).
- **Native** on Debian or Ubuntu, without Docker or compiling (amd64, needs a published release; `docs/native-install.md`), from a checkout of the release tag:
  ```
  sudo scripts/install.sh
  sudo limesctl admin create-user --username admin --global-admin
  ```

## Quickstart (Docker Compose)
```
git clone <this repository> limes && cd limes
cp .env.example .env
mkdir -p -m 700 secrets                               # only you can enter the directory
openssl rand -base64 32 > secrets/secret_key          # 32 random bytes, base64
openssl rand -hex 24 > secrets/postgres_password
printf 'postgres://limes:%s@postgres:5432/limes' "$(cat secrets/postgres_password)" > secrets/database_url
chmod 644 secrets/*                                   # the containers run as another user and must read these
docker compose up -d --build                          # builds the image, migrates, starts web and worker
docker compose run --rm web admin create-user --username admin --global-admin
```
The last command asks for a password twice (at least 12 characters). Then:
1. Open <http://127.0.0.1:8080> (loopback only) and sign in.
2. **Projects:** create a project.
3. **Assets:** add a root domain (kind `root_domain`) that you are authorised to test.
4. **Scans:** pick the root and a mode, start the scan and watch the run page.
5. Read **Findings** (tab **By issue** groups them); waive or request remediation as needed.

For HTTPS set `LIMES_DOMAIN`, `LIMES_ALLOWED_HOSTS`, `LIMES_COOKIE_SECURE=true` and `LIMES_TRUSTED_PROXIES` in `.env`
and run `docker compose --profile tls up -d` (Caddy); see `docs/web-deployment.md`. Scanner tools are downloaded and
checksum-verified during the image build (`scripts/fetch-tools.sh`); there is nothing to install by hand.
`docker compose run --rm web check-config` validates the web settings.

### Connect Claude (MCP) and the API
Set `LIMES_MCP_ENABLED=true` and `LIMES_API_ENABLED=true` in `.env` (add `LIMES_MCP_WRITES_ENABLED` or
`LIMES_API_WRITES_ENABLED` only if tokens may start scans), then `docker compose up -d`. Create a token under Account
menu, "API tokens". The page shows these once, with your token filled in:
```
claude mcp add --transport http limes https://<host>/mcp --header "Authorization: Bearer <token>"
claude mcp add limes --env LIMES_MCP_TOKEN=<token> -- limes mcp
curl -H "Authorization: Bearer <token>" https://<host>/api/v1/projects
```
Everything the tools return is internet-collected text, marked `untrusted_text`. See `docs/mcp.md` and `docs/api.md`.

### Local development
`compose.dev.yaml` starts the same stack with public default credentials, without `.env` or `secrets/`. Use it only
on your own machine, never for real data:
```
docker compose -f compose.yaml -f compose.dev.yaml up -d --build
echo 'limes-dev-admin' | docker compose -f compose.yaml -f compose.dev.yaml run --rm -T web \
    admin create-user --username admin --global-admin
```
Then sign in at <http://127.0.0.1:8080> as `admin` / `limes-dev-admin`. To remove it with its data:
`docker compose -f compose.yaml -f compose.dev.yaml down -v`.

## Configuration
All settings are environment variables; secrets come from files. Every variable, its default and the compose
pass-through are in `docs/configuration.md`. Run `limes check-config` to validate.

## Security
Fail-closed scope and SSRF checks, a policy on every route, project-scoped data, encrypted stored secrets, signed
alerts, redacted tool output and a strict CSP. Details: `docs/security-model.md`. Report vulnerabilities privately as
described in `SECURITY.md`. Only scan assets you are authorised to test.

## Develop
```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked        # needs a Postgres reachable through DATABASE_URL
```
See `CONTRIBUTING.md` (Conventional Commits, DCO sign-off with `git commit -s`).

## License
Limes is dual-licensed.
- **Open source:** AGPL-3.0-or-later (see `LICENSE`). If you modify Limes and let other people use it over a network,
  you must offer them the source of your modified version.
- **Commercial:** to use or modify Limes without the AGPL obligations (for example a private fork run as a service
  for customers), open a GitHub issue titled "Commercial license" on this repository and the maintainer will get in
  touch.

Contributions need a DCO sign-off and the license grant in `CONTRIBUTING.md`.

## Documentation
- `docs/user-guide.md`: a tour of projects, assets, scans, findings, remediation and tokens
- `docs/configuration.md`: every environment variable
- `docs/operations.md`: logs, backup and restore, upgrades, pinned versions, retention
- `docs/native-install.md`: install without Docker, upgrade and uninstall
- `docs/web-deployment.md`: reverse proxy and TLS notes
- `docs/releases.md`: install a released image, verify its signature and SBOM, upgrade (changes: `CHANGELOG.md`)
- `docs/security-model.md`: the protections and how they work
- `docs/api.md` and `docs/mcp.md`: the JSON API and the MCP server
- `docs/MVP-STATUS.md`: audit of the plan against the code (done, partial, missing)
- `docs/ARCHITECTURE-PLAN.md`: the design, invariants and roadmap
- `docs/spikes/`: decision records (`jobs.md`, `mcp.md`, `oidc.md`, `web.md`)
- `CONTRIBUTING.md`, `SECURITY.md`
