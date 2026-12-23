# Configuration

All settings are environment variables. Secrets can be given as files so they stay out of the process environment.
`limes check-config` validates the web settings and exits non-zero on any problem (secrets are never printed).
Add `--worker` to validate the worker settings too (with Compose: `docker compose run --rm worker check-config --worker`).

## Web and shared (`limes-config`; used by `serve`, `migrate`, `admin`, `check-config`)

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `DATABASE_URL` | yes, unless `DATABASE_URL_FILE` | none | Postgres URL. Placeholder values such as `change-me` are refused. |
| `DATABASE_URL_FILE` | alternative | none | Path of a file holding the URL (container secret). Used when `DATABASE_URL` is empty. |
| `LIMES_SECRET_KEY_FILE` | yes | none | Path of a file with 32 random bytes, base64 encoded. Weak, uniform or placeholder keys are refused. |
| `LIMES_ALLOWED_HOSTS` | yes | none | Comma separated plain host names accepted in `Host`; no wildcards. |
| `LIMES_BIND` | no | `127.0.0.1:8080` | Listen address (`host:port`). |
| `LIMES_COOKIE_SECURE` | no | true unless `LIMES_BIND` is loopback | `true` or `false`. Secure uses the `__Host-` cookie and HSTS. |
| `LIMES_TRUSTED_PROXIES` | no | none | Comma separated addresses/CIDRs whose `X-Real-IP` is believed for login rate limiting. |
| `LIMES_LOG` | no | `info` | `tracing` env-filter, for example `info,limes_pipeline=debug`. Read by every subcommand. |

## Worker (`limes-pipeline`; `limes worker`)

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `DATABASE_URL` / `DATABASE_URL_FILE` | yes | none | As above. |
| `LIMES_TOOLS_DIR` | yes | `/opt/limes/tools` in the image | Absolute directory holding `subfinder`, `dnsx`, `groma`, `httpx`, `katana`, `gau`, `vigil`, `nuclei` with its `nuclei-templates` directory (unless `LIMES_NUCLEI=false`) and, only when `LIMES_NMAP_FALLBACK=true`, `nmap`. Tools run by absolute path, never via `PATH` lookup of user input. |
| `LIMES_WORK_DIR` | no | `/work` in the image, else `<tmp>/limes-work` | Absolute directory for per-job output. |
| `LIMES_SCAN_SLOTS` | no | `2` | Jobs run at once, 1 to 256. |
| `LIMES_GROMA_PORTS` | no | `1-1024` plus common service ports | What the `network` stage scans, in nmap syntax (`22,80,8000-8100`). Validated: digits, commas and ranges only. Every TCP port (`1-65535`) is possible but a full sweep takes groma up to 15 minutes per host. |
| `LIMES_GROMA_CACHE_DIR` | no | unset | Absolute path of an existing directory holding groma's KEV/EPSS cache. When set, the worker passes it as `groma scan --intel-cache <dir>`; groma still runs with `--offline` and only reads it, so mount it read-only. Without it the offline scans carry no KEV/EPSS data. Fill it outside Limes, for example from a cron job running `groma scan --intel-cache <dir> <a public host>` with network access (groma keeps the files 24 hours but an offline run uses them at any age). Validated: absolute, existing directory, plain characters only; a bad value stops the worker at start. |
| `LIMES_VULN_INTEL` | no | `true` | The worker downloads the CISA KEV catalogue (`www.cisa.gov`) and the EPSS scores (`epss.empiricalsecurity.com`) once a day when findings carry CVEs. Both files are fetched whole, so no CVE of yours is sent. `false` turns it off, for example without internet access. |
| `LIMES_NMAP_FALLBACK` | no | `false` | `true` adds an `nmap_fallback` stage after `network`: nmap `-sV` (no scripts) runs only on open TCP ports that groma left without a service name and product, and fills in what it learns. Off by default; the image ships nmap either way. |
| `LIMES_NUCLEI` | no | `true` | Runs nuclei's CVE templates on the probed web services as the last stage of asm and full runs. `false` leaves the stage out. See below. |
| `LIMES_NUCLEI_RATE` | no | `50` | Requests per second of a nuclei run, 10 to 500. Each scan slot (`LIMES_SCAN_SLOTS`) can run one. A lower rate is gentler on the scanned services and takes proportionally longer. See below. |
| `LIMES_KEEP_FAILED_JOBS` | no | `false` | `1` keeps the scratch directory of a failed job for debugging. Every other job directory is deleted when the job ends, and directories older than 24 h are swept when the worker starts. |
| `LIMES_CONTINUOUS_SCANS` | no | `true` | `false` stops all automatic (scheduled) scans; manual scans still run. |
| `LIMES_SCAN_INTERVAL_DAYS` | no | `7` | Days between scheduled scans of a `standard` root (1 to 30). `1` scans daily. `crown_jewel` roots are always daily, `inactive` every 30 days. A change applies after the next scheduled scan of each root; setting its cadence again applies it at once. |
| `HOSTNAME` | no | `local` | Only used to name the worker row. |

### Network scanning (groma, nmap)

The `network` stage (asm and full runs) runs
`groma scan --safe --offline -o <job_dir>/groma.json --ports <spec> <vetted public addresses>`, reads the JSON report
after groma exits and stores the open ports as `ports` facts (`tcp:443`, `udp:53`) that carry `address` and, when groma
identified them, `service`, `product` and `version`. The OS guess becomes a `tech` fact. A stage that fails, times out
or produces an unreadable report removes nothing; hosts for which groma reports coverage gaps keep their facts too.

Findings: groma's CVE matches and other findings reach the finding sink. A CVE reported by groma, vigil and nuclei for
the same asset and port is one finding, `cve:CVE-YYYY-NNNN` at `<hostname>:<port>`, closed only when no tool reports it
any more. groma's KEV flag, CVSS and EPSS are merged into `cve_intel`; KEV is only ever set, never cleared, because a
scan without the catalogue cannot say a CVE is not exploited. groma's KEV/EPSS data comes from its on-disk cache; the
worker runs it with `--offline` and `HOME` set to the empty job directory, so unless a cache is provided the report
carries no KEV or EPSS values.

Run `groma`'s SYN scanner only with `CAP_NET_RAW`; the container drops all capabilities, so groma uses its TCP-connect
scanner (slower on filtered hosts, same results).

### Known CVEs (nuclei)

The `nuclei` stage (the last one of asm and full runs) gives nuclei the root URL of every probed web service, one per
scheme, host and port, for hosts that pass the scope gate; crawled URLs are not used. It runs the signed HTTP templates
of `nuclei-templates/http/cves` at `LIMES_NUCLEI_RATE` requests per second, without redirects, out-of-band callbacks, updates or
connections to private addresses, and never the templates tagged `dos`, `fuzz`, `intrusive` or `bruteforce`. The image
build also leaves out every template that is not proven to contact only the probed service
(`scripts/unsafe-templates.awk`).

- **Duration.** About 6,000 requests per service. At 50 per second that is two minutes: 30 services an hour, 100 services
  in 3.3 hours. At 10 it is ten minutes per service, at 200 half a minute if the services answer that fast. The run stays
  `running` and keeps its scan slot until the stage ends, but every other stage has finished by then.
- **Batches.** Services are tested in batches of five, each with a time limit of two hours. Before each batch the scope gate
  runs again: a host that is no longer owned or no longer has only public addresses is left out. A batch that fails or
  times out stores and closes nothing and shows in the command log; the others count. The stage fails only when no batch
  finished.
- **Findings.** A CVE is the shared finding `cve:CVE-YYYY-NNNN` at `<hostname>:<port>`; anything else is
  `nuclei:<template id>` at its URL. The CVE id comes from the template's classification or id, never from its references.
- **Closing.** A finding is closed only when its service was in a finished batch, nuclei did not give up on any service
  of the host, the web probe of the same run did not get a 401, 403 or 429 from the service, and the template that found it is still in the bundle and ran there without a failed request.
  A finding whose template was removed by an update stays open until you decide about it, and so does one on a service
  that always asks for a login at its root. nuclei does not report the status of answers that match nothing, so a
  firewall that starts to block during the stage, or blocks only some paths, can still close a finding.
- The stage claims no coverage of the vulnerabilities category in the score: it only looks for known CVEs.

### Monitoring (worker)

Certificate-transparency and DNS watches run on a schedule for every root domain whose monitoring is switched on.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LIMES_MONITOR_CT_INTERVAL_SECONDS` | no | `21600` (6 h) | How often each root's CT feed is polled, 300 to 2592000 (30 days). |
| `LIMES_MONITOR_DNS_INTERVAL_SECONDS` | no | `86400` (24 h) | How often each root's DNS records are compared, same range. |
| `LIMES_MONITOR_JOBS_PER_PROJECT` | no | `2` | Monitor jobs one project may have queued or running, 1 to 20. |
| `LIMES_CERTSPOTTER_KEY_FILE` | no | none | Absolute path of a file with an optional Cert Spotter API key. |
| `LIMES_CERTSPOTTER_REQUESTS_PER_HOUR` | no | `7` | Cert Spotter request budget per hour across all workers, 1 to 10000. |

## Alerts and email (worker)

The worker also delivers alerts (webhook, Slack, Jira, email) when it can read the instance secret key.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LIMES_PUBLIC_URL` | no | none | Site address used for links in alert messages and report emails. Must be `https://`, except `http://` for localhost. Without a valid value messages carry no links. |
| `LIMES_SMTP_HOST` | no | none | Mail relay host. Unset turns email off. TLS is always required (STARTTLS, or implicit TLS on port 465). |
| `LIMES_SMTP_PORT` | no | `587` | Relay port. |
| `LIMES_SMTP_USERNAME`, `LIMES_SMTP_PASSWORD` | no | none | Relay credentials. |
| `LIMES_SMTP_FROM` | with host | none | Sender address. |

## OIDC and MCP

Local accounts always work unless you turn the password form off. OpenID Connect is off unless `LIMES_OIDC_ISSUER`
is set; then `LIMES_OIDC_CLIENT_ID` and `LIMES_OIDC_REDIRECT_URL` are required too. `limes check-config` reports a
bad combination.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LIMES_LOCAL_LOGIN` | no | `true` | `false` hides and refuses the password form. Refused unless OIDC is configured, so you cannot lock everyone out. |
| `LIMES_OIDC_ISSUER` | turns OIDC on | none | `https` issuer URL of the provider (max 500 characters, no credentials). |
| `LIMES_OIDC_CLIENT_ID` | with the issuer | none | Client id, at most 255 characters. |
| `LIMES_OIDC_REDIRECT_URL` | with the issuer | none | Must end with `/login/oidc/callback` and be `https` (plain `http` only for `localhost` / `127.0.0.1`). Register the same URL at the provider. |
| `LIMES_OIDC_CLIENT_SECRET_FILE` | no | none | Path of a file holding the client secret. Without any secret the client is public and uses PKCE only. |
| `LIMES_OIDC_CLIENT_SECRET_ENV` | no | none | The *name* of another environment variable that holds the secret. Set this or the file, not both. |
| `LIMES_OIDC_ALLOWED_EMAIL_DOMAINS` | no | empty (any) | Comma separated domains whose verified emails may sign in. |
| `LIMES_OIDC_LINK_BY_EMAIL` | no | `false` | Link a sign-in to an existing local account with the same verified email (never to a global admin). |
| `LIMES_OIDC_AUTO_PROVISION` | no | `false` | Create an account on first sign-in. A new account has no password, no global role and no project membership: it sees nothing until a project admin adds it. |

The provider is reached only through the guarded HTTP client (https, public addresses, no redirects). Sign-in
through OIDC never creates, links or promotes a global admin.

## API tokens and the MCP server

API tokens belong to a user and are created at `/settings/tokens` (Account menu, "API tokens"). A token looks like
`lmk_<8-character id>_<43-character secret>`, is shown once, and only its hash is stored. Choose a scope (`read` or
`read_write`) and a lifetime of 30, 90 or 365 days; a user may hold at most 20 usable tokens. A token sent in a URL
query string is burned (made unusable) on sight; use the `Authorization: Bearer` header.

The MCP server exposes the projects a token's user belongs to, with the user's role. It has two transports, both off
until enabled:

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LIMES_MCP_ENABLED` | no | `false` | `true` mounts `/mcp` (streamable HTTP) in `limes serve` and allows `limes mcp`. |
| `LIMES_MCP_WRITES_ENABLED` | no | `false` | `true` lets tokens call the two write tools. Needs `LIMES_MCP_ENABLED=true`. |
| `LIMES_API_ENABLED` | no | `false` | `true` mounts the JSON API at `/api/v1` (see `docs/api.md`). |
| `LIMES_API_WRITES_ENABLED` | no | `false` | `true` lets `read_write` tokens start and stop scans through the API. Needs `LIMES_API_ENABLED=true`. |
| `LIMES_MCP_TOKEN` | for `limes mcp` | none | The token the stdio server runs as. Read from the environment, never from an argument. |

- **HTTP:** `POST /mcp` on the web server's address, `Authorization: Bearer <token>`. The `Host` must be in
  `LIMES_ALLOWED_HOSTS`, a browser `Origin` must be one of those hosts, websocket upgrades are refused, request bodies
  are limited to 64 KiB. No server-side session is kept.
- **stdio:** `limes mcp` with `LIMES_MCP_ENABLED=true`, `LIMES_MCP_TOKEN` and the usual database settings, for
  example as a client command `limes mcp` with those variables in its environment.
- **Tools:** the full list is in `docs/mcp.md` (read tools plus the write tools `start_scan` and `stop_scan`). A write needs all four: `LIMES_MCP_WRITES_ENABLED`, a
  `read_write` token, at least the `standard` role in the project, and a user who is not a global-role auditor.
- **Limits (per token):** 60 calls per minute, 10 write calls per minute, 4 calls in flight; in addition 300
  requests per minute per client address on `/mcp`. Over a limit the call is refused. Every call writes an audit
  event, and a call whose audit event cannot be written returns nothing. Output passes a fixed pipeline (window,
  normalise, redact, cap) and is marked `untrusted_text`, because it contains data collected from the internet.

## Retention
Retention has no settings: the periods (finding sightings 180 days, change events 400 days, command logs and MCP and
API call records 90 days, fact history 24 months, sent deliveries 30 days, report runs 400 days) are constants and the
sweep runs daily on any worker. See "Retention" in `docs/operations.md`. Workers also need `LIMES_SECRET_KEY_FILE` to
open the secret scan-identity headers of a project (a project with secret headers does not scan without it).

## Compose-only variables (`compose.yaml`, `.env`)

Compose passes into the containers only the variables written in `compose.yaml`: the web settings above, the API, MCP
and OIDC switches (`LIMES_API_ENABLED`, `LIMES_API_WRITES_ENABLED`, `LIMES_MCP_ENABLED`, `LIMES_MCP_WRITES_ENABLED`,
`LIMES_LOCAL_LOGIN`, `LIMES_OIDC_ISSUER`, `LIMES_OIDC_CLIENT_ID`, `LIMES_OIDC_REDIRECT_URL`) and, for the worker, scan
slots, continuous scans, `LIMES_VULN_INTEL`, `LIMES_NMAP_FALLBACK`, `LIMES_NUCLEI`, `LIMES_NUCLEI_RATE`, `LIMES_GROMA_PORTS` and `LIMES_PUBLIC_URL`. Anything else (SMTP,
OIDC secrets and domain lists, monitor intervals) needs an `environment:` entry or a secret in your own override file.

`LIMES_IMAGE`, `LIMES_HTTP_PORT`, `LIMES_DOMAIN` and `LIMES_TLS_BIND` (tls profile), `WEB_MEM`, `WORKER_MEM`,
`POSTGRES_MEM`, `WORK_TMPFS_SIZE`, plus the variables above. Secret files live in `./secrets/`:
`secret_key`, `postgres_password`, `database_url`.
