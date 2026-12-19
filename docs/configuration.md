# Configuration

All settings are environment variables. Secrets can be given as files so they stay out of the process environment.
`limes check-config` validates the web settings and exits non-zero on any problem (secrets are never printed).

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
| `LIMES_TOOLS_DIR` | yes | `/opt/limes/tools` in the image | Absolute directory holding `subfinder`, `dnsx`, `groma`, `httpx`, `katana`, `gau`, `vigil` and, only when `LIMES_NMAP_FALLBACK=true`, `nmap`. Tools run by absolute path, never via `PATH` lookup of user input. |
| `LIMES_WORK_DIR` | no | `/work` in the image, else `<tmp>/limes-work` | Absolute directory for per-job output. |
| `LIMES_SCAN_SLOTS` | no | `2` | Jobs run at once, 1 to 256. |
| `LIMES_GROMA_PORTS` | no | `1-1024` plus common service ports | What the `network` stage scans, in nmap syntax (`22,80,8000-8100`). Validated: digits, commas and ranges only. Every TCP port (`1-65535`) is possible but a full sweep takes groma up to 15 minutes per host. |
| `LIMES_NMAP_FALLBACK` | no | `false` | `true` adds an `nmap_fallback` stage after `network`: nmap `-sV` (no scripts) runs only on open TCP ports that groma left without a service name and product, and fills in what it learns. Off by default; the image ships nmap either way. |
| `LIMES_CONTINUOUS_SCANS` | no | `true` | `false` stops all automatic (scheduled) scans; manual scans still run. |
| `HOSTNAME` | no | `local` | Only used to name the worker row. |

### Network scanning (groma, nmap)

The `network` stage (asm and full runs) replaces the former naabu `ports` stage. It runs
`groma scan --safe --offline -o <job_dir>/groma.json --ports <spec> <vetted public addresses>`, reads the JSON report
after groma exits and stores the open ports as `ports` facts (`tcp:443`, `udp:53`) that carry `address` and, when groma
identified them, `service`, `product` and `version`. The OS guess becomes a `tech` fact. A stage that fails, times out
or produces an unreadable report removes nothing; hosts for which groma reports coverage gaps keep their facts too.

Findings: groma's CVE matches and other findings reach the finding sink. A CVE reported by groma and by vigil/nuclei for
the same asset and port is one finding, `cve:CVE-YYYY-NNNN` at `<hostname>:<port>`, closed only when no tool reports it
any more. groma's KEV flag, CVSS and EPSS are merged into `cve_intel`; KEV is only ever set, never cleared, because a
scan without the catalogue cannot say a CVE is not exploited. groma's KEV/EPSS data comes from its on-disk cache; the
worker runs it with `--offline` and `HOME` set to the empty job directory, so unless a cache is provided the report
carries no KEV or EPSS values.

Run `groma`'s SYN scanner only with `CAP_NET_RAW`; the container drops all capabilities, so groma uses its TCP-connect
scanner (slower on filtered hosts, same results).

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

`limes-auth` contains an OIDC client and `limes-mcp` an MCP server spike, but neither is wired into `limes serve`
or read from the environment yet, so no OIDC or MCP variables exist. Login is local accounts only.

## Compose-only variables (`compose.yaml`, `.env`)

`LIMES_IMAGE`, `LIMES_HTTP_PORT`, `LIMES_DOMAIN` and `LIMES_TLS_BIND` (tls profile), `WEB_MEM`, `WORKER_MEM`,
`POSTGRES_MEM`, `WORK_TMPFS_SIZE`, plus the variables above. Secret files live in `./secrets/`:
`secret_key`, `postgres_password`, `database_url`.
