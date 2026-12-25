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
| `LIMES_GROMA_PORTS` | no | `1-65535` | What the `network` stage scans, in nmap syntax (`22,80,8000-8100`). Validated: digits, commas and ranges only. Every TCP port by default, which takes groma up to about 20 minutes per pair of addresses that drop probes; a shorter list is faster. See [Network scanning](#network-scanning-groma-nmap). |
| `LIMES_GROMA_CACHE_DIR` | no | unset | Absolute path of an existing directory holding groma's KEV/EPSS cache. When set, the worker passes it as `groma scan --intel-cache <dir>`; groma still runs with `--offline` and only reads it, so mount it read-only. Without it the offline scans carry no KEV/EPSS data. Fill it outside Limes, for example from a cron job running `groma scan --intel-cache <dir> <a public host>` with network access (groma keeps the files 24 hours but an offline run uses them at any age). Validated: absolute, existing directory, plain characters only; a bad value stops the worker at start. |
| `LIMES_VULN_INTEL` | no | `true` | The worker downloads the CISA KEV catalogue (`www.cisa.gov`) and the EPSS scores (`epss.empiricalsecurity.com`) once a day when findings carry CVEs. Both files are fetched whole, so no CVE of yours is sent. `false` turns it off, for example without internet access. |
| `LIMES_NMAP` | no | `true` | The `nmap_fallback` stage after `network`: nmap `-sV` (an unprivileged connect scan, so it needs no capabilities) with a fixed set of safe scripts (`ssl-cert`, `ssh-hostkey`, `ssh2-enum-algos`, `rdp-enum-encryption`, `smtp-commands`; no other script, nmap's `version` scripts included) on the TCP ports the same run found open and groma left without a product or version (never those it marks `not_probed`, ports 102, 1883, 8883 and 44818 or MQTT services), at most 100 packets a second and 256 ports per address. It adds what it learns to the port's fact; groma does not repeat those scripts. A step that fails is shown as failed, the run goes on and ends `partial`. `false` leaves the stage out. `LIMES_NMAP_FALLBACK` is the earlier name and is read when `LIMES_NMAP` is unset. |
| `LIMES_NUCLEI` | no | `true` | Runs nuclei's CVE, exposure and technology templates on the probed web services as the last stage of asm and full runs. `false` leaves the stage out. See below. |
| `LIMES_NUCLEI_RATE` | no | `50` | Requests per second of a nuclei run, 10 to 500. Each scan slot (`LIMES_SCAN_SLOTS`) can run one. A lower rate is gentler on the scanned services and takes proportionally longer. See below. |
| `LIMES_KEEP_FAILED_JOBS` | no | `false` | `1` keeps the scratch directory of a failed job for debugging. Every other job directory is deleted when the job ends, and directories older than 24 h are swept when the worker starts. |
| `LIMES_CONTINUOUS_SCANS` | no | `true` | `false` stops all automatic (scheduled) scans; manual scans still run. |
| `LIMES_SCAN_INTERVAL_DAYS` | no | `7` | Days between scheduled scans of a `standard` root (1 to 30). `1` scans daily. `crown_jewel` roots are always daily, `inactive` every 30 days. A change applies after the next scheduled scan of each root; setting its cadence again applies it at once. |
| `LIMES_SCREENSHOT_BROWSER` | no | unset | Absolute path of an Obscura binary that takes the screenshots when `LIMES_RENDERER_URL` is unset. Sandboxed with bubblewrap, see [Screenshots](#screenshots-worker-renderer-egress-proxy). |
| `LIMES_RENDERER_URL` | no | unset | `http://host:port` of the screenshot renderer. Unset: no screenshot is taken (unless `LIMES_SCREENSHOT_BROWSER` is set), whatever a project has switched on. See [Screenshots](#screenshots-worker-renderer-egress-proxy). |
| `HOSTNAME` | no | `local` | Only used to name the worker row. |

### Network scanning (groma, nmap)

The `network` stage (asm and full runs) runs
`groma scan --safe --offline -o <job_dir>/groma.json [--ports <spec>] <vetted public addresses>`, reads the JSON report
after groma exits and stores the open ports as `ports` facts (`tcp:443`, `udp:53`) that carry `address` and, when groma
identified them, `service`, `product` and `version`. The OS guess becomes a `tech` fact. A stage that fails, times out
or produces an unreadable report removes nothing; hosts that groma reports as incomplete or with a coverage gap (a
failed TLS or SSH inspection, CVE lookup or sweep) keep their facts and open findings too. A service name that groma
only guessed from the port number is not stored: the port counts as unidentified. Ports groma leaves alone on purpose
(printers, industrial control) carry `not_probed`, and nmap is never run on them. Findings on a port that is still open
but was not identified or probed this time stay open.

**Ports.** A scan proves nothing about a port it did not scan: facts and findings on ports outside
`LIMES_GROMA_PORTS` stay as they are, as do UDP ones (`--safe` sends no UDP probes). Unless every port is scanned, a
finding that names no port stays open, and an OS guess is only replaced, never just removed.

With the default `1-65535`, `--ports` is left out, so that groma allows 15 minutes per host for discovery (plus 5 for
analysis) instead of the 5 it allows with `--ports`; a custom list that is not the full range keeps that 5-minute limit,
and a host that runs out of time is reported incomplete. One groma run takes 2 addresses when more than 8192 ports are
selected, else 8. The 2-hour stage timeout applies to each run, not to the whole stage, so the stage lasts about
(addresses / 2) runs of up to 20 minutes each, and an address where nothing answers is scanned a second time.

**Web services.** The `probe` stage asks every vetted hostname on 80 and 443, and on its other open TCP ports (up to
100 per host) unless groma identified a service there that cannot be HTTP or marks the port `not_probed`. The
identity headers configured for a host are sent to those ports too.

Findings: groma's CVE matches and other findings reach the finding sink. A CVE reported by groma, vigil and nuclei for
the same asset and port is one finding, `cve:CVE-YYYY-NNNN` at `<hostname>:<port>`, closed only when no tool reports it
any more. groma's KEV flag, CVSS and EPSS are merged into `cve_intel`; KEV is only ever set, never cleared, because a
scan without the catalogue cannot say a CVE is not exploited. groma's KEV/EPSS data comes from its on-disk cache; the
worker runs it with `--offline` and `HOME` set to the empty job directory, so unless a cache is provided the report
carries no KEV or EPSS values.

vigil's findings are matched by the fingerprint vigil gives them. Findings stored by vigil before 0.1.0 have none: the
first scan that sees one again gives the stored finding its new identity, so its history, notes, requests and waivers go
on. A waiver of a whole old definition then covers that finding only; waive the new definition again if you want it to
cover more. A vigil finding is closed only when vigil reports the target as `complete`; what was cut short, and what
only a check that Limes switches off (`--safe`, browser checks) could see, stays open.

Run `groma`'s SYN scanner only with `CAP_NET_RAW`; the container drops all capabilities, so groma uses its TCP-connect
scanner (slower on filtered hosts, same results).

### Known CVEs, exposed files and technologies (nuclei)

The `nuclei` stage (the last one of asm and full runs) gives nuclei the root URL of every probed web service, one per
scheme, host and port, for hosts that pass the scope gate; crawled URLs are not used. It runs the signed HTTP templates
of `nuclei-templates/http/cves`, `http/exposures` (configuration files, repository folders, backups and keys a
service serves by mistake) and `http/technologies` (CMS and framework fingerprints by path and favicon hash) at
`LIMES_NUCLEI_RATE` requests per second, without redirects, out-of-band callbacks, updates or
connections to private addresses. Templates that flood or fuzz, try default passwords, or change or run something on the
target are excluded by tag, request content and id: the image build leaves them out (`scripts/intrusive-templates.awk`,
`scripts/denied-templates.txt`), and nuclei is given the same tags and ids. The list may not be complete. The image build
also leaves out every template that is not proven to contact only the probed
service (`scripts/unsafe-templates.awk`).

- **Level.** Chosen when a scan is started and, per root, for its scheduled scans. `light` runs exposures and
  technologies; `standard` (the default) adds CVEs; `maximum` runs every vetted web part of the bundle (also CNVD,
  exposed panels, IoT, misconfigurations, takeovers and other vulnerabilities) and the `dns` and `ssl` templates;
  `custom` narrows `maximum` by protocol, severity and tag. A level only ever closes findings of templates it ran itself, so a standard scan leaves what a maximum scan
  found open. A maximum or custom batch has a limit of six hours, or the hours set on the run or schedule (1 to 24).

- **DNS and TLS.** `dns` templates get each vetted host name, `ssl` templates `host:port` of up to 16 ports per host on
  which TLS was seen (by the web probe or the network scan), in batches of five like web services. A finding is at
  `dns://host/` or `ssl://host:port/`. It closes only when a run asked that protocol on that name or port again and the
  template had no failed request there; for DNS a name that does not exist counts as a failed request. Raw network and
  javascript templates are not shipped. A host outside the owned roots gets neither.
- **Duration.** About 6,000 requests per service. At 50 per second that is two minutes: 30 services an hour, 100 services
  in 3.3 hours. At 10 it is ten minutes per service, at 200 half a minute if the services answer that fast. The run stays
  `running` and keeps its scan slot until the stage ends, but every other stage has finished by then.
- **Batches.** Services are tested in batches of five, each with a time limit of two hours. Before each batch the scope gate
  runs again: a host that is no longer owned or no longer has only public addresses is left out. A batch that fails or
  times out stores and closes nothing and shows in the command log; the others count. The stage fails only when no batch
  finished.
- **Findings.** A CVE is the shared finding `cve:CVE-YYYY-NNNN` at `<hostname>:<port>`; anything from `http/exposures`
  is `nuclei:<template id>` at its URL. The CVE id comes from the template's classification or id, never from its
  references.
- **Technologies.** A match from `http/technologies` is not a finding: the technology (the template's own `product`
  metadata when it has one, the template id otherwise) is added to the service's `technologies`, merged and deduped
  case-insensitively with what httpx already found there.
- **Closing.** A finding is closed only when its service was in a finished batch, nuclei did not give up on any service
  of the host, the web probe of the same run did not get a 401, 403 or 429 from the service, and the template that found it is still in the bundle and ran there without a failed request.
  A finding whose template was removed by an update stays open until you decide about it, and so does one on a service
  that always asks for a login at its root. nuclei does not report the status of answers that match nothing, so a
  firewall that starts to block during the stage, or blocks only some paths, can still close a finding.
- The stage claims no coverage of the vulnerabilities category in the score: it only looks for known CVEs, exposed files
  and technologies.
- **Secrets.** What an exposure template reads can be the secret itself. Limes stores which template matched and where,
  never what it extracted.

### Monitoring (worker)

Certificate-transparency and DNS watches run on a schedule for every root domain whose monitoring is switched on.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LIMES_MONITOR_CT_INTERVAL_SECONDS` | no | `21600` (6 h) | How often each root's CT feed is polled, 300 to 2592000 (30 days). |
| `LIMES_MONITOR_DNS_INTERVAL_SECONDS` | no | `86400` (24 h) | How often each root's DNS records are compared, same range. |
| `LIMES_MONITOR_JOBS_PER_PROJECT` | no | `2` | Monitor jobs one project may have queued or running, 1 to 20. |
| `LIMES_CERTSPOTTER_KEY_FILE` | no | none | Absolute path of a file with an optional Cert Spotter API key. |
| `LIMES_CERTSPOTTER_REQUESTS_PER_HOUR` | no | `7` | Cert Spotter request budget per hour across all workers, 1 to 10000. |

## Screenshots (worker, renderer, egress proxy)

Two extra containers, off unless you start them. With Compose, put `LIMES_RENDERER_URL=http://renderer:3000` in the
environment file, then run `docker compose --profile screenshots up -d --build`. Each project also has its own switch
(Project settings). `LIMES_CONTINUOUS_SCANS=false` stops screenshots too.

| Process | Variable | Default | Meaning |
|---|---|---|---|
| `limes renderer` (image target `renderer`) | `LIMES_RENDERER_BIND` | `0.0.0.0:3000` | Where it listens. Never publish this port. |
| | `LIMES_RENDERER_PROXY` | `egress:3128` | The egress proxy, `host:port`. |
| | `LIMES_BROWSER` | `/opt/obscura/obscura` | The browser (Obscura). |
| `limes egress-proxy` | `LIMES_PROXY_BIND` | `0.0.0.0:3128` | Where it listens. Never publish this port. |

Neither process reads the database address or a secret; do not give them any. `RENDERER_MEM` (1g) and
`RENDERER_CPUS` (1.5) bound the renderer in Compose. If you deploy without Compose, keep the separation: the renderer's
network must have no other way out than the proxy (see `docs/security-model.md`).

### Without the renderer container (native install)

With `LIMES_RENDERER_URL` unset, set `LIMES_SCREENSHOT_BROWSER` on the worker to the absolute path of the
[Obscura](https://github.com/h4ckf0r0day/obscura) binary (the version pinned in `Dockerfile`; check its SHA-256). The
worker then runs it for each picture inside a bubblewrap sandbox: new namespaces, so no network of its own, a read-only
view of the system libraries, certificates and fonts, an empty temporary directory, a cleared environment and a 30
second limit. Its only way out is a filter that applies the egress proxy's address rules. It needs `/usr/bin/bwrap`
0.8 or later and unprivileged user namespaces; without them no picture is taken, there is no unsandboxed fallback. On
Ubuntu 24.04 and later AppArmor restricts user namespaces: allow them for `bwrap` with an AppArmor profile
(`docs/security-model.md`).

## Locations of addresses (web)

`LIMES_GEOIP_DIR` names a directory with any of `country.mmdb`, `asn.mmdb` and `cloud-ranges.tsv`; `web` and `worker`
both read it. All lookups are local. `scripts/fetch-geoip.sh` writes the three files; run it monthly, then restart
`web` and `worker`. With `compose.yaml`, run it in the project directory (it writes `./geoip`, mounted at `/geoip`), or
point `LIMES_GEOIP_PATH` elsewhere. `limes doctor` says which files are missing.
The script exits with an error when a download fails; what it could not fetch keeps its earlier content, so restart
anyway to load the rest.

- `country.mmdb`, `asn.mmdb`: DB-IP Lite, CC BY 4.0 (pages name DB-IP). MaxMind GeoLite2 files of the same kind work
  too, under their own licence.
- `cloud-ranges.tsv` (`CIDR<tab>provider`, needs `jq` to fetch): the ranges AWS, Google Cloud, Azure, Oracle Cloud,
  Cloudflare, DigitalOcean, Linode, Vultr and Fastly publish about themselves, downloaded by you from their owners.
  Limes does not redistribute them.

Each scan tags hosts and addresses from their addresses: `public-ip`, `private-ip`, `cgnat-ip` or `reserved-ip`
(these need no files); `country-de`; `as13335` (the network that announces the address, which is not necessarily the
hosting company); and `provider-aws` only when a published range holds the address. Anything else stays unknown, and
non-public addresses are never looked up. These tags are marked automatic, follow each scan, and can be filtered on in
Assets and IPs; the CSV files list them apart from the tags people added. Assets scanned before the upgrade get them at
their next scan. Map outlines: Natural Earth (public domain).

## Alerts and email (worker)

The worker also delivers alerts (webhook, Slack, Microsoft Teams, Jira, email) when it can read the instance secret key.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LIMES_PUBLIC_URL` | no | none | Site address used for links in alert messages and report emails. Must be `https://`, except `http://` for localhost. Without a valid value messages carry no links. |
| `LIMES_SMTP_HOST` | no | none | Mail relay host. Unset turns email off. TLS is always required (STARTTLS, or implicit TLS on port 465). |
| `LIMES_SMTP_PORT` | no | `587` | Relay port. |
| `LIMES_SMTP_USERNAME` | no | none | Relay account. Unset: no sign-in at the relay. |
| `LIMES_SMTP_PASSWORD_FILE` | with username | none | Path of a file with the relay password. In `.env` for Compose: the path on the host. |
| `LIMES_SMTP_PASSWORD` | no | none | The password itself, instead of the file. Not passed through by `compose.yaml`. |
| `LIMES_SMTP_FROM` | with host | none | Sender address, `limes@example.com` or `Limes <limes@example.com>`. |

A mistake in the mail settings turns off email only; the worker logs the reason and the other channels keep working.
`limes check-config --worker` reports it too.

### Setting up email

1. Store the password, if the relay needs one, the same way as the other secrets:
   `cat > secrets/smtp_password`, type it, Enter, Ctrl-D, then `chmod 644 secrets/smtp_password`.
2. Add to `.env` (leave out the username and the file for a relay without sign-in):
   ```
   LIMES_PUBLIC_URL=https://limes.example.com
   LIMES_SMTP_HOST=smtp.example.com
   LIMES_SMTP_USERNAME=limes@example.com
   LIMES_SMTP_PASSWORD_FILE=./secrets/smtp_password
   LIMES_SMTP_FROM=limes@example.com
   ```
3. Run `docker compose up -d`, add an integration of kind `email` in the project, press **Send test** and reload the
   page: "Last delivery" shows `sent` or an error code from the table below. Then add an alert rule that uses it.

After changing only the password, run `docker compose up -d --force-recreate worker`: the worker reads the file when it
starts, and Compose does not notice a changed secret file.

**Microsoft 365.** Limes signs in with a user name and password (basic authentication); it does not support OAuth.

| Option | Settings | Notes |
|---|---|---|
| Client submission | `smtp.office365.com`, port 587, a licensed mailbox | Microsoft is phasing out basic authentication here: check its [current timeline](https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835). SMTP AUTH must be enabled for the mailbox, and security defaults block it. `LIMES_SMTP_FROM` must be the mailbox or one it may send as. |
| High Volume Email | `smtp.hve.mx.microsoft`, port 587, an HVE account | Recipients inside the tenant only. Needs a billing policy; security defaults block the password sign-in. |
| SMTP relay | your MX host (`contoso-com.mail.protection.outlook.com`), port 25, no username | Needs an inbound connector for your static public IP address. Many networks block outgoing port 25. |

### Setting up Microsoft Teams

Office 365 connector webhooks (`*.webhook.office.com`) are retired and refused; use a workflow.

1. In Teams open **Workflows** (for example from the menu of the channel) and choose the template
   **Send webhook alerts to a channel**. Anyone must be allowed to trigger it: Limes cannot sign in to Microsoft, so the
   templates limited to people in the organisation do not work.
2. Pick the team and channel, save, and copy the webhook URL in full. It ends in `sig=...`; whoever has it can post.
3. In the project add an integration of kind `teams`, paste the URL into **Secret**, and press **Send test**.

The host must be one Microsoft documents for these URLs: `*.api.powerplatform.com`, its government and China
equivalents, or `*.logic.azure.com` (Power Automate stopped serving most of those addresses on 30 November 2025; copy
the new one from the workflow). `sent` means that the workflow accepted the message. If nothing appears in the channel, look at
the run history of the workflow in Power Automate. A workflow belongs to the person who made it: add a co-owner.

### Delivery error codes

| Code | Meaning |
|---|---|
| `email_not_configured` | No mail relay, or the worker refused the mail settings (see its log). |
| `smtp_auth_failed` | The relay refused the sign-in: wrong password, or password sign-in is switched off. |
| `smtp_rejected` | The relay refused the message, often because of the sender address. |
| `smtp_failed` | No connection, no TLS, or a certificate the worker does not trust. Tried again. |
| `http_4xx` | The address was refused: a deleted workflow or webhook, or one that needs a sign-in. |
| `http_429`, `http_5xx`, `request_failed`, `dns_failure` | Temporary. Tried again. |

## OIDC and MCP

Local accounts always work unless you turn the password form off. OpenID Connect is set up either on the **Single
sign-on** page (global administrators, see below) or with the variables here. It is off unless a provider is saved and
enabled there, or `LIMES_OIDC_ISSUER` is set; then `LIMES_OIDC_CLIENT_ID` and `LIMES_OIDC_REDIRECT_URL` are required too. `limes check-config` reports a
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
| `LIMES_OIDC_EXTRA_SCOPES` | no | empty | Scopes to ask for on top of `openid`, separated by spaces, for example `email groups`. Many providers send the email or groups claim only when asked. |
| `LIMES_OIDC_GROUPS_CLAIM` | turns the groups mapping on | none (off) | Name of the top-level ID-token claim that lists the user's groups, for example `groups`. Needs at least one of the next two. |
| `LIMES_OIDC_ADMIN_GROUPS` | no | empty | Groups whose members are global admins, separated by `;`. |
| `LIMES_OIDC_PROJECT_GROUPS` | no | empty | `group=project:role` entries separated by `;`, with the project's short name and `read_only`, `standard` or `admin`. With several matching groups the highest role counts. |

**Single sign-on page.** `/admin/sso` holds one provider. While one is saved there it replaces **all** `LIMES_OIDC_*`
variables, enabled or not; **Remove** deletes it and the variables apply again. Nothing is copied from the variables, so
enter every setting you rely on, including the client secret. A change applies at the next sign-in, without a restart.

- Saving fetches the issuer's `.well-known/openid-configuration` and key set and is refused if that fails. **Check
  discovery** shows the endpoints found without saving.
- The client secret is stored encrypted with the key of `LIMES_SECRET_KEY_FILE` and is never shown again. Leaving the
  field empty keeps it, but only while the issuer URL and client ID stay the same. If the key changes, or the saved
  settings cannot be used for another reason, single sign-on is off (and an error is logged) until they are saved again.
- **Email claim** defaults to `email`. Another claim counts as a verified address only when it equals a verified
  `email`, or when you tick the box that trusts it. Do that only if users cannot edit the claim at the provider.
- **Name claim** defaults to `name`; it is shown on the Users page and used for nothing else.
- With `LIMES_LOCAL_LOGIN=false` (which still needs the variables to be set) the page refuses to disable single
  sign-on. If a saved provider does not work and locks everyone out, set `LIMES_LOCAL_LOGIN=true` and restart.

The provider is reached only through the guarded HTTP client (https, public addresses, no redirects). Sign-in
through OIDC never links to a global admin, and promotes one only through the groups mapping.

**Groups mapping.** Rights are updated at each sign-in through the provider, from the exact group names in the ID token.
No claim counts as no groups.

- What a person decides in Limes wins, in both directions. A global role set on the Users page, or a project role changed
  on the Members page, is no longer changed by the mapping. A demoted admin is not promoted again and a removed member is
  not added again at the next sign-in; an admin can do either by hand.
- Otherwise the mapping takes back what it gave when the group is gone. The last global admin and the last admin of a
  project keep their role.
- Signing in with a password takes back everything the mapping gave (again except from a last admin), because the
  provider then has not confirmed the groups. The next sign-in through the provider gives it again. This also happens
  when the mapping or OpenID Connect has been turned off; without a password sign-in the rights then stay.
- Someone removed from a group who does not sign in again keeps the rights, for as long as their API tokens last. Disable
  the user under Users to end access at once.
- Entra ID leaves the groups out of the token for members of many groups (`_claim_names`). Such a sign-in gives no rights
  from groups; it is logged as a warning and audited as `sso_groups_omitted`. Let the provider send only the groups
  assigned to the application.
- Whoever can edit these groups at the provider can become a global admin, so protect them accordingly.

**Before you set `LIMES_LOCAL_LOGIN=false`**, sign in through the provider with a global admin account. The protection of
the last global admin counts an account with a password as one that can sign in, also while the password form is off, so
it cannot keep you from being locked out. To get back in, set `LIMES_LOCAL_LOGIN=true`, restart, and if needed run
`limes admin create-user --username <name> --global-admin` or `limes admin reset-password --username <name>` on the server.

**Locked out after an issuer change.** A saved provider is only checked through discovery, so a wrong or unusable new
issuer can be saved and then fail every sign-in. With password sign-in off, recover on the server:

1. Set `LIMES_LOCAL_LOGIN=true` and restart. Keep the `LIMES_OIDC_*` variables as they are.
2. Get a global admin password: `limes admin reset-password --username <name>` for an existing global admin, or
   `limes admin create-user --username <name> --global-admin` for a new one.
3. Sign in with that password, open `/admin/sso`, and either correct the issuer URL (enter the client secret again) or
   choose **Remove** to go back to the environment settings.
4. Sign in through the provider with a global admin account, then set `LIMES_LOCAL_LOGIN=false` and restart.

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

## Remote workers

Remote workers scan internal zones (`docs/user-guide.md`, "Internal zones"). On the server:

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LIMES_REMOTE_WORKERS` | no | `false` | `true` mounts `/worker/v1` in `limes serve`, where enrolled workers connect. Needs TLS in front of the server and `LIMES_COOKIE_SECURE=true`; the server does not start otherwise. The reverse proxy must accept request bodies of 32 MiB there. |
| `LIMES_TRUSTED_PROXIES` | behind a proxy | none | Set it to the proxy's address, or all workers and strangers count as one client in the limit of requests per address. |
| `LIMES_GROMA_PORTS` | no | `1-65535` | Set on `limes serve` as well, it is also what remote workers scan. |

On the machine that runs `limes remote-worker`, which needs no other setting and no database:

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LIMES_REMOTE_STATE_FILE` | yes | none | Absolute path of the file that `enroll` creates with the server's address and the worker's credential (mode 0600). |
| `LIMES_REMOTE_NETWORKS` | for `run` | none | The networks this machine may scan, separated by commas. An order that names any other address is refused. |
| `LIMES_TOOLS_DIR` | for `run` | none | Absolute path of the directory that holds `groma`. |
| `LIMES_WORK_DIR` | no | `limes-remote-work` in the temporary directory | Absolute path for reports while a scan runs. |
| `LIMES_GROMA_CACHE_DIR` | no | unset | As for the local worker. |

## Compose-only variables (`compose.yaml`, `.env`)

Compose passes into the containers only the variables written in `compose.yaml`: the web settings above, the API, MCP
and OIDC switches (`LIMES_REMOTE_WORKERS`, `LIMES_API_ENABLED`, `LIMES_API_WRITES_ENABLED`, `LIMES_MCP_ENABLED`, `LIMES_MCP_WRITES_ENABLED`,
`LIMES_LOCAL_LOGIN`, `LIMES_OIDC_ISSUER`, `LIMES_OIDC_CLIENT_ID`, `LIMES_OIDC_REDIRECT_URL`) and, for the worker, scan
slots, continuous scans, `LIMES_VULN_INTEL`, `LIMES_NMAP`, `LIMES_NUCLEI`, `LIMES_NUCLEI_RATE`, `LIMES_GROMA_PORTS`, `LIMES_PUBLIC_URL` and the mail relay (`LIMES_SMTP_*`, the password as a file). Anything else (OIDC secrets and domain lists, monitor intervals) needs an `environment:` entry or a secret in your own override file.

`LIMES_IMAGE`, `LIMES_HTTP_PORT`, `LIMES_DOMAIN` and `LIMES_TLS_BIND` (tls profile), `WEB_MEM`, `WORKER_MEM`,
`POSTGRES_MEM`, `WORK_TMPFS_SIZE`, `LIMES_RENDERER_URL`, `LIMES_RENDERER_IMAGE`, `RENDERER_MEM`, `RENDERER_CPUS`, plus the variables above. Secret files live in `./secrets/`:
`secret_key`, `postgres_password`, `database_url`, and `smtp_password` only if you set `LIMES_SMTP_PASSWORD_FILE`.
