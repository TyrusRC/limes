# Changelog

Notable changes for people who run or use Limes. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). How a release is cut: `docs/releases.md`.

## [0.1.0] - unreleased

First release: attack-surface management for the root domains you own.

### Fixed
- The SLA policy page no longer fails with an error once a project has a fixed finding.
- A mistyped address answers "not found" instead of an authentication error when the API or MCP is on.
- The address field of a manual finding looks like the other fields, and the Users page fits a laptop window.

### Added
- Automatic address tags on hosts and IPs: public, private, CGNAT or reserved, country, network number, and the cloud
  or CDN provider when its published ranges hold the address. Filter Assets and IPs by them; both CSV exports list
  them. `scripts/fetch-geoip.sh` now also fetches the provider ranges.
- Detected technologies carry a small logo, or an icon for their kind, on the overview, the asset page and the
  inventory views.
- Lookalike-domain watch (off by default, per project): names resembling the root domains are looked up in DNS only
  (NS, A, MX), never contacted, scanned or added as assets. New ones raise an alert event.
- Leaked credentials (off by default, per project): Have I Been Pwned's domain search with your own API key, for
  project admins only, audited, with retention. No passwords are received or stored.
- Vendors: a passive outside view of third parties (public DNS, certificate transparency, one visit to the home
  page), with score and coverage, history, `vendor_change` alert events, security questionnaires and CSV export.
  Off by default per project. Vendor domains are excluded from every scan.
- A new look, in light and dark: the rating as a wall raised up to the score, severity marks that read without colour, and
  motion that is off when the system asks for less of it. The overview puts what is exploited first and marks it, an
  empty project shows only its first step, and one Settings link leads to all project settings.

- Web check: a `Server` or `X-Powered-By` header that names a software version is reported for information.
- nmap now runs by default next to groma (`LIMES_NMAP=false` turns it off): service detection and a few safe NSE
  scripts, only on open ports groma left without a product or version. It adds to the port facts and never probes
  ports groma marked as not to be touched, or MQTT and industrial-control ports. No other script runs, nmap's `version`
  scripts included. A failing nmap step does not stop the run.
- WAF audit (off by default, per project): two normal requests and one harmless attack-looking query string per web
  service show whether it is blocked, and owned addresses are checked for answering directly for a host behind a WAF
  or CDN. A WAF in detect-only mode cannot be proven from outside.

#### Maximum scans
- Maximum and custom scans also run the signed templates of `TyrusRC/custom-nuclei-templates` and a reviewed list of
  network-service checks (unauthenticated Redis, MongoDB, memcached, ZooKeeper, Docker, JDWP and others) on the open
  ports they are for. Custom can pick TCP. The build needs `CUSTOM_TEMPLATES_VERSION` and `CUSTOM_TEMPLATES_SHA256`.
- A per-project out-of-band (interactsh) server, off by default, enables the checks that wait for a callback in maximum
  and custom scans. Only a reviewed list of callback-only templates waits for it, in a pass of its own that sends no
  secret identity header; all other
  interactsh templates, including some that named public interactsh hosts and ran before, are no longer shipped.
- More tables sort by their column headings (workers, exclusions, portfolios, subsidiaries, remediation).

#### Default-login checks
- Maximum scans try default passwords on a few common admin panels, once per service until a person resolves the
  finding. The run page lists the checks skipped by this limit.

#### Screenshots
- Optional screenshots of web services, off by default and switched on per project, shown on the asset page and the
  services inventory. A separate renderer container with no secrets or database access runs the browser; its only way
  out is an egress proxy that refuses every non-public address. Compose profile `screenshots`.
- A native install without the renderer container can name a local Obscura binary (`LIMES_SCREENSHOT_BROWSER`); it
  runs in a bubblewrap sandbox with the same address filtering, and takes no picture where the sandbox is unavailable.

#### Azure DevOps work items
- Azure DevOps (Services or Server) integrations open one work item for each new finding that an alert rule matches,
  and the finding links to it. Off until a project admin adds one.

#### Network targets
- Owned public addresses and networks (up to a /24, or /120 for IPv6) can be scanned: a port scan, then web probes and
  checks on what is open. Scheduled scans of them are off until turned on.
  A project admin confirms each address or network before it is scanned, those added before the upgrade included.

#### Native install
- Releases also carry static (musl) `limes` binaries for x86_64 and aarch64 Linux, with `SHA256SUMS` and build
  provenance, and an install test on clean Debian and Ubuntu containers.
- `scripts/install.sh` installs that binary on Debian or Ubuntu (amd64) without Docker or compiling, with the
  distribution's PostgreSQL and hardened systemd units; `scripts/uninstall.sh` removes it and keeps the data
  (`docs/native-install.md`).

#### Native install check
- `limes doctor` checks a native install: configuration, secret file permissions, database and migrations, scan tool
  versions, work directory and, as optional, bubblewrap. It prints a fix for each problem and fails only on required
  ones.
- The web pages' CSS, scripts, icons and font are part of the binary, so it runs without the source tree.
- PostgreSQL 15 or later is accepted.

#### Internal zones and remote workers
- Private networks can be port-scanned by a remote worker inside them (`limes remote-worker`), which connects out over
  HTTPS and has no database access. Off by default (`LIMES_REMOTE_WORKERS`). A global administrator creates the zone,
  enrols the worker with a one-time token and approves it; a project admin approves each network for a limited time.
  Threat model: `docs/security-model.md`.
- The worker runs a stage as work order, execution and intake of raw reports, and refuses results from an attempt that
  no longer owns its job.

#### Workers and scan tools
- A Workers page shows each worker's version, queues, slots, last report, stale or offline state, running jobs and the
  jobs that failed on it in the last 7 days. An auditor sees a job's project and error only for projects they belong to.
- A Scan tools page lists the pinned scanners and template bundle of the build with versions, checksums, stages and
  scan levels. Both pages are read-only, for global administrators and auditors.

#### Failed tracker issues
- A finding's page says when a GitHub or GitLab issue could not be created for it, with the error code.

#### Dotenv exposure
- The official Laravel, CodeIgniter and generic dotenv exposure templates now run. The template filter used to drop
  them; they are allowed by name and content.

#### Audit detail
- Audit events record the client address and `User-Agent` of web, API and MCP requests, and changes to roles,
  members, single sign-on settings, integrations, exclusions and waivers record what changed.
- Each audit entry has its own page, and the CSV export has `client_ip`, `user_agent` and `detail` columns. A project's log shows addresses and agents
  only for current members of the project.

#### Manual findings
- A member with write access can record a finding on an asset (name, severity, description, remediation, location URL,
  CVE and CWE ids, references, request and response text). It is marked manual with its author, appears in lists,
  filters, export, SLA and remediation, and does not count towards the score.
- No scan closes a manual finding; a person resolves it with a note and can reopen it. Reopening keeps the date it was
  first seen.
- Reports, the score history and the briefing give the number of open manual findings next to the scored counts.
- The **Manual** mark also shows on issue views (findings by issue, Fix first, the report's top issues), in the list
  of findings to add to a remediation request, and in the title of alerts and change entries.

#### Subsidiaries and portfolios
- A project admin can define subsidiaries and assign them to root domains and networks; everything under a target
  belongs to its unit. Targets, assets and findings can be filtered by subsidiary, and a Subsidiaries page sums each
  one up.
- A global admin can group projects into portfolios. A portfolio page shows each project's score, open findings by
  severity and last scan, limited to the projects the reader can see.

#### Targets
- The services count of a target opens the services list limited to it, and "All changes here" opens the changes list
  limited to it.
- A Targets page lists each root domain and network with its assets, services, open findings by severity, last and
  next scan and latest run. A page per target shows its runs, what needs attention, what to fix first and recent
  changes. The asset and finding lists can be limited to one target.

#### SIEM export
- A global admin can send audit events and finding lifecycle events to Microsoft Sentinel (Logs Ingestion API) or an
  HTTPS collector in Splunk HEC format. Off by default. Events the collector refuses, or over the queue limit, are
  counted on the settings page.
- The audit log can be pulled as NDJSON from a cursor: `/admin/audit.ndjson` or `limes admin export-audit`.

#### Web hygiene checks
- Findings for a short or invalid Strict-Transport-Security lifetime, a Content-Security-Policy that does not limit
  scripts, `Referrer-Policy: unsafe-url`, cookies from HTTPS without `Secure`, and session cookies without `HttpOnly`.
  They use only what the web probe already receives; cookie values are not stored.

#### Issue trackers
- GitHub and GitLab integrations open one issue for each new finding that an alert rule matches, and the finding links
  to it.
- Integrations can be edited. The secret is only asked for again when the destination changes.

#### Remediation rules
- Project admins can add rules that group findings into remediation requests as they open or reopen, by definition id
  pattern, minimum severity, category or asset tag. Rules never resolve or verify anything.
- Remediation requests have a priority, and findings can be added to or removed from a request by hand.

#### Project settings
- A project admin can rename a project (its address stays), archive it and delete it. An archived project is not listed
  and starts no scan, monitoring check or scheduled report; its data is kept and it can be restored.
- Deleting needs the project name typed, removes all the project's data and is recorded in the instance audit log.
- A report can be limited to one target, a lowest severity and a first-seen period, and can be deleted. A deleted weekly
  or monthly report is not generated again.

#### Run history
- The scan list filters by type, status and date (UTC), and running scans show how many steps have finished.
- A failed step can be retried: a new scan of the same target and level starts at that step, after the same checks as
  any new scan. Global administrators can retry failed jobs on the System page. Both are audited.

#### Scan levels
- The `dns` templates also run for names without an address (dangling CNAMEs, mail-only domains), a TLS weakness that
  was fixed closes its finding, and the `ssl` run can no longer fall back to the `openssl` binary.
- Maximum, and Custom unless narrowed, also run the vetted nuclei `dns` templates on each host name and `ssl` templates
  on the ports where TLS was seen. Custom can pick web, DNS and TLS separately (also through MCP). Raw network and
  javascript templates are not run.
- Light, standard, maximum and custom levels for a scan and for each root's scheduled scans; a level only closes what it
  looked for itself.
- Destructive nuclei templates (those that change or run something on the target, or try default logins) are excluded by
  id and tag, and by what their requests say, so the standard scan has fewer CVE templates than before. The list may not
  be complete.

#### Inventory and targets
- The overview shows assets and open findings week by week, the latest changes, and scan targets that need a look:
  failed last scan, no scheduled scan, or not scanned in 30 days.
- Tables sort by their column headings; a sorted list keeps its filters and its order across pages.
- A button collapses the sidebar to its icons on wide screens; the browser remembers the choice.
- Projects with `read_only`, `standard` and `admin` roles; root domains, hostnames, IP addresses and networks; per-asset
  facts with history, notes and tags.
- A review queue for discovered candidates, bulk add, a Changes page, and names taken from served certificates.
- Optional automatic approval of names under your own root domains (off by default).
- Exclusion rules per project: hostnames, subdomains and address ranges that are never tested.
- Web-only testing of hosts outside your roots, after a statement that you are authorised. Shared hosting platform
  domains are refused as root domains.

#### Scanning and monitoring
- Scans that discover hosts, resolve DNS, find open ports and services, probe web services, crawl, test for web
  vulnerabilities and run signed templates for known CVEs, for configuration files, repositories and keys served by
  mistake, and for CMS/framework fingerprints merged into the technology inventory; an optional nmap fallback for unidentified services.
- Scheduled scans, with a configurable interval per deployment.
- Port scans cover every TCP port by default (`LIMES_GROMA_PORTS` narrows it), and only remove port facts or close
  findings on the ports they scanned.
- Web services on other open ports (8080, 8443, 3000 and so on) are probed, crawled and tested like those on 80 and 443.
- Detection of a WAF or CDN in front of each web service, from what a scan already sees (DNS names, response headers,
  cookie names, address ranges; no attack is sent), as a WAF view in the inventory with filters and CSV export. Hosts behind Azure
  Front Door, Imperva or Sucuri names are treated as fronted, so their shared edge addresses are not port scanned.
- Country and network of each address on the IPs view, with a world map, from local database files you download
  (`scripts/fetch-geoip.sh`, DB-IP Lite, CC BY 4.0). No address leaves the server.
- Automatic tags from scan results (`waf`, `cdn`, `proxy`, `cloud`, `mail`, `login`, `admin-panel`,
  `database-exposed`), recomputed after each scan and kept apart from the tags people set. A tag of your own with one of these names is
  shared: filters show both.
- Custom User-Agent and request headers for scans, with secret values stored encrypted.
- Certificate transparency and DNS change monitoring per root domain.

#### Findings
- Page change watch: a web page whose title and content are both replaced raises a finding (possible defacement); an
  "Accept the new page" button makes it the new baseline.
- Checks for TLS, DNS and email (SPF, DMARC, CAA, DNSSEC), HTTP headers, risky ports, dangling and claimable names,
  and combinations of these.
- Scores with a trend and a preview of the next scoring model, a view by issue that shows what fixing each one
  gives back, and waivers that always expire.
- One Findings section with tabs for all findings, by issue, by CVE with known-exploited (CISA KEV) marks and EPSS
  scores, and waivers. The old addresses of these pages redirect.
- Findings filters by asset, source, age and exploitation, sorting, and one decision for several selected findings.
- An attack paths page with a map of the project that you can move and zoom.
- A dashboard that says what to do next: the rating, urgent and actively exploited findings, certificates that end
  soon, what to fix first and how the rating is made.
- An asset page that opens with the score, the open findings and what fixing them gives, before the raw facts.

#### Interface
- One look for every page, with icons and the Inter typeface served by Limes itself, a menu and card rows on phones,
  and a dark theme. No page loads anything from another host.
- Actions sit at the top of a page and their forms open beside it; anything that deletes, revokes or stops asks first,
  also without JavaScript.
- Lists say how many rows there are, leave out columns without content, and can be sorted; times are relative, with
  the exact time on hover. Empty pages say what to do next.
- The Changes page shows old and new values, and the audit log names and links the assets, scans and findings.

#### Workflow and output
- Remediation requests and notes.
- Search over the assets, findings and remediation requests of a project.
- Alerts by webhook (signed), Slack, Jira and email, plus in-app notifications.
- Printable reports, CSV and Excel exports and scheduled reports.

#### Access and integration
- Local accounts, optional OpenID Connect, per-user API tokens, a JSON API (`/api/v1`) and an MCP server (`/mcp` and
  stdio). The API, MCP and their write access are off by default.
- A Users page for global administrators: create local users with a one-time link to set their password, disable and
  enable them, end their sessions, set the global role and make password reset links, which also revoke the user's API tokens.
- An account page to change your own password and sign out your other sessions.
- Global administrators can set up the OpenID Connect provider on the **Single sign-on** page instead of with
  environment variables: discovery check, encrypted client secret, claim names, groups mapping and an on/off switch.
  The name the provider gives is shown on the Users page.
- Optional two-step sign-in (TOTP) with recovery codes and a lock after ten wrong codes for local users, and `limes admin reset-totp`.
- Optional mapping of an OpenID Connect groups claim to global administrator and project roles (off by default). Roles,
  demotions and removals made by hand win over it, and a password sign-in takes its rights back.
- A System page with worker and job state for global administrators.
- An audit log page per project for its admins and one for the instance for global administrators, with filters and CSV
  export.

#### Operation
- One container image for all roles (linux/amd64), a Docker Compose stack with an optional TLS proxy, database
  migrations that run before the services start, and a daily retention sweep.
- Releases with a signed image, an SBOM and build provenance.
