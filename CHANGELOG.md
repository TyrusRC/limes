# Changelog

Notable changes for people who run or use Limes. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). How a release is cut: `docs/releases.md`.

## [0.1.0] - unreleased

First release: attack-surface management for the root domains you own.

### Added

#### Inventory and targets
- Projects with `read_only`, `standard` and `admin` roles; root domains, hostnames, IP addresses and networks; per-asset
  facts with history, notes and tags.
- A review queue for discovered candidates, bulk add, a Changes page, and names taken from served certificates.
- Optional automatic approval of names under your own root domains (off by default).
- Web-only testing of hosts outside your roots, after a statement that you are authorised. Shared hosting platform
  domains are refused as root domains.

#### Scanning and monitoring
- Scans that discover hosts, resolve DNS, find open ports and services, probe web services, crawl, test for web
  vulnerabilities and run signed templates for known CVEs; an optional nmap fallback for unidentified services.
- Scheduled scans, with a configurable interval per deployment.
- Custom User-Agent and request headers for scans, with secret values stored encrypted.
- Certificate transparency and DNS change monitoring per root domain.

#### Findings
- Checks for TLS, DNS and email (SPF, DMARC, CAA, DNSSEC), HTTP headers, risky ports, dangling and claimable names,
  and combinations of these.
- Scores with a trend and a preview of the next scoring model, a view by issue that shows what fixing each one
  gives back, and waivers that always expire.
- One Findings section with tabs for all findings, by issue, by CVE with known-exploited (CISA KEV) marks and EPSS
  scores, and waivers. The old addresses of these pages redirect.
- Findings filters by asset, source, age and exploitation, sorting, and one decision for several selected findings.
- An attack paths page with a map of the project that you can move and zoom.
- A dashboard that says what to do next.

#### Workflow and output
- Remediation requests and notes.
- Search over the assets, findings and remediation requests of a project.
- Alerts by webhook (signed), Slack, Jira and email, plus in-app notifications.
- Printable reports, CSV and Excel exports and scheduled reports.

#### Access and integration
- Local accounts, optional OpenID Connect, per-user API tokens, a JSON API (`/api/v1`) and an MCP server (`/mcp` and
  stdio). The API, MCP and their write access are off by default.
- A Users page for global administrators: create local users with a one-time link to set their password, disable and
  enable them, set the global role and make password reset links, which also revoke the user's API tokens.
- An account page to change your own password and sign out your other sessions.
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
