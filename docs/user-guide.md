# User guide

A short tour of what you can do in Limes. Settings are in `docs/configuration.md`; the protections behind each
feature are in `docs/security-model.md`. Only scan assets you are authorised to test.

## Projects and roles
Everything lives inside a project. A global admin creates projects (Projects page, "New project") and becomes the
project's admin. Each member has one role in the project:

| Role | Can |
|---|---|
| `read_only` | Look at everything in the project. |
| `standard` | Also add and tag assets, decide candidates, start and stop scans, waive findings, create and update remediation requests, write messages and notes. |
| `admin` | Also manage members (Members page), read the audit log, turn automatic approval on or off (Review page), verify or close remediation requests, manage remediation rules. |

A global admin acts as admin in every project. A project you are not a member of looks exactly like one that does
not exist (404). A global admin creates local accounts under **Users** (Projects page, "Manage
users") and sends each person the one-time link with which they set their own password; the first admin comes from
`limes admin create-user`. The same page disables and enables users, sets the global role (user, auditor whose API and
MCP tokens never write, or global administrator) and makes password reset links; a
reset also revokes the user's API tokens. **Sign out** ends all of a user's sessions and leaves their password and API tokens alone. A role set there is kept, whatever single sign-on groups say. Disabling signs the user out everywhere
and revokes their API tokens for good. Under **Account**, **Your account**, everyone changes their own password and signs out
their other sessions, and can turn on two-step sign-in with an authenticator app. Keep its recovery codes; without them
and the device, a global admin has to reset it on the Users page (or `limes admin reset-totp` on the server). A global admin sets up OpenID Connect under **Single sign-on** (or the operator does with environment variables,
see `docs/configuration.md`). With OpenID Connect
configured, people can sign in through the provider but still see nothing until a project admin adds them.

## Project settings

Project admins have one **Settings** link in the sidebar. Its tabs lead to the project itself, integrations, alert rules,
scan identity, exclusions, SLA policy, remediation rules, members and the audit log. Under **Project**:

- **Rename** changes the name only; the address of the project stays.
- **Archive** takes the project off the project lists (the start page shows it under "Archived projects" to its admins),
  stops the scans that are running and starts no new scan, monitoring check or scheduled report. The data is kept; open
  the project from the start page to read it or restore it.
- **Screenshots** turns the pictures of web services on or off (see [Screenshots](#screenshots)).
- **Out-of-band server** (off by default): some checks only work when the target calls back to a server that listens
  for it ([interactsh](https://github.com/projectdiscovery/interactsh)). Enter your own server as `https://host`, with
  its token if it asks for one. `maximum` and `custom` scans then run those checks, and whatever the targets send back
  goes to that server; without it they do not run. The checks are a short reviewed list
  (`scripts/oob-templates.txt`), not every callback check of nuclei, and they run without your secret identity headers. Scans never close the findings of these checks: resolve them
  yourself. The address must be public. Empty the field to switch it off.
- **Delete** asks you to type the project name. It removes the project with its assets, findings, scans, reports,
  settings and members and cannot be undone. The instance audit log records it; earlier audit events stay there.
  Scanner output files on the worker are removed by the worker's usual clean-up.

**Custom reports.** On Reports, "Custom report" limits a report to one target (a root domain or host, with everything
under it), a lowest severity and the days on which findings were first seen. The score, category scores and waivers are
those of the whole project, and the scheduled email links are only sent for whole-project reports. Admins can delete
reports; a deleted weekly or monthly report is not generated again.

## Adding assets
Assets, then "Add an asset": a kind (`root_domain`, `hostname`, `ip` or `cidr`) and a value. A root domain is an
owned root. A hostname under one of your owned roots is owned; any other hostname becomes a **candidate**. Addresses
and networks you add yourself are owned. Scanning also discovers hostnames; those under an owned root are owned and
the rest are candidates.

Candidates are listed under **Review**: accept (it is monitored as a co-brand asset but never actively tested), accept
and confirm ownership, or reject. On a co-brand asset's page you can separately **authorise active testing**, which
you should only do for systems you are allowed to test. The asset page also sets the scan cadence and shows facts, their
history and open findings, and you can add notes there.

**Tags** are short labels (letters, digits, `-` and `_`, at most 32 characters, at most 100 per project and 20 per asset)
that people with the `standard` role create on the Assets page and add to or remove from an asset on its page. The asset
list can be filtered by tag, and the API and MCP show them. A host tagged `production` or `crown-jewel`, like one in the
crown-jewel scan cadence, counts as critical for the attack-path rule about a login page behind an expired certificate;
the rule is re-evaluated on the next scan, not at the moment you tag.

**Automatic tags** are set by each scan from the address: `public-ip`, `private-ip`, `cgnat-ip` or `reserved-ip`, the
country (`country-de`), the network number (`as13335`) and, when a published cloud or CDN range holds the address, the
provider (`provider-aws`). They are marked automatic and follow the scan, and you can filter Assets and IPs on them.
The CSV exports list them apart from your own tags. Details and the files they need are in `docs/configuration.md`.

Detected technologies show a small logo, or a generic icon for their kind, on the overview, the asset page and the
inventory views.

**Hosts outside your root domains.** Tick **I am authorised to test this** when you add a host name that is not under one
of your root domains: a co-brand host on a customer's domain, or a demo app on Vercel, Cloudflare Workers, Lovable and
the like. It is then scanned on its own, on its cadence and from the Scans page, as a **web site only**: no port scan and
no search for subdomains, because its addresses are shared or belong to someone else. The project's secret scan headers
are not sent to it. Without the tick the host waits for review. A hosting platform's domain, such as `vercel.app`, cannot
be a root domain, and neither can your app's name on it: add that as a `hostname`.

**Category.** The add forms take an optional category such as `cobrand` or `demo`. It is a tag, so the "Category or tag"
filter of the asset list finds it.

**Several at once.** "Add several assets" takes up to 500 lines, one asset per line (64 KiB in all), and shows one result
per line. Lines are read as host names, addresses or networks; choose "Root domains" to add root domains.

**Automatic approval.** On the Review page a project admin can turn on automatic approval: host names under one of your
owned root domains no longer wait for review, also when they are added through the API or MCP. Everything else still
waits. It is off by default; turning it on also approves the waiting names it covers.

## Targets

**Targets** lists the root domains, networks and declared addresses of the project. Each counts what lies under it: a root domain has the
host names below it, a network has the addresses and networks inside it. Candidates, rejected and retired assets are
left out, and a host under two targets (a root domain below another one) is counted in both.

Open a target to see its latest runs, what needs attention, the issues to fix first and the recent changes. The counts
link to the asset, service and finding lists limited to that target, and "All changes here" to its changes. The schedule shown there is changed on the target's asset
page. A target cannot be deleted here.

A public address or network you declare can be scanned like a root domain: an IPv4 network of at most a /24, or an IPv6
network of at most a /120 (split larger ones). It gets a port scan, then web probes and checks on the addresses and
ports found open; subdomain discovery, DNS lookups, crawling, the web vulnerability scan and the CVE templates do not
run. Every address something is found on becomes an asset. Exclusion rules apply address by address, and an address
you reject is left out. Its schedule is off until you turn it on on its asset page.

## Subsidiaries

A subsidiary is a named organisation unit inside a project. A project admin adds it under **Subsidiaries** and assigns
it on the page of a target (a root domain or network). Everything under that target belongs to the unit; when targets
are nested, the closest assigned one counts. Nothing is copied to the assets, so a new host is included at once and a
changed assignment applies to everything below. As on the target pages, candidate, rejected and retired assets below a
target are not counted, and an address belongs to a unit only when it lies in an assigned network.

The Targets, Assets and Findings lists can be filtered by subsidiary. The Subsidiaries page shows each unit's targets,
assets and open findings by severity (waived findings left out). Deleting a unit only removes the assignment.

## Portfolios

A portfolio is a named group of projects, created and changed by a global admin under **Portfolios**. Its page shows
each project's score (the latest daily one), open findings by severity and last scan. You see a portfolio only if you
can see at least one of its projects, and its rows and totals cover those projects only. Archived projects are not
shown. Deleting a portfolio does not touch its projects.

## Changes
The **Changes** page lists what scans and monitoring saw change, newest first: new assets, new, changed and removed facts,
DNS and certificate events, and findings. Filter it by kind.

## Attack paths
The **Attack paths** page lists combination findings (several smaller problems that together make a bigger one) with the
links that connect them and the findings behind them, and shows the blast radius of an asset you pick: what a compromise
of it could reach within 1 to 4 hops. Every finding and asset page links to it. It ranks work and never changes the
score. Anyone with the `read_only` role can open it.

## Scans
Scans, then pick a target (an owned root domain, an authorised host outside them, or a public address or network of
yours, see Targets) and a mode:
- `asm`: discovery, DNS, network (groma), web probing, checks and known CVEs (nuclei).
- `full`: `asm` plus crawling and the web vulnerability scan, before the known CVEs.
- `check`: only re-probe known web services and re-run the checks.

An address or network is scanned only after a project admin confirms that you may scan it (the box when adding it, or
**Authorise active testing** on its page); after an upgrade, existing ones wait for that confirmation. Exclude
addresses or ranges to leave them out: hostname exclusions do not apply to scans of addresses.

For a host outside your root domains the discovery and network steps are left out.

Only one scan per target runs at a time. The run page shows each stage and its status, refreshes while it runs, and
has a Stop button; a stopped scan ends when its current step has stopped. While a scan runs, the list and the run page
show how many of its steps have finished; a few steps are only planned late, so the total can still grow. The list can
be narrowed by type, status and the day (UTC) a scan was created.

When a step has failed, **Retry failed step** on the run page starts a new scan of the same target, type and level at
that step; the old scan stays as it was. The target must still be approved for scanning and have no scan in flight, and
every step passes the scope check again. It is not offered once a newer scan of the target exists, or more than 7 days
after the scan ended; the same 7-day limit applies to failed jobs. A retry of the nmap
fallback starts at the network step, whose results it needs. Global administrators can also retry failed jobs on the
System page: a scan step the same way, the other jobs (monitoring, alerts, reports) by queueing them again. nmap is on by default (`LIMES_NMAP=false` turns it off) to let it
identify services groma could not (see `docs/configuration.md`). The nuclei step comes last and takes about two minutes per
web service (30 services an hour), so it dominates the length of a scan of many hosts; the results of the other steps are
there before it ends. `LIMES_NUCLEI_RATE` changes its speed and `LIMES_NUCLEI=false` leaves it out. A finished scan updates
findings and the project score.

A scan also has a level, set when you start it and, per target, for its scheduled scans:
- `light`: exposed files and technologies of web services.
- `standard` (the default): also known CVEs.
- `maximum`: every vetted web check (the project's own signed templates included), DNS checks of each host name
  (records, e-mail records, signs of takeover), TLS checks of each port where TLS was seen (certificates, protocol
  versions, weak ciphers), and a short reviewed list of network-service checks on the open ports they are for (for
  example Redis, MongoDB, memcached, Docker or JDWP without authentication; `scripts/network-templates.txt`). It takes
  much longer.
- `custom`: `maximum` narrowed by protocol (HTTP, DNS, SSL, TCP), severity and tag.

A `maximum` scan also tries the default password of a few common admin panels (`scripts/gated-templates.txt`). Because
a failed login can lock an account, each of these checks runs once per service: later scans list it under **Skipped
checks** on the run page. Address and network targets do not get these checks. If it found something, fix it and resolve every finding it produced with a note; the next
`maximum` scan then runs the check once more, and a match reopens the finding as `regressed`. A check that found nothing does not run
again on that service. If a run stopped, failed or could not read the result, its page lists the check as "attempted,
result unknown": verify that service yourself.

Javascript templates of nuclei are not run at any level. A host outside your root domains gets the web
checks only. A scan closes only what it asked again: a `standard` scan leaves DNS, TLS and network findings as they are, a port
that was closed or no longer speaks TLS keeps its findings open (a server that now refuses an old TLS version or weak
cipher, but still answers the other TLS checks, closes the finding), and so does a DNS check for a name that did not answer
(a deleted record included: close such a finding yourself).

## Findings and waivers
**Findings** lists the unresolved findings, most severe first. Filter by asset, severity, status, category, source,
when it was first seen, and exploitation (in the CISA KEV catalogue, EPSS of 10% or more, or any CVE), and sort by
severity, exploitation, CVSS or age. Each row shows KEV, EPSS and CVSS when its CVEs have them. A finding page
shows what was detected, why it matters, how to fix it, evidence, the decisions covering it and its notes. Statuses are
`open`, `regressed` (came back after being fixed), `fixed`, `waived` and `false_positive`; a finding is closed
automatically when a scan that covers it no longer sees it.

The tabs of the page show the same findings in other ways: **By issue** groups the open ones by definition, so one
problem on many assets is one row, and says what fixing it gives back; **By CVE** lists the CVEs with open findings,
known-exploited ones first; **Waivers** lists the decisions described below.

A **waiver** records a decision: *accepted risk* or *false positive*, with a justification (up to 2000 characters)
and an expiry of 30, 90, 180 or 365 days. Waive one finding from its page, several by ticking
them in the list ("Waive the selected findings": all of them or none), or a whole issue on every asset from
**By issue**. A waived finding stops counting toward the score until the waiver expires; "Reopen" on the finding page
revokes a waiver that names that finding alone. Waivers are audited.

### Manual findings
A member with write access can record what a person found: **Add a finding** on the asset's page takes a name,
severity, description, remediation, location URL, CVE and CWE ids, references and the request and response as text
(8000 bytes each; the values of `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` and `X-Api-Key`
headers and of curl's cookie (`-b`) and user (`-u`) options are removed, any other secret is yours to take out). The finding is marked **Manual** with its author and appears in
lists, filters (source `manual`), exports, the SLA and remediation like any other. It does not change the score,
so reports and the score history count open manual findings separately.
Issue views mark them too, and alert messages and change entries start with `Manual:`.
No scan closes it or proves it fixed, so there is no fix claim: **Resolve** it with a note. "Reopen" undoes that and keeps the first-seen date, so the SLA clock does not restart.

## Exposed dotenv files
The known vulnerability scan asks each web service for a fixed list of dotenv paths (read only) and reports a file
that holds settings or secrets.

## Web hygiene checks
Besides missing HTTPS, redirects and security headers, a scan reports settings that are present but weak: an HSTS
lifetime under 180 days or without a valid `max-age`, a Content-Security-Policy that leaves scripts unrestricted, and
`Referrer-Policy: unsafe-url`. A `Server` or `X-Powered-By` header that names a product with its version (such as
`nginx/1.18.0`) is reported for information; distributions often fix bugs without changing that number, so it is
not proof of a weakness. On HTTPS services it also reports cookies without `Secure`, and cookies whose name
suggests a session or login without `HttpOnly`.

These read only the response the web probe already gets (the front page), so cookies set later, for instance at login,
are not seen. Cookie values are never stored, and generated parts of cookie names are shown as `*`. A cookie finding
closes only after a successful or redirecting answer that sets cookies with the flags; a refused probe or an answer
without cookies leaves it open. A Content-Security-Policy too long to capture whole (over 16,384 characters) is not
judged, and an open finding about it stays open. Exposed files such as `.git/` are looked for by the nuclei step;
`.env` files are covered under "Exposed dotenv files" above.

## WAF audit
On the WAF view (under Assets) a project admin can switch the audit on; it is off by default. A standard member or
higher can then run it, at most once an hour. Use it only on services you are authorised to test.

For each web service of a host that may be actively tested (owned, or co-brand with active testing authorised) and is
not excluded, it sends two normal requests for `/` and, if both return the page, one more with the query
`limes_waf_audit=<script>limes-waf-test</script>`. That is not an exploit and it is not varied to get past a filter.
Requests go one at a time, one second apart, without the project's scan identity, and at most 50 services are looked
at per run (those audited longest ago first).

**A WAF in detect-only mode cannot be proven from outside.** "Not blocked" does not mean there is no WAF, and
"blocked" (status 403, 406, 501 or 999) says nothing about other requests.

Where a WAF or CDN is in front of a host under an owned root domain, up to 10 owned addresses that are approved for
scanning are asked for that host. Confidence is high when the address completes a verified TLS handshake for the name
and serves the same page, medium for the same page over plain http, and low for the certificate alone. An origin
with a certificate that does not verify (for example one issued only for the CDN) is not found. Network ranges are not
expanded: add the address itself as an asset.

## Lookalike domains

Off until a project admin turns it on under Lookalike domains. Limes generates names resembling each root domain (typos,
look-alike characters including other scripts, other endings, hyphens, added words) and asks your resolver for their NS,
A and MX records. Those names belong to other people: Limes never connects to them, scans them or makes them assets.
The servers of those names can see the DNS queries.

One run looks up at most 500 new names, five a second, and up to 300 stored ones again; it runs once a day (with
continuous scans on) or on demand, at most hourly, so a long list takes several days. At most 2000 names are kept per
project. Each new one is `new` and raises a "Lookalike domain found" event; set it to `watching`, `dismissed` or
`reported`. Reporting is done outside Limes. The names do not change the score (the Brand category has no weight).

Not covered: certificate transparency (Limes collects only names under your own roots) and IPv6-only web addresses.

## Leaked credentials

For project admins. You need a [Have I Been Pwned](https://haveibeenpwned.com/) subscription with domain search, and
each root domain verified in that account. Enter the API key, choose how long records are kept and turn the check on.

Sent to HIBP, over https: each root domain's name with your key. The list of all breaches is read without the key.
Stored: the part before the @, the domain, the breach name and date, the data classes and when Limes first and last saw
it. The API returns no passwords. A record HIBP stops reporting is deleted at the next check; one it has not confirmed
for the retention period is deleted by the daily clean-up, also when the check is off. "Remove the key and delete all
records" does both at once. Alerts carry only a count and the domain. Each view of the records is audited.

## Page change watch
Limes remembers the title and a fingerprint of the content of each web page it probes. The first page seen is the
accepted version. When both the title and most of the content differ from it, the finding "The page was replaced"
is raised (possible defacement or compromise). Editing a page does not raise it.

If the change is yours, open the finding and choose **Accept the new page** (standard role or higher); it becomes the
accepted version and the finding closes. This finding cannot be waived or marked a false positive, because that
would hide later replacements too. The finding also closes by itself when a later probe sees the accepted content
again (restoring only the title is not enough). A probe
that is refused (anything but `200`) or is answered by a WAF challenge changes nothing. When the service
stops answering, its open finding closes and the next page seen there becomes the accepted one.

Limits: only the page at the root URL is compared; a redirect to another host is not followed, so not compared; a
page without a changed title is not reported; an error or block page served as `200` can be reported.

## Screenshots
Off by default. A project admin turns it on under Settings, Project. Limes then pictures the front page of each web
service (`http` or `https` and port, as found by the web probe) of the assets that may be actively tested, and renews
the picture about once a week; a failed attempt is repeated after six hours and keeps the earlier picture. They show
on the asset page and, as thumbnails, under Assets, Services, to members of the project only.

The server operator must also run the renderer, or name a local Obscura binary (`docs/configuration.md`, "Screenshots");
without either nothing is taken.

A screenshot is taken only if the asset passes the same checks as a web probe at that moment (approval, exclusion
rules, public addresses). Only the host itself is loaded: a redirect to another host gives no picture, and images,
styles or scripts served from elsewhere (a CDN) are missing from it. A site with a certificate the browser does not
trust gives no picture either. The browser does not send the scan identity. A picture can show whatever the page
shows without signing in, including data that should not be public.

## Search
The search box at the top of every project page finds assets, findings (by title, location, asset or CVE) and
remediation requests (by title or owner) in that project. It needs at least 2 characters.

## Remediation
On **Findings**, tick the findings that someone must fix, then fill in "Request remediation for the selected
findings": a title, an owner (a project member, or a free-text name for someone without an account) and an optional
due date. The request appears under **Remediation**, which you can filter by status and sort by priority.

Each request has a priority (`low`, `medium`, `high`, `urgent`; `medium` unless you or a rule set another). `standard`
members can change it, and can add an open finding to a request or remove one on the request's page, unless the request
is `resolved`, `verified` or `wont_fix`. To change the findings of a resolved request, first move it back to `open` or
`in_progress`.

A request's page lists its findings, a message thread and the owner and due date. Statuses are `open`, `in_progress`,
`resolved`, `verified` and `wont_fix`:
- `standard` members can move a request between `open`, `in_progress` and `resolved`.
- Only a project admin can verify a resolved request or close one as won't fix. `verified` is final; a closed request
  can be reopened.
- An active request past its due date is highlighted as overdue.
- When every finding in a request is fixed, the request shows **ready to verify**. Nothing changes by itself: a
  person still marks it resolved and an admin verifies it.

### Remediation rules
A project admin can have findings grouped automatically (**Remediation rules** under Settings). A rule has any of: a
definition id pattern (the whole id, `*` standing for any text), a minimum severity, a category and an asset tag.
Every criterion that is set must match. When a finding opens or reopens (new, seen again after it was fixed, or its
waiver revoked) and matches, it is added to the rule's current request. A new request, named after the rule and with
the rule's priority, is made when the rule has none that is `open` or `in_progress`, or when that one already holds
200 findings. A finding that matches several rules is added to each of their requests.

- Rules only group. They never change the status of a finding or of a request.
- Findings that were already open when the rule was added are not grouped; add them by hand.
- A waived finding is left out. A waiver that simply expires does not count as reopening.
- The tag is checked against the tags the asset has at that moment, so a tag that a scan derives only after it found
  the finding does not count for that finding.
- A finding you removed by hand is added again if it is fixed and later reopens.
- Deleting a rule keeps its requests. Deleting a tag deletes the rules that use it.

## Integrations

A project admin connects destinations under Integrations and then adds alert rules that use them. Nothing is sent
until both exist. Secrets are stored encrypted and never shown again.

**Edit** changes an integration without typing its secret again. The secret is needed again when the destination
changes: a webhook's endpoint URL, a Jira site or project key, a GitHub or GitLab server, repository or project, or an Azure DevOps
organization URL or project.
For Slack and Teams the webhook URL is both the destination and the secret, so leave it empty to keep it.

### GitHub and GitLab issues

A rule that sends to a GitHub or GitLab integration opens one issue for each new finding it matches. Other events
(a finding that comes back, asset or DNS changes) open nothing, and the daily digest is not offered. The finding page
links to the issue. Limes does not close or update issues.

The issue holds the finding's title (which names the asset), its severity, a link to Limes (when `LIMES_PUBLIC_URL`
is set) and a `limes-ref` line that stops a retry from opening a second issue. Use a private repository.

- GitHub: the repository as `owner/name` and a fine-grained token with read and write access to its issues.
- GitLab: the project as `group/name` and a project access token with the `api` scope.
- Leave the server address empty for github.com or gitlab.com. A self-hosted server must have a public https address;
  private addresses are refused.
- **Send test** reads the repository with the token. It opens no issue, so it does not prove the token may write.

At most 60 issues an hour are opened per integration; the rest wait, and any still waiting after a day are dropped.
At most 1440 can wait per integration; findings beyond that get no issue. When GitHub or GitLab limits the rate,
Limes waits as long as it asks. A plain "403 Forbidden" is final: check the token's permissions.
A finding whose issue could not be opened is not tried again; its page names the integration and the error code.

### Azure DevOps work items

An Azure DevOps integration works like the GitHub and GitLab ones above: one work item for each new finding, the same
hourly and backlog limits, the same rate-limit waiting, and Limes does not close or update work items.

- Organization URL: `https://dev.azure.com/<organization>`, or for Azure DevOps Server (2020 or later) the collection
  address, such as `https://devops.example.com/tfs/DefaultCollection`. It must be a public https address.
- Project: its name. Use a private project.
- Work item type: `Issue` when left empty (the Basic and Agile processes have it); Scrum and CMMI projects need another,
  such as `Bug`. For `Bug` the text is also put in Repro Steps.
- Area path: optional, such as `Security\Web`.
- A personal access token with the **Work Items (read and write)** scope. Tokens expire: edit the integration to
  enter a new one.
- **Send test** reads the work item type with the token. It creates nothing, so it does not prove the token may write.

The work item's title ends with `[limes-ref:...]`. A retry searches the project for it, so that a lost reply does not
create a second work item: leave it in the title.

## Workers and scan tools
Global administrators and auditors see **Workers** and **Scan tools** in the sidebar outside a project. Both only read.

**Workers** lists every worker with its version, queues, slots, last report, running jobs and failures of the last 7
days. A worker reports every 15 seconds; it is shown as stale after 30 seconds of silence and offline after 60. Open
a worker for its jobs. A failure is counted for the worker that last took the job; jobs that ended before the upgrade
to this version are counted for none. An auditor sees the project name and the error of a job only for projects they are a member of. Report and alert jobs, claimed by the notify loop, are not listed.

**Scan tools** lists the scanners and the template bundle pinned in the build of the server: version, checksum of the
download, the stage and kinds of run that use each, and which parts of the templates each scan level runs. Nothing can
be installed or uploaded. A worker image built with other build arguments is not reflected.

## Checking a native install
Without Compose, run `limes doctor` as the service user with the service's environment (after `scripts/install.sh`:
`sudo limesctl doctor`). It prints one line per check,
`OK`, `WARN` or `FAIL`, with a fix, and exits non-zero only on a `FAIL`. It checks the settings, the mode of secret
files (no group write and nothing for others), the database connection, PostgreSQL version (15 or later) and migrations, each scan
tool against the version pinned in the build, the work directory, and bubblewrap with unprivileged user namespaces
(optional, only for screenshots without a container). It changes nothing in the database and prints no secret.
nmap comes from your distribution, so another version of it only warns.

## Audit log
Project admins find it under Settings: who did what in the project, newest first, with filters for the dates (UTC), the
user name and the action, and a CSV download of the filtered entries (the newest 20,000 at most). Global admins also
have an instance log, linked from the Projects page, with sign-ins, tokens and all projects. The name typed in a failed
sign-in is only shown when it belongs to a user, because people sometimes type a password there.

The time of an entry opens it. It shows the address and the `User-Agent` of the request, and, for changes to roles,
members, single sign-on settings, integrations, exclusions and waivers, what changed. The CSV download has the same in
the `client_ip`, `user_agent` and `detail` columns. Entries written by scheduled work or the command line, and entries
from before an upgrade, have no address. The `User-Agent` is whatever the client chose to send. A project's log shows
the address and `User-Agent` only for people who are members of the project now; the instance log shows all of them.
Waiver justifications and exclusion reasons are kept in the log and cannot be erased, so do not put secrets or personal
data in them.

Behind a reverse proxy, set `LIMES_TRUSTED_PROXIES`, or every entry shows the proxy's address. Addresses are personal
data and entries cannot be edited or removed (except API and MCP call records, deleted after 90 days): say so in your
privacy notice.

## SIEM export

A global admin turns it on under **SIEM export**. It is off by default, covers every project and sends, from that
moment on, audit events and finding lifecycle events (new, fixed, regressed, waived, reopened). The Limes worker must
be running. The destination must have a public https address.

Events carry ids, the action, the time, the project, the user name, and for findings the asset, definition, severity,
title and the status at that moment. Finding evidence and locations are never sent. Delivery is at least once, so de-duplicate on
`event_id`. A failed request is retried (up to every 30 minutes). On HTTP 400 or 413 the batch is halved until the
event the collector refuses is alone; that event is removed and counted. The queue keeps at most 100,000 events for at
most 7 days; older ones are dropped and counted. Both counts and the last error are shown on the page. Turning the export off drops what
is waiting, and the old destination is told of neither that nor a change of destination: watch for silence in the
SIEM (the audit log here records both).

- **HTTPS collector**: the full URL (for Splunk, `.../services/collector/event`) and a token, sent as
  `Authorization: Splunk <token>`.
- **Microsoft Sentinel** (public cloud): create a custom table and a data collection rule (kind `Direct`), register an
  Entra application with a client secret and give it **Monitoring Metrics Publisher** on the rule. Enter the rule's
  logs ingestion endpoint, immutable ID and stream name. Declare these columns in the stream: `TimeGenerated`
  (datetime), `time` (datetime), `event_id`, `event_type`, `action`, `project`, `actor`, `target`, `asset`,
  `definition_id`, `finding_title`, `status`, `severity` (string), `actor_user_id`, `finding_id`, `asset_id` (long).

**Pull instead**: `limes admin export-audit --after 0 --limit 1000` on the server, or `/admin/audit.ndjson?after=0` as
a signed-in global admin, print audit events as one JSON object per line (at most 10,000). Pass the last line's `id` as
the next `after`. This works whether or not the export is on. Each call pauses audit writes for a moment, so poll
every minute rather than continuously. If writes are busy the call answers 503: try again.

## Exclusions
Project admins list, under Settings, "Exclusions", what scans must never test, even under a root domain you own: a
hostname (`admin.example.com`), every name below one (`*.internal.example.com`, which does not include
`internal.example.com` itself), or an address or range (`192.0.2.7`, `192.0.2.0/24`, IPv6 too). Adding and removing a
rule is written to the audit log, and a change applies to the scan steps that start after it.

- A run of an excluded domain is refused. Excluded hosts are left out of port scans, web probing, crawling,
  vulnerability and template scans, and the takeover page request. DNS records may still be looked up, and public
  archives and certificate logs still list names.
- A host with an excluded address is left out of every step that reaches it by name, because the scanner chooses the
  address itself. Port scans still cover its other addresses.
- A hostname rule excludes the name, not the machine: an address it shares with a name that is in scope is still port
  scanned. Exclude the address as well if the machine must not be touched.
- Something excluded is not tested, so its open findings stay open. They are never closed as fixed for that reason.

## Internal zones
A zone is a private network that the server cannot reach, scanned for open ports by a **remote worker** inside it. The
operator must first switch remote workers on (`LIMES_REMOTE_WORKERS`, see `docs/configuration.md`).

1. A global administrator opens "Internal zones" in the project, adds a zone, and creates an enrolment token for a
   worker. The token is shown once, works once and expires after 60 minutes. The page lists unused tokens and can revoke
   them.
2. On a Linux machine inside the network, install `limes` and `groma`, then run the commands below as an unprivileged
   user. The first asks for the token and prints the worker's name.
3. The global administrator approves the worker on the zones page, **if the name there is the one the machine printed**.
4. A project admin approves a network, at most a /22 (IPv4) or /118 (IPv6), for a number of days, and starts scans of it
   with "Scan".

```sh
export LIMES_REMOTE_STATE_FILE=/var/lib/limes-remote/state
limes remote-worker enroll --server https://limes.example.com

export LIMES_REMOTE_NETWORKS=10.1.0.0/22      # what this machine may scan, whatever the server asks
export LIMES_TOOLS_DIR=/opt/limes/tools       # holds groma
export LIMES_WORK_DIR=/var/lib/limes-remote/work
limes remote-worker run
```

Keep `limes remote-worker run` running with a service manager. The worker only makes outgoing HTTPS connections. It
trusts the certificate authorities of its system: add your own there if the server uses a private one.

- Scans of a zone find open ports and the services on them. There are no web probes, vulnerability templates or
  schedules for zones, and the checks of public scans, which describe what the internet can reach, do not run.
- Machines found appear as assets of the project. Networks of one project may not overlap, also across zones; use a
  second project for a site that reuses the same addresses.
- Exclusions apply: add addresses that must not be touched before the first scan.
- Only project admins start or retry scans of a zone, also through the API and MCP. While remote workers are switched off
  on the server, zones can only be turned off and approvals revoked.
- An approval ends by itself. Approve the network again to renew it. Revoking it, or turning the zone off, stops running
  scans within about half a minute, and what they found is not stored.
- Both versions of Limes should match. A worker that speaks another protocol version stops with a message.

The threat model is in `docs/security-model.md`, "Internal zones and remote workers".

## Scan identity
Project admins can set what scans send under "Scan identity": a User-Agent, plain headers (shown on the page) and
secret headers such as an API key or session cookie. A secret value is stored encrypted and cannot be read back; the
page shows only that it is set, and the last four characters when the value is 32 characters or longer. Saving a
header with an existing name replaces it; remove one with its Remove button. The identity applies to the HTTP probe,
crawl and vulnerability stages of every scan of the project. Headers that carry a credential (`Authorization`, `Cookie`, names with token, key, secret or auth in them) can only be
saved as secrets. "Per-asset overrides" at the bottom of the page replaces a header, by name, for one domain or host.
Needs the instance secret key (`LIMES_SECRET_KEY_FILE`),
also on the worker.

## API tokens and MCP
Account menu, "API tokens": create a token with a name, a scope (`read` or `read_write`) and a lifetime (30, 90 or 365
days). The token is shown once; copy it then. Revoke it from the same page when you no longer need it. A token acts as
you, with your roles, and never reaches projects you are not in.

If an admin has set `LIMES_MCP_ENABLED=true`, an MCP client can use the token either over HTTP at `/mcp` with an
`Authorization: Bearer <token>` header, or by running `limes mcp` with `LIMES_MCP_TOKEN` set. The tools cover projects,
scores, assets, findings, issues, scan runs, attack paths, remediation and search (see `docs/mcp.md`); with `LIMES_MCP_WRITES_ENABLED=true`, a `read_write` token and the `standard`
role it can also start and stop scans, tag assets and add assets (as candidates, which you still accept in Review unless automatic
approval covers them). Never put a token in a URL: it is burned if you do. Details and limits are in
`docs/mcp.md`, `docs/api.md` and `docs/configuration.md`.

## Vendors

A vendor is a third party you do not own, so Limes only looks at it from outside. Add it under **Vendors** with its
domain names, an owner, a criticality tier, the services it provides and notes. Only a project admin adds or deletes a
vendor or changes its domain names, because they are excluded from scans; the standard role edits the rest. A domain
such as `co.uk` or a hosting platform is refused. A project admin turns the checks on
(they are off by default).

About once a week, and at most once a day when you press **Check now**, Limes reads for each domain the SPF, DMARC,
MX, NS, CAA and DNSSEC records, one page of certificate transparency and one HTTPS visit to the home page (TLS version,
certificate, security headers). The score starts at 100 and loses points for each finding. It is a passive outside
view: the page lists what could not be read, and fewer than five signals give no score.

Vendor domains, and everything below them, are excluded from every scan; the Exclusions page lists them. A name your
project owns or tests cannot be added as a vendor, and if you later add or accept a name under a vendor domain, Limes
warns you that no scan will test it. Changes since the previous reading appear on the vendor page and as `vendor_change` events for alert
rules. Questionnaires hold your reviewer's answers, a due date and evidence links, which Limes never opens. The vendor
list can be exported as CSV.
