# Native install (without Docker)

For Debian 12+ or Ubuntu 24.04+ on amd64 with systemd. Nothing is compiled: the program is the release's
static binary `limes-x86_64-unknown-linux-musl`, and the scanners are downloaded with the same pinned versions and checksums as the image.

The binary exists from the first release that publishes it; until then use Docker Compose (`README.md`).

## Install
```
git clone --branch v0.1.0 https://github.com/TyrusRC/limes.git && cd limes
sudo scripts/install.sh
sudo limesctl admin create-user --username admin --global-admin
```
The checkout must be the tag of the version installed (`--version` or `LIMES_VERSION` only confirm it).
Open <http://127.0.0.1:8080>. Running the script again is safe and keeps secrets, configuration and data.

**PostgreSQL.** Limes needs version 15 or newer, which every supported distribution packages; the script installs
that package and changes no apt repository. To use your own server, write its URL to `/etc/limes/database_url` before
the first run; the script then does not touch PostgreSQL. The database user must own the database (it creates the
`citext` and `pg_trgm` extensions).

**Verify the binary.** The script checks it against the release's `SHA256SUMS`, which catches a damaged download but
not a replaced release. To verify who built it, download it, check it with the GitHub CLI and pass it in:
```
VERSION=0.1.0; FILE=limes-x86_64-unknown-linux-musl
gh release download "v$VERSION" --repo TyrusRC/limes --pattern "$FILE"
gh attestation verify "$FILE" --repo TyrusRC/limes \
  --signer-workflow TyrusRC/limes/.github/workflows/release.yml --source-ref "refs/tags/v$VERSION"
sudo scripts/install.sh --binary "$FILE" --sha256 "$(sha256sum "$FILE" | cut -d' ' -f1)"
```

## What is where
| Path | Content |
|---|---|
| `/etc/limes/limes.env` | settings (`docs/configuration.md`); add any variable here |
| `/etc/limes/secret_key`, `database_url` | secrets, `root:limes` mode 0640 |
| `/opt/limes` | program and scanner tools (replaced on upgrade) |
| `/var/lib/limes` | `work/` (scan files) and `geoip/` (root-owned: `sudo scripts/fetch-geoip.sh /var/lib/limes/geoip`) |

Services: `limes-migrate` (runs first), `limes-web`, `limes-worker`. Logs: `journalctl -u limes-web -u limes-worker`.
After a change to the settings: `sudo systemctl restart limes-web limes-worker`. Check them with
`sudo limesctl check-config --worker`; `sudo limesctl doctor` checks the whole install.

The web server listens on 127.0.0.1 only. For access from other machines put a TLS reverse proxy in front
(`docs/web-deployment.md`) and set `LIMES_ALLOWED_HOSTS`, `LIMES_COOKIE_SECURE=true` and `LIMES_TRUSTED_PROXIES`.

**Differences from the image.** nmap is the distribution's package, not the version the Scan tools page shows. The
services are confined by systemd rather than a container: the worker shares the host's network, so it can reach other
services that listen on this machine as far as they allow it. Limes' own scope checks refuse non-public targets;
prefer a dedicated host or VM. The worker cannot reach link-local addresses (cloud metadata); name servers on one are
allowed by a drop-in the script writes from `/etc/resolv.conf`, except `169.254.169.254`. Run the script again when
they change.

## Upgrade
Read `CHANGELOG.md`. Migrations are forward-only, so take a backup first:
```
sudo -u postgres pg_dump -Fc limes > limes-$(date +%F).dump
git fetch --tags && git checkout vX.Y.Z
sudo scripts/install.sh
```
(With more than one PostgreSQL cluster, add `-p <port>`; the port is in `/etc/limes/database_url`.)

## Uninstall
```
sudo scripts/uninstall.sh
```
It removes the services, the program and the tools. The database, `/etc/limes` and `/var/lib/limes` are kept.
