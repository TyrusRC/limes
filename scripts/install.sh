#!/usr/bin/env bash
# Installs or upgrades Limes on Debian 12+ or Ubuntu 24.04+ (amd64) without Docker and without compiling.
# Run it from a checkout of the release tag: the units, the scanner pins and their scripts are taken from there.
# Safe to run again: secrets, configuration and data are kept. See docs/native-install.md.
#
# Usage: sudo scripts/install.sh [--version X.Y.Z] [--sha256 HEX] [--binary FILE] [--allowed-hosts LIST]
#   --version        release to install; also LIMES_VERSION (default: the version of this checkout, which it must match)
#   --sha256         expected checksum of the binary; default: the one in the release's SHA256SUMS
#   --binary         use a local binary instead of downloading it (needs --sha256)
#   --allowed-hosts  LIMES_ALLOWED_HOSTS for a new configuration (default: localhost,127.0.0.1)
set -euo pipefail
umask 022

readonly REPOSITORY="https://github.com/TyrusRC/limes"
readonly PG_MINIMUM=15
readonly PREFIX=/opt/limes
readonly ETC=/etc/limes
readonly STATE=/var/lib/limes
readonly ASSET=limes-x86_64-unknown-linux-musl

die() { echo "error: $*" >&2; exit 1; }
step() { echo "==> $*"; }

version="${LIMES_VERSION:-}" sha256="" binary="" allowed_hosts="localhost,127.0.0.1" hosts_given=""
while (($#)); do
  case "$1" in
    --version) version="${2:?--version needs a value}"; shift 2 ;;
    --sha256) sha256="${2:?--sha256 needs a value}"; shift 2 ;;
    --binary) binary="${2:?--binary needs a value}"; shift 2 ;;
    --allowed-hosts) allowed_hosts="${2:?--allowed-hosts needs a value}"; hosts_given=1; shift 2 ;;
    -h | --help) sed -n '2,/^set /s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

((EUID == 0)) || die "run as root (sudo)"
[[ "$(uname -m)" == "x86_64" ]] || die "only amd64 is supported"
[[ -d /run/systemd/system ]] || die "systemd is not running"
# shellcheck source=/dev/null
. /etc/os-release
case "${ID}:${VERSION_ID:-rolling}" in
  debian:1[2-9] | debian:rolling | ubuntu:2[4-9].* | kali:*) ;;
  *) die "unsupported system ${ID} ${VERSION_ID:-}: Debian 12+ or Ubuntu 24.04+ is needed" ;;
esac
[[ "${allowed_hosts}" =~ ^[A-Za-z0-9.,:-]+$ ]] || die "--allowed-hosts is a comma separated list of host names"

checkout="$(cd "$(dirname "$0")/.." && pwd)"
[[ -f "${checkout}/bins/limes/Cargo.toml" && -f "${checkout}/Dockerfile" ]] || die "run this script from a Limes checkout"
checkout_version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "${checkout}/bins/limes/Cargo.toml" | head -n 1)"
version="${version#v}"
version="${version:-${checkout_version}}"
[[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$ ]] || die "the version must look like 1.2.3"
[[ "${version}" == "${checkout_version}" ]] \
  || die "this checkout is ${checkout_version}: check out the tag v${version} first"
[[ -z "${binary}" || -n "${sha256}" ]] || die "--binary needs --sha256"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

step "system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends ca-certificates curl unzip openssl nmap postgresql-common

# Download and verify before anything of an existing installation is touched.
step "release ${version}"
program="${work}/limes"
download() {
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 --output "$2" "$1" \
    || die "cannot download $1 (is version ${version} released?)"
}
if [[ -n "${binary}" ]]; then
  cp -- "${binary}" "${program}"
else
  download "${REPOSITORY}/releases/download/v${version}/${ASSET}" "${program}"
  if [[ -z "${sha256}" ]]; then
    download "${REPOSITORY}/releases/download/v${version}/SHA256SUMS" "${work}/SHA256SUMS"
    sha256="$(awk -v asset="${ASSET}" '$2 == asset { print $1 }' "${work}/SHA256SUMS")"
  fi
fi
[[ "${sha256}" =~ ^[0-9a-f]{64}$ ]] || die "the checksum must be 64 lowercase hex digits"
echo "${sha256}  ${program}" | sha256sum --check --strict --status || die "checksum mismatch for ${ASSET}"

step "service user and directories"
getent passwd limes >/dev/null \
  || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin limes
install -d -m 0755 "${PREFIX}" "${PREFIX}/bin"
install -d -m 0750 -o root -g limes "${ETC}"
# Root writes into the state directory, so the service user must not be able to redirect it with a symlink. The parent
# is taken over first: after that the service user can no longer replace its entries.
[[ ! -L "${STATE}" ]] || die "${STATE} is a symlink"
install -d -m 0750 -o root -g limes "${STATE}"
for directory in "${STATE}/geoip" "${STATE}/work"; do
  [[ ! -L "${directory}" ]] || die "${directory} is a symlink"
done
install -d -m 0750 -o root -g limes "${STATE}/geoip"
[[ -z "$(find "${STATE}/geoip" -type l)" ]] || die "there is a symlink in ${STATE}/geoip"
chown -R -h root:limes "${STATE}/geoip"
install -d -m 0700 -o limes -g limes "${STATE}/work"

# The scanner pins are the ARG lines of the checkout's Dockerfile, the same list the image is built from.
step "scanner tools"
pins=()
while IFS= read -r line; do pins+=("${line}"); done \
  < <(sed -nE 's/^ARG ([A-Z_]+_(VERSION|SHA256)=[0-9a-z.-]+)$/\1/p' "${checkout}/Dockerfile" | grep -v '^NMAP_')
stamp="$(cd "${checkout}" && { printf '%s\n' "${pins[@]}"; cat scripts/fetch-tools.sh scripts/*.awk scripts/allow* scripts/denied* scripts/gated* scripts/network-templates.txt scripts/nuclei-user.crt scripts/oob-templates.*; } | sha256sum)"
# Built beside the installed tools now, so a failed download changes nothing; swapped in once the services are stopped.
new_tools=""
if [[ -f "${PREFIX}/tools/.stamp" && "$(<"${PREFIX}/tools/.stamp")" == "${stamp}" ]]; then
  echo "already up to date"
else
  new_tools="${PREFIX}/tools.new"
  rm -rf "${new_tools}"
  env "${pins[@]}" bash "${checkout}/scripts/fetch-tools.sh" "${new_tools}"
  chown -R root:root "${new_tools}"
  chmod -R a+rX,go-w "${new_tools}"
  echo "${stamp}" >"${new_tools}/.stamp"
fi

# A database_url file that this script did not write points at the operator's own database: leave PostgreSQL alone.
readonly url_file="${ETC}/database_url"
ours='^postgres://limes:([0-9a-f]{48})@127\.0\.0\.1:([0-9]+)/limes$'
url=""
if [[ -f "${url_file}" ]]; then url="$(<"${url_file}")"; fi
if [[ -z "${url}" || "${url}" =~ ${ours} ]]; then
  step "PostgreSQL ${PG_MINIMUM} or newer"
  # Clusters that are new enough, as "version name port".
  clusters() { pg_lsclusters --no-header | awk -v min="${PG_MINIMUM}" '$1+0 >= min { print $1, $2, $3 }'; }
  if [[ "${url}" =~ ${ours} ]]; then
    # An installation stays on its own cluster, also when a newer one has appeared since.
    password="${BASH_REMATCH[1]}" pg_port="${BASH_REMATCH[2]}"
    cluster="$(clusters | awk -v port="${pg_port}" '$3 == port')"
    [[ -n "${cluster}" ]] \
      || die "no PostgreSQL ${PG_MINIMUM}+ cluster on port ${pg_port}, the one in ${url_file} (see pg_lsclusters)"
  else
    password="$(openssl rand -hex 24)"
    highest() { clusters | awk '$2 == "main"' | sort -rn | head -n 1; }
    cluster="$(highest)"
    if [[ -z "${cluster}" ]]; then
      # The distribution's own server: 15 (Debian 12), 16 (Ubuntu 24.04) or newer.
      apt-get install -y -q postgresql
      cluster="$(highest)"
      [[ -n "${cluster}" ]] || die "no PostgreSQL ${PG_MINIMUM}+ cluster: create one with pg_createcluster <version> main --start"
    fi
  fi
  read -r pg_version pg_cluster pg_port <<<"${cluster}"
  systemctl enable --now "postgresql@${pg_version}-${pg_cluster}.service"
  # On stdin, so the password is never in a process argument list.
  as_postgres() { (cd / && runuser -u postgres -- psql -p "${pg_port}" -v ON_ERROR_STOP=1 -q -At); }
  [[ -n "$(as_postgres <<<"SELECT 1 FROM pg_roles WHERE rolname = 'limes'")" ]] \
    || as_postgres <<<"CREATE ROLE limes LOGIN"
  # The statement holds the password: keep it out of the server log, also when it fails.
  as_postgres <<SQL
SET log_statement = 'none';
SET log_min_duration_statement = -1;
SET log_min_duration_sample = -1;
SET log_transaction_sample_rate = 0;
SET log_min_error_statement = 'panic';
ALTER ROLE limes PASSWORD '${password}';
SQL
  [[ -n "$(as_postgres <<<"SELECT 1 FROM pg_database WHERE datname = 'limes'")" ]] \
    || as_postgres <<<"CREATE DATABASE limes OWNER limes"
  (umask 077 && printf 'postgres://limes:%s@127.0.0.1:%s/limes\n' "${password}" "${pg_port}" >"${url_file}.new")
  mv -f "${url_file}.new" "${url_file}"
else
  echo "==> using the database in ${url_file} (PostgreSQL ${PG_MINIMUM}+ is required)"
fi

step "secrets and configuration"
# Written beside the file and renamed, so an interrupted run leaves no partial key. An empty file is not a key.
if [[ ! -s "${ETC}/secret_key" ]]; then
  (umask 077 && openssl rand -base64 32 >"${ETC}/secret_key.new")
  mv -f "${ETC}/secret_key.new" "${ETC}/secret_key"
fi
chown root:limes "${ETC}/secret_key" "${url_file}"
chmod 0640 "${ETC}/secret_key" "${url_file}"
if [[ ! -f "${ETC}/limes.env" ]]; then
  cat >"${ETC}/limes.env" <<CONFIG
# Read by the Limes services. Variables: docs/configuration.md. Restart after a change:
#   systemctl restart limes-web limes-worker
DATABASE_URL_FILE=${url_file}
LIMES_SECRET_KEY_FILE=${ETC}/secret_key
LIMES_BIND=127.0.0.1:8080
LIMES_ALLOWED_HOSTS=${allowed_hosts}
LIMES_COOKIE_SECURE=false
LIMES_TOOLS_DIR=${PREFIX}/tools
LIMES_WORK_DIR=${STATE}/work
LIMES_GEOIP_DIR=${STATE}/geoip
CONFIG
elif [[ -n "${hosts_given}" ]]; then
  echo "warning: --allowed-hosts is ignored, ${ETC}/limes.env exists: set LIMES_ALLOWED_HOSTS there" >&2
fi
chown root:limes "${ETC}/limes.env"
chmod 0640 "${ETC}/limes.env"

step "program and services"
systemctl stop limes-web.service limes-worker.service limes-migrate.service 2>/dev/null || true
install -m 0755 "${program}" "${PREFIX}/bin/limes"
if [[ -n "${new_tools}" ]]; then
  rm -rf "${PREFIX}/tools"
  mv "${new_tools}" "${PREFIX}/tools"
fi
ln -sfn /usr/bin/nmap "${PREFIX}/tools/nmap"
# Runs the program as the service user with the services' settings.
cat >/usr/local/sbin/limesctl <<'CTL'
#!/bin/sh
# limesctl <limes arguments>, for example: limesctl admin create-user --username admin --global-admin
if [ -t 0 ]; then io=--pty; else io=--pipe; fi
exec systemd-run "$io" --wait --collect --quiet -p User=limes -p Group=limes \
  -p EnvironmentFile=/etc/limes/limes.env /opt/limes/bin/limes "$@"
CTL
chmod 0755 /usr/local/sbin/limesctl
for unit in migrate web worker; do
  install -m 0644 "${checkout}/deploy/systemd/limes-${unit}.service" /etc/systemd/system/
done
# The worker unit denies link-local addresses (cloud metadata). A name server on one, as some networks announce,
# has to stay reachable; the metadata address itself is never opened.
dropin=/etc/systemd/system/limes-worker.service.d
rm -f "${dropin}/local-dns.conf"
while read -r resolver; do
  if [[ "${resolver}" == 169.254.169.254 ]]; then
    echo "warning: ${resolver} is the name server and the metadata address, which the worker may not reach:" \
      "use a local resolver such as systemd-resolved" >&2
    continue
  fi
  install -d -m 0755 "${dropin}"
  [[ -f "${dropin}/local-dns.conf" ]] || echo "[Service]" >"${dropin}/local-dns.conf"
  echo "IPAddressAllow=${resolver}" >>"${dropin}/local-dns.conf"
done < <(awk '$1 == "nameserver" && (index($2, "169.254.") == 1 || tolower($2) ~ /^fe[89ab][0-9a-f]:/) {
  sub(/%.*/, "", $2); print $2 }' /etc/resolv.conf)
systemctl daemon-reload
systemctl enable --quiet limes-web.service limes-worker.service
systemctl start limes-web.service limes-worker.service \
  || die "the services did not start; see: journalctl -u limes-migrate -u limes-web -u limes-worker"
# A simple service counts as started before it has read its settings; give it a moment to fail.
sleep 3
systemctl is-active --quiet limes-web.service limes-worker.service \
  || die "a service stopped again; see: journalctl -u limes-web -u limes-worker"

cat <<DONE

Limes ${version} is installed. Create the first account:
  sudo limesctl admin create-user --username admin --global-admin
Then open http://127.0.0.1:8080
Back up ${ETC}/secret_key: stored secrets cannot be recovered without it.
Optional, for country, network and provider tags (install jq for the provider ranges), monthly:
  sudo ${checkout}/scripts/fetch-geoip.sh ${STATE}/geoip; sudo systemctl restart limes-web limes-worker
DONE
