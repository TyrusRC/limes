#!/usr/bin/env bash
# Downloads the DB-IP Lite country and ASN databases for the IPs view. DB-IP publishes a new file every month and
# keeps only the recent ones, so this takes the current month's (or the one before) instead of a pinned version:
# the download is checked by TLS and by being a readable gzip file, not by a fixed checksum. Run it monthly.
#
# Usage: scripts/fetch-geoip.sh [destination-directory]   (default ./geoip)
#
# Data: https://db-ip.com, licensed CC BY 4.0. Limes shows the attribution wherever it shows the data.
set -euo pipefail

destination="${1:-geoip}"
mkdir -p "${destination}"
# The server runs as another user and must be able to enter the directory.
chmod 0755 "${destination}"
# Inside the destination, so that the final move replaces a database atomically.
work="$(mktemp -d "${destination}/.fetch.XXXXXX")"
trap 'rm -rf "${work}"' EXIT

this_month="$(date -u +%Y-%m)"
last_month="$(date -u -d "$(date -u +%Y-%m-15) -1 month" +%Y-%m)"

for kind in country asn; do
  fetched=""
  for month in "${this_month}" "${last_month}"; do
    url="https://download.db-ip.com/free/dbip-${kind}-lite-${month}.mmdb.gz"
    if curl --fail --silent --show-error --location --proto '=https' --max-time 600 --output "${work}/${kind}.gz" "${url}"; then
      fetched="${month}"
      break
    fi
  done
  if [[ -z "${fetched}" ]]; then
    echo "error: no ${kind} database for ${this_month} or ${last_month}" >&2
    exit 1
  fi
  gzip -dc "${work}/${kind}.gz" >"${work}/${kind}.mmdb"
  chmod 0644 "${work}/${kind}.mmdb"
  mv "${work}/${kind}.mmdb" "${destination}/${kind}.mmdb"
  echo "${destination}/${kind}.mmdb (${fetched})"
done
