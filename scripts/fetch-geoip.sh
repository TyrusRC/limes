#!/usr/bin/env bash
# Downloads the DB-IP Lite country and ASN databases for the IPs view. DB-IP publishes a new file every month and
# keeps only the recent ones, so this takes the current month's (or the one before) instead of a pinned version:
# the download is checked by TLS, by being a readable gzip file and by holding a MaxMind-format database, not by a
# fixed checksum. Run it monthly.
#
# Usage: scripts/fetch-geoip.sh [destination-directory]   (default ./geoip)
#
# Data: https://db-ip.com, licensed CC BY 4.0. Limes shows the attribution wherever it shows the data.
#
# Also writes cloud-ranges.tsv (needs jq) from the address ranges AWS, Google Cloud, Azure, Oracle Cloud,
# Cloudflare, DigitalOcean, Linode, Vultr and Fastly publish about themselves. Those lists are published for
# firewalls and are downloaded by you from their owners; Limes does not redistribute them. When a list cannot be
# downloaded, its ranges of the run before are kept and the script exits with an error after writing everything else.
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
    # A download that is not a database must not replace the good copy: every MaxMind-format file holds the marker.
    if curl --fail --silent --show-error --location --proto '=https' --max-time 600 --output "${work}/${kind}.gz" "${url}" &&
      gzip -dc "${work}/${kind}.gz" >"${work}/${kind}.mmdb" &&
      [[ -s "${work}/${kind}.mmdb" ]] &&
      LC_ALL=C grep -qaF $'\xab\xcd\xefMaxMind.com' "${work}/${kind}.mmdb"; then
      fetched="${month}"
      break
    fi
  done
  if [[ -z "${fetched}" ]]; then
    echo "error: no usable ${kind} database for ${this_month} or ${last_month}; any earlier one is kept" >&2
    exit 1
  fi
  chmod 0644 "${work}/${kind}.mmdb"
  mv "${work}/${kind}.mmdb" "${destination}/${kind}.mmdb"
  echo "${destination}/${kind}.mmdb (${fetched})"
done

if ! command -v jq >/dev/null; then
  echo "warning: jq is not installed: cloud provider ranges were not fetched" >&2
  exit 0
fi

get() {
  curl --fail --silent --show-error --location --proto '=https' --max-time 120 "$1"
}
aws() { get https://ip-ranges.amazonaws.com/ip-ranges.json | jq -r '(.prefixes[].ip_prefix), (.ipv6_prefixes[].ipv6_prefix)'; }
gcp() { get https://www.gstatic.com/ipranges/cloud.json | jq -r '.prefixes[] | .ipv4Prefix // .ipv6Prefix'; }
azure() {
  # The file name changes every week; its download page links the current one.
  local url
  url="$(get 'https://www.microsoft.com/en-us/download/details.aspx?id=56519' |
    grep -oE 'https://download\.microsoft\.com/[^"]+ServiceTags_Public_[0-9]+\.json' | sed -n 1p)"
  [[ -n "${url}" ]] && get "${url}" | jq -r '.values[] | select(.name == "AzureCloud") | .properties.addressPrefixes[]'
}
oracle() { get https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json | jq -r '.regions[].cidrs[].cidr'; }
cloudflare() { get https://www.cloudflare.com/ips-v4 && echo && get https://www.cloudflare.com/ips-v6; }
digitalocean() { get https://digitalocean.com/geo/google.csv | cut -d, -f1; }
linode() { get https://geoip.linode.com/ | grep -v '^#' | cut -d, -f1; }
vultr() { get 'https://geofeed.constant.com/?text' | cut -d, -f1; }
fastly() { get https://api.fastly.com/public-ip-list | jq -r '.addresses[], .ipv6_addresses[]'; }

: >"${work}/ranges.tsv"
failed=()
previous="${destination}/cloud-ranges.tsv"
for provider in aws gcp azure oracle cloudflare digitalocean linode vultr fastly; do
  if "${provider}" >"${work}/list" && grep -E '^[0-9a-fA-F.:]+/[0-9]+\s*$' "${work}/list" | tr -d '\r' >"${work}/cidrs"; then
    awk -v provider="${provider}" '{ print $1 "\t" provider }' "${work}/cidrs" | sort -u >>"${work}/ranges.tsv"
  else
    failed+=("${provider}")
    # Leaving the provider out would remove its tags at the next scans.
    if [[ -f "${previous}" ]]; then
      awk -F '\t' -v provider="${provider}" '$2 == provider' "${previous}" >>"${work}/ranges.tsv"
    fi
  fi
done
# With nothing fetched and nothing from before there is no file to write.
if [[ -s "${work}/ranges.tsv" ]]; then
  chmod 0644 "${work}/ranges.tsv"
  mv "${work}/ranges.tsv" "${previous}"
  echo "${previous} ($(wc -l <"${previous}") ranges)"
fi
if ((${#failed[@]})); then
  echo "error: no new ranges for: ${failed[*]}. Any earlier ranges of these were kept; everything else is up to" \
    "date. Run the script again later." >&2
  exit 1
fi
