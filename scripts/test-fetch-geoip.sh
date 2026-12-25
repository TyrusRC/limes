#!/usr/bin/env bash
# Tests fetch-geoip.sh with a stubbed curl and jq: nothing is downloaded.
#
# Usage: scripts/test-fetch-geoip.sh
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/fetch-geoip.sh"
temporary="$(mktemp -d)"
trap 'rm -rf "${temporary}"' EXIT
stubs="${temporary}/bin"
data="${temporary}/geoip"
mkdir "${stubs}"

# The stub answers every provider with one range in plain text, so jq only has to pass it through. A URL matching
# FAIL_URL fails; DATABASE is what a database download holds.
cat >"${stubs}/curl" <<'STUB'
#!/usr/bin/env bash
output=""
while (($#)); do
  case "$1" in
    --output) output="$2"; shift ;;
    https://*) url="$1" ;;
  esac
  shift
done
[[ -n "${FAIL_URL:-}" && "${url}" == *"${FAIL_URL}"* ]] && exit 22
case "${url}" in
  *.mmdb.gz) printf '%b' "${DATABASE}" | gzip >"${output}" ;;
  *details.aspx*) echo 'https://download.microsoft.com/x/ServiceTags_Public_20260101.json' ;;
  *) echo "${RANGE}" ;;
esac
STUB
printf '#!/bin/sh\nexec cat\n' >"${stubs}/jq"
chmod +x "${stubs}/curl" "${stubs}/jq"

fetch() {
  PATH="${stubs}:${PATH}" bash "${script}" "${data}" >"${temporary}/log" 2>&1
}
fail() {
  echo "FAIL: $1" >&2
  cat "${temporary}/log" >&2
  exit 1
}
holds() {
  grep -qxF "$(printf '%s\t%s' "$1" "$2")" "${data}/cloud-ranges.tsv" || fail "expected $1 for $2"
}

export DATABASE='one \xab\xcd\xefMaxMind.com' RANGE='198.51.100.0/24'
fetch || fail "a complete run"
holds 198.51.100.0/24 aws
holds 198.51.100.0/24 linode

export RANGE='203.0.113.0/24' FAIL_URL='amazonaws.com'
if fetch; then fail "a failed provider must be an error"; fi
grep -q 'no new ranges for: aws' "${temporary}/log" || fail "the message names the provider"
holds 198.51.100.0/24 aws
holds 203.0.113.0/24 linode
[[ "$(grep -c 'linode$' "${data}/cloud-ranges.tsv")" == 1 ]] || fail "the other providers are replaced"

unset FAIL_URL
cp "${data}/country.mmdb" "${temporary}/good.mmdb"
for bad in '' '<html>busy</html>'; do
  export DATABASE="${bad}"
  if fetch; then fail "a download that is no database must be an error"; fi
  cmp -s "${data}/country.mmdb" "${temporary}/good.mmdb" || fail "the good database is kept"
done
echo "ok"
