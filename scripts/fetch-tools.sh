#!/usr/bin/env bash
# Downloads the scanner binaries into one directory, verifying the SHA-256 of every download.
#
# Usage: scripts/fetch-tools.sh <destination-directory>
#
# For each tool NAME in subfinder dnsx httpx katana gau vigil groma the environment must provide
# <NAME>_VERSION and <NAME>_SHA256 (the checksum of the linux/amd64 release asset). The script refuses to run
# if any of them is missing, empty or not a 64-digit hex checksum: there are no defaults on purpose.
# nmap (the optional fallback for services groma cannot identify) is a distribution package installed by the
# Dockerfile, not fetched here. The Dockerfile passes them as build arguments; see "Refreshing pinned versions" in docs/operations.md.
set -euo pipefail

readonly DESTINATION="${1:?usage: fetch-tools.sh <destination-directory>}"
readonly TOOLS=(subfinder dnsx httpx katana gau vigil groma)

if [[ "$(uname -m)" != "x86_64" ]]; then
  echo "error: the pinned checksums are for linux/amd64 assets only (this is $(uname -m))" >&2
  exit 1
fi

for tool in "${TOOLS[@]}"; do
  upper="${tool^^}"
  version_name="${upper}_VERSION"
  sha_name="${upper}_SHA256"
  if [[ -z "${!version_name:-}" || -z "${!sha_name:-}" ]]; then
    echo "error: ${version_name} and ${sha_name} are REQUIRED" >&2
    exit 1
  fi
  if [[ ! "${!version_name}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: ${version_name} must look like 1.2.3 (no leading v)" >&2
    exit 1
  fi
  if [[ ! "${!sha_name}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: ${sha_name} must be 64 lowercase hex digits" >&2
    exit 1
  fi
done

mkdir -p "${DESTINATION}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# fetch <name> <url> <asset-file-name>: download, verify, leave the file in ${work}.
fetch() {
  local name="$1" url="$2" asset="$3" sha_name
  sha_name="${name^^}_SHA256"
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
    --retry 3 --output "${work}/${asset}" "${url}"
  echo "${!sha_name}  ${work}/${asset}" | sha256sum --check --strict --status \
    || { echo "error: checksum mismatch for ${asset}" >&2; exit 1; }
}

github="https://github.com"
for tool in subfinder dnsx httpx katana; do
  version_name="${tool^^}_VERSION"
  version="${!version_name}"
  asset="${tool}_${version}_linux_amd64.zip"
  fetch "${tool}" "${github}/projectdiscovery/${tool}/releases/download/v${version}/${asset}" "${asset}"
  unzip -q -j -o "${work}/${asset}" "${tool}" -d "${DESTINATION}"
done

asset="gau_${GAU_VERSION}_linux_amd64.tar.gz"
fetch gau "${github}/lc/gau/releases/download/v${GAU_VERSION}/${asset}" "${asset}"
tar -xzf "${work}/${asset}" -C "${DESTINATION}" gau

fetch vigil "${github}/TyrusRC/vigil/releases/download/v${VIGIL_VERSION}/vigil-linux-amd64" "vigil-linux-amd64"
install -m 0755 "${work}/vigil-linux-amd64" "${DESTINATION}/vigil"

# groma publishes a bare linux/amd64 binary and a `.sha256` file next to it; the pinned checksum is that file's content.
fetch groma "${github}/TyrusRC/groma/releases/download/v${GROMA_VERSION}/groma_linux_amd64" "groma_linux_amd64"
install -m 0755 "${work}/groma_linux_amd64" "${DESTINATION}/groma"

chmod 0755 "${DESTINATION}"/*
for tool in "${TOOLS[@]}"; do
  test -x "${DESTINATION}/${tool}" || { echo "error: ${tool} missing after extraction" >&2; exit 1; }
done
echo "fetched: ${TOOLS[*]}"
