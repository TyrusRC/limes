#!/usr/bin/env bash
# Downloads the scanner binaries into one directory, verifying the SHA-256 of every download.
#
# Usage: scripts/fetch-tools.sh <destination-directory>
#
# For each NAME in subfinder dnsx httpx katana gau vigil groma nuclei nuclei_templates the environment must provide
# <NAME>_VERSION and <NAME>_SHA256 (the checksum of the linux/amd64 release asset). The script refuses to run
# if any of them is missing, empty or not a 64-digit hex checksum: there are no defaults on purpose.
# nmap (the optional fallback for services groma cannot identify) is a distribution package installed by the
# Dockerfile, not fetched here. The Dockerfile passes them as build arguments; see "Refreshing pinned versions" in docs/operations.md.
# CUSTOM_TEMPLATES_VERSION (the release tag of TyrusRC/custom-nuclei-templates) and CUSTOM_TEMPLATES_SHA256 pin the
# signed templates of that release; nuclei-user.crt next to this script verifies them at scan time.
set -euo pipefail

# Absolute: parts of this script change directory.
DESTINATION="$(realpath -m -- "${1:?usage: fetch-tools.sh <destination-directory>}")"
readonly DESTINATION
readonly TOOLS=(subfinder dnsx httpx katana gau vigil groma nuclei)

if [[ "$(uname -m)" != "x86_64" ]]; then
  echo "error: the pinned checksums are for linux/amd64 assets only (this is $(uname -m))" >&2
  exit 1
fi

for tool in "${TOOLS[@]}" nuclei_templates; do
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

if [[ ! "${CUSTOM_TEMPLATES_VERSION:-}" =~ ^signed-[0-9]{8}-[0-9a-f]{12}$ ]]; then
  echo "error: CUSTOM_TEMPLATES_VERSION is REQUIRED and looks like signed-20260101-0123456789ab" >&2
  exit 1
fi
if [[ ! "${CUSTOM_TEMPLATES_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "error: CUSTOM_TEMPLATES_SHA256 is REQUIRED and must be 64 lowercase hex digits" >&2
  exit 1
fi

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
for tool in subfinder dnsx httpx katana nuclei; do
  version_name="${tool^^}_VERSION"
  version="${!version_name}"
  asset="${tool}_${version}_linux_amd64.zip"
  fetch "${tool}" "${github}/projectdiscovery/${tool}/releases/download/v${version}/${asset}" "${asset}"
  unzip -q -j -o "${work}/${asset}" "${tool}" -d "${DESTINATION}"
done

asset="gau_${GAU_VERSION}_linux_amd64.tar.gz"
fetch gau "${github}/lc/gau/releases/download/v${GAU_VERSION}/${asset}" "${asset}"
tar --no-same-owner -xzf "${work}/${asset}" -C "${DESTINATION}" gau

fetch vigil "${github}/TyrusRC/vigil/releases/download/v${VIGIL_VERSION}/vigil-linux-amd64" "vigil-linux-amd64"
install -m 0755 "${work}/vigil-linux-amd64" "${DESTINATION}/vigil"

# groma publishes a bare linux/amd64 binary and a `.sha256` file next to it; the pinned checksum is that file's content.
fetch groma "${github}/TyrusRC/groma/releases/download/v${GROMA_VERSION}/groma_linux_amd64" "groma_linux_amd64"
install -m 0755 "${work}/groma_linux_amd64" "${DESTINATION}/groma"

asset="signed-templates.tar.gz"
fetch custom_templates "${github}/TyrusRC/custom-nuclei-templates/releases/download/${CUSTOM_TEMPLATES_VERSION}/${asset}" "${asset}"
custom="${work}/custom"
mkdir -p "${custom}"
tar -xzf "${work}/${asset}" -C "${custom}" --no-same-owner

# The web, dns and ssl templates of nuclei and the payload lists they read. Only web templates
# whose every request goes to the probed service are kept (unsafe-templates.awk names the others): they could contact
# another port or, with the scan identity attached, another host. Templates their own project marks as weak
# (.nuclei-ignore) go too. The files are not edited, so their signatures stay valid.
asset="nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.tar.gz"
fetch nuclei_templates "${github}/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz" "${asset}"
templates="${work}/nuclei-templates-${NUCLEI_TEMPLATES_VERSION}"
tar --no-same-owner -xzf "${work}/${asset}" -C "${work}"
# Every part a scan level can run (crates/limes-pipeline/src/nuclei_stage.rs).
parts=(http/{cnvd,cves,exposed-panels,exposures,iot,miscellaneous,misconfiguration,takeovers,technologies,vulnerabilities})
find "${parts[@]/#/${templates}/}" -type f -name '*.yaml' -print0 \
  | LC_ALL=C xargs -0 awk -f "$(dirname "$0")/unsafe-templates.awk" >"${work}/dropped-templates"
# A few reviewed templates the filter cannot classify, each pinned by content.
bash "$(dirname "$0")/allow-templates.sh" "$(dirname "$0")/allowed-templates.txt" "${templates}" "${work}/dropped-templates"
# dns and ssl templates that could ask about anything but their target (protocol-templates.awk). Raw network and
# javascript templates are not shipped.
protocols=(dns ssl)
for protocol in "${protocols[@]}"; do
  find "${templates}/${protocol}" -type f -name '*.yaml' -print0 \
    | LC_ALL=C xargs -0 awk -v protocol="${protocol}" -f "$(dirname "$0")/protocol-templates.awk" \
      >>"${work}/dropped-templates"
done
parts+=("${protocols[@]}")
# The reviewed templates with side effects go to their own folder, which no level's directories include
# (gated-templates.txt). Each must still be there under its id and ask only the service it is given.
gated="${work}/gated"
mkdir -p "${gated}"
while read -r id path; do
  [[ -z "${id}" || "${id}" == "#"* ]] && continue
  grep -qx "id: ${id}" "${templates}/${path}" || { echo "error: gated template ${id} is not at ${path}" >&2; exit 1; }
  [[ -z "$(LC_ALL=C awk -f "$(dirname "$0")/unsafe-templates.awk" "${templates}/${path}")" ]] \
    || { echo "error: gated template ${id} could contact another service" >&2; exit 1; }
  cp "${templates}/${path}" "${gated}/${id}.yaml"
done <"$(dirname "$0")/gated-templates.txt"
# Network templates: only the reviewed ones (network-templates.txt), pinned by content.
network_list="$(realpath "$(dirname "$0")/network-templates.txt")"
network_entries="$(grep -E '^[0-9a-f]{64}  network/[A-Za-z0-9/_.-]+\.yaml$' "${network_list}")"
(cd "${templates}" && sha256sum --check --quiet <<<"${network_entries}")
mapfile -t network_paths < <(awk '{ print $2 }' <<<"${network_entries}")
[[ -z "$(cd "${templates}" && LC_ALL=C awk -v ids="$(dirname "${network_list}")/denied-templates.txt" \
  -f "$(dirname "${network_list}")/intrusive-templates.awk" "${network_paths[@]}")" ]] \
  || { echo "error: a reviewed network template is of an excluded kind" >&2; exit 1; }
# The custom templates: web ones only, which ask nothing but the probed service.
find "${custom}/templates" -type f -name '*.yaml' -print0 \
  | LC_ALL=C xargs -0 awk -f "$(dirname "$0")/unsafe-templates.awk" >>"${work}/dropped-templates"
# Whatever changes or runs something on a target never ships otherwise.
find "${parts[@]/#/${templates}/}" "${custom}/templates" -type f -name '*.yaml' -print0 \
  | LC_ALL=C xargs -0 awk -v ids="$(dirname "$0")/denied-templates.txt" -f "$(dirname "$0")/intrusive-templates.awk" \
    >>"${work}/dropped-templates"
sed -nE "s#^ *- *((http|dns|ssl)/[A-Za-z0-9/_.-]*\.yaml) *\$#${templates}/\1#p" "${templates}/.nuclei-ignore" >>"${work}/dropped-templates"
xargs -r rm -f -- <"${work}/dropped-templates"
bundle="${DESTINATION}/nuclei-templates"
mkdir -p "${bundle}/http"
for part in "${parts[@]}"; do
  cp -r "${templates}/${part}" "${bundle}/$(dirname "${part}")/"
done
# A finding names only its template's id, so one id must not mean checks of two protocols.
# The reviewed network templates, in one folder per port they declare: a run gives nuclei only targets with that port.
for path in "${network_paths[@]}"; do
  ports="$(sed -nE 's/^ *port: *"?([0-9,]+)"? *$/\1/p' "${templates}/${path}" | tr ',' '\n' | sort -un)"
  [[ -n "${ports}" ]] || { echo "error: network template ${path} declares no port" >&2; exit 1; }
  for port in ${ports}; do
    install -D -m 0644 "${templates}/${path}" "${bundle}/network/${port}/$(basename "${path}")"
  done
done
protocols+=(network)
(cd "${custom}/templates" && find . -type f -name '*.yaml' -exec install -D -m 0644 {} "${bundle}/custom/{}" \;)
cp "$(dirname "$0")/nuclei-user.crt" "${bundle}/"
duplicate="$(for protocol in http "${protocols[@]}"; do
  find "${bundle}/${protocol}" -type f -name '*.yaml' -exec sed -n 's/^id: *//p' {} + | tr '[:upper:]' '[:lower:]' | sort -u
done | sort | uniq -d)"
if [[ -n "${duplicate}" ]]; then echo "error: template ids used by two protocols: ${duplicate}" >&2; exit 1; fi
cp -r "${gated}" "${bundle}/"
# A finding names only its template's id, so a custom template must not share one with an official one.
ids_of() { find "$@" -type f -name '*.yaml' -exec sed -n 's/^id: *//p' {} + | tr 'A-Z' 'a-z' | sort -u; }
duplicate="$(comm -12 <(ids_of "${bundle}/custom") <(ids_of "${bundle}/http" "${bundle}/gated" "${bundle}/network" "${bundle}/dns" "${bundle}/ssl"))"
if [[ -n "${duplicate}" ]]; then echo "error: custom template ids already used: ${duplicate}" >&2; exit 1; fi
# Of the templates that wait for a callback, only the reviewed ones stay.
bash "$(dirname "$0")/oob-templates.sh" "$(dirname "$0")/oob-templates.txt" "${bundle}"
cp "${templates}/LICENSE.md" "${bundle}/"
grep -rhoE 'helpers/(payloads|wordlists)/[A-Za-z0-9_.-]+' "${bundle}" | sort -u | while read -r helper; do
  if [[ -f "${templates}/${helper}" ]]; then install -D -m 0644 "${templates}/${helper}" "${bundle}/${helper}"; fi
done
chmod -R u=rwX,go=rX "${bundle}"
echo "nuclei templates: $(find "${bundle}" -name '*.yaml' | wc -l) kept, $(sort -u "${work}/dropped-templates" | wc -l) dropped"

for tool in "${TOOLS[@]}"; do
  chmod 0755 "${DESTINATION}/${tool}"
  test -x "${DESTINATION}/${tool}" || { echo "error: ${tool} missing after extraction" >&2; exit 1; }
done
echo "fetched: ${TOOLS[*]}"
