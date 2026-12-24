#!/usr/bin/env bash
# Takes the reviewed templates of a list (allowed-templates.txt) off the list of dropped ones.
#
# Usage: allow-templates.sh LIST TEMPLATES_DIRECTORY DROPPED_FILE
#
# Fails if a listed template is missing or is not the file that was reviewed.
set -euo pipefail
list="$(realpath "$1")"
templates="$2"
dropped="$3"
entries="$(grep -E '^[0-9a-f]{64}  http/[A-Za-z0-9/_.-]+\.yaml$' "${list}")"
(cd "${templates}" && sha256sum --check --quiet <<<"${entries}")
allowed="$(awk -v root="${templates}" '{ print root "/" $2 }' <<<"${entries}")"
# grep fails when nothing is left, which is fine.
grep -vxF -e "${allowed}" "${dropped}" >"${dropped}.kept" || [[ $? -eq 1 ]]
mv "${dropped}.kept" "${dropped}"
