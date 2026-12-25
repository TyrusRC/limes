#!/usr/bin/env bash
# Leaves in the bundle only the reviewed out-of-band templates of a list (oob-templates.txt).
#
# Usage: oob-templates.sh LIST BUNDLE_DIRECTORY
#
# A template that names interactsh is deleted unless it is, byte for byte, one of the list at its listed path. Fails if
# a listed template is missing or changed, or if an unlisted one is still there afterwards.
set -euo pipefail
list="$(realpath "$1")"
bundle="$(realpath "$2")"
entries="$(grep -E '^[0-9a-f]{64}  http/[A-Za-z0-9/_.-]+\.yaml$' "${list}")"
(cd "${bundle}" && sha256sum --check --quiet <<<"${entries}")

# The `sha256sum` lines of every template of the bundle that names interactsh. grep fails when there is none.
waiting() {
  (cd "${bundle}" && { grep -rliZ --include='*.yaml' --include='*.yml' interactsh . || [[ $? -eq 1 ]]; } \
    | xargs -0 -r sha256sum | sed 's#  \./#  #')
}
unlisted() { waiting | grep -vxF -e "${entries}" || [[ $? -eq 1 ]]; }

unlisted | while read -r _ path; do rm -- "${bundle}/${path}"; done
left="$(unlisted)"
if [[ -n "${left}" ]]; then echo "error: unreviewed out-of-band templates remain: ${left}" >&2; exit 1; fi
