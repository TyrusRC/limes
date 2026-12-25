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
# Payload lists and the like are not pinned, so none of them may name a callback server.
other="$(cd "${bundle}" && { grep -rli --exclude='*.yaml' --exclude='*.yml' interactsh . || [[ $? -eq 1 ]]; })"
if [[ -n "${other}" ]]; then echo "error: files other than templates mention interactsh: ${other}" >&2; exit 1; fi
# The reviewed ones get a folder of their own, which only the separate out-of-band pass runs.
waiting | while read -r _ path; do
  mkdir -p "${bundle}/oob/$(dirname "${path}")"
  mv "${bundle}/${path}" "${bundle}/oob/${path}"
done
# Without this file the worker uses no out-of-band server: an older bundle still holds unreviewed templates.
: >"${bundle}/.oob-reviewed"
