#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SHARED_CSS="${ROOT_DIR}/samples/shared/demo-a11y.css"

if [[ ! -f "${SHARED_CSS}" ]]; then
  echo "ERROR: shared accessibility stylesheet not found: ${SHARED_CSS}" >&2
  exit 1
fi

TARGETS=(
  "${ROOT_DIR}/samples/ard-search/web/demo-a11y.css"
  "${ROOT_DIR}/site/ard/demo/demo-a11y.css"
)

drift=0
for target in "${TARGETS[@]}"; do
  rel="${target#"${ROOT_DIR}/"}"
  if [[ ! -f "${target}" ]]; then
    echo "DRIFT: missing synced copy: ${rel}" >&2
    drift=1
    continue
  fi
  if ! cmp -s "${SHARED_CSS}" "${target}"; then
    echo "DRIFT: ${rel} diverges from samples/shared/demo-a11y.css" >&2
    diff -u "${SHARED_CSS}" "${target}" >&2 || true
    drift=1
  fi
done

declare -a ASSET_PAIRS=(
  "samples/ard-search/web/styles.css:site/ard/demo/styles.css"
  "samples/ard-search/web/app.js:site/ard/demo/app.js"
)

for pair in "${ASSET_PAIRS[@]}"; do
  src="${ROOT_DIR}/${pair%%:*}"
  dst="${ROOT_DIR}/${pair##*:}"
  if [[ ! -f "${dst}" ]]; then
    echo "DRIFT: missing synced copy: ${pair##*:}" >&2
    drift=1
    continue
  fi
  if ! cmp -s "${src}" "${dst}"; then
    echo "DRIFT: ${pair##*:} diverges from ${pair%%:*}" >&2
    diff -u "${src}" "${dst}" >&2 || true
    drift=1
  fi
done

if [[ "${drift}" -ne 0 ]]; then
  echo "ERROR: demo asset drift detected. Run './scripts/build-site-wasm.sh' (or 'task site:wasm') to resync." >&2
  exit 1
fi

echo "OK: all demo-a11y.css copies match samples/shared/demo-a11y.css and demo styles.css/app.js mirrors are in sync."
