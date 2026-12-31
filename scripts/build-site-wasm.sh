#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GOROOT_DIR="$(go env GOROOT)"

WASM_EXEC="${GOROOT_DIR}/lib/wasm/wasm_exec.js"
if [[ ! -f "${WASM_EXEC}" ]]; then
  WASM_EXEC="${GOROOT_DIR}/misc/wasm/wasm_exec.js"
fi
if [[ ! -f "${WASM_EXEC}" ]]; then
  echo "ERROR: could not find wasm_exec.js under GOROOT=${GOROOT_DIR}" >&2
  exit 1
fi

SHARED_A11Y_CSS="${ROOT_DIR}/samples/shared/demo-a11y.css"
if [[ ! -f "${SHARED_A11Y_CSS}" ]]; then
  echo "ERROR: could not find shared stylesheet at ${SHARED_A11Y_CSS}" >&2
  exit 1
fi

ARD_OUT="${ROOT_DIR}/site/ard/demo"
mkdir -p "${ARD_OUT}"

echo "=== Copying runtime assets (wasm_exec.js, demo-a11y.css, styles.css, app.js) ==="
install -m 0644 "${SHARED_A11Y_CSS}" "${ROOT_DIR}/samples/ard-search/web/demo-a11y.css"

rm -f "${ARD_OUT}/wasm_exec.js"
install -m 0644 "${WASM_EXEC}" "${ARD_OUT}/wasm_exec.js"
install -m 0644 "${SHARED_A11Y_CSS}" "${ARD_OUT}/demo-a11y.css"
install -m 0644 "${ROOT_DIR}/samples/ard-search/web/styles.css" "${ARD_OUT}/styles.css"
install -m 0644 "${ROOT_DIR}/samples/ard-search/web/app.js" "${ARD_OUT}/app.js"

echo "=== Building ard-search.wasm ==="
(cd "${ROOT_DIR}/samples" && GOWORK=off GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "${ARD_OUT}/ard-search.wasm" ./ard-search)

echo "=== Artifact sizes ==="
f="${ARD_OUT}/ard-search.wasm"
raw="$(wc -c < "${f}" | tr -d ' ')"
gz="$(gzip -c "${f}" | wc -c | tr -d ' ')"
echo "  $(basename "${f}"): raw=$((raw / 1024 / 1024)).$(((raw % 1048576) * 10 / 1048576)) MB, gzip=$((gz / 1024 / 1024)).$(((gz % 1048576) * 10 / 1048576)) MB"
