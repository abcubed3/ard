#!/usr/bin/env bash
set -euo pipefail

# Evaluates whether changed files require a Firebase Hosting static site / WASM deploy.
#
# Usage:
#   ./scripts/detect-static-deploy-changes.sh <base_sha> <head_sha>
#   ./scripts/detect-static-deploy-changes.sh --stdin
#
# Exit codes:
#   0 - Deploy required (matched file paths are printed to stdout, one per line)
#   1 - No deploy required (no changed files affect static site or WASM demo)
#   2 - Usage or git error

path_requires_deploy() {
  local p="$1"

  # Strip leading ./ if present.
  p="${p#./}"
  if [[ -z "$p" ]]; then
    return 1
  fi

  # Global exclusions:
  # 1. Test-only Go files anywhere in the repository.
  case "$p" in
    *_test.go)
      return 1
      ;;
  esac

  # 2. Markdown files outside site/**.
  case "$p" in
    site/*)
      ;;
    *.md)
      return 1
      ;;
  esac

  # Inclusions:
  # - Static site and sample WASM app/assets (already filtered for *_test.go and non-site *.md)
  # - Build, change-detection, and deploy workflow definitions
  # - Workspace Go version metadata and ARD submodule Go source/module files
  case "$p" in
    site/*|samples/*)
      return 0
      ;;
    scripts/build-site-wasm.sh|scripts/detect-static-deploy-changes.sh|.github/workflows/static.yml|go.work|go.work.sum)
      return 0
      ;;
    ard/*.go|ard/*/*.go|ard/go.mod|ard/go.sum)
      return 0
      ;;
  esac

  return 1
}

read_changed_files() {
  if [[ "${1:-}" == "--stdin" ]]; then
    if [[ "$#" -ne 1 ]]; then
      echo "ERROR: --stdin takes no additional arguments" >&2
      return 2
    fi
    cat
    return 0
  fi

  if [[ "$#" -ne 2 ]]; then
    echo "Usage: $0 <base_sha> <head_sha> | --stdin" >&2
    return 2
  fi

  local base_sha="$1"
  local head_sha="$2"

  if ! git rev-parse --verify "${base_sha}^{commit}" >/dev/null 2>&1; then
    echo "ERROR: invalid base commit '${base_sha}'" >&2
    return 2
  fi
  if ! git rev-parse --verify "${head_sha}^{commit}" >/dev/null 2>&1; then
    echo "ERROR: invalid head commit '${head_sha}'" >&2
    return 2
  fi

  git -c core.quotepath=false diff --name-only --no-renames "${base_sha}" "${head_sha}"
}

changed_list="$(read_changed_files "$@")" || exit $?

matched=()
while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  if path_requires_deploy "$path"; then
    matched+=("$path")
  fi
done <<< "$changed_list"

if [[ "${#matched[@]}" -gt 0 ]]; then
  printf '%s\n' "${matched[@]}"
  exit 0
fi

exit 1
