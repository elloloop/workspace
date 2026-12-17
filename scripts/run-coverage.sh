#!/usr/bin/env bash
#
# run-coverage.sh — produce an atomic coverage profile (cover.out) over the
# service packages without -race overhead. Per-merge unit/authz data-race checks
# live in scripts/run-race.sh and multi-iteration Postgres/E2E -race runs live
# in .github/workflows/nightly.yml.
#
# COVERAGE_PART runs one part so CI splits non-Postgres and Postgres work cleanly:
#   unit-e2e   all non-Postgres packages (including pkg/authz and ./tests)
#   postgres   ./internal/repo/postgres/...
#   all        (or unset) runs ./... in a single pass and writes cover.out.

set -euo pipefail

coverpkg=./internal/...,./pkg/...
part="${COVERAGE_PART:-}"

rm -f cover.out cover.*.out

if [[ -z "$part" || "$part" == "all" ]]; then
  go test -count=1 -covermode=atomic -timeout=1200s \
    -coverprofile=cover.out \
    -coverpkg="$coverpkg" \
    ./...
  exit 0
fi

module="$(go list -m)"
pkgs=()
case "$part" in
  unit-e2e)
    while IFS= read -r pkg; do
      [[ -n "$pkg" ]] && pkgs+=("$pkg")
    done < <(
      go list ./... | grep -vxF \
        -e "$module/internal/repo/postgres" \
        -e "$module/tests/policy"
    )
    ;;
  postgres)
    pkgs=(./internal/repo/postgres/...)
    ;;
  *)
    echo "run-coverage: unknown COVERAGE_PART: $part" >&2
    exit 2
    ;;
esac

if [[ ${#pkgs[@]} -eq 0 ]]; then
  echo "run-coverage: $part selects no packages" >&2
  exit 2
fi

go test -count=1 -covermode=atomic -timeout=1200s \
  -coverprofile="cover.${part//[:\/]/-}.out" \
  -coverpkg="$coverpkg" \
  "${pkgs[@]}"
