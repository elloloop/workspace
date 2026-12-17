#!/usr/bin/env bash
#
# run-race.sh — run targeted per-merge -race checks without -coverpkg so CI
# catches data races on unit/authz code fast without paying coverage + race
# instrumentation overhead across Postgres and e2e shards.
#
# RACE_PART:
#   core          unit/service/handler packages (less pkg/authz, ./tests, postgres) + fuzz seeds
#   authz         ./pkg/authz (skipping single-goroutine TestAdv9zWorstCase stress loop)
#   all (default) runs core and authz

set -euo pipefail

part="${RACE_PART:-all}"
module="$(go list -m)"

if [[ "$part" == "all" || "$part" == "core" ]]; then
  core_pkgs=()
  while IFS= read -r pkg; do
    [[ -n "$pkg" ]] && core_pkgs+=("$pkg")
  done < <(
    go list ./... | grep -vxF \
      -e "$module/pkg/authz" \
      -e "$module/internal/repo/postgres" \
      -e "$module/tests" \
      -e "$module/tests/policy"
  )
  if [[ ${#core_pkgs[@]} -gt 0 ]]; then
    go test -count=1 -race -timeout=600s "${core_pkgs[@]}"
  fi
fi

if [[ "$part" == "all" || "$part" == "authz" ]]; then
  go test -count=1 -race -timeout=600s -skip '^TestAdv9zWorstCase$' ./pkg/authz
fi
