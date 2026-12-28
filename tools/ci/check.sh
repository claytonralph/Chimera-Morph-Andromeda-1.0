#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Project Chimera quality gate. The GitHub workflow and developers run the
# same script, so a green local run means a green CI run.
#
#   tools/ci/check.sh [step...]     steps: format vet staticcheck test ui
#                                          tools setup fuzz
#   (no step = everything)
#
# Environment:
#   STATICCHECK  staticcheck binary (default: staticcheck on PATH)
#   PYTHON       python interpreter (default: python3)
#   RACE         1 = run Go tests with the race detector (default 1 on Linux)
#   FUZZTIME     time per fuzz target (default 10s)
#
# AmneziaWG and quic-go must be prepared first (python3 -B tools/prepare_awg.py
# and python3 -B tools/prepare_quic.py), which point go.work at the verified
# upstream modules with Chimera's build-time hooks.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tools/ci/require-prepared.sh
. tools/ci/require-prepared.sh
require_prepared

STATICCHECK="${STATICCHECK:-staticcheck}"
PYTHON="${PYTHON:-python3}"
FUZZTIME="${FUZZTIME:-10s}"
case "$(go env GOOS)" in linux) RACE="${RACE:-1}" ;; *) RACE="${RACE:-0}" ;; esac

steps=("$@")
[ ${#steps[@]} -eq 0 ] && steps=(format vet staticcheck test ui tools setup fuzz)

section() { printf '\n==== %s ====\n' "$1"; }

# Every package of every module listed in go.work that has Go files for the
# given GOOS (some server and launcher packages are Linux-only).
packages_for() {
  local pattern_list
  local -a patterns
  pattern_list="$(go list -m -f '{{.Dir}}/...')" || return 1
  [[ -n "$pattern_list" ]] || return 1
  mapfile -t patterns <<< "$pattern_list"
  GOOS="$1" go list -f '{{if or .GoFiles .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' "${patterns[@]}"
}
# Capture command status explicitly: process substitution otherwise hides a
# failed go list and can produce an empty, falsely green quality gate.
package_list="$(packages_for "$(go env GOOS)")"
linux_list="$(packages_for linux)"
windows_list="$(packages_for windows)"
mac_list="$(packages_for darwin)"
[[ -n "$package_list" && -n "$linux_list" && -n "$windows_list" && -n "$mac_list" ]] || { echo "empty package inventory" >&2; exit 1; }
mapfile -t PACKAGES <<< "$package_list"
mapfile -t LINUX_PACKAGES <<< "$linux_list"
mapfile -t WINDOWS_PACKAGES <<< "$windows_list"
mapfile -t MAC_PACKAGES <<< "$mac_list"
echo "workspace packages: ${#PACKAGES[@]} here, ${#LINUX_PACKAGES[@]} linux, ${#WINDOWS_PACKAGES[@]} windows"

for step in "${steps[@]}"; do
  case "$step" in
  format)
    section "gofmt"
    unformatted="$(git ls-files '*.go' | xargs gofmt -l)"
    if [ -n "$unformatted" ]; then echo "$unformatted"; echo "run gofmt -w on the files above"; exit 1; fi
    section "fuzz target list is complete"
    expected="$(git grep -n '^func Fuzz' -- '*_test.go' | sed -E 's#^(.*)/[^/]*_test\.go:[0-9]+:func (Fuzz[A-Za-z0-9_]*)\(.*#./\1 \2#' | LC_ALL=C sort)"
    if [ "$expected" != "$(LC_ALL=C sort tools/ci/fuzz-targets.txt)" ]; then
      diff <(echo "$expected") <(LC_ALL=C sort tools/ci/fuzz-targets.txt) || true
      echo "update tools/ci/fuzz-targets.txt"; exit 1
    fi
    ;;
  vet)
    section "go vet (linux, windows, macos)"
    GOOS=linux go vet "${LINUX_PACKAGES[@]}"
    GOOS=windows go vet "${WINDOWS_PACKAGES[@]}"
    GOOS=darwin go vet "${MAC_PACKAGES[@]}"
    section "go vet with the opt-in test tags (linux, windows)"
    GOOS=linux go vet -tags chimeraintegration,chimera_native_acceptance "${LINUX_PACKAGES[@]}"
    GOOS=windows go vet -tags chimeraintegration,chimera_native_acceptance "${WINDOWS_PACKAGES[@]}"
    ;;
  staticcheck)
    section "staticcheck (linux, windows, macos)"
    GOOS=linux "$STATICCHECK" "${LINUX_PACKAGES[@]}"
    GOOS=windows "$STATICCHECK" "${WINDOWS_PACKAGES[@]}"
    GOOS=darwin "$STATICCHECK" "${MAC_PACKAGES[@]}"
    ;;
  test)
    section "go test (race=$RACE)"
    if [ "$RACE" = 1 ]; then go test -race -count=1 "${PACKAGES[@]}"; else go test -count=1 "${PACKAGES[@]}"; fi
    ;;
  ui)
    section "desktop page tests"
    for f in apps/chimera/web/*_test.cjs; do node "$f"; done
    ;;
  tools)
    section "build tooling tests"
    (cd tools && for t in test_*.py; do "$PYTHON" -B "$t"; done)
    ;;
  setup)
    section "server setup script"
    command -v shellcheck >/dev/null && shellcheck -x deploy/linux/chimera-setup.sh tools/ci/*.sh
    tools/ci/test-server-setup.sh
    ;;
  fuzz)
    section "fuzz targets ($FUZZTIME each)"
    while read -r dir target; do
      [ -z "$dir" ] && continue
      echo "-- $dir $target"
      go test -run '^$' -fuzz="^${target}\$" -fuzztime="$FUZZTIME" "$dir"
    done < tools/ci/fuzz-targets.txt
    ;;
  *) echo "unknown step: $step" >&2; exit 2 ;;
  esac
done
section "all requested checks passed"
