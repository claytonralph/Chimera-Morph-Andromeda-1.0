#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Writes THIRD-PARTY-LICENSES.txt: the licence of every third-party Go module
# linked into the shipped binaries (desktop app for Linux and Windows, server),
# read from each module's own source. Run after dependency changes.
set -euo pipefail
cd "$(dirname "$0")/.."
out="THIRD-PARTY-LICENSES.txt"
mods="$(
  for target in "linux ./apps/chimera" "windows ./apps/chimera" "linux ./apps/chimera/cmd/chimera-server"; do
    read -r os pkg <<<"$target"
    GOOS="$os" go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{if .Replace}}{{.Replace.Dir}}{{else}}{{.Dir}}{{end}}{{end}}{{end}}' "$pkg"
  done | grep -v '^chimera\.dev/' | sort -u
)"
{
  printf 'Third-party licences\n====================\n\n'
  printf 'The Chimera binaries link the Go modules below. Each keeps its own licence,\n'
  printf 'reproduced in full. Chimera'"'"'s own code is Apache-2.0 (see LICENSE).\n'
  while read -r path version dir; do
    [[ -n "$path" ]] || continue
    files=()
    for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do [[ -f "$f" ]] && files+=("$f"); done
    if [[ ${#files[@]} -eq 0 ]]; then
      # Modules that publish no licence file in their source (Wintun's Go
      # bindings): authentic copies are kept under third_party/licenses.
      for f in third_party/licenses/"$path@$version"/*; do [[ -f "$f" ]] && files+=("$f"); done
    fi
    [[ ${#files[@]} -gt 0 ]] || { echo "no licence file found for $path $version" >&2; exit 1; }
    printf '\n\n==============================================================================\n%s %s\n==============================================================================\n' "$path" "$version"
    for f in "${files[@]}"; do printf '\n-- %s --\n\n' "$(basename "$f")"; cat "$f"; done
  done <<<"$mods"
} > "$out"
echo "wrote $out ($(grep -c '^===' "$out") sections)"
