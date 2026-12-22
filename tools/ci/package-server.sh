#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the Linux server package: one folder (and .tar.gz) that a VPS owner
# copies to the server and runs with: sudo bash chimera-setup.sh
#
#   tools/ci/package-server.sh OUTPUT_DIR [amd64|arm64]
#
# Run after python3 -B tools/prepare_awg.py and python3 -B tools/prepare_quic.py.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tools/ci/require-prepared.sh
. tools/ci/require-prepared.sh
require_prepared
out="${1:?usage: package-server.sh OUTPUT_DIR [amd64|arm64]}"
arch="${2:-amd64}"
[[ "$arch" == amd64 || "$arch" == arm64 ]] || { echo "unsupported architecture: $arch" >&2; exit 1; }
version="$(tr -d '[:space:]' < VERSION 2>/dev/null || echo dev)"
name="chimera-server-$version-linux-$arch"
dir="$out/$name"
[[ ! -e "$dir" && ! -e "$out/$name.tar.gz" ]] || { echo "output $dir already exists" >&2; exit 1; }
mkdir -p "$dir"
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$dir/chimera-server" ./apps/chimera/cmd/chimera-server
install -m 0755 deploy/linux/chimera-setup.sh "$dir/chimera-setup.sh"
install -m 0644 deploy/linux/chimera-server.service "$dir/chimera-server.service"
install -m 0644 docs/SERVER-SETUP.md "$dir/README.md"
install -m 0644 LICENSE "$dir/LICENSE"
install -m 0644 NOTICE "$dir/NOTICE"
install -m 0644 THIRD-PARTY-LICENSES.txt "$dir/THIRD-PARTY-LICENSES.txt"
(cd "$dir" && sha256sum chimera-server chimera-setup.sh chimera-server.service > SHA256SUMS.txt)
tar -C "$out" -czf "$out/$name.tar.gz" "$name"
(cd "$out" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
echo "$out/$name.tar.gz"
