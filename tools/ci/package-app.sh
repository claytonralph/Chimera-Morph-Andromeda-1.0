#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the desktop app package.
#
#   tools/ci/package-app.sh OUTPUT_DIR windows|linux [amd64|arm64]
#
# Windows: a .zip in the installer's layout (chimera.exe, Install-Chimera.cmd,
# the installer and uninstaller, notices/ and SHA256SUMS.txt, which the
# installer checks). The app's own Windows Filtering Platform kill switch
# protects the full tunnel; the experimental firewall-lockdown scripts in
# transport/netguard/deploy/windows are not packaged. Linux: a .tar.gz
# with the chimera binary. Run after python3 -B tools/prepare_awg.py and
# python3 -B tools/prepare_quic.py.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tools/ci/require-prepared.sh
. tools/ci/require-prepared.sh
require_prepared
out="${1:?usage: package-app.sh OUTPUT_DIR windows|linux [amd64|arm64]}"
goos="${2:?usage: package-app.sh OUTPUT_DIR windows|linux [amd64|arm64]}"
arch="${3:-amd64}"
[[ "$arch" == amd64 || "$arch" == arm64 ]] || { echo "unsupported architecture: $arch" >&2; exit 1; }
version="$(tr -d '[:space:]' < VERSION 2>/dev/null || echo dev)"
name="chimera-$version-$goos-$arch"
dir="$out/$name"
[[ ! -e "$dir" && ! -e "$out/$name.zip" && ! -e "$out/$name.tar.gz" ]] || { echo "output $dir already exists" >&2; exit 1; }
mkdir -p "$dir/notices"
install -m 0644 LICENSE NOTICE THIRD-PARTY-LICENSES.txt THIRD-PARTY-NOTICES.md "$dir/notices/"
case "$goos" in
windows)
  GOOS=windows GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$dir/chimera.exe" ./apps/chimera
  install -m 0644 deploy/windows/Install-Chimera.cmd deploy/windows/Install-Chimera.ps1 deploy/windows/Uninstall-Chimera.cmd deploy/windows/Uninstall-Chimera.ps1 "$dir/"
  install -m 0644 docs/WINDOWS-TEST.md "$dir/WINDOWS-TEST.md"
  (cd "$dir" && sha256sum chimera.exe > SHA256SUMS.txt)
  (cd "$out" && rm -f "$name.zip" && "${PYTHON:-python3}" -c 'import shutil,sys; shutil.make_archive(sys.argv[1], "zip", ".", sys.argv[1])' "$name")
  archive="$name.zip"
  ;;
linux)
  GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$dir/chimera" ./apps/chimera
  install -m 0644 apps/chimera/README.md "$dir/README.md"
  (cd "$dir" && sha256sum chimera > SHA256SUMS.txt)
  tar -C "$out" -czf "$out/$name.tar.gz" "$name"
  archive="$name.tar.gz"
  ;;
*) echo "unknown platform $goos" >&2; exit 1 ;;
esac
(cd "$out" && sha256sum "$archive" > "$archive.sha256")
echo "$out/$archive"
