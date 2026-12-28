#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the desktop app package.
#
#   tools/ci/package-app.sh OUTPUT_DIR windows|linux|macos [amd64|arm64|universal]
#
# Windows: a .zip in the installer's layout (chimera.exe, Install-Chimera.cmd,
# the installer and uninstaller, notices/ and SHA256SUMS.txt, which the
# installer checks). The app's own Windows Filtering Platform kill switch
# protects the full tunnel; the experimental firewall-lockdown scripts in
# transport/netguard/deploy/windows are not packaged. Linux: a .tar.gz
# with the chimera binary. macOS (on a Mac only): a .dmg with Chimera.app for
# Apple and Intel processors; it is signed without an identity, because the
# project has no Apple developer account. Run after python3 -B tools/prepare_awg.py and
# python3 -B tools/prepare_quic.py.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tools/ci/require-prepared.sh
. tools/ci/require-prepared.sh
require_prepared
out="${1:?usage: package-app.sh OUTPUT_DIR windows|linux|macos [amd64|arm64|universal]}"
goos="${2:?usage: package-app.sh OUTPUT_DIR windows|linux|macos [amd64|arm64|universal]}"
arch="${3:-amd64}"
[[ "$goos" != macos ]] || arch=universal
[[ "$arch" == amd64 || "$arch" == arm64 || "$goos-$arch" == macos-universal ]] || { echo "unsupported architecture: $arch" >&2; exit 1; }
version="$(tr -d '[:space:]' < VERSION 2>/dev/null || echo dev)"
name="chimera-$version-$goos-$arch"
dir="$out/$name"
[[ ! -e "$dir" && ! -e "$out/$name.zip" && ! -e "$out/$name.tar.gz" && ! -e "$out/$name.dmg" ]] || { echo "output $dir already exists" >&2; exit 1; }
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
macos)
  app="$dir/Chimera.app/Contents"
  mkdir -p "$app/MacOS" "$app/Resources"
  for a in amd64 arm64; do
    GOOS=darwin GOARCH="$a" CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$dir/chimera-$a" ./apps/chimera
  done
  lipo -create -output "$app/MacOS/Chimera" "$dir/chimera-amd64" "$dir/chimera-arm64"
  rm "$dir/chimera-amd64" "$dir/chimera-arm64"
  install -m 0644 deploy/macos/Chimera.icns "$app/Resources/"
  mv "$dir/notices" "$app/Resources/notices"
  sed "s/@VERSION@/$version/g" deploy/macos/Info.plist > "$app/Info.plist"
  plutil -lint "$app/Info.plist"
  codesign --force --sign - --identifier dev.chimera.app "$dir/Chimera.app"
  codesign --verify --strict --deep "$dir/Chimera.app"
  install -m 0644 "deploy/macos/Read me first.txt" "$dir/"
  ln -s /Applications "$dir/Applications"
  # The disk service is busy now and then.
  for try in 1 2 3 4 5; do
    hdiutil create -volname "Chimera $version" -srcfolder "$dir" -fs HFS+ -format UDZO -ov "$out/$name.dmg" && break
    [[ "$try" != 5 ]] || exit 1
    sleep 5
  done
  archive="$name.dmg"
  ;;
*) echo "unknown platform $goos" >&2; exit 1 ;;
esac
sum=(sha256sum)
command -v sha256sum > /dev/null || sum=(shasum -a 256)
(cd "$out" && "${sum[@]}" "$archive" > "$archive.sha256")
echo "$out/$archive"
