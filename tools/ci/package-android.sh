#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the Android app: one APK for phones (arm64, arm) and for emulators
# and Chromebooks (x86_64). Needs the Android SDK and NDK, and nothing else
# besides one library that reads QR codes, pinned below. Run after
# tools/prepare_awg.py and tools/prepare_quic.py.
#
#   tools/ci/package-android.sh OUTPUT_DIR
#
# Android only installs an update that is signed with the same key as the app
# that is there. ANDROID_KEYSTORE (a PKCS12 file) and ANDROID_KEYSTORE_PASSWORD
# name the key of the releases; without them the APK gets a key made up for
# this build, good for tests only, and is called "...-test".
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tools/ci/require-prepared.sh
. tools/ci/require-prepared.sh
require_prepared

out="$(mkdir -p "${1:?output directory}" && cd "$1" && pwd)"
version="$(tr -d '[:space:]' < VERSION)"
IFS=. read -r major minor patch <<< "$version"
code=$((major * 10000 + minor * 100 + patch))
sdk="${ANDROID_HOME:?ANDROID_HOME is not set}"
ndk="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:?no Android NDK}}"
tools="$(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -name '3[5-9].*' ! -name '*rc*' | sort -V | tail -1)"
platform="$sdk/platforms/android-35/android.jar"
[[ -x "$tools/aapt2" && -f "$platform" ]] || { echo "Android build tools or platform 35 missing" >&2; exit 1; }
clang="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

zxing=3.5.3
zxing_sha256=8d8064c1636fdaef7189dd9055c7d59950a8940a12f2293956446ec3c109fd82
curl -fsSL -o "$work/zxing.jar" "https://repo1.maven.org/maven2/com/google/zxing/core/$zxing/core-$zxing.jar"
echo "$zxing_sha256  $work/zxing.jar" | sha256sum -c -

library() { # GOARCH ABI COMPILER
  echo "building the core for $2"
  GOOS=android GOARCH="$1" GOARM=7 CGO_ENABLED=1 CC="$clang/$3" \
    go build -buildmode=c-shared -trimpath -buildvcs=false \
    -ldflags '-s -w -extldflags=-Wl,-z,max-page-size=16384,-soname,libchimera.so' \
    -o "$work/apk/lib/$2/libchimera.so" ./apps/chimera
  rm "$work/apk/lib/$2/libchimera.h"
}
library arm64 arm64-v8a aarch64-linux-android26-clang
library arm armeabi-v7a armv7a-linux-androideabi26-clang
library amd64 x86_64 x86_64-linux-android26-clang

"$tools/aapt2" compile --dir deploy/android/res -o "$work/res.zip"
"$tools/aapt2" link -I "$platform" --manifest deploy/android/AndroidManifest.xml --java "$work/gen" \
  --min-sdk-version 26 --target-sdk-version 35 --version-code "$code" --version-name "$version" \
  -o "$work/base.apk" "$work/res.zip"
mapfile -t sources < <(find deploy/android/src "$work/gen" -name '*.java')
javac -encoding UTF-8 -source 17 -target 17 -Xlint:unchecked \
  -classpath "$platform:$work/zxing.jar" -d "$work/classes" "${sources[@]}"
mapfile -t classes < <(find "$work/classes" -name '*.class')
"$tools/d8" --release --min-api 26 --lib "$platform" --output "$work/apk" "${classes[@]}" "$work/zxing.jar"
mkdir -p "$work/apk/assets"
cp LICENSE NOTICE THIRD-PARTY-LICENSES.txt THIRD-PARTY-NOTICES.md "$work/apk/assets/"

cp "$work/base.apk" "$work/unsigned.apk"
(cd "$work/apk" && zip -q -X -9 -r "$work/unsigned.apk" .)
"$tools/zipalign" -f 4 "$work/unsigned.apk" "$work/aligned.apk"
name="chimera-$version-android"
if [[ -z "${ANDROID_KEYSTORE:-}" ]]; then
  name+="-test"
  ANDROID_KEYSTORE="$work/test.p12"
  export ANDROID_KEYSTORE_PASSWORD=test-only
  # The same commands as in docs/ANDROID.md, "The key of the releases".
  openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 20000 -subj "/CN=Chimera test build" -keyout "$work/k.pem" -out "$work/c.pem" 2>/dev/null
  openssl pkcs12 -export -name chimera -inkey "$work/k.pem" -in "$work/c.pem" -passout "pass:$ANDROID_KEYSTORE_PASSWORD" -out "$ANDROID_KEYSTORE"
fi
"$tools/apksigner" sign --ks "$ANDROID_KEYSTORE" --ks-type PKCS12 --ks-pass env:ANDROID_KEYSTORE_PASSWORD \
  --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --out "$out/$name.apk" "$work/aligned.apk"
"$tools/apksigner" verify --verbose --print-certs "$out/$name.apk" | grep -E '^Verified|SHA-256 digest'
"$tools/aapt2" dump badging "$out/$name.apk" | grep -E '^package|^sdkVersion|^targetSdk|^native-code'
(cd "$out" && sha256sum "$name.apk" > "$name.apk.sha256" && ls -l "$name.apk")
