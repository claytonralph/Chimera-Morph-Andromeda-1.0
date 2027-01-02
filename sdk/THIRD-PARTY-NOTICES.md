# Third-party notices

## AmneziaWG Go

- Repository: https://github.com/amnezia-vpn/amneziawg-go
- Module: github.com/amnezia-vpn/amneziawg-go/v3
- Pinned tag: v3.1.20261116
- Pinned upstream commit: 08fe3d33bbb116be09a6183d02609311b8b0c9e8
- License: MIT
- Scope: imported only by integration/awg. No AmneziaWG source is copied into or imported by any of the 15 independent Chimera Core modules.

Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Wintun Go binding

- Module: golang.zx2c4.com/wintun
- Version: v0.0.0-20230126152724-0fa3db229ce2
- License: MIT
- Used by the upstream AmneziaWG Go Windows TUN implementation.

## Wintun signed prebuilt driver DLL

- Official download: https://www.wintun.net/builds/wintun-0.14.1.zip
- Version: 0.14.1, AMD64 DLL
- Published archive SHA-256: 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
- The Windows installer downloads the official archive, verifies the published SHA-256, extracts the AMD64 DLL and its accompanying prebuilt-binary license, and places both beside the application.
- The signed prebuilt DLL is distributed under the separate permissive prebuilt-binaries license contained in the official archive. The GPLv2 Wintun source tree is not copied into Chimera.

## AmneziaWG tools

The separate amneziawg-tools project is GPLv2. It is deliberately not included or linked by this application. Chimera sends UAPI requests directly through the upstream AmneziaWG Go device API.

## WireGuard Windows WFP compatibility component (the Windows kill switch)

- Scope: `transport/platform/wfpguard` includes inherited WireGuard Windows firewall code. Retain its MIT copyright and permission notices in `transport/platform/wfpguard/LICENSE-WIREGUARD-MIT.txt` and individual source files.
- This component is not claimed as original Apache-2.0 Chimera code. It is not activated by this review batch. Native enforcement and IPv6 neighbour-discovery behaviour must be qualified before any replacement of existing lockdown behaviour.

## quic-go and qpack (QUIC and HTTP/3 carriers)

- `github.com/quic-go/quic-go` v0.59.1, MIT: Copyright (c) 2016 the quic-go authors & Google, Inc.
- `github.com/quic-go/qpack` v0.6.0, MIT: Copyright 2019 Marten Seemann.
- Scope: imported only by `transport/quicbridge`. `tools/prepare_quic.py` copies the pinned, checksum-verified quic-go module out of the Go module cache at build time and adds three hooks (a client TLS hook, used to send Chrome's QUIC ClientHello, a fixed first connection ID length, and one that sees each new socket, which Android needs) and one upstream bug fix (ClientHello splitting when there is an ECH offer but no SNI). The copy keeps quic-go's MIT licence; no quic-go source is in this repository. Full licence texts are in `THIRD-PARTY-LICENSES.txt`.

## uTLS and its compression libraries (browser-identical TLS handshake)

- `github.com/refraction-networking/utls` v1.8.2 (commit 8fe0b08e9a0e7e2d08b268f451f2c79962e6acd0), BSD-3-Clause: Copyright (c) 2009 The Go Authors and the uTLS authors.
- `github.com/andybalholm/brotli` v1.2.7, MIT: Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
- `github.com/klauspost/compress` v1.20.2, BSD-3-Clause (Copyright (c) 2012 The Go Authors, Copyright (c) 2019 Klaus Post). Its LICENSE also covers `snappy/*` (BSD-3-Clause) and `gzhttp/*` (Apache-2.0); only `zstd` is linked.
- Scope: imported only by `transport/tlsbridge` and `transport/quicbridge` (the device side of the website disguise on TLS and on QUIC), so a device's TLS and QUIC handshakes are Chrome's. Module sums are in `transport/tlsbridge/go.sum` and `transport/quicbridge/go.sum`. Full licence texts are in `THIRD-PARTY-LICENSES.txt`, which `tools/third-party-licenses.sh` regenerates from the modules linked into the binaries.

## StevenBlack hosts list (names of ad and tracking services)

- https://github.com/StevenBlack/hosts, MIT: Copyright (c) Steven Black. Its sources have licences of their own.
- Scope: data, not in this repository or the packages. A server downloads it only when one of its devices asks for ads to be blocked.

## ZXing core (reads QR codes in the Android app)

- `com.google.zxing:core` 3.5.3, Apache-2.0: Copyright the ZXing authors.
- Scope: the Android app only. `tools/ci/package-android.sh` downloads the pinned library from Maven Central and checks its SHA-256. It is not in this repository.
