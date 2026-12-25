# Dependencies and toolchain

R24 is a Go 1.27.5 multi-module workspace. The committed `go.work`, module manifests and checksums identify the build inputs. The project keeps module caches, downloaded toolchains and prepared upstream directories out of Git.

- `tools/prepare_awg.py` verifies and prepares the external AmneziaWG Go backend.
- `tools/prepare_quic.py` verifies and prepares the pinned quic-go module.
- The independent core is separated from backend imports by `tools/core_boundary.py`.
- SDK assembly includes 26 reusable local `chimera.dev` modules. Those names resolve only inside the workspace.
- `tools/build_go_module.py` collects 23 of them, without the VPN adapter and QUIC transport, in the public Go module `github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk` (branch `go-sdk`, tags `sdk/vX.Y.Z`).
- `python/` is the source of the `chimera-morph` package on PyPI, published by `.github/workflows/modules.yml` from tags `python-vX.Y.Z`.
- The Linux AMD64 developer kit includes verified pinned module archives and Go toolchain inputs for an offline build.

External modules and the Wintun driver retain their upstream licensing. See [licence scope](../LICENSE-SCOPE.md), [third-party notices](../THIRD-PARTY-NOTICES.md) and [licence texts](../THIRD-PARTY-LICENSES.txt). Preserve the module checksums and licensing obligations in every build and distribution.
