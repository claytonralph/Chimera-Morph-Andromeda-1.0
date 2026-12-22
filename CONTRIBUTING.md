# Contributing

Keep changes focused and add tests for what you change. Never commit
credentials, private keys, device profiles or unredacted logs. Keep third-party
notices intact. New Go files carry `// SPDX-License-Identifier: Apache-2.0`.
Chimera's own modules must not import WireGuard or AmneziaWG code; only the
adapters in `integration/` and the desktop app may (`tools/core_boundary.py`
enforces this).

## Quality gate

Every change must pass the same checks that CI runs (`.github/workflows/ci.yml`):

```sh
go mod download all
python3 -B tools/prepare_awg.py      # verified, patched AmneziaWG backend
python3 -B tools/prepare_quic.py     # verified quic-go with Chimera's hooks
go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
tools/ci/check.sh                    # everything
tools/ci/check.sh vet test           # or selected steps
```

Steps: `format` (gofmt), `vet` and `staticcheck` (Linux and Windows builds, configured by `staticcheck.conf`), `test` (race detector on Linux), `ui` (desktop page tests), `tools` (the boundary check and its tests), `setup` (server setup script) and `fuzz` (every target in `tools/ci/fuzz-targets.txt`, `FUZZTIME` each, 10 s by default).

When you add a parser for anything that comes from outside the process (a file, the local API, the network, another process), add a `Fuzz...` test next to it and list it in `tools/ci/fuzz-targets.txt`. A crashing input found by the fuzzer is written to the package's `testdata/fuzz/` directory; commit it with the fix so it stays a regression test.

## Releases

Set `VERSION`, then push a matching tag (`v1.0.0`). The Release workflow
builds the Windows and Linux apps and the Linux server for amd64 and arm64
(`tools/ci/package-app.sh`, `tools/ci/package-server.sh`), writes one
`SHA256SUMS` and opens a draft GitHub release to review before publishing.
