# Chimera Morph Andromeda: Go SDK

The reusable parts of the [Chimera VPN](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0) as one Go module.

```sh
go get github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk@latest
```

```go
import "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/autopilot"
```

Go 1.27.3 or newer. The capital letters in the path matter.

| Package | What it does |
|---|---|
| `controller/autopilot` | Decides which transport to use and when to move. Pure logic, no networking |
| `controller/intelligence` | Works out what kind of blocking a network applies |
| `pq` | Key renewal with ML-KEM-768 and X25519 combined |
| `configengine/profile` | Parses and checks VPN profiles, makes key pairs |
| `tlsbridge` | Carries packets over TLS on TCP |
| `morphengine/morph` | Packet padding and timing |
| `netguard`, `platform` | Kill switches for Linux and Windows |

`example_test.go` is a complete example.

## Not included

- The VPN backend (AmneziaWG) and the QUIC transport. Both need dependencies that are patched at build time, which `go get` cannot deliver. Use the full source or the SDK package from the [releases](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases).
- The desktop app and the server.

## Status

Experimental. There has been no independent security review. The code is generated from the main repository by `tools/build_go_module.py`, which changes only the import paths; please send changes there.

Apache License 2.0. A few files in `platform/wfpguard` are MIT; see `NOTICE`.
