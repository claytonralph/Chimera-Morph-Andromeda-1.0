# Chimera Genome Engine

Independent Go module: `chimera.dev/genomeengine`.

`genome/` contains the canonical independent Genome controller, deterministic PRF and evolution policy, weighted padding V2 algorithm and hourly/token-budget governor. The module root owns immutable configuration publication sequencing via generic narrow Publisher and PeerAdapter interfaces. It imports neither Morph nor Core, host/device or WireGuard.

`GOWORK=off go test ./...`, `go vet ./...` and `go test -race ./...` are standalone gates. Module identity is a technical boundary, not a rights/licensing determination.
