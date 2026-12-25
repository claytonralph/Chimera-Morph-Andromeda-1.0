# Chimera Morph Engine

Independent Go module: `chimera.dev/morphengine`.

`morph/` contains the entire original Morph research, shaping, runtime, adaptive control, feedback and safety implementation relocated from transitional Core. This module also owns activation, observer and research orchestration. The peer runtime consumes the independent Genome module for Genome evolution, policy weights and budgets via thin source-compatible aliases.

`GOWORK=off go test ./...`, `go vet ./...` and `go test -race ./...` are standalone gates. Local relative `replace` for Genome is development-only; release manifests must use immutable published versions. This module contains inherited upstream-related code and is not rights-cleared for proprietary relicensing.
