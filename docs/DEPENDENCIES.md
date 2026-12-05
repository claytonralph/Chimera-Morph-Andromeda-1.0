# Dependency policy

No dependencies are bundled in the initial public repository. There is no build target yet, so a Go module manifest, dependency cache, vendored source tree or compiler distribution is not required here.

## Architectural distinction

Original Chimera components own application policy and intelligence. Platform and backend adapters preserve independent contracts. External VPN backends are replaceable and separately licensed: the frozen target identifies AmneziaWG as the current external backend, wireguard-go as the required second backend, and Kernel WireGuard as a later backend. Future backends must pass conformance. This is an architectural inventory, not a list of resolved build dependencies.

## Publication requirements

When eligible source is published, preserve its actual dependency manifests and checksums. Document supported toolchain versions, upstream origins, licence obligations and the scope of any bundled libraries. Use a release-specific dependency inventory rather than an invented or historical dependency list.

Do not commit module caches, downloaded toolchains, private dependency credentials or unreviewed upstream archives. Public dependencies should be obtained from their legitimate upstream distributions in accordance with their licences.

The dependency inventory and build documentation should be added alongside the corresponding published source, not used as placeholders for an unavailable build. See [third-party notices](../THIRD-PARTY-NOTICES.md).
