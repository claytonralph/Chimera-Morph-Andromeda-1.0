# Public project status

## Repository preparation

The public repository currently contains initial documentation and policies. Source publication, supported platform claims, build instructions and downloadable releases are deferred until suitable material is ready to publish.

## Frozen target and initial release scope

The frozen target architecture includes Linux and Windows native applications and platform adapters, the independent Chimera core, the Morph / Genome layer, five carriers, mandatory privilege separation, and replaceable external backends governed by independent contracts.

The intended Chimera 1.0 subset is Linux, tested carriers and mandatory PQ protection at connection time. This is a release objective, not an assertion that it has been achieved. Windows qualification and support for the remaining carriers must be assessed separately; they remain within the target architecture.

The current external backend in the target is AmneziaWG; wireguard-go is the required second backend, with Kernel WireGuard identified for later consideration. Their architectural roles do not establish verified integration or permission to distribute any particular version.

## Status terminology

- **Planned:** architectural intent, not delivered functionality.
- **Implemented:** code exists, which does not by itself establish operational readiness.
- **Integrated:** connected through the intended application contract.
- **Verified:** supported by stated tests and a specific revision.
- **Released:** available through an identified public release with documented scope.

The presence of documentation does not establish implementation, integration, verification or release. See [the frozen architecture overview](ARCHITECTURE.md) and [release policy](RELEASE-POLICY.md).
