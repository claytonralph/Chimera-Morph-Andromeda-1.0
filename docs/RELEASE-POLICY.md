# Release policy

A public release should identify its exact source revision, supported operating systems and architectures, verified functionality, build inputs, known limitations and applicable third-party notices.

## Frozen scope

The intended initial 1.0 subset is Linux, tested carriers and mandatory PQ protection at connection time. The broader architecture continues to include Windows and all five carriers. Only explicitly qualified features and platforms may be advertised as supported. A subset release does not authorise architectural changes or the removal of mandatory security boundaries.

## Release evidence

Use explicit prerelease labels where appropriate. Do not use a successful compilation as evidence of working connectivity or security certification. Document the scope of testing, backend conformance and capability negotiation evidence, and retain the distinction between ordinary supported operation and experimental research.

Before publishing an executable, review its contents for credentials and confidential material, confirm distribution rights and provide release-specific integrity checks. Preserve existing authentication and safety boundaries. The Apache 2.0 objective covers eligible original Chimera components only; external components retain applicable licensing obligations.

No release has been created by this documentation package. See [the frozen architecture overview](ARCHITECTURE.md) and [public project status](PROJECT-STATUS.md).
