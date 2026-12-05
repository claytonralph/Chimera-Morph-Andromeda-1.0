# Security policy

## Supported versions

There is no public source release or supported production binary at this stage. Future release notes will identify supported versions and their limitations.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting feature if it is available for this repository. Otherwise, seek a private reporting channel from the maintainer before sharing sensitive details. Do not post exploit details, private keys or confidential logs in public issues.

Include the affected release or revision, a concise description, expected behaviour and a redacted description of the observed behaviour. Limit testing to systems you own or are explicitly authorised to test.

## Architectural security requirements

The frozen target requires privilege separation, authenticated IPC, restricted worker access and backend capability negotiation. Peer authentication, key protection, Netguard policy, policy checks, safe resource ownership and fail-closed behaviour must be preserved. The intended 1.0 subset requires PQ protection at connection time. Diagnostics are first-class architectural components and must not expose credentials or private configuration.

These are architectural requirements, not evidence that they have been implemented or qualified. Research features are not a substitute for reviewed security guarantees. No security certification or response-time commitment is implied by this policy. See [the frozen architecture overview](docs/ARCHITECTURE.md).
