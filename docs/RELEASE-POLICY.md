# Release policy

A release must identify its exact source revision, supported systems and architectures, verified functionality, build inputs, known limitations and third-party notices.

## Qualification

The 1.0.0 R24 source is published separately from the executable release. Local compilation does not establish working native VPN operation or security certification. The [R24 evidence](R24-LOCAL-QUALIFICATION.md) records the exact checks and blockers; the [release qualification checklist](RELEASE-QUALIFICATION.md) defines the outstanding mandatory gates. No failures may be silently waived.

The [frozen architecture](FROZEN-TARGET.md) remains the controlling target: a tested subset does not authorise the removal of security boundaries or architectural requirements. Only demonstrably qualified features and platforms may be advertised as supported.

## Publication

The release workflow stages a draft upon a matching version tag. Confirm platform acceptance, integrity, signing policy, distribution rights, licensing, safe handling of credentials and explicit scope before making the draft public. SHA-256 integrity manifests do not authenticate a publisher. Source, application, server, SDK and developer-kit packages must refer to the same committed revision. External module registry publication is separate.

Retain the Apache-2.0 scope for eligible original Chimera work and all applicable upstream notices; never relicense external code by implication.
