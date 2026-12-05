# Contributing

The public repository is currently documentation-only. Documentation corrections and constructive architectural discussion are welcome. Source contributions should wait until the corresponding source and contribution scope have been published.

When opening a pull request, describe the purpose, affected files and verification performed. Keep changes focused. Disclose third-party material and its origin; do not submit material for which you lack distribution rights.

Never include private keys, credentials, personal configuration files, private repository data or confidential test evidence. Report potential vulnerabilities privately according to [SECURITY.md](SECURITY.md).

Contributions must preserve the [frozen architecture rules](docs/ARCHITECTURE.md): an independent core, all five architectural carriers, mandatory privilege separation and backend capability negotiation, and first-class diagnostics. Platform adapters and backend adapters must not own Chimera policy. Proposed architecture changes require explicit maintainer approval. Documentation must distinguish target design from verified implementation and release scope.
