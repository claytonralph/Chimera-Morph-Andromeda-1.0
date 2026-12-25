# Chimera Morph Andromeda | Releases

**Current packages are on the [GitHub releases page](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases). Use 1.0.3.**

This folder only archives the original 1.0.0 build. Do not install it: its Windows app cannot connect, and its Linux server does not start the port 443 transports or VPN DNS.

## 1.0.0 — R24 (archive)

- [Release notes and asset catalogue](v1.0.0/RELEASE-NOTES.md)
- [Local qualification and remaining mandatory gates](v1.0.0/RELEASE-QUALIFICATION.md)
- [Repository-file SHA-256 manifest](v1.0.0/REPOSITORY-SHA256SUMS)
- [Original release-asset SHA-256 manifest](v1.0.0/SHA256SUMS)

The complete developer kit is stored as nine byte-exact parts to keep every individual repository file below 25 MiB. The version folder includes a cross-platform, fail-closed reconstruction utility that recovers and verifies every original release asset for upload to GitHub Releases. No large-file storage service is required for this folder.

The source ZIP contains the R24 implementation and CI workflows. The source must also be integrated as a normal Git checkout before source-level Actions qualification can run. Uploading the Releases directory alone does not install workflows or certify the binaries.
