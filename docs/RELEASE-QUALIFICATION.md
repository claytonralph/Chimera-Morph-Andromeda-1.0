# Chimera 1.0.0 release qualification

The release workflow stages a draft, not a public release. Review all native
qualifications before publication. Source, application, server, SDK and developer
kit packages must refer to the same committed source. The SDK contains local
`chimera.dev` modules; external registry publication is a separate task.

1. Run CI on main: Linux race tests, vet, staticcheck, UI, setup and tooling;
   Windows tests and PowerShell parsing; all fuzz targets.
2. Run the package workflow and verify SHA256SUMS. Check both Windows installer
   packages with `-CheckPackage`, including the expected executable architecture.
3. Run the documented Windows and Linux native VPN checks on dedicated test
   machines with TUN/WFP access. Test recovery, leak protection, connection
   lifecycle and installation/uninstallation. ARM64 execution requires ARM64 hosts.
4. Review the retained third-party notices and signing policy. SHA-256 manifests
   establish integrity, not publisher identity. Do not assert signed artifacts
   or production certification before evidence exists.
5. Publish the draft only after the mandatory checks have passed.
