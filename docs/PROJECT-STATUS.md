# Public project status — 1.0.0 R24

The original R24 release archives contain the 794 Go files verified against the uploaded baseline. The live source includes the subsequent native qualification corrections described in [R24 runner findings](R24-RUNNER-FINDINGS.md). The historical release assets remain unchanged and must not be presented as builds of the corrected source. The local release evidence is documented in [R24 local qualification](R24-LOCAL-QUALIFICATION.md).

| Area | Status |
| --- | --- |
| Windows and Linux clients | Fresh AMD64 and ARM64 builds completed locally |
| Linux server | Fresh AMD64 and ARM64 builds completed locally |
| Source and reusable SDK | Complete workspace, 26 SDK modules and 45 compiled packages |
| Offline developer kit | Linux AMD64 rebuild checked; not bit-for-bit reproducible |
| Static analysis and UI/tool tests | Original local pass; first GitHub Linux and Windows vet and Linux staticcheck passed. All 28 original GitHub fuzz targets passed |
| Full race tests | First GitHub Linux run: 56/57 packages passed; AWG Genome test failed. Windows: diagnostic export and AWG tests failed. Corrected source pending native rerun |
| Native Windows/Linux and ARM64 execution | Outstanding dedicated-host acceptance |
| Public package folder | [Published R24 packages](../Releases/v1.0.0/RELEASE-NOTES.md); GitHub release signing and final qualification outstanding |
| Remote Go registry publication | Not performed |

No claim of independent security certification is made. Local build evidence does not substitute for operational testing or the [mandatory release qualification](RELEASE-QUALIFICATION.md). The [frozen target](FROZEN-TARGET.md) retains its requirements; planned architecture, implemented code, verified behaviour and published distributions remain distinct statuses.
