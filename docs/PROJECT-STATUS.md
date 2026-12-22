# Public project status — 1.0.0 R24

The public source now corresponds to the R24 implementation plus consolidated package-engineering corrections. The 794 Go files match the uploaded R24 baseline byte for byte. The local release commit and its qualification record are documented in [R24 local qualification](R24-LOCAL-QUALIFICATION.md).

| Area | Status |
| --- | --- |
| Windows and Linux clients | Fresh AMD64 and ARM64 builds completed locally |
| Linux server | Fresh AMD64 and ARM64 builds completed locally |
| Source and reusable SDK | Complete workspace, 26 SDK modules and 45 compiled packages |
| Offline developer kit | Linux AMD64 rebuild checked; not bit-for-bit reproducible |
| Static analysis and UI/tool tests | Passed locally |
| Full race tests | 54/57 packages passed locally; three native-environment failures remain |
| Native Windows/Linux and ARM64 execution | Outstanding dedicated-host acceptance |
| Public package folder | [Published R24 packages](../Releases/v1.0.0/RELEASE-NOTES.md); GitHub release signing and final qualification outstanding |
| Remote Go registry publication | Not performed |

No claim of independent security certification is made. Local build evidence does not substitute for operational testing or the [mandatory release qualification](RELEASE-QUALIFICATION.md). The [frozen target](FROZEN-TARGET.md) retains its requirements; planned architecture, implemented code, verified behaviour and published distributions remain distinct statuses.
