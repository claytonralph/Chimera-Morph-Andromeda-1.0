# CHIMERA Morph Andromeda 1.0.0 | R24

**VTM Labs · Release candidate · 22 December 2026**

Build-complete candidate from local source commit `a9352f0ac4ee2a5702bf62906d6e153d76e0d3c9`. This is not a claim of independent security certification or finished native qualification.

## Distribution inventory

| Asset | File |
|---|---|
| Windows desktop, AMD64 | [ZIP](chimera-1.0.0-windows-amd64.zip) |
| Windows desktop, ARM64 | [ZIP](chimera-1.0.0-windows-arm64.zip) |
| Linux desktop, AMD64 | [tar.gz](chimera-1.0.0-linux-amd64.tar.gz) |
| Linux desktop, ARM64 | [tar.gz](chimera-1.0.0-linux-arm64.tar.gz) |
| Linux server, AMD64 | [tar.gz](chimera-server-1.0.0-linux-amd64.tar.gz) |
| Linux server, ARM64 | [tar.gz](chimera-server-1.0.0-linux-arm64.tar.gz) |
| Full source | [ZIP](chimera-1.0.0-source.zip) |
| Go SDK (26 modules, 45 compiled packages) | [ZIP](chimera-1.0.0-sdk.zip) |
| Complete offline developer kit (Linux AMD64) | [Nine byte-exact parts](developer-kit-parts/) |
| Local build and qualification evidence | [ZIP](chimera-1.0.0-qualification-evidence.zip) |
| Original asset hashes | [SHA256SUMS](SHA256SUMS) |
| Repository checkout hashes | [REPOSITORY-SHA256SUMS](REPOSITORY-SHA256SUMS) |

Windows packages include the CMD/PowerShell installer and native binaries; the app uses a local web interface. Linux packages include native applications or server setup. No Windows server or macOS/Android build is part of this release. The SDK supplies local workspace modules; remote Go registry publication is separate.

## Push this folder

Extract the outer handover ZIP. Copy the complete `Releases/` directory into the root of the Chimera Git checkout, then commit and push it as one batch. Do not push the outer handover ZIP or a reconstructed developer-kit ZIP into ordinary Git. The entire folder is designed to avoid GitHub's per-file upload size limits; each stored file is below 25 MiB.

From Git Bash or Linux, verify the extracted version folder:

```sh
cd Releases/v1.0.0
sha256sum -c REPOSITORY-SHA256SUMS
```

## Restore the actual GitHub release assets

The developer kit is 173,856,565 bytes and is split losslessly into nine raw, ordered parts. Do not extract each part separately. Use Python 3 to verify all parts, assemble the original archive and stage **all ten unmodified release assets**, the original checksum file and notes in a new directory outside the repository. No network access is required.

Windows PowerShell (from the checkout root; choose a fresh writable output path):

```powershell
py -3 .\Releases\v1.0.0\restore-release-assets.py C:\CHIMERA-RELEASE-ASSETS
```

Linux (from the checkout root):

```sh
python3 Releases/v1.0.0/restore-release-assets.py "$HOME/CHIMERA-RELEASE-ASSETS"
```

The script refuses a pre-existing output directory, checks each part and file, reconstructs the full developer kit and checks the ten final assets against the original SHA-256 values before reporting success. The resulting archives are identical to the validated local release packages. Use that output directory for the actual GitHub release draft's downloadable assets; GitHub release attachments are distinct from Git-tracked files.

## Qualification

Six builds, source and SDK integrity, static analysis, short fuzz tests and the local developer-kit check passed. The full Linux race run passed 54/57 packages; three packages were blocked by native socket/netlink restrictions. These are not waived. Native Windows/Linux and ARM64 acceptance, longer fuzzing, signing and security certification are not established. The kit's offline rebuild passed with matching version and normalised build metadata, but bit-for-bit reproducibility was not established.

Read [the qualification report](RELEASE-QUALIFICATION.md) before publishing. The exact source snapshot and its root CI workflows must be integrated and the mandatory gates run on the appropriate hosts. Do not label the candidate certified merely because the archives upload or compile.

Original Chimera source: Apache-2.0 subject to the supplied scope and seven MIT-derived Go files. Keep the upstream notices and licences with each package.
