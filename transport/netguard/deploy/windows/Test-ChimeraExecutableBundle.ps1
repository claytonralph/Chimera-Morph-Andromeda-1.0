# SPDX-License-Identifier: Apache-2.0
# V11.128 Windows deployment preflight, READ ONLY.
# Verifies executable headers and SHA-256, does not install a service or WFP rules.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Directory,
      [string]$OutputPath = '')
$ErrorActionPreference = 'Stop'
$report = [ordered]@{ schema='chimera.windows.deployment.v11128';
                     result='NOT_CERTIFIED'; files=@(); errors=@();
                     windows_wfp_kill_switch_verified=$false }
try {
  $bin = Get-Item -LiteralPath $Directory -ErrorAction Stop
  if (-not $bin.PSIsContainer) { throw 'Expected executable directory' }
  foreach ($file in @(Get-ChildItem -LiteralPath $bin.FullName -File -Filter '*.exe')) {
    $fs = [System.IO.File]::OpenRead($file.FullName)
    try {
      $header = New-Object byte[] 2
      if ($fs.Read($header,0,2) -ne 2 -or $header[0] -ne 77 -or $header[1] -ne 90) {
        $report.errors += "Invalid PE/MZ header: $($file.Name)"
        continue
      }
    } finally { $fs.Dispose() }
    $digest = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $report.files += [ordered]@{name=$file.Name; size=$file.Length; sha256=$digest}
  }
  if (@($report.files).Count -eq 0) { $report.errors += 'No Windows executables were found' }
} catch { $report.errors += $_.Exception.Message }
$json = $report | ConvertTo-Json -Depth 8
if ($OutputPath) { $json | Set-Content -LiteralPath $OutputPath -Encoding UTF8 }
$json
Write-Warning 'Read-only: not an installer, not Windows WFP or DNS/IP leak certification.'
exit 2
