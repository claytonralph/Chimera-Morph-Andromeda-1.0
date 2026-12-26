# SPDX-License-Identifier: Apache-2.0
# Installs the Chimera app: chimera.exe, the official Wintun driver DLL (downloaded
# and SHA-256 verified) and, when packaged, the Windows Firewall kill-switch
# scripts. Run from an elevated PowerShell prompt, or use Install-Chimera.cmd.
param([switch]$CheckPackage, [ValidateSet("amd64", "arm64")][string]$ExpectedArchitecture)
$ErrorActionPreference = "Stop"
$Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $CheckPackage -and -not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this installer as Administrator." }

$Source = Split-Path -Parent $MyInvocation.MyCommand.Path
$HashFile = Join-Path $Source "SHA256SUMS.txt"
if (-not (Test-Path $HashFile)) { throw "SHA256SUMS.txt is missing." }
$Executables = @("chimera.exe")
foreach ($Name in $Executables) {
    $Pattern = '^[0-9a-fA-F]{64}\s+\*?' + [regex]::Escape($Name) + '$'
    $ExpectedLines = @(Get-Content $HashFile | Where-Object { $_ -match $Pattern })
    if ($ExpectedLines.Count -ne 1) { throw "Missing or ambiguous checksum: $Name" }
    $ExpectedHash = ($ExpectedLines[0] -split '\s+')[0].ToLowerInvariant()
    $ActualHash = (Get-FileHash (Join-Path $Source $Name) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ExpectedHash -ne $ActualHash) { throw "Executable checksum mismatch: $Name" }
}

# Optional Windows Firewall kill-switch owner. When packaged it must be
# checksum-listed and is used instead of chimera.exe's own WFP filters (its
# block also survives a crash). When absent, chimera.exe installs the WFP kill
# switch itself; 0.0.0.0/0 profiles are refused only if neither is available.
$ProtectionScripts = @("Set-ChimeraLockdown.ps1","Set-ChimeraTunnelNetwork.ps1")
$PackagedProtection = @()
foreach ($Name in $ProtectionScripts) {
    $Path = Join-Path $Source $Name
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { continue }
    $Pattern = '^[0-9a-fA-F]{64}\s+\*?' + [regex]::Escape($Name) + '$'
    $ExpectedLines = @(Get-Content $HashFile | Where-Object { $_ -match $Pattern })
    if ($ExpectedLines.Count -ne 1) { throw "Missing or ambiguous checksum: $Name" }
    $ExpectedHash = ($ExpectedLines[0] -split '\s+')[0].ToLowerInvariant()
    if ($ExpectedHash -ne (Get-FileHash $Path -Algorithm SHA256).Hash.ToLowerInvariant()) { throw "Script checksum mismatch: $Name" }
    $PackagedProtection += $Name
}

# Read the checksum-verified executable's PE machine field; do not rely on
# the package filename or the processor architecture of an emulated shell.
function Get-ChimeraPEArchitecture([string]$Path) {
    $Stream = [IO.File]::OpenRead($Path)
    $Reader = New-Object IO.BinaryReader($Stream)
    try {
        if ($Stream.Length -lt 64 -or $Reader.ReadUInt16() -ne 0x5A4D) { throw "Invalid DOS header." }
        $Stream.Position = 60
        $Offset = $Reader.ReadUInt32()
        if ($Offset -lt 64 -or $Offset -gt ($Stream.Length - 6)) { throw "Invalid PE offset." }
        $Stream.Position = $Offset
        if ($Reader.ReadUInt32() -ne 0x00004550) { throw "Invalid PE signature." }
        switch ($Reader.ReadUInt16()) {
            0x8664 { return 'amd64' }
            0xAA64 { return 'arm64' }
            default { throw "Unsupported Chimera executable architecture." }
        }
    } finally { $Reader.Dispose() }
}
$PackageArch = Get-ChimeraPEArchitecture (Join-Path $Source 'chimera.exe')
if ($ExpectedArchitecture -and $ExpectedArchitecture -ne $PackageArch) { throw "Expected $ExpectedArchitecture executable; found $PackageArch." }
if ($CheckPackage) { Write-Host "Package executable hashes and PE architecture verified ($PackageArch)."; return }
$NativeArch = $env:PROCESSOR_ARCHITEW6432
if (-not $NativeArch) { $NativeArch = $env:PROCESSOR_ARCHITECTURE }
if (-not [Environment]::Is64BitOperatingSystem -or $NativeArch.ToLowerInvariant() -ne $PackageArch -or $env:PROCESSOR_ARCHITECTURE.ToLowerInvariant() -ne $PackageArch) {
    throw "Native $PackageArch Windows PowerShell and matching package required."
}
$Target = Join-Path $env:ProgramFiles "Chimera"
$Updating = Test-Path -LiteralPath $Target
if ($Updating) {
    # An update replaces the program files only. Servers and settings are kept
    # in the user's own profile and are not touched.
    $Existing = Get-Item -LiteralPath $Target -Force
    if (-not $Existing.PSIsContainer -or ($Existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        -not (Test-Path -LiteralPath (Join-Path $Target 'chimera.exe') -PathType Leaf)) {
        throw "$Target exists but is not a Chimera installation. Move it away, then run this again."
    }
    $Running = @(Get-Process -Name chimera -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $Target 'chimera.exe') })
    if ($Running.Count) { throw "Chimera is running. Open it, press OFF, choose Settings > Quit Chimera, then run this again." }
}

$WintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
$WintunSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
$Temp = Join-Path $env:TEMP ("Chimera-Wintun-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Temp | Out-Null
$Zip = Join-Path $Temp "wintun.zip"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $WintunUrl -OutFile $Zip -UseBasicParsing
    $DownloadedHash = (Get-FileHash $Zip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($DownloadedHash -ne $WintunSha256) { throw "Official Wintun archive SHA-256 mismatch." }
    $Extract = Join-Path $Temp "extract"
    Expand-Archive -LiteralPath $Zip -DestinationPath $Extract -Force
    $Dll = Get-ChildItem -Path $Extract -Filter "wintun.dll" -Recurse -File |
        Where-Object { $_.FullName -match ('[\\/]' + [regex]::Escape($PackageArch) + '[\\/]') } |
        Select-Object -First 1
    if (-not $Dll) { throw "$PackageArch wintun.dll was not found in the verified official archive." }
    $License = Get-ChildItem -Path $Extract -Filter "*license*" -Recurse -File | Select-Object -First 1
    if (-not $License) { throw "Wintun prebuilt-binary license was not found in the official archive." }

    $Target = Join-Path $env:ProgramFiles "Chimera"
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    foreach ($Name in $Executables) { Copy-Item -Force (Join-Path $Source $Name) (Join-Path $Target $Name) }
    Copy-Item -Force $Dll.FullName (Join-Path $Target "wintun.dll")
    Copy-Item -Force $License.FullName (Join-Path $Target "WINTUN-PREBUILT-LICENSE.txt")
    $Notices = Join-Path $Target "notices"
    if (Test-Path -LiteralPath $Notices) { Remove-Item -LiteralPath $Notices -Recurse -Force }
    Copy-Item -Recurse (Join-Path $Source "notices") $Target
    foreach ($Name in $ProtectionScripts) {
        # A script the new version does not bring would take the place of its
        # own kill switch.
        if ($PackagedProtection -notcontains $Name) { Remove-Item -LiteralPath (Join-Path $Target $Name) -Force -ErrorAction SilentlyContinue }
    }
    foreach ($Name in $PackagedProtection) { Copy-Item -Force (Join-Path $Source $Name) (Join-Path $Target $Name) }

    $ShortcutPath = Join-Path ([Environment]::GetFolderPath("Desktop")) "Chimera VPN.lnk"
    $Shell = New-Object -ComObject WScript.Shell
    $Shortcut = $Shell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = Join-Path $Target "chimera.exe"
    $Shortcut.WorkingDirectory = $Target
    $Shortcut.Description = "Chimera VPN client"
    $Shortcut.Save()
    Write-Host $(if ($Updating) { "Chimera updated in $Target. Your servers and settings are kept." } else { "Chimera installed to $Target" })
    if ($PackagedProtection -contains "Set-ChimeraLockdown.ps1") {
        Write-Host "Protected full tunnel available: 0.0.0.0/0 profiles install the Windows kill switch on connect."
    } else {
        Write-Host "Protected full tunnel available: chimera.exe installs its own WFP kill switch on connect."
    }
    Write-Host "Wintun 0.14.1 downloaded from the official source and SHA-256 verified."
}
finally {
    Remove-Item -LiteralPath $Temp -Recurse -Force -ErrorAction SilentlyContinue
}
