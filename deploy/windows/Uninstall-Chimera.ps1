# SPDX-License-Identifier: Apache-2.0
# -Inspect: removal review; no service, driver or network actions.
# -Remove: removes the app that Install-Chimera installed. Saved servers and
# settings stay in the user's profile (%APPDATA%\Chimera).
[CmdletBinding()]
param([switch]$Inspect, [switch]$Remove)
$ErrorActionPreference = 'Stop'

# Walk from a local drive root towards the requested object's parent. A
# reparse point in an ancestor is just as important as one on the leaf.
# This is advisory metadata inspection, not a race-free ownership attestation.
function Test-ChimeraRemovalParent {
    param([string]$Path)
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':')) {
        return 'unsupported_location'
    }
    if ([IO.Path]::GetFullPath($Path) -cne $Path) {
        return 'unsupported_location'
    }
    $DriveRoot = [IO.Path]::GetPathRoot($Path)
    $Relative = $Path.Substring($DriveRoot.Length)
    $Parts = @($Relative.Split('\'))
    if ($Parts.Count -eq 0 -or ($Parts -contains '') -or ($Parts -contains '.') -or ($Parts -contains '..')) {
        return 'unsupported_location'
    }
    $Current = $DriveRoot
    for ($Index = 0; $Index -lt $Parts.Count; $Index++) {
        $Parent = $null
        try {
            $Parent = Get-Item -LiteralPath $Current -Force -ErrorAction Stop
        } catch [System.Management.Automation.ItemNotFoundException] {
            return 'parent_absent'
        }
        if (($Parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            return 'ancestor_reparse_point'
        }
        if (-not $Parent.PSIsContainer) {
            return 'unexpected_ancestor'
        }
        $Current = Join-Path $Current $Parts[$Index]
    }
    return 'parent_observed'
}

function Get-ChimeraRemovalInventory {
    param([string]$Target, [string]$ShortcutPath)

    # Recognise the installer's file names for review, not as ownership proof.
    $ExpectedFiles = @('chimera.exe',
        'wintun.dll','WINTUN-PREBUILT-LICENSE.txt',
        'Set-ChimeraLockdown.ps1','Set-ChimeraTunnelNetwork.ps1')
    $Report = [ordered]@{
        scope = 'ordinary_desktop_removal_inspection'
        removal_authorized = $false
        installed_ownership_attested = $false
        resource_retirement_attested = $false
        application_directory = 'absent'
        candidate_files = 0
        notices_directory_present = $false
        unclassified_entries = 0
        reparse_entries = 0
        shortcut = 'absent'
        # A persistent kill switch outlives the app. Remove it with
        # Set-ChimeraLockdown.ps1 -Action Remove before deleting that script.
        kill_switch_checkpoint = (Test-Path -LiteralPath (Join-Path $env:ProgramData 'Chimera\WinProtect\firewall-state.json') -PathType Leaf)
    }

    # Only inspect the leaf after observing each parent. Do not recurse
    # into notices or other child directories, or expose private filenames.
    $Root = $null
    $TargetParent = Test-ChimeraRemovalParent -Path $Target
    if ($TargetParent -eq 'parent_observed') {
        try {
            $Root = Get-Item -LiteralPath $Target -Force -ErrorAction Stop
        } catch [System.Management.Automation.ItemNotFoundException] {
            # The path is absent. Other errors remain failures.
        }
    } elseif ($TargetParent -ne 'parent_absent') {
        $Report.application_directory = $TargetParent
    }
    if ($null -ne $Root) {
        if (($Root.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            $Report.application_directory = 'reparse_point'
        } elseif (-not $Root.PSIsContainer) {
            $Report.application_directory = 'unexpected_object'
        } else {
            $Report.application_directory = 'present'
            foreach ($Entry in @(Get-ChildItem -LiteralPath $Target -Force -ErrorAction Stop)) {
                if (($Entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $Report.reparse_entries++
                } elseif (-not $Entry.PSIsContainer -and $Entry.Name -cin $ExpectedFiles) {
                    $Report.candidate_files++
                } elseif ($Entry.PSIsContainer -and $Entry.Name -ceq 'notices') {
                    $Report.notices_directory_present = $true
                } else {
                    $Report.unclassified_entries++
                }
            }
        }
    }

    $Link = $null
    $ShortcutParent = Test-ChimeraRemovalParent -Path $ShortcutPath
    if ($ShortcutParent -eq 'parent_observed') {
        try {
            $Link = Get-Item -LiteralPath $ShortcutPath -Force -ErrorAction Stop
        } catch [System.Management.Automation.ItemNotFoundException] {
            # Absent is not evidence of a retired application.
        }
    } elseif ($ShortcutParent -ne 'parent_absent') {
        $Report.shortcut = $ShortcutParent
    }
    if ($null -ne $Link) {
        if (($Link.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            $Report.shortcut = 'reparse_point'
        } elseif ($Link.PSIsContainer) {
            $Report.shortcut = 'unexpected_object'
        } else {
            $Report.shortcut = 'present_unverified'
        }
    }
    [pscustomobject]$Report
}

if (-not $Inspect -and -not $Remove) { throw 'Use -Remove to remove Chimera, or -Inspect for a read-only review.' }
$ProgramFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$Desktop = [Environment]::GetFolderPath([Environment+SpecialFolder]::Desktop)
if (-not $ProgramFiles -or -not $Desktop) { throw 'Removal inspection locations unavailable.' }
$Target = Join-Path $ProgramFiles 'Chimera'
$ShortcutPath = Join-Path $Desktop 'Chimera VPN.lnk'
$Report = Get-ChimeraRemovalInventory -Target $Target -ShortcutPath $ShortcutPath
if ($Inspect) { $Report | ConvertTo-Json -Compress; return }

$Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this as Administrator, or use Uninstall-Chimera.cmd.' }
if ($Report.application_directory -eq 'absent') { Write-Host 'Chimera is not installed.'; return }
if ($Report.application_directory -ne 'present' -or $Report.reparse_entries) { throw "Unexpected installation folder ($($Report.application_directory)). Nothing was removed." }
$App = Join-Path $Target 'chimera.exe'
if (@(Get-Process -Name chimera -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $App }).Count) {
    throw 'Chimera is running. Open it, press OFF, choose Settings > Quit Chimera, then run this again.'
}
# A kill switch left by a crash would keep the internet blocked for good once
# the program that can remove it is gone.
if (Test-Path -LiteralPath $App) {
    & $App recover
    if ($LASTEXITCODE -ne 0) { throw 'The network could not be restored, so Chimera was not removed. Start it and press Restore internet first.' }
}
if ($Report.kill_switch_checkpoint) { throw 'The Windows Firewall lockdown is still on. Run Set-ChimeraLockdown.ps1 -Action Remove first.' }
if (Get-ScheduledTask -TaskName 'Chimera VPN' -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName 'Chimera VPN' -Confirm:$false }
# Only what the installer put there, by name.
foreach ($Name in 'chimera.exe', 'wintun.dll', 'WINTUN-PREBUILT-LICENSE.txt', 'Set-ChimeraLockdown.ps1', 'Set-ChimeraTunnelNetwork.ps1') {
    Remove-Item -LiteralPath (Join-Path $Target $Name) -Force -ErrorAction SilentlyContinue
}
if ($Report.notices_directory_present) { Remove-Item -LiteralPath (Join-Path $Target 'notices') -Recurse -Force }
if ($Report.shortcut -eq 'present_unverified') { Remove-Item -LiteralPath $ShortcutPath -Force }
if (@(Get-ChildItem -LiteralPath $Target -Force).Count) { Write-Host "Chimera removed. $Target still holds files that are not Chimera's." }
else { Remove-Item -LiteralPath $Target -Force; Write-Host 'Chimera removed.' }
Write-Host "Your saved servers and settings are still in $(Join-Path $env:APPDATA 'Chimera'); delete that folder too if you do not need them."
