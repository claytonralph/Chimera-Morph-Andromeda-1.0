# SPDX-License-Identifier: Apache-2.0
# Ordinary desktop removal review. No service, driver or network actions.
[CmdletBinding()]
param([switch]$Inspect)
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

# The historical installer does not retain an independently trusted installed
# file inventory or native retirement receipt. Never recursively delete its
# directory, even when all visible names resemble a normal installation.
if (-not $Inspect) {
    throw 'Automatic removal unavailable: installed ownership and resource retirement are not attested. Use -Inspect for a read-only review.'
}
$ProgramFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$Desktop = [Environment]::GetFolderPath([Environment+SpecialFolder]::Desktop)
if (-not $ProgramFiles -or -not $Desktop) { throw 'Removal inspection locations unavailable.' }
Get-ChimeraRemovalInventory -Target (Join-Path $ProgramFiles 'Chimera') -ShortcutPath (Join-Path $Desktop 'Chimera VPN.lnk') | ConvertTo-Json -Compress
