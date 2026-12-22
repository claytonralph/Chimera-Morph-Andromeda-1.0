# SPDX-License-Identifier: Apache-2.0
# Offline fixtures. No actual Windows firewall changes or queries.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Set-ChimeraLockdown.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw 'Lockdown script failed parsing' }
$Profiles = @('Domain','Private','Public')
$RuleTunnel = 'Chimera.Lockdown.TunnelOut'
$RuleTransport = 'Chimera.Lockdown.TransportOut'
# Load only pure validation and readback functions; never execute the installer.
foreach ($name in @('Assert-ProfileInventory','Assert-Checkpoint','Get-OwnedLocalRules','Assert-RestoredLocalPolicy','Write-NewRecoveryCheckpoint','Get-State')) {
    $fn = $ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $true)
    if ($fn.Count -ne 1) { throw "Missing or ambiguous fixture function: $name" }
    . ([scriptblock]::Create($fn[0].Extent.Text))
}
function New-Fixture {
    return [pscustomobject]@{
        format='chimera-windows-lockdown-v2'
        endpoints=@([pscustomobject]@{rule=$RuleTransport})
        previous_profiles=@(
            [pscustomobject]@{name='Domain';enabled='True';outbound='Block'},
            [pscustomobject]@{name='Private';enabled='False';outbound='Allow'},
            [pscustomobject]@{name='Public';enabled='NotConfigured';outbound='NotConfigured'}
        )
    }
}
function Assert-Throws([scriptblock]$Operation, [string]$ExpectedMessage = '') {
    $failed = $false
    try { & $Operation } catch {
        if ($ExpectedMessage -and $_.Exception.Message -cne $ExpectedMessage) { throw }
        $failed = $true
    }
    if (-not $failed) { throw 'Expected recovery refusal' }
}
$script:fixtureRules = @()
$script:fixtureProfiles = @()
$script:queryFails = $false
$script:profileQueryFails = $false
function Get-NetFirewallRule { param($PolicyStore,$ErrorAction)
    if ($PolicyStore -ne 'PersistentStore' -or $script:queryFails) { throw 'fixture readback unavailable' }
    return $script:fixtureRules
}
function Get-NetFirewallProfile { param($PolicyStore,$ErrorAction)
    if ($PolicyStore -ne 'PersistentStore') { throw 'unexpected store' }
    if ($script:profileQueryFails) { throw 'fixture profile readback unavailable' }
    return $script:fixtureProfiles
}
$s = New-Fixture
Assert-Checkpoint $s
$names = @($RuleTunnel,$RuleTransport)
$script:fixtureProfiles = @($s.previous_profiles | ForEach-Object {
    [pscustomobject]@{Name=$_.name; Enabled=$_.enabled; DefaultOutboundAction=$_.outbound}
})
Assert-RestoredLocalPolicy $s $names
$script:fixtureRules = @([pscustomobject]@{Name='Unrelated.Rule'})
Assert-RestoredLocalPolicy $s $names
$script:fixtureRules += [pscustomobject]@{Name=$RuleTunnel}
$owned = @(Get-OwnedLocalRules $names)
if ($owned.Count -ne 1 -or $owned[0].Name -cne $RuleTunnel) { throw 'Unexpected local rule inventory' }
Assert-Throws { Assert-RestoredLocalPolicy $s $names } 'Chimera firewall rules remain; recovery checkpoint retained'
$script:fixtureRules += [pscustomobject]@{Name=$RuleTunnel.ToUpperInvariant()}
Assert-Throws { Get-OwnedLocalRules $names | Out-Null } 'Ambiguous local firewall rules; recovery checkpoint retained'
$script:fixtureRules = @()
$script:queryFails = $true
Assert-Throws { Assert-RestoredLocalPolicy $s $names } 'fixture readback unavailable'
$script:queryFails = $false
$script:profileQueryFails = $true
Assert-Throws { Assert-RestoredLocalPolicy $s $names } 'fixture profile readback unavailable'
$script:profileQueryFails = $false
$completeProfiles = @($script:fixtureProfiles)
$script:fixtureProfiles = @($completeProfiles | Select-Object -First 2)
Assert-Throws { Assert-RestoredLocalPolicy $s $names } 'Expected exactly three firewall profiles'
$script:fixtureProfiles = $completeProfiles
$script:fixtureProfiles[0].Enabled = 'False'
Assert-Throws { Assert-RestoredLocalPolicy $s $names } 'Local firewall profile restoration not confirmed; recovery checkpoint retained'
$script:fixtureProfiles[0].Enabled = 'True'
$script:fixtureProfiles[0].DefaultOutboundAction = 'Allow'
Assert-Throws { Assert-RestoredLocalPolicy $s $names } 'Local firewall profile restoration not confirmed; recovery checkpoint retained'
$script:fixtureProfiles[0].DefaultOutboundAction = 'Block'
Assert-RestoredLocalPolicy $s $names
$badCheckpoint = New-Fixture
$badCheckpoint.format = 'unknown-fixture-version'
Assert-Throws { Assert-RestoredLocalPolicy $badCheckpoint $names } 'Unknown lockdown state format'
$s = New-Fixture
$s.previous_profiles[1].name = 'Domain'
Assert-Throws { Assert-Checkpoint $s }
$s = New-Fixture
$s.endpoints[0].rule = '*'
Assert-Throws { Assert-Checkpoint $s }
$s = New-Fixture
$s.previous_profiles[0].outbound = 'Invalid'
Assert-Throws { Assert-Checkpoint $s }
# Checkpoint persistence fixture uses only a private temporary directory.
$fixtureDir = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($fixtureDir) | Out-Null
try {
    $fixturePath = Join-Path $fixtureDir 'firewall-state.json'
    $original = '{"format":"fixture-original"}'
    Write-NewRecoveryCheckpoint $fixturePath $original
    if ([IO.File]::ReadAllText($fixturePath) -cne $original) { throw 'Recovery checkpoint readback mismatch' }
    Assert-Throws { Write-NewRecoveryCheckpoint $fixturePath '{"format":"fixture-replacement"}' }
    if ([IO.File]::ReadAllText($fixturePath) -cne $original) { throw 'Existing recovery checkpoint overwritten' }
    # Exercise the actual recovery reader against isolated filesystem records.
    $Store = $fixtureDir
    $StateFile = Join-Path $Store 'recovery-reader.json'
    Assert-Throws { Get-State | Out-Null }
    $malformed = '{"format":'
    [IO.File]::WriteAllText($StateFile, $malformed)
    Assert-Throws { Get-State | Out-Null }
    if ([IO.File]::ReadAllText($StateFile) -cne $malformed) { throw 'Malformed recovery record was modified' }
    $valid = New-Fixture
    $valid | Add-Member -NotePropertyName tunnel -NotePropertyValue ('fixture-' + [char]0x00E9)
    $validJson = $valid | ConvertTo-Json -Depth 6 -Compress
    [IO.File]::WriteAllText($StateFile, $validJson)
    $restored = Get-State -ExpectedJson $validJson
    if ($restored.format -cne $valid.format -or @($restored.previous_profiles).Count -ne 3) {
        throw 'Valid recovery checkpoint readback failed'
    }
    if ([IO.File]::ReadAllText($StateFile) -cne $validJson) { throw 'Valid recovery record was modified' }
    if ($restored.tunnel -cne $valid.tunnel) { throw 'UTF-8 recovery record readback mismatch' }
    Assert-Throws { Get-State -ExpectedJson ($validJson + ' ') | Out-Null }
    if ([IO.File]::ReadAllText($StateFile) -cne $validJson) { throw 'Mismatched recovery record was modified' }
    Get-State | Out-Null
    $invalid = New-Fixture
    $invalid.format = 'unknown-fixture-version'
    $invalidJson = $invalid | ConvertTo-Json -Depth 6 -Compress
    [IO.File]::WriteAllText($StateFile, $invalidJson)
    Assert-Throws { Get-State | Out-Null }
    if ([IO.File]::ReadAllText($StateFile) -cne $invalidJson) { throw 'Unsupported recovery record was modified' }

} finally {
    Remove-Item -LiteralPath $fixtureDir -Recurse -Force
}
Write-Output 'PASS: offline lockdown recovery fixtures'

# DNS inventory fixtures use only extracted readback functions and a local mock.
& {
    $networkTokens = $null
    $networkErrors = $null
    $networkAST = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Set-ChimeraTunnelNetwork.ps1'), [ref]$networkTokens, [ref]$networkErrors)
    if ($networkErrors.Count -ne 0) { throw 'Network script failed parsing' }
    foreach ($name in @('Get-TunnelDNSInventory','Assert-DNSAddresses')) {
        $fn = $networkAST.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $true)
        if ($fn.Count -ne 1) { throw "Missing or ambiguous DNS fixture function: $name" }
        . ([scriptblock]::Create($fn[0].Extent.Text))
    }
    function Get-DnsClientServerAddress {
        param($InterfaceAlias,$ErrorAction)
        if ($InterfaceAlias -ne 'FixtureTunnel') { throw 'Unexpected DNS adapter query' }
        if ($dnsQueryFails) { throw 'fixture DNS query unavailable' }
        return $dnsRecords
    }
    $dnsQueryFails = $false
    $v4 = [pscustomobject]@{InterfaceAlias='FixtureTunnel'; InterfaceIndex=7; AddressFamily=2; ServerAddresses=@('192.0.2.53')}
    $v6 = [pscustomobject]@{InterfaceAlias='FixtureTunnel'; InterfaceIndex=7; AddressFamily=23; ServerAddresses=@('2001:db8::53')}
    $dnsRecords = @($v4,$v6)
    Assert-DNSAddresses 'FixtureTunnel' @('192.0.2.53','2001:db8::53')
    Assert-Throws { Assert-DNSAddresses 'FixtureTunnel' @() } 'Tunnel DNS readback mismatch for InterNetwork'
    $dnsRecords = @()
    Assert-Throws { Assert-DNSAddresses 'FixtureTunnel' @() } 'Incomplete or ambiguous tunnel DNS inventory'
    $dnsRecords = @($v4)
    Assert-Throws { Get-TunnelDNSInventory 'FixtureTunnel' | Out-Null } 'Incomplete or ambiguous tunnel DNS inventory'
    $dnsRecords = @($v4,$v4)
    Assert-Throws { Get-TunnelDNSInventory 'FixtureTunnel' | Out-Null } 'Invalid or ambiguous tunnel DNS adapter identity'
    $dnsRecords = @($v4,$v6)
    $v6.InterfaceIndex = 8
    Assert-Throws { Get-TunnelDNSInventory 'FixtureTunnel' | Out-Null } 'Invalid or ambiguous tunnel DNS adapter identity'
    $v6.InterfaceIndex = 7
    $v6.InterfaceAlias = 'OtherAdapter'
    Assert-Throws { Get-TunnelDNSInventory 'FixtureTunnel' | Out-Null } 'Invalid or ambiguous tunnel DNS adapter identity'
    $v6.InterfaceAlias = 'FixtureTunnel'
    $v6.ServerAddresses = @('192.0.2.53')
    Assert-Throws { Get-TunnelDNSInventory 'FixtureTunnel' | Out-Null } 'DNS address family does not match inventory'
    $v6.ServerAddresses = @()
    $v4.ServerAddresses = @()
    Assert-DNSAddresses 'FixtureTunnel' @()
    $dnsQueryFails = $true
    Assert-Throws { Assert-DNSAddresses 'FixtureTunnel' @() } 'fixture DNS query unavailable'
}
Write-Output 'PASS: offline DNS inventory fixtures'
