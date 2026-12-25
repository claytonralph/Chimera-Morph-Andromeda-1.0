# SPDX-License-Identifier: Apache-2.0
# Chimera V11.203 experimental Windows Defender Firewall lockdown.
# Dedicated, isolated Windows test hosts only. Local policy can be superseded by domain policy.
[CmdletBinding()]
param(
    [ValidateSet('Plan','Install','Verify','Remove')][string]$Action = 'Plan',
    [string]$TunnelAlias,
    [string]$PhysicalAlias,
    [string]$TransportProgram,
    [string]$EndpointIP,
    [string[]]$EndpointAllowlist = @(), # Literal IP,protocol,port entries; no DNS or wildcard endpoints
    [ValidateSet('TCP','UDP')][string]$EndpointProtocol = 'UDP',
    [ValidateRange(1,65535)][int]$EndpointPort = 443,
    [switch]$IUnderstandThisBlocksHostNetwork
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Prefix = 'Chimera.Lockdown.'
$RuleTunnel = $Prefix + 'TunnelOut'
$RuleTransport = $Prefix + 'TransportOut'
$Store = Join-Path $env:ProgramData 'Chimera\WinProtect'
$StateFile = Join-Path $Store 'firewall-state.json'
$Profiles = @('Domain','Private','Public')

function Require-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Elevated Administrator privileges are required'
    }
}
function Get-ActiveProfiles {
    $result = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.Name -in $Profiles })
    Assert-ProfileInventory $result 'Name' 'Enabled' 'DefaultOutboundAction'
    return $result
}
function Get-OtherOutboundAllows([string[]]$ExpectedNames = @()) {
    # A default-deny policy cannot protect against existing, enabled allow rules.
    # Reject such a configuration instead of claiming leak prevention.
    return @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Allow -Enabled True |
        Where-Object { $_.Name -notin $ExpectedNames })
}
function Validate-IPAddress([string]$ip) {
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($ip, [ref]$parsed)) { throw 'Endpoint must be a literal IPv4 or IPv6 address, never DNS' }
    if ($parsed.Equals([Net.IPAddress]::Any) -or $parsed.Equals([Net.IPAddress]::IPv6Any) -or
        [Net.IPAddress]::IsLoopback($parsed) -or $parsed.IsIPv6Multicast -or
        $parsed.IsIPv6LinkLocal -or $parsed.IsIPv4MappedToIPv6) { throw 'Endpoint address is not a permitted public unicast address' }
    if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and
        $parsed.GetAddressBytes()[0] -ge 224) { throw 'IPv4 multicast/reserved addresses are forbidden' }
    return $parsed.ToString()
}
function Assert-ProfileInventory($items, [string]$nameField, [string]$enabledField, [string]$outboundField) {
    $items = @($items)
    if ($items.Count -ne 3) { throw 'Expected exactly three firewall profiles' }
    $seen = @{}
    foreach ($p in $items) {
        $name = [string]$p.$nameField
        $enabled = [string]$p.$enabledField
        $outbound = [string]$p.$outboundField
        if ($name -notin $Profiles -or $seen.ContainsKey($name) -or
            $enabled -notin @('True','False','NotConfigured') -or
            $outbound -notin @('Allow','Block','NotConfigured')) {
            throw 'Invalid or duplicate firewall profile in inventory'
        }
        $seen[$name] = $true
    }
}
function Assert-Checkpoint($s) {
    if ($null -eq $s -or $s.format -ne 'chimera-windows-lockdown-v2') { throw 'Unknown lockdown state format' }
    Assert-ProfileInventory $s.previous_profiles 'name' 'enabled' 'outbound'
    $entries = @($s.endpoints)
    if ($entries.Count -lt 1 -or $entries.Count -gt 16) { throw 'Invalid endpoint allowlist in checkpoint' }
    for ($i = 0; $i -lt $entries.Count; $i++) {
        $expected = if ($i -eq 0) { $RuleTransport } else { $RuleTransport + [string]$i }
        if ([string]$entries[$i].rule -cne $expected) { throw 'Unexpected firewall rule identity in checkpoint' }
    }
}
# Save the recovery record before any firewall mutation. Never overwrite an
# existing record, including one created after the initial preflight.
function Write-NewRecoveryCheckpoint([string]$Path, [string]$Json) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Json)
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
}
function Get-State {
    param([string]$ExpectedJson)
    if (-not (Test-Path -LiteralPath $StateFile -PathType Leaf)) { throw 'Chimera lockdown state is absent' }
    foreach ($path in @($Store, $StateFile)) {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse points are not valid recovery state' }
    }
    $json = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 -ErrorAction Stop
    if ($PSBoundParameters.ContainsKey('ExpectedJson') -and $json -cne $ExpectedJson) {
        throw 'Persisted recovery checkpoint does not match intended record'
    }
    $s = $json | ConvertFrom-Json -ErrorAction Stop
    Assert-Checkpoint $s
    return $s
}
function Get-OwnedLocalRules([string[]]$Names) {
    # Enumerate with terminating errors; a failed query is not proof of absence.
    $owned = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop |
        Where-Object { $_.Name -in $Names })
    # Ambiguous ownership is never a successful inventory, even outside removal.
    $seen = @{}
    foreach ($rule in $owned) {
        $name = [string]$rule.Name
        if ($seen.ContainsKey($name)) { throw 'Ambiguous local firewall rules; recovery checkpoint retained' }
        $seen[$name] = $true
    }
    return $owned
}
function Assert-RestoredLocalPolicy($checkpoint, [string[]]$Names) {
    Assert-Checkpoint $checkpoint
    if (@(Get-OwnedLocalRules $Names).Count -ne 0) { throw 'Chimera firewall rules remain; recovery checkpoint retained' }
    $current = @(Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.Name -in $Profiles })
    Assert-ProfileInventory $current 'Name' 'Enabled' 'DefaultOutboundAction'
    foreach ($saved in @($checkpoint.previous_profiles)) {
        $actual = @($current | Where-Object { $_.Name -eq $saved.name })
        if ($actual.Count -ne 1 -or [string]$actual[0].Enabled -ne [string]$saved.enabled -or
            [string]$actual[0].DefaultOutboundAction -ne [string]$saved.outbound) {
            throw 'Local firewall profile restoration not confirmed; recovery checkpoint retained'
        }
    }
}
function Test-Rule([string]$name) {
    $r = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction Stop)
    if ($r.Count -ne 1 -or $r[0].Enabled -ne 'True' -or $r[0].Action -ne 'Allow' -or $r[0].Direction -ne 'Outbound') {
        throw "Firewall rule missing or changed: $name"
    }
    return $r[0]
}
function Assert-ActiveLockdown {
    param([string]$ExpectedTunnelAlias = '')
    $s = Get-State
    if ($s.format -ne 'chimera-windows-lockdown-v2') { throw 'Unknown lockdown state format, use isolated console recovery before any migration' }
    if (@($s.endpoints).Count -lt 1 -or @($s.endpoints).Count -gt 16) { throw 'Invalid endpoint allowlist in checkpoint' }
    $allowedNames = @($RuleTunnel)
    foreach ($ep in @($s.endpoints)) { $allowedNames += [string]$ep.rule }
    if (@($allowedNames | Select-Object -Unique).Count -ne $allowedNames.Count) { throw 'Duplicate firewall rule names in checkpoint' }
    if ($ExpectedTunnelAlias) {
        if ([string]$s.tunnel -ne $ExpectedTunnelAlias) { throw 'Lockdown does not match the active Wintun alias' }
        $activeTunnel = Get-NetAdapter -Name $ExpectedTunnelAlias -ErrorAction Stop
        if (-not $activeTunnel) { throw 'Protected Wintun adapter not found' }
    }
    foreach ($p in (Get-ActiveProfiles)) {
        if ($p.Enabled -ne 'True' -or $p.DefaultOutboundAction -ne 'Block') {
            throw "Firewall profile is not fail-closed: $($p.Name)"
        }
    }
    # Refuse silent transport executable replacement since installation.
    if (-not $s.program_sha256 -or [string]$s.program_sha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Transport executable hash missing from checkpoint' }
    if (-not (Test-Path -LiteralPath $s.program -PathType Leaf)) { throw 'Protected transport executable is missing' }
    if ((Get-FileHash -LiteralPath $s.program -Algorithm SHA256).Hash -ne [string]$s.program_sha256) { throw 'Protected transport executable changed since firewall installation' }
    $r1 = Test-Rule $RuleTunnel
    $if1 = @(Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $r1)
    if ($if1.Count -ne 1 -or [string]$if1[0].InterfaceAlias -ne [string]$s.tunnel) {
        throw 'Tunnel firewall rule does not match checkpoint'
    }
    $index = 0
    foreach ($ep in @($s.endpoints)) {
        $expectedName = if ($index -eq 0) { $RuleTransport } else { $RuleTransport + [string]$index }
        if ([string]$ep.rule -ne $expectedName) { throw 'Transport rule order or identity changed' }
        $index++
        if ([string]$ep.rule -notmatch '^Chimera\.Lockdown\.TransportOut(?:[1-9][0-9]?)?$') { throw 'Invalid allowlist rule identity' }
        $r2 = Test-Rule ([string]$ep.rule)
        $if2 = @(Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $r2)
        $apps = @(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r2)
        $ports = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r2)
        $addrs = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r2)
        if ($if2.Count -ne 1 -or $apps.Count -ne 1 -or $ports.Count -ne 1 -or $addrs.Count -ne 1) {
            throw 'Transport firewall rule filters are missing or ambiguous'
        }
        $protocolValue = [string]$ports[0].Protocol
        if ($protocolValue -eq '6') { $protocolValue = 'TCP' }
        if ($protocolValue -eq '17') { $protocolValue = 'UDP' }
        if ([string]$if2[0].InterfaceAlias -ne [string]$s.physical -or
            [string]$apps[0].Program -ne [string]$s.program -or
            $protocolValue -ne [string]$ep.protocol -or
            [string]$ports[0].RemotePort -ne [string]$ep.port -or
            [string]$addrs[0].RemoteAddress -ne [string]$ep.ip) {
            throw 'Transport firewall rule properties differ from protected allowlist'
        }
    }
    $other = @(Get-OtherOutboundAllows -ExpectedNames $allowedNames)
    if ($other.Count -gt 0) { throw "Other outbound allow rules remain active: $($other.Count)" }
    # GPO, third-party WFP providers and privileged policy changes are not covered.
    Write-Output 'CHIMERA_FIREWALL_POLICY_PRESENT_V1'
}
try {
    if ($Action -eq 'Plan') {
        $existing = @(Get-OtherOutboundAllows)
        $profiles = @(Get-ActiveProfiles | Select-Object Name,Enabled,DefaultOutboundAction)
        [pscustomobject]@{
            mode = 'read_only'; enabled_outbound_allow_rules = $existing.Count
            blocking_allow_rules = @($existing | Select-Object -First 12 -ExpandProperty Name)
            profiles = $profiles; caveat = 'This is not packet-level certification'
        } | ConvertTo-Json -Depth 5
        exit 0
    }
    Require-Admin
    if ($Action -eq 'Verify') { Assert-ActiveLockdown -ExpectedTunnelAlias $TunnelAlias; exit 0 }
    if ($Action -eq 'Remove') {
        if (-not $IUnderstandThisBlocksHostNetwork) { throw 'Explicit acknowledgement required for removal' }
        # Network cleanup must precede firewall removal. A retained or invalid
        # network checkpoint is not permission to remove the barrier.
        if (Test-Path -LiteralPath (Join-Path $Store 'network-state-v1.json')) {
            throw 'Network recovery checkpoint remains; verify network cleanup before removing firewall'
        }
        $s = Get-State
        $names = @($RuleTunnel) + @($s.endpoints | ForEach-Object { [string]$_.rule })
        $installed = @(Get-OwnedLocalRules $names)
        foreach ($rule in $installed) {
            Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction Stop
        }
        # Do not restore an open default policy while owned exceptions remain.
        if (@(Get-OwnedLocalRules $names).Count -ne 0) { throw 'Owned firewall rules remain; recovery checkpoint retained' }
        foreach ($p in @($s.previous_profiles)) {
            Set-NetFirewallProfile -PolicyStore PersistentStore -Name $p.name -Enabled $p.enabled -DefaultOutboundAction $p.outbound -ErrorAction Stop
        }
        Assert-RestoredLocalPolicy $s $names
        Remove-Item -LiteralPath $StateFile -Force -ErrorAction Stop
        Write-Output 'Chimera local firewall policy removed and previous local profile values verified; effective domain policy not attested'
        exit 0
    }
    if (-not $IUnderstandThisBlocksHostNetwork) { throw 'Explicit acknowledgement required. This operation can disconnect Windows from the network.' }
    if (Test-Path -LiteralPath $StateFile) { throw 'Existing checkpoint present. Use Verify or Remove first.' }
    if ([string]::IsNullOrWhiteSpace($TunnelAlias) -or [string]::IsNullOrWhiteSpace($PhysicalAlias) -or $TunnelAlias -eq $PhysicalAlias) {
        throw 'Distinct tunnel and physical interface aliases are required'
    }
    # The tunnel adapter may not exist until the protected daemon creates it.
    # Bind the persistent allow rule to the reserved alias, which the daemon
    # validates on startup, instead of requiring an unprotected first run.
    $adapter1 = Get-NetAdapter -Name $TunnelAlias -ErrorAction SilentlyContinue
    if ($adapter1) { Write-Verbose "Tunnel adapter present: $TunnelAlias" }
    $adapter2 = Get-NetAdapter -Name $PhysicalAlias -ErrorAction Stop
    if (-not $adapter2) { throw 'Physical interface not found' }
    if (-not (Test-Path -LiteralPath $TransportProgram -PathType Leaf)) { throw 'Transport executable does not exist' }
    $TransportProgram = (Resolve-Path -LiteralPath $TransportProgram).Path
    if (-not [IO.Path]::IsPathRooted($TransportProgram)) { throw 'Transport program must be an absolute path' }
    # Accept a single legacy endpoint or an explicit fixed list. Never permit
    # wildcards, DNS, broad subnets or unspecified protocols in firewall exceptions.
    $requested = @()
    if ($EndpointAllowlist.Count -gt 0) {
        if (-not [string]::IsNullOrWhiteSpace($EndpointIP)) { throw 'Use either EndpointIP or EndpointAllowlist, not both' }
        $requested = @($EndpointAllowlist)
    } else {
        $requested = @("$EndpointIP,$EndpointProtocol,$EndpointPort")
    }
    if ($requested.Count -lt 1 -or $requested.Count -gt 16) { throw 'Endpoint allowlist must contain 1 to 16 entries' }
    $endpoints = @()
    $seen = @{}
    for ($i=0; $i -lt $requested.Count; $i++) {
        $parts = @([string]$requested[$i] -split ',')
        if ($parts.Count -ne 3) { throw 'Endpoint entry must be literal-IP,protocol,port' }
        $ip = Validate-IPAddress $parts[0]
        $protocol = $parts[1].ToUpperInvariant()
        if ($protocol -notin @('TCP','UDP')) { throw 'Endpoint protocol must be TCP or UDP' }
        $number = 0
        if (-not [int]::TryParse($parts[2], [ref]$number) -or $number -lt 1 -or $number -gt 65535) { throw 'Endpoint port must be 1..65535' }
        $identity = "$ip,$protocol,$number"
        if ($seen.ContainsKey($identity)) { throw 'Duplicate endpoint entry' }
        $seen[$identity] = $true
        $rule = if ($i -eq 0) { $RuleTransport } else { $RuleTransport + [string]$i }
        $endpoints += @{ rule=$rule; ip=$ip; protocol=$protocol; port=$number }
    }
    $ProgramHash = (Get-FileHash -LiteralPath $TransportProgram -Algorithm SHA256).Hash
    if (@(Get-OtherOutboundAllows).Count -gt 0) {
        throw 'Active third-party outbound allow rules exist. Remove them in a disposable VM before installing this strict policy.'
    }
    $names = @($RuleTunnel) + @($endpoints | ForEach-Object { [string]$_.rule })
    if (@(Get-OwnedLocalRules $names).Count -ne 0) { throw 'Conflicting local firewall rule already exists' }
    if (@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.Name -in $names }).Count -ne 0) { throw 'Conflicting effective firewall rule already exists' }
    # Existing directory is expected after Remove. Refuse unknown entries.
    if (Test-Path -LiteralPath $Store) {
        $extra = @(Get-ChildItem -LiteralPath $Store -Force -ErrorAction Stop)
        if ($extra.Count -gt 0) { throw 'Existing nonempty state directory requires manual inspection' }
    }
    # Record original policy before ANY changes. This is intentionally persistent across daemon crashes.
    New-Item -ItemType Directory -Path $Store -Force | Out-Null
    & icacls.exe $Store /inheritance:r '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to restrict state directory ACL' }
    $old = @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { $_.Name -in $Profiles } |
        ForEach-Object { @{ name = $_.Name; enabled = [string]$_.Enabled; outbound = [string]$_.DefaultOutboundAction } })
    Assert-ProfileInventory $old 'name' 'enabled' 'outbound'
    $s = @{format='chimera-windows-lockdown-v2'; tunnel=$TunnelAlias; physical=$PhysicalAlias;
        program=$TransportProgram; program_sha256=$ProgramHash; endpoints=$endpoints;
        previous_profiles=$old}
    Assert-Checkpoint $s
    $json = ConvertTo-Json -InputObject $s -Depth 6
    Write-NewRecoveryCheckpoint $StateFile $json
    & icacls.exe $StateFile /inheritance:r '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to restrict state file ACL' }
    # Confirm the persisted, validated recovery record before any firewall mutation.
    Get-State -ExpectedJson $json | Out-Null
    New-NetFirewallRule -Name $RuleTunnel -DisplayName 'Chimera lockdown tunnel' -Direction Outbound -Action Allow -Profile Any -InterfaceAlias $TunnelAlias | Out-Null
    foreach ($ep in $endpoints) {
        New-NetFirewallRule -Name $ep.rule -DisplayName ('Chimera lockdown endpoint ' + $ep.rule) -Direction Outbound -Action Allow -Profile Any -Program $TransportProgram -InterfaceAlias $PhysicalAlias -Protocol $ep.protocol -RemoteAddress $ep.ip -RemotePort $ep.port | Out-Null
    }
    Set-NetFirewallProfile -Name $Profiles -Enabled True -DefaultOutboundAction Block
    Assert-ActiveLockdown
    Write-Output 'Experimental Windows lockdown active. It persists if the daemon exits. Test on an isolated VM.'
} catch {
    Write-Error "Chimera Windows lockdown: $($_.Exception.Message). Partial installation may be open or blocked. Inspect effective firewall policy and recover using an out-of-band console."
    exit 2
}
