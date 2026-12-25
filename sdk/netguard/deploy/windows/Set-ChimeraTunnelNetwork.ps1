# SPDX-License-Identifier: Apache-2.0
# Chimera V11.208 experimental Windows network provisioning.
# Disposable VM only. Firewall protection must be installed independently first.
# An Apply checkpoint is written BEFORE any mutation so interrupted attempts can be removed.
[CmdletBinding()]
param(
    [ValidateSet('Plan','Apply','Ensure','Verify','Remove')][string]$Action = 'Plan',
    [string]$ProfilePath,
    [string]$ExpectedTunnelAlias,
    [switch]$IUnderstandThisCanDisconnectHost
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$StateDir = Join-Path $env:ProgramData 'Chimera\WinProtect'
$StatePath = Join-Path $StateDir 'network-state-v1.json'
$FirewallState = Join-Path $StateDir 'firewall-state.json'
$LockdownScript = Join-Path $PSScriptRoot 'Set-ChimeraLockdown.ps1'
$Split4 = @('0.0.0.0/1','128.0.0.0/1')
$Split6 = @('::/1','8000::/1')

function Require-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges required'
    }
}
function IP-Literal([string]$Text,[int]$Version) {
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Text,[ref]$parsed)) { throw "Invalid numeric IP: $Text" }
    $bytes = $parsed.GetAddressBytes()
    if ($Version -eq 4 -and $bytes.Length -ne 4) { throw 'Expected IPv4 literal' }
    if ($Version -eq 6 -and $bytes.Length -ne 16) { throw 'Expected IPv6 literal' }
    if ($parsed.IsIPv4MappedToIPv6 -or [Net.IPAddress]::IsLoopback($parsed) -or
        $parsed.Equals([Net.IPAddress]::Any) -or $parsed.Equals([Net.IPAddress]::IPv6Any) -or
        $parsed.IsIPv6Multicast -or $parsed.IsIPv6LinkLocal -or
        ($bytes.Length -eq 4 -and $bytes[0] -ge 224)) { throw "Unsupported address: $Text" }
    return $parsed.ToString()
}
function Load-Profile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Network profile is missing' }
    $p = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($p.format -ne 'chimera-windows-network-v1') { throw 'Unknown network profile version' }
    if (-not $p.tunnel -or -not $p.physical -or $p.tunnel -eq $p.physical) { throw 'Distinct tunnel and physical aliases required' }
    foreach ($field in @('tunnel_ipv4','tunnel_ipv6')) {
        if (-not $p.$field -or $p.$field -notmatch '^([^/]+)/([0-9]{1,3})$') { throw "Invalid $field prefix" }
        $family = if ($field -eq 'tunnel_ipv4') { 4 } else { 6 }
        $address = IP-Literal $Matches[1] $family
        $prefix = [int]$Matches[2]
        if ($prefix -lt 1 -or $prefix -gt $(if ($family -eq 4) { 32 } else { 128 })) { throw "Invalid $field prefix length" }
        $p.$field = "$address/$prefix"
    }
    $dns = @($p.dns)
    if ($dns.Count -lt 1 -or $dns.Count -gt 4) { throw 'Specify one to four numeric DNS servers' }
    foreach ($server in $dns) {
        $parsed = $null
        if (-not [Net.IPAddress]::TryParse([string]$server,[ref]$parsed)) { throw 'DNS servers must be literal IP addresses' }
        [void](IP-Literal ([string]$server) $(if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { 4 } else { 6 }))
    }
    return $p
}
function Assert-Firewall([string]$Tunnel, [string]$Physical) {
    if (-not (Test-Path -LiteralPath $LockdownScript -PathType Leaf)) { throw 'Firewall verifier missing' }
    if (-not (Test-Path -LiteralPath $FirewallState -PathType Leaf)) { throw 'Persistent firewall checkpoint missing' }
    $f = Get-Content -LiteralPath $FirewallState -Raw | ConvertFrom-Json
    if ($f.format -ne 'chimera-windows-lockdown-v2' -or $f.tunnel -ne $Tunnel -or $f.physical -ne $Physical) {
        throw 'Firewall checkpoint does not match network profile'
    }
    $result = & $LockdownScript -Action Verify -TunnelAlias $Tunnel 2>&1
    if ($LASTEXITCODE -ne 0 -or @($result | Where-Object { $_ -eq 'CHIMERA_FIREWALL_POLICY_PRESENT_V1' }).Count -ne 1) {
        throw 'Effective firewall lockdown not verified'
    }
    return $f
}
function Assert-ExpectedTunnel([string]$Actual) {
    if ($ExpectedTunnelAlias -and $Actual -ne $ExpectedTunnelAlias) {
        throw 'Network profile or checkpoint does not match the requested tunnel adapter'
    }
}
function Get-TunnelDNSInventory([string]$Alias) {
    # A successful query with missing or ambiguous records is not proof of
    # empty DNS settings. Require both families on the same adapter.
    $records = @(Get-DnsClientServerAddress -InterfaceAlias $Alias -ErrorAction Stop)
    if ($records.Count -ne 2) { throw 'Incomplete or ambiguous tunnel DNS inventory' }
    $seen = @{}
    $index = 0
    $addresses = @()
    foreach ($record in $records) {
        $family = [int]$record.AddressFamily
        $currentIndex = [int]$record.InterfaceIndex
        if ($record.InterfaceAlias -ne $Alias -or $currentIndex -le 0 -or
            ($family -notin @(2,23)) -or $seen.ContainsKey($family) -or
            ($index -ne 0 -and $currentIndex -ne $index)) {
            throw 'Invalid or ambiguous tunnel DNS adapter identity'
        }
        $seen[$family] = $true
        $index = $currentIndex
        foreach ($address in @($record.ServerAddresses | Where-Object { $_ })) {
            $parsed = [Net.IPAddress]::Parse([string]$address)
            if ([int]$parsed.AddressFamily -ne $family) { throw 'DNS address family does not match inventory' }
            $addresses += $parsed.ToString()
        }
    }
    return $addresses
}
function Assert-DNSAddresses([string]$Alias, [string[]]$Expected) {
    # Compare canonical ordered addresses within each family; Windows reports
    # IPv4 and IPv6 in separate records. This is a readback, not a leak test.
    $effective = @(Get-TunnelDNSInventory $Alias)
    foreach ($family in @('InterNetwork','InterNetworkV6')) {
        $want = @($Expected | Where-Object { $_ } | ForEach-Object { [Net.IPAddress]::Parse($_) } |
            Where-Object { [string]$_.AddressFamily -eq $family } | ForEach-Object { $_.ToString() })
        $got = @($effective | ForEach-Object { [Net.IPAddress]::Parse($_) } |
            Where-Object { [string]$_.AddressFamily -eq $family } | ForEach-Object { $_.ToString() })
        if (($want -join ',') -ne ($got -join ',')) { throw "Tunnel DNS readback mismatch for $family" }
    }
}
function Route-Exists([string]$Alias,[string]$Prefix,[string]$Hop) {
    return @(
        Get-NetRoute -PolicyStore ActiveStore -InterfaceAlias $Alias -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -eq $Prefix -and $_.NextHop -eq $Hop }
    ).Count -eq 1
}
function Remove-Created($s) {
    # Remove ONLY entries matching our checkpoint, not other adapters' routes.
    foreach ($r in @($s.routes)) {
        $found = @(Get-NetRoute -PolicyStore ActiveStore -InterfaceAlias $r.alias -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -eq $r.prefix -and $_.NextHop -eq $r.hop })
        foreach ($entry in $found) { $entry | Remove-NetRoute -Confirm:$false -ErrorAction Stop }
    }
    foreach ($item in @($s.addresses)) {
        $existing = @(Get-NetIPAddress -InterfaceAlias $s.tunnel -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -eq $item.ip -and $_.PrefixLength -eq $item.length })
        foreach ($entry in $existing) { $entry | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop }
    }
    $previous = @($s.previous_dns | Where-Object { $null -ne $_ -and [string]$_ -ne '' })
    if ($previous.Count -gt 0) {
        Set-DnsClientServerAddress -InterfaceAlias $s.tunnel -ServerAddresses $previous -ErrorAction Stop
    } else {
        Set-DnsClientServerAddress -InterfaceAlias $s.tunnel -ResetServerAddresses -ErrorAction Stop
    }
}
function Verify-Network($s) {
    Assert-ExpectedTunnel $s.tunnel
    [void](Assert-Firewall $s.tunnel $s.physical)
    foreach ($r in @($s.routes)) {
        if (-not (Route-Exists $r.alias $r.prefix $r.hop)) { throw "Missing protected route: $($r.prefix)" }
    }
    foreach ($item in @($s.addresses)) {
        $found = @(Get-NetIPAddress -InterfaceAlias $s.tunnel -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -eq $item.ip -and $_.PrefixLength -eq $item.length })
        if ($found.Count -ne 1) { throw "Missing protected address: $($item.ip)" }
    }
    Assert-DNSAddresses $s.tunnel @($s.dns)
}
try {
    if ($Action -eq 'Plan') {
        if (-not $ProfilePath) { throw 'Plan requires ProfilePath' }
        $p = Load-Profile $ProfilePath
        [pscustomobject]@{ mode='read_only'; tunnel=$p.tunnel; physical=$p.physical;
            ipv4=$p.tunnel_ipv4; ipv6=$p.tunnel_ipv6; dns=$p.dns;
            warning='Apply changes network routes and DNS. Use isolated VM console.' } | ConvertTo-Json -Depth 4
        exit 0
    }
    Require-Admin
    if ($Action -eq 'Ensure' -and (Test-Path -LiteralPath $StatePath -PathType Leaf)) { $Action = 'Verify' }
    if ($Action -eq 'Verify') {
        if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) { throw 'Network checkpoint missing' }
        $s = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
        if ($s.format -ne 'chimera-network-state-v1' -or $s.phase -ne 'applied') { throw 'Network setup incomplete' }
        if ($ProfilePath) {
            if (-not (Test-Path -LiteralPath $ProfilePath -PathType Leaf)) { throw 'Missing profile for verification' }
            if ((Get-FileHash -LiteralPath $ProfilePath -Algorithm SHA256).Hash -ne [string]$s.profile_sha256) { throw 'Network profile changed after installation' }
        }
        Verify-Network $s
        Write-Output 'CHIMERA_TUNNEL_NETWORK_PRESENT_V1'
        exit 0
    }
    if ($Action -eq 'Remove') {
        if (-not $IUnderstandThisCanDisconnectHost) { throw 'Removal acknowledgement required' }
        if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) { throw 'Network checkpoint missing' }
        $s = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
        if ($s.format -ne 'chimera-network-state-v1') { throw 'Unknown network checkpoint format' }
        Assert-ExpectedTunnel $s.tunnel
        [void](Assert-Firewall $s.tunnel $s.physical)
        Remove-Created $s
        # Retain the checkpoint if any recorded resource remains or readback fails.
        $allRoutes = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop)
        foreach ($r in @($s.routes)) {
            if (@($allRoutes | Where-Object { $_.InterfaceAlias -eq $r.alias -and $_.DestinationPrefix -eq $r.prefix -and $_.NextHop -eq $r.hop }).Count -ne 0) {
                throw 'Recorded route remains after cleanup'
            }
        }
        $allAddresses = @(Get-NetIPAddress -ErrorAction Stop)
        foreach ($item in @($s.addresses)) {
            if (@($allAddresses | Where-Object { $_.InterfaceAlias -eq $s.tunnel -and $_.IPAddress -eq $item.ip -and $_.PrefixLength -eq $item.length }).Count -ne 0) {
                throw 'Recorded tunnel address remains after cleanup'
            }
        }
        Assert-DNSAddresses $s.tunnel @($s.previous_dns)
        [void](Assert-Firewall $s.tunnel $s.physical)
        Remove-Item -LiteralPath $StatePath -Force -ErrorAction Stop
        Write-Output 'Recorded routes and addresses removed and previous DNS addresses verified; firewall remains installed. DHCP/static policy restoration not attested.'
        exit 0
    }
    if (-not $IUnderstandThisCanDisconnectHost) { throw 'Explicit acknowledgement required' }
    if (Test-Path -LiteralPath $StatePath) { throw 'Existing network checkpoint requires Verify or Remove first' }
    $p = Load-Profile $ProfilePath
    Assert-ExpectedTunnel $p.tunnel
    $f = Assert-Firewall $p.tunnel $p.physical
    if (-not (Get-NetAdapter -Name $p.tunnel -ErrorAction Stop)) { throw 'Tunnel adapter missing' }
    if (-not (Get-NetAdapter -Name $p.physical -ErrorAction Stop)) { throw 'Physical adapter missing' }
    $routes = @()
    $seen = @{}
    foreach ($ep in @($f.endpoints)) {
        $ip = [string]$ep.ip
        if ($seen.ContainsKey($ip)) { continue }
        $seen[$ip] = $true
        $parsed = $null
        if (-not [Net.IPAddress]::TryParse($ip,[ref]$parsed)) { throw 'Invalid transport IP in firewall checkpoint' }
        $v4 = $parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork
        $default = if ($v4) { '0.0.0.0/0' } else { '::/0' }
        $prefix = if ($v4) { "$ip/32" } else { "$ip/128" }
        $physicalRoutes = @(Get-NetRoute -PolicyStore ActiveStore -InterfaceAlias $p.physical -ErrorAction Stop |
            Where-Object { $_.DestinationPrefix -eq $default -and $_.NextHop })
        if ($physicalRoutes.Count -ne 1) { throw "Exactly one physical default route required for $ip" }
        $routes += @{ alias=[string]$p.physical; prefix=$prefix; hop=[string]$physicalRoutes[0].NextHop }
    }
    foreach ($prefix in $Split4) { $routes += @{ alias=[string]$p.tunnel; prefix=$prefix; hop='0.0.0.0' } }
    foreach ($prefix in $Split6) { $routes += @{ alias=[string]$p.tunnel; prefix=$prefix; hop='::' } }
    foreach ($r in $routes) {
        $existing = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -eq $r.prefix })
        if ($existing.Count -gt 0) { throw "Conflicting existing route for $($r.prefix); refusing to overwrite" }
    }
    $addresses = @()
    foreach ($cidr in @($p.tunnel_ipv4,$p.tunnel_ipv6)) {
        $parts = $cidr.Split('/')
        $addresses += @{ip=$parts[0]; length=[int]$parts[1]}
        $existing = @(Get-NetIPAddress -InterfaceAlias $p.tunnel -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -eq $parts[0] })
        if ($existing.Count -gt 0) { throw "Tunnel address already configured: $($parts[0])" }
    }
    $previousDNS = @(Get-TunnelDNSInventory $p.tunnel)
    # Checkpoint is persisted before any mutation. An interrupted Apply must be manually removed.
    $s = @{ format='chimera-network-state-v1'; phase='applying'; profile_sha256=(Get-FileHash -LiteralPath $ProfilePath -Algorithm SHA256).Hash; tunnel=[string]$p.tunnel;
        physical=[string]$p.physical; routes=$routes; addresses=$addresses;
        dns=@($p.dns); previous_dns=$previousDNS }
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
    [IO.File]::WriteAllText($StatePath,(ConvertTo-Json -InputObject $s -Depth 7),[Text.UTF8Encoding]::new($false))
    & icacls.exe $StatePath /inheritance:r '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot protect network checkpoint ACL' }
    foreach ($item in $addresses) {
        New-NetIPAddress -InterfaceAlias $p.tunnel -IPAddress $item.ip -PrefixLength $item.length -ErrorAction Stop | Out-Null
    }
    foreach ($r in $routes) {
        New-NetRoute -PolicyStore ActiveStore -InterfaceAlias $r.alias -DestinationPrefix $r.prefix -NextHop $r.hop -RouteMetric 1 -ErrorAction Stop | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceAlias $p.tunnel -ServerAddresses @($p.dns) -ErrorAction Stop
    Verify-Network $s
    $s.phase = 'applied'
    [IO.File]::WriteAllText($StatePath,(ConvertTo-Json -InputObject $s -Depth 7),[Text.UTF8Encoding]::new($false))
    Write-Output 'CHIMERA_TUNNEL_NETWORK_PRESENT_V1'
    Write-Output 'Experimental protected Windows routes/DNS configured; native leak qualification still required'
} catch {
    Write-Error "Chimera network provisioning failed: $($_.Exception.Message). Persistent firewall remains; inspect checkpoint and recover from VM console."
    exit 2
}
