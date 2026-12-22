# SPDX-License-Identifier: Apache-2.0
# Chimera V11.150 read-only Windows network exposure inventory.
# This is NOT a WFP kill switch, firewall installer, or leak-prevention proof.
# Always exits 2, even when no observed exposure is detected. Requires Windows.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$TunnelAlias,
    [string]$OutputPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$report = [ordered]@{
    schema = 'chimera.windows.network-preflight.v11150'
    tunnel_alias = $TunnelAlias
    timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
    tunnel_adapter_up = $false
    tunnel_ip_addresses = @()
    firewall_profiles = @()
    non_tunnel_default_routes = @()
    non_tunnel_dns = @()
    warnings = @()
    errors = @()
    host_wide_kill_switch_verified = $false
    dns_leak_prevention_verified = $false
    route_leak_prevention_verified = $false
    result = 'NOT_CERTIFIED'
}
# Do not conflate configured routes with effective packet filtering. A non-tunnel
# default route may be NECESSARY to reach the VPN server, but could also leak
# payload traffic without independently enforced firewall restrictions.
$upAliases = @{}
try {
    foreach ($a in @(Get-NetAdapter -ErrorAction Stop)) {
        if ($a.Status -eq 'Up') { $upAliases[[string]$a.Name] = $true }
    }
    $tunnel = Get-NetAdapter -Name $TunnelAlias -ErrorAction Stop
    $report.tunnel_adapter_up = ($tunnel.Status -eq 'Up')
    if (-not $report.tunnel_adapter_up) { $report.errors += 'Tunnel adapter is not Up' }
    foreach ($ip in @(Get-NetIPAddress -InterfaceAlias $TunnelAlias -ErrorAction Stop)) {
        if ($ip.AddressState -eq 'Preferred' -and $ip.IPAddress) {
            $report.tunnel_ip_addresses += [ordered]@{family=[string]$ip.AddressFamily; address=[string]$ip.IPAddress}
        }
    }
    if (@($report.tunnel_ip_addresses).Count -eq 0) { $report.errors += 'No preferred tunnel IP address found' }
} catch { $report.errors += "Tunnel inventory failed: $($_.Exception.Message)" }
try {
    foreach ($profile in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
        $report.firewall_profiles += [ordered]@{
            name=[string]$profile.Name
            enabled=([string]$profile.Enabled -eq 'True')
            outbound_action=[string]$profile.DefaultOutboundAction
            local_rules=[string]$profile.AllowLocalFirewallRules
        }
        if ([string]$profile.Enabled -ne 'True') { $report.errors += "Windows Firewall disabled: $($profile.Name)" }
        if ([string]$profile.DefaultOutboundAction -ne 'Block') {
            $report.warnings += "Firewall profile $($profile.Name) has outbound default $($profile.DefaultOutboundAction); application egress may be allowed"
        }
    }
    if (@($report.firewall_profiles).Count -eq 0) { $report.errors += 'No Windows Firewall profiles returned' }
} catch { $report.errors += "Could not inspect Windows Firewall: $($_.Exception.Message)" }
try {
    foreach ($route in @(Get-NetRoute -ErrorAction Stop | Where-Object {
        $_.DestinationPrefix -in @('0.0.0.0/0','::/0','0.0.0.0/1','128.0.0.0/1','::/1','8000::/1') -and $_.InterfaceAlias -ne $TunnelAlias
    })) {
        $active = $upAliases.ContainsKey([string]$route.InterfaceAlias)
        $report.non_tunnel_default_routes += [ordered]@{
            destination=[string]$route.DestinationPrefix
            interface=[string]$route.InterfaceAlias
            next_hop=[string]$route.NextHop
            interface_up=$active
            metric=[int]$route.RouteMetric
        }
        if ($active) { $report.warnings += "Active default route outside tunnel: $($route.DestinationPrefix) on $($route.InterfaceAlias)" }
    }
} catch { $report.errors += "Could not inspect default routes: $($_.Exception.Message)" }
try {
    foreach ($dns in @(Get-DnsClientServerAddress -ErrorAction Stop | Where-Object {
        $_.InterfaceAlias -ne $TunnelAlias -and @($_.ServerAddresses).Count -gt 0
    })) {
        $active = $upAliases.ContainsKey([string]$dns.InterfaceAlias)
        $report.non_tunnel_dns += [ordered]@{
            interface=[string]$dns.InterfaceAlias
            family=[string]$dns.AddressFamily
            addresses=@($dns.ServerAddresses)
            interface_up=$active
        }
        if ($active) { $report.warnings += "Active non-tunnel DNS configuration on $($dns.InterfaceAlias) ($($dns.AddressFamily))" }
    }
} catch { $report.errors += "Could not inspect DNS: $($_.Exception.Message)" }
# These are indications of possible exposure, not packet captures and not a
# proof that the traffic escaped or was blocked by a third-party WFP provider.
if (@($report.errors).Count -gt 0) { $report.result = 'INSPECTION_FAILED' }
elseif (@($report.warnings).Count -gt 0) { $report.result = 'EXPOSURE_POSSIBLE' }
$json = $report | ConvertTo-Json -Depth 10
if ($OutputPath) { $json | Set-Content -LiteralPath $OutputPath -Encoding UTF8 }
$json
Write-Warning 'Read only: Chimera provides no native Windows WFP kill switch; this inventory cannot certify DNS, route, or packet leak prevention.'
exit 2
