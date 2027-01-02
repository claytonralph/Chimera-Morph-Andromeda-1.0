# SPDX-License-Identifier: Apache-2.0
# The installed Windows app with a real Chimera server: browsing through the
# tunnel, and moving to a ready tunnel while the one in use is blocked. The
# server runs in WSL on the same disposable machine (see wsl-server.sh).
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$ServerPackage,
    [Parameter(Mandatory)][string]$Evidence,
    [string]$Distribution = 'Ubuntu-24.04'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:WSL_UTF8 = '1'
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$script:Results = @()
$App = Join-Path $env:ProgramFiles 'Chimera\chimera.exe'
$Web = '52.0.0.80'
$Web6 = '[2a00:1:52::80]'; $Behind6 = '2a00:1:52::1'; $Own6 = '2a00:1:10::1'

function Check([string]$Name, [bool]$Passed, $Detail = '') {
    $script:Results += [pscustomobject]@{ check = $Name; passed = $Passed; detail = "$Detail" }
    $State = if ($Passed) { 'PASS' } else { 'FAIL' }
    Write-Host "$(Get-Date -Format HH:mm:ss) ${State}: $Name $(if ("$Detail") { "($Detail)" })"
}
function ConvertTo-WslPath([string]$Path) {
    $Full = (Resolve-Path $Path).Path
    '/mnt/{0}{1}' -f $Full.Substring(0, 1).ToLowerInvariant(), $Full.Substring(2).Replace('\', '/')
}
$Script = ConvertTo-WslPath (Join-Path $PSScriptRoot 'wsl-server.sh')
function Invoke-Server([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $Text = & wsl.exe -d $Distribution -u root -- bash $Script @Arguments 2>&1 | ForEach-Object { "$_" } | Out-String
    if ($LASTEXITCODE -ne 0) { throw "server: $($Arguments[0]) failed: $Text" }
    $Text.Trim()
}
# What the website says: the address it sees, so the server's when it works.
function Get-Page([int]$Milliseconds = 1000, [string]$Site = $Web) {
    $Request = [Net.HttpWebRequest]::Create("http://$Site/")
    $Request.Timeout = $Milliseconds; $Request.ReadWriteTimeout = $Milliseconds; $Request.Proxy = $null; $Request.KeepAlive = $false
    try {
        $Response = $Request.GetResponse()
        try { (New-Object IO.StreamReader($Response.GetResponseStream())).ReadToEnd().Trim() } finally { $Response.Dispose() }
    } catch { '' }
}
function Wait-Page([int]$Seconds) {
    $Watch = [Diagnostics.Stopwatch]::StartNew()
    while ($Watch.Elapsed.TotalSeconds -lt $Seconds) {
        if ((Get-Page) -eq '52.0.0.1') { return [math]::Round($Watch.Elapsed.TotalSeconds, 1) }
        Start-Sleep -Milliseconds 100
    }
    return -1
}
function Get-Page6 { Get-Page 3000 $Web6 }
function Wait-Page6([string]$Wanted, [int]$Seconds) {
    $End = (Get-Date).AddSeconds($Seconds)
    do { if ((Get-Page6) -eq $Wanted) { return $true }; Start-Sleep -Milliseconds 300 } while ((Get-Date) -lt $End)
    return $false
}
# The longest time without a page during the next $Seconds.
function Measure-Gap([int]$Seconds) {
    $Watch = [Diagnostics.Stopwatch]::StartNew(); $Last = 0.0; $Longest = 0.0
    while ($Watch.Elapsed.TotalSeconds -lt $Seconds) {
        if ((Get-Page 700) -eq '52.0.0.1') {
            $Now = $Watch.Elapsed.TotalSeconds
            $Longest = [math]::Max($Longest, $Now - $Last); $Last = $Now
        }
        Start-Sleep -Milliseconds 100
    }
    [math]::Round([math]::Max($Longest, $Watch.Elapsed.TotalSeconds - $Last), 1)
}
function Invoke-App([string]$Path, $Body = $null, [string]$Method = 'POST') {
    $Request = @{ Uri = $script:Session.Origin + $Path; Headers = @{ Authorization = "Bearer $($script:Session.Token)"; Origin = $script:Session.Origin }; TimeoutSec = 120; UseBasicParsing = $true }
    if ($null -ne $Body) { $Request.Method = $Method; $Request.ContentType = 'application/json'; $Request.Body = ($Body | ConvertTo-Json -Compress -Depth 5) }
    (Invoke-WebRequest @Request).Content | ConvertFrom-Json
}
function Wait-Status([scriptblock]$Wanted, [int]$Seconds) {
    $End = (Get-Date).AddSeconds($Seconds)
    do {
        $Status = Invoke-App '/api/status'
        if (& $Wanted $Status) { return $true }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $End)
    return $false
}
# What Autopilot decided lately.
function Show-Decisions([string]$Name) {
    $Lines = @((Invoke-App '/api/logs').lines)
    $Lines | Add-Content (Join-Path $Evidence 'app-log.txt')
    Write-Host "---- Autopilot before: $Name"
    $Lines | Where-Object { $_ -match 'Autopilot|ERROR|WARN|internet' } | Select-Object -Last 45 | ForEach-Object { Write-Host "     $_" }
}
# The kill switch also cuts this machine off from GitHub, which gives up on it
# after a few minutes. So the tunnel is only on for short sessions.
function Connect-App { $null = Invoke-App '/api/connect' @{ config = $Config }; $null = Wait-Page 40 }
function Disconnect-App { $null = Invoke-App '/api/disconnect' @{}; Start-Sleep 12 }
function Show-Ready { "on $($Now = (Invoke-App '/api/status').autopilot; $Now.active), ready: $($Now.ready -join ', ')" }

$script:Session = $null; $Server = $null; $Failure = ''
try {
    $Profile1 = Join-Path $Evidence 'throwaway.conf'
    $Profile2 = Join-Path $Evidence 'throwaway-backup.conf'
    New-Item -ItemType File -Force $Profile1, $Profile2 | Out-Null
    Write-Host (Invoke-Server @('prepare', (ConvertTo-WslPath $ServerPackage), (ConvertTo-WslPath $Profile1), (ConvertTo-WslPath $Profile2)))
    $Config = ([string](Get-Content -Raw $Profile1)).Trim()
    $Backup = ([string](Get-Content -Raw $Profile2)).Trim()
    Remove-Item $Profile1, $Profile2
    $Server = Start-Process wsl.exe -ArgumentList '-d', $Distribution, '-u', 'root', '--', 'bash', $Script, 'serve' -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Evidence 'server.txt') -RedirectStandardError (Join-Path $Evidence 'server-errors.txt')
    $Address = ((& wsl.exe -d $Distribution -u root -- ip -4 -o addr show eth0) -match 'inet ' | ForEach-Object { [regex]::Match($_, 'inet ([\d.]+)/').Groups[1].Value } | Where-Object { $_ -notlike '198.51.100.*' } | Select-Object -First 1)
    $Interface = (Find-NetRoute -RemoteIPAddress $Address | Where-Object NextHop | Select-Object -First 1).InterfaceIndex
    foreach ($Net in '198.51.100.0/24', '198.51.101.0/24') { New-NetRoute -DestinationPrefix $Net -InterfaceIndex $Interface -NextHop $Address -PolicyStore ActiveStore | Out-Null }
    # This machine gets an IPv6 network of its own, with a router.
    New-NetIPAddress -InterfaceIndex $Interface -IPAddress $Own6 -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
    New-NetRoute -DestinationPrefix '::/0' -InterfaceIndex $Interface -NextHop '2a00:1:10::10' -PolicyStore ActiveStore | Out-Null
    Start-Sleep 5
    Check 'the server runs in WSL' (-not $Server.HasExited) "at $Address"
    Check 'baseline: its website is out of reach without the VPN' ((Get-Page) -ne '52.0.0.1')

    Check 'baseline: the IPv6 website sees this machine without the VPN' (Wait-Page6 $Own6 30) (Get-Page6)

    if (-not (Test-Path $App)) { & (Join-Path $Package 'Install-Chimera.ps1') }
    $Out = Join-Path $env:TEMP "live-$([guid]::NewGuid().ToString('N')).txt"
    $Process = Start-Process -FilePath $App -ArgumentList '--no-browser' -PassThru -WindowStyle Hidden -RedirectStandardOutput $Out -RedirectStandardError (Join-Path $Evidence 'app-errors.txt')
    for ($i = 0; $i -lt 60 -and -not $script:Session; $i++) {
        Start-Sleep -Milliseconds 500
        if ("$(Get-Content -Raw $Out -ErrorAction SilentlyContinue)" -match '(http://[\d.]+:\d+)/?#(\S+)') { $script:Session = @{ Process = $Process; Origin = $Matches[1]; Token = $Matches[2] } }
    }
    $Watch = [Diagnostics.Stopwatch]::StartNew()
    $Status = Invoke-App '/api/connect' @{ config = $Config }
    $On = [math]::Round($Watch.Elapsed.TotalSeconds, 1)
    Check 'ON starts a full tunnel with the kill switch' ($Status.full_tunnel -and $Status.kill_switch)
    Check 'ON takes less than 15 s' ($On -lt 15) "$On s"
    $Took = Wait-Page 40
    Check 'browsing works through the server' ($Took -ge 0) "$Took s after ON"
    $Said = Wait-Page6 $Behind6 15
    Check 'IPv6 websites open through the server' ($Said -and $Status.ipv6 -eq 'tunnel') "it sees $(Get-Page6); the app says $($Status.ipv6)"
    Check 'names are looked up through the server' ([bool](Resolve-DnsName -Name 'test-chimera.example.com' -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object IPAddress -eq $Web))
    Check 'the app confirms the internet behind the server' (Wait-Status { param($s) $s.internet -eq 'ok' } 30)
    Check 'post-quantum keys are renewed' (Wait-Status { param($s) $s.pq_renewals -ge 1 } 90)
    $Watch = [Diagnostics.Stopwatch]::StartNew()
    $Client = New-Object Net.WebClient; $Client.Proxy = $null
    $Bytes = $Client.DownloadData("http://$Web/blob/20971520").Length
    Check '20 MiB download is complete' ($Bytes -eq 20971520) "$([math]::Round($Bytes * 8 / 1e6 / $Watch.Elapsed.TotalSeconds)) Mbit/s"

    # The tunnel in use goes away; a ready one has to take over.
    $Ports = @([regex]::Matches($Config, '198\.51\.100\.10:(\d+)') | ForEach-Object { $_.Groups[1].Value }) | Select-Object -Unique | Where-Object { $_ -notin '443', '8443' }
    $Cuts = @(
        @{ Fresh = $true; Name = 'main port blocked'; Block = @('block', 'ports', '51820') },
        @{ Name = 'all other direct ports blocked instead'; Block = @('block', 'ports', (($Ports | Where-Object { $_ -ne '51820' }) -join ' ')) },
        @{ Fresh = $true; Name = 'first server address blocked'; Block = @('block', 'address', '198.51.100.10') },
        @{ Name = 'second server address blocked instead'; Block = @('block', 'address', '198.51.100.11') },
        @{ Fresh = $true; Name = 'all UDP blocked'; Block = @('block', 'udp') },
        @{ Fresh = $true; Name = 'all IPv4 to the server blocked'; Block = @('block', 'ipv4'); Six = $true }
    )
    Show-Decisions 'the first session'
    foreach ($Cut in $Cuts) {
        if ($Cut.Fresh) { Disconnect-App; $null = Invoke-Server @('unblock'); Connect-App }
        $Ready = Wait-Status { param($s) $s.autopilot.healthy -and @($s.autopilot.ready).Count -ge 2 } 45
        $Before = Show-Ready
        $null = Invoke-Server $Cut.Block
        $Gap = Measure-Gap 14
        $Good = $Ready -and $Gap -le 8 -and (Wait-Page 5) -ge 0
        Check "$($Cut.Name): browsing goes on within 8 s" $Good "longest gap $Gap s; before $Before; now $(Show-Ready)"
        if ($Cut.Six) { Check "$($Cut.Name): IPv6 websites open as well" (Wait-Page6 $Behind6 10) (Get-Page6) }
        if (-not $Good) { Show-Decisions $Cut.Name }
    }
    $null = Invoke-Server @('unblock')
    Disconnect-App
    Connect-App
    Check 'after all blocks: browsing works' ((Wait-Page 20) -ge 0)

    # The server stops passing traffic on, as with a firewall in the way.
    $null = Invoke-Server @('block', 'internet')
    $End = (Get-Date).AddSeconds(100); $Said = ''
    while ((Get-Date) -lt $End -and $Said -ne 'blocked') { $null = Get-Page; $Said = (Invoke-App '/api/status').internet; Start-Sleep 1 }
    Check 'the app says that the server passes nothing on' ($Said -eq 'blocked') $Said
    $null = Invoke-Server @('unblock')
    Check 'the app notices when it works again' (Wait-Status { param($s) $s.internet -eq 'ok' } 45)

    $Status = Invoke-App '/api/disconnect' @{}
    Check 'OFF ends the tunnel' (-not $Status.connected -and (Get-Page) -ne '52.0.0.1')
    $Left = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object DestinationPrefix -In '198.51.100.10/32', '198.51.100.11/32', '2a00:1:20::10/128', '::/1', '8000::/1')
    Check 'OFF leaves no route behind' ($Left.Count -eq 0) "$($Left.DestinationPrefix -join ', ')"
    Check 'OFF: IPv6 goes its normal way again' (Wait-Page6 $Own6 20) (Get-Page6)

    # A profile from before IPv6: it must be blocked, not leak past the VPN.
    $Config = $Config -replace '(?m)^(Address = [^,\r\n]+),.*$', '$1' -replace '(?m)^AllowedIPs = 0\.0\.0\.0/0, ::/0', 'AllowedIPs = 0.0.0.0/0'
    Connect-App
    $Status = Invoke-App '/api/status'
    $Seen = @(1..3 | ForEach-Object { Get-Page6 } | Where-Object { $_ })
    Check 'a profile without IPv6: IPv4 works and IPv6 is blocked' ((Wait-Page 10) -ge 0 -and $Seen.Count -eq 0 -and $Status.ipv6 -eq 'blocked') "the app says $($Status.ipv6); seen: $($Seen -join ', ')"
    $null = Invoke-App '/api/disconnect' @{}

    # The server goes away altogether: the backup takes over, and no request
    # finds the way outside meanwhile. The IPv6 website is a witness, because
    # this machine can open it without the VPN.
    Start-Sleep 12
    $null = Invoke-App '/api/servers' @{ version = 1; selected = 0; profiles = @(@{ name = 'Main'; config = $Config }, @{ name = 'Spare'; config = $Backup }) } 'PUT'
    $Status = Invoke-App '/api/settings' @{ backup = $true }
    Check 'backup server: the setting is kept' ($Status.backup -eq $true)
    Connect-App
    $null = Invoke-Server @('block', 'main')
    $Watch = [Diagnostics.Stopwatch]::StartNew(); $Outside = 0; $Asked = 0; $Page = ''
    while ($Watch.Elapsed.TotalSeconds -lt 100 -and $Page -ne '198.51.101.10') {
        $Asked++
        if (Get-Page 400 $Web6) { $Outside++ }
        $Page = Get-Page 700
    }
    $Took = [math]::Round($Watch.Elapsed.TotalSeconds, 1)
    # The tunnel carries traffic a moment before the app has checked it all.
    $null = Wait-Status { param($s) $s.backup -and -not $s.backup.switching } 30
    $Status = Invoke-App '/api/status'
    Check 'backup server: it takes over' ($Page -eq '198.51.101.10') "$Took s after the first server was cut off"
    Check 'backup server: the app says so' ($Status.backup.server -eq 'Spare' -and $Status.backup.instead_of -eq 'Main' -and $Status.kill_switch) "$($Status.backup | ConvertTo-Json -Compress)"
    Check 'backup server: nothing went outside the VPN meanwhile' ($Outside -eq 0 -and $Asked -gt 10) "$Outside of $Asked requests"
    if ($Page -ne '198.51.101.10') { Show-Decisions 'backup server' }
    $null = Invoke-App '/api/disconnect' @{}
    $null = Invoke-Server @('unblock')
    Check 'backup server: OFF gives the internet back' (Wait-Page6 $Own6 20) (Get-Page6)

    # Two servers in a row: through the first one to the second.
    Start-Sleep 12
    $Status = Invoke-App '/api/settings' @{ backup = $false; second_server = 'Spare' }
    Check 'two servers in a row: the choice is kept' ($Status.second_server -eq 'Spare')
    $Status = Invoke-App '/api/connect' @{ config = $Config }
    $Watch = [Diagnostics.Stopwatch]::StartNew(); $Page = ''
    while ($Watch.Elapsed.TotalSeconds -lt 40 -and $Page -ne '198.51.101.10') { $Page = Get-Page }
    Check 'two servers in a row: websites see the second' ($Page -eq '198.51.101.10') "'$Page' $([math]::Round($Watch.Elapsed.TotalSeconds, 1)) s after ON"
    Check 'two servers in a row: the app says so' (Wait-Status { param($s) $s.connected -and $s.second_server -eq 'connected' -and $s.second_server_name -eq 'Spare' -and $s.kill_switch } 20)
    $Watch = [Diagnostics.Stopwatch]::StartNew()
    $Client = New-Object Net.WebClient; $Client.Proxy = $null
    $Bytes = try { $Client.DownloadData("http://$Web/blob/20971520").Length } catch { "$_" }
    Check 'two servers in a row: 20 MiB download is complete' ($Bytes -eq 20971520) "$Bytes bytes, $([math]::Round(20971520 * 8 / 1e6 / $Watch.Elapsed.TotalSeconds)) Mbit/s"
    Check 'two servers in a row: keys are renewed with both' (Wait-Status { param($s) $s.continuous_pq -eq 'active' } 90)
    $null = Invoke-App '/api/disconnect' @{}
    $null = Invoke-App '/api/settings' @{ second_server = '' }
    Check 'two servers in a row: OFF gives the internet back' (Wait-Page6 $Own6 20) (Get-Page6)
}
catch { $Failure = "$_ $($_.ScriptStackTrace)"; Check 'scenario completed' $false $Failure }
finally {
    if ($script:Session) {
        try { if (@($script:Results | Where-Object { -not $_.passed }).Count) { Show-Decisions 'the end' } } catch { Write-Host "log not saved: $_" }
        Stop-Process -Id $script:Session.Process.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep 2
    }
    $ErrorActionPreference = 'Continue'
    # Never leave the machine blocked: later steps upload the evidence.
    if (Test-Path $App) { Write-Host "final recover: $((& $App recover 2>&1 | Out-String).Trim())" }
    if ($Server -and -not $Server.HasExited) { Stop-Process -Id $Server.Id -Force }
    & wsl.exe --shutdown
    @{ os = [Environment]::OSVersion.VersionString; results = $script:Results } | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $Evidence 'results.json')
}
$Failed = @($script:Results | Where-Object { -not $_.passed })
if ($Failed.Count) {
    foreach ($Name in 'server.txt', 'server-errors.txt', 'app-errors.txt') {
        $File = Join-Path $Evidence $Name
        if (Test-Path $File) { Write-Host "---- $Name (end)"; Get-Content $File | Where-Object { $_ -notmatch 'DEBUG|UAPI|keepalive|handshake (initiation|response)' } | Select-Object -Last 30 | ForEach-Object { Write-Host $_ } }
    }
}
Write-Host "$($script:Results.Count - $Failed.Count) of $($script:Results.Count) checks passed"
if ($Failed.Count) { exit 1 }
exit 0
