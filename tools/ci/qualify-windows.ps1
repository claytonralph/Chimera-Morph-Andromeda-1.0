# SPDX-License-Identifier: Apache-2.0
# Native Windows qualification on a disposable machine (administrator).
# Installs a package, checks the signed driver, and exercises the full-tunnel
# kill switch: ON must block the internet while the server is unreachable, OFF
# must restore it, and a killed app must leave the block in place until the user
# turns Chimera on, presses Restore internet or runs "recover".
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$Architecture,
    [Parameter(Mandatory)][string]$ProfilePath,
    [Parameter(Mandatory)][string]$Evidence,
    [string]$OlderPackage
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$script:Results = @()
$App = Join-Path $env:ProgramFiles 'Chimera\chimera.exe'

function Check([string]$Name, [bool]$Passed, $Detail = '') {
    $script:Results += [pscustomobject]@{ check = $Name; passed = $Passed; detail = "$Detail" }
    $State = if ($Passed) { 'PASS' } else { 'FAIL' }
    Write-Host "${State}: $Name $(if ("$Detail") { "($Detail)" })"
}
# A literal address, so the result does not depend on DNS.
function Test-Internet {
    $Client = New-Object Net.Sockets.TcpClient
    try { return ($Client.ConnectAsync('1.1.1.1', 443).Wait(4000) -and $Client.Connected) } catch { return $false } finally { $Client.Dispose() }
}
function Wait-Internet([bool]$Wanted, [int]$Seconds) {
    $End = (Get-Date).AddSeconds($Seconds)
    do { if ((Test-Internet) -eq $Wanted) { return $true }; Start-Sleep 1 } while ((Get-Date) -lt $End)
    return $false
}
function Start-App([string]$Name) {
    $Out = Join-Path $env:TEMP "$Name-$([guid]::NewGuid().ToString('N')).txt"
    $Process = Start-Process -FilePath $App -ArgumentList '--no-browser' -PassThru -WindowStyle Hidden -RedirectStandardOutput $Out -RedirectStandardError (Join-Path $Evidence "$Name-stderr.txt")
    $null = $Process.Handle # keeps ExitCode available
    for ($i = 0; $i -lt 60; $i++) {
        $Text = if (Test-Path $Out) { Get-Content -Raw $Out } else { '' }
        if ("$Text" -match '(http://[\d.]+:\d+)/?#(\S+)') { return @{ Process = $Process; Origin = $Matches[1]; Token = $Matches[2] } }
        Start-Sleep -Milliseconds 500
    }
    throw 'The app did not print its control address.'
}
function Invoke-App($Session, [string]$Path, $Body = $null) {
    $Request = @{ Uri = $Session.Origin + $Path; Headers = @{ Authorization = "Bearer $($Session.Token)"; Origin = $Session.Origin }; TimeoutSec = 300; UseBasicParsing = $true }
    if ($null -ne $Body) { $Request.Method = 'POST'; $Request.ContentType = 'application/json'; $Request.Body = ($Body | ConvertTo-Json -Compress) }
    try { return (Invoke-WebRequest @Request).Content | ConvertFrom-Json }
    catch { throw "$Path failed: $($_.Exception.Message) $($_.ErrorDetails.Message)" }
}
# Kills the app as a crash would, and checks that the block outlives it.
function Stop-Unexpectedly($Session) {
    Stop-Process -Id $Session.Process.Id -Force
    $Session.Process.WaitForExit()
    Start-Sleep 3
    Check 'app killed: the internet stays blocked' (-not (Test-Internet) -and -not (Test-Internet))
    return $null
}
# Returns the exit code and output; a refusal is a result, not a script error.
function Invoke-Recover {
    $ErrorActionPreference = 'Continue'
    $Text = (& $App recover 2>&1 | ForEach-Object { "$_" } | Out-String).Trim()
    return @{ Code = $LASTEXITCODE; Text = $Text }
}
# Another Wi-Fi as Windows shows it: the default route gets another router.
function Get-DefaultRoute {
    Get-NetRoute -PolicyStore ActiveStore -DestinationPrefix '0.0.0.0/0' | Where-Object { $_.NextHop -ne '0.0.0.0' } |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
}
function Set-Router([string]$Router) {
    $Old = Get-DefaultRoute
    New-NetRoute -InterfaceIndex $Old.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -NextHop $Router -RouteMetric $Old.RouteMetric -PolicyStore ActiveStore | Out-Null
    $Old | Remove-NetRoute -Confirm:$false
}
# Callers wrap the result in @(): PowerShell unrolls a single route.
function Get-ServerRoutes { Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -eq "$ServerAddress/32" } }
function Wait-ServerRoute([string]$Router, [int]$Seconds) {
    $End = (Get-Date).AddSeconds($Seconds)
    do {
        $Routes = @(Get-ServerRoutes)
        if ($Routes.Count -eq 1 -and $Routes[0].NextHop -eq $Router) { return $true }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $End)
    return $false
}
function Save-Log($Session, [string]$Name) {
    try { (Invoke-App $Session '/api/logs').lines | Set-Content (Join-Path $Evidence "$Name.txt") } catch { Write-Host "log not saved: $_" }
}

$Session = $null
try {
    $Native = $env:PROCESSOR_ARCHITECTURE.ToLowerInvariant()
    Check 'runs natively on the package architecture' ($Native -eq $Architecture) $Native
    if ($OlderPackage) {
        & (Join-Path $OlderPackage 'Install-Chimera.ps1')
        $Before = (& $App version | Out-String).Trim()
        & (Join-Path $Package 'Install-Chimera.ps1')
        $After = (& $App version | Out-String).Trim()
        Check 'installer updates the older version' ($Before -match '^Chimera \d' -and $After -match '^Chimera \d' -and $Before -ne $After) "$Before to $After"
    } else { & (Join-Path $Package 'Install-Chimera.ps1') }
    Check 'installer completes' (Test-Path $App)
    $Signature = Get-AuthenticodeSignature (Join-Path $env:ProgramFiles 'Chimera\wintun.dll')
    Check 'network driver library has a valid signature' ($Signature.Status -eq 'Valid') $Signature.SignerCertificate.Subject
    $Version = (& $App version | Out-String).Trim()
    Check 'installed app runs' ($LASTEXITCODE -eq 0 -and $Version -match '^Chimera \d') $Version
    Check 'baseline: internet works before connecting' (Wait-Internet $true 20)

    Write-Host "MTU properties: $((Get-NetIPInterface | Select-Object -First 1 | Get-Member -Name 'NlMtu*' | ForEach-Object Name) -join ', ')"
    $Connect = @{ config = [string](Get-Content -Raw $ProfilePath) }
    $Session = Start-App 'app'
    $Watch = [Diagnostics.Stopwatch]::StartNew()
    $Status = Invoke-App $Session '/api/connect' $Connect
    $On = [math]::Round($Watch.Elapsed.TotalSeconds, 1)
    Check 'ON takes less than 15 s' ($On -lt 15) "$On s"
    Check 'ON starts a full tunnel with the kill switch' ($Status.full_tunnel -and $Status.kill_switch) "full_tunnel=$($Status.full_tunnel) kill_switch=$($Status.kill_switch) dns=$($Status.vpn_dns_configured)"
    # Every IPv6 packet goes into the tunnel, whether this machine has an IPv6
    # network or not.
    $Six = @(Get-NetRoute -PolicyStore ActiveStore -AddressFamily IPv6 | Where-Object DestinationPrefix -In '::/1', '8000::/1')
    $Six += @(Get-NetIPAddress -InterfaceIndex $Six[0].InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object IPAddress -Like 'fd*')
    Check 'IPv6 goes into the tunnel as well' ($Status.ipv6 -eq 'tunnel' -and $Six.Count -eq 3) "$($Status.ipv6): $(($Six | ForEach-Object { $_.DestinationPrefix, $_.IPAddress } | Where-Object { $_ }) -join ', ')"
    Check 'tunnel adapter exists' ([bool](Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match 'Wintun|Chimera|WireGuard|Amnezia' -or $_.Name -match 'Chimera' }))
    Check 'kill switch blocks the internet while the server is unreachable' (-not (Test-Internet) -and -not (Test-Internet))
    Save-Log $Session 'app-log-connected'
    $null = Invoke-App $Session '/api/disconnect' @{}
    Check 'OFF restores the internet' (Wait-Internet $true 30)
    Check 'OFF removes the IPv6 routes' (@(Get-NetRoute -PolicyStore ActiveStore -AddressFamily IPv6 | Where-Object DestinationPrefix -In '::/1', '8000::/1').Count -eq 0)

    # Joining another network while connected, and coming back.
    $ServerAddress = [regex]::Match($Connect.config, '(?m)^Endpoint\s*=\s*([\d.]+):').Groups[1].Value
    $Home1 = (Get-DefaultRoute).NextHop
    $Parts = $Home1.Split('.')
    $Other = '{0}.{1}.{2}.{3}' -f $Parts[0], $Parts[1], $Parts[2], $(if ([int]$Parts[3] -eq 2) { 3 } else { 2 })
    $null = Invoke-App $Session '/api/connect' $Connect
    Check 'the server is reached through the current router' (Wait-ServerRoute $Home1 5) "server $ServerAddress, router $Home1"
    Set-Router $Other
    Check 'another network: the route to the server follows' (Wait-ServerRoute $Other 30) "now via $((Get-ServerRoutes).NextHop -join ', ')"
    Check 'another network: the kill switch still blocks' (-not (Test-Internet))
    Set-Router $Home1
    Check 'back again: the route to the server follows' (Wait-ServerRoute $Home1 30) "now via $((Get-ServerRoutes).NextHop -join ', ')"
    Set-Router $Other
    $null = Wait-ServerRoute $Other 30
    Save-Log $Session 'app-log-moved'
    Check 'the app noticed the other network' ([bool](Select-String -Quiet -Path (Join-Path $Evidence 'app-log-moved.txt') -Pattern 'joined another network'))
    $Status = Invoke-App $Session '/api/disconnect' @{}
    Check 'OFF on another network leaves no route behind' (-not $Status.connected -and @(Get-ServerRoutes).Count -eq 0) "$(@(Get-ServerRoutes).Count) left"
    Set-Router $Home1
    Check 'the internet works again on the first network' (Wait-Internet $true 30)
    $null = Invoke-App $Session '/api/connect' $Connect

    # Crash 1: come back by pressing ON.
    $Session = Stop-Unexpectedly $Session
    $Session = Start-App 'app-after-crash-1'
    Check 'reopened app reports the block' ((Invoke-App $Session '/api/status').blocked_by_earlier_session -eq $true)
    Check 'internet stays blocked while the app is open but OFF' (-not (Test-Internet))
    $Status = Invoke-App $Session '/api/connect' $Connect
    Check 'ON reconnects over the old block' ($Status.kill_switch -and -not $Status.blocked_by_earlier_session)
    Check 'the new session still blocks' (-not (Test-Internet))
    # A second copy of Chimera must not be able to remove live protection.
    $Recover = Invoke-Recover
    Check 'recover is refused while connected' ($Recover.Code -ne 0 -and -not (Test-Internet)) $Recover.Text
    $Live = $false
    try { $null = Invoke-App $Session '/api/restore' @{} } catch { $Live = $true }
    Check 'Restore internet is refused while connected' ($Live -and -not (Test-Internet))
    $null = Invoke-App $Session '/api/disconnect' @{}
    Check 'OFF restores the internet after a crash' (Wait-Internet $true 30)

    # Crash 2: come back with the Restore internet button.
    $null = Invoke-App $Session '/api/connect' $Connect
    $Session = Stop-Unexpectedly $Session
    $Session = Start-App 'app-after-crash-2'
    $Status = Invoke-App $Session '/api/restore' @{}
    Check 'Restore internet works' ((Wait-Internet $true 30) -and -not $Status.blocked_by_earlier_session)

    # Crash 3: come back with the command line.
    $null = Invoke-App $Session '/api/connect' $Connect
    $Session = Stop-Unexpectedly $Session
    $Recover = Invoke-Recover
    Check 'recover restores the internet' ($Recover.Code -eq 0 -and (Wait-Internet $true 30)) $Recover.Text

    $Session = Start-App 'app-final'
    Check 'nothing is reported as blocked afterwards' ((Invoke-App $Session '/api/status').blocked_by_earlier_session -eq $false)
    Save-Log $Session 'app-log-final'
    try { $null = Invoke-App $Session '/api/quit' @{} } catch { Write-Host "quit: $_" }
    Check 'app exits cleanly' ($Session.Process.WaitForExit(30000) -and $Session.Process.ExitCode -eq 0) $Session.Process.ExitCode
    $Session = $null
    Check 'internet works after exit' (Wait-Internet $true 30)

    # Start with the computer: the scheduled task, run now as a logon would.
    $Session = Start-App 'app-autostart'
    $Refused = $false
    try { & (Join-Path $Package 'Install-Chimera.ps1') } catch { $Refused = "$_" -match 'is running' }
    Check 'installer refuses while the app is running' $Refused
    $Choice = Invoke-App $Session '/api/settings' @{ autostart = $true }
    $Task = Get-ScheduledTask -TaskName 'Chimera VPN' -ErrorAction SilentlyContinue
    Check 'start with the computer creates its task' ($Choice.autostart -and $Task -and $Task.Actions[0].Execute -eq $App -and $Task.Principal.RunLevel -eq 'Highest') "$($Task.Actions[0].Execute) $($Task.Actions[0].Arguments) $($Task.Principal.RunLevel)"
    try { $null = Invoke-App $Session '/api/quit' @{} } catch { Write-Host "quit: $_" }
    $null = $Session.Process.WaitForExit(30000)
    $Session = $null
    Start-ScheduledTask -TaskName 'Chimera VPN'
    Start-Sleep 8
    $Quiet = @(Get-Process -Name chimera -ErrorAction SilentlyContinue)
    # A hosted machine without a desktop session cannot run a logon task.
    if ($Quiet.Count) {
        Check 'the task starts the app in the background' ($Quiet.Count -eq 1) "$($Quiet.Count) running"
        $Quiet | Stop-Process -Force
        Start-Sleep 2
    } else { Write-Host "NOTE: the task did not run here: $((Get-ScheduledTaskInfo -TaskName 'Chimera VPN').LastTaskResult)" }
    $Report = & (Join-Path $Package 'Uninstall-Chimera.ps1') -Inspect | ConvertFrom-Json
    Check 'removal review finds only installer files' ($Report.application_directory -eq 'present' -and $Report.unclassified_entries -eq 0) ($Report | ConvertTo-Json -Compress)
    & (Join-Path $Package 'Uninstall-Chimera.ps1') -Remove
    Check 'uninstall removes the app, its task and the shortcut' (-not (Test-Path (Join-Path $env:ProgramFiles 'Chimera')) -and -not (Get-ScheduledTask -TaskName 'Chimera VPN' -ErrorAction SilentlyContinue) -and -not (Test-Path (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Chimera VPN.lnk')))
    Check 'internet works after the uninstall' (Wait-Internet $true 30)
}
catch { Check 'scenario completed' $false $_ }
finally {
    if ($Session) { Save-Log $Session 'app-log-failure'; Stop-Process -Id $Session.Process.Id -Force -ErrorAction SilentlyContinue }
    # Never leave the machine blocked: later steps upload the evidence.
    if (Test-Path $App) { Start-Sleep 2; Write-Host "final recover: $((Invoke-Recover).Text)" }
    @{ architecture = $Architecture; os = [Environment]::OSVersion.VersionString; results = $script:Results } | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $Evidence 'results.json')
}
if (@($script:Results | Where-Object { -not $_.passed }).Count) {
    Get-ChildItem $Evidence -Filter '*.txt' | ForEach-Object {
        Write-Host "---- $($_.Name) (end)"
        Get-Content $_.FullName | Where-Object { $_ -notmatch 'DEBUG' } | Select-Object -Last 40 | ForEach-Object { Write-Host $_ }
    }
}
$Failed = @($script:Results | Where-Object { -not $_.passed })
Write-Host "$($script:Results.Count - $Failed.Count) of $($script:Results.Count) checks passed"
if ($Failed.Count) { exit 1 }
exit 0
