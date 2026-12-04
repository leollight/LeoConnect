<#
.SYNOPSIS
    Strictly read-only Windows Firewall and outbound connectivity diagnostics for RemoteDesktop.

.DESCRIPTION
    Inspects active Windows Defender Firewall profile states (without modifying rules or
    requesting elevation) and optionally verifies outbound DNS, HTTPS (TCP/443), and
    TURN relay (UDP/TCP 3478/5349) reachability so Host and Controller operate cleanly
    while keeping Windows Firewall enabled with default inbound blocking.
#>
param(
    [string]$BackendUrl = "",
    [string]$TurnHost = "",
    [int]$TurnPort = 3478,
    [int]$TimeoutMs = 3000,
    [string]$JsonOutputPath = ""
)

$ErrorActionPreference = "Stop"

function Remove-DiagSecrets {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Text }
    $r = [regex]::Replace($Text, 'ACT_[A-Za-z0-9_-]{8,}', 'ACT_[REDACTED]')
    $r = [regex]::Replace($r, 'RDT_[A-Za-z0-9_-]{8,}', 'RDT_[REDACTED]')
    $r = [regex]::Replace($r, 'Bearer\s+[A-Za-z0-9\-._~+/]+=*', 'Bearer [REDACTED]')
    return $r
}

function Test-TcpPortOutbound {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 3000
    )

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            return [ordered]@{ reachable = $false; status = "TimedOutOrFirewallBlocked"; error = "TCP connection to ${TargetHost}:${Port} timed out after ${TimeoutMs}ms." }
        }
        $client.EndConnect($ar)
        return [ordered]@{ reachable = $true; status = "Connected"; error = $null }
    }
    catch {
        return [ordered]@{ reachable = $false; status = "ConnectionFailed"; error = Remove-DiagSecrets $_.Exception.Message }
    }
    finally {
        $client.Dispose()
    }
}

$profiles = New-Object System.Collections.Generic.List[object]
$firewallInspectionStatus = "Unknown"
$firewallNote = "Windows Defender Firewall can remain enabled with default inbound blocking; RemoteDesktop requires outbound HTTPS/WSS/WebRTC/TURN only."

try {
    $rawProfiles = Get-NetFirewallProfile -ErrorAction Stop
    foreach ($p in $rawProfiles) {
        $profiles.Add([ordered]@{
            name                  = [string]$p.Name
            enabled               = [bool]$p.Enabled
            defaultInboundAction  = [string]$p.DefaultInboundAction
            defaultOutboundAction = [string]$p.DefaultOutboundAction
        })
    }
    $firewallInspectionStatus = "Inspected"
}
catch {
    $firewallInspectionStatus = "Unavailable"
    $firewallNote = Remove-DiagSecrets $_.Exception.Message
}

$backendCheck = [ordered]@{ tested = $false; reachable = $null; category = "NotTested"; message = "Specify -BackendUrl to test outbound Backend HTTPS/Signalling reachability." }
if (-not [string]::IsNullOrWhiteSpace($BackendUrl)) {
    try {
        $uri = [Uri]$BackendUrl
        $port = if ($uri.IsDefaultPort) { if ($uri.Scheme -eq "https") { 443 } else { 80 } } else { $uri.Port }
        $dnsAddrs = @([System.Net.Dns]::GetHostAddresses($uri.Host) | Select-Object -First 4 | ForEach-Object { $_.ToString() })
        $tcp = Test-TcpPortOutbound -TargetHost $uri.Host -Port $port -TimeoutMs $TimeoutMs
        $backendCheck = [ordered]@{
            tested    = $true
            host      = $uri.Host
            port      = $port
            scheme    = $uri.Scheme
            dnsCount  = $dnsAddrs.Count
            reachable = $tcp.reachable
            category  = if ($tcp.reachable) { "Reachable" } else { "OutboundPortOrFirewallBlocked" }
            message   = if ($tcp.reachable) { "Outbound TCP connection to $($uri.Host):$port succeeded without opening any inbound firewall port." } else { "$($tcp.error) Ensure outbound HTTPS/$port (and WebSockets) is permitted; do NOT disable Windows Firewall." }
        }
    }
    catch {
        $backendCheck = [ordered]@{
            tested    = $true
            reachable = $false
            category  = "DnsOrUrlError"
            message   = Remove-DiagSecrets $_.Exception.Message
        }
    }
}

$turnCheck = [ordered]@{ tested = $false; reachable = $null; category = "NotTested"; message = "Specify -TurnHost to test outbound TURN relay TCP reachability." }
if (-not [string]::IsNullOrWhiteSpace($TurnHost)) {
    $tcpTurn = Test-TcpPortOutbound -TargetHost $TurnHost -Port $TurnPort -TimeoutMs $TimeoutMs
    $turnCheck = [ordered]@{
        tested    = $true
        turnHost  = $TurnHost
        turnPort  = $TurnPort
        reachable = $tcpTurn.reachable
        category  = if ($tcpTurn.reachable) { "Reachable" } else { "OutboundTurnBlocked" }
        message   = if ($tcpTurn.reachable) { "Outbound TCP reachability to TURN ${TurnHost}:${TurnPort} succeeded (keep UDP/TCP $TurnPort and TURNS 5349 outbound permitted across restrictive NATs)." } else { "$($tcpTurn.error) Permit outbound UDP/TCP $TurnPort or TLS/443/5349 toward the TURN relay." }
    }
}

$report = [ordered]@{
    schemaVersion            = "stage2g1.5-firewall-diagnostics-v1"
    generatedAtUtc           = [DateTimeOffset]::UtcNow.ToString("O")
    readOnlyDiagnostic       = $true
    firewallRuleChangesMade  = $false
    elevationRequested       = $false
    firewallInspectionStatus = $firewallInspectionStatus
    firewallNote             = $firewallNote
    profiles                 = $profiles.ToArray()
    backendConnectivity      = $backendCheck
    turnConnectivity         = $turnCheck
    guidance                 = @(
        "Keep Windows Defender Firewall enabled on Domain, Private, and Public profiles with default inbound blocking.",
        "Host and Controller communicate strictly via outbound HTTPS/WSS to Backend and outbound ICE/STUN/TURN.",
        "Do NOT open inbound TCP/RDP/arbitrary ports on Host workstations behind home or office NAT."
    )
}

if (-not [string]::IsNullOrWhiteSpace($JsonOutputPath)) {
    $dir = Split-Path -Parent $JsonOutputPath
    if (-not [string]::IsNullOrWhiteSpace($dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    $report | ConvertTo-Json -Depth 6 | Set-Content -Path $JsonOutputPath -Encoding UTF8
}

Write-Host ("Firewall Diagnostic (Read-Only): Status={0} | Profiles={1} | RuleChangesMade={2}" -f $report.firewallInspectionStatus, $report.profiles.Count, $report.firewallRuleChangesMade)
foreach ($p in $report.profiles) {
    Write-Host ("  Profile {0,-8}: Enabled={1} | DefaultInbound={2} | DefaultOutbound={3}" -f $p.name, $p.enabled, $p.defaultInboundAction, $p.defaultOutboundAction)
}
if ($backendCheck.tested) {
    Write-Host ("  Backend Outbound: Reachable={0} ({1})" -f $backendCheck.reachable, $backendCheck.category)
}
if ($turnCheck.tested) {
    Write-Host ("  TURN Outbound   : Reachable={0} ({1})" -f $turnCheck.reachable, $turnCheck.category)
}
exit 0
