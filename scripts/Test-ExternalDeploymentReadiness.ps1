<#
.SYNOPSIS
    Strictly read-only external international deployment readiness verifier for RemoteDesktop.

.DESCRIPTION
    Validates that a target RemoteDesktop Backend URL and Coturn STUN/TURN endpoint are
    externally reachable over HTTPS/TLS (never loopback/plaintext HTTP for international use),
    without modifying workstation settings, firewall rules, services, or secrets.
#>
param(
    [string]$BackendUrl = "",
    [string]$TurnHost = "",
    [int]$TurnPort = 3478,
    [int]$TurnTlsPort = 5349,
    [int]$TimeoutMs = 5000,
    [string]$JsonOutputPath = ""
)

$ErrorActionPreference = "Stop"

function Remove-DiagSecrets {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Text }
    $r = [regex]::Replace($Text, 'ACT_[A-Za-z0-9_-]{8,}', 'ACT_[REDACTED]')
    $r = [regex]::Replace($r, 'RDT_[A-Za-z0-9_-]{8,}', 'RDT_[REDACTED]')
    $r = [regex]::Replace($r, 'INV_[A-Za-z0-9_-]{8,}', 'INV_[REDACTED]')
    $r = [regex]::Replace($r, 'Bearer\s+[A-Za-z0-9\-._~+/]+=*', 'Bearer [REDACTED]')
    return $r
}

function Test-TcpPortOutbound {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 5000
    )

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            return [ordered]@{ reachable = $false; status = "TimedOut"; error = "TCP connection to ${TargetHost}:${Port} timed out after ${TimeoutMs}ms." }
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

$errors = New-Object System.Collections.Generic.List[string]
$warnings = New-Object System.Collections.Generic.List[string]
$backendResult = [ordered]@{
    url                 = $BackendUrl
    isHttps             = $false
    isPublicNonLoopback = $false
    healthReachable     = $false
    backendReady        = $false
    turnConfigured      = $false
    iceTransportPolicy  = "unknown"
    controllerPageOk    = $false
    error               = $null
}

if ([string]::IsNullOrWhiteSpace($BackendUrl)) {
    $errors.Add("BackendUrl is required (e.g., https://rdp.your-domain.example).")
}
else {
    try {
        $uri = [Uri]$BackendUrl.Trim().TrimEnd('/')
        $backendResult.isHttps = ($uri.Scheme -eq "https")
        $hostLower = $uri.Host.ToLowerInvariant()
        $isLoopback = $uri.IsLoopback -or ($hostLower -in @("localhost", "127.0.0.1", "::1"))
        $backendResult.isPublicNonLoopback = -not $isLoopback

        if (-not $backendResult.isHttps) {
            $errors.Add("BackendUrl must use HTTPS for international two-PC testing (observed '$($uri.Scheme)').")
        }
        if (-not $backendResult.isPublicNonLoopback) {
            $errors.Add("BackendUrl points to a loopback address ('$($uri.Host)'), which is unreachable from another country.")
        }

        if ($backendResult.isHttps -and $backendResult.isPublicNonLoopback) {
            $healthUrl = "$($uri.AbsoluteUri.TrimEnd('/'))/api/health"
            try {
                $health = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec ([Math]::Max(2, [int]($TimeoutMs / 1000)))
                $backendResult.healthReachable = $true
                $backendResult.backendReady = [bool]$health.ready
                $backendResult.turnConfigured = [bool]$health.turnConfigured
                $backendResult.iceTransportPolicy = [string]$health.iceTransportPolicy
                if (-not $backendResult.backendReady) {
                    $errors.Add("Backend /api/health reported ready=false.")
                }
                if (-not $backendResult.turnConfigured) {
                    $errors.Add("Backend /api/health reported turnConfigured=false; international fallback requires Coturn.")
                }
            }
            catch {
                $backendResult.error = Remove-DiagSecrets $_.Exception.Message
                $errors.Add("Failed reaching $healthUrl : $($backendResult.error)")
            }

            $ctrlUrl = "$($uri.AbsoluteUri.TrimEnd('/'))/download/controller"
            try {
                $resp = Invoke-WebRequest -Uri $ctrlUrl -Method Get -UseBasicParsing -TimeoutSec ([Math]::Max(2, [int]($TimeoutMs / 1000)))
                $backendResult.controllerPageOk = ($resp.StatusCode -eq 200)
            }
            catch {
                $warnings.Add("Controller download page check ($ctrlUrl) failed: $(Remove-DiagSecrets $_.Exception.Message)")
            }
        }
    }
    catch {
        $backendResult.error = Remove-DiagSecrets $_.Exception.Message
        $errors.Add("Invalid BackendUrl '$BackendUrl': $($backendResult.error)")
    }
}

$turnResult = [ordered]@{
    turnHost       = $TurnHost
    turnPort       = $TurnPort
    turnTlsPort    = $TurnTlsPort
    tcpReachable   = $null
    tlsReachable   = $null
    status         = "NotTested"
}

if ([string]::IsNullOrWhiteSpace($TurnHost)) {
    $warnings.Add("TurnHost was not provided; specify -TurnHost turn.your-domain.example to verify TURN TCP/TLS reachability.")
}
else {
    $turnLower = $TurnHost.Trim().ToLowerInvariant()
    if ($turnLower -in @("localhost", "127.0.0.1", "::1")) {
        $errors.Add("TurnHost '$TurnHost' is loopback and cannot relay international traffic.")
        $turnResult.status = "InvalidLoopback"
    }
    else {
        $tcp = Test-TcpPortOutbound -TargetHost $TurnHost -Port $TurnPort -TimeoutMs $TimeoutMs
        $tls = Test-TcpPortOutbound -TargetHost $TurnHost -Port $TurnTlsPort -TimeoutMs $TimeoutMs
        $turnResult.tcpReachable = $tcp.reachable
        $turnResult.tlsReachable = $tls.reachable
        $turnResult.status = if ($tcp.reachable -or $tls.reachable) { "Reachable" } else { "Unreachable" }
        if (-not $tcp.reachable) {
            $warnings.Add("TURN TCP port $TurnPort on $TurnHost was unreachable: $($tcp.error)")
        }
        if (-not $tls.reachable) {
            $warnings.Add("TURNS TLS port $TurnTlsPort on $TurnHost was unreachable: $($tls.error)")
        }
        if (-not $tcp.reachable -and -not $tls.reachable) {
            $errors.Add("Neither TURN TCP/$TurnPort nor TURNS TLS/$TurnTlsPort is reachable on $TurnHost.")
        }
    }
}

$externalReady = ($errors.Count -eq 0) -and $backendResult.healthReachable -and $backendResult.backendReady -and $backendResult.turnConfigured
$report = [ordered]@{
    schemaVersion               = "stage2g1.5-external-readiness-v1"
    generatedAtUtc              = [DateTimeOffset]::UtcNow.ToString("O")
    readOnlyDiagnostic          = $true
    workstationModified         = $false
    externalInfrastructureReady = $externalReady
    backend                     = $backendResult
    turn                        = $turnResult
    errors                      = $errors.ToArray()
    warnings                    = $warnings.ToArray()
}

if (-not [string]::IsNullOrWhiteSpace($JsonOutputPath)) {
    $dir = Split-Path -Parent $JsonOutputPath
    if (-not [string]::IsNullOrWhiteSpace($dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    $report | ConvertTo-Json -Depth 6 | Set-Content -Path $JsonOutputPath -Encoding UTF8
}

Write-Host ("External Deployment Readiness (Read-Only): Ready={0} | Errors={1} | Warnings={2}" -f $externalReady, $errors.Count, $warnings.Count)
foreach ($e in $errors) { Write-Host ("  [ERROR] {0}" -f $e) }
foreach ($w in $warnings) { Write-Host ("  [WARN]  {0}" -f $w) }

if ($externalReady) { exit 0 }
exit 2
