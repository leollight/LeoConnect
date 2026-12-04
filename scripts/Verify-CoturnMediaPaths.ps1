param(
    [Parameter(Mandatory = $true)]
    [string]$BackendBaseUrl,

    [Parameter(Mandatory = $true)]
    [string]$TurnHost,

    [int]$TurnPort = 3478,
    [int]$TurnTlsPort = 5349,
    [string]$TurnTransport = "udp",

    [Parameter(Mandatory = $true)]
    [string]$TurnSharedSecret
)

$ErrorActionPreference = "Stop"

Write-Host "=== Stage 2B.4 Coturn & Media Path Live Verification ===" -ForegroundColor Cyan
Write-Host "Backend URL : $BackendBaseUrl"
Write-Host "TURN Host   : ${TurnHost}:$TurnPort (TLS fallback port $TurnTlsPort, transport=$TurnTransport)"
Write-Host "Secret Hygiene: TURN shared secret is held in process environment only and redacted from output."

if ($TurnSharedSecret.Length -lt 32) {
    throw "TURN shared secret must be at least 32 characters."
}

# 1. Backend health & configuration validation
$health = Invoke-RestMethod -Uri "$($BackendBaseUrl.TrimEnd('/'))/api/health" -Method Get -TimeoutSec 10
Write-Host ("Backend /api/health -> Status={0}, Ready={1}, DatabaseReady={2}, TurnConfigured={3}, TurnStatus={4}, IceTransportPolicy={5}" -f `
    $health.status, $health.ready, $health.databaseReady, $health.turnConfigured, $health.turnStatus, $health.iceTransportPolicy)

if ($null -eq $health.ready -or $null -eq $health.databaseReady -or $null -eq $health.turnConfigured -or [string]::IsNullOrWhiteSpace([string]$health.iceTransportPolicy)) {
    throw "Backend /api/health response is missing one or more required validation fields (ready, databaseReady, turnConfigured, iceTransportPolicy)."
}
if (-not [bool]$health.databaseReady) {
    throw "Backend /api/health reported databaseReady=false."
}
if (-not [bool]$health.turnConfigured) {
    throw "Backend /api/health reported turnConfigured=false. Configure TURN before running Coturn media verification."
}
if ($health.iceTransportPolicy -notin @("all", "relay")) {
    throw "Backend /api/health reported unexpected iceTransportPolicy='$($health.iceTransportPolicy)' (expected 'all' or 'relay')."
}
if (-not [bool]$health.ready) {
    Write-Warning "Backend /api/health reported ready=false (for example, initial Administrator setup may not be completed yet)."
}

# 2. TCP listening port checks (STUN/TURN TCP & TURNS TLS)
foreach ($portCheck in @(
    @{ Name = "TURN TCP/STUN"; Port = $TurnPort },
    @{ Name = "TURN TLS (turns:)"; Port = $TurnTlsPort }
)) {
    $res = Test-NetConnection -ComputerName $TurnHost -Port $portCheck.Port -WarningAction SilentlyContinue
    Write-Host ("Port Check {0} ({1}:{2}) -> TcpSucceeded={3}" -f $portCheck.Name, $TurnHost, $portCheck.Port, $res.TcpTestSucceeded)
}

Write-Host "Note: UDP port 3478 and ephemeral UDP relay ports (49152-65535/udp) cannot be verified by Test-NetConnection TCP checks;" -ForegroundColor Yellow
Write-Host "running real WebRTC RelayOnly media verification against the external Coturn server next..." -ForegroundColor Yellow

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$testProj = Join-Path $repoRoot "tests\RemoteDesktop.Windows.IntegrationTests\RemoteDesktop.Windows.IntegrationTests.csproj"

$prevHost = $env:RD_LIVE_TURN_HOST
$prevPort = $env:RD_LIVE_TURN_PORT
$prevTransport = $env:RD_LIVE_TURN_TRANSPORT
$prevSecret = $env:RD_LIVE_TURN_SECRET
try {
    $env:RD_LIVE_TURN_HOST = $TurnHost
    $env:RD_LIVE_TURN_PORT = "$TurnPort"
    $env:RD_LIVE_TURN_TRANSPORT = $TurnTransport
    $env:RD_LIVE_TURN_SECRET = $TurnSharedSecret

    dotnet test $testProj -c Release --filter "FullyQualifiedName~LiveExternalCoturn_SeparateNetwork_OptInVerification" --logger "console;verbosity=detailed"
    if ($LASTEXITCODE -ne 0) {
        throw "Live external Coturn WebRTC RelayOnly verification failed (exit code $LASTEXITCODE)."
    }
}
finally {
    $env:RD_LIVE_TURN_HOST = $prevHost
    $env:RD_LIVE_TURN_PORT = $prevPort
    $env:RD_LIVE_TURN_TRANSPORT = $prevTransport
    $env:RD_LIVE_TURN_SECRET = $prevSecret
}
