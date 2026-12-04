<#
.SYNOPSIS
    Starts a completely isolated local Stage 2G.1.2 test environment:
      - User-space PostgreSQL 17 cluster in $TestRoot\pgdata on port 55432 (NEVER touches port 5432 or Windows services)
      - Isolated test session signing key in $TestRoot\keys\test-session-signing.key
      - Staged Host installer binaries + host-package-manifest.json in $TestRoot\HostInstaller
      - Real RemoteDesktop.Backend HTTP server on http://127.0.0.1:55180
#>
param(
    [string]$TestRoot = "$env:LOCALAPPDATA\RemoteDesktop\TestEnv-2G1.2",
    [int]$PostgresPort = 55432,
    [int]$BackendPort = 55180,
    [string]$PostgresBinDir = "C:\Program Files\PostgreSQL\17\bin",
    [string]$HostPackageDir = "",
    [string]$BackendExeOrDll = ""
)

$ErrorActionPreference = "Stop"

if ($PostgresPort -eq 5432) {
    throw "Safety refusal: PostgresPort must NEVER be 5432 (production/dev PostgreSQL port). Use an isolated port such as 55432."
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ResolvedRoot = [System.IO.Path]::GetFullPath($TestRoot)
$ForbiddenParent = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "src\RemoteDesktop.Backend\App_Data"))
if ($ResolvedRoot.StartsWith($ForbiddenParent, [System.StringComparison]::OrdinalIgnoreCase) -or
    $ResolvedRoot.StartsWith([System.IO.Path]::GetFullPath($RepoRoot), [System.StringComparison]::OrdinalIgnoreCase) -or
    $ResolvedRoot -match '\\Program Files') {
    throw "Safety refusal: TestRoot '$ResolvedRoot' must reside outside the repository workspace, App_Data, and Program Files."
}

$initdbExe = Join-Path $PostgresBinDir "initdb.exe"
$pgCtlExe = Join-Path $PostgresBinDir "pg_ctl.exe"
$psqlExe = Join-Path $PostgresBinDir "psql.exe"
foreach ($bin in @($initdbExe, $pgCtlExe, $psqlExe)) {
    if (-not (Test-Path $bin)) {
        throw "Required PostgreSQL binary not found: '$bin'"
    }
}

function Test-LocalPortOpen([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne(250, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Get-FileSha256Lower([string]$FilePath) {
    return (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
}

$pgData = Join-Path $ResolvedRoot "pgdata"
$logsDir = Join-Path $ResolvedRoot "logs"
$keysDir = Join-Path $ResolvedRoot "keys"
$downloadsDir = Join-Path $ResolvedRoot "downloads"
$hostStageDir = Join-Path $ResolvedRoot "HostInstaller"
$statePath = Join-Path $ResolvedRoot "env-state.json"

New-Item -ItemType Directory -Force -Path $ResolvedRoot, $logsDir, $keysDir, $downloadsDir, $hostStageDir | Out-Null

# If existing backend PID from previous test state is still alive, stop it cleanly first.
if (Test-Path $statePath) {
    try {
        $prev = Get-Content $statePath -Raw | ConvertFrom-Json
        if ($prev.BackendPid) {
            $p = Get-Process -Id ([int]$prev.BackendPid) -ErrorAction SilentlyContinue
            if ($p -and ($p.ProcessName -in @("RemoteDesktop.Backend", "dotnet"))) {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 300
            }
        }
    }
    catch {
        # Best-effort cleanup of stale test backend process
    }
}

if (Test-LocalPortOpen $BackendPort) {
    throw "Port $BackendPort is already in use on 127.0.0.1. Choose a free -BackendPort or stop the prior test backend."
}

$pgPwFile = Join-Path $keysDir "pg-test.pw"
$pgUser = "rd_test_admin"
$pgDbName = "remotedesktop_stage2g12_test"

if (-not (Test-Path (Join-Path $pgData "PG_VERSION"))) {
    if (Test-LocalPortOpen $PostgresPort) {
        throw "Port $PostgresPort is already accepting TCP connections outside this test cluster."
    }

    New-Item -ItemType Directory -Force -Path $pgData | Out-Null
    $rngBytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($rngBytes) } finally { $rng.Dispose() }
    $pgPass = ([Convert]::ToBase64String($rngBytes)) -replace '[^A-Za-z0-9]', 'A'
    Write-Utf8NoBom $pgPwFile $pgPass

    Write-Host "Initializing isolated PostgreSQL 17 cluster in '$pgData' (port $PostgresPort)..."
    $initOut = & $initdbExe -D $pgData -U $pgUser --auth=scram-sha-256 --pwfile="$pgPwFile" -E UTF8 --no-locale 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "initdb.exe failed ($LASTEXITCODE): $($initOut | Out-String)"
    }
}
else {
    if (-not (Test-Path $pgPwFile)) {
        throw "Existing PG test cluster at '$pgData' is missing '$pgPwFile'. Run Reset-LocalOnboardingTestEnv.ps1."
    }
    $pgPass = (Get-Content $pgPwFile -Raw).Trim()
}

$pgLog = Join-Path $logsDir "postgresql-test.log"
& $pgCtlExe -D $pgData status *> $null
if ($LASTEXITCODE -ne 0) {
    if (Test-LocalPortOpen $PostgresPort) {
        throw "Port $PostgresPort is already in use by another process."
    }
    Write-Host "Starting isolated user-space PostgreSQL cluster on 127.0.0.1:$PostgresPort..."
    $pgOpts = "-p $PostgresPort -h 127.0.0.1"
    $null = Start-Process -FilePath $pgCtlExe `
        -ArgumentList @("-D", "`"$pgData`"", "-l", "`"$pgLog`"", "-o", "`"$pgOpts`"", "start") `
        -WindowStyle Hidden `
        -PassThru
}
else {
    Write-Host "Isolated PostgreSQL cluster at '$pgData' is already running."
}

$env:PGPASSWORD = $pgPass
try {
    $pgAccepting = $false
    $pgDeadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $pgDeadline) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $pingOut = (& $psqlExe -h 127.0.0.1 -p $PostgresPort -U $pgUser -d postgres -tAc "SELECT 1;" 2>$null | Out-String).Trim()
            if ($LASTEXITCODE -eq 0 -and $pingOut -eq "1") {
                $pgAccepting = $true
                break
            }
        }
        finally {
            $ErrorActionPreference = $prevEap
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $pgAccepting) {
        throw "Isolated PostgreSQL did not accept SQL queries on 127.0.0.1:$PostgresPort within 25s. Check '$pgLog'."
    }

    $existsOut = (& $psqlExe -h 127.0.0.1 -p $PostgresPort -U $pgUser -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$pgDbName';" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "psql readiness query failed ($LASTEXITCODE): $existsOut"
    }
    if ($existsOut -ne "1") {
        Write-Host "Creating isolated test database '$pgDbName'..."
        $createOut = & $psqlExe -h 127.0.0.1 -p $PostgresPort -U $pgUser -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE $pgDbName;" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Failed creating test database '$pgDbName': $($createOut | Out-String)"
        }
    }
}
finally {
    Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
}

# Create isolated test signing key (never touches workspace App_Data\session-signing.key)
$testKeyPath = Join-Path $keysDir "test-session-signing.key"
if (-not (Test-Path $testKeyPath)) {
    $keyBytes = New-Object byte[] 48
    $rng2 = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng2.GetBytes($keyBytes) } finally { $rng2.Dispose() }
    Write-Utf8NoBom $testKeyPath ([Convert]::ToBase64String($keyBytes))
}

# Stage Host Installer payload into isolated HostInstaller folder
if (Test-Path $hostStageDir) {
    Remove-Item $hostStageDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $hostStageDir | Out-Null

if (-not [string]::IsNullOrWhiteSpace($HostPackageDir) -and (Test-Path $HostPackageDir)) {
    Copy-Item (Join-Path $HostPackageDir "*") $hostStageDir -Recurse -Force
}
else {
    $instBuild = Join-Path $RepoRoot "src\RemoteDesktop.Host.Installer\bin\Release\net10.0-windows10.0.19041.0"
    $svcBuild = Join-Path $RepoRoot "src\RemoteDesktop.Host.Service\bin\Release\net10.0-windows10.0.19041.0"
    $agentBuild = Join-Path $RepoRoot "src\RemoteDesktop.Host.Agent\bin\Release\net10.0-windows10.0.19041.0"
    foreach ($dirCheck in @($instBuild, $svcBuild, $agentBuild)) {
        if (-not (Test-Path $dirCheck)) {
            throw "Release build output not found at '$dirCheck'. Run 'dotnet build RemoteDesktop.sln -c Release' or pass -HostPackageDir."
        }
    }

    Copy-Item (Join-Path $instBuild "*") $hostStageDir -Recurse -Force
    $payloadDst = Join-Path $hostStageDir "Payload"
    New-Item -ItemType Directory -Force -Path $payloadDst | Out-Null
    Copy-Item (Join-Path $svcBuild "*") $payloadDst -Recurse -Force
    Copy-Item (Join-Path $agentBuild "*") $payloadDst -Recurse -Force

    $manifestEntries = @()
    foreach ($rel in @("RemoteDesktop.Host.Installer.exe", "Payload/RemoteDesktop.Host.Service.exe", "Payload/RemoteDesktop.Host.Agent.exe")) {
        $full = Join-Path $hostStageDir ($rel.Replace('/', '\'))
        if (-not (Test-Path $full)) {
            throw "Expected host binary missing at '$full'"
        }
        $fi = Get-Item $full
        $manifestEntries += [ordered]@{
            relativePath = $rel
            sha256       = Get-FileSha256Lower $full
            sizeBytes    = [long]$fi.Length
        }
    }

    $manifestObj = [ordered]@{
        product                      = "RemoteDesktop.Host"
        version                      = "1.0.0-stage2g1.2"
        runtime                      = "win-x64"
        requireAuthenticodeSignature = $false
        generatedAtUtc               = [DateTimeOffset]::UtcNow.ToString("O")
        files                        = $manifestEntries
    }
    Write-Utf8NoBom (Join-Path $hostStageDir "host-package-manifest.json") ($manifestObj | ConvertTo-Json -Depth 5)
}

# Locate Backend binary
$filePath = ""
$argList = @()
if (-not [string]::IsNullOrWhiteSpace($BackendExeOrDll) -and (Test-Path $BackendExeOrDll)) {
    if ($BackendExeOrDll.EndsWith(".dll", [System.StringComparison]::OrdinalIgnoreCase)) {
        $filePath = "dotnet"
        $argList = @($BackendExeOrDll)
    }
    else {
        $filePath = $BackendExeOrDll
    }
}
else {
    $relExe = Join-Path $RepoRoot "src\RemoteDesktop.Backend\bin\Release\net10.0\RemoteDesktop.Backend.exe"
    $relDll = Join-Path $RepoRoot "src\RemoteDesktop.Backend\bin\Release\net10.0\RemoteDesktop.Backend.dll"
    if (Test-Path $relExe) {
        $filePath = $relExe
    }
    elseif (Test-Path $relDll) {
        $filePath = "dotnet"
        $argList = @($relDll)
    }
    else {
        throw "RemoteDesktop.Backend Release binary not found. Build solution in Release first or pass -BackendExeOrDll."
    }
}

$backendOutLog = Join-Path $logsDir "backend-stdout.log"
$backendErrLog = Join-Path $logsDir "backend-stderr.log"
$baseUrl = "http://127.0.0.1:$BackendPort"
$connStr = "Host=127.0.0.1;Port=$PostgresPort;Database=$pgDbName;Username=$pgUser;Password=$pgPass"

$envOverlay = @{
    "ASPNETCORE_ENVIRONMENT"                           = "Development"
    "ASPNETCORE_URLS"                                  = $baseUrl
    "ConnectionStrings__DefaultConnection"             = $connStr
    "Database__AutoMigrateOnStartup"                   = "true"
    "Testing__UseInMemoryDatabase"                     = "false"
    "Security__SessionSigningKeyPath"                  = $testKeyPath
    "Security__InvitationRateLimitPermitCount"         = "500"
    "Security__AuthRateLimitPermitCount"               = "200"
    "Security__DeviceAuthRateLimitPermitCount"         = "200"
    "HostPackage__Directory"                           = $hostStageDir
    "HostPackage__RequireStagedBinaries"               = "true"
    "Branding__OrganisationName"                       = "Stage 2G.1.2 Local Acceptance Lab"
    "Relay__PublicBaseUrl"                             = $baseUrl
    "Development__AllowUnconfiguredTurnForNonMediaStages" = "true"
}

$savedEnv = @{}
foreach ($k in $envOverlay.Keys) {
    $savedEnv[$k] = [System.Environment]::GetEnvironmentVariable($k, "Process")
    [System.Environment]::SetEnvironmentVariable($k, $envOverlay[$k], "Process")
}

$backendProc = $null
try {
    $workDir = Split-Path -Parent $filePath
    if ($filePath -eq "dotnet" -and $argList.Count -gt 0) {
        $workDir = Split-Path -Parent $argList[0]
        $backendProc = Start-Process -FilePath $filePath -ArgumentList $argList -WorkingDirectory $workDir -RedirectStandardOutput $backendOutLog -RedirectStandardError $backendErrLog -WindowStyle Hidden -PassThru
    }
    else {
        $backendProc = Start-Process -FilePath $filePath -WorkingDirectory $workDir -RedirectStandardOutput $backendOutLog -RedirectStandardError $backendErrLog -WindowStyle Hidden -PassThru
    }
}
finally {
    foreach ($k in $savedEnv.Keys) {
        [System.Environment]::SetEnvironmentVariable($k, $savedEnv[$k], "Process")
    }
}

Write-Host "Waiting for isolated RemoteDesktop.Backend (PID $($backendProc.Id)) at $baseUrl/api/health..."
$ready = $false
$deadline = (Get-Date).AddSeconds(35)
while ((Get-Date) -lt $deadline) {
    if ($backendProc.HasExited) {
        $errTail = ""
        if (Test-Path $backendErrLog) { $errTail = (Get-Content $backendErrLog -Tail 30 -ErrorAction SilentlyContinue) -join "`n" }
        throw "Backend process exited unexpectedly with code $($backendProc.ExitCode). Stderr tail:`n$errTail"
    }
    try {
        $health = Invoke-RestMethod -Uri "$baseUrl/api/health" -Method Get -TimeoutSec 2
        if ($health.databaseReady -eq $true) {
            $ready = $true
            break
        }
    }
    catch {
        Start-Sleep -Milliseconds 350
    }
}

if (-not $ready) {
    Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue
    & $pgCtlExe -D $pgData -m fast stop *> $null
    throw "Isolated Backend failed to report databaseReady=true within 35s. Check logs under '$logsDir'."
}

$stateObj = [ordered]@{
    TestRoot         = $ResolvedRoot
    PostgresPort     = $PostgresPort
    PostgresDataDir  = $pgData
    PostgresBinDir   = $PostgresBinDir
    DatabaseName     = $pgDbName
    BackendPort      = $BackendPort
    BackendPid       = $backendProc.Id
    BaseUrl          = $baseUrl
    SigningKeyPath   = $testKeyPath
    HostInstallerDir = $hostStageDir
    StartedAtUtc     = [DateTimeOffset]::UtcNow.ToString("O")
}
Write-Utf8NoBom $statePath ($stateObj | ConvertTo-Json -Depth 4)

Write-Host "ISOLATED TEST ENV READY:"
Write-Host "  BaseUrl          : $baseUrl"
Write-Host "  BackendPid       : $($backendProc.Id)"
Write-Host "  PostgresPort     : $PostgresPort (User-space cluster at '$pgData'; port 5432 untouched)"
Write-Host "  Database         : $pgDbName"
Write-Host "  TestSigningKey   : $testKeyPath"
Write-Host "  HostInstallerDir : $hostStageDir"
