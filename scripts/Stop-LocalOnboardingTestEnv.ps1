<#
.SYNOPSIS
    Safely stops only the isolated Stage 2G.1.2 test Backend and user-space PostgreSQL cluster.
    Never touches port 5432, Windows Services, or workspace files.
#>
param(
    [string]$TestRoot = "$env:LOCALAPPDATA\RemoteDesktop\TestEnv-2G1.2",
    [string]$PostgresBinDir = "C:\Program Files\PostgreSQL\17\bin"
)

$ErrorActionPreference = "Stop"
$ResolvedRoot = [System.IO.Path]::GetFullPath($TestRoot)
$statePath = Join-Path $ResolvedRoot "env-state.json"
$pgData = Join-Path $ResolvedRoot "pgdata"
$pgCtlExe = Join-Path $PostgresBinDir "pg_ctl.exe"

if (Test-Path $statePath) {
    try {
        $state = Get-Content $statePath -Raw | ConvertFrom-Json
        if ($state.PostgresBinDir) {
            $candidateCtl = Join-Path $state.PostgresBinDir "pg_ctl.exe"
            if (Test-Path $candidateCtl) { $pgCtlExe = $candidateCtl }
        }
        if ($state.BackendPid) {
            $proc = Get-Process -Id ([int]$state.BackendPid) -ErrorAction SilentlyContinue
            if ($proc -and ($proc.ProcessName -in @("RemoteDesktop.Backend", "dotnet"))) {
                Write-Host "Stopping isolated test Backend (PID $($proc.Id))..."
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 400
            }
        }
    }
    catch {
        Write-Warning "Failed to read env-state cleanly: $($_.Exception.Message)"
    }
}

if ((Test-Path (Join-Path $pgData "postmaster.pid")) -and (Test-Path $pgCtlExe)) {
    Write-Host "Stopping isolated user-space PostgreSQL cluster at '$pgData'..."
    & $pgCtlExe -D $pgData -m fast stop | Out-Null
}
else {
    Write-Host "Isolated PostgreSQL cluster at '$pgData' is not running."
}
