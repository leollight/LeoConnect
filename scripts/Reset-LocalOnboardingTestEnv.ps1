<#
.SYNOPSIS
    Cleanly resets ONLY the isolated Stage 2G.1.2 test data, PG 55432 cluster, test keys, and logs.
    Never modifies port 5432, production/dev databases, workspace App_Data keys, or Windows services.
#>
param(
    [string]$TestRoot = "$env:LOCALAPPDATA\RemoteDesktop\TestEnv-2G1.2",
    [switch]$Restart = $false
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ResolvedRoot = [System.IO.Path]::GetFullPath($TestRoot)

if ($ResolvedRoot -notmatch 'TestEnv' -or
    $ResolvedRoot.StartsWith([System.IO.Path]::GetFullPath($RepoRoot), [System.StringComparison]::OrdinalIgnoreCase) -or
    $ResolvedRoot -match '\\Program Files' -or
    $ResolvedRoot -match 'App_Data') {
    throw "Safety refusal: Reset-LocalOnboardingTestEnv.ps1 only deletes dedicated TestEnv directories outside the repo and Program Files. Refused '$ResolvedRoot'."
}

& (Join-Path $PSScriptRoot "Stop-LocalOnboardingTestEnv.ps1") -TestRoot $ResolvedRoot

if (Test-Path $ResolvedRoot) {
    Write-Host "Removing isolated test data under '$ResolvedRoot'..."
    $removed = $false
    for ($i = 0; $i -lt 5; $i++) {
        try {
            Remove-Item -Path $ResolvedRoot -Recurse -Force -ErrorAction Stop
            $removed = $true
            break
        }
        catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $removed) {
        throw "Could not completely remove '$ResolvedRoot' because a file handle was still releasing."
    }
}

Write-Host "Isolated Stage 2G.1.2 test environment reset completed cleanly (only '$ResolvedRoot' affected)."

if ($Restart) {
    & (Join-Path $PSScriptRoot "Start-LocalOnboardingTestEnv.ps1") -TestRoot $ResolvedRoot
}
