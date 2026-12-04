<#
.SYNOPSIS
    Builds the clean deployable RemoteDesktop.Backend package without App_Data, keys, or local secrets.
#>
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "",
    [switch]$SelfContained = $false,
    [switch]$NoRestore = $false,
    [switch]$SingleProc = $false
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RepoRoot "artifacts\BackendDeployment"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw ".NET SDK (dotnet) was not found on PATH."
}

$dotnetVersion = (& dotnet --version).Trim()
if ([string]::IsNullOrWhiteSpace($dotnetVersion)) {
    throw "Unable to determine .NET SDK version."
}

$propsPath = Join-Path $RepoRoot "Directory.Build.props"
$packageVersion = "1.0.0-stage2g1.5"
if (Test-Path $propsPath) {
    [xml]$propsXml = Get-Content $propsPath
    $infoVer = $propsXml.Project.PropertyGroup.InformationalVersion | Select-Object -First 1
    if (-not [string]::IsNullOrWhiteSpace($infoVer)) {
        $packageVersion = $infoVer.Trim()
    }
}

if (Test-Path $OutDir) { Remove-Item $OutDir -Recurse -Force }
$AppOutDir = Join-Path $OutDir "app"
New-Item -ItemType Directory -Force -Path $AppOutDir | Out-Null

$publishArgs = @(
    "publish",
    (Join-Path $RepoRoot "src\RemoteDesktop.Backend\RemoteDesktop.Backend.csproj"),
    "-c", $Configuration,
    "-o", $AppOutDir
)
if (-not [string]::IsNullOrWhiteSpace($Runtime)) {
    $publishArgs += @("-r", $Runtime, "--self-contained:$SelfContained")
}
if ($NoRestore) {
    $publishArgs += "--no-restore"
}
if ($SingleProc) {
    $publishArgs += @("-m:1", "-p:UseSharedCompilation=false")
}

Write-Host "Publishing RemoteDesktop.Backend ($Configuration)..."
& dotnet @publishArgs
if ($LASTEXITCODE -ne 0) { throw "Failed to publish RemoteDesktop.Backend." }

# Strip App_Data or any sensitive key/secret/local files that may be copied into publish output.
$appDataOut = Join-Path $AppOutDir "App_Data"
if (Test-Path $appDataOut) { Remove-Item $appDataOut -Recurse -Force }
Get-ChildItem -Path $AppOutDir -Recurse -File | Where-Object {
    $_.Name -match '\.(key|pem|pfx|dump|log|sqlite|db)$' -or
    $_.Name -eq 'session-signing.key' -or
    $_.Name -eq 'server.env' -or
    $_.Name -eq 'appsettings.Local.json'
} | Remove-Item -Force

# Include VPS scripts/templates and Windows backup/restore scripts.
$vpsOut = Join-Path $OutDir "vps"
New-Item -ItemType Directory -Force -Path $vpsOut | Out-Null
Copy-Item (Join-Path $RepoRoot "deployment\vps\*") $vpsOut -Recurse -Force

$winScriptsOut = Join-Path $OutDir "windows-scripts"
New-Item -ItemType Directory -Force -Path $winScriptsOut | Out-Null
Copy-Item (Join-Path $RepoRoot "scripts\Backup-Postgres.ps1") $winScriptsOut -Force
Copy-Item (Join-Path $RepoRoot "scripts\Restore-Postgres.ps1") $winScriptsOut -Force

$manifest = @{
    package = "RemoteDesktop.BackendDeployment"
    version = $packageVersion
    configuration = $Configuration
    runtime = if ([string]::IsNullOrWhiteSpace($Runtime)) { "portable" } else { $Runtime }
    selfContained = [bool]$SelfContained
    dotnetSdk = $dotnetVersion
    builtAtUtc = [DateTimeOffset]::UtcNow.ToString("O")
} | ConvertTo-Json -Depth 4
Set-Content -Path (Join-Path $OutDir "version-manifest.json") -Value $manifest -Encoding UTF8

Write-Host "Backend deployment package built at $OutDir"
