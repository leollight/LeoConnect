<#
.SYNOPSIS
    Builds the standalone Windows Controller application AND the one-click Controller Setup Installer.
#>
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [switch]$SelfContained = $true,
    [switch]$StageToBackend = $true,
    [switch]$NoRestore = $false,
    [ValidateSet("Development", "Production")]
    [string]$BuildMode = "Development",
    [string]$CertificateThumbprint = "",
    [string]$SigningCommand = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$ExpectedSignerSubject = "",
    [string]$ExpectedSignerThumbprint = "",
    [bool]$RequireTimestamp = $true,
    [switch]$SingleProc = $false
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RepoRoot "artifacts\Controller"
$SetupDir = Join-Path $RepoRoot "artifacts\ControllerSetup"
$SetupPayloadDir = Join-Path $SetupDir "Payload"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw ".NET SDK (dotnet) was not found on PATH."
}

$dotnetVersion = (& dotnet --version).Trim()
if ([string]::IsNullOrWhiteSpace($dotnetVersion)) {
    throw "Unable to determine .NET SDK version."
}
if (-not $dotnetVersion.StartsWith("10.")) {
    Write-Warning "Expected .NET 10 SDK; detected '$dotnetVersion'."
}

if (Test-Path $OutDir) { Remove-Item $OutDir -Recurse -Force }
if (Test-Path $SetupDir) { Remove-Item $SetupDir -Recurse -Force }

$restoreArgs = @()
if ($NoRestore) { $restoreArgs += "--no-restore" }
if ($SingleProc) { $restoreArgs += @("-m:1", "-p:UseSharedCompilation=false") }

$ctrlArgs = @("publish", (Join-Path $RepoRoot "src\RemoteDesktop.Controller\RemoteDesktop.Controller.csproj"), "-c", $Configuration, "-r", $Runtime, "--self-contained:$SelfContained", "-o", $OutDir) + $restoreArgs
& dotnet @ctrlArgs
if ($LASTEXITCODE -ne 0) { throw "Failed to publish RemoteDesktop.Controller." }

$propsPath = Join-Path $RepoRoot "Directory.Build.props"
$packageVersion = "1.0.0-stage2g1.5"
if (Test-Path $propsPath) {
    [xml]$propsXml = Get-Content $propsPath
    $infoVer = $propsXml.Project.PropertyGroup.InformationalVersion | Select-Object -First 1
    if (-not [string]::IsNullOrWhiteSpace($infoVer)) {
        $packageVersion = $infoVer.Trim()
    }
}

# Publish the one-click Controller Setup Installer + stage Controller Payload inside ControllerSetup\Payload
$setupArgs = @("publish", (Join-Path $RepoRoot "src\RemoteDesktop.Controller.Installer\RemoteDesktop.Controller.Installer.csproj"), "-c", $Configuration, "-r", $Runtime, "--self-contained:$SelfContained", "-o", $SetupDir) + $restoreArgs
& dotnet @setupArgs
if ($LASTEXITCODE -ne 0) { throw "Failed to publish RemoteDesktop.Controller.Installer." }

New-Item -ItemType Directory -Force -Path $SetupPayloadDir | Out-Null
Copy-Item (Join-Path $OutDir "*") $SetupPayloadDir -Recurse -Force

$ctrlCorePaths = @(
    (Join-Path $SetupDir "LeoConnect.Controller.Installer.exe"),
    (Join-Path $SetupPayloadDir "LeoConnect.Controller.exe"),
    (Join-Path $OutDir "LeoConnect.Controller.exe")
)
. (Join-Path $RepoRoot "scripts\Invoke-ArtifactSigning.ps1")
$signOutcome = Invoke-ArtifactSigningPipeline `
    -ArtifactPaths $ctrlCorePaths `
    -BuildMode $BuildMode `
    -CertificateThumbprint $CertificateThumbprint `
    -SigningCommand $SigningCommand `
    -TimestampUrl $TimestampUrl `
    -ExpectedSignerSubject $ExpectedSignerSubject `
    -ExpectedSignerThumbprint $ExpectedSignerThumbprint `
    -RequireTimestamp $RequireTimestamp
if (-not $signOutcome.passed) {
    throw ("Controller signing pipeline failed closed ({0}): {1}" -f $signOutcome.signingStatus, ($signOutcome.errors -join "; "))
}

$manifest = @{
    package = "RemoteDesktop.Controller"
    version = $packageVersion
    configuration = $Configuration
    runtime = $Runtime
    selfContained = [bool]$SelfContained
    buildMode = $BuildMode
    isDevelopmentUnsigned = [bool]$signOutcome.isDevelopmentUnsigned
    dotnetSdk = $dotnetVersion
    builtAtUtc = [DateTimeOffset]::UtcNow.ToString("O")
} | ConvertTo-Json -Depth 4
Set-Content -Path (Join-Path $OutDir "version-manifest.json") -Value $manifest -Encoding UTF8
Set-Content -Path (Join-Path $SetupDir "version-manifest.json") -Value $manifest -Encoding UTF8

# Generate SHA-256 package manifest (controller-package-manifest.json)
$ctrlRelativePaths = @(
    "LeoConnect.Controller.Installer.exe",
    "Payload/LeoConnect.Controller.exe"
)
$ctrlFiles = New-Object System.Collections.Generic.List[object]
$allSignedValid = $true
foreach ($rel in $ctrlRelativePaths) {
    $full = Join-Path $SetupDir ($rel.Replace('/', '\'))
    if (-not (Test-Path $full)) {
        throw "Expected Controller executable '$full' missing during manifest generation."
    }
    $hash = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLowerInvariant()
    $size = (Get-Item $full).Length
    $sig = Get-AuthenticodeSignature -FilePath $full
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        $allSignedValid = $false
    }
    $ctrlFiles.Add(@{
        relativePath = $rel
        sha256 = $hash
        sizeBytes = $size
    })
}

$ctrlPkgManifest = @{
    product = "RemoteDesktop.Controller"
    version = $packageVersion
    runtime = $Runtime
    requireAuthenticodeSignature = ($BuildMode -eq "Production") -or $allSignedValid
    expectedSignerSubject = if ([string]::IsNullOrWhiteSpace($signOutcome.expectedSignerSubject)) { $null } else { $signOutcome.expectedSignerSubject }
    expectedSignerThumbprint = if ([string]::IsNullOrWhiteSpace($signOutcome.expectedSignerThumbprint)) { $null } else { $signOutcome.expectedSignerThumbprint }
    requireTimestamp = ($BuildMode -eq "Production") -and $RequireTimestamp
    isDevelopmentUnsigned = [bool]$signOutcome.isDevelopmentUnsigned
    generatedAtUtc = [DateTimeOffset]::UtcNow.ToString("O")
    files = $ctrlFiles
} | ConvertTo-Json -Depth 5
Set-Content -Path (Join-Path $SetupDir "controller-package-manifest.json") -Value $ctrlPkgManifest -Encoding UTF8

if ($StageToBackend) {
    $BackendCtrlStage = Join-Path $RepoRoot "src\RemoteDesktop.Backend\App_Data\ControllerPackage"
    if (Test-Path $BackendCtrlStage) { Remove-Item $BackendCtrlStage -Recurse -Force }
    Copy-Item $SetupDir $BackendCtrlStage -Recurse -Force
    Write-Host "Staged Controller package to $BackendCtrlStage"
}

Write-Host "Windows Controller package built at $OutDir and one-click setup at $SetupDir"
