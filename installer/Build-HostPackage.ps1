<#
.SYNOPSIS
    Builds and stages the single-file Windows Unattended Host installer (LeoConnectHost-Setup.exe)
    alongside its portable binaries and integrity manifest (host-package-manifest.json).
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
    [switch]$SingleProc = $false,
    [string]$SetupOutputPath = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RepoRoot "artifacts\HostInstaller"
$PayloadDir = Join-Path $OutDir "Payload"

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
New-Item -ItemType Directory -Force -Path $PayloadDir | Out-Null

$restoreArgs = @()
if ($NoRestore) { $restoreArgs += "--no-restore" }
if ($SingleProc) { $restoreArgs += @("-m:1", "-p:UseSharedCompilation=false") }

Write-Host "Publishing RemoteDesktop.Host.Service..."
$svcArgs = @("publish", (Join-Path $RepoRoot "src\RemoteDesktop.Host.Service\RemoteDesktop.Host.Service.csproj"), "-c", $Configuration, "-r", $Runtime, "--self-contained:$SelfContained", "-o", $PayloadDir) + $restoreArgs
& dotnet @svcArgs
if ($LASTEXITCODE -ne 0) { throw "Failed to publish RemoteDesktop.Host.Service." }

Write-Host "Publishing RemoteDesktop.Host.Agent..."
$agArgs = @("publish", (Join-Path $RepoRoot "src\RemoteDesktop.Host.Agent\RemoteDesktop.Host.Agent.csproj"), "-c", $Configuration, "-r", $Runtime, "--self-contained:$SelfContained", "-o", $PayloadDir) + $restoreArgs
& dotnet @agArgs
if ($LASTEXITCODE -ne 0) { throw "Failed to publish RemoteDesktop.Host.Agent." }

Write-Host "Publishing RemoteDesktop.Host.Installer (single-file Windows Setup base)..."
$instArgs = @(
    "publish",
    (Join-Path $RepoRoot "src\RemoteDesktop.Host.Installer\RemoteDesktop.Host.Installer.csproj"),
    "-c", $Configuration,
    "-r", $Runtime,
    "--self-contained:$SelfContained",
    "-p:PublishSingleFile=true",
    "-p:IncludeNativeLibrariesForSelfExtract=true",
    "-p:EnableCompressionInSingleFile=true",
    "-o", $OutDir
) + $restoreArgs
& dotnet @instArgs
if ($LASTEXITCODE -ne 0) { throw "Failed to publish RemoteDesktop.Host.Installer." }

$propsPath = Join-Path $RepoRoot "Directory.Build.props"
$packageVersion = "1.0.0-stage2g1.5"
if (Test-Path $propsPath) {
    [xml]$propsXml = Get-Content $propsPath
    $infoVer = $propsXml.Project.PropertyGroup.InformationalVersion | Select-Object -First 1
    if (-not [string]::IsNullOrWhiteSpace($infoVer)) {
        $packageVersion = $infoVer.Trim()
    }
}

$coreRelativePaths = @(
    "LeoConnect.Host.Installer.exe",
    "Payload/LeoConnect.Host.Service.exe",
    "Payload/LeoConnect.Host.Agent.exe"
)
$coreFullPaths = @($coreRelativePaths | ForEach-Object { Join-Path $OutDir ($_.Replace('/', '\')) })

. (Join-Path $RepoRoot "scripts\Invoke-ArtifactSigning.ps1")
$signOutcome = Invoke-ArtifactSigningPipeline `
    -ArtifactPaths $coreFullPaths `
    -BuildMode $BuildMode `
    -CertificateThumbprint $CertificateThumbprint `
    -SigningCommand $SigningCommand `
    -TimestampUrl $TimestampUrl `
    -ExpectedSignerSubject $ExpectedSignerSubject `
    -ExpectedSignerThumbprint $ExpectedSignerThumbprint `
    -RequireTimestamp $RequireTimestamp
if (-not $signOutcome.passed) {
    throw ("Host signing pipeline failed closed ({0}): {1}" -f $signOutcome.signingStatus, ($signOutcome.errors -join "; "))
}

$manifest = @{
    package = "RemoteDesktop.Host"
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

# Generate SHA-256 package manifest (host-package-manifest.json) for core Host executables AFTER signing
$pkgFiles = New-Object System.Collections.Generic.List[object]
$allSignedValid = $true
foreach ($rel in $coreRelativePaths) {
    $full = Join-Path $OutDir ($rel.Replace('/', '\'))
    if (-not (Test-Path $full)) {
        throw "Expected Host executable '$full' missing during manifest generation."
    }
    $hash = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLowerInvariant()
    $size = (Get-Item $full).Length
    $sig = Get-AuthenticodeSignature -FilePath $full
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        $allSignedValid = $false
    }
    $pkgFiles.Add(@{
        relativePath = $rel
        sha256 = $hash
        sizeBytes = $size
    })
}

$pkgManifest = @{
    product = "RemoteDesktop.Host"
    version = $packageVersion
    runtime = $Runtime
    requireAuthenticodeSignature = ($BuildMode -eq "Production") -or $allSignedValid
    expectedSignerSubject = if ([string]::IsNullOrWhiteSpace($signOutcome.expectedSignerSubject)) { $null } else { $signOutcome.expectedSignerSubject }
    expectedSignerThumbprint = if ([string]::IsNullOrWhiteSpace($signOutcome.expectedSignerThumbprint)) { $null } else { $signOutcome.expectedSignerThumbprint }
    requireTimestamp = ($BuildMode -eq "Production") -and $RequireTimestamp
    isDevelopmentUnsigned = [bool]$signOutcome.isDevelopmentUnsigned
    generatedAtUtc = [DateTimeOffset]::UtcNow.ToString("O")
    files = $pkgFiles
} | ConvertTo-Json -Depth 5
Set-Content -Path (Join-Path $OutDir "host-package-manifest.json") -Value $pkgManifest -Encoding UTF8

# Pack the primary standalone self-extracting Windows installer: LeoConnectHost-Setup.exe
$baseInstallerExe = Join-Path $OutDir "LeoConnect.Host.Installer.exe"
$setupExePath = Join-Path $OutDir "LeoConnectHost-Setup.exe"
Write-Host "Packing standalone Windows installer: $setupExePath ..."
& $baseInstallerExe --pack-setup $OutDir $setupExePath --exclude-root "LeoConnect.Host.Installer.exe"
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $setupExePath)) {
    throw "Failed to pack standalone Windows Setup executable '$setupExePath'."
}

# Sign the final standalone LeoConnectHost-Setup.exe itself when Production mode or signing credentials are provided.
if ($BuildMode -eq "Production" -or -not [string]::IsNullOrWhiteSpace($CertificateThumbprint) -or -not [string]::IsNullOrWhiteSpace($SigningCommand)) {
    Write-Host "Authenticode-signing standalone Windows installer: $setupExePath ..."
    $setupSignOutcome = Invoke-ArtifactSigningPipeline `
        -ArtifactPaths @($setupExePath) `
        -BuildMode $BuildMode `
        -CertificateThumbprint $CertificateThumbprint `
        -SigningCommand $SigningCommand `
        -TimestampUrl $TimestampUrl `
        -ExpectedSignerSubject $ExpectedSignerSubject `
        -ExpectedSignerThumbprint $ExpectedSignerThumbprint `
        -RequireTimestamp $RequireTimestamp
    if (-not $setupSignOutcome.passed) {
        throw ("Standalone Setup.exe signing failed closed ({0}): {1}" -f $setupSignOutcome.signingStatus, ($setupSignOutcome.errors -join "; "))
    }
    Write-Host "Verified Authenticode signature on $setupExePath (status=$($setupSignOutcome.signingStatus))"
}

$setupVerOut = (& $setupExePath --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or -not $setupVerOut.Contains($packageVersion)) {
    throw "Standalone Setup executable --version check failed: '$setupVerOut' (exit=$LASTEXITCODE)"
}
$setupSize = (Get-Item $setupExePath).Length
$setupSha = (Get-FileHash -Path $setupExePath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "Verified standalone Windows installer: $setupExePath ($setupSize bytes, SHA256=$setupSha)"

if (-not [string]::IsNullOrWhiteSpace($SetupOutputPath)) {
    $setupOutParent = Split-Path -Parent $SetupOutputPath
    if (-not [string]::IsNullOrWhiteSpace($setupOutParent)) {
        New-Item -ItemType Directory -Force -Path $setupOutParent | Out-Null
    }
    Copy-Item -Path $setupExePath -Destination $SetupOutputPath -Force
    Write-Host "Copied standalone Windows installer to $SetupOutputPath"
}

if ($StageToBackend) {
    $BackendStage = Join-Path $RepoRoot "src\RemoteDesktop.Backend\App_Data\HostInstaller"
    if (Test-Path $BackendStage) { Remove-Item $BackendStage -Recurse -Force }
    Copy-Item $OutDir $BackendStage -Recurse -Force
    Write-Host "Staged Host installer (including LeoConnectHost-Setup.exe) to $BackendStage"
}

Write-Host "Host installer built at $OutDir"
