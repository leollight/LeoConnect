<#
.SYNOPSIS
    Builds the primary standalone Windows Host installer (LeoConnectHost-Setup.exe)
    and optional developer/admin distribution archive (RemoteDesktop-Stage2G1.5-Windows-Distribution.zip).
#>
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputZipPath = "",
    [string]$HostInstallerOutputPath = "",
    [switch]$VerifyControllerStart = $false,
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
if ([string]::IsNullOrWhiteSpace($OutputZipPath)) {
    $OutputZipPath = Join-Path $RepoRoot "RemoteDesktop-Stage2G1.5-Windows-Distribution.zip"
}
if ([string]::IsNullOrWhiteSpace($HostInstallerOutputPath)) {
    $HostInstallerOutputPath = Join-Path (Split-Path -Parent $OutputZipPath) "LeoConnectHost-Setup.exe"
}

$propsPath = Join-Path $RepoRoot "Directory.Build.props"
$expectedVersion = "1.0.0-stage2g1.5"
if (Test-Path $propsPath) {
    [xml]$propsXml = Get-Content $propsPath
    $infoVer = $propsXml.Project.PropertyGroup.InformationalVersion | Select-Object -First 1
    if (-not [string]::IsNullOrWhiteSpace($infoVer)) {
        $expectedVersion = $infoVer.Trim()
    }
}

$ArtifactsRoot = Join-Path $RepoRoot "artifacts"
$BundleStage = Join-Path $ArtifactsRoot "Stage2G15Bundle"

try {
    & (Join-Path $PSScriptRoot "Build-HostPackage.ps1") -Configuration $Configuration -Runtime $Runtime -SelfContained:$true -StageToBackend:$true -SetupOutputPath $HostInstallerOutputPath -NoRestore:$NoRestore -SingleProc:$SingleProc -BuildMode $BuildMode -CertificateThumbprint $CertificateThumbprint -SigningCommand $SigningCommand -TimestampUrl $TimestampUrl -ExpectedSignerSubject $ExpectedSignerSubject -ExpectedSignerThumbprint $ExpectedSignerThumbprint -RequireTimestamp $RequireTimestamp
    & (Join-Path $PSScriptRoot "Build-ControllerPackage.ps1") -Configuration $Configuration -Runtime $Runtime -SelfContained:$true -StageToBackend:$true -NoRestore:$NoRestore -SingleProc:$SingleProc -BuildMode $BuildMode -CertificateThumbprint $CertificateThumbprint -SigningCommand $SigningCommand -TimestampUrl $TimestampUrl -ExpectedSignerSubject $ExpectedSignerSubject -ExpectedSignerThumbprint $ExpectedSignerThumbprint -RequireTimestamp $RequireTimestamp
    & (Join-Path $PSScriptRoot "Build-BackendPackage.ps1") -Configuration $Configuration -SelfContained:$false -NoRestore:$NoRestore -SingleProc:$SingleProc

    if (Test-Path $BundleStage) { Remove-Item $BundleStage -Recurse -Force }
    $ctrlSetupDst = Join-Path $BundleStage "ControllerSetup"
    $hostDst = Join-Path $BundleStage "Host"
    $ctrlDst = Join-Path $BundleStage "Controller"
    $backendDst = Join-Path $BundleStage "BackendDeployment"
    $cfgDst = Join-Path $BundleStage "ConfigurationTemplates"
    $docsDst = Join-Path $BundleStage "Documentation"
    $kitDst = Join-Path $BundleStage "TestKit"
    $sumsDst = Join-Path $BundleStage "Checksums"

    New-Item -ItemType Directory -Force -Path $cfgDst, $docsDst, $kitDst, $sumsDst | Out-Null

    Copy-Item (Join-Path $ArtifactsRoot "ControllerSetup") $ctrlSetupDst -Recurse -Force
    Copy-Item (Join-Path $ArtifactsRoot "HostInstaller") $hostDst -Recurse -Force
    if (Test-Path (Join-Path $hostDst "LeoConnectHost-Setup.exe")) {
        Copy-Item (Join-Path $hostDst "LeoConnectHost-Setup.exe") (Join-Path $BundleStage "LeoConnectHost-Setup.exe") -Force
    }
    Copy-Item (Join-Path $ArtifactsRoot "Controller") $ctrlDst -Recurse -Force
    Copy-Item (Join-Path $ArtifactsRoot "BackendDeployment") $backendDst -Recurse -Force

    # Verify Host package manifest containment & hashes cleanly using hardened preflight verifier
    . (Join-Path $RepoRoot "scripts\Invoke-HostInstallPreflight.ps1")
    $hostVerify = Test-HostPackageDirectory -PackageDir $hostDst
    if (-not $hostVerify.passed) {
        $errs = ($hostVerify.errors -join "; ")
        throw "Host\host-package-manifest.json verification failed: $errs"
    }
    Write-Host "Verified Host\host-package-manifest.json ($($hostVerify.files.Count) executable hashes valid, signed=$($hostVerify.requireAuthenticodeSignature), devUnsigned=$($hostVerify.isDevelopmentUnsigned))"

    $ctrlManifestPath = Join-Path $ctrlSetupDst "controller-package-manifest.json"
    if (-not (Test-Path $ctrlManifestPath)) {
        throw "Missing ControllerSetup\controller-package-manifest.json."
    }
    $ctrlManifestObj = Get-Content -Path $ctrlManifestPath -Raw | ConvertFrom-Json
    foreach ($cf in @($ctrlManifestObj.files)) {
        $cfPath = Join-Path $ctrlSetupDst ($cf.relativePath.Replace('/', '\'))
        if (-not (Test-Path $cfPath)) { throw "Controller manifest target missing: $cfPath" }
        $cfSha = (Get-FileHash -Path $cfPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($cfSha -ne $cf.sha256.ToLowerInvariant()) { throw "Controller manifest hash mismatch: $($cf.relativePath)" }
    }
    Write-Host "Verified ControllerSetup\controller-package-manifest.json ($($ctrlManifestObj.files.Count) executable hashes valid, signed=$($ctrlManifestObj.requireAuthenticodeSignature), devUnsigned=$($ctrlManifestObj.isDevelopmentUnsigned))"

    # Verify CLI --version and binary ProductVersion/FileVersion metadata.
    $instExe = Join-Path $hostDst "LeoConnect.Host.Installer.exe"
    $svcExe = Join-Path $hostDst "Payload\LeoConnect.Host.Service.exe"
    $agentExe = Join-Path $hostDst "Payload\LeoConnect.Host.Agent.exe"
    $ctrlExe = Join-Path $ctrlDst "LeoConnect.Controller.exe"
    $ctrlSetupExe = Join-Path $ctrlSetupDst "LeoConnect.Controller.Installer.exe"

    # Provide a clear one-click root launcher so users never accidentally run the portable exe instead of installing
    @"
@echo off
title Install Leo Connect (by DAVINCII)
start "" "%~dp0ControllerSetup\LeoConnect.Controller.Installer.exe"
"@ | Set-Content -Path (Join-Path $BundleStage "Install-LeoConnect.cmd") -Encoding ASCII

    $instVerOut = (& $instExe --version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $instVerOut.Contains($expectedVersion)) {
        throw "Host Installer --version check failed: '$instVerOut' (exit=$LASTEXITCODE)"
    }
    $svcVerOut = (& $svcExe --version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $svcVerOut.Contains($expectedVersion)) {
        throw "Host Service --version check failed: '$svcVerOut' (exit=$LASTEXITCODE)"
    }
    Write-Host "Verified CLI outputs: '$instVerOut' | '$svcVerOut'"

    foreach ($exe in @($instExe, $svcExe, $agentExe, $ctrlExe, $ctrlSetupExe)) {
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
        Write-Host "FileVersionInfo $(Split-Path -Leaf $exe): ProductVersion=$($vi.ProductVersion) FileVersion=$($vi.FileVersion)"
        if ($vi.ProductVersion -ne $expectedVersion) {
            throw "Unexpected ProductVersion on '$exe': expected '$expectedVersion', actual '$($vi.ProductVersion)'."
        }
    }

    if ($VerifyControllerStart) {
        Write-Host "Verifying Controller process launch..."
        $proc = Start-Process -FilePath $ctrlExe -ArgumentList "--skip-wizard" -PassThru
        Start-Sleep -Seconds 2
        if ($proc.HasExited) {
            throw "Controller exited prematurely on launch (ExitCode=$($proc.ExitCode))."
        }
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        Write-Host "Controller process started cleanly with --skip-wizard and stayed active for 2s before test close."
    }

    # Configuration templates (strictly non-secret examples + appsettings templates)
    Copy-Item (Join-Path $RepoRoot "deployment\device\device-config.example.json") $cfgDst -Force
    Copy-Item (Join-Path $RepoRoot "deployment\local\server.development.example.json") $cfgDst -Force
    Copy-Item (Join-Path $RepoRoot "deployment\local\enrolment-bootstrap.example.json") $cfgDst -Force
    Copy-Item (Join-Path $RepoRoot "deployment\vps\server.production.example.json") $cfgDst -Force
    Copy-Item (Join-Path $RepoRoot "deployment\vps\turnserver.conf.template") $cfgDst -Force
    Copy-Item (Join-Path $RepoRoot "deployment\vps\nginx-remotedesktop.conf.template") $cfgDst -Force
    Copy-Item (Join-Path $RepoRoot "deployment\vps\remotedesktop-backend.service.template") $cfgDst -Force
    Copy-Item (Join-Path $RepoRoot "src\RemoteDesktop.Backend\appsettings.json") (Join-Path $cfgDst "backend.appsettings.example.json") -Force

    # Documentation + root README
    Copy-Item (Join-Path $RepoRoot "docs\*") $docsDst -Recurse -Force
    $distReadme = Join-Path $RepoRoot "docs\DistributionREADME.md"
    if (Test-Path $distReadme) {
        Copy-Item $distReadme (Join-Path $BundleStage "README.md") -Force
    }

    # TestKit scripts
    Copy-Item (Join-Path $RepoRoot "scripts\Run-UserValidationKit.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Verify-WindowsHostInstall.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Verify-CoturnMediaPaths.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Backup-Postgres.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Restore-Postgres.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Start-LocalOnboardingTestEnv.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Stop-LocalOnboardingTestEnv.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Reset-LocalOnboardingTestEnv.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Invoke-Stage2G12AcceptanceTest.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Invoke-HostInstallPreflight.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Test-HostInstallPreflight.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Invoke-ArtifactSigning.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Test-FirewallConnectivity.ps1") $kitDst -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Test-ExternalDeploymentReadiness.ps1") $kitDst -Force

    # Security / exclusion scan BEFORE generating checksums or ZIP
    $forbiddenHits = Get-ChildItem -Path $BundleStage -Recurse -Force | Where-Object {
        $rel = $_.FullName.Substring($BundleStage.Length + 1)
        ($rel -split '[\\/]' | Where-Object { $_ -in @("bin", "obj", ".vs", ".git", "node_modules", "App_Data", "Logs") }).Count -gt 0 -or
        ($_.Name -match '\.(key|pem|pfx|dump|log|sqlite|db)$') -or
        ($_.Name -in @("session-signing.key", "server.env", "appsettings.Local.json"))
    }
    if ($forbiddenHits) {
        $names = ($forbiddenHits | ForEach-Object { $_.FullName }) -join "; "
        throw "Security scan found excluded artifacts in staging tree: $names"
    }

    # Generate SHA256SUMS.txt
    $hashLines = New-Object System.Collections.Generic.List[string]
    $bundlePrefixLen = $BundleStage.Length + 1
    $filesToHash = Get-ChildItem -Path $BundleStage -Recurse -File | Where-Object {
        $_.DirectoryName -ne $sumsDst
    } | Sort-Object FullName
    foreach ($file in $filesToHash) {
        $rel = $file.FullName.Substring($bundlePrefixLen).Replace('\', '/')
        $sha = (Get-FileHash -Path $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $hashLines.Add("$sha  $rel")
    }
    $sumsFile = Join-Path $sumsDst "SHA256SUMS.txt"
    Set-Content -Path $sumsFile -Value $hashLines -Encoding ASCII

    # Summary stats
    foreach ($sub in @("ControllerSetup", "Host", "Controller", "BackendDeployment", "ConfigurationTemplates", "Documentation", "TestKit", "Checksums")) {
        $p = Join-Path $BundleStage $sub
        $items = Get-ChildItem -Path $p -Recurse -File
        $sumBytes = ($items | Measure-Object -Property Length -Sum).Sum
        Write-Host "Section $sub`: Files=$($items.Count) Bytes=$sumBytes"
    }

    if (Test-Path $OutputZipPath) { Remove-Item $OutputZipPath -Force }
    $outParent = Split-Path -Parent $OutputZipPath
    if (-not [string]::IsNullOrWhiteSpace($outParent)) {
        New-Item -ItemType Directory -Force -Path $outParent | Out-Null
    }

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    $zip = [System.IO.Compression.ZipFile]::Open($OutputZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($f in (Get-ChildItem -Path $BundleStage -Recurse -File | Sort-Object FullName)) {
            $relEntry = $f.FullName.Substring($bundlePrefixLen).Replace('\', '/')
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $relEntry, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    }
    finally {
        $zip.Dispose()
    }

    # Verify ZIP integrity & zero excluded paths
    $readZip = [System.IO.Compression.ZipFile]::OpenRead($OutputZipPath)
    try {
        $entryCount = $readZip.Entries.Count
        $excludedInZip = 0
        foreach ($e in $readZip.Entries) {
            $fn = $e.FullName
            $segs = $fn -split '/'
            $badDir = $false
            foreach ($s in $segs) {
                if ($s -in @("bin", "obj", ".vs", ".git", "node_modules", "App_Data", "Logs")) { $badDir = $true; break }
            }
            if ($badDir -or $fn -match '\.(key|pem|pfx|dump|log|sqlite|db)$' -or $fn -match '(^|/)(session-signing\.key|server\.env|appsettings\.Local\.json)$') {
                $excludedInZip++
                Write-Host "EXCLUDED HIT IN ZIP: $fn"
            }
        }
        if ($excludedInZip -ne 0) {
            throw "Distribution ZIP contained $excludedInZip excluded entries!"
        }
    }
    finally {
        $readZip.Dispose()
    }

    $zipItem = Get-Item $OutputZipPath
    $zipSha = (Get-FileHash -Path $OutputZipPath -Algorithm SHA256).Hash
    if (Test-Path $HostInstallerOutputPath) {
        $hostSetupItem = Get-Item $HostInstallerOutputPath
        $hostSetupSha = (Get-FileHash -Path $HostInstallerOutputPath -Algorithm SHA256).Hash
        Write-Host "PrimaryHostInstaller=$HostInstallerOutputPath"
        Write-Host "PrimaryHostInstallerBytes=$($hostSetupItem.Length)"
        Write-Host "PrimaryHostInstallerSHA256=$hostSetupSha"
    }
    Write-Host "DistributionZip=$OutputZipPath"
    Write-Host "DistributionEntries=$entryCount"
    Write-Host "DistributionExcludedHits=0"
    Write-Host "DistributionBytes=$($zipItem.Length)"
    Write-Host "DistributionSHA256=$zipSha"
}
finally {
    if (Test-Path $ArtifactsRoot) {
        Remove-Item $ArtifactsRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
