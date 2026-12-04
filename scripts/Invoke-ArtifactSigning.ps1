<#
.SYNOPSIS
    Stages, signs (Production mode), and verifies Windows RemoteDesktop executables.

.DESCRIPTION
    Supports explicit Development (unsigned with clear metadata) and fail-closed
    Production signing modes. In Production mode, valid code signing via a local
    certificate thumbprint (signtool.exe) or an external SigningCommand (EV token /
    HSM / Azure Trusted Signing) plus RFC3161 timestamping and Authenticode chain
    verification is strictly enforced.

    Safe to dot-source for Pester/PowerShell unit testing.
#>
param(
    [string[]]$ArtifactPaths = @(),
    [ValidateSet("Development", "Production")]
    [string]$BuildMode = "Development",
    [string]$CertificateThumbprint = "",
    [ValidateSet("CurrentUser", "LocalMachine")]
    [string]$CertificateStoreLocation = "CurrentUser",
    [string]$SigningCommand = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$ExpectedSignerSubject = "",
    [string]$ExpectedSignerThumbprint = "",
    [bool]$RequireTimestamp = $true,
    [switch]$VerifyOnly = $false,
    [string]$JsonOutputPath = ""
)

$ErrorActionPreference = "Stop"

function Resolve-SignToolPath {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }

    $roots = @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\bin",
        "${env:ProgramFiles}\Windows Kits\10\bin"
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $candidates = Get-ChildItem -Path $root -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending
        $first = $candidates | Select-Object -First 1
        if ($null -ne $first) {
            return $first.FullName
        }
    }

    return $null
}

function Normalize-ThumbprintHex {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return "" }
    return ($Value -replace '[\s:-]', '').ToUpperInvariant()
}

function Test-ArtifactSignatureStrict {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string]$ExpectedSubject = "",
        [string]$ExpectedThumbprint = "",
        [bool]$RequireTimestamp = $true
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return [ordered]@{
            filePath        = $FilePath
            exists          = $false
            passed          = $false
            status          = "FileNotFound"
            signerSubject   = $null
            signerThumbprint= $null
            hasTimestamp    = $false
            isChainTrusted  = $false
            error           = "Artifact file not found: '$FilePath'."
        }
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $FilePath
    $signerCert = $sig.SignerCertificate
    $tsCert = $sig.TimeStamperCertificate
    $hasTs = ($null -ne $tsCert)
    $subj = if ($null -ne $signerCert) { [string]$signerCert.Subject } else { $null }
    $thumb = if ($null -ne $signerCert) { Normalize-ThumbprintHex $signerCert.Thumbprint } else { $null }
    $chainTrusted = $false
    $chainError = $null

    if ($null -ne $signerCert) {
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
        $chain.ChainPolicy.VerificationTime = if ($hasTs) { $tsCert.NotBefore } else { [DateTime]::UtcNow }
        $chainTrusted = $chain.Build($signerCert)
        if (-not $chainTrusted) {
            $statuses = @($chain.ChainStatus | ForEach-Object { "$($_.Status): $($_.StatusInformation)".Trim() })
            $chainError = ($statuses -join "; ")
        }
        $chain.Dispose()
    }

    $err = $null
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        $err = "Authenticode signature status is '$($sig.Status)' ($($sig.StatusMessage))."
    }
    elseif ($null -eq $signerCert) {
        $err = "Authenticode signer certificate is missing."
    }
    elseif ($RequireTimestamp -and -not $hasTs) {
        $err = "Authenticode timestamp signature is required but missing."
    }
    elseif (-not [string]::IsNullOrWhiteSpace($ExpectedSubject) -and ($subj -notlike "*$ExpectedSubject*")) {
        $err = "Signer subject '$subj' does not match expected '$ExpectedSubject'."
    }
    elseif (-not [string]::IsNullOrWhiteSpace($ExpectedThumbprint) -and ($thumb -ne (Normalize-ThumbprintHex $ExpectedThumbprint))) {
        $err = "Signer thumbprint '$thumb' does not match expected '$(Normalize-ThumbprintHex $ExpectedThumbprint)'."
    }
    elseif (-not $chainTrusted) {
        $err = "Certificate chain validation failed: $chainError"
    }

    return [ordered]@{
        filePath         = $FilePath
        exists           = $true
        passed           = [string]::IsNullOrWhiteSpace($err)
        status           = $sig.Status.ToString()
        signerSubject    = $subj
        signerThumbprint = $thumb
        hasTimestamp     = $hasTs
        isChainTrusted   = $chainTrusted
        error            = $err
    }
}

function Invoke-ArtifactSigningPipeline {
    param(
        [string[]]$ArtifactPaths = @(),
        [ValidateSet("Development", "Production")]
        [string]$BuildMode = "Development",
        [string]$CertificateThumbprint = "",
        [ValidateSet("CurrentUser", "LocalMachine")]
        [string]$CertificateStoreLocation = "CurrentUser",
        [string]$SigningCommand = "",
        [string]$TimestampUrl = "http://timestamp.digicert.com",
        [string]$ExpectedSignerSubject = "",
        [string]$ExpectedSignerThumbprint = "",
        [bool]$RequireTimestamp = $true,
        [switch]$VerifyOnly = $false
    )

    $results = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]

    if ($null -eq $ArtifactPaths -or $ArtifactPaths.Count -eq 0) {
        $msg = "No artifact paths supplied for signing pipeline."
        if ($BuildMode -eq "Production") {
            return [ordered]@{
                buildMode                = $BuildMode
                isDevelopmentUnsigned    = $false
                requireSignature         = $true
                signingStatus            = "FailedClosedNoArtifacts"
                passed                   = $false
                expectedSignerSubject    = $ExpectedSignerSubject
                expectedSignerThumbprint = (Normalize-ThumbprintHex $ExpectedSignerThumbprint)
                requireTimestamp         = $RequireTimestamp
                artifacts                = @()
                errors                   = @($msg)
            }
        }
    }

    if ($BuildMode -eq "Development" -and -not $VerifyOnly -and [string]::IsNullOrWhiteSpace($CertificateThumbprint) -and [string]::IsNullOrWhiteSpace($SigningCommand)) {
        foreach ($p in $ArtifactPaths) {
            if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
                $errors.Add("Missing development artifact: '$p'.")
                $results.Add([ordered]@{ filePath = $p; exists = $false; passed = $false; status = "FileNotFound"; signerSubject = $null; signerThumbprint = $null; hasTimestamp = $false; isChainTrusted = $false; error = "Missing file" })
            }
            else {
                $sig = Get-AuthenticodeSignature -LiteralPath $p
                $results.Add([ordered]@{
                    filePath         = $p
                    exists           = $true
                    passed           = $true
                    status           = $sig.Status.ToString()
                    signerSubject    = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
                    signerThumbprint = if ($null -ne $sig.SignerCertificate) { Normalize-ThumbprintHex $sig.SignerCertificate.Thumbprint } else { $null }
                    hasTimestamp     = ($null -ne $sig.TimeStamperCertificate)
                    isChainTrusted   = ($sig.Status -eq [System.Management.Automation.SignatureStatus]::Valid)
                    error            = $null
                })
            }
        }

        return [ordered]@{
            buildMode                = "Development"
            isDevelopmentUnsigned    = $true
            requireSignature         = $false
            signingStatus            = "UnsignedDevelopmentBuild"
            passed                   = ($errors.Count -eq 0)
            expectedSignerSubject    = $null
            expectedSignerThumbprint = $null
            requireTimestamp         = $false
            artifacts                = $results.ToArray()
            errors                   = $errors.ToArray()
        }
    }

    # Production mode (or explicit verification): FAIL CLOSED on missing artifacts or missing signer credentials.
    foreach ($p in $ArtifactPaths) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $errors.Add("Required production artifact not found: '$p'.")
        }
    }

    $hasThumb = -not [string]::IsNullOrWhiteSpace($CertificateThumbprint)
    $hasCustomCmd = -not [string]::IsNullOrWhiteSpace($SigningCommand)
    if (-not $VerifyOnly -and -not $hasThumb -and -not $hasCustomCmd) {
        $errors.Add("Production signing requires -CertificateThumbprint or -SigningCommand (EV/HSM/Azure Trusted Signing). Refusing to produce an unsigned Production build.")
    }
    if ($RequireTimestamp -and -not $VerifyOnly -and [string]::IsNullOrWhiteSpace($TimestampUrl)) {
        $errors.Add("Production signing requires a non-empty -TimestampUrl when -RequireTimestamp is enabled.")
    }

    if ($errors.Count -gt 0) {
        return [ordered]@{
            buildMode                = $BuildMode
            isDevelopmentUnsigned    = $false
            requireSignature         = $true
            signingStatus            = "BlockedMissingCredentialsOrArtifacts"
            passed                   = $false
            expectedSignerSubject    = $ExpectedSignerSubject
            expectedSignerThumbprint = (Normalize-ThumbprintHex $ExpectedSignerThumbprint)
            requireTimestamp         = $RequireTimestamp
            artifacts                = @()
            errors                   = $errors.ToArray()
        }
    }

    $signTool = $null
    if (-not $VerifyOnly -and $hasThumb) {
        $signTool = Resolve-SignToolPath
        if ([string]::IsNullOrWhiteSpace($signTool)) {
            $errors.Add("signtool.exe was not found on PATH or Windows Kits 10 SDK directories.")
            return [ordered]@{
                buildMode                = $BuildMode
                isDevelopmentUnsigned    = $false
                requireSignature         = $true
                signingStatus            = "FailedToolNotFound"
                passed                   = $false
                expectedSignerSubject    = $ExpectedSignerSubject
                expectedSignerThumbprint = (Normalize-ThumbprintHex $ExpectedSignerThumbprint)
                requireTimestamp         = $RequireTimestamp
                artifacts                = @()
                errors                   = $errors.ToArray()
            }
        }
    }

    foreach ($p in $ArtifactPaths) {
        if (-not $VerifyOnly) {
            if ($hasCustomCmd) {
                $cmdResolved = $SigningCommand.Replace("{file}", $p).Replace("{timestamp}", $TimestampUrl)
                & cmd.exe /c $cmdResolved | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    $errors.Add("Custom SigningCommand failed with exit code $LASTEXITCODE on '$p'.")
                }
            }
            else {
                $cleanThumb = Normalize-ThumbprintHex $CertificateThumbprint
                $storeArg = if ($CertificateStoreLocation -eq "LocalMachine") { "/sm" } else { $null }
                $stArgs = New-Object System.Collections.Generic.List[string]
                $stArgs.Add("sign")
                $stArgs.Add("/fd"); $stArgs.Add("SHA256")
                if ($null -ne $storeArg) { $stArgs.Add($storeArg) }
                $stArgs.Add("/sha1"); $stArgs.Add($cleanThumb)
                if ($RequireTimestamp) {
                    $stArgs.Add("/tr"); $stArgs.Add($TimestampUrl)
                    $stArgs.Add("/td"); $stArgs.Add("SHA256")
                }
                $stArgs.Add($p)
                & $signTool @($stArgs.ToArray()) | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    $errors.Add("signtool.exe failed with exit code $LASTEXITCODE on '$p'.")
                }
            }
        }

        $effectiveThumb = if (-not [string]::IsNullOrWhiteSpace($ExpectedSignerThumbprint)) { $ExpectedSignerThumbprint } else { $CertificateThumbprint }
        $ver = Test-ArtifactSignatureStrict `
            -FilePath $p `
            -ExpectedSubject $ExpectedSignerSubject `
            -ExpectedThumbprint $effectiveThumb `
            -RequireTimestamp $RequireTimestamp
        $results.Add($ver)
        if (-not $ver.passed) {
            $errors.Add($ver.error)
        }
    }

    $passedAll = ($errors.Count -eq 0) -and ($results.Count -gt 0)
    return [ordered]@{
        buildMode                = $BuildMode
        isDevelopmentUnsigned    = $false
        requireSignature         = $true
        signingStatus            = if ($passedAll) { "SignedAndVerified" } else { "VerificationFailed" }
        passed                   = $passedAll
        expectedSignerSubject    = $ExpectedSignerSubject
        expectedSignerThumbprint = (Normalize-ThumbprintHex (if (-not [string]::IsNullOrWhiteSpace($ExpectedSignerThumbprint)) { $ExpectedSignerThumbprint } else { $CertificateThumbprint }))
        requireTimestamp         = $RequireTimestamp
        artifacts                = $results.ToArray()
        errors                   = $errors.ToArray()
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $res = Invoke-ArtifactSigningPipeline `
        -ArtifactPaths $ArtifactPaths `
        -BuildMode $BuildMode `
        -CertificateThumbprint $CertificateThumbprint `
        -CertificateStoreLocation $CertificateStoreLocation `
        -SigningCommand $SigningCommand `
        -TimestampUrl $TimestampUrl `
        -ExpectedSignerSubject $ExpectedSignerSubject `
        -ExpectedSignerThumbprint $ExpectedSignerThumbprint `
        -RequireTimestamp $RequireTimestamp `
        -VerifyOnly:$VerifyOnly

    if (-not [string]::IsNullOrWhiteSpace($JsonOutputPath)) {
        $parent = Split-Path -Parent $JsonOutputPath
        if (-not [string]::IsNullOrWhiteSpace($parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        $res | ConvertTo-Json -Depth 6 | Set-Content -Path $JsonOutputPath -Encoding UTF8
    }

    Write-Host ("Artifact Signing Pipeline: Mode={0} | Status={1} | Passed={2}" -f $res.buildMode, $res.signingStatus, $res.passed)
    if ($res.errors.Count -gt 0) {
        foreach ($e in $res.errors) { Write-Error $e }
        exit 2
    }
    exit 0
}
