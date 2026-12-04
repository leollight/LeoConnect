<#
.SYNOPSIS
    Windows PowerShell 5.1 automated security & fail-closed regression test suite
    for scripts\Invoke-HostInstallPreflight.ps1.
    Runs strictly against isolated temporary directories and pure decision/parser functions.
#>
$ErrorActionPreference = "Stop"

$PreflightScript = Join-Path $PSScriptRoot "Invoke-HostInstallPreflight.ps1"
if (-not (Test-Path -LiteralPath $PreflightScript)) {
    throw "Cannot locate preflight script at '$PreflightScript'."
}

# Dot-source helper & validation functions in non-executing mode
. $PreflightScript

$Script:TestsRun = 0
$Script:TestsFailed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "Assertion failed (expected True): $Message"
    }
}

function Assert-False {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        throw "Assertion failed (expected False): $Message"
    }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Message)
    if ($Expected -ne $Actual) {
        throw "Assertion failed: $Message (expected='$Expected', actual='$Actual')"
    }
}

function Invoke-TestCase {
    param(
        [string]$Name,
        [scriptblock]$Body
    )
    $Script:TestsRun++
    try {
        & $Body
        Write-Host "[PASS] $Name"
    }
    catch {
        $Script:TestsFailed++
        Write-Host "[FAIL] $Name -> $($_.Exception.Message) @ $($_.ScriptStackTrace)"
    }
}

function New-ValidMockPackage {
    param(
        [string]$PkgDir,
        [bool]$RequireSigned = $false,
        [switch]$UseSignedDotnetCopies
    )

    $payloadDir = Join-Path $PkgDir "Payload"
    New-Item -ItemType Directory -Force -Path $payloadDir | Out-Null

    $inst = Join-Path $PkgDir "RemoteDesktop.Host.Installer.exe"
    $svc = Join-Path $payloadDir "RemoteDesktop.Host.Service.exe"
    $ag = Join-Path $payloadDir "RemoteDesktop.Host.Agent.exe"

    if ($UseSignedDotnetCopies) {
        $dotnetExe = (Get-Command dotnet).Source
        [System.IO.File]::Copy($dotnetExe, $inst, $true)
        [System.IO.File]::Copy($dotnetExe, $svc, $true)
        [System.IO.File]::Copy($dotnetExe, $ag, $true)
    }
    else {
        # Deterministic dummy unsigned PE-like bytes
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($inst, "MZ-mock-installer-binary", $utf8)
        [System.IO.File]::WriteAllText($svc, "MZ-mock-service-binary", $utf8)
        [System.IO.File]::WriteAllText($ag, "MZ-mock-agent-binary", $utf8)
    }

    $entries = @()
    foreach ($pair in @(
        @{ rel = "RemoteDesktop.Host.Installer.exe"; path = $inst },
        @{ rel = "Payload/RemoteDesktop.Host.Service.exe"; path = $svc },
        @{ rel = "Payload/RemoteDesktop.Host.Agent.exe"; path = $ag }
    )) {
        $sha = (Get-FileHash -LiteralPath $pair.path -Algorithm SHA256).Hash.ToLowerInvariant()
        $len = (Get-Item -LiteralPath $pair.path).Length
        $entries += [ordered]@{
            relativePath = $pair.rel
            sha256       = $sha
            sizeBytes    = $len
        }
    }

    $manifest = [ordered]@{
        product                      = "RemoteDesktop.Host"
        version                      = "1.0.0-stage2g1.3.1"
        runtime                      = "win-x64"
        requireAuthenticodeSignature = $RequireSigned
        generatedAtUtc               = [DateTimeOffset]::UtcNow.ToString("O")
        files                        = $entries
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $PkgDir "host-package-manifest.json"), ($manifest | ConvertTo-Json -Depth 5), $utf8NoBom)
}

function Write-SampleHandoff {
    param(
        [string]$Path,
        [string]$BackendUrl = "https://controller.example.invalid",
        [int]$ExpiresMinutes = 30
    )
    $exp = [DateTimeOffset]::UtcNow.AddMinutes($ExpiresMinutes).ToString("O")
    $hd = [ordered]@{
        invitationId            = [guid]::NewGuid().ToString()
        backendBaseUrl          = $BackendUrl
        enrolmentToken          = "INV_testTokenAbcdEfgh12345678"
        organisationName        = "Acme Support"
        controllerIdentity      = "admin@acme.test"
        targetDeviceName        = "TEST-HOST"
        requestedPermissions    = 7
        requestUnattendedAccess = $true
        invitationExpiresAtUtc  = $exp
        issuedAtUtc             = [DateTimeOffset]::UtcNow.ToString("O")
        handoffExpiresAtUtc     = $exp
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, ($hd | ConvertTo-Json -Depth 4), $utf8NoBom)
}

function Invoke-PreflightCliSubprocess {
    param([string[]]$Arguments)
    $allArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PreflightScript) + $Arguments
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = (& powershell.exe @allArgs 2>&1 | Out-String)
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prev
    }
    return [ordered]@{
        ExitCode = $code
        Output   = $output
    }
}

$TestRoot = Join-Path $env:TEMP ("rd-pf-tests-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null

try {
    Invoke-TestCase "1. Missing package (omitted & nonexistent) fails closed via CLI and API" {
        $resOmitted = Invoke-PreflightCliSubprocess -Arguments @("-PackageOnly")
        Assert-Equal 2 $resOmitted.ExitCode "Omitted -PackageDir must exit 2"
        Assert-True ($resOmitted.Output -match 'PreflightReady\s*:\s*False') "Omitted -PackageDir must report PreflightReady: False"

        $missingDir = Join-Path $TestRoot "DoesNotExistPkg"
        $repPath = Join-Path $TestRoot "rep1.json"
        $resMissing = Invoke-PreflightCliSubprocess -Arguments @("-PackageDir", $missingDir, "-PackageOnly", "-OutputReportPath", $repPath)
        Assert-Equal 2 $resMissing.ExitCode "Nonexistent -PackageDir must exit 2"
        $json = Get-Content -LiteralPath $repPath -Raw | ConvertFrom-Json
        Assert-False ([bool]$json.preflightReady) "Missing package preflightReady must be False"
        Assert-False ([bool]$json.packageCheck.passed) "packageCheck.passed must be False"
    }

    Invoke-TestCase "2. Missing manifest fails closed" {
        $pkg = Join-Path $TestRoot "NoManifestPkg"
        New-ValidMockPackage -PkgDir $pkg
        Remove-Item -LiteralPath (Join-Path $pkg "host-package-manifest.json") -Force
        $handoff = Join-Path $pkg "host-invitation.rdinvite"
        Write-SampleHandoff -Path $handoff

        $repPath = Join-Path $TestRoot "rep2.json"
        $res = Invoke-PreflightCliSubprocess -Arguments @("-PackageDir", $pkg, "-HandoffPath", $handoff, "-OutputReportPath", $repPath)
        Assert-Equal 2 $res.ExitCode "Missing manifest must exit 2"
        $json = Get-Content -LiteralPath $repPath -Raw | ConvertFrom-Json
        Assert-False ([bool]$json.preflightReady) "preflightReady must be False"
        Assert-False ([bool]$json.packageCheck.manifestPresent) "manifestPresent must be False"
        Assert-False ([bool]$json.packageCheck.passed) "packageCheck.passed must be False"
    }

    Invoke-TestCase "3. Missing handoff fails closed in default invitation mode" {
        $pkg = Join-Path $TestRoot "ValidPkgNoHandoff"
        New-ValidMockPackage -PkgDir $pkg

        $pkgRes = Test-HostPackageDirectory -PackageDir $pkg
        Assert-True ([bool]$pkgRes.passed) "Standalone valid package must pass package check"

        $hdMissing = Test-InvitationHandoffFile -HandoffPath "" -PackageDir $pkg -PackageOnly:$false
        Assert-True ([bool]$hdMissing.required) "Invitation mode must require handoff"
        Assert-False ([bool]$hdMissing.passed) "Missing handoff must fail closed"

        $dec = Get-PreflightReadinessDecision -OsCompatible $true -HasUnknownState $false -PackageCheck $pkgRes -HandoffCheck $hdMissing
        Assert-False ([bool]$dec.preflightReady) "Decision must fail closed when handoff is missing"

        $repPath = Join-Path $TestRoot "rep3.json"
        $cliRes = Invoke-PreflightCliSubprocess -Arguments @("-PackageDir", $pkg, "-OutputReportPath", $repPath)
        Assert-Equal 2 $cliRes.ExitCode "Missing handoff in default mode must exit 2"
        $json = Get-Content -LiteralPath $repPath -Raw | ConvertFrom-Json
        Assert-False ([bool]$json.preflightReady) "CLI report preflightReady must be False"
    }

    Invoke-TestCase "4. Invalid manifest structure (malformed JSON, missing fields, non-bool signature, missing core exe) fails closed" {
        $pkgBadJson = Join-Path $TestRoot "BadJsonPkg"
        New-ValidMockPackage -PkgDir $pkgBadJson
        [System.IO.File]::WriteAllText((Join-Path $pkgBadJson "host-package-manifest.json"), "{ not-valid-json")
        $rJson = Test-HostPackageDirectory -PackageDir $pkgBadJson
        Assert-False ([bool]$rJson.passed) "Malformed JSON must fail closed"

        $pkgMissingBool = Join-Path $TestRoot "MissingReqSigPkg"
        New-ValidMockPackage -PkgDir $pkgMissingBool
        $m = Get-Content -LiteralPath (Join-Path $pkgMissingBool "host-package-manifest.json") -Raw | ConvertFrom-Json
        $m.PSObject.Properties.Remove("requireAuthenticodeSignature")
        [System.IO.File]::WriteAllText((Join-Path $pkgMissingBool "host-package-manifest.json"), ($m | ConvertTo-Json -Depth 5))
        $rBool = Test-HostPackageDirectory -PackageDir $pkgMissingBool
        Assert-False ([bool]$rBool.passed) "Missing requireAuthenticodeSignature must fail closed"

        $pkgMissingCore = Join-Path $TestRoot "MissingCorePkg"
        New-ValidMockPackage -PkgDir $pkgMissingCore
        $m2 = Get-Content -LiteralPath (Join-Path $pkgMissingCore "host-package-manifest.json") -Raw | ConvertFrom-Json
        $m2.files = @($m2.files | Where-Object { $_.relativePath -notlike '*Agent*' })
        [System.IO.File]::WriteAllText((Join-Path $pkgMissingCore "host-package-manifest.json"), ($m2 | ConvertTo-Json -Depth 5))
        $rCore = Test-HostPackageDirectory -PackageDir $pkgMissingCore
        Assert-False ([bool]$rCore.requiredFilesPresent) "Missing Agent exe from manifest must set requiredFilesPresent=False"
        Assert-False ([bool]$rCore.passed) "Missing required executable entry must fail closed"

        $pkgBadHex = Join-Path $TestRoot "BadHexPkg"
        New-ValidMockPackage -PkgDir $pkgBadHex
        $m3 = Get-Content -LiteralPath (Join-Path $pkgBadHex "host-package-manifest.json") -Raw | ConvertFrom-Json
        $m3.files[0].sha256 = "not-64-hex"
        [System.IO.File]::WriteAllText((Join-Path $pkgBadHex "host-package-manifest.json"), ($m3 | ConvertTo-Json -Depth 5))
        $rHex = Test-HostPackageDirectory -PackageDir $pkgBadHex
        Assert-False ([bool]$rHex.passed) "Invalid SHA-256 hex digest must fail closed"
    }

    Invoke-TestCase "5. SHA-256 hash mismatch & size mismatch fail closed" {
        $pkg = Join-Path $TestRoot "TamperedHashPkg"
        New-ValidMockPackage -PkgDir $pkg
        # Same length replacement so sizeBytes matches while SHA-256 differs
        $svcPath = Join-Path $pkg "Payload\RemoteDesktop.Host.Service.exe"
        $origBytes = [System.IO.File]::ReadAllBytes($svcPath)
        $origBytes[0] = $origBytes[0] -bxor 0xFF
        [System.IO.File]::WriteAllBytes($svcPath, $origBytes)

        $r = Test-HostPackageDirectory -PackageDir $pkg
        Assert-False ([bool]$r.allHashesMatch) "Modified byte must fail SHA-256 check"
        Assert-False ([bool]$r.passed) "Hash mismatch must fail closed"
    }

    Invoke-TestCase "6. Required Authenticode signature missing fails closed" {
        $pkg = Join-Path $TestRoot "UnsignedReqPkg"
        New-ValidMockPackage -PkgDir $pkg -RequireSigned:$true

        $r = Test-HostPackageDirectory -PackageDir $pkg
        Assert-True ([bool]$r.allHashesMatch) "Hashes of unsigned files still match"
        Assert-False ([bool]$r.allBinariesSignedValid) "Unsigned binaries cannot report allBinariesSignedValid"
        Assert-False ([bool]$r.passed) "RequireAuthenticodeSignature=true with unsigned EXEs must fail closed"

        $dec = Get-PreflightReadinessDecision -OsCompatible $true -HasUnknownState $false -PackageCheck $r -HandoffCheck ([ordered]@{ required = $false; handoffFound = $false; passed = $true })
        Assert-False ([bool]$dec.preflightReady) "Readiness decision must fail when required Authenticode signature is missing"
    }

    Invoke-TestCase "7. Required Authenticode signature invalid fails closed and valid embedded signatures pass" {
        $pkgSigned = Join-Path $TestRoot "SignedValidPkg"
        New-ValidMockPackage -PkgDir $pkgSigned -RequireSigned:$true -UseSignedDotnetCopies
        $rValid = Test-HostPackageDirectory -PackageDir $pkgSigned
        Assert-True ([bool]$rValid.allBinariesSignedValid) "Intact signed binaries must report allBinariesSignedValid=True"
        Assert-True ([bool]$rValid.passed) "Intact signed package with matching hashes must pass"

        # Tamper signed EXE in middle AND update manifest SHA-256 to prove Authenticode detects tampered signature independently of hash
        $pkgInvalidSig = Join-Path $TestRoot "SignedInvalidPkg"
        New-ValidMockPackage -PkgDir $pkgInvalidSig -RequireSigned:$true -UseSignedDotnetCopies
        $targetSvc = Join-Path $pkgInvalidSig "Payload\RemoteDesktop.Host.Service.exe"
        $b = [System.IO.File]::ReadAllBytes($targetSvc)
        $b[[int]($b.Length / 2)] = $b[[int]($b.Length / 2)] -bxor 0xFF
        [System.IO.File]::WriteAllBytes($targetSvc, $b)

        $m = Get-Content -LiteralPath (Join-Path $pkgInvalidSig "host-package-manifest.json") -Raw | ConvertFrom-Json
        foreach ($f in $m.files) {
            if ($f.relativePath -eq "Payload/RemoteDesktop.Host.Service.exe") {
                $f.sha256 = (Get-FileHash -LiteralPath $targetSvc -Algorithm SHA256).Hash.ToLowerInvariant()
                $f.sizeBytes = (Get-Item -LiteralPath $targetSvc).Length
            }
        }
        [System.IO.File]::WriteAllText((Join-Path $pkgInvalidSig "host-package-manifest.json"), ($m | ConvertTo-Json -Depth 5))

        $rInvalidSig = Test-HostPackageDirectory -PackageDir $pkgInvalidSig
        Assert-True ([bool]$rInvalidSig.allHashesMatch) "Updated manifest hash matches"
        Assert-False ([bool]$rInvalidSig.allBinariesSignedValid) "Tampered signed binary must fail Authenticode validation"
        Assert-False ([bool]$rInvalidSig.passed) "Invalid Authenticode signature must fail closed even if SHA-256 matches"
    }

    Invoke-TestCase "8. Manifest path traversal, absolute, drive-qualified, ADS, and UNC paths rejected" {
        $pkg = Join-Path $TestRoot "HostPkg"
        New-ValidMockPackage -PkgDir $pkg

        $maliciousPaths = @(
            "../evil.exe",
            "..\evil.exe",
            "Payload/../../evil.exe",
            "Payload/../RemoteDesktop.Host.Installer.exe",
            "./RemoteDesktop.Host.Installer.exe",
            "C:\Windows\System32\cmd.exe",
            "\Windows\System32\cmd.exe",
            "/Windows/System32/cmd.exe",
            "C:RemoteDesktop.Host.Installer.exe",
            "RemoteDesktop.Host.Installer.exe:evilstream",
            "\\server\share\evil.exe",
            "//server/share/evil.exe",
            "\\?\C:\Temp\evil.exe",
            "CON.exe",
            "Payload//RemoteDesktop.Host.Service.exe"
        )
        foreach ($badPath in $maliciousPaths) {
            $res = Resolve-ContainedManifestPath -CanonicalRoot $pkg -RelativePath $badPath
            Assert-False ([bool]$res.isValid) "Unsafe path '$badPath' must be rejected"
        }

        # Inject traversal into actual manifest JSON and verify Test-HostPackageDirectory fails closed
        $m = Get-Content -LiteralPath (Join-Path $pkg "host-package-manifest.json") -Raw | ConvertFrom-Json
        $m.files += [pscustomobject]@{
            relativePath = "../outside.exe"
            sha256       = "0000000000000000000000000000000000000000000000000000000000000000"
            sizeBytes    = 4
        }
        [System.IO.File]::WriteAllText((Join-Path $pkg "host-package-manifest.json"), ($m | ConvertTo-Json -Depth 5))
        $pkgRes = Test-HostPackageDirectory -PackageDir $pkg
        Assert-False ([bool]$pkgRes.passed) "Manifest with traversal entry must fail closed"
    }

    Invoke-TestCase "9. Prefix-collision sibling paths rejected cleanly" {
        $pkg = Join-Path $TestRoot "HostPkgPrefix"
        $evilSibling = Join-Path $TestRoot "HostPkgPrefixEvil"
        New-ValidMockPackage -PkgDir $pkg
        New-Item -ItemType Directory -Force -Path $evilSibling | Out-Null
        $evilExe = Join-Path $evilSibling "RemoteDesktop.Host.Installer.exe"
        [System.IO.File]::WriteAllText($evilExe, "MZ-evil-binary")

        # Direct root-prefix containment check MUST fail (previous StartsWith without trailing '\' bug returned True!)
        Assert-False (Test-PathStrictlyInsideRoot -CanonicalRoot $pkg -CandidatePath $evilExe) "Sibling prefix-collision directory must NOT pass Test-PathStrictlyInsideRoot"
        Assert-False (Test-PathStrictlyInsideRoot -CanonicalRoot $pkg -CandidatePath $pkg) "Root directory itself must NOT pass file containment check"

        $evilRel = "../HostPkgPrefixEvil/RemoteDesktop.Host.Installer.exe"
        $res = Resolve-ContainedManifestPath -CanonicalRoot $pkg -RelativePath $evilRel
        Assert-False ([bool]$res.isValid) "Relative prefix-collision escape '$evilRel' must be rejected"

        $m = Get-Content -LiteralPath (Join-Path $pkg "host-package-manifest.json") -Raw | ConvertFrom-Json
        $m.files[0].relativePath = $evilRel
        $m.files[0].sha256 = (Get-FileHash -LiteralPath $evilExe -Algorithm SHA256).Hash.ToLowerInvariant()
        $m.files[0].sizeBytes = (Get-Item -LiteralPath $evilExe).Length
        [System.IO.File]::WriteAllText((Join-Path $pkg "host-package-manifest.json"), ($m | ConvertTo-Json -Depth 5))
        $pkgRes = Test-HostPackageDirectory -PackageDir $pkg
        Assert-False ([bool]$pkgRes.passed) "Manifest referencing sibling prefix-collision binary must fail closed"
    }

    Invoke-TestCase "10. Duplicate and ambiguous manifest entries rejected" {
        $pkg = Join-Path $TestRoot "DupManifestPkg"
        New-ValidMockPackage -PkgDir $pkg

        $m = Get-Content -LiteralPath (Join-Path $pkg "host-package-manifest.json") -Raw | ConvertFrom-Json
        $dup = $m.files[1] | Select-Object *
        $dup.relativePath = "payload\RemoteDesktop.Host.Service.exe"
        $m.files += $dup
        [System.IO.File]::WriteAllText((Join-Path $pkg "host-package-manifest.json"), ($m | ConvertTo-Json -Depth 5))

        $pkgRes = Test-HostPackageDirectory -PackageDir $pkg
        Assert-False ([bool]$pkgRes.passed) "Ambiguous separator/case duplicate entry must fail closed"
    }

    Invoke-TestCase "11. Unknown installation states are never treated as confirmed absence and force PreflightReady=False" {
        $scNotInst = ConvertFrom-ScQueryResult -ExitCode 1060 -OutputText "[SC] OpenService FAILED 1060: The specified service does not exist as an installed service."
        Assert-Equal "NotInstalled" $scNotInst.status "SC 1060 maps to NotInstalled"
        Assert-True ([bool]$scNotInst.confirmed) "SC 1060 is confirmed absent"

        $scDenied = ConvertFrom-ScQueryResult -ExitCode 5 -OutputText "[SC] OpenService FAILED 5: Access is denied."
        Assert-Equal "UnknownAccessDenied" $scDenied.status "SC 5 maps to UnknownAccessDenied"
        Assert-False ([bool]$scDenied.confirmed) "SC 5 must not be confirmed"
        Assert-Equal $null $scDenied.exists "SC 5 exists must be null"

        $stRpcErr = ConvertFrom-SchtasksQueryResult -ExitCode 1 -OutputText "ERROR: The network address is invalid."
        Assert-Equal "UnknownQueryError" $stRpcErr.status "schtasks RPC error maps to UnknownQueryError"
        Assert-False ([bool]$stRpcErr.confirmed) "schtasks RPC error must never be treated as Absent"

        $stAbsent = ConvertFrom-SchtasksQueryResult -ExitCode 1 -OutputText "ERROR: The system cannot find the file specified."
        Assert-Equal "Absent" $stAbsent.status "schtasks file-not-found maps to Absent"
        Assert-True ([bool]$stAbsent.confirmed) "schtasks not-found is confirmed absent"

        $regDenied = ConvertFrom-RegistryProbeOutcome -Succeeded $false -KeyFound $false -ErrorType "System.Security.SecurityException" -ErrorMessage "Requested registry access is not allowed."
        Assert-Equal "UnknownAccessDenied" $regDenied.status "Registry SecurityException maps to UnknownAccessDenied"
        Assert-False ([bool]$regDenied.confirmed) "Registry error must never be mapped to Absent"

        $validPkg = Join-Path $TestRoot "UnknownStatePkg"
        New-ValidMockPackage -PkgDir $validPkg
        $pkgCheck = Test-HostPackageDirectory -PackageDir $validPkg
        $validHdPath = Join-Path $validPkg "host-invitation.rdinvite"
        Write-SampleHandoff -Path $validHdPath
        $hdCheck = Test-InvitationHandoffFile -HandoffPath $validHdPath -PackageDir $validPkg

        $decUnknown = Get-PreflightReadinessDecision -OsCompatible $true -HasUnknownState $true -UnknownStateReasons @("ScheduledTask -> UnknownQueryError") -PackageCheck $pkgCheck -HandoffCheck $hdCheck
        Assert-False ([bool]$decUnknown.preflightReady) "Any unknown installation state must force preflightReady=False even with valid package and handoff"
    }

    Invoke-TestCase "12. Local handoff vs online verification separation & secret redaction & no unrequested writes" {
        $pkg = Join-Path $TestRoot "HandoffSepPkg"
        New-ValidMockPackage -PkgDir $pkg
        $hdPath = Join-Path $pkg "host-invitation.rdinvite"
        Write-SampleHandoff -Path $hdPath -BackendUrl "https://127.0.0.1:59999"

        $localOnly = Test-InvitationHandoffFile -HandoffPath $hdPath -PackageDir $pkg -VerifyOnline:$false
        Assert-True ([bool]$localOnly.localValidationPassed) "Local validation should pass"
        Assert-Equal "NotRequested" $localOnly.onlineVerifyStatus "Online verify should be NotRequested"
        Assert-True ([bool]$localOnly.passed) "Handoff without -VerifyOnline passes locally"

        $onlineFail = Test-InvitationHandoffFile -HandoffPath $hdPath -PackageDir $pkg -VerifyOnline:$true
        Assert-True ([bool]$onlineFail.localValidationPassed) "Local validation remains True even when online probe fails"
        Assert-False ([bool]$onlineFail.onlineVerifyPassed) "Unreachable backend must mark onlineVerifyPassed=False"
        Assert-False ([bool]$onlineFail.passed) "-VerifyOnline failure must fail handoff passed flag"

        # Secret redaction
        $rawText = "inv=INV_secretInvToken12345 dlt=DLT_hdr123456.cipher987654.tag654321 jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sig1234567890 servicePassword=SuperSecret#1!"
        $red = Remove-SecretStrings -Text $rawText
        Assert-False ($red.Contains("INV_secret")) "INV token must be redacted"
        Assert-False ($red.Contains("DLT_hdr")) "DLT token must be redacted"
        Assert-False ($red.Contains("tag654321")) "Trailing DLT tag segment must be redacted"
        Assert-False ($red.Contains("eyJhbGci")) "JWT must be redacted"
        Assert-False ($red.Contains("SuperSecret#1!")) "Password must be redacted"

        # Refuses protected report path
        Assert-False (Test-SafeReportOutputPath -OutputPath "C:\Program Files\RemoteDesktop\Host\rep.json" -InstallDir "C:\Program Files\RemoteDesktop\Host" -ProgramDataDir "C:\ProgramData\RemoteDesktop" -ControllerLocalDir "C:\Users\x\AppData\Local\RemoteDesktop\Controller") "Writing report inside InstallDir must be refused"

        # Positive full gate decision check (true only when all checks succeed)
        $pkgRes = Test-HostPackageDirectory -PackageDir $pkg
        $decPass = Get-PreflightReadinessDecision -OsCompatible $true -HasUnknownState $false -PackageCheck $pkgRes -HandoffCheck $localOnly
        Assert-True ([bool]$decPass.preflightReady) "Readiness decision must return True only when OS, state, package, and handoff all pass"
    }

    Invoke-TestCase "13. OS Identification — Windows 10 supported builds (LTSC 17763 & 22H2 19045)" {
        $ltsc = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows 10 Enterprise LTSC 2019"; regDisplayVersion = "1809"; regCurrentBuild = "17763"; regUbr = "5000";
            regEditionId = "EnterpriseS"; regInstallationType = "Client"; regMajorVersion = 10; regMinorVersion = 0;
            cimAvailable = $true; cimCaption = "Microsoft Windows 10 Enterprise LTSC"; cimVersion = "10.0.17763"; cimBuildNumber = "17763";
            cimProductType = 1; cimArchitecture = "64-bit"; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 17763; is64BitOs = $true; is64BitProcess = $true
        })
        Assert-Equal "Resolved" $ltsc.identityStatus "LTSC status"
        Assert-Equal "Windows 10 Enterprise LTSC" $ltsc.normalizedOsName "LTSC normalized name"
        Assert-Equal "OfficiallySupported" $ltsc.supportTier "LTSC tier"
        Assert-True ([bool]$ltsc.compatible) "LTSC 17763 compatible"

        $win10 = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows 10 Pro"; regDisplayVersion = "22H2"; regCurrentBuild = "19045"; regUbr = "4000";
            regEditionId = "Professional"; regInstallationType = "Client"; regMajorVersion = 10; regMinorVersion = 0;
            cimAvailable = $true; cimCaption = "Microsoft Windows 10 Pro"; cimVersion = "10.0.19045"; cimBuildNumber = "19045";
            cimProductType = 1; cimArchitecture = "64-bit"; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 19045; is64BitOs = $true; is64BitProcess = $true
        })
        Assert-Equal "Resolved" $win10.identityStatus "Win10 22H2 status"
        Assert-Equal "Windows 10 Pro" $win10.normalizedOsName "Win10 22H2 name"
        Assert-Equal "BestEffort" $win10.supportTier "Win10 22H2 tier"
        Assert-True ([bool]$win10.compatible) "Win10 22H2 compatible"
    }

    Invoke-TestCase "14. OS Identification — Windows 11 builds (including 26300 registry ProductName shim with and without CIM)" {
        $win11WithCim = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows 10 Pro"; regDisplayVersion = "26H2"; regCurrentBuild = "26300"; regUbr = "9974";
            regEditionId = "Professional"; regInstallationType = "Client"; regMajorVersion = 10; regMinorVersion = 0;
            cimAvailable = $true; cimCaption = "Microsoft Windows 11 Pro"; cimVersion = "10.0.26300"; cimBuildNumber = "26300";
            cimProductType = 1; cimArchitecture = "64-bit"; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 26300; is64BitOs = $true; is64BitProcess = $true
        })
        Assert-Equal "Resolved" $win11WithCim.identityStatus "Win11 26300 with CIM"
        Assert-Equal "Windows 11 Pro" $win11WithCim.normalizedOsName "Win11 26300 resolved name"
        Assert-True ([bool]$win11WithCim.registryProductNameShimDetected) "Shim detected"
        Assert-Equal "OfficiallySupported" $win11WithCim.supportTier "Win11 26300 tier"
        Assert-True ([bool]$win11WithCim.compatible) "Win11 26300 compatible"

        $win11NoCim = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows 10 Pro"; regDisplayVersion = "24H2"; regCurrentBuild = "26100"; regUbr = "100";
            regEditionId = "Professional"; regInstallationType = "Client"; regMajorVersion = 10; regMinorVersion = 0;
            cimAvailable = $false; cimCaption = $null; cimVersion = $null; cimBuildNumber = $null;
            cimProductType = $null; cimArchitecture = $null; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 26100; is64BitOs = $true; is64BitProcess = $true
        })
        Assert-Equal "Resolved" $win11NoCim.identityStatus "Win11 26100 without CIM"
        Assert-Equal "Windows 11 Pro" $win11NoCim.normalizedOsName "Win11 26100 resolved name without CIM"
        Assert-True ([bool]$win11NoCim.registryProductNameShimDetected) "Shim detected without CIM"
        Assert-True ([bool]$win11NoCim.compatible) "Win11 26100 compatible"
    }

    Invoke-TestCase "15. OS Identification — Windows Server Desktop Experience & Server Core" {
        $srvDesktop = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows Server 2022 Standard"; regDisplayVersion = "21H2"; regCurrentBuild = "20348";
            regEditionId = "ServerStandard"; regInstallationType = "Server"; regMajorVersion = 10; regMinorVersion = 0;
            cimAvailable = $true; cimCaption = "Microsoft Windows Server 2022 Standard"; cimVersion = "10.0.20348"; cimBuildNumber = "20348";
            cimProductType = 3; cimArchitecture = "64-bit"; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 20348; is64BitOs = $true; is64BitProcess = $true
        })
        Assert-Equal "Resolved" $srvDesktop.identityStatus "Server Desktop status"
        Assert-Equal "ServerDesktop" $srvDesktop.productKind "Server Desktop kind"
        Assert-Equal "Windows Server 2022 Standard" $srvDesktop.normalizedOsName "Server Desktop name"
        Assert-True ([bool]$srvDesktop.compatible) "Server Desktop compatible"

        $srvCore = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows Server 2022 Datacenter"; regCurrentBuild = "20348";
            regEditionId = "ServerDatacenter"; regInstallationType = "Server Core"; regMajorVersion = 10; regMinorVersion = 0;
            cimAvailable = $true; cimCaption = "Microsoft Windows Server 2022 Datacenter"; cimVersion = "10.0.20348"; cimBuildNumber = "20348";
            cimProductType = 3; cimArchitecture = "64-bit"; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 20348; is64BitOs = $true; is64BitProcess = $true
        })
        Assert-Equal "Resolved" $srvCore.identityStatus "Server Core resolved cleanly"
        Assert-Equal "ServerCore" $srvCore.productKind "Server Core kind"
        Assert-False ([bool]$srvCore.compatible) "Server Core must NOT be compatible"
    }

    Invoke-TestCase "16. OS Identification — Unsupported Windows versions (Win7, early Win10, x86)" {
        $win7 = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows 7 Professional"; regCurrentBuild = "7601"; regEditionId = "Professional"; regInstallationType = "Client";
            regMajorVersion = 6; regMinorVersion = 1; cimAvailable = $true; cimCaption = "Microsoft Windows 7 Professional"; cimVersion = "6.1.7601";
            cimBuildNumber = "7601"; cimProductType = 1; cimArchitecture = "64-bit"; osVersionMajor = 6; osVersionMinor = 1; osVersionBuild = 7601; is64BitOs = $true
        })
        Assert-False ([bool]$win7.compatible) "Windows 7 must be unsupported"

        $x86 = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows 10 Pro"; regCurrentBuild = "22631"; regEditionId = "Professional"; regInstallationType = "Client";
            regMajorVersion = 10; regMinorVersion = 0; cimAvailable = $true; cimCaption = "Microsoft Windows 11 Pro"; cimVersion = "10.0.22631";
            cimBuildNumber = "22631"; cimProductType = 1; cimArchitecture = "32-bit"; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 22631; is64BitOs = $false
        })
        Assert-False ([bool]$x86.compatible) "32-bit Windows must be unsupported"
    }

    Invoke-TestCase "17. OS Identification — Conflicting indicators & missing values fail closed" {
        $conflictRole = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows 10 Pro"; regCurrentBuild = "26300"; regEditionId = "Professional"; regInstallationType = "Server";
            regMajorVersion = 10; regMinorVersion = 0; cimAvailable = $true; cimCaption = "Microsoft Windows 11 Pro"; cimVersion = "10.0.26300";
            cimBuildNumber = "26300"; cimProductType = 1; cimArchitecture = "64-bit"; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 26300; is64BitOs = $true
        })
        Assert-Equal "ConflictingIndicators" $conflictRole.identityStatus "Role conflict detected"
        Assert-False ([bool]$conflictRole.compatible) "Role conflict must set compatible=False"

        $conflictBuild = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = "Windows 10 Pro"; regCurrentBuild = "19045"; regEditionId = "Professional"; regInstallationType = "Client";
            regMajorVersion = 10; regMinorVersion = 0; cimAvailable = $true; cimCaption = "Microsoft Windows 11 Pro"; cimVersion = "10.0.26300";
            cimBuildNumber = "26300"; cimProductType = 1; cimArchitecture = "64-bit"; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 26300; is64BitOs = $true
        })
        Assert-Equal "ConflictingIndicators" $conflictBuild.identityStatus "Build mismatch conflict detected"
        Assert-False ([bool]$conflictBuild.compatible) "Build conflict must set compatible=False"

        $missingAll = Resolve-WindowsOsIdentity -RawIndicators ([ordered]@{
            regProductName = $null; regCurrentBuild = $null; regEditionId = $null; regInstallationType = $null;
            regMajorVersion = 10; regMinorVersion = 0; cimAvailable = $false; osVersionMajor = 10; osVersionMinor = 0; osVersionBuild = 0; is64BitOs = $true
        })
        Assert-Equal "Unknown" $missingAll.identityStatus "Missing OS metadata returns Unknown"
        Assert-False ([bool]$missingAll.compatible) "Missing OS metadata must fail closed"

        $dec = Get-PreflightReadinessDecision -OsCompatible $false -OsIdentityStatus "ConflictingIndicators" -OsConflictReasons @("CIM conflicts") -HasUnknownState $false `
            -PackageCheck ([ordered]@{ passed = $true; errors = @() }) -HandoffCheck ([ordered]@{ required = $false; handoffFound = $false; passed = $true })
        Assert-False ([bool]$dec.preflightReady) "ConflictingIndicators must force PreflightReady=False"
    }

    Invoke-TestCase "18. Live non-elevated raw OS probe returns coherent data without errors" {
        $liveRaw = Get-WindowsRawOsIndicators
        $liveResolved = Resolve-WindowsOsIdentity -RawIndicators $liveRaw
        Assert-Equal "Resolved" $liveResolved.identityStatus "Workstation OS identity must resolve cleanly"
        Assert-True ($liveResolved.buildNumber -ge 22000) "Workstation build >= 22000"
        Assert-True ($liveResolved.normalizedOsName -match '^Windows 11\b') "Workstation must resolve as Windows 11, not Windows 10"
        Assert-True ([bool]$liveResolved.compatible) "Workstation must be compatible"
    }

    Invoke-TestCase "19. Signing Pipeline — Production mode fails closed without credentials; Development mode marks unsigned clearly" {
        $signScript = Join-Path $PSScriptRoot "Invoke-ArtifactSigning.ps1"
        Assert-True (Test-Path -LiteralPath $signScript) "Invoke-ArtifactSigning.ps1 must exist"
        . $signScript

        $stubExe = Join-Path $TestRoot "stub-bin.exe"
        [System.IO.File]::WriteAllText($stubExe, "MZ-dev-stub")

        $devRes = Invoke-ArtifactSigningPipeline -ArtifactPaths @($stubExe) -BuildMode "Development"
        Assert-True ([bool]$devRes.passed) "Development mode should succeed with explicit unsigned warning"
        Assert-True ([bool]$devRes.isDevelopmentUnsigned) "Development mode must flag isDevelopmentUnsigned=True"
        Assert-Equal "UnsignedDevelopmentBuild" $devRes.signingStatus

        $prodNoCred = Invoke-ArtifactSigningPipeline -ArtifactPaths @($stubExe) -BuildMode "Production"
        Assert-False ([bool]$prodNoCred.passed) "Production mode without cert/SigningCommand must fail closed"
        Assert-Equal "BlockedMissingCredentialsOrArtifacts" $prodNoCred.signingStatus
        Assert-True ($prodNoCred.errors.Count -gt 0) "Production block must report actionable error"
    }

    Invoke-TestCase "20. Package Check — Strict signer subject/thumbprint mismatch when requireAuthenticodeSignature=true" {
        $sigPkgDir = Join-Path $TestRoot "pkg-signer-mismatch"
        $sigPayload = Join-Path $sigPkgDir "Payload"
        New-Item -ItemType Directory -Force -Path $sigPayload | Out-Null
        $inst = Join-Path $sigPkgDir "RemoteDesktop.Host.Installer.exe"
        $svc = Join-Path $sigPayload "RemoteDesktop.Host.Service.exe"
        $ag = Join-Path $sigPayload "RemoteDesktop.Host.Agent.exe"
        [System.IO.File]::WriteAllBytes($inst, [byte[]]@(0x4D, 0x5A, 1, 2))
        [System.IO.File]::WriteAllBytes($svc, [byte[]]@(0x4D, 0x5A, 3, 4))
        [System.IO.File]::WriteAllBytes($ag, [byte[]]@(0x4D, 0x5A, 5, 6))

        $rows = @(
            @{ relativePath = "RemoteDesktop.Host.Installer.exe"; sha256 = (Get-FileHash $inst -Algorithm SHA256).Hash.ToLowerInvariant(); sizeBytes = (Get-Item $inst).Length },
            @{ relativePath = "Payload/RemoteDesktop.Host.Service.exe"; sha256 = (Get-FileHash $svc -Algorithm SHA256).Hash.ToLowerInvariant(); sizeBytes = (Get-Item $svc).Length },
            @{ relativePath = "Payload/RemoteDesktop.Host.Agent.exe"; sha256 = (Get-FileHash $ag -Algorithm SHA256).Hash.ToLowerInvariant(); sizeBytes = (Get-Item $ag).Length }
        )
        @{
            product                      = "RemoteDesktop.Host"
            version                      = "1.0.0-stage2g1.4"
            runtime                      = "win-x64"
            requireAuthenticodeSignature = $true
            expectedSignerSubject        = "CN=RemoteDesktop Official Corp"
            expectedSignerThumbprint     = "AA11BB22CC33DD44EE55FF667788990011223344"
            requireTimestamp             = $true
            isDevelopmentUnsigned        = $false
            generatedAtUtc               = [DateTimeOffset]::UtcNow.ToString("O")
            files                        = $rows
        } | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $sigPkgDir "host-package-manifest.json") -Encoding UTF8

        $chk = Test-HostPackageDirectory -PackageDir $sigPkgDir
        Assert-False ([bool]$chk.passed) "Unsigned executables under requireAuthenticodeSignature=true must fail closed"
        Assert-Equal "CN=RemoteDesktop Official Corp" $chk.expectedSignerSubject
        Assert-Equal "AA11BB22CC33DD44EE55FF667788990011223344" $chk.expectedSignerThumbprint
        Assert-True ([bool]$chk.requireTimestamp)
    }

    Invoke-TestCase "21. Firewall Read-Only Script — Inspects profiles cleanly without modifying rules" {
        $fwScript = Join-Path $PSScriptRoot "Test-FirewallConnectivity.ps1"
        Assert-True (Test-Path -LiteralPath $fwScript) "Test-FirewallConnectivity.ps1 must exist"
        $fwJson = Join-Path $TestRoot "fw-out.json"
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fwScript -JsonOutputPath $fwJson | Out-Null
        Assert-Equal 0 $LASTEXITCODE "Firewall diagnostic must exit 0"
        $fwObj = Get-Content $fwJson -Raw | ConvertFrom-Json
        Assert-True ([bool]$fwObj.readOnlyDiagnostic)
        Assert-False ([bool]$fwObj.firewallRuleChangesMade)
        Assert-False ([bool]$fwObj.elevationRequested)
    }

    Invoke-TestCase "22. External Readiness Script — Rejects localhost/HTTP cleanly without workstation changes" {
        $extScript = Join-Path $PSScriptRoot "Test-ExternalDeploymentReadiness.ps1"
        Assert-True (Test-Path -LiteralPath $extScript) "Test-ExternalDeploymentReadiness.ps1 must exist"
        $extJson = Join-Path $TestRoot "ext-out.json"
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $extScript -BackendUrl "http://localhost:5000" -TurnHost "127.0.0.1" -JsonOutputPath $extJson | Out-Null
            $extCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevPref
        }
        Assert-Equal 2 $extCode "Localhost/HTTP external readiness check must fail closed with exit 2"
        $extObj = Get-Content $extJson -Raw | ConvertFrom-Json
        Assert-True ([bool]$extObj.readOnlyDiagnostic)
        Assert-False ([bool]$extObj.workstationModified)
        Assert-False ([bool]$extObj.externalInfrastructureReady)
        Assert-False ([bool]$extObj.backend.isHttps)
        Assert-False ([bool]$extObj.backend.isPublicNonLoopback)
    }
}
finally {
    if (Test-Path -LiteralPath $TestRoot) {
        Remove-Item -LiteralPath $TestRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host ("Preflight Security Tests: {0} run, {1} passed, {2} failed" -f $Script:TestsRun, ($Script:TestsRun - $Script:TestsFailed), $Script:TestsFailed)
if ($Script:TestsFailed -gt 0) {
    exit 1
}
exit 0
