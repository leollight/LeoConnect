<#
.SYNOPSIS
    Safe, read-only / non-destructive User Validation Kit for RemoteDesktop Stage 2F.
    Never elevates privileges, reboots, uninstalls, purges data, deletes DBs, or touches signing keys.
#>
param(
    [ValidateSet("Diagnostics", "VerifyArchive", "VerifyExtracted", "BuildAndTest", "All")]
    [string]$Mode = "Diagnostics",
    [string]$DistributionZip = "",
    [string]$ExtractedRoot = "",
    [string]$SourceRoot = "",
    [switch]$IncludeLiveDesktopCapture = $false,
    [switch]$CheckPostgres = $false,
    [string]$PostgresHost = "127.0.0.1",
    [int]$PostgresPort = 5432,
    [string]$PostgresDatabase = "postgres",
    [string]$PostgresUser = "postgres",
    [string]$CoturnHost = "",
    [int]$CoturnPort = 3478
)

$ErrorActionPreference = "Stop"

$script:SummaryRows = New-Object System.Collections.Generic.List[object]

function Add-CheckResult([string]$Check, [string]$Status, [string]$Details) {
    $row = [PSCustomObject]@{
        Check = $Check
        Status = $Status
        Details = $Details
    }
    $script:SummaryRows.Add($row)
    Write-Host "[$Status] $Check -- $Details"
}

function Test-ForbiddenEntries([string[]]$Paths) {
    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($p in $Paths) {
        $segs = $p -split '[\\/]'
        $badDir = $false
        foreach ($s in $segs) {
            if ($s -in @("bin", "obj", ".vs", ".git", "node_modules", "App_Data", "Logs")) { $badDir = $true; break }
        }
        $leaf = ($segs | Select-Object -Last 1)
        if ($badDir -or $leaf -match '\.(key|pem|pfx|dump|log|sqlite|db)$' -or $leaf -in @("session-signing.key", "server.env", "appsettings.Local.json")) {
            $hits.Add($p)
        }
    }
    return $hits
}

function Invoke-EnvironmentDiagnostics {
    Write-Host "`n=== 1. Environment & Tooling Diagnostics ==="
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Add-CheckResult "OS & Session" "VERIFIED" "OS=$([Environment]::OSVersion.VersionString); IsElevatedAdmin=$isAdmin; ProcessSessionId=$((Get-Process -Id $PID).SessionId)"

    $dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($dotnetCmd) {
        $ver = (& dotnet --version).Trim()
        Add-CheckResult ".NET SDK" "VERIFIED" "Version=$ver ($($dotnetCmd.Source))"
    }
    else {
        Add-CheckResult ".NET SDK" "NOT RUN" "dotnet not found on PATH (.NET 10 SDK required only for source builds/tests)"
    }

    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    $npmCmd = Get-Command npm -ErrorAction SilentlyContinue
    if ($nodeCmd -and $npmCmd) {
        Add-CheckResult "Node.js / npm" "VERIFIED" "node=$((& node --version).Trim()); npm=$((& npm --version).Trim())"
    }
    else {
        Add-CheckResult "Node.js / npm" "BLOCKED" "Node.js 20+ / npm not found (required only to build WebDashboard)"
    }

    $wixCmd = Get-Command wix -ErrorAction SilentlyContinue
    if ($wixCmd) {
        Add-CheckResult "WiX Toolset" "VERIFIED" "$($wixCmd.Source)"
    }
    else {
        Add-CheckResult "WiX Toolset" "BLOCKED" "wix CLI not found (optional unless building MSI)"
    }
}

function Invoke-VerifyArchive([string]$ZipPath) {
    Write-Host "`n=== 2. Archive Integrity & Secret Scan ($ZipPath) ==="
    if ([string]::IsNullOrWhiteSpace($ZipPath) -or -not (Test-Path $ZipPath)) {
        Add-CheckResult "Archive Exists" "FAILED" "Distribution ZIP not found: '$ZipPath'"
        return
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $fileInfo = Get-Item $ZipPath
    $sha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash
    Add-CheckResult "Archive Hash" "VERIFIED" "Bytes=$($fileInfo.Length); SHA256=$sha"

    $entryNames = New-Object System.Collections.Generic.List[string]
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($e in $zip.Entries) {
            if (-not [string]::IsNullOrEmpty($e.Name)) {
                $entryNames.Add($e.FullName)
            }
        }
    }
    finally {
        $zip.Dispose()
    }

    Add-CheckResult "Archive Readability" "VERIFIED" "FileEntries=$($entryNames.Count)"
    $forbidden = Test-ForbiddenEntries $entryNames.ToArray()
    if ($forbidden.Count -eq 0) {
        Add-CheckResult "Archive Secret/Exclusion Scan" "VERIFIED" "0 excluded or secret entries"
    }
    else {
        Add-CheckResult "Archive Secret/Exclusion Scan" "FAILED" "Found $($forbidden.Count) forbidden entries: $($forbidden -join ', ')"
    }

    foreach ($req in @("README.md", "Host/version-manifest.json", "Controller/version-manifest.json", "BackendDeployment/version-manifest.json", "Checksums/SHA256SUMS.txt")) {
        if ($entryNames -contains $req) {
            Add-CheckResult "Archive Required Asset ($req)" "VERIFIED" "Present"
        }
        else {
            Add-CheckResult "Archive Required Asset ($req)" "FAILED" "Missing expected path '$req'"
        }
    }
}

function Invoke-VerifyExtracted([string]$RootDir) {
    Write-Host "`n=== 3. Extracted Bundle Inspection ($RootDir) ==="
    if ([string]::IsNullOrWhiteSpace($RootDir) -or -not (Test-Path $RootDir)) {
        Add-CheckResult "Extracted Folder" "FAILED" "Directory not found: '$RootDir'"
        return
    }

    $sumsPath = Join-Path $RootDir "Checksums\SHA256SUMS.txt"
    if (Test-Path $sumsPath) {
        $lines = Get-Content $sumsPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        $mismatch = 0
        $checked = 0
        foreach ($line in $lines) {
            $parts = $line -split '\s{2,}', 2
            if ($parts.Count -ne 2) { continue }
            $expected = $parts[0].Trim().ToLowerInvariant()
            $target = Join-Path $RootDir ($parts[1].Trim().Replace('/', '\'))
            if (-not (Test-Path $target)) {
                $mismatch++
                continue
            }
            $actual = (Get-FileHash -Path $target -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $expected) { $mismatch++ }
            $checked++
        }
        if ($mismatch -eq 0) {
            Add-CheckResult "Checksum Manifest" "VERIFIED" "Verified $checked/$checked files match SHA256SUMS.txt"
        }
        else {
            Add-CheckResult "Checksum Manifest" "FAILED" "$mismatch checksum mismatches or missing files out of $checked"
        }
    }
    else {
        Add-CheckResult "Checksum Manifest" "FAILED" "Checksums\SHA256SUMS.txt not found"
    }

    $instExe = Join-Path $RootDir "Host\RemoteDesktop.Host.Installer.exe"
    $svcExe = Join-Path $RootDir "Host\Payload\RemoteDesktop.Host.Service.exe"
    $ctrlExe = Join-Path $RootDir "Controller\RemoteDesktop.Controller.exe"
    if (Test-Path $instExe) {
        $ver = (& $instExe --version | Out-String).Trim()
        Add-CheckResult "Host Installer --version" $(if ($LASTEXITCODE -eq 0) { "VERIFIED" } else { "FAILED" }) $ver
    }
    if (Test-Path $svcExe) {
        $ver = (& $svcExe --version | Out-String).Trim()
        Add-CheckResult "Host Service --version" $(if ($LASTEXITCODE -eq 0) { "VERIFIED" } else { "FAILED" }) $ver
    }
    if (Test-Path $ctrlExe) {
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($ctrlExe)
        Add-CheckResult "Controller Binary Version" "VERIFIED" "ProductVersion=$($vi.ProductVersion); FileVersion=$($vi.FileVersion)"
    }
}

function Invoke-SourceBuildAndTests([string]$SrcDir) {
    Write-Host "`n=== 4. Source Build & Automated Tests ($SrcDir) ==="
    if ([string]::IsNullOrWhiteSpace($SrcDir) -or -not (Test-Path (Join-Path $SrcDir "RemoteDesktop.sln"))) {
        Add-CheckResult "Source Solution" "FAILED" "RemoteDesktop.sln not found under '$SrcDir'"
        return
    }
    if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
        Add-CheckResult "Source Build & Tests" "BLOCKED" ".NET 10 SDK is not installed on this machine"
        return
    }

    foreach ($cfg in @("Debug", "Release")) {
        & dotnet build (Join-Path $SrcDir "RemoteDesktop.sln") -c $cfg -m:1
        Add-CheckResult "Solution Build ($cfg)" $(if ($LASTEXITCODE -eq 0) { "VERIFIED" } else { "FAILED" }) "ExitCode=$LASTEXITCODE"
    }

    foreach ($proj in @(
        "tests\RemoteDesktop.Contracts.Tests\RemoteDesktop.Contracts.Tests.csproj",
        "tests\RemoteDesktop.Security.Tests\RemoteDesktop.Security.Tests.csproj",
        "tests\RemoteDesktop.Backend.Tests\RemoteDesktop.Backend.Tests.csproj",
        "tests\RemoteDesktop.Windows.IntegrationTests\RemoteDesktop.Windows.IntegrationTests.csproj"
    )) {
        $fullProj = Join-Path $SrcDir $proj
        $out = (& dotnet test $fullProj -c Debug --no-build -m:1 2>&1 | Out-String)
        $summary = ($out -split "`r?`n" | Where-Object { $_ -match 'Passed!|Failed!|Skipped!' } | Select-Object -Last 1)
        Add-CheckResult "Tests: $(Split-Path -Leaf $proj)" $(if ($LASTEXITCODE -eq 0) { "AUTOMATED-VERIFIED" } else { "FAILED" }) $summary
    }

    if ($IncludeLiveDesktopCapture) {
        $out = (& dotnet test (Join-Path $SrcDir "tests\RemoteDesktop.Windows.IntegrationTests\RemoteDesktop.Windows.IntegrationTests.csproj") -c Debug --no-build --filter "ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame" 2>&1 | Out-String)
        $summary = ($out -split "`r?`n" | Where-Object { $_ -match 'Passed!|Failed!|Skipped!' } | Select-Object -Last 1)
        Add-CheckResult "Opt-In Live Desktop Capture" $(if ($LASTEXITCODE -eq 0) { "VERIFIED" } else { "FAILED" }) $summary
    }
    else {
        Add-CheckResult "Opt-In Live Desktop Capture" "NOT RUN" "Pass -IncludeLiveDesktopCapture on an unlocked desktop session"
    }
}

function Invoke-OptionalInfraDiagnostics {
    Write-Host "`n=== 5. Optional Infrastructure Diagnostics ==="
    if ($CheckPostgres) {
        $tcp = Test-NetConnection -ComputerName $PostgresHost -Port $PostgresPort -WarningAction SilentlyContinue
        if (-not $tcp.TcpTestSucceeded) {
            Add-CheckResult "PostgreSQL TCP ($PostgresHost`:$PostgresPort)" "FAILED" "TCP connection failed"
        }
        else {
            Add-CheckResult "PostgreSQL TCP ($PostgresHost`:$PostgresPort)" "VERIFIED" "TCP port reachable"
            $psql = Get-Command psql -ErrorAction SilentlyContinue
            if (-not $psql) {
                $psql = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\psql.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
            }
            if ($psql) {
                $secPwd = Read-Host -Prompt "Enter password for PostgreSQL user '$PostgresUser' (input masked, read-only SELECT version())" -AsSecureString
                $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPwd)
                try {
                    $env:PGPASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                    $verOut = (& $psql.FullName -h $PostgresHost -p $PostgresPort -U $PostgresUser -d $PostgresDatabase -t -A -c "SELECT version();" 2>&1 | Out-String).Trim()
                    Add-CheckResult "PostgreSQL Read-Only Query" $(if ($LASTEXITCODE -eq 0) { "VERIFIED" } else { "FAILED" }) $verOut
                }
                finally {
                    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                    Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
                }
            }
            else {
                Add-CheckResult "PostgreSQL CLI Query" "BLOCKED" "psql.exe not found (TCP port is open)"
            }
        }
    }
    else {
        Add-CheckResult "Optional PostgreSQL Diagnostics" "NOT RUN" "Pass -CheckPostgres to test connectivity (read-only)"
    }

    if (-not [string]::IsNullOrWhiteSpace($CoturnHost)) {
        try {
            $dns = Resolve-DnsName -Name $CoturnHost -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1
            $tcp = Test-NetConnection -ComputerName $CoturnHost -Port $CoturnPort -WarningAction SilentlyContinue
            Add-CheckResult "External Coturn TCP ($CoturnHost`:$CoturnPort)" $(if ($tcp.TcpTestSucceeded) { "VERIFIED" } else { "PARTIALLY VERIFIED" }) "ResolvedIP=$($dns.IPAddress); TcpTurnReachable=$($tcp.TcpTestSucceeded) (UDP/relay media requires live ICE session)"
        }
        catch {
            Add-CheckResult "External Coturn Diagnostics ($CoturnHost)" "FAILED" $_.Exception.Message
        }
    }
    else {
        Add-CheckResult "Optional Coturn Diagnostics" "NOT RUN" "Pass -CoturnHost <hostname> [-CoturnPort 3478] for DNS/TCP check"
    }
}

Invoke-EnvironmentDiagnostics

if ($Mode -in @("VerifyArchive", "All") -and -not [string]::IsNullOrWhiteSpace($DistributionZip)) {
    Invoke-VerifyArchive $DistributionZip
}
elseif ($Mode -eq "VerifyArchive") {
    Add-CheckResult "VerifyArchive" "FAILED" "Pass -DistributionZip <path-to-zip>"
}

if ($Mode -in @("VerifyExtracted", "All") -and -not [string]::IsNullOrWhiteSpace($ExtractedRoot)) {
    Invoke-VerifyExtracted $ExtractedRoot
}
elseif ($Mode -eq "VerifyExtracted") {
    Add-CheckResult "VerifyExtracted" "FAILED" "Pass -ExtractedRoot <path-to-extracted-bundle>"
}

if ($Mode -in @("BuildAndTest", "All") -and -not [string]::IsNullOrWhiteSpace($SourceRoot)) {
    Invoke-SourceBuildAndTests $SourceRoot
}
elseif ($Mode -eq "BuildAndTest") {
    Add-CheckResult "BuildAndTest" "FAILED" "Pass -SourceRoot <path-to-repo>"
}

Invoke-OptionalInfraDiagnostics

Write-Host "`n=== USER VALIDATION KIT SUMMARY ==="
$script:SummaryRows | Format-Table -AutoSize
$failCount = ($script:SummaryRows | Where-Object { $_.Status -eq "FAILED" }).Count
if ($failCount -gt 0) { exit 1 }
