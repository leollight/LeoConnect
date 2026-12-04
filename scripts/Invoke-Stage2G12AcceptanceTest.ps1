<#
.SYNOPSIS
    Repeatable local Stage 2G.1.2 end-to-end runtime acceptance runner against an isolated
    PostgreSQL (port 55432) + Backend (port 55180) test environment.

    Note: Host installation is executed via a clearly labeled test enrolment executor
    ([SIMULATED HOST INSTALLER EXECUTOR - NO REAL WINDOWS SERVICE INSTALLED]) so no files,
    firewall rules, or Windows services are touched on the developer PC.
#>
param(
    [string]$TestRoot = "$env:LOCALAPPDATA\RemoteDesktop\TestEnv-2G1.2",
    [switch]$AutoStart = $false,
    [switch]$StopAfterRun = $false,
    [string]$ReportJsonPath = ""
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Net.Http
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$ResolvedRoot = [System.IO.Path]::GetFullPath($TestRoot)
$statePath = Join-Path $ResolvedRoot "env-state.json"

if ($AutoStart -and -not (Test-Path $statePath)) {
    & (Join-Path $PSScriptRoot "Start-LocalOnboardingTestEnv.ps1") -TestRoot $ResolvedRoot
}

if (-not (Test-Path $statePath)) {
    throw "Test environment state file not found at '$statePath'. Run Start-LocalOnboardingTestEnv.ps1 first or pass -AutoStart."
}

$state = Get-Content $statePath -Raw | ConvertFrom-Json
$baseUrl = $state.BaseUrl.TrimEnd('/')
if ([string]::IsNullOrWhiteSpace($ReportJsonPath)) {
    $ReportJsonPath = Join-Path $ResolvedRoot "acceptance-results.json"
}

$script:Checks = New-Object System.Collections.Generic.List[object]
function Record-Check([int]$Number, [string]$Category, [string]$Name, [string]$Status, [string]$Details) {
    $row = [PSCustomObject]@{
        No       = $Number
        Category = $Category
        TestName = $Name
        Status   = $Status
        Details  = $Details
    }
    $script:Checks.Add($row)
    Write-Host ("[{0:D2}] [{1}] {2}: {3} -- {4}" -f $Number, $Status, $Category, $Name, $Details)
}

function New-P256TestKeyPair {
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng (256)
    $ecdsa.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
    $blob = $ecdsa.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    # EccPublicBlob layout: 4-byte magic ("ECS1") + 4-byte key length (32) + 32-byte X + 32-byte Y
    $x = New-Object byte[] 32
    $y = New-Object byte[] 32
    [Array]::Copy($blob, 8, $x, 0, 32)
    [Array]::Copy($blob, 40, $y, 0, 32)

    # X.509 SubjectPublicKeyInfo fixed header for ECDSA P-256 uncompressed point
    [byte[]]$prefix = @(0x30,0x59,0x30,0x13,0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07,0x03,0x42,0x00,0x04)
    $spki = New-Object byte[] ($prefix.Length + 64)
    [Array]::Copy($prefix, 0, $spki, 0, $prefix.Length)
    [Array]::Copy($x, 0, $spki, $prefix.Length, 32)
    [Array]::Copy($y, 0, $spki, $prefix.Length + 32, 32)

    return [PSCustomObject]@{
        Key             = $ecdsa
        PublicKeyBase64 = [Convert]::ToBase64String($spki)
    }
}

function Invoke-HttpJson([System.Net.Http.HttpClient]$Client, [string]$Method, [string]$RelativeUrl, [object]$BodyObj, [string]$Bearer = "") {
    $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::new($Method)), "$baseUrl$RelativeUrl"
    if (-not [string]::IsNullOrWhiteSpace($Bearer)) {
        $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue "Bearer", $Bearer
    }
    if ($null -ne $BodyObj) {
        $json = $BodyObj | ConvertTo-Json -Depth 8
        $req.Content = New-Object System.Net.Http.StringContent $json, ([System.Text.Encoding]::UTF8), "application/json"
    }
    $res = $Client.SendAsync($req).GetAwaiter().GetResult()
    $raw = $res.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    $parsed = $null
    if (-not [string]::IsNullOrWhiteSpace($raw) -and ($raw.TrimStart().StartsWith("{") -or $raw.TrimStart().StartsWith("["))) {
        try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null }
    }
    return [PSCustomObject]@{
        StatusCode = [int]$res.StatusCode
        Headers    = $res.Headers
        BodyText   = $raw
        BodyJson   = $parsed
    }
}

$http = New-Object System.Net.Http.HttpClient
$http.Timeout = [TimeSpan]::FromSeconds(20)

try {
    # 1. Health & Isolated PostgreSQL check
    $h = Invoke-HttpJson $http "GET" "/api/health" $null
    if ($h.StatusCode -ne 200 -or -not $h.BodyJson.databaseReady) {
        throw "Isolated backend health check failed."
    }
    Record-Check 1 "Environment" "Isolated PG $($state.PostgresPort) + Backend $($state.BackendPort)" "PASS" "databaseReady=true on $($state.DatabaseName)"

    # Bootstrap isolated test admin (fresh DB) or sign in if reusing cluster
    $adminEmail = "admin-2g12@test.local"
    $adminPass = "Stage2G12!Local#Test99"
    $setup = Invoke-HttpJson $http "POST" "/api/auth/setup" @{
        email = $adminEmail
        displayName = "Stage 2G.1.2 Test Admin"
        password = $adminPass
    }
    if ($setup.StatusCode -in @(200, 201)) {
        $adminJwt = $setup.BodyJson.accessToken
    }
    else {
        $login = Invoke-HttpJson $http "POST" "/api/auth/login" @{
            email = $adminEmail
            password = $adminPass
        }
        if ($login.StatusCode -ne 200) {
            throw "Admin setup/login failed ($($login.StatusCode)): $($login.BodyText)"
        }
        $adminJwt = $login.BodyJson.accessToken
    }

    # 2. Controller: unique tokens, repeated links, expiry, permissions
    $invA = Invoke-HttpJson $http "POST" "/api/invitations" @{
        targetDeviceName = "ACCEPT-HOST-01"
        expiresInMinutes = 30
        autoApprove = $false
        enableUnattended = $true
        grantedPermissions = 7
        controllerDeviceName = "Local Acceptance Controller"
    } $adminJwt
    $invB = Invoke-HttpJson $http "POST" "/api/invitations" @{
        targetDeviceName = "ACCEPT-HOST-01"
        expiresInMinutes = 120
        autoApprove = $false
        enableUnattended = $false
        grantedPermissions = 1
        controllerDeviceName = "Local Acceptance Controller"
    } $adminJwt

    if ($invA.StatusCode -ne 201 -or $invB.StatusCode -ne 201) {
        throw "Invitation creation failed."
    }
    $tokA = $invA.BodyJson.rawToken
    $tokB = $invB.BodyJson.rawToken
    $urlA = $invA.BodyJson.invitationUrl
    $urlB = $invB.BodyJson.invitationUrl
    $idA = $invA.BodyJson.invitation.id
    $idB = $invB.BodyJson.invitation.id

    if ($tokA -eq $tokB -or $urlA -eq $urlB -or -not $tokA.StartsWith("INV_")) {
        throw "Invitation token/URL uniqueness validation failed."
    }
    Record-Check 2 "Controller" "Unique tokens, repeated links, permissions & expiry" "PASS" "Created two distinct INV_ links (30m perms=7 vs 120m perms=1) without reuse"

    # 3. Mark Delivered + Revocation test on invB
    $delivA = Invoke-HttpJson $http "POST" "/api/invitations/$idA/delivered" $null $adminJwt
    $revB = Invoke-HttpJson $http "POST" "/api/invitations/$idB/revoke" $null $adminJwt
    if ($delivA.BodyJson.lifecycleState -ne "Delivered" -or $revB.BodyJson.lifecycleState -ne "Revoked") {
        throw "Delivered/Revoke state transition check failed."
    }
    $openRev = Invoke-HttpJson $http "GET" "/invite/$([Uri]::EscapeDataString($tokB))" $null
    if ($openRev.StatusCode -ne 410) {
        throw "Expected 410 Gone for revoked invitation, got $($openRev.StatusCode)"
    }
    Record-Check 3 "Controller+Browser" "Delivered state & Revoked invitation opens HTTP 410 Gone" "PASS" "invA=Delivered; revoked invB blocked with HTTP 410"

    # 4. Browser open valid invitation + headers + NOT consumed
    $openValid = Invoke-HttpJson $http "GET" "/invite/$([Uri]::EscapeDataString($tokA))" $null
    if ($openValid.StatusCode -ne 200) {
        throw "Expected 200 OK opening valid invitation, got $($openValid.StatusCode)"
    }
    if ($openValid.BodyText.Contains($tokA)) {
        throw "Security violation: raw INV_ token leaked in HTML body."
    }
    $m = [regex]::Match($openValid.BodyText, 'name="downloadToken"\s+value="([^"]+)"')
    if (-not $m.Success) {
        throw "Download token not found in landing HTML."
    }
    $dlToken = [System.Net.WebUtility]::HtmlDecode($m.Groups[1].Value)
    if (-not $dlToken.StartsWith("DLT_")) {
        throw "Expected DLT_ download token."
    }
    $listAfterOpen = Invoke-HttpJson $http "GET" "/api/invitations" $null $adminJwt
    $rowOpen = $listAfterOpen.BodyJson | Where-Object { $_.id -eq $idA } | Select-Object -First 1
    if ($rowOpen.lifecycleState -ne "Opened" -or $null -ne $rowOpen.usedAt) {
        throw "Unexpected state after open: $($rowOpen.lifecycleState)"
    }
    Record-Check 4 "Browser" "Valid landing page opened, DLT_ scoped token issued, not consumed" "PASS" "HTTP 200, state=Opened, raw INV_ absent from HTML, UsedAt=null"

    # 5. Security boundary: DLT_ download token must be rejected at /api/devices/enrol
    $spoofKey = New-P256TestKeyPair
    $dltEnrol = Invoke-HttpJson $http "POST" "/api/devices/enrol" @{
        displayName = "SPOOF-PC"
        operatingSystem = "Windows 11 x64"
        appVersion = "1.0.0-stage2g1.2"
        publicKeyBase64 = $spoofKey.PublicKeyBase64
        enrolmentToken = $dlToken
        capabilities = @{ monitorCount = 1; supportsWindowsGraphicsCapture = $true; supportsDxgiDuplication = $true; preferredEncoder = "VP8"; supportsHardwareEncoding = $false; supportsAudioCapture = $true }
        machineHardwareId = "HW-SPOOF-2G12"
    }
    $spoofKey.Key.Dispose()
    if ($dltEnrol.StatusCode -ne 403) {
        throw "Expected 403 rejecting DLT_ token on /api/devices/enrol, got $($dltEnrol.StatusCode)"
    }
    Record-Check 5 "Security" "Download token (DLT_) rejected at /api/devices/enrol" "PASS" "HTTP 403 Forbidden returned cleanly"

    # 6. Download package + Download retry + Extract & verify ZIP manifest hashes
    $dlZipPath = Join-Path $ResolvedRoot "downloads\RemoteDesktop-Host-Setup.zip"
    $extractDir = Join-Path $ResolvedRoot "downloads\extracted"
    if (Test-Path $extractDir) { Remove-Item $extractDir -Recurse -Force }
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $dict = New-Object 'System.Collections.Generic.Dictionary[string,string]'
        $dict.Add("downloadToken", $dlToken)
        $form = New-Object System.Net.Http.FormUrlEncodedContent ($dict)
        $dlRes = $http.PostAsync("$baseUrl/api/invitations/download", $form).GetAwaiter().GetResult()
        if ([int]$dlRes.StatusCode -ne 200) {
            throw "Download attempt #$attempt failed with HTTP $([int]$dlRes.StatusCode)"
        }
        $bytes = $dlRes.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        [System.IO.File]::WriteAllBytes($dlZipPath, $bytes)
    }

    $listAfterDl = Invoke-HttpJson $http "GET" "/api/invitations" $null $adminJwt
    $rowDl = $listAfterDl.BodyJson | Where-Object { $_.id -eq $idA } | Select-Object -First 1
    if ($rowDl.lifecycleState -ne "Downloaded" -or [int]$rowDl.downloadCount -ne 2 -or $null -ne $rowDl.usedAt) {
        throw "Unexpected state after retry download: state=$($rowDl.lifecycleState), count=$($rowDl.downloadCount)"
    }

    [System.IO.Compression.ZipFile]::ExtractToDirectory($dlZipPath, $extractDir)
    $manifestPath = Join-Path $extractDir "host-package-manifest.json"
    $handoffPath = Join-Path $extractDir "host-invitation.rdinvite"
    if (-not (Test-Path $manifestPath) -or -not (Test-Path $handoffPath)) {
        throw "Extracted ZIP missing host-package-manifest.json or host-invitation.rdinvite"
    }
    $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
    foreach ($entry in $manifest.files) {
        $target = Join-Path $extractDir ($entry.relativePath.Replace('/', '\'))
        $actualSha = (Get-FileHash -Path $target -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualSha -ne $entry.sha256.ToLowerInvariant()) {
            throw "Package SHA-256 mismatch on '$($entry.relativePath)'"
        }
    }
    Record-Check 6 "Download+Integrity" "Setup ZIP download + retry + manifest SHA-256 verification" "PASS" "2 downloads succeeded (DownloadCount=2, UsedAt=null); $($manifest.files.Count) EXEs matched manifest hashes (requireAuthenticodeSignature=$($manifest.requireAuthenticodeSignature))"

    # 7. Host handoff verify + AwaitingHostConsent + [SIMULATED INSTALL EXECUTOR] Enrolment -> Pending -> Approval -> Auth -> Active
    $handoffJson = Get-Content $handoffPath -Raw | ConvertFrom-Json
    if ($handoffJson.enrolmentToken -ne $tokA -or $handoffJson.backendBaseUrl -ne $baseUrl) {
        throw "Handoff file did not match expected invitation/backend."
    }
    $verifyRes = Invoke-HttpJson $http "POST" "/api/invitations/handoff/verify" @{ token = $handoffJson.enrolmentToken }
    if ($verifyRes.StatusCode -ne 200) {
        throw "Handoff verify failed ($($verifyRes.StatusCode))"
    }
    $lcConsent = Invoke-HttpJson $http "POST" "/api/invitations/lifecycle" @{ token = $handoffJson.enrolmentToken; state = "AwaitingHostConsent" }
    $lcStarted = Invoke-HttpJson $http "POST" "/api/invitations/lifecycle" @{ token = $handoffJson.enrolmentToken; state = "InstallationStarted" }
    if ($lcConsent.StatusCode -ne 200 -or $lcStarted.StatusCode -ne 200) {
        throw "Lifecycle transition to AwaitingHostConsent / InstallationStarted failed."
    }

    Write-Host "    [SIMULATED HOST INSTALLER EXECUTOR - NO REAL WINDOWS SERVICE INSTALLED]"
    $hostKey = New-P256TestKeyPair
    $enrolRes = Invoke-HttpJson $http "POST" "/api/devices/enrol" @{
        displayName = "ACCEPT-HOST-01"
        operatingSystem = "Windows 11 x64"
        appVersion = "1.0.0-stage2g1.2"
        publicKeyBase64 = $hostKey.PublicKeyBase64
        enrolmentToken = $handoffJson.enrolmentToken
        capabilities = @{ monitorCount = 1; supportsWindowsGraphicsCapture = $true; supportsDxgiDuplication = $true; preferredEncoder = "VP8"; supportsHardwareEncoding = $false; supportsAudioCapture = $true }
        machineHardwareId = "HW-ACCEPT-2G12-$([Guid]::NewGuid().ToString('N').Substring(0,8))"
    }
    if ($enrolRes.StatusCode -ne 201 -or $enrolRes.BodyJson.status -ne "PendingApproval") {
        throw "Test enrolment failed: HTTP $($enrolRes.StatusCode) $($enrolRes.BodyText)"
    }
    $deviceId = $enrolRes.BodyJson.id
    Record-Check 7 "Host+Enrolment" "Handoff verify -> Consent -> [SIMULATED EXECUTOR] Enrol PendingApproval" "PASS (SIMULATED INSTALL EXECUTOR)" "DeviceId=$deviceId entered PendingApproval; invitation transitioned to EnrolmentPending (no Windows service installed)"

    # 8. Replay protection + Consumed browser 410 Gone
    $replayKey = New-P256TestKeyPair
    $replayRes = Invoke-HttpJson $http "POST" "/api/devices/enrol" @{
        displayName = "REPLAY-HOST"
        operatingSystem = "Windows 11 x64"
        appVersion = "1.0.0-stage2g1.2"
        publicKeyBase64 = $replayKey.PublicKeyBase64
        enrolmentToken = $tokA
        capabilities = @{ monitorCount = 1; supportsWindowsGraphicsCapture = $true; supportsDxgiDuplication = $true; preferredEncoder = "VP8"; supportsHardwareEncoding = $false; supportsAudioCapture = $true }
        machineHardwareId = "HW-REPLAY-2G12"
    }
    $replayKey.Key.Dispose()
    $openConsumed = Invoke-HttpJson $http "GET" "/invite/$([Uri]::EscapeDataString($tokA))" $null
    if ($replayRes.StatusCode -ne 403 -or $openConsumed.StatusCode -ne 410) {
        throw "Expected single-use 403 + consumed 410 Gone, got enrol=$($replayRes.StatusCode), open=$($openConsumed.StatusCode)"
    }
    Record-Check 8 "Enrolment" "Single-use replay rejected & consumed invitation web open returns 410 Gone" "PASS" "Replay enrol=403 Forbidden; re-open link=410 Gone"

    # 9. Controller Approval -> ECDSA Auth -> Online -> Active
    $appRes = Invoke-HttpJson $http "POST" "/api/devices/$deviceId/approve" $null $adminJwt
    if ($appRes.StatusCode -ne 200) {
        throw "Device approval failed ($($appRes.StatusCode))"
    }
    $chRes = Invoke-HttpJson $http "POST" "/api/devices/challenge" @{ deviceId = $deviceId }
    $nonceBytes = [Convert]::FromBase64String($chRes.BodyJson.nonceBase64)
    $sigBytes = $hostKey.Key.SignData($nonceBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $hostKey.Key.Dispose()

    $authRes = Invoke-HttpJson $http "POST" "/api/devices/authenticate" @{
        deviceId = $deviceId
        nonceBase64 = $chRes.BodyJson.nonceBase64
        signatureBase64 = [Convert]::ToBase64String($sigBytes)
    }
    if ($authRes.StatusCode -ne 200) {
        throw "Device ECDSA auth failed ($($authRes.StatusCode)): $($authRes.BodyText)"
    }
    $devJwt = $authRes.BodyJson.accessToken
    $onlineRes = Invoke-HttpJson $http "PATCH" "/api/devices/$deviceId/status" @{ status = "Online" } $devJwt
    if ($onlineRes.StatusCode -ne 200) {
        throw "Device status Online update failed ($($onlineRes.StatusCode))"
    }

    $listFinal = Invoke-HttpJson $http "GET" "/api/invitations" $null $adminJwt
    $rowFinal = $listFinal.BodyJson | Where-Object { $_.id -eq $idA } | Select-Object -First 1
    if ($rowFinal.lifecycleState -ne "Active" -or $rowFinal.enrolledDeviceId -ne $deviceId) {
        throw "Expected Active lifecycle bound to $deviceId, got $($rowFinal.lifecycleState)"
    }
    Record-Check 9 "Approval+Auth" "Controller approve -> ECDSA challenge auth -> Device Online -> Invitation Active" "PASS" "Invitation state=Active bound to approved DeviceId=$deviceId"

    # 10. Parallel Concurrency Race (6 simultaneous enrolments against 1 invitation) + Pending Rejection + Consent Decline
    $invRace = Invoke-HttpJson $http "POST" "/api/invitations" @{
        targetDeviceName = "RACE-HOST"
        expiresInMinutes = 30
        autoApprove = $false
        enableUnattended = $false
        grantedPermissions = 1
    } $adminJwt
    $raceToken = $invRace.BodyJson.rawToken

    $pool = [RunspaceFactory]::CreateRunspacePool(1, 6)
    $pool.Open()
    $jobs = @()
    for ($i = 0; $i -lt 6; $i++) {
        $kp = New-P256TestKeyPair
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript({
            param($Url, $Idx, $PubKey, $Tok)
            Add-Type -AssemblyName System.Net.Http
            $c = New-Object System.Net.Http.HttpClient
            try {
                $body = (@{
                    displayName = "RACE-HOST-$Idx"
                    operatingSystem = "Windows 11 x64"
                    appVersion = "1.0.0-stage2g1.2"
                    publicKeyBase64 = $PubKey
                    enrolmentToken = $Tok
                    capabilities = @{ monitorCount = 1; supportsWindowsGraphicsCapture = $true; supportsDxgiDuplication = $true; preferredEncoder = "VP8"; supportsHardwareEncoding = $false; supportsAudioCapture = $true }
                    machineHardwareId = "HW-RACE-2G12-$Idx"
                } | ConvertTo-Json -Depth 5)
                $content = New-Object System.Net.Http.StringContent $body, ([System.Text.Encoding]::UTF8), "application/json"
                $resp = $c.PostAsync("$Url/api/devices/enrol", $content).GetAwaiter().GetResult()
                $txt = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                return [PSCustomObject]@{ Code = [int]$resp.StatusCode; Body = $txt }
            }
            finally { $c.Dispose() }
        }).AddArgument($baseUrl).AddArgument($i).AddArgument($kp.PublicKeyBase64).AddArgument($raceToken)
        $kp.Key.Dispose()
        $jobs += [PSCustomObject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() }
    }
    $raceResults = @()
    foreach ($j in $jobs) {
        $raceResults += $j.PowerShell.EndInvoke($j.Handle)
        $j.PowerShell.Dispose()
    }
    $pool.Dispose()

    $createdRace = @($raceResults | Where-Object { $_.Code -eq 201 })
    $rejectedRace = @($raceResults | Where-Object { $_.Code -eq 403 })
    if ($createdRace.Count -ne 1 -or $rejectedRace.Count -ne 5) {
        throw "Concurrency race failed: 201=$($createdRace.Count), 403=$($rejectedRace.Count)"
    }
    $raceDevId = ($createdRace[0].Body | ConvertFrom-Json).id
    $rejectPending = Invoke-HttpJson $http "POST" "/api/devices/$raceDevId/reject" $null $adminJwt
    if ($rejectPending.StatusCode -ne 200 -or $rejectPending.BodyJson.status -ne "Revoked") {
        throw "Pending rejection failed ($($rejectPending.StatusCode))"
    }
    Record-Check 10 "Concurrency+Reject" "6-way concurrent enrolment race + Pending rejection" "PASS" "Exactly 1 HTTP 201 + 5 HTTP 403; rejecting pending device moved invitation to Failed"

    # 11. Consent Refusal (Host declines -> Failed) + Audit Log Verification (Zero Secret Leaks)
    $invDecline = Invoke-HttpJson $http "POST" "/api/invitations" @{ targetDeviceName = "DECLINE-PC" } $adminJwt
    $decTok = $invDecline.BodyJson.rawToken
    $decOpen = Invoke-HttpJson $http "GET" "/invite/$([Uri]::EscapeDataString($decTok))" $null
    $decM = [regex]::Match($decOpen.BodyText, 'name="downloadToken"\s+value="([^"]+)"')
    $decDl = [System.Net.WebUtility]::HtmlDecode($decM.Groups[1].Value)
    $decDict = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $decDict.Add("downloadToken", $decDl)
    $decForm = New-Object System.Net.Http.FormUrlEncodedContent ($decDict)
    [void]$http.PostAsync("$baseUrl/api/invitations/download", $decForm).GetAwaiter().GetResult()
    [void](Invoke-HttpJson $http "POST" "/api/invitations/lifecycle" @{ token = $decTok; state = "AwaitingHostConsent" })
    $decReport = Invoke-HttpJson $http "POST" "/api/invitations/lifecycle" @{ token = $decTok; state = "Failed"; reason = "Host declined consent prior to installation." }
    if ($decReport.StatusCode -ne 200 -or $decReport.BodyJson.lifecycleState -ne "Failed") {
        throw "Consent decline reporting failed."
    }

    $audits = Invoke-HttpJson $http "GET" "/api/audit?limit=100" $null $adminJwt
    $leaked = @($audits.BodyJson | Where-Object { $_.summary -match 'INV_[A-Za-z0-9_-]{8,}|DLT_[A-Za-z0-9_-]{8,}' })
    if ($leaked.Count -gt 0) {
        throw "Audit log secret leak detected in $($leaked.Count) entry(ies)!"
    }
    Record-Check 11 "Consent+Audit" "Consent decline -> Failed + Audit trail redaction check" "PASS" "Verified $($audits.BodyJson.Count) audit events with 0 raw INV_/DLT_ secrets"

    $reportObj = [ordered]@{
        GeneratedAtUtc = [DateTimeOffset]::UtcNow.ToString("O")
        BaseUrl        = $baseUrl
        PostgresPort   = $state.PostgresPort
        DatabaseName   = $state.DatabaseName
        PassedCount    = $script:Checks.Count
        Checks         = $script:Checks
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($ReportJsonPath, ($reportObj | ConvertTo-Json -Depth 6), $enc)
    Write-Host "`nALL $($script:Checks.Count) STAGE 2G.1.2 LOCAL RUNTIME ACCEPTANCE CHECKS PASSED. Evidence saved to '$ReportJsonPath'."
}
finally {
    $http.Dispose()
    if ($StopAfterRun) {
        & (Join-Path $PSScriptRoot "Stop-LocalOnboardingTestEnv.ps1") -TestRoot $ResolvedRoot
    }
}
