<#
.SYNOPSIS
    Strictly read-only, fail-closed preflight check before real RemoteDesktop Host installation.
    Detects Windows compatibility, elevation status, existing installations/services/tasks/registry,
    ports, Host package manifest containment + SHA-256 + Authenticode signatures, and invitation
    handoff validation (WITHOUT consuming invitations, elevating, creating/deleting services, or
    modifying Windows state).
#>
[CmdletBinding()]
param(
    [string]$PackageDir = "",
    [string]$HandoffPath = "",
    [string]$InstallDir = "$env:ProgramFiles\RemoteDesktop\Host",
    [switch]$PackageOnly = $false,
    [switch]$VerifyOnline = $false,
    [int[]]$CheckPorts = @(5432, 55432, 55180),
    [string]$OutputReportPath = ""
)

$ErrorActionPreference = "Stop"

$Script:DefaultServiceName = "RemoteDesktopHostService"
$Script:DefaultTaskName = "RemoteDesktopInteractiveAgent"
$Script:DefaultUninstallSubKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RemoteDesktopHost"
$Script:RequiredHostExecutables = @(
    "LeoConnect.Host.Installer.exe",
    "Payload/LeoConnect.Host.Service.exe",
    "Payload/LeoConnect.Host.Agent.exe"
)

function Remove-SecretStrings {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) { return $Text }
    $s = $Text
    $s = $s -replace 'INV_[A-Za-z0-9_-]{6,}', '[REDACTED_INV_TOKEN]'
    $s = $s -replace 'DLT_[A-Za-z0-9_.-]{6,}', '[REDACTED_DLT_TOKEN]'
    $s = $s -replace 'ACT_[A-Za-z0-9_-]{6,}', '[REDACTED_ACT_KEY]'
    $s = $s -replace 'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', '[REDACTED_JWT]'
    $s = $s -replace '(?i)(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}', '$1 [REDACTED]'
    $s = $s -replace '(?i)"(enrolmentToken|rawToken|activationKey|accessToken|refreshToken|downloadToken|password|servicePassword|secret|clientSecret|apiKey|token)"\s*:\s*"[^"]*"', '"$1":"[REDACTED]"'
    $s = $s -replace '(?i)\b(enrolmentToken|rawToken|activationKey|accessToken|refreshToken|downloadToken|servicePassword|clientSecret|apiKey|Password|Pwd|Secret|Token)\s*[:=]\s*[^;\s,"\}]+', '$1=[REDACTED]'
    return $s
}

function Get-WindowsRawOsIndicators {
    $regProductName = $null
    $regDisplayVersion = $null
    $regReleaseId = $null
    $regCurrentBuild = $null
    $regUbr = $null
    $regEditionId = $null
    $regInstallationType = $null
    $regMajor = $null
    $regMinor = $null
    $regError = $null

    try {
        $ntVer = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
        if ($null -ne $ntVer) {
            if ($null -ne $ntVer.ProductName) { $regProductName = [string]$ntVer.ProductName }
            if ($null -ne $ntVer.DisplayVersion) { $regDisplayVersion = [string]$ntVer.DisplayVersion }
            if ($null -ne $ntVer.ReleaseId) { $regReleaseId = [string]$ntVer.ReleaseId }
            if ($null -ne $ntVer.CurrentBuild) { $regCurrentBuild = [string]$ntVer.CurrentBuild }
            elseif ($null -ne $ntVer.CurrentBuildNumber) { $regCurrentBuild = [string]$ntVer.CurrentBuildNumber }
            if ($null -ne $ntVer.UBR) { $regUbr = [string]$ntVer.UBR }
            if ($null -ne $ntVer.EditionID) { $regEditionId = [string]$ntVer.EditionID }
            if ($null -ne $ntVer.InstallationType) { $regInstallationType = [string]$ntVer.InstallationType }
            if ($null -ne $ntVer.CurrentMajorVersionNumber) { $regMajor = [int]$ntVer.CurrentMajorVersionNumber }
            if ($null -ne $ntVer.CurrentMinorVersionNumber) { $regMinor = [int]$ntVer.CurrentMinorVersionNumber }
        }
    }
    catch {
        $regError = Remove-SecretStrings $_.Exception.Message
    }

    $cimAvailable = $false
    $cimError = $null
    $cimCaption = $null
    $cimVersion = $null
    $cimBuild = $null
    $cimProductType = $null
    $cimArch = $null
    $cimSku = $null
    try {
        $cimOs = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($null -ne $cimOs) {
            $cimAvailable = $true
            $cimCaption = [string]$cimOs.Caption
            $cimVersion = [string]$cimOs.Version
            $cimBuild = [string]$cimOs.BuildNumber
            $cimProductType = [int]$cimOs.ProductType
            $cimArch = [string]$cimOs.OSArchitecture
            $cimSku = [int]$cimOs.OperatingSystemSKU
        }
    }
    catch {
        $cimError = Remove-SecretStrings $_.Exception.Message
    }

    $k32Product = $null
    $k32File = $null
    try {
        $k32Path = Join-Path $env:SystemRoot "System32\kernel32.dll"
        if (Test-Path -LiteralPath $k32Path) {
            $k32 = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($k32Path)
            $k32Product = $k32.ProductVersion
            $k32File = $k32.FileVersion
        }
    }
    catch {
        $k32Product = $null
    }

    return [ordered]@{
        regProductName        = $regProductName
        regDisplayVersion     = $regDisplayVersion
        regReleaseId          = $regReleaseId
        regCurrentBuild       = $regCurrentBuild
        regUbr                = $regUbr
        regEditionId          = $regEditionId
        regInstallationType   = $regInstallationType
        regMajorVersion       = $regMajor
        regMinorVersion       = $regMinor
        regError              = $regError
        cimAvailable          = $cimAvailable
        cimError              = $cimError
        cimCaption            = $cimCaption
        cimVersion            = $cimVersion
        cimBuildNumber        = $cimBuild
        cimProductType        = $cimProductType
        cimArchitecture       = $cimArch
        cimOperatingSystemSku = $cimSku
        osVersionString       = [Environment]::OSVersion.VersionString
        osVersionMajor        = [Environment]::OSVersion.Version.Major
        osVersionMinor        = [Environment]::OSVersion.Version.Minor
        osVersionBuild        = [Environment]::OSVersion.Version.Build
        kernel32ProductVersion = $k32Product
        kernel32FileVersion   = $k32File
        is64BitOs             = [Environment]::Is64BitOperatingSystem
        is64BitProcess        = [Environment]::Is64BitProcess
    }
}

function Get-NormalizedEditionLabel {
    param(
        [string]$EditionId,
        [string]$CimCaption,
        [string]$RegProductName
    )

    $ed = if ([string]::IsNullOrWhiteSpace($EditionId)) { "" } else { $EditionId.Trim() }
    switch -Regex ($ed) {
        '^Professional$' { return "Pro" }
        '^ProfessionalWorkstation$' { return "Pro for Workstations" }
        '^ProfessionalEducation$' { return "Pro Education" }
        '^Enterprise$' { return "Enterprise" }
        '^EnterpriseS$' { return "Enterprise LTSC" }
        '^EnterpriseSN$' { return "Enterprise N LTSC" }
        '^IoTEnterpriseS$' { return "IoT Enterprise LTSC" }
        '^Education$' { return "Education" }
        '^Core$' { return "Home" }
        '^CoreSingleLanguage$' { return "Home Single Language" }
        '^ServerStandard$' { return "Standard" }
        '^ServerDatacenter$' { return "Datacenter" }
    }

    if (-not [string]::IsNullOrWhiteSpace($CimCaption)) {
        if ($CimCaption -match '(?i)\b(Pro|Enterprise|Home|Education|Standard|Datacenter)\b') {
            return $Matches[1]
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($RegProductName)) {
        if ($RegProductName -match '(?i)\b(Pro|Enterprise|Home|Education|Standard|Datacenter)\b') {
            return $Matches[1]
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($ed)) { return $ed }
    return ""
}

function Resolve-WindowsOsIdentity {
    param($RawIndicators)

    if ($null -eq $RawIndicators) {
        return [ordered]@{
            identityStatus                  = "Unknown"
            normalizedOsName                = "Unknown"
            productKind                     = "Unknown"
            editionId                       = ""
            displayVersion                  = ""
            buildNumber                     = 0
            ubr                             = $null
            is64BitOs                       = $false
            is64BitProcess                  = $false
            supportTier                     = "Unsupported"
            compatible                      = $false
            registryProductNameShimDetected = $false
            conflictReasons                 = @("Raw OS indicators were missing.")
            notes                           = @()
            rawIndicators                   = $null
        }
    }

    $conflicts = New-Object System.Collections.Generic.List[string]
    $notes = New-Object System.Collections.Generic.List[string]

    $regBuild = 0
    $hasRegBuild = ($null -ne $RawIndicators.regCurrentBuild -and [int]::TryParse([string]$RawIndicators.regCurrentBuild, [ref]$regBuild) -and $regBuild -gt 0)
    $cimBuild = 0
    $hasCimBuild = ($null -ne $RawIndicators.cimBuildNumber -and [int]::TryParse([string]$RawIndicators.cimBuildNumber, [ref]$cimBuild) -and $cimBuild -gt 0)
    $envBuild = 0
    $hasEnvBuild = ($null -ne $RawIndicators.osVersionBuild -and [int]::TryParse([string]$RawIndicators.osVersionBuild, [ref]$envBuild) -and $envBuild -gt 0)

    if ($hasRegBuild -and $hasCimBuild -and $regBuild -ne $cimBuild) {
        $conflicts.Add("Registry CurrentBuild ($regBuild) disagrees with CIM Win32_OperatingSystem.BuildNumber ($cimBuild).")
    }
    if ($hasRegBuild -and $hasEnvBuild -and $regBuild -ne $envBuild) {
        $conflicts.Add("Registry CurrentBuild ($regBuild) disagrees with Runtime OSVersion.Build ($envBuild).")
    }

    $effectiveBuild = if ($hasCimBuild) { $cimBuild } elseif ($hasRegBuild) { $regBuild } elseif ($hasEnvBuild) { $envBuild } else { 0 }

    $majorVer = 0
    $hasMajor = $false
    if ($null -ne $RawIndicators.regMajorVersion -and [int]::TryParse([string]$RawIndicators.regMajorVersion, [ref]$majorVer) -and $majorVer -gt 0) {
        $hasMajor = $true
    }
    elseif ($null -ne $RawIndicators.osVersionMajor -and [int]::TryParse([string]$RawIndicators.osVersionMajor, [ref]$majorVer) -and $majorVer -gt 0) {
        $hasMajor = $true
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$RawIndicators.cimVersion)) {
        $parts = ([string]$RawIndicators.cimVersion).Split('.')
        $cimMajor = 0
        if ($parts.Count -ge 1 -and [int]::TryParse($parts[0], [ref]$cimMajor) -and $hasMajor -and $cimMajor -ne $majorVer) {
            $conflicts.Add("CIM Version major ($cimMajor) disagrees with OS/Registry major ($majorVer).")
        }
        elseif (-not $hasMajor -and $cimMajor -gt 0) {
            $majorVer = $cimMajor
            $hasMajor = $true
        }
    }

    $instType = if ($null -ne $RawIndicators.regInstallationType) { ([string]$RawIndicators.regInstallationType).Trim() } else { "" }
    $cimCaption = if ($null -ne $RawIndicators.cimCaption) { ([string]$RawIndicators.cimCaption).Trim() } else { "" }
    $regProd = if ($null -ne $RawIndicators.regProductName) { ([string]$RawIndicators.regProductName).Trim() } else { "" }
    $editionId = if ($null -ne $RawIndicators.regEditionId) { ([string]$RawIndicators.regEditionId).Trim() } else { "" }
    $displayVer = if (-not [string]::IsNullOrWhiteSpace([string]$RawIndicators.regDisplayVersion)) {
        ([string]$RawIndicators.regDisplayVersion).Trim()
    }
    elseif (-not [string]::IsNullOrWhiteSpace([string]$RawIndicators.regReleaseId)) {
        ([string]$RawIndicators.regReleaseId).Trim()
    }
    else { "" }

    $cimPt = 0
    $hasCimPt = ($null -ne $RawIndicators.cimProductType -and [int]::TryParse([string]$RawIndicators.cimProductType, [ref]$cimPt) -and $cimPt -gt 0)

    $is64BitOs = [bool]$RawIndicators.is64BitOs
    $is64BitProc = [bool]$RawIndicators.is64BitProcess
    $cimArch = if ($null -ne $RawIndicators.cimArchitecture) { ([string]$RawIndicators.cimArchitecture).Trim() } else { "" }
    if (-not [string]::IsNullOrWhiteSpace($cimArch)) {
        if ($is64BitOs -and $cimArch -match '(?i)^(32-bit|x86)$') {
            $conflicts.Add("Process runtime reports 64-bit OS while CIM OSArchitecture reports '$cimArch'.")
        }
        elseif ((-not $is64BitOs) -and $cimArch -match '(?i)(64-bit|x64|AMD64|ARM64)') {
            $conflicts.Add("Process runtime reports non-64-bit OS while CIM OSArchitecture reports '$cimArch'.")
        }
        elseif ($cimArch -match '(?i)ARM64') {
            $conflicts.Add("ARM64 architecture ('$cimArch') is not supported by x64 Host packages.")
        }
    }

    # Check indicator sufficiency (never rely solely on major version 10 or Registry ProductName)
    $hasProductRoleEvidence = ($hasCimPt -or -not [string]::IsNullOrWhiteSpace($instType) -or -not [string]::IsNullOrWhiteSpace($cimCaption))
    if ($effectiveBuild -le 0 -or (-not $hasProductRoleEvidence)) {
        return [ordered]@{
            identityStatus                  = "Unknown"
            normalizedOsName                = "Unknown"
            productKind                     = "Unknown"
            editionId                       = $editionId
            displayVersion                  = $displayVer
            buildNumber                     = $effectiveBuild
            ubr                             = $RawIndicators.regUbr
            is64BitOs                       = $is64BitOs
            is64BitProcess                  = $is64BitProc
            supportTier                     = "Unsupported"
            compatible                      = $false
            registryProductNameShimDetected = $false
            conflictReasons                 = @("Insufficient authoritative OS metadata to verify Windows edition/role.")
            notes                           = $notes.ToArray()
            rawIndicators                   = $RawIndicators
        }
    }

    # Cross-check Client vs Server role consistency
    $instSaysServerCore = ($instType -match '(?i)Server Core')
    $instSaysServer = ($instType -match '(?i)^Server(\s|$)' -or $instSaysServerCore)
    $instSaysClient = ($instType -match '(?i)^Client$')
    $capSaysServer = ($cimCaption -match '(?i)Windows\s+Server')
    $capSaysClient = ($cimCaption -match '(?i)Windows\s+(7|8|8\.1|10|11)\b' -and -not $capSaysServer)

    if ($hasCimPt -and $cimPt -eq 1) {
        if ($instSaysServer) {
            $conflicts.Add("CIM ProductType=1 (Workstation) conflicts with Registry InstallationType='$instType'.")
        }
        if ($capSaysServer) {
            $conflicts.Add("CIM ProductType=1 (Workstation) conflicts with CIM Caption='$cimCaption'.")
        }
    }
    elseif ($hasCimPt -and $cimPt -in @(2, 3)) {
        if ($instSaysClient) {
            $conflicts.Add("CIM ProductType=$cimPt (Server/DC) conflicts with Registry InstallationType='$instType'.")
        }
        if ($capSaysClient) {
            $conflicts.Add("CIM ProductType=$cimPt (Server/DC) conflicts with CIM Caption='$cimCaption'.")
        }
    }

    if ($capSaysClient -and $majorVer -eq 10) {
        if ($cimCaption -match '(?i)Windows\s+11\b' -and $effectiveBuild -lt 22000) {
            $conflicts.Add("CIM Caption ('$cimCaption') claims Windows 11 on pre-22000 build $effectiveBuild.")
        }
        if ($cimCaption -match '(?i)Windows\s+10\b' -and $effectiveBuild -ge 22000) {
            $conflicts.Add("CIM Caption ('$cimCaption') claims Windows 10 on build $effectiveBuild (>= 22000).")
        }
    }

    if ($conflicts.Count -gt 0) {
        return [ordered]@{
            identityStatus                  = "ConflictingIndicators"
            normalizedOsName                = "ConflictingIndicators"
            productKind                     = "ConflictingIndicators"
            editionId                       = $editionId
            displayVersion                  = $displayVer
            buildNumber                     = $effectiveBuild
            ubr                             = $RawIndicators.regUbr
            is64BitOs                       = $is64BitOs
            is64BitProcess                  = $is64BitProc
            supportTier                     = "Unsupported"
            compatible                      = $false
            registryProductNameShimDetected = $false
            conflictReasons                 = $conflicts.ToArray()
            notes                           = $notes.ToArray()
            rawIndicators                   = $RawIndicators
        }
    }

    # Determine productKind
    $productKind = "WorkstationClient"
    if ($instSaysServerCore -or $cimCaption -match '(?i)Server\s+Core' -or $regProd -match '(?i)Server\s+Core') {
        $productKind = "ServerCore"
    }
    elseif (($hasCimPt -and $cimPt -eq 2) -or ($hasCimPt -and $cimPt -eq 3) -or $instSaysServer -or $capSaysServer) {
        $productKind = if ($hasCimPt -and $cimPt -eq 2) { "DomainController" } else { "ServerDesktop" }
    }

    # Resolve normalized OS product name using multi-indicator rules
    $shimDetected = $false
    $editionLabel = Get-NormalizedEditionLabel -EditionId $editionId -CimCaption $cimCaption -RegProductName $regProd
    $normalizedOs = "Unknown"

    if ($majorVer -lt 10) {
        $normalizedOs = switch ("$majorVer.$($RawIndicators.osVersionMinor)") {
            "6.1" { if ($productKind -eq "WorkstationClient") { "Windows 7" } else { "Windows Server 2008 R2" } }
            "6.2" { if ($productKind -eq "WorkstationClient") { "Windows 8" } else { "Windows Server 2012" } }
            "6.3" { if ($productKind -eq "WorkstationClient") { "Windows 8.1" } else { "Windows Server 2012 R2" } }
            default { "Windows Legacy ($majorVer.$($RawIndicators.osVersionMinor))" }
        }
    }
    elseif ($productKind -in @("ServerDesktop", "ServerCore", "DomainController")) {
        $serverBase = if ($effectiveBuild -ge 26100) { "Windows Server 2025" }
            elseif ($effectiveBuild -ge 20348) { "Windows Server 2022" }
            elseif ($effectiveBuild -ge 17763) { "Windows Server 2019" }
            elseif ($effectiveBuild -ge 14393) { "Windows Server 2016" }
            else { "Windows Server" }
        $normalizedOs = if ($productKind -eq "ServerCore") {
            if ([string]::IsNullOrWhiteSpace($editionLabel)) { "$serverBase (Server Core)" } else { "$serverBase $editionLabel (Server Core)" }
        }
        else {
            if ([string]::IsNullOrWhiteSpace($editionLabel)) { $serverBase } else { "$serverBase $editionLabel" }
        }
    }
    else {
        # WorkstationClient on NT 10 kernel (Windows 10: < 22000; Windows 11: >= 22000)
        if ($effectiveBuild -ge 22000) {
            $normalizedOs = if ([string]::IsNullOrWhiteSpace($editionLabel)) { "Windows 11" } else { "Windows 11 $editionLabel" }
            if ($regProd -match '(?i)^Windows\s+10\b') {
                $shimDetected = $true
                $notes.Add("Registry CurrentVersion\ProductName carries Microsoft's legacy '$regProd' compatibility shim on build $effectiveBuild; resolved to '$normalizedOs' from build/InstallationType/CIM indicators.")
            }
        }
        else {
            $normalizedOs = if ([string]::IsNullOrWhiteSpace($editionLabel)) { "Windows 10" } else { "Windows 10 $editionLabel" }
        }
    }

    $isLtsc = ($editionId -match '^(?i)(EnterpriseS|EnterpriseSN|IoTEnterpriseS|IoTEnterpriseSK)$') -or ($regProd -match '(?i)LTSC|LTSB') -or ($cimCaption -match '(?i)LTSC|LTSB')
    $supportTier = "Unsupported"
    $compatible = $false

    if (-not $is64BitOs -or $cimArch -match '(?i)^(32-bit|x86)$') {
        $supportTier = "Unsupported"
        $compatible = $false
        $notes.Add("Host binaries require 64-bit (x64) Windows.")
    }
    elseif ($majorVer -lt 10 -or $effectiveBuild -lt 17763) {
        $supportTier = "Unsupported"
        $compatible = $false
        $notes.Add("Build $effectiveBuild is below minimum supported Windows build 17763.")
    }
    elseif ($productKind -eq "ServerCore") {
        $supportTier = "Unsupported"
        $compatible = $false
        $notes.Add("Windows Server Core lacks Desktop Experience / DWM / WPF dependencies required by RemoteDesktop.Host.Agent.")
    }
    elseif ($productKind -in @("ServerDesktop", "DomainController")) {
        $supportTier = "BestEffort"
        $compatible = $true
    }
    elseif ($effectiveBuild -ge 22000) {
        $supportTier = "OfficiallySupported"
        $compatible = $true
    }
    elseif ($isLtsc -and $effectiveBuild -ge 17763) {
        $supportTier = "OfficiallySupported"
        $compatible = $true
    }
    elseif ($effectiveBuild -ge 19041) {
        $supportTier = "BestEffort"
        $compatible = $true
    }
    else {
        $supportTier = "Unsupported"
        $compatible = $false
        $notes.Add("Non-LTSC Windows 10 builds 17763-19040 are end-of-life and unsupported.")
    }

    return [ordered]@{
        identityStatus                  = "Resolved"
        normalizedOsName                = $normalizedOs
        productKind                     = $productKind
        editionId                       = $editionId
        displayVersion                  = $displayVer
        buildNumber                     = $effectiveBuild
        ubr                             = $RawIndicators.regUbr
        is64BitOs                       = $is64BitOs
        is64BitProcess                  = $is64BitProc
        supportTier                     = $supportTier
        compatible                      = $compatible
        registryProductNameShimDetected = $shimDetected
        conflictReasons                 = @()
        notes                           = $notes.ToArray()
        rawIndicators                   = $RawIndicators
    }
}

function Get-WindowsFirewallProfileSummary {
    $profiles = New-Object System.Collections.Generic.List[object]
    try {
        $fw = Get-NetFirewallProfile -ErrorAction Stop
        foreach ($p in $fw) {
            $profiles.Add([ordered]@{
                name                  = [string]$p.Name
                enabled               = [bool]$p.Enabled
                defaultInboundAction  = [string]$p.DefaultInboundAction
                defaultOutboundAction = [string]$p.DefaultOutboundAction
            })
        }
        return [ordered]@{
            status   = "Inspected"
            profiles = $profiles.ToArray()
            note     = "Windows Defender Firewall can remain enabled with default inbound blocking; Host and Controller use outbound HTTPS/WSS/WebRTC/TURN connections only."
        }
    }
    catch {
        return [ordered]@{
            status   = "UnknownUnavailable"
            profiles = @()
            note     = Remove-SecretStrings $_.Exception.Message
        }
    }
}

function Convert-PermissionsMaskToLabels {
    param([int]$Mask)

    $labels = New-Object System.Collections.Generic.List[string]
    if (($Mask -band 1) -ne 0) { $labels.Add("ViewScreen") }
    if (($Mask -band 2) -ne 0) { $labels.Add("ControlMouse") }
    if (($Mask -band 4) -ne 0) { $labels.Add("ControlKeyboard") }
    if (($Mask -band 8) -ne 0) { $labels.Add("AudioAccess") }
    if (($Mask -band 16) -ne 0) { $labels.Add("ClipboardSync") }
    if (($Mask -band 32) -ne 0) { $labels.Add("FileTransfer") }
    return $labels.ToArray()
}

function Get-CanonicalDirectoryRoot {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    if ($Path -match '[\x00-\x1F]') { return $null }

    try {
        $full = [System.IO.Path]::GetFullPath($Path)
    }
    catch {
        return $null
    }

    $driveRoot = [System.IO.Path]::GetPathRoot($full)
    if ($null -eq $driveRoot) { return $null }
    if ($full.Length -gt $driveRoot.Length) {
        $full = $full.TrimEnd('\', '/')
    }
    return $full
}

function Get-RootPrefixWithSeparator {
    param([string]$CanonicalRoot)

    $root = Get-CanonicalDirectoryRoot -Path $CanonicalRoot
    if ([string]::IsNullOrWhiteSpace($root)) { return $null }
    if ($root.EndsWith('\')) { return $root }
    return "$root\"
}

function Test-PathStrictlyInsideRoot {
    param(
        [string]$CanonicalRoot,
        [string]$CandidatePath
    )

    if ([string]::IsNullOrWhiteSpace($CanonicalRoot) -or [string]::IsNullOrWhiteSpace($CandidatePath)) {
        return $false
    }
    if ($CandidatePath -match '[\x00-\x1F]') {
        return $false
    }

    $rootPrefix = Get-RootPrefixWithSeparator -CanonicalRoot $CanonicalRoot
    if ([string]::IsNullOrWhiteSpace($rootPrefix)) {
        return $false
    }

    try {
        $candFull = [System.IO.Path]::GetFullPath($CandidatePath)
    }
    catch {
        return $false
    }

    return ($candFull.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase) -and ($candFull.Length -gt $rootPrefix.Length))
}

function Test-HasReparsePointInHierarchy {
    param(
        [string]$CanonicalRoot,
        [string]$FullTarget
    )

    $rootNorm = Get-CanonicalDirectoryRoot -Path $CanonicalRoot
    if ([string]::IsNullOrWhiteSpace($rootNorm)) { return $true }

    if (Test-Path -LiteralPath $rootNorm) {
        $rootAttr = [System.IO.File]::GetAttributes($rootNorm)
        if (($rootAttr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $true
        }
    }

    $cur = $FullTarget
    while (-not [string]::IsNullOrWhiteSpace($cur) -and -not $cur.Equals($rootNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -LiteralPath $cur) {
            $attr = [System.IO.File]::GetAttributes($cur)
            if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                return $true
            }
        }
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent.Equals($cur, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $cur = $parent
    }

    return $false
}

function Resolve-ContainedManifestPath {
    param(
        [string]$CanonicalRoot,
        [string]$RelativePath
    )

    $rootNorm = Get-CanonicalDirectoryRoot -Path $CanonicalRoot
    if ([string]::IsNullOrWhiteSpace($rootNorm)) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Canonical package root is invalid." }
    }

    if ($null -eq $RelativePath -or [string]::IsNullOrWhiteSpace($RelativePath)) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest entry contains an empty relativePath." }
    }

    if ($RelativePath -ne $RelativePath.Trim()) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' has leading or trailing whitespace." }
    }

    if ($RelativePath -match '[\x00-\x1F]') {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path contains invalid control characters." }
    }

    if ($RelativePath.StartsWith('\') -or $RelativePath.StartsWith('/')) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' must be relative (UNC and root-relative paths are rejected)." }
    }

    if ($RelativePath.IndexOf(':') -ge 0) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' cannot contain a drive prefix or alternate data stream ':'." }
    }

    if ([System.IO.Path]::IsPathRooted($RelativePath)) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' cannot be rooted or absolute." }
    }

    $segments = $RelativePath -split '[\\/]'
    if ($segments.Count -eq 0) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' has no path segments." }
    }

    foreach ($seg in $segments) {
        if ([string]::IsNullOrEmpty($seg) -or [string]::IsNullOrWhiteSpace($seg)) {
            return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' contains empty or ambiguous path separators." }
        }
        if ($seg -eq '.' -or $seg -eq '..') {
            return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' contains disallowed traversal segment '$seg'." }
        }
        if ($seg.EndsWith('.') -or $seg.EndsWith(' ')) {
            return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' contains ambiguous trailing dot/space segment '$seg'." }
        }
        if ($seg -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') {
            return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' contains reserved Windows device name '$seg'." }
        }
    }

    $normalizedRel = ($segments -join '/')
    $winRel = ($segments -join '\')

    try {
        $combined = [System.IO.Path]::Combine($rootNorm, $winRel)
        $fullTarget = [System.IO.Path]::GetFullPath($combined)
    }
    catch {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' cannot be canonicalized." }
    }

    if (-not (Test-PathStrictlyInsideRoot -CanonicalRoot $rootNorm -CandidatePath $fullTarget)) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' resolves outside canonical package root." }
    }

    if (Test-HasReparsePointInHierarchy -CanonicalRoot $rootNorm -FullTarget $fullTarget) {
        return [ordered]@{ isValid = $false; fullPath = $null; normalizedRelativePath = $null; error = "Manifest path '$RelativePath' traverses a reparse point or symlink." }
    }

    return [ordered]@{
        isValid                = $true
        fullPath               = $fullTarget
        normalizedRelativePath = $normalizedRel
        error                  = $null
    }
}

function ConvertFrom-ScQueryResult {
    param(
        [int]$ExitCode,
        [string]$OutputText
    )

    $text = if ($null -eq $OutputText) { "" } else { $OutputText }
    if ($ExitCode -eq 0) {
        return [ordered]@{ status = "Installed"; exists = $true; confirmed = $true; note = $null }
    }
    if ($ExitCode -eq 1060 -or $text -match '(?i)(OpenService FAILED\s+1060|specified service does not exist)') {
        return [ordered]@{ status = "NotInstalled"; exists = $false; confirmed = $true; note = $null }
    }
    if ($ExitCode -eq 5 -or $text -match '(?i)(Access is denied|FAILED\s+5\b)') {
        return [ordered]@{ status = "UnknownAccessDenied"; exists = $null; confirmed = $false; note = "SCM query denied without sufficient permissions (sc exit=$ExitCode)." }
    }
    return [ordered]@{ status = "UnknownQueryError"; exists = $null; confirmed = $false; note = "SCM query failed unexpectedly (sc exit=$ExitCode): $(Remove-SecretStrings ($text.Trim()))" }
}

function ConvertFrom-SchtasksQueryResult {
    param(
        [int]$ExitCode,
        [string]$OutputText
    )

    $text = if ($null -eq $OutputText) { "" } else { $OutputText }
    if ($ExitCode -eq 0) {
        return [ordered]@{ status = "Present"; exists = $true; confirmed = $true; note = $null }
    }
    if ($text -match '(?i)(cannot find the (file|path) specified|does not exist)') {
        return [ordered]@{ status = "Absent"; exists = $false; confirmed = $true; note = $null }
    }
    if ($text -match '(?i)(Access is denied|0x80070005)') {
        return [ordered]@{ status = "UnknownAccessDenied"; exists = $null; confirmed = $false; note = "Scheduled task query denied without sufficient permissions." }
    }
    return [ordered]@{ status = "UnknownQueryError"; exists = $null; confirmed = $false; note = "Scheduled task query returned inconclusive status (exit=$ExitCode): $(Remove-SecretStrings ($text.Trim()))" }
}

function ConvertFrom-RegistryProbeOutcome {
    param(
        [bool]$Succeeded,
        [bool]$KeyFound,
        [string]$ErrorType = "",
        [string]$ErrorMessage = ""
    )

    if ($Succeeded) {
        if ($KeyFound) {
            return [ordered]@{ status = "Present"; exists = $true; confirmed = $true; note = $null }
        }
        return [ordered]@{ status = "Absent"; exists = $false; confirmed = $true; note = $null }
    }

    if ($ErrorType -match 'SecurityException|UnauthorizedAccessException' -or $ErrorMessage -match '(?i)Requested registry access is not allowed|Access.*denied') {
        return [ordered]@{ status = "UnknownAccessDenied"; exists = $null; confirmed = $false; note = Remove-SecretStrings $ErrorMessage }
    }

    return [ordered]@{ status = "UnknownQueryError"; exists = $null; confirmed = $false; note = Remove-SecretStrings $ErrorMessage }
}

function Resolve-DirectoryState {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [ordered]@{ status = "UnknownQueryError"; exists = $null; confirmed = $false; note = "Directory path is empty." }
    }

    try {
        $full = [System.IO.Path]::GetFullPath($Path)
        if ([System.IO.Directory]::Exists($full)) {
            return [ordered]@{ status = "Present"; exists = $true; confirmed = $true; note = $null }
        }
        $parent = [System.IO.Path]::GetDirectoryName($full)
        if (-not [string]::IsNullOrWhiteSpace($parent) -and [System.IO.Directory]::Exists($parent)) {
            return [ordered]@{ status = "Absent"; exists = $false; confirmed = $true; note = $null }
        }
        if (Test-Path -LiteralPath $full) {
            return [ordered]@{ status = "PresentNotDirectory"; exists = $true; confirmed = $true; note = "Path exists as a file rather than a directory." }
        }
        return [ordered]@{ status = "Absent"; exists = $false; confirmed = $true; note = $null }
    }
    catch [System.UnauthorizedAccessException], [System.Security.SecurityException] {
        return [ordered]@{ status = "UnknownAccessDenied"; exists = $null; confirmed = $false; note = Remove-SecretStrings $_.Exception.Message }
    }
    catch {
        return [ordered]@{ status = "UnknownQueryError"; exists = $null; confirmed = $false; note = Remove-SecretStrings $_.Exception.Message }
    }
}

function Test-PortListening {
    param([int]$Port)

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne(200, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Test-HostPackageDirectory {
    param([string]$PackageDir)

    $errors = New-Object System.Collections.Generic.List[string]
    $fileRows = New-Object System.Collections.Generic.List[object]

    $summary = [ordered]@{
        checked                      = $true
        packageDir                   = $null
        packageExists                = $false
        manifestPresent              = $false
        manifestValid                = $false
        requiredFilesPresent         = $false
        version                      = $null
        product                      = $null
        runtime                      = $null
        requireAuthenticodeSignature = $null
        expectedSignerSubject        = $null
        expectedSignerThumbprint     = $null
        requireTimestamp             = $false
        isDevelopmentUnsigned        = $null
        allHashesMatch               = $false
        allBinariesSignedValid       = $false
        passed                       = $false
        errors                       = @()
        files                        = @()
    }

    if ([string]::IsNullOrWhiteSpace($PackageDir)) {
        $errors.Add("Package directory parameter is missing. Specify -PackageDir pointing to the extracted Host package.")
        $summary.errors = $errors.ToArray()
        return $summary
    }

    $canonicalRoot = Get-CanonicalDirectoryRoot -Path $PackageDir
    $summary.packageDir = $canonicalRoot
    if ([string]::IsNullOrWhiteSpace($canonicalRoot) -or -not (Test-Path -LiteralPath $canonicalRoot -PathType Container)) {
        $errors.Add("Package directory does not exist or is not a directory: '$PackageDir'.")
        $summary.errors = $errors.ToArray()
        return $summary
    }
    $summary.packageExists = $true

    if (Test-HasReparsePointInHierarchy -CanonicalRoot $canonicalRoot -FullTarget $canonicalRoot) {
        $errors.Add("Package root directory cannot be a reparse point or symlink.")
        $summary.errors = $errors.ToArray()
        return $summary
    }

    $manifestPath = [System.IO.Path]::Combine($canonicalRoot, "host-package-manifest.json")
    if (-not (Test-PathStrictlyInsideRoot -CanonicalRoot $canonicalRoot -CandidatePath $manifestPath) -or -not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        $errors.Add("Missing required security manifest: host-package-manifest.json.")
        $summary.errors = $errors.ToArray()
        return $summary
    }
    $summary.manifestPresent = $true

    $manifest = $null
    try {
        $rawJson = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)
        $manifest = $rawJson | ConvertFrom-Json
    }
    catch {
        $errors.Add("Malformed host-package-manifest.json: $(Remove-SecretStrings $_.Exception.Message)")
        $summary.errors = $errors.ToArray()
        return $summary
    }

    if ($null -eq $manifest) {
        $errors.Add("host-package-manifest.json parsed to null.")
        $summary.errors = $errors.ToArray()
        return $summary
    }

    # Validate required manifest schema fields strictly (fail closed)
    $productProp = $manifest.PSObject.Properties['product']
    $versionProp = $manifest.PSObject.Properties['version']
    $runtimeProp = $manifest.PSObject.Properties['runtime']
    $reqSigProp = $manifest.PSObject.Properties['requireAuthenticodeSignature']
    $genAtProp = $manifest.PSObject.Properties['generatedAtUtc']
    $filesProp = $manifest.PSObject.Properties['files']

    if ($null -eq $productProp -or -not ($productProp.Value -is [string]) -or $productProp.Value -ne "RemoteDesktop.Host") {
        $errors.Add("Manifest invalid or missing 'product' field (expected 'RemoteDesktop.Host').")
    }
    if ($null -eq $versionProp -or -not ($versionProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($versionProp.Value)) {
        $errors.Add("Manifest missing non-empty 'version' field.")
    }
    if ($null -eq $runtimeProp -or -not ($runtimeProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($runtimeProp.Value)) {
        $errors.Add("Manifest missing non-empty 'runtime' field.")
    }
    if ($null -eq $reqSigProp -or -not ($reqSigProp.Value -is [bool])) {
        $errors.Add("Manifest missing boolean 'requireAuthenticodeSignature' field.")
    }
    $parsedGen = [DateTimeOffset]::MinValue
    if ($null -eq $genAtProp -or [string]::IsNullOrWhiteSpace([string]$genAtProp.Value) -or -not [DateTimeOffset]::TryParse([string]$genAtProp.Value, [ref]$parsedGen)) {
        $errors.Add("Manifest missing or unparseable 'generatedAtUtc' timestamp.")
    }
    if ($null -eq $filesProp -or $null -eq $filesProp.Value) {
        $errors.Add("Manifest missing 'files' array.")
    }

    $rawEntries = if ($null -ne $filesProp -and $null -ne $filesProp.Value) { @($filesProp.Value) } else { @() }
    if ($rawEntries.Count -eq 0) {
        $errors.Add("Manifest 'files' array is empty.")
    }

    if ($errors.Count -gt 0) {
        $summary.errors = $errors.ToArray()
        return $summary
    }

    $requireSig = [bool]$reqSigProp.Value
    $expSubjProp = $manifest.PSObject.Properties['expectedSignerSubject']
    $expThumbProp = $manifest.PSObject.Properties['expectedSignerThumbprint']
    $reqTsProp = $manifest.PSObject.Properties['requireTimestamp']
    $devUnsignedProp = $manifest.PSObject.Properties['isDevelopmentUnsigned']

    $expectedSignerSubject = if ($null -ne $expSubjProp -and $null -ne $expSubjProp.Value) { [string]$expSubjProp.Value } else { $null }
    $expectedSignerThumbprint = if ($null -ne $expThumbProp -and $null -ne $expThumbProp.Value) { ([string]$expThumbProp.Value -replace '[\s:-]', '').ToUpperInvariant() } else { $null }
    $requireTimestamp = ($null -ne $reqTsProp -and ($reqTsProp.Value -is [bool]) -and [bool]$reqTsProp.Value)
    $isDevUnsigned = if ($null -ne $devUnsignedProp -and ($devUnsignedProp.Value -is [bool])) { [bool]$devUnsignedProp.Value } else { (-not $requireSig) }

    $summary.product = [string]$productProp.Value
    $summary.version = [string]$versionProp.Value
    $summary.runtime = [string]$runtimeProp.Value
    $summary.requireAuthenticodeSignature = $requireSig
    $summary.expectedSignerSubject = $expectedSignerSubject
    $summary.expectedSignerThumbprint = $expectedSignerThumbprint
    $summary.requireTimestamp = $requireTimestamp
    $summary.isDevelopmentUnsigned = $isDevUnsigned

    $seenNormRel = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $seenCanonicalFull = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $hashOkAll = $true
    $sigOkAll = $true
    $schemaOk = $true
    $exeCount = 0

    foreach ($entry in $rawEntries) {
        if ($null -eq $entry) {
            $schemaOk = $false
            $hashOkAll = $false
            $sigOkAll = $false
            $errors.Add("Manifest contains a null file entry.")
            continue
        }

        $relProp = $entry.PSObject.Properties['relativePath']
        $shaProp = $entry.PSObject.Properties['sha256']
        $sizeProp = $entry.PSObject.Properties['sizeBytes']

        $rawRel = if ($null -ne $relProp -and $null -ne $relProp.Value) { [string]$relProp.Value } else { "" }
        $rawSha = if ($null -ne $shaProp -and $null -ne $shaProp.Value) { [string]$shaProp.Value } else { "" }

        $pathCheck = Resolve-ContainedManifestPath -CanonicalRoot $canonicalRoot -RelativePath $rawRel
        if (-not $pathCheck.isValid) {
            $schemaOk = $false
            $hashOkAll = $false
            $sigOkAll = $false
            $errors.Add($pathCheck.error)
            $fileRows.Add([ordered]@{
                relativePath  = $rawRel
                contained     = $false
                exists        = $false
                sha256Match   = $false
                sizeMatch     = $false
                signature     = "RejectedPath"
                signerSubject = $null
            })
            continue
        }

        $normRel = [string]$pathCheck.normalizedRelativePath
        $fullTarget = [string]$pathCheck.fullPath

        if (-not $seenNormRel.Add($normRel) -or -not $seenCanonicalFull.Add($fullTarget)) {
            $schemaOk = $false
            $hashOkAll = $false
            $sigOkAll = $false
            $errors.Add("Duplicate or ambiguous manifest entry detected for '$rawRel' (canonical '$normRel').")
            $fileRows.Add([ordered]@{
                relativePath  = $rawRel
                contained     = $true
                exists        = (Test-Path -LiteralPath $fullTarget -PathType Leaf)
                sha256Match   = $false
                sizeMatch     = $false
                signature     = "DuplicateEntry"
                signerSubject = $null
            })
            continue
        }

        if ($rawSha -notmatch '^[0-9a-fA-F]{64}$') {
            $schemaOk = $false
            $hashOkAll = $false
            $sigOkAll = $false
            $errors.Add("Invalid or missing SHA-256 hex digest for '$normRel'.")
            $fileRows.Add([ordered]@{
                relativePath  = $normRel
                contained     = $true
                exists        = (Test-Path -LiteralPath $fullTarget -PathType Leaf)
                sha256Match   = $false
                sizeMatch     = $false
                signature     = "InvalidManifestHash"
                signerSubject = $null
            })
            continue
        }

        $expectedSize = [int64]-1
        if ($null -eq $sizeProp -or -not [int64]::TryParse([string]$sizeProp.Value, [ref]$expectedSize) -or $expectedSize -lt 0) {
            $schemaOk = $false
            $hashOkAll = $false
            $sigOkAll = $false
            $errors.Add("Invalid or missing non-negative 'sizeBytes' for '$normRel'.")
            $fileRows.Add([ordered]@{
                relativePath  = $normRel
                contained     = $true
                exists        = (Test-Path -LiteralPath $fullTarget -PathType Leaf)
                sha256Match   = $false
                sizeMatch     = $false
                signature     = "InvalidManifestSize"
                signerSubject = $null
            })
            continue
        }

        $exists = (Test-Path -LiteralPath $fullTarget -PathType Leaf)
        $shaMatch = $false
        $sizeMatch = $false
        $sigStatus = "NotChecked"
        $signerSubject = $null

        if (-not $exists) {
            $hashOkAll = $false
            if ($fullTarget.EndsWith(".exe", [System.StringComparison]::OrdinalIgnoreCase)) { $sigOkAll = $false }
            $errors.Add("Missing manifest file: '$normRel'.")
        }
        else {
            $fileInfo = Get-Item -LiteralPath $fullTarget
            $sizeMatch = ($fileInfo.Length -eq $expectedSize)
            if (-not $sizeMatch) {
                $hashOkAll = $false
                $errors.Add("File size mismatch for '$normRel' (expected $expectedSize bytes, actual $($fileInfo.Length) bytes).")
            }

            $actualSha = (Get-FileHash -LiteralPath $fullTarget -Algorithm SHA256).Hash.ToLowerInvariant()
            $shaMatch = ($actualSha -eq $rawSha.ToLowerInvariant())
            if (-not $shaMatch) {
                $hashOkAll = $false
                $errors.Add("SHA-256 mismatch for '$normRel'.")
            }

            if ($fullTarget.EndsWith(".exe", [System.StringComparison]::OrdinalIgnoreCase)) {
                $exeCount++
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $fullTarget
                    $sigStatus = $sig.Status.ToString()
                    $signerThumb = $null
                    $hasTs = ($null -ne $sig.TimeStamperCertificate)
                    if ($null -ne $sig.SignerCertificate) {
                        $signerSubject = $sig.SignerCertificate.Subject
                        $signerThumb = ($sig.SignerCertificate.Thumbprint -replace '[\s:-]', '').ToUpperInvariant()
                    }
                    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or $null -eq $sig.SignerCertificate) {
                        $sigOkAll = $false
                        if ($requireSig) {
                            $errors.Add("Authenticode signature verification failed for '$normRel' (status=$sigStatus).")
                        }
                    }
                    elseif ($requireSig) {
                        if ($requireTimestamp -and -not $hasTs) {
                            $sigOkAll = $false
                            $errors.Add("Authenticode timestamp is required but missing for '$normRel'.")
                        }
                        if (-not [string]::IsNullOrWhiteSpace($expectedSignerSubject) -and ($signerSubject -notlike "*$expectedSignerSubject*")) {
                            $sigOkAll = $false
                            $errors.Add("Signer subject mismatch for '$normRel' (expected '$expectedSignerSubject', actual '$signerSubject').")
                        }
                        if (-not [string]::IsNullOrWhiteSpace($expectedSignerThumbprint) -and ($signerThumb -ne $expectedSignerThumbprint)) {
                            $sigOkAll = $false
                            $errors.Add("Signer thumbprint mismatch for '$normRel' (expected '$expectedSignerThumbprint', actual '$signerThumb').")
                        }
                    }
                }
                catch {
                    $sigStatus = "CheckError"
                    $sigOkAll = $false
                    if ($requireSig) {
                        $errors.Add("Authenticode signature check threw an error for '$normRel': $(Remove-SecretStrings $_.Exception.Message)")
                    }
                }
            }
        }

        $fileRows.Add([ordered]@{
            relativePath  = $normRel
            contained     = $true
            exists        = $exists
            sha256Match   = $shaMatch
            sizeMatch     = $sizeMatch
            signature     = $sigStatus
            signerSubject = $signerSubject
        })
    }

    $requiredHostExecutableSets = @(
        @("LeoConnect.Host.Installer.exe", "RemoteDesktop.Host.Installer.exe"),
        @("Payload/LeoConnect.Host.Service.exe", "Payload/RemoteDesktop.Host.Service.exe"),
        @("Payload/LeoConnect.Host.Agent.exe", "Payload/RemoteDesktop.Host.Agent.exe")
    )
    $reqPresent = $true
    foreach ($candidatePair in $requiredHostExecutableSets) {
        $foundRole = $false
        foreach ($candidate in $candidatePair) {
            if ($seenNormRel.Contains($candidate)) {
                $foundRole = $true
                break
            }
        }
        if (-not $foundRole) {
            $reqPresent = $false
            $errors.Add("Manifest is missing required Host executable entry '$($candidatePair[0])'.")
        }
    }

    $summary.manifestValid = $schemaOk
    $summary.requiredFilesPresent = $reqPresent
    $summary.files = $fileRows.ToArray()
    $summary.allHashesMatch = ($schemaOk -and $hashOkAll -and $fileRows.Count -gt 0)
    $summary.allBinariesSignedValid = ($schemaOk -and $sigOkAll -and $exeCount -gt 0)
    $summary.errors = $errors.ToArray()
    $summary.passed = (
        $summary.packageExists -and
        $summary.manifestPresent -and
        $summary.manifestValid -and
        $summary.requiredFilesPresent -and
        $summary.allHashesMatch -and
        ((-not $requireSig) -or $summary.allBinariesSignedValid) -and
        ($errors.Count -eq 0)
    )

    return $summary
}

function Test-InvitationHandoffFile {
    param(
        [string]$HandoffPath,
        [string]$PackageDir,
        [switch]$PackageOnly = $false,
        [switch]$VerifyOnline = $false
    )

    $errors = New-Object System.Collections.Generic.List[string]
    $candidatePath = $null
    if (-not [string]::IsNullOrWhiteSpace($HandoffPath)) {
        try {
            $candidatePath = [System.IO.Path]::GetFullPath($HandoffPath)
        }
        catch {
            $candidatePath = $HandoffPath
        }
    }
    elseif (-not [string]::IsNullOrWhiteSpace($PackageDir)) {
        $canonicalPkg = Get-CanonicalDirectoryRoot -Path $PackageDir
        if (-not [string]::IsNullOrWhiteSpace($canonicalPkg)) {
            $autoCandidate = [System.IO.Path]::Combine($canonicalPkg, "host-invitation.rdinvite")
            if (Test-Path -LiteralPath $autoCandidate -PathType Leaf) {
                $candidatePath = $autoCandidate
            }
        }
    }

    # Explicit -PackageOnly skips mandatory handoff requirement ONLY when no handoff path/file and no -VerifyOnline were requested.
    $required = (-not $PackageOnly) -or (-not [string]::IsNullOrWhiteSpace($HandoffPath)) -or ([bool]$VerifyOnline) -or ($null -ne $candidatePath)

    $summary = [ordered]@{
        required                  = $required
        checked                   = $required
        handoffFound              = $false
        localFormatValid          = $false
        localSecureTransportValid = $false
        localExpiryValid          = $false
        localValidationPassed     = $false
        organisationName          = $null
        controllerIdentity        = $null
        targetDeviceName          = $null
        permissions               = @()
        unattended                = $null
        onlineVerifyRequested     = [bool]$VerifyOnline
        onlineVerifyStatus        = "NotRequested"
        onlineVerifyPassed        = $null
        passed                    = (-not $required)
        errors                    = @()
    }

    if (-not $required) {
        return $summary
    }

    if ([string]::IsNullOrWhiteSpace($candidatePath) -or -not (Test-Path -LiteralPath $candidatePath -PathType Leaf)) {
        $errors.Add("Invitation handoff file (host-invitation.rdinvite) was not found. Invitation-based installation requires a valid handoff file (use -PackageOnly only for standalone distribution archive validation without an invitation).")
        $summary.errors = $errors.ToArray()
        $summary.passed = $false
        return $summary
    }

    $summary.handoffFound = $true

    $hd = $null
    try {
        $rawHandoff = [System.IO.File]::ReadAllText($candidatePath, [System.Text.Encoding]::UTF8)
        $hd = $rawHandoff | ConvertFrom-Json
    }
    catch {
        $errors.Add("Malformed handoff JSON: $(Remove-SecretStrings $_.Exception.Message)")
        $summary.errors = $errors.ToArray()
        $summary.passed = $false
        return $summary
    }

    if ($null -eq $hd -or [string]::IsNullOrWhiteSpace([string]$hd.backendBaseUrl) -or [string]::IsNullOrWhiteSpace([string]$hd.enrolmentToken)) {
        $errors.Add("Handoff file missing required backendBaseUrl or enrolmentToken.")
        $summary.errors = $errors.ToArray()
        $summary.passed = $false
        return $summary
    }

    $invExpProp = $hd.PSObject.Properties['invitationExpiresAtUtc']
    $hdExpProp = $hd.PSObject.Properties['handoffExpiresAtUtc']
    $invExp = [DateTimeOffset]::MinValue
    $hdExp = [DateTimeOffset]::MinValue
    if ($null -eq $invExpProp -or $null -eq $hdExpProp -or -not [DateTimeOffset]::TryParse([string]$invExpProp.Value, [ref]$invExp) -or -not [DateTimeOffset]::TryParse([string]$hdExpProp.Value, [ref]$hdExp)) {
        $errors.Add("Handoff file missing valid invitationExpiresAtUtc or handoffExpiresAtUtc timestamps.")
        $summary.errors = $errors.ToArray()
        $summary.passed = $false
        return $summary
    }

    $summary.localFormatValid = $true

    $uri = $null
    if ([Uri]::TryCreate(([string]$hd.backendBaseUrl).Trim(), [UriKind]::Absolute, [ref]$uri)) {
        $isHttps = ($uri.Scheme -eq "https")
        $isLoopbackHttp = ($uri.Scheme -eq "http" -and $uri.IsLoopback)
        $summary.localSecureTransportValid = ($isHttps -or $isLoopbackHttp)
        if (-not $summary.localSecureTransportValid) {
            $errors.Add("BackendBaseUrl is not HTTPS or loopback HTTP.")
        }
    }
    else {
        $errors.Add("BackendBaseUrl is malformed.")
    }

    $nowUtc = [DateTimeOffset]::UtcNow
    $summary.localExpiryValid = ($invExp -gt $nowUtc -and $hdExp -gt $nowUtc)
    if (-not $summary.localExpiryValid) {
        $errors.Add("Invitation or handoff has expired locally.")
    }

    $summary.organisationName = Remove-SecretStrings ([string]$hd.organisationName)
    $summary.controllerIdentity = Remove-SecretStrings ([string]$hd.controllerIdentity)
    $summary.targetDeviceName = Remove-SecretStrings ([string]$hd.targetDeviceName)
    $summary.unattended = [bool]$hd.requestUnattendedAccess
    if ($hd.requestedPermissions -is [int] -or $hd.requestedPermissions -is [long]) {
        $summary.permissions = Convert-PermissionsMaskToLabels ([int]$hd.requestedPermissions)
    }
    elseif ($null -ne $hd.requestedPermissions) {
        $summary.permissions = @(Remove-SecretStrings ($hd.requestedPermissions.ToString()))
    }

    $summary.localValidationPassed = ($summary.localFormatValid -and $summary.localSecureTransportValid -and $summary.localExpiryValid)

    if ($VerifyOnline) {
        if (-not $summary.localValidationPassed) {
            $summary.onlineVerifyStatus = "SkippedDueToLocalFailure"
            $summary.onlineVerifyPassed = $false
        }
        else {
            Add-Type -AssemblyName System.Net.Http
            $http = New-Object System.Net.Http.HttpClient
            $http.Timeout = [TimeSpan]::FromSeconds(10)
            try {
                $verifyUri = New-Object System.Uri($uri, "/api/invitations/handoff/verify")
                $body = (@{ token = $hd.enrolmentToken } | ConvertTo-Json)
                $content = New-Object System.Net.Http.StringContent $body, ([System.Text.Encoding]::UTF8), "application/json"
                $res = $http.PostAsync($verifyUri, $content).GetAwaiter().GetResult()
                if ([int]$res.StatusCode -eq 200) {
                    $summary.onlineVerifyStatus = "ValidActiveNonConsumed"
                    $summary.onlineVerifyPassed = $true
                }
                else {
                    $errText = Remove-SecretStrings ($res.Content.ReadAsStringAsync().GetAwaiter().GetResult())
                    $summary.onlineVerifyStatus = "Rejected ($(([int]$res.StatusCode)): $errText)"
                    $summary.onlineVerifyPassed = $false
                    $errors.Add($summary.onlineVerifyStatus)
                }
            }
            catch {
                $summary.onlineVerifyStatus = "Unreachable: $(Remove-SecretStrings $_.Exception.Message)"
                $summary.onlineVerifyPassed = $false
                $errors.Add($summary.onlineVerifyStatus)
            }
            finally {
                $http.Dispose()
            }
        }
    }

    $summary.errors = @($errors)
    $summary.passed = (
        $summary.handoffFound -and
        $summary.localValidationPassed -and
        ((-not $VerifyOnline) -or ($summary.onlineVerifyPassed -eq $true)) -and
        ($errors.Count -eq 0)
    )

    return $summary
}

function Get-PreflightReadinessDecision {
    param(
        [bool]$OsCompatible,
        [string]$OsIdentityStatus = "Resolved",
        [string[]]$OsConflictReasons = @(),
        [bool]$HasUnknownState,
        [string[]]$UnknownStateReasons = @(),
        $PackageCheck,
        $HandoffCheck
    )

    $reasons = New-Object System.Collections.Generic.List[string]

    if ($OsIdentityStatus -ne "Resolved") {
        if ($null -ne $OsConflictReasons -and $OsConflictReasons.Count -gt 0) {
            foreach ($cr in $OsConflictReasons) { $reasons.Add("OS identification failed ($OsIdentityStatus): $cr") }
        }
        else {
            $reasons.Add("OS identification returned non-resolved status '$OsIdentityStatus'.")
        }
    }
    elseif (-not $OsCompatible) {
        $reasons.Add("Host operating system does not meet supported 64-bit Windows build/edition requirements.")
    }
    if ($HasUnknownState) {
        if ($null -ne $UnknownStateReasons -and $UnknownStateReasons.Count -gt 0) {
            foreach ($r in $UnknownStateReasons) {
                $reasons.Add("Inconclusive system state: $r")
            }
        }
        else {
            $reasons.Add("One or more Windows installation probes returned an unknown/inconclusive state.")
        }
    }
    if ($null -eq $PackageCheck -or -not [bool]$PackageCheck.passed) {
        if ($null -ne $PackageCheck -and $null -ne $PackageCheck.errors -and @($PackageCheck.errors).Count -gt 0) {
            foreach ($e in @($PackageCheck.errors)) { $reasons.Add("Package verification failed: $e") }
        }
        else {
            $reasons.Add("Host package verification failed or did not complete.")
        }
    }
    if ($null -eq $HandoffCheck) {
        $reasons.Add("Invitation handoff verification did not complete.")
    }
    elseif ([bool]$HandoffCheck.required -or [bool]$HandoffCheck.handoffFound) {
        if (-not [bool]$HandoffCheck.passed) {
            if ($null -ne $HandoffCheck.errors -and @($HandoffCheck.errors).Count -gt 0) {
                foreach ($e in @($HandoffCheck.errors)) { $reasons.Add("Invitation handoff check failed: $e") }
            }
            else {
                $reasons.Add("Invitation handoff verification failed.")
            }
        }
    }

    return [ordered]@{
        preflightReady  = ($reasons.Count -eq 0)
        blockingReasons = $reasons.ToArray()
    }
}

function Test-SafeReportOutputPath {
    param(
        [string]$OutputPath,
        [string]$InstallDir,
        [string]$ProgramDataDir,
        [string]$ControllerLocalDir
    )

    if ([string]::IsNullOrWhiteSpace($OutputPath)) { return $true }
    try {
        $fullOut = [System.IO.Path]::GetFullPath($OutputPath)
    }
    catch {
        return $false
    }

    foreach ($protected in @($InstallDir, $ProgramDataDir, $ControllerLocalDir)) {
        if (-not [string]::IsNullOrWhiteSpace($protected)) {
            $canonProtected = Get-CanonicalDirectoryRoot -Path $protected
            if (-not [string]::IsNullOrWhiteSpace($canonProtected)) {
                $prefix = Get-RootPrefixWithSeparator -CanonicalRoot $canonProtected
                if ($fullOut.Equals($canonProtected, [System.StringComparison]::OrdinalIgnoreCase) -or
                    $fullOut.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    return $false
                }
            }
        }
    }
    return $true
}

function Invoke-HostInstallPreflight {
    param(
        [string]$PackageDir = "",
        [string]$HandoffPath = "",
        [string]$InstallDir = "$env:ProgramFiles\RemoteDesktop\Host",
        [switch]$PackageOnly = $false,
        [switch]$VerifyOnline = $false,
        [int[]]$CheckPorts = @(5432, 55432, 55180),
        [string]$OutputReportPath = ""
    )

    $ProgramDataDir = Join-Path $env:ProgramData "RemoteDesktop"
    $HostSecretsDir = Join-Path $ProgramDataDir "HostSecrets"
    $ControllerLocalDir = Join-Path $env:LOCALAPPDATA "RemoteDesktop\Controller"
    $PipePath = "\\.\pipe\RemoteDesktop.Host.AgentIpc"

    if (-not (Test-SafeReportOutputPath -OutputPath $OutputReportPath -InstallDir $InstallDir -ProgramDataDir $ProgramDataDir -ControllerLocalDir $ControllerLocalDir)) {
        throw "Refusing to write diagnostic report inside protected RemoteDesktop installation or identity directory."
    }

    # 1. OS, Architecture & Session (read-only multi-indicator identification)
    $rawOs = Get-WindowsRawOsIndicators
    $osInfo = Resolve-WindowsOsIdentity -RawIndicators $rawOs
    $is64BitOs = [bool]$osInfo.is64BitOs
    $is64BitProc = [bool]$osInfo.is64BitProcess
    $buildNumber = [int]$osInfo.buildNumber
    $sessionId = (Get-Process -Id $PID).SessionId
    $osCompatible = ([bool]$osInfo.compatible -and $osInfo.identityStatus -eq "Resolved")
    $firewallSummary = Get-WindowsFirewallProfileSummary

    # 2. Elevation status
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    # 3. Existing installations, directories, services, scheduled tasks & registry (strictly read-only, tri-state)
    $installDirState = Resolve-DirectoryState -Path $InstallDir
    $programDataState = Resolve-DirectoryState -Path $ProgramDataDir
    $hostSecretsState = Resolve-DirectoryState -Path $HostSecretsDir
    $controllerDataState = Resolve-DirectoryState -Path $ControllerLocalDir

    $existingDeviceConfig = $false
    $existingDeviceKey = $false
    if ($hostSecretsState.exists -eq $true) {
        try { $existingDeviceConfig = Test-Path -LiteralPath (Join-Path $HostSecretsDir "device-config.json") } catch { $existingDeviceConfig = $false }
        try { $existingDeviceKey = Test-Path -LiteralPath (Join-Path $HostSecretsDir "device-identity.dat") } catch { $existingDeviceKey = $false }
    }

    # Service probe
    $svcProbe = $null
    $svcAccount = $null
    $svcBinary = $null
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $qcRaw = (& sc.exe qc $Script:DefaultServiceName 2>&1 | Out-String)
        $svcProbe = ConvertFrom-ScQueryResult -ExitCode $LASTEXITCODE -OutputText $qcRaw
        if ($svcProbe.status -eq "Installed") {
            $svcObj = Get-Service -Name $Script:DefaultServiceName -ErrorAction SilentlyContinue
            if ($null -ne $svcObj) {
                $svcProbe.status = $svcObj.Status.ToString()
            }
            $cim = Get-CimInstance Win32_Service -Filter "Name='$($Script:DefaultServiceName)'" -ErrorAction SilentlyContinue
            if ($null -ne $cim) {
                $svcAccount = $cim.StartName
                $svcBinary = $cim.PathName
            }
        }
    }
    catch {
        $svcProbe = [ordered]@{ status = "UnknownQueryError"; exists = $null; confirmed = $false; note = Remove-SecretStrings $_.Exception.Message }
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    # Scheduled task probe
    $taskProbe = $null
    $prevEap2 = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $taskRaw = (& schtasks.exe /Query /TN $Script:DefaultTaskName /XML 2>&1 | Out-String)
        $taskProbe = ConvertFrom-SchtasksQueryResult -ExitCode $LASTEXITCODE -OutputText $taskRaw
    }
    catch {
        $taskProbe = [ordered]@{ status = "UnknownQueryError"; exists = $null; confirmed = $false; note = Remove-SecretStrings $_.Exception.Message }
    }
    finally {
        $ErrorActionPreference = $prevEap2
    }

    # Uninstall registry probe (read-only OpenSubKey(..., $false))
    $regProbe = $null
    $regInstallLocation = $null
    try {
        $view = if ($is64BitOs) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Registry32 }
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        try {
            $sub = $hklm.OpenSubKey($Script:DefaultUninstallSubKey, $false)
            if ($null -ne $sub) {
                $regInstallLocation = $sub.GetValue("InstallLocation")
                $sub.Dispose()
                $regProbe = ConvertFrom-RegistryProbeOutcome -Succeeded $true -KeyFound $true
            }
            else {
                $regProbe = ConvertFrom-RegistryProbeOutcome -Succeeded $true -KeyFound $false
            }
        }
        finally {
            $hklm.Dispose()
        }
    }
    catch {
        $regProbe = ConvertFrom-RegistryProbeOutcome -Succeeded $false -KeyFound $false -ErrorType $_.Exception.GetType().FullName -ErrorMessage $_.Exception.Message
    }

    # Event Log source probe (read-only registry open under SYSTEM\CurrentControlSet\Services\EventLog\Application)
    $eventLogProbe = $null
    try {
        $view = if ($is64BitOs) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Registry32 }
        $hklmEv = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        try {
            $evApp = $hklmEv.OpenSubKey("SYSTEM\CurrentControlSet\Services\EventLog\Application", $false)
            if ($null -eq $evApp) {
                $eventLogProbe = [ordered]@{ status = "UnknownQueryError"; exists = $null; confirmed = $false; note = "Application EventLog registry key could not be opened." }
            }
            else {
                try {
                    $evSrc = $evApp.OpenSubKey($Script:DefaultServiceName, $false)
                    if ($null -ne $evSrc) {
                        $evSrc.Dispose()
                        $eventLogProbe = ConvertFrom-RegistryProbeOutcome -Succeeded $true -KeyFound $true
                    }
                    else {
                        $eventLogProbe = ConvertFrom-RegistryProbeOutcome -Succeeded $true -KeyFound $false
                    }
                }
                finally {
                    $evApp.Dispose()
                }
            }
        }
        finally {
            $hklmEv.Dispose()
        }
    }
    catch {
        $eventLogProbe = ConvertFrom-RegistryProbeOutcome -Succeeded $false -KeyFound $false -ErrorType $_.Exception.GetType().FullName -ErrorMessage $_.Exception.Message
    }

    $unknownReasons = New-Object System.Collections.Generic.List[string]
    foreach ($probeItem in @(
        @{ name = "InstallDir"; res = $installDirState },
        @{ name = "Service ($($Script:DefaultServiceName))"; res = $svcProbe },
        @{ name = "ScheduledTask ($($Script:DefaultTaskName))"; res = $taskProbe },
        @{ name = "UninstallRegistry"; res = $regProbe },
        @{ name = "EventLogSource"; res = $eventLogProbe }
    )) {
        if (-not [bool]$probeItem.res.confirmed) {
            $detail = if ([string]::IsNullOrWhiteSpace($probeItem.res.note)) { $probeItem.res.status } else { "$($probeItem.res.status): $($probeItem.res.note)" }
            $unknownReasons.Add("$($probeItem.name) -> $detail")
        }
    }
    $hasUnknownState = ($unknownReasons.Count -gt 0)

    # 4. Running Host processes, pipe, and read-only port checks
    $runningProcs = @()
    foreach ($pName in @("RemoteDesktop.Host.Service", "RemoteDesktop.Host.Agent", "RemoteDesktop.Host.Installer")) {
        $matches = @(Get-Process -Name $pName -ErrorAction SilentlyContinue)
        foreach ($m in $matches) {
            $runningProcs += [ordered]@{
                name      = $m.ProcessName
                pid       = $m.Id
                sessionId = $m.SessionId
            }
        }
    }

    $pipeExists = $false
    try { $pipeExists = Test-Path -LiteralPath $PipePath } catch { $pipeExists = $false }

    $portResults = @()
    foreach ($p in $CheckPorts) {
        $portResults += [ordered]@{
            port      = $p
            listening = Test-PortListening -Port $p
            note      = if ($p -eq 5432) { "Existing PostgreSQL port (Host never modifies)" } else { "Diagnostic loopback check only (Host Service opens zero inbound ports)" }
        }
    }

    # 5. Host package containment, manifest schema, SHA-256 & Authenticode checks
    $pkgSummary = Test-HostPackageDirectory -PackageDir $PackageDir

    # 6. Invitation handoff inspection (local format/expiry strictly separated from optional online verify)
    $handoffSummary = Test-InvitationHandoffFile -HandoffPath $HandoffPath -PackageDir $PackageDir -PackageOnly:$PackageOnly -VerifyOnline:$VerifyOnline

    # 7. Expected installation changes & rollback plan
    $expectedChanges = @(
        [ordered]@{ target = $InstallDir; action = "Create directory & copy Host binaries (Host.Service, Host.Agent, Host.Installer)"; privilege = "Administrator (UAC)"; rollback = "Delete InstallDir if freshly created, or restore DPAPI+HMAC backup on failed upgrade" },
        [ordered]@{ target = $HostSecretsDir; action = "Create directory (SYSTEM/Administrators only ACL) & write device-config.json + DPAPI device-identity.dat"; privilege = "Administrator (UAC)"; rollback = "Preserved on standard uninstall; deleted only with --uninstall --purge" },
        [ordered]@{ target = (Join-Path $ProgramDataDir "Ipc\agent-ipc.key"); action = "Write 32-byte IPC secret ACL'd to SYSTEM/Admins/Interactive"; privilege = "LocalSystem / Admin"; rollback = "Deleted only with --uninstall --purge" },
        [ordered]@{ target = "Windows Service '$($Script:DefaultServiceName)'"; action = "Register auto-start service (depends on Tcpip), recovery restart 5s/15s/30s, least-privilege SDDL"; privilege = "Administrator (UAC)"; rollback = "sc.exe stop + sc.exe delete $($Script:DefaultServiceName)" },
        [ordered]@{ target = "Scheduled Task '\$($Script:DefaultTaskName)'"; action = "Register LeastPrivilege LogonTrigger task launching Host.Agent (mandatory for LocalService, optional fallback for LocalSystem)"; privilege = "Administrator (UAC)"; rollback = "schtasks.exe /Delete /TN `"$($Script:DefaultTaskName)`" /F" },
        [ordered]@{ target = "HKLM:\$($Script:DefaultUninstallSubKey)"; action = "Register Add/Remove Programs uninstall metadata"; privilege = "Administrator (UAC)"; rollback = "Delete registry key via Installer uninstall/rollback" },
        [ordered]@{ target = "EventLog Application/$($Script:DefaultServiceName)"; action = "Register Event Log source '$($Script:DefaultServiceName)' under Application log"; privilege = "Administrator (UAC)"; rollback = "Harmless read-only source registration remains if uninstalled" },
        [ordered]@{ target = "Windows Firewall"; action = "NO inbound firewall rules created (outbound-only HTTPS/WSS/TURN)"; privilege = "None"; rollback = "N/A" }
    )

    $rollbackPlan = @(
        "Automatic fresh-install failure rollback: stops & deletes service -> deletes logon task -> removes uninstall registry key -> deletes InstallDir if newly created (never deletes existing ProgramData secrets or unrelated dirs).",
        "Automatic failed-upgrade rollback: verifies DPAPI+HMAC backup manifest -> stops failing binaries -> deletes InstallDir -> restores previous working binaries -> restores service/DACL & scheduled task XML -> restarts previous service.",
        "Manual standard uninstall (preserves HostSecrets & device identity): RemoteDesktop.Host.Installer.exe --uninstall --silent",
        "Manual full purge uninstall (deletes ProgramData\RemoteDesktop secrets & keys, never touches Controller identity in %LOCALAPPDATA%): RemoteDesktop.Host.Installer.exe --uninstall --purge --silent"
    )

    # 8. Fail-closed readiness decision
    $decision = Get-PreflightReadinessDecision `
        -OsCompatible $osCompatible `
        -OsIdentityStatus ([string]$osInfo.identityStatus) `
        -OsConflictReasons @($osInfo.conflictReasons) `
        -HasUnknownState $hasUnknownState `
        -UnknownStateReasons $unknownReasons.ToArray() `
        -PackageCheck $pkgSummary `
        -HandoffCheck $handoffSummary

    $report = [ordered]@{
        generatedAtUtc   = [DateTimeOffset]::UtcNow.ToString("O")
        mode             = "READ_ONLY_PREFLIGHT"
        platform         = [ordered]@{
            identityStatus                  = $osInfo.identityStatus
            normalizedOsName                = $osInfo.normalizedOsName
            productKind                     = $osInfo.productKind
            editionId                       = $osInfo.editionId
            displayVersion                  = $osInfo.displayVersion
            buildNumber                     = $osInfo.buildNumber
            ubr                             = $osInfo.ubr
            supportTier                     = $osInfo.supportTier
            registryProductNameShimDetected = $osInfo.registryProductNameShimDetected
            conflictReasons                 = $osInfo.conflictReasons
            notes                           = $osInfo.notes
            rawIndicators                   = $osInfo.rawIndicators
            is64BitOs                       = $is64BitOs
            is64BitProcess                  = $is64BitProc
            sessionId                       = $sessionId
            user                            = $identity.Name
            isElevated                      = $isElevated
            compatible                      = $osCompatible
        }
        firewall         = $firewallSummary
        existingState    = [ordered]@{
            installDir              = $InstallDir
            installDirExists        = $installDirState.exists
            installDirStatus        = $installDirState.status
            programDataExists       = $programDataState.exists
            hostSecretsExists       = $hostSecretsState.exists
            existingDeviceConfig    = $existingDeviceConfig
            existingDeviceKey       = $existingDeviceKey
            controllerDataExists    = $controllerDataState.exists
            serviceStatus           = $svcProbe.status
            serviceConfirmed        = $svcProbe.confirmed
            serviceAccount          = $svcAccount
            serviceBinaryPath       = $svcBinary
            serviceAccessNote       = $svcProbe.note
            scheduledTaskExists     = $taskProbe.exists
            scheduledTaskStatus     = $taskProbe.status
            scheduledTaskConfirmed  = $taskProbe.confirmed
            scheduledTaskNote       = $taskProbe.note
            uninstallRegistry       = $regProbe.exists
            uninstallRegistryStatus = $regProbe.status
            uninstallInstallLoc     = $regInstallLocation
            eventLogSourceExists    = $eventLogProbe.exists
            eventLogSourceStatus    = $eventLogProbe.status
            eventLogSourceNote      = $eventLogProbe.note
            hasUnknownState         = $hasUnknownState
            unknownStateReasons     = $unknownReasons.ToArray()
            runningHostProcesses    = $runningProcs
            agentPipeExists         = $pipeExists
        }
        ports            = $portResults
        packageCheck     = $pkgSummary
        handoffCheck     = $handoffSummary
        expectedChanges  = $expectedChanges
        rollbackPlan     = $rollbackPlan
        preflightReady   = [bool]$decision.preflightReady
        blockingReasons  = @($decision.blockingReasons)
    }

    if (-not [string]::IsNullOrWhiteSpace($OutputReportPath)) {
        $resolvedReportOut = [System.IO.Path]::GetFullPath($OutputReportPath)
        $outDir = Split-Path -Parent $resolvedReportOut
        if (-not [string]::IsNullOrWhiteSpace($outDir)) {
            New-Item -ItemType Directory -Force -Path $outDir | Out-Null
        }
        $jsonText = Remove-SecretStrings ($report | ConvertTo-Json -Depth 7)
        $enc = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($resolvedReportOut, $jsonText, $enc)
        $report.reportPath = $resolvedReportOut
    }
    else {
        $report.reportPath = $null
    }

    $buildText = if ([string]::IsNullOrWhiteSpace([string]$osInfo.ubr)) { "$($osInfo.buildNumber)" } else { "$($osInfo.buildNumber).$($osInfo.ubr)" }
    Write-Host "=== RemoteDesktop Read-Only Host Install Preflight ==="
    Write-Host (Remove-SecretStrings ("OS/Arch/Sess   : {0} {1} (Build {2}, Identity={3}, Tier={4}, x64={5}, Session={6}, Elevated={7})" -f $osInfo.normalizedOsName, $osInfo.displayVersion, $buildText, $osInfo.identityStatus, $osInfo.supportTier, $is64BitOs, $sessionId, $isElevated))
    Write-Host (Remove-SecretStrings ("Firewall       : {0}" -f $firewallSummary.status))
    Write-Host (Remove-SecretStrings ("Existing State : InstallDir={0} | Service={1} | Task={2} | UninstallReg={3} | EventLog={4} | UnknownState={5}" -f $installDirState.status, $svcProbe.status, $taskProbe.status, $regProbe.status, $eventLogProbe.status, $hasUnknownState))
    Write-Host (Remove-SecretStrings ("Package Check  : Passed={0} | Version={1} | HashesValid={2} | RequireSigned={3} | SignedValid={4}" -f $pkgSummary.passed, $pkgSummary.version, $pkgSummary.allHashesMatch, $pkgSummary.requireAuthenticodeSignature, $pkgSummary.allBinariesSignedValid))
    Write-Host (Remove-SecretStrings ("Handoff Check  : Required={0} | Found={1} | LocalPassed={2} | Online={3} | Passed={4}" -f $handoffSummary.required, $handoffSummary.handoffFound, $handoffSummary.localValidationPassed, $handoffSummary.onlineVerifyStatus, $handoffSummary.passed))
    Write-Host ("PreflightReady : {0}" -f $report.preflightReady)
    if ($report.blockingReasons.Count -gt 0) {
        foreach ($br in $report.blockingReasons) {
            Write-Host (Remove-SecretStrings ("BlockingReason : {0}" -f $br))
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($report.reportPath)) {
        Write-Host ("Report Saved   : {0}" -f $report.reportPath)
    }

    return $report
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        $preflightResult = Invoke-HostInstallPreflight `
            -PackageDir $PackageDir `
            -HandoffPath $HandoffPath `
            -InstallDir $InstallDir `
            -PackageOnly:$PackageOnly `
            -VerifyOnline:$VerifyOnline `
            -CheckPorts $CheckPorts `
            -OutputReportPath $OutputReportPath
        if ($preflightResult.preflightReady) {
            exit 0
        }
        exit 2
    }
    catch {
        Write-Error (Remove-SecretStrings $_.Exception.Message)
        exit 1
    }
}
