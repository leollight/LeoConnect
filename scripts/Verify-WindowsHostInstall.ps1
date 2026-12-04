<#
.SYNOPSIS
    Stage 2A.3 Windows Host Service verification and safe lifecycle control script.

.DESCRIPTION
    By default (-Action Check), performs a read-only inspection of:
    - Service existence, name, display name, executable path, dependencies, and startup type
    - Current service state and SCM failure recovery configuration (qfailure / qfailureflag)
    - Desktop Agent process running state and duplicate-agent check per Windows session
    - Named pipe endpoint availability (\\.\pipe\RemoteDesktop.Host.AgentIpc)
    - Recent Windows Application Event Log entries for RemoteDesktopHostService
    - Protected HostSecrets / IPC ACL hygiene

    Mutating actions (Install, Start, Stop, Restart, Uninstall, FullCycle) are only executed
    when explicitly requested via -Action.
#>
param(
    [ValidateSet("Check", "Status", "Install", "Start", "Stop", "Restart", "Uninstall", "FullCycle")]
    [string]$Action = "Check",
    [string]$InstallerExePath = "$env:ProgramFiles\RemoteDesktop\Host\RemoteDesktop.Host.Installer.exe",
    [string]$BootstrapJsonPath = "",
    [switch]$PurgeData
)

$ErrorActionPreference = "Stop"
$ServiceName = "RemoteDesktopHostService"
$PipePath = "\\.\pipe\RemoteDesktop.Host.AgentIpc"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-ReadOnlyStatusCheck {
    Write-Host "=== RemoteDesktop Host Service Status Check ===" -ForegroundColor Cyan

    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Warning "Service '$ServiceName' is NOT installed on this machine."
    }
    else {
        Write-Host ("Service Name   : {0}" -f $svc.Name)
        Write-Host ("Display Name   : {0}" -f $svc.DisplayName)
        Write-Host ("Startup Type   : {0}" -f $svc.StartType)
        Write-Host ("Current State  : {0}" -f $svc.Status)

        $cimSvc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
        if ($null -ne $cimSvc) {
            Write-Host ("Service Account: {0}" -f $cimSvc.StartName)
            Write-Host ("Executable Path: {0}" -f $cimSvc.PathName)
        }

        Write-Host "`n--- SCM Configuration (sc.exe qc) ---"
        sc.exe qc $ServiceName

        Write-Host "`n--- SCM Failure Recovery (sc.exe qfailure / qfailureflag) ---"
        sc.exe qfailure $ServiceName
        sc.exe qfailureflag $ServiceName
    }

    Write-Host "`n--- Interactive Desktop Agent Check ---"
    $agents = @(Get-Process -Name "RemoteDesktop.Host.Agent" -ErrorAction SilentlyContinue)
    if ($agents.Count -eq 0) {
        Write-Host "Desktop Agent  : Not running"
    }
    else {
        $grouped = $agents | Group-Object SessionId
        $duplicates = @($grouped | Where-Object { $_.Count -gt 1 })
        foreach ($proc in $agents) {
            $exePath = try { $proc.Path } catch { "<access denied or exiting>" }
            Write-Host ("Agent Process  : PID={0}, SessionId={1}, Path={2}" -f $proc.Id, $proc.SessionId, $exePath)
        }
        if ($duplicates.Count -gt 0) {
            Write-Warning ("Duplicate Desktop Agents detected in session(s): {0}" -f (($duplicates | Select-Object -ExpandProperty Name) -join ", "))
        }
        else {
            Write-Host "Duplicate Check: OK (at most 1 agent per Windows session)" -ForegroundColor Green
        }
    }

    Write-Host "`n--- Named Pipe Availability ---"
    $pipeAvailable = Test-Path $PipePath
    Write-Host ("Pipe Endpoint  : {0} -> Available={1}" -f $PipePath, $pipeAvailable)

    Write-Host "`n--- HostSecrets ACL Check ---"
    foreach ($targetPath in @("$env:ProgramData\RemoteDesktop\HostSecrets", "$env:ProgramData\RemoteDesktop\HostSecrets\device-config.json", "$env:ProgramData\RemoteDesktop\HostSecrets\device-identity.dat")) {
        if (Test-Path $targetPath) {
            try {
                $acl = Get-Acl $targetPath
                $badRule = $acl.Access | Where-Object {
                    $_.AccessControlType -eq 'Allow' -and ($_.IdentityReference -match 'Users|Everyone|Authenticated Users')
                }
                if ($badRule) {
                    Write-Warning ("Insecure ACL on {0}: {1}" -f $targetPath, ($badRule | Out-String))
                }
                else {
                    Write-Host ("ACL Check      : OK ({0})" -f $targetPath) -ForegroundColor Green
                }
            }
            catch {
                Write-Host ("ACL Check      : Restricted (non-admin access denied as expected for {0})" -f $targetPath) -ForegroundColor Green
            }
        }
        else {
            Write-Host ("ACL Check      : Absent ({0})" -f $targetPath)
        }
    }

    Write-Host "`n--- Recent Event Log Entries ($ServiceName) ---"
    try {
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $ServiceName } -MaxEvents 15 -ErrorAction SilentlyContinue
        if ($null -eq $events -or $events.Count -eq 0) {
            Write-Host "Event Log      : No '$ServiceName' events recorded yet in Application log."
        }
        else {
            $events | Select-Object TimeCreated, LevelDisplayName, Id, Message | Format-Table -AutoSize
        }
    }
    catch {
        Write-Host ("Event Log      : Unavailable or source not registered ({0})" -f $_.Exception.Message)
    }
}

switch ($Action) {
    { $_ -in "Check", "Status" } {
        Invoke-ReadOnlyStatusCheck
        break
    }
    "Start" {
        if (-not (Test-IsAdministrator)) { throw "Administrator privileges are required for -Action Start." }
        Start-Service -Name $ServiceName
        (Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Invoke-ReadOnlyStatusCheck
        break
    }
    "Stop" {
        if (-not (Test-IsAdministrator)) { throw "Administrator privileges are required for -Action Stop." }
        Stop-Service -Name $ServiceName -Force
        (Get-Service -Name $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        Invoke-ReadOnlyStatusCheck
        break
    }
    "Restart" {
        if (-not (Test-IsAdministrator)) { throw "Administrator privileges are required for -Action Restart." }
        Restart-Service -Name $ServiceName -Force
        (Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Invoke-ReadOnlyStatusCheck
        break
    }
    "Install" {
        if (-not (Test-IsAdministrator)) { throw "Administrator privileges are required for -Action Install." }
        if (-not (Test-Path $InstallerExePath)) { throw "Installer executable not found: $InstallerExePath" }
        $argsList = @("--silent")
        if (-not [string]::IsNullOrWhiteSpace($BootstrapJsonPath)) {
            $argsList += @("--bootstrap", $BootstrapJsonPath)
        }
        & $InstallerExePath @argsList
        if ($LASTEXITCODE -ne 0) { throw "Installer failed with exit code $LASTEXITCODE" }
        Invoke-ReadOnlyStatusCheck
        break
    }
    "Uninstall" {
        if (-not (Test-IsAdministrator)) { throw "Administrator privileges are required for -Action Uninstall." }
        if (-not (Test-Path $InstallerExePath)) { throw "Installer executable not found: $InstallerExePath" }
        $argsList = @("--uninstall", "--silent")
        if ($PurgeData) { $argsList += "--purge" }
        & $InstallerExePath @argsList
        if ($LASTEXITCODE -ne 0) { throw "Uninstaller failed with exit code $LASTEXITCODE" }
        break
    }
    "FullCycle" {
        if (-not (Test-IsAdministrator)) { throw "Administrator privileges are required for -Action FullCycle." }
        if ([string]::IsNullOrWhiteSpace($BootstrapJsonPath)) { throw "-BootstrapJsonPath is required for -Action FullCycle." }
        if (-not (Test-Path $InstallerExePath)) { throw "Installer executable not found: $InstallerExePath" }

        & $InstallerExePath --bootstrap $BootstrapJsonPath --silent
        if ($LASTEXITCODE -ne 0) { throw "Installer failed with exit code $LASTEXITCODE" }
        Invoke-ReadOnlyStatusCheck

        Restart-Service -Name $ServiceName -Force
        (Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Write-Host "Restart cycle succeeded." -ForegroundColor Green

        $installedExe = "$env:ProgramFiles\RemoteDesktop\Host\RemoteDesktop.Host.Installer.exe"
        $uninstallArgs = @("--uninstall", "--silent")
        if ($PurgeData) { $uninstallArgs += "--purge" }
        & $installedExe @uninstallArgs
        if ($LASTEXITCODE -ne 0) { throw "Uninstaller failed with exit code $LASTEXITCODE" }
        if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
            throw "Service '$ServiceName' still exists after uninstall."
        }
        Write-Host "Full install/restart/uninstall cycle PASSED." -ForegroundColor Green
        break
    }
}
