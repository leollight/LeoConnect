<#
.SYNOPSIS
    Verifies checksum and restores a custom-format PostgreSQL backup (.dump) when -Force is specified.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupFile,
    [Parameter(Mandatory = $true)]
    [string]$Database,
    [string]$DbHost = "127.0.0.1",
    [int]$Port = 5432,
    [string]$Username = "postgres",
    [string]$Password = $env:PGPASSWORD,
    [switch]$Force
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BackupFile)) {
    throw "Backup file not found: $BackupFile"
}

$shaFile = "$BackupFile.sha256"
if (Test-Path $shaFile) {
    $expected = ((Get-Content $shaFile -TotalCount 1).Trim() -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Path $BackupFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) {
        throw "Checksum mismatch for '$BackupFile' (expected $expected, actual $actual)."
    }
    Write-Host "Checksum verified ($actual)."
}

if (-not $Force) {
    Write-Error "ABORTED: Refusing destructive restore without -Force. Stop RemoteDesktop.Backend first and pass -Force explicitly."
    exit 2
}

function Resolve-PostgresTool([string]$ToolName) {
    $onPath = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    $candidates = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\$ToolName" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending
    if ($candidates) { return $candidates[0].FullName }
    throw "$ToolName was not found on PATH or under C:\Program Files\PostgreSQL."
}

$pgRestore = Resolve-PostgresTool "pg_restore.exe"

$hadPrevPwd = Test-Path Env:\PGPASSWORD
$prevPwd = $env:PGPASSWORD
try {
    if (-not [string]::IsNullOrEmpty($Password)) {
        $env:PGPASSWORD = $Password
    }

    & $pgRestore --clean --if-exists --no-owner --no-privileges --single-transaction --host=$DbHost --port=$Port --username=$Username --dbname=$Database $BackupFile
    if ($LASTEXITCODE -ne 0) {
        throw "pg_restore failed with exit code $LASTEXITCODE."
    }
}
finally {
    if ($hadPrevPwd) { $env:PGPASSWORD = $prevPwd } else { Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue }
}

Write-Host "PostgreSQL restore complete into database '$Database'."
