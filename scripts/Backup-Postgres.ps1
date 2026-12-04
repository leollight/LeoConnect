<#
.SYNOPSIS
    Creates a compressed custom-format PostgreSQL backup (.dump) with a SHA-256 verification file.
#>
param(
    [string]$Database = "remotedesktop_prod",
    [string]$DbHost = "127.0.0.1",
    [int]$Port = 5432,
    [string]$Username = "postgres",
    [string]$Password = $env:PGPASSWORD,
    [string]$OutputDir = "$env:ProgramData\RemoteDesktop\Backups",
    [int]$RetentionDays = 14
)

$ErrorActionPreference = "Stop"

function Resolve-PostgresTool([string]$ToolName) {
    $onPath = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    $candidates = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\$ToolName" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending
    if ($candidates) { return $candidates[0].FullName }
    throw "$ToolName was not found on PATH or under C:\Program Files\PostgreSQL."
}

$pgDump = Resolve-PostgresTool "pg_dump.exe"
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$stamp = [DateTimeOffset]::UtcNow.ToString("yyyyMMddTHHmmssZ")
$outFile = Join-Path $OutputDir "$Database-$stamp.dump"
$shaFile = "$outFile.sha256"

$hadPrevPwd = Test-Path Env:\PGPASSWORD
$prevPwd = $env:PGPASSWORD
try {
    if (-not [string]::IsNullOrEmpty($Password)) {
        $env:PGPASSWORD = $Password
    }

    & $pgDump --format=custom --compress=6 --no-owner --no-privileges --host=$DbHost --port=$Port --username=$Username --file=$outFile $Database
    if ($LASTEXITCODE -ne 0) {
        throw "pg_dump failed with exit code $LASTEXITCODE."
    }
}
finally {
    if ($hadPrevPwd) { $env:PGPASSWORD = $prevPwd } else { Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue }
}

$hash = (Get-FileHash -Path $outFile -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -Path $shaFile -Value "$hash  $(Split-Path -Leaf $outFile)" -Encoding ASCII

if ($RetentionDays -gt 0) {
    $cutoff = (Get-Date).AddDays(-$RetentionDays)
    Get-ChildItem -Path $OutputDir -File | Where-Object {
        ($_.Name -like "*.dump" -or $_.Name -like "*.dump.sha256") -and $_.LastWriteTime -lt $cutoff
    } | Remove-Item -Force
}

Write-Host "PostgreSQL backup completed: $outFile (SHA256=$hash)"
