<#
.SYNOPSIS
    Signs a Windows executable (e.g., LeoConnectHost-Setup.exe) using Microsoft Azure Trusted Signing
    to eliminate Windows Defender SmartScreen "Unknown Publisher" warnings.

.DESCRIPTION
    Wrapper compatible with:
      - scripts\Invoke-ArtifactSigning.ps1 (-SigningCommand)
      - installer\Build-HostPackage.ps1 (-BuildMode Production -SigningCommand ...)
      - installer\Build-DistributionBundle.ps1 (-BuildMode Production -SigningCommand ...)
      - RemoteDesktop.Backend appsettings (HostBuilder:SigningCommand)

    Credentials are read strictly via Azure DefaultAzureCredential environment variables
    (AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET) or Managed Identity / `az login`.
    NEVER hardcode secrets in this script.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Sign-WithAzureTrustedSigning.ps1 `
      -FilePath .\LeoConnectHost-Setup.exe `
      -Endpoint "https://eus.codesigning.azure.net/" `
      -AccountName "leoconnect-signing" `
      -CertProfileName "leoconnect-public-trust"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$FilePath,

    [string]$Endpoint = $env:AZURE_TRUSTED_SIGNING_ENDPOINT,
    [string]$AccountName = $env:AZURE_TRUSTED_SIGNING_ACCOUNT,
    [string]$CertProfileName = $env:AZURE_TRUSTED_SIGNING_PROFILE,
    [string]$TimestampUrl = "http://timestamp.acs.microsoft.com",
    [string]$Description = "Leo Connect Windows Host Setup"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
    throw "File to sign does not exist: '$FilePath'."
}
if ([string]::IsNullOrWhiteSpace($Endpoint)) {
    throw "Missing Azure Trusted Signing Endpoint. Pass -Endpoint or set AZURE_TRUSTED_SIGNING_ENDPOINT (e.g. https://eus.codesigning.azure.net/)."
}
if ([string]::IsNullOrWhiteSpace($AccountName)) {
    throw "Missing Azure Trusted Signing Account Name. Pass -AccountName or set AZURE_TRUSTED_SIGNING_ACCOUNT."
}
if ([string]::IsNullOrWhiteSpace($CertProfileName)) {
    throw "Missing Azure Trusted Signing Certificate Profile Name. Pass -CertProfileName or set AZURE_TRUSTED_SIGNING_PROFILE."
}

$module = Get-Module -ListAvailable -Name "TrustedSigning" | Select-Object -First 1
if ($null -eq $module) {
    throw "PowerShell module 'TrustedSigning' is not installed. Run once on your build host: Install-Module -Name TrustedSigning -Scope CurrentUser -Force"
}

Import-Module TrustedSigning -ErrorAction Stop

$signParams = @{
    Endpoint                     = $Endpoint.Trim()
    CodeSigningAccountName       = $AccountName.Trim()
    CertificateProfileName       = $CertProfileName.Trim()
    Files                        = @((Resolve-Path -LiteralPath $FilePath).Path)
    FileDigest                   = "SHA256"
    TimestampRfc3161             = $TimestampUrl.Trim()
    TimestampDigest              = "SHA256"
    Description                  = $Description
}

Write-Host "Signing '$FilePath' via Microsoft Azure Trusted Signing ($AccountName / $CertProfileName)..."
Invoke-TrustedSigning @signParams

$sig = Get-AuthenticodeSignature -LiteralPath $FilePath
if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
    throw "Post-signing Authenticode verification failed for '$FilePath': $($sig.Status) ($($sig.StatusMessage))"
}

Write-Host ("Signed successfully: Subject='{0}', Thumbprint={1}, Timestamped={2}" -f `
    $sig.SignerCertificate.Subject, `
    $sig.SignerCertificate.Thumbprint, `
    ($null -ne $sig.TimeStamperCertificate))
