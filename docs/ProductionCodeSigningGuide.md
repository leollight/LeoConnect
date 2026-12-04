# Leo Connect / RemoteDesktop — Eliminating Windows SmartScreen "Unknown Publisher" Warnings (`1.0.0-stage2g1.5`)

## 1. Why Windows SmartScreen Shows "Unknown Publisher"

Windows Defender SmartScreen inspects every `.exe` downloaded from the internet (marked with Mark-of-the-Web). SmartScreen displays **"Windows protected your PC / Unknown publisher"** unless the executable is:

1. **Authenticode code-signed** with a **publicly trusted certificate** issued by a Microsoft-trusted Certificate Authority (CA), with an **RFC 3161 SHA-256 timestamp**; and
2. **Trusted by SmartScreen reputation** (immediate with **Microsoft Azure Trusted Signing** or an **EV Code Signing Certificate**, or built over downloads / Microsoft Security Intelligence submission with an **OV Code Signing Certificate**).

> **Important:** A self-signed certificate **cannot** remove SmartScreen warnings on external/customer Windows PCs (it only works on internal company PCs where your IT team deploys the root CA via Active Directory GPO or Intune).

---

## 2. How Signing Works With Single-EXE `LeoConnectHost-Setup.exe`

`HostSetupBundleCodec` is **Authenticode PE-certificate aware**:

```text
[Windows PE Header + Single-File Runtime]
[LCSET01 Base Host Payload ZIP + 56-byte SHA-256 Footer]
[Optional LCINV01 Per-Invitation Overlay ZIP + 56-byte SHA-256 Footer]
[0..7 zero alignment bytes]
[PE Authenticode WIN_CERTIFICATE (DataDirectory[4] Security Directory)]
```

- When `Build-HostPackage.ps1` runs in `-BuildMode Production`, it signs **all inner binaries** (`LeoConnect.Host.Installer.exe`, `Payload/LeoConnect.Host.Service.exe`, `Payload/LeoConnect.Host.Agent.exe`) **and** signs the final packed **`LeoConnectHost-Setup.exe`** after `--pack-setup`.
- `HostSetupBundleCodec` reads PE `IMAGE_DIRECTORY_ENTRY_SECURITY` (`DataDirectory[4]`) to skip the trailing `WIN_CERTIFICATE` table during self-extraction without invalidating the Authenticode signature.
- When `InvitationsController` stamps a per-invitation `LCINV01` overlay onto `{AppName}-Setup.exe`, it strips the old `WIN_CERTIFICATE` cleanly and—when `HostBuilder:SigningCommand` is configured—**re-signs the final `{AppName}-Setup.exe`** before streaming it to the Host browser, so every downloaded installer carries a valid, timestamped Authenticode signature.

---

## 3. Recommended Path: Microsoft Azure Trusted Signing (Fastest & Lowest Cost)

**Microsoft Azure Trusted Signing** (~$9.99/month Basic tier) is the fastest way to eliminate SmartScreen "Unknown Publisher" warnings:
- Certificates are Microsoft-issued, short-lived, cloud-hosted (no physical USB token required), and receive **immediate SmartScreen reputation**.
- Works from Windows build machines, CI/CD pipelines, **and Linux backend servers** (using `jsign` with Azure Trusted Signing).

### Step A — Create Your Azure Trusted Signing Account (One-Time, ~10 Minutes)
1. In the Azure Portal, create a **Trusted Signing Account** (Basic tier).
2. Complete **Identity Validation** (Public Trust — Organization or Individual Developer).
3. Create a **Certificate Profile** of type **Public Trust** (e.g., `leoconnect-public-trust`).
4. Assign the **Trusted Signing Certificate Profile Signer** RBAC role to your build/server Entra ID Service Principal (App Registration).

### Step B — Sign Releases Locally or in CI (Windows)
Install the official Microsoft module once:
```powershell
Install-Module -Name TrustedSigning -Scope CurrentUser -Force
```

Set your Service Principal & signing profile environment variables (never commit secrets):
```powershell
$env:AZURE_TENANT_ID = "<tenant-guid>"
$env:AZURE_CLIENT_ID = "<client-guid>"
$env:AZURE_CLIENT_SECRET = "<client-secret>"
$env:AZURE_TRUSTED_SIGNING_ENDPOINT = "https://eus.codesigning.azure.net/"
$env:AZURE_TRUSTED_SIGNING_ACCOUNT = "leoconnect-signing"
$env:AZURE_TRUSTED_SIGNING_PROFILE = "leoconnect-public-trust"
```

Build and sign the standalone **`LeoConnectHost-Setup.exe`** and full distribution bundle:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\Build-DistributionBundle.ps1 `
  -Configuration Release `
  -Runtime win-x64 `
  -BuildMode Production `
  -SigningCommand 'powershell -NoProfile -ExecutionPolicy Bypass -File ".\scripts\Sign-WithAzureTrustedSigning.ps1" -FilePath "{file}" -TimestampUrl "{timestamp}"' `
  -TimestampUrl "http://timestamp.acs.microsoft.com" `
  -ExpectedSignerSubject "CN=Your Verified Publisher Name"
```

### Step C — Enable Automatic Per-Invitation & Custom-Build Signing on the Backend Server

Add to your backend `appsettings.Production.json` (or `server.env` as `HostBuilder__SigningCommand=...`):

**On a Windows Backend server:**
```json
{
  "HostBuilder": {
    "RequireSigning": true,
    "TimestampUrl": "http://timestamp.acs.microsoft.com",
    "ExpectedSignerSubject": "CN=Your Verified Publisher Name",
    "SigningCommand": "powershell -NoProfile -ExecutionPolicy Bypass -File \"C:\\LeoConnect\\scripts\\Sign-WithAzureTrustedSigning.ps1\" -FilePath \"{file}\" -TimestampUrl \"{timestamp}\""
  }
}
```

**On a Linux VPS Backend server (using open-source `jsign` + Microsoft Azure Trusted Signing):**
1. Install Java 17+ and [`jsign`](https://ebourg.github.io/jsign/) (`sudo apt install -y default-jre-headless` and install `jsign` `.deb`).
2. Obtain an Azure access token (`az` / small wrapper script `/opt/leoconnect/sign-trusted.sh`) that runs:
   ```bash
   jsign --storetype TRUSTEDSIGNING \
     --keystore eus.codesigning.azure.net \
     --storepass "$AZURE_ACCESS_TOKEN" \
     --alias "leoconnect-signing/leoconnect-public-trust" \
     --tsaurl "http://timestamp.acs.microsoft.com" \
     "$1"
   ```
3. Set in `/etc/remotedesktop/server.env`:
   ```bash
   HostBuilder__RequireSigning=true
   HostBuilder__SigningCommand=/opt/leoconnect/sign-trusted.sh "{file}"
   ```
4. Restart the backend (`sudo systemctl restart remotedesktop-backend`). Every downloaded `{AppName}-Setup.exe` is now Authenticode-signed on the fly!

---

## 4. Alternative: Commercial EV / OV Code Signing Certificate (`signtool.exe`)

If you already hold an **EV** (instant SmartScreen reputation) or **OV** code signing certificate from DigiCert, Sectigo, GlobalSign, or SSL.com:

1. Install the Windows 10/11 SDK (`signtool.exe`) on your build machine.
2. Build and sign in fail-closed Production mode:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\Build-DistributionBundle.ps1 `
     -Configuration Release `
     -Runtime win-x64 `
     -BuildMode Production `
     -CertificateThumbprint "<40-HEX-THUMBPRINT>" `
     -TimestampUrl "http://timestamp.digicert.com" `
     -ExpectedSignerSubject "CN=Your Organisation Name" `
     -ExpectedSignerThumbprint "<40-HEX-THUMBPRINT>"
   ```
3. *(OV certificates only)* Submit your signed `LeoConnectHost-Setup.exe` once to **Microsoft Security Intelligence (Software Developer submission)** to accelerate SmartScreen reputation.

---

## 5. Fail-Closed Guarantees & Verification

- **`-BuildMode Development`** (default when no certificate is present): honestly marks builds as unsigned (`isDevelopmentUnsigned: true`, `requireAuthenticodeSignature: false`).
- **`-BuildMode Production`** / `HostBuilder:RequireSigning=true`: strictly fails closed if signing credentials are missing, if the signing tool exits non-zero, if the PE `IMAGE_DIRECTORY_ENTRY_SECURITY` table is absent, or if `WinVerifyTrust` / timestamp / subject / thumbprint verification fails.
