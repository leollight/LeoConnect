# Stage 2G.1 Verification Report (1.0.0-stage2g1)

## 1. Build Verification
- `dotnet build RemoteDesktop.sln -c Debug`: **0 Warning(s), 0 Error(s)** (exit code 0)
- `dotnet build RemoteDesktop.sln -c Release`: **0 Warning(s), 0 Error(s)** (exit code 0)
- Target Version: `1.0.0-stage2g1` (configured via `Directory.Build.props`)

## 2. Automated Test Verification (`dotnet test RemoteDesktop.sln -c Release --no-build -m:1`)
Command exited with code **0**. Summary across all 4 test projects:

| Project | Total | Passed | Failed | Skipped | Duration |
|---|---:|---:|---:|---:|---:|
| `RemoteDesktop.Contracts.Tests` | 3 | 3 | 0 | 0 | 1.4590 s |
| `RemoteDesktop.Security.Tests` | 41 | 41 | 0 | 0 | 3.3127 s |
| `RemoteDesktop.Backend.Tests` | 36 | 35 | 0 | 1 | 43.8100 s |
| `RemoteDesktop.Windows.IntegrationTests` | 111 | 108 | 0 | 3 | 39.8717 s |
| **Solution Total** | **191** | **187** | **0** | **4** | **88.4534 s** |

### Skipped Tests (4 — Explicit Environment Opt-In Contracts)
1. `RemoteDesktop.Backend.Tests.PostgresPersistenceTests.RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd`
2. `RemoteDesktop.Windows.IntegrationTests.WindowsSecurityAndHostIntegrationTests.HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract`
3. `RemoteDesktop.Windows.IntegrationTests.WindowsSecurityAndHostIntegrationTests.ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame`
4. `RemoteDesktop.Windows.IntegrationTests.CoturnIcePathIntegrationTests.LiveExternalCoturn_SeparateNetwork_OptInVerification`

## 3. Verified Stage 2G.1 Capabilities
- Single-link opaque invitation generation (`INV_...`, 256-bit cryptographic randomness, SHA-256 hashed at rest, unique per invitation, zero reuse).
- Anonymous invitation landing page (`GET /invite/{token}`) displaying Controller/organisation identity, installed components, requested permission capabilities, revocation/uninstall guidance, Windows readiness detection, strict security headers (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`, CSP), and one-click Download button without requiring the Host to enter URLs, tokens, server settings, or bootstrap JSON.
- Scoped short-lived AES-256-GCM download token (`DLT_...`, 5-minute TTL) rejected at `/api/devices/enrol`, plus server-side verification of `host-package-manifest.json` (SHA-256 + `WinVerifyTrust` check when `requireAuthenticodeSignature` is enabled) and automatic `host-invitation.rdinvite` injection into `RemoteDesktop-Host-Setup.zip`.
- Zero-config `RemoteDesktop.Host.Installer` UI and CLI (`--handoff`), with unchecked-by-default explicit Host consent checkbox gating installation and structured lifecycle state reporting (`AwaitingHostConsent`, `InstallationStarted`, `Failed`).
- Atomic single-use enrolment consumption, EF Core migration (`20261127100000_Stage2G1OneLinkInvitationLifecycle`) + zero pending model changes, live SignalR `InvitationUpdated` updates, Controller Admin Invitations lifecycle UI, and secret redaction across logs and audit trails.

## 4. Packaging Verification (`Build-DistributionBundle.ps1`)
- Bundle Archive: `RemoteDesktop-Stage2G1-Windows-Distribution.zip`
- Entries: **2295** (`ExcludedHits = 0`)
- Size: **382,746,123 bytes**
- SHA-256: `FFAE64E173DBDCFDAA1A3F3E4DAC47AEC4059669BCB2EF278BAA0A11544E8B6A`
- Verified `Host\host-package-manifest.json` (`3` executable hashes valid, `signed=False`).
- Verified CLI `--version` outputs (`RemoteDesktop.Host.Installer 1.0.0-stage2g1`, `RemoteDesktop.Host.Service 1.0.0-stage2g1`), `ProductVersion=1.0.0-stage2g1` on all 5 EXEs, and Controller UI startup (`--skip-wizard`, active 2s before close).

## 5. Documented Limitations / Unverified External Environments
- **Code Signing**: Local development binaries in the Windows distribution package are **unsigned** (`requireAuthenticodeSignature: false` in the unsigned dev manifest). Authenticode verification via `WinVerifyTrust` is verified against test mocks/unit checks rather than a production EV/OV code-signing certificate.
- **Physical Two-PC / Separate-Network Validation**: Physical two-PC Host-to-Controller onboarding across a separate network has not been executed in this session.
- **Elevated Windows SCM Service Lifecycle**: Full elevated install/start/recovery/uninstall of `RemoteDesktop.HostService` and live `ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame` remain skipped on this non-enrolment development machine to avoid modifying local Windows services or firewall rules.
- **Live PostgreSQL & External Coturn**: Live PostgreSQL persistence test and live separate-network Coturn relay test remain skipped unless opted in with environment credentials.
