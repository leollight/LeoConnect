# Stage 2F Test Results Report (`1.0.0-stage2f`)

**Final Decision:** **`READY WITH DOCUMENTED LIMITATIONS`**

## 1. Post-Final-Edit Solution Builds (`VERIFIED`)
| Build Configuration | Command | Result |
|---|---|---|
| Debug Build (`RemoteDesktop.sln`) | `dotnet build RemoteDesktop.sln -c Debug --no-restore -m:1 /nodeReuse:false -p:UseSharedCompilation=false` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Release Build (`RemoteDesktop.sln`) | `dotnet build RemoteDesktop.sln -c Release --no-restore -m:1 /nodeReuse:false -p:UseSharedCompilation=false` | **Passed** (`0 Warning(s), 0 Error(s)`) |

## 2. Post-Final-Edit Automated Test Suite (`AUTOMATED-VERIFIED`)
Combined totals after bumping `Directory.Build.props` to `1.0.0-stage2f`: **`172 passed, 0 failed, 4 skipped, 176 total`**.

| Test Assembly | Passed | Failed | Skipped | Total | Infrastructure vs Synthetic / Skipped Details |
|---|---:|---:|---:|---:|---|
| `RemoteDesktop.Contracts.Tests` | 3 | 0 | 0 | 3 | Pure DTO & transition unit tests (`692 ms`) |
| `RemoteDesktop.Security.Tests` | 38 | 0 | 0 | 38 | Real cryptography (PBKDF2, JWT, TOTP, ECDSA P-256, TURN HMAC, `AuditSecretRedactor`) (`3 s`) |
| `RemoteDesktop.Backend.Tests` | 32 | 0 | 1 | 33 | EF Core InMemory + Kestrel `TestServer` API/SignalR (`44 s`). Skipped: `RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd` (`REMOTEDESKTOP_TEST_PG` unset in default run; previously passed `33/33` against live disposable PG 17.12 in Stage 2E) |
| `RemoteDesktop.Windows.IntegrationTests` | 99 | 0 | 3 | 102 | Loopback Kestrel, SignalR, HMAC Named Pipe IPC, real VP8/Opus loopback, synthetic frame capture & fake `SendInput` (`41 s`). Skipped: `HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract`, `ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame`, `LiveExternalCoturn_SeparateNetwork_OptInVerification` |

## 3. Infrastructure & Environment Checks Summary
- **PostgreSQL 17.12 (`VERIFIED` in Stage 2E):** Disposable PG 17.12 migration (`MigrateAsync` + idempotent DDL), persistence across restart, revocation, `Backup-Postgres.ps1`, and `Restore-Postgres.ps1` parity (`19` tables, seeded rows preserved) previously passed (`33/33` in `Backend.Tests`) and was not needlessly repeated without DB changes.
- **Linux VPS Bash Scripts (`PARTIALLY VERIFIED`):** LF line-ending check passed (`0` CR bytes across all 6 `.sh` files); live Linux runtime `BLOCKED` (no WSL distro installed).
- **WebDashboard (`BLOCKED`):** `node` / `npm` absent on workstation.
- **WiX MSI (`BLOCKED` / `PARTIALLY VERIFIED`):** `.wxs` XML valid; `wix` CLI absent.
- **Elevated SCM Lifecycle (`BLOCKED`), External Coturn (`BLOCKED`), Live Desktop Capture (`NOT RUN`), Physical Two-PC (`NOT RUN`):** Ready for user execution using checklists in `Documentation\`.
