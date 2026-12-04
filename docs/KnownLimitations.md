# Known Limitations & Environment Prerequisites (`1.1.0-universal`)

1. **Web Dashboard Static Asset Rebuild (`REQUIRES NODE.JS`):**
   - All React/TypeScript sources under `web\RemoteDesktop.WebDashboard\src\` have been updated for `1.1.0-universal` (universal Host architecture, Controller download links, People & Accounts columns, Host credits, removal of Host Identity Designer). Because `node`/`npm` is not installed on this local build machine, running `npm ci && npm run build` inside `web\RemoteDesktop.WebDashboard` on a Node.js-enabled workstation/CI runner is required to refresh the compiled SPA bundle in `src\RemoteDesktop.Backend\wwwroot\assets\`.
   - Server-rendered ASP.NET Core endpoints (`/download/controller`, `/download/host`, `/invite/{token}`, and all `/api/*` endpoints) work immediately without Node.js.
2. **External VPS Backend & Public Coturn Deployment (`REQUIRED BEFORE LIVE TWO-PC TEST`):**
   - No live internet VPS, public DNS domain, or external Coturn server is provisioned inside this local workspace. Real international connectivity requires deploying `BackendDeployment\` + Coturn on an internet-reachable VPS and verifying it with `TestKit\Test-ExternalDeploymentReadiness.ps1`.
3. **Real Two-Computer International Acceptance Test (`PENDING LIVE EXECUTION`):**
   - Automated tests verify universal Host invitation workflows, Host credits, People & Accounts separation, Controller autonomy, Remember Me DPAPI storage, Email 2FA, signed server migration/rollback, and Host installer logic in isolated environments. Real cross-country two-PC connectivity has **not** yet been executed and is tracked in `docs\Stage2G15_InternationalTwoPcAcceptanceKit.md`.
4. **Commercial OV/EV Authenticode Code Signing (`BLOCKED — NO CERTIFICATE ON WORKSTATION`):**
   - The `Development` vs fail-closed `Production` signing pipeline (`Invoke-ArtifactSigning.ps1`, `AuthenticodePolicyEvaluator`, `HostPackageVerifier`, `ReleaseUpdateService`) is implemented and tested, but no commercial OV/EV code-signing certificate exists locally. Shipped `1.1.0-universal` Windows binaries are explicitly marked `Development` unsigned (`isDevelopmentUnsigned=true`, `requireAuthenticodeSignature=false`) and will trigger Windows SmartScreen warnings until commercially signed.
5. **Real Elevated Host Windows Service Install (`DEFERRED TO CLEAN TARGET PC`):**
   - In accordance with workstation safety constraints, `LeoConnectHostService` was intentionally NOT installed on the developer workstation. Live Session 0 -> Interactive Console Agent verification occurs during clean target PC or VM testing.
6. **PostgreSQL Live Tests Without `REMOTEDESKTOP_TEST_PG`:**
   - Dedicated `[PostgresFact]` tests skip cleanly when `REMOTEDESKTOP_TEST_PG` is unset (preserving the local PostgreSQL 17 instance untouched); all backend functional, migration, credit, 2FA, and security suites run against isolated EF Core InMemory databases.
7. **Linux Deployment Scripts:**
   - Linux `.sh` deployment scripts under `deployment\vps\` require an Ubuntu/Debian VPS host.
