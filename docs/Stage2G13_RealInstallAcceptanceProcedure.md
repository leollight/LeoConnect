# Controlled Real Host Installation Acceptance Procedure (`1.0.0-stage2g1.4`)

This runbook defines the **manually gated** validation procedure for installing the real Windows `RemoteDesktopHostService` on a clean target Windows 10/11 PC or disposable VM.

> [!CAUTION]
> **Do NOT execute Stage C–G on your everyday developer PC if you do not intend to register `RemoteDesktopHostService` and `HostSecrets`.** Complete **Stage A**, **Stage A2** (Firewall Check), and **Stage B** first (all 100% read-only).

---

## Stage A — Read-Only Preflight & Outbound Firewall Check (Non-Elevated)
**Goal:** Verify OS compatibility, confirmed absence of conflicting installations/services/tasks/registry/EventLog state, package containment + integrity + signature status, and invitation handoff validity before touching the system.

1. Run in a **standard (non-elevated) PowerShell window**:
   - **Invitation-based preflight (default fail-closed mode; requires `-PackageDir` AND `host-invitation.rdinvite`):**
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Invoke-HostInstallPreflight.ps1 -PackageDir .\ExtractedHostSetup -VerifyOnline -OutputReportPath .\preflight-report.json
     ```
   - **Standalone distribution bundle preflight (`-PackageOnly`; only when verifying an extracted distribution archive before creating an invitation):**
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Invoke-HostInstallPreflight.ps1 -PackageDir .\Host -PackageOnly -OutputReportPath .\preflight-report.json
     ```
2. **Exit Codes & Pass Gate A:**
   - Exit `0`: `PreflightReady : True` — all required checks passed and zero probe states returned `Unknown*`.
   - Exit `2`: `PreflightReady : False` — fail-closed block (missing package/manifest/handoff, path containment rejection, hash/signature mismatch, expired/invalid handoff, or inconclusive `UnknownAccessDenied` / `UnknownQueryError` Windows probe). Read `BlockingReason` lines and resolve before continuing.
   - Exit `1`: Invocation error (for example attempting to pass `-OutputReportPath` pointing inside `%ProgramFiles%\RemoteDesktop\Host`, `%ProgramData%\RemoteDesktop`, or `%LOCALAPPDATA%\RemoteDesktop\Controller`).
   - Confirm:
     - `platform.compatible == true` (64-bit Windows 10 build >= 17763 or Windows 11).
     - `existingState.hasUnknownState == false` (every system probe returned a confirmed state).
     - `packageCheck.passed == true`.
     - For invitation installs: `handoffCheck.localValidationPassed == true` and (with `-VerifyOnline`) `handoffCheck.onlineVerifyPassed == true`.
     - If `-OutputReportPath` was used, confirm it contains **zero raw secrets** (`INV_`, `DLT_`, `eyJ`).

---

## Stage B — Package & Signature Verification
**Goal:** Confirm distribution bundle and downloaded Host installer binaries have not been corrupted or tampered with.

1. Verify distribution checksums (`Checksums\SHA256SUMS.txt`):
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Run-UserValidationKit.ps1 -Mode VerifyExtracted -ExtractedRoot .
   ```
2. Verify `Host\host-package-manifest.json` hashes and publisher Authenticode status:
   ```powershell
   Get-AuthenticodeSignature .\Host\RemoteDesktop.Host.Installer.exe, .\Host\Payload\RemoteDesktop.Host.Service.exe, .\Host\Payload\RemoteDesktop.Host.Agent.exe | Format-Table Path, Status, SignerCertificate
   ```
3. **Pass Gate B:**
   - `Checksum Manifest` reports **0 mismatches**.
   - **Important Production Gate:** In unsigned local/pilot builds (`requireAuthenticodeSignature: false`), `Status` shows `NotSigned`. For public internet rollout, sign all executables with your EV/OV code-signing certificate and confirm `requireAuthenticodeSignature: true` and `Status == Valid`.

---

## Stage C — Real Elevated Installation (Target Host PC / Clean VM Only)
**Goal:** Exercise real one-link browser download -> Host consent UI -> UAC prompt -> real SCM installation & enrolment.

1. On the **Controller PC**, sign in -> **Invite Someone** -> copy the single `https://<domain>/invite/...` link.
2. On the **target Host PC**:
   - Open the invitation link in Edge/Chrome -> review org/controller/permissions -> click **Download for Windows** -> extract `RemoteDesktop-Host-Setup.zip`.
   - Double-click `RemoteDesktop.Host.Installer.exe`.
   - Verify the plain-English consent screen appears with **zero server/code fields** and the agreement box **unchecked**.
   - *(Optional negative test)* Click **Decline & Exit** first or cancel the UAC prompt -> confirm Controller shows `Failed` and no files/services were installed (`Verify-WindowsHostInstall.ps1 -Action Check`).
   - Generate/open a fresh invitation -> tick the consent box -> click **Install RemoteDesktop Host** -> approve Windows **UAC**.
3. **Pass Gate C:**
   - Setup reaches `"RemoteDesktop Host is installed!"` (`exit code 0`), deletes `host-invitation.rdinvite`, and cleans up temporary bootstrap files.

---

## Stage D — Service, Agent, Pipe, Recovery & ACL Verification (`[Administrator PowerShell]`)
**Goal:** Verify real Windows OS state after installation.

1. Run in an **`[Administrator PowerShell]`** window:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Verify-WindowsHostInstall.ps1 -Action Check
   ```
2. Confirm:
   - Service `RemoteDesktopHostService` exists, `StartType = Automatic`, `Status = Running`, binary in `C:\Program Files\RemoteDesktop\Host\RemoteDesktop.Host.Service.exe`.
   - `sc.exe qfailure RemoteDesktopHostService` shows `RESET_PERIOD : 86400` and `RESTART` actions (`5000`, `15000`, `30000` ms) and `FAILURE_ACTIONS_ON_NONCRASH_FAILURES: 1`.
   - Interactive `RemoteDesktop.Host.Agent.exe` has **exactly 1** process running in the active console desktop session (Session >= 1).
   - Named pipe `\\.\pipe\RemoteDesktop.Host.AgentIpc` exists (`Available=True`).
   - `HostSecrets` ACL check shows `OK` (Administrators + SYSTEM only; `Users`/`Everyone`/`Authenticated Users` absent).
   - Add/Remove Programs (`HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RemoteDesktopHost`) is registered.
   - Zero inbound Windows Firewall rules were created by RemoteDesktop.

---

## Stage E — Enrolment & Controller Approval Verification
1. On the **Controller**, confirm the invitation transitioned live via SignalR through:
   `Opened` -> `Downloaded` -> `Awaiting Host consent` -> `Installation started` -> `Enrolment pending approval`.
2. Verify the Host hardware/key fingerprint in **Computers Waiting for Approval** -> click **Approve Computer**.
3. **Pass Gate E:** Host authenticates via ECDSA challenge-response and transitions to **Online** / invitation **Active (Ready to connect)**.

---

## Stage F — Real Connection, Control, Audio & Stop/Revoke Verification
1. From the **Controller**, click **Connect** on the approved Host computer.
2. Verify:
   - Live screen frames render smoothly (note relay vs direct ICE path in diagnostics).
   - Mouse movement/clicks/scroll and keyboard input (if granted) operate accurately across display scaling.
   - Computer playback audio streams smoothly (if granted) while microphone/camera remain blocked.
   - Click **Stop & Revoke Now** on the Host's visible session banner -> confirm session terminates immediately.

---

## Stage G — Rollback & Uninstall Verification (`[Administrator PowerShell]`)
1. **Standard Uninstall (preserves machine device config & keys):**
   ```powershell
   & "$env:ProgramFiles\RemoteDesktop\Host\RemoteDesktop.Host.Installer.exe" --uninstall --silent
   ```
   Verify `RemoteDesktopHostService` is deleted, `RemoteDesktopInteractiveAgent` task is removed, `C:\Program Files\RemoteDesktop\Host` is removed, Add/Remove Programs key is deleted, and `C:\ProgramData\RemoteDesktop\HostSecrets` is **preserved**.
2. **Full Purge Uninstall (clean removal):**
   Reinstall or run:
   ```powershell
   & "$env:ProgramFiles\RemoteDesktop\Host\RemoteDesktop.Host.Installer.exe" --uninstall --purge --silent
   ```
   Verify `C:\ProgramData\RemoteDesktop` is removed while Controller `%LOCALAPPDATA%\RemoteDesktop\Controller` (if present on same PC) remains intact.
