# Stage 2A.3 — Windows Host Service Lifecycle, Installation, Recovery & Desktop Agent Integration

## 1. Architecture Summary
RemoteDesktop separates privileged machine/control-plane coordination from desktop-session capture across Windows Session isolation boundaries:

- **Session 0 (`RemoteDesktop.Host.Service`):** Native `.NET 10` Windows Service (`AddWindowsService`, `ServiceName = "RemoteDesktopHostService"`). Enforces single-instance execution (`Global\RemoteDesktop.Host.Service.SingleInstance`), validates persisted configuration and DPAPI-protected ECDSA device identity (`%ProgramData%\RemoteDesktop\HostSecrets\`), authenticates with `RemoteDesktop.Backend` via challenge-response, listens on SignalR for session/device grants and revocations, emits structured diagnostics to the Windows `Application` Event Log (`RemoteDesktopHostService`), supervises the interactive Desktop Agent, and exposes an ACL-protected named pipe (`\\.\pipe\RemoteDesktop.Host.AgentIpc`).
- **Interactive Desktop Session (`RemoteDesktop.Host.Agent`):** WPF desktop process running strictly inside the active user's Windows session (`winsta0\default`) under `Local\RemoteDesktop.Host.Agent.SingleInstance`. Handles WGC/DXGI desktop capture (`InteractiveSessionManager`), Windows session lock/unlock/logoff/session-end transitions (`SystemEvents.SessionSwitch` / `SystemEvents.SessionEnded`), mutual IPC authentication, and clean session teardown.

---

## 2. Service Installation & Identity Model (`RemoteDesktop.Host.Installer`)
`HostInstallationEngine` configures `RemoteDesktopHostService` via `sc.exe` and the Windows Registry:
- **Service Name:** `RemoteDesktopHostService`
- **Display Name:** `RemoteDesktop Unattended Host Service`
- **Startup Type:** `AUTO_START` (`start= auto`)
- **Service Dependencies:** `Tcpip` (`depend= Tcpip`) so SCM delays startup until TCP/IP networking is initialized.
- **Service Identity (`LocalSystem` rationale & `LocalService` option):**
  - Default `LocalSystem`: Required **specifically** when `HostWorker` invokes Win32 `WTSQueryUserToken` + `CreateProcessAsUser` from Session 0 to spawn `RemoteDesktop.Host.Agent.exe` into the active user's console session (`SE_TCB_NAME`).
  - Optional `--service-account "NT AUTHORITY\LocalService"`: Supported for environments that prefer non-`LocalSystem` service identity and rely strictly on the `RemoteDesktopInteractiveAgent` `ONLOGON` scheduled task to launch the Desktop Agent upon user logon.
- **Controlled UAC Elevation & Least-Privilege Service DACL (`asInvoker`):**
  - Manifest sets `level="asInvoker"`, so `--help`, `-h`, invalid CLI flags, missing-prerequisite checks, and `--status` **never** trigger UAC.
  - Controlled single `runas` self-elevation runs only when needed (initial install in `%ProgramFiles%`, initial SCM service registration/SDDL hardening, `%ProgramData%\RemoteDesktop\HostSecrets` setup, uninstall), forwarding `--management-account <SID>` and `--elevated-attempt` to prevent loops and gracefully handling user cancellation (`1223`).
  - `ServiceSecurityHelper` applies a least-privilege SCM DACL granting full control only to `SYSTEM` and `Administrators` and `SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | ...` only to the delegated management SID (no `DC`/`SD`/`WD`/`WO`, no `Everyone`/`Users`/`AuthenticatedUsers`), allowing subsequent `--start`, `--stop`, `--restart`, and writable-folder upgrades without UAC.
- **Idempotency & Upgrade Rollback:** Detects existing installations, stops the running service cleanly, backs up existing installation binaries, preserves existing `HostSecrets` device identity and DPAPI secrets untouched on upgrade, avoids duplicate service registrations, and restores the prior working installation if service startup fails.
- **Clean Uninstallation:** Removes `RemoteDesktopHostService`, `RemoteDesktopInteractiveAgent` scheduled task, Add/Remove Programs metadata, and the verified installation directory (`InstallLocation`), preserving `%ProgramData%\RemoteDesktop` unless `--purge` is passed.

---

## 3. Service Lifecycle & Recovery Design
- **SCM Failure Recovery:** Configured via `sc.exe failure RemoteDesktopHostService reset= 86400 actions= restart/5000/restart/15000/restart/30000` and `sc.exe failureflag RemoteDesktopHostService 1` (increasing restart delays 5s -> 15s -> 30s with 24-hour failure counter reset).
- **Fail-Fast Supervisor (`HostWorker.ExecuteAsync`):** Links all worker loops (`RunAgentIpcServerLoopAsync`, `RunBackendAuthAndSignallingLoopAsync`, `RunConsoleAgentSupervisorLoopAsync`) with `Task.WhenAny`. Unexpected loop faults trigger controlled cancellation, critical logging, `IHostApplicationLifetime.StopApplication()`, and non-zero exit so SCM sees an unexpected crash and triggers configured failure recovery rather than lingering in a zombie state.
- **Bounded Graceful Shutdown (`StopAsync` + `HostOptions.ShutdownTimeout = 15s`):** Notifies any connected Desktop Agent (`SessionRevocationCommand`), attempts best-effort `DeviceStatus.Offline` notification within a 3-second bounded timeout, and disposes the SignalR connection and named pipe without blocking SCM.
- **Backend/Network Outage Resilience:** Transient HTTP/network/SignalR failures enter `DegradedBackend` state with exponential retry backoff (5s up to 60s) and preserve existing `DeviceId` and DPAPI-protected keys (never re-enrolling or rotating keys on restart). Explicit `403` device revocation halts session acceptance cleanly.

---

## 4. Interactive Desktop Agent Lifecycle & Secure Named-Pipe IPC
- **Session Supervision:** Uses `WTSGetActiveConsoleSessionId()` and `WTSEnumerateSessions()` (`WindowsSessionInfo`). Skips Session `0` and `0xFFFFFFFF`, prevents duplicate launches in the same session, restarts unexpectedly exited agents using crash backoff (3s up to 30s), resets backoff cleanly upon session switches, and broadcasts session-switch/shutdown notices to terminate prior grants cleanly.
- **Named-Pipe Hardening (`NamedPipeSecurityHelper` + `AgentIpcProtocol` + `HostWorker` + `InteractiveSessionManager`):**
  - Explicit `PipeSecurity` allowing `LocalSystem`, `BuiltinAdministrators`, and `Interactive`, and denying `Network`, `Anonymous`, `Everyone`, `Users`, and `Authenticated Users`.
  - Win32 peer verification (`GetNamedPipeClientProcessId`, `ProcessIdToSessionId == WTSGetActiveConsoleSessionId() != 0`, and `QueryFullProcessImageName` matching `RemoteDesktop.Host.Agent.exe`).
  - Ephemeral per-service-boot HMAC secret (`%ProgramData%\RemoteDesktop\Ipc\agent-ipc.key`) readable only by `SYSTEM`, `Administrators`, and `Interactive`.
  - Mutual `ServiceChallenge` -> `AgentHello` -> `ServiceAck` handshake with `10s` handshake timeout, `45s` read inactivity watchdog paired with bidirectional `10s` `Heartbeat`, `5s` bounded write timeout, monotonic `SequenceNumber` replay checks, `60s` timestamp skew window, and `262,144`-byte max frame limit (`120,000`-byte preview JPEG cap).

---

## 5. Manual Windows Verification & Operational Commands
Use [Verify-WindowsHostInstall.ps1](../scripts/Verify-WindowsHostInstall.ps1):

```powershell
# Safe read-only inspection (default)
pwsh ./scripts/Verify-WindowsHostInstall.ps1 -Action Check

# Elevated lifecycle management (run from elevated PowerShell)
.\RemoteDesktop.Host.Installer.exe --bootstrap .\enrolment-bootstrap.json --silent
.\RemoteDesktop.Host.Installer.exe --status
.\RemoteDesktop.Host.Installer.exe --start
.\RemoteDesktop.Host.Installer.exe --stop
.\RemoteDesktop.Host.Installer.exe --restart
.\RemoteDesktop.Host.Installer.exe --uninstall --silent
```

See [TwoPcTesting.md](TwoPcTesting.md) for full service kill recovery, temporary backend outage, and reboot verification procedures.
