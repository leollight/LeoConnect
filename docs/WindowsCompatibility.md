# Windows Compatibility & Target Support Policy (Stage 2A.3)

This document defines the exact Windows operating system, edition, build, and CPU architecture compatibility policy for RemoteDesktop (`RemoteDesktop.Host.Installer`, `RemoteDesktop.Host.Service`, `RemoteDesktop.Host.Agent`, and `RemoteDesktop.Controller`), strictly distinguishing **code/SDK verification** from **live Windows runtime execution**.

> **Important Runtime Verification Notice:** Only automated fake-executor/unit tests and workspace builds have been executed so far, alongside read-only host assessment on **Windows 11 Pro 26H2 (Build 26300, x64)**. Live end-to-end Windows installation, upgrade, rollback, service recovery, and capture runs must still be executed on disposable virtual machines for each target Windows release.

---

## 1. Support Classification Summary

### Officially Supported Targets (x64 Package Only)
- **Windows 10 Enterprise LTSC 2019 (`1809`, Build `17763`, x64)** — `.NET 10` supported OS; uses **DXGI Desktop Duplication** (`Windows.Graphics.Capture` requires build `19041+` and is disabled cleanly). *Requires disposable VM runtime verification.*
- **Windows 10 Enterprise LTSC 2021 (`21H2`, Build `19044`, x64)** — `.NET 10` supported OS; supports both **Windows Graphics Capture** and **DXGI Desktop Duplication**. *Requires disposable VM runtime verification.*
- **Windows 10 IoT Enterprise LTSC (`1809` Build `17763` / `21H2` Build `19044`, x64)** — supported identically to Enterprise LTSC (`17763` via DXGI; `19044+` via WGC + DXGI). *Requires disposable VM runtime verification.*
- **Windows 11 Home, Pro, Enterprise, and Education (`21H2`–`26H2`, Builds `22000+`, x64)** — `.NET 10` supported OS; supports both **Windows Graphics Capture** and **DXGI Desktop Duplication**. *Requires disposable VM runtime verification.*

### Best-Effort Configurations (Not Officially Supported `.NET 10` Client Baseline)
- **Windows 10 Home / Pro / Enterprise / Education (`2004`–`22H2`, Builds `19041`–`19045`, x64):** Technically compatible with `.NET 10`, WGC, DXGI, WPF, SCM, Named Pipes, and DPAPI, and permitted by `WindowsPlatformCompatibility` as `BestEffort`. However, Microsoft's non-ESU consumer servicing for Windows 10 `22H2` ended in October 2025, so this configuration is explicitly **not described or marketed as an officially supported `.NET 10` OS configuration**. *Requires disposable VM runtime verification.*
- **Windows Server 2019 / 2022 / 2025 Desktop Experience (`Builds 17763 / 20348 / 26100`, x64):** Classified `BestEffort` for single console-session administrative use when Desktop Experience and WDDM display drivers are installed. Remote Desktop Services (RDS) multi-session user capture is **not** supported (`HostWorker` monitors `WTSGetActiveConsoleSessionId()` only).

### Unsupported Configurations (Blocked by Installer Preflight Before UAC / Mutation)
- **Windows 7, Windows 8, and Windows 8.1** (`Major < 10`): Out of scope and unsupported by `.NET 10`.
- **Pre-17763 Windows 10 releases** (`1507`, `1511`, `1607`, `1703`, `1709`, `1803`, Builds `< 17763`) and **EOL non-LTSC consumer builds `< 19041`** (`1809`/`1903`/`1909` Home/Pro).
- **Windows Server Core editions** (all builds without Desktop Experience): Lack WPF (`PresentationFramework`), DWM, and interactive desktop graphics required by `RemoteDesktop.Host.Agent` and `RemoteDesktop.Controller`.
- **32-bit Windows (`x86`)**: Blocked explicitly (`win-x64` package cannot run on 32-bit OS).
- **Windows on ARM64 (`Arm64`)**: Blocked cleanly by preflight detection (`win-arm64` native Host packages and ARM64 runtime verification do not exist yet; x64 emulation is not advertised as supported).

---

## 2. Package Architecture Scope

| Package Artifact | Target RID | Architecture Support |
|---|---|---|
| `Build-HostPackage.ps1` (`artifacts\HostInstaller`) | `win-x64` (Self-Contained `.NET 10`) | Native **x64 Windows only** (`x86` and `Arm64` blocked cleanly with diagnostic messages) |
| `Build-ControllerPackage.ps1` | `win-x64` (Self-Contained `.NET 10`) | Native **x64 Windows only** |

---

## 3. Component & OS-Specific Feature Limitations

| Feature / Component | Minimum Windows Build | Limitation / Behaviour Across Releases |
|---|---|---|
| `.NET 10` Self-Contained Host & WPF UI (`<SupportedOSPlatformVersion>10.0.17763.0</SupportedOSPlatformVersion>`) | Windows 10 `17763` | Projects compile against `net10.0-windows10.0.19041.0` SDK metadata with `10.0.17763.0` minimum platform analyzers (`CA1416`) enforcing runtime guards around `19041+` APIs. |
| OS Detection (`LiveWindowsPlatformProbe`) | Windows 10 `17763` | Uses `ntdll.dll!RtlGetVersion` (`RTL_OSVERSIONINFOEXW`) + 64-bit native HKLM registry view (`RegistryView.Registry64`) rather than manifest-dependent `GetVersionEx`; normalizes Windows 11 (`Build >= 22000`) even when registry `ProductName` still reports `"Windows 10 ..."`. |
| Windows Graphics Capture (`WindowsGraphicsCaptureProvider`) | Windows 10 `19041` (`2004`) | `IGraphicsCaptureItemInterop::CreateForMonitor` (`18362`) and `GraphicsCaptureSession.IsCursorCaptureEnabled` (`19041`) are isolated behind `[MethodImpl(NoInlining)]` WinRT helpers and `IsSupported()` checks. Disabled cleanly on `17763` (`LTSC 2019` / `Server 2019`) without premature WinRT resolution. |
| DXGI Desktop Duplication (`DxgiDesktopDuplicationProvider`) | Windows 10 `17763` (Win8+ API) | Primary fallback on LTSC 2019 (`17763`) and secondary fallback on `19041+`. **Remaining limitation:** Headless/Basic Display Adapter VMs lacking WDDM duplication return `DXGI_ERROR_UNSUPPORTED`/`E_ACCESSDENIED`; no GDI `BitBlt` fallback is enabled in Stage 2A.3. |
| DPI Awareness (`SetProcessDpiAwarenessContext`) | Windows 10 `1703` (`15063`) | Supported across all `17763+` targets; safely wrapped in `try/catch`. |
| Windows Service, SCM DACL, Recovery & Task XML v1.2 | Windows Vista+ | Compatible across Windows 10 `17763+`, Windows 11, and Server Desktop. HKLM uninstall and `Cryptography\MachineGuid` reads/writes explicitly open native `RegistryView.Registry64`/`Registry32`. |
| Event Log (`RemoteDesktopHostService`) | Windows 10 `17763+` | Elevated installer pre-creates/verifies the `RemoteDesktopHostService` source in the `Application` log (required for non-admin `NT AUTHORITY\LocalService` runs) and fails closed if registration fails. |
| Session Supervision & Named Pipe (`RemoteDesktop.Host.AgentIpc`) | Windows 10 `17763+` | Supervises `WTSGetActiveConsoleSessionId()` only (active interactive desktop session; locked/Winlogon sessions pause capture cleanly; RDS multi-session terminal servers are unsupported). |

---

## 4. VM Runtime Verification Status

Live end-to-end runtime testing has **not yet been executed** on disposable virtual machines in this repository. Before signing off Stage 2A.3 operationally, execute the installation, capture, recovery, elevated upgrade, delegated upgrade, rollback, and uninstall plan against:
1. Disposable **Windows 10 Enterprise LTSC 2019 (`17763`, x64)** VM (verifying preflight pass, DXGI capture selection, `SupportsWindowsGraphicsCapture = false`, `LocalService` Event Log, upgrade, rollback, uninstall).
2. Disposable **Windows 10 Enterprise LTSC 2021 (`19044`, x64)** VM.
3. Disposable **Windows 10 Pro `22H2` (`19045`, x64)** VM (best-effort check).
4. Disposable **Windows 11 Pro/Enterprise (`22000+`, x64)** VM.
5. Disposable **Windows Server 2022 Desktop Experience** VM (plus negative preflight test on Server Core or simulated ARM64/legacy environment).
