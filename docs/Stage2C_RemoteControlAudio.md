# Stage 2C — Authorised Remote Keyboard, Mouse and System Audio

**Status:** **In Progress** *(Automated unit & multi-endpoint loopback integration suite passing; physical two-PC / live Windows interactive desktop hardware & external Coturn verification pending)*

---

## 1. Permission Bundle, Consent & Audit Architecture

To avoid repetitive per-capability prompts while preserving server-side least-privilege enforcement:

- **Unified Permission Bundle (`src/RemoteDesktop.Contracts/Permissions/PermissionContracts.cs`):**
  - `DevicePermissionBundles.StandardRemoteControl` combines `ViewScreen | ControlMouse | ControlKeyboard | AudioAccess`.
  - `DevicePermissionBundles.ViewAndAudio` provides read-only viewing + audio (`ViewScreen | AudioAccess`) without input control.
  - Existing granular `DevicePermission` flags remain enforced independently on the ASP.NET Core Backend (`Viewer` accounts are denied mouse/keyboard control) and `DevicePermission.Microphone` is explicitly excluded from standard remote control bundles.
- **Session Contract (`src/RemoteDesktop.Contracts/Sessions/SessionContracts.cs`):**
  - `SessionDto` exposes `GrantedPermissions` (`DevicePermission`) populated from verified session permissions on `RequestSession`, `GetSession`, and `TransitionSession`.
- **Transparent Consent & No Covert Surveillance:**
  - Remote sessions do **not** require a pre-session interactive popup before control starts, **except** microphone capture remains blocked (`AudioCapturePolicyGuard` in `src/RemoteDesktop.Media/Audio/AudioPipeline.cs`) unless a separate explicit permission & consent workflow exists.
  - The interactive Host Agent (`RemoteDesktop.Host.Agent`) displays a persistent visible **`ActiveControlBanner`** whenever a session is active, alongside a prominent **Stop & Revoke Session** button (`RequestLocalStopAndRevokeAsync`) that immediately revokes input locally, notifies the Backend via `RequestLocalHostSessionRevoke`, transitions the session to `Revoked` in PostgreSQL/EF Core, records a `LocalHostRevokedSession` audit entry, and broadcasts `SessionRevoked`.

---

## 2. Backend Signalling Validation, Anti-Replay & Auditing

- **Contracts (`src/RemoteDesktop.Contracts/Input/RemoteInputContracts.cs`):**
  - `RemoteInputEventDto`, `RemoteControlStateDto`, `RemoteInputDiagnosticsDto`, `RemoteInputEventKind`, `RemoteMouseButton`, `RemoteInputModifiers`, `AudioCaptureSourceKind`.
- **Server-Side Tracking & Validation (`src/RemoteDesktop.Backend/Services/BackendServices.cs` & `Hubs/SignallingHub.cs`):**
  - `SignallingConnectionTracker` enforces per-session validation (`TryValidateAndRecordRemoteInput`, `ClearRemoteInputState`, `ShouldRecordThrottledAudit`).
  - `SignallingHub.ForwardRemoteInput` verifies `ControllerUser` participation and live session permissions, validates payload bounds, enforces strictly monotonic anti-replay sequences and a 240 events/sec rate limit (exempting `KeyUp`, `MouseButtonUp`, and `ReleaseAll` so held-key/button releases are never dropped), and records throttled `InputPermissionDenied` security audit events.
  - `SignallingHub.ReportRemoteControlState` records `ControlSessionStarted` / `ControlSessionStopped` audit events.
  - `SignallingHub.ReportRemoteInputDiagnostics` forwards input/audio diagnostics without logging keystrokes.

---

## 3. Keyboard & Mouse Injection Architecture

- **Coordinate Mapping (`src/RemoteDesktop.Media/Input/DesktopCoordinateMapper.cs`):**
  - Maps WPF Controller viewport coordinates across `Stretch.Uniform` letterboxing and multi-monitor virtual-desktop offsets/DPI scaling to Win32 `SendInput` normalized virtual-desktop coordinates (`[0..65535]`).
- **Session-Guarded Input Engine (`src/RemoteDesktop.Media/Input/RemoteInputEngine.cs`):**
  - `RemoteInputSessionGuard` wraps a mockable `IWin32InputExecutor` with session binding, anti-replay sequence verification, rate limiting, a bounded `Channel` (`DropOldest` for moves while executing releases synchronously), desktop accessibility verification, and deterministic `ReleaseAllHeldInputs` on disconnect, session replacement, lock screen, or revocation.
- **Isolated Interactive Win32 Injector (`src/RemoteDesktop.Media/Windows/Win32SendInputExecutor.cs` & `src/RemoteDesktop.Host.Agent/InteractiveSessionManager.cs`):**
  - **Session 0 Isolation:** `RemoteDesktop.Host.Service` never calls `SendInput` directly. It forwards validated commands (`ReceiveRemoteInput`) over HMAC-SHA256-signed Named Pipe IPC (`AgentIpcMessageType.RemoteInputCommand`) to `RemoteDesktop.Host.Agent` running in the interactive user session.
  - `Win32SendInputExecutor` rejects execution in Session 0 (`Process.SessionId == 0`) or when `Win32MonitorEnumerator.IsInputDesktopAvailable()` reports an inaccessible desktop (`Winlogon` / UAC secure desktop / Screen-saver / locked workstation), returning an accurate inaccessible status via `AgentIpcMessageType.RemoteInputStatus`.
  - Supports **Windows 10 (1809+ / SDK `net10.0-windows10.0.19041.0`) and Windows 11 x64**.

---

## 4. WebRTC System Audio Pipeline & Codec Choice

- **Audio Codec Choice & Licensing:**
  - Uses **`SIPSorcery` 10.0.17** (`BSD-3-Clause`) with **`AudioEncoder(includeLinearFormats: false, includeOpus: true)`**, backed by **Concentus 2.2.2 (`BSD-3-Clause`)** — pure managed .NET Opus at **48 kHz mono, 20 ms frames (`960` samples, dynamic RTP PT `111`)**.
  - **Justification:** Reuses the existing single WebRTC stack (no second stack or native GPL/LGPL runtime binaries), compatible with self-contained Windows x64 installers, with built-in float/PCM16 downmix and 44.1/48 kHz resampling (`OpusAudioCodecAdapter`).
- **WASAPI Endpoints & Jitter Buffering (`src/RemoteDesktop.Media/Audio/AudioPipeline.cs` & `src/RemoteDesktop.Media/Windows/WasapiAudioEndpoints.cs`):**
  - `WasapiLoopbackCaptureSource` captures Host system playback audio via CoreAudio COM interop (`AUDCLNT_STREAMFLAGS_LOOPBACK` on `eRender` / `eConsole`), never microphone capture (`AudioCapturePolicyGuard`).
  - `WasapiAudioPlaybackSink` renders decoded Controller audio and detects `AUDCLNT_E_DEVICE_INVALIDATED` for non-fatal device-change recovery without tearing down WebRTC video.
  - `BoundedAudioJitterBuffer` (max 12 frames) handles clock-drift overrun drops and RTP sequence-gap silence concealment with **zero disk persistence**.
- **WebRTC Media Integration (`WebRtcHostMediaSession.cs` & `WebRtcControllerMediaSession.cs`):**
  - Negotiates bidirectional Opus RTP `MediaStreamTrack`, supports `SetAudioEnabled` / `SetAudioPlaybackEnabled` mute toggles, tracks RTP sequence gaps, recovers capture/render interruptions, and disposes endpoints immediately on teardown.

---

## 5. WPF Controller Controls & Focus Safety

- `src/RemoteDesktop.Controller/Services/SessionClient.cs` & `MainWindow.xaml` / `MainWindow.xaml.cs`:
  - Tracks `ActiveSessionPermissions` on the session client.
  - Adds toolbar controls for **Start/Stop Control**, red **STOP CONTROL**, **Audio: On/Off**, permission/audio status bar, `RemoteControlWarningBanner`, and `HudAudioControlText`.
  - Forwards keyboard and mouse events from the remote viewport with `Ctrl+Alt+Pause` emergency release and automatic `ReleaseAll` on window focus loss, deactivation, or close.

---

## 6. Verification Status & Scope

All builds and automated tests were verified cleanly after the final edit:

- **Solution Builds (`RemoteDesktop.sln`):** `Debug` and `Release` built with **0 warnings, 0 errors**.
- **Automated Test Matrix (11 targets):**
  - `RemoteDesktop.Contracts.Tests`: **3 passed, 0 failed, 0 skipped**
  - `RemoteDesktop.Security.Tests`: **36 passed, 0 failed, 0 skipped** (includes 7 unit tests in `Stage2CInputAndAudioTests.cs`)
  - `RemoteDesktop.Backend.Tests`: **24 passed, 0 failed, 1 skipped** (`RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd`)
  - `Stage2CRemoteControlAudio`: **2 passed, 0 failed, 0 skipped** (`EndToEndInput_SignalRAndSignedAgentIpc_EnforcesPermissionsStopsOnLocalRevokeAndAudits`, `EndToEndWebRtcAudioAndVideo_OpusPlaybackMuteInterruptionAndDisposal_WorkOverLoopback`)
  - `Stage2B5Resilience`: **6 passed, 0 failed, 0 skipped**
  - `CoturnIcePaths`: **5 passed, 0 failed, 0 skipped**
  - `CoturnLive`: **0 passed, 0 failed, 1 skipped** (`LiveExternalCoturn_SeparateNetwork_OptInVerification`)
  - `WebRtcMedia`: **5 passed, 0 failed, 0 skipped**
  - `WebRtcSignalling`: **3 passed, 0 failed, 0 skipped**
  - `MultiEndpoint`: **7 passed, 0 failed, 0 skipped**
  - `WindowsSecurityAndHostIntegrationTests`: **63 passed, 0 failed, 2 skipped** (`HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract`, `ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame`)
- **Automated vs Pending Hardware Scope:**
  - Automated Stage 2C tests use `FakeIntegrationInputExecutor` (`IWin32InputExecutor`), `FakePlaybackLoopbackAudioSource` (`IAudioCaptureSource`), and `FakeAudioPlaybackSink` (`IAudioPlaybackSink`) so CI/loopback runs never inject live OS keystrokes/mouse clicks or depend on physical audio hardware.
  - Real hardware `SendInput` across multi-monitor DPI layouts, UAC/lock-screen desktop transitions, live WASAPI audio hardware capture/playback, Windows SCM service lifecycle, and external Coturn TURN relay across separate networks remain pending physical two-PC verification.
