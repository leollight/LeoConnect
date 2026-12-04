# Stage 2A — Windows Screen Capture Implementation & Testing

## Implemented Capture Providers (`RemoteDesktop.Media`)
`RemoteDesktop.Media` multi-targets `net10.0` (cross-platform contracts, relay policy, `CaptureManager`) and `net10.0-windows10.0.19041.0` (native Windows capture engines under `src/RemoteDesktop.Media/Windows/`):

1. **`WindowsGraphicsCaptureProvider` (Primary on Windows 10 2004+ / Windows 11):**
   - Uses `RoGetActivationFactory` + `IGraphicsCaptureItemInterop::CreateForMonitor` (`HMONITOR`) to bind to the selected monitor.
   - Creates a free-threaded `Direct3D11CaptureFramePool` (`B8G8R8A8UIntNormalized`) backed by `ID3D11Device`, cleans up partial COM/WinRT allocations on initialization failures, enforces cancellation checks mid-initialization, and synchronizes all D3D11 readback/recreate operations against `DisposeAsync` under `_disposeLock`.
   - Copies GPU textures through a reusable `D3D11_USAGE_STAGING` texture (`D3D11CaptureHelper`) with single-copy buffer population, pointer/pitch/dimension (`<= 16384`) validation, and 32bpp format normalization (`B8G8R8A8`, `B8G8R8X8`, `R8G8B8A8`; rejecting HDR/unsupported formats cleanly). Distinguishes unlocked monitor removal (`GraphicsCaptureItem.Closed` -> `"Reinitializing"`) from locked/secure desktop (`CaptureSessionUnavailableException`).
2. **`DxgiDesktopDuplicationProvider` (Fallback Provider):**
   - Enumerates DXGI adapters (`CreateDXGIFactory1` -> `EnumAdapters1` -> `EnumOutputs`) matching the selected monitor's `HMONITOR`, binds `IDXGIOutput1::DuplicateOutput`, and reads updated desktop surfaces via `AcquireNextFrame` / `ReleaseFrame` under `_syncLock`.
   - Returns `null` on `DXGI_ERROR_WAIT_TIMEOUT` to avoid CPU spinning, treats `DXGI_ERROR_ACCESS_LOST` / `DXGI_ERROR_MODE_CHANGE_IN_PROGRESS` as transient reinitialization when the interactive desktop remains unlocked (and `CaptureSessionUnavailableException` when locked or receiving `DXGI_ERROR_SESSION_DISCONNECTED` / `E_ACCESSDENIED`), and releases COM objects safely on failure.
3. **`CaptureManager` & `Win32MonitorEnumerator`:**
   - `CaptureManager.SelectCaptureProviderAsync` disposes failed providers cleanly and preserves `CaptureSessionUnavailableException` if initialization fails due to a locked or unavailable desktop instead of masking it as `PlatformNotSupportedException`.
   - `Win32MonitorEnumerator` enables Per-Monitor V2 DPI awareness before enumerating active displays via `EnumDisplayMonitors` + `GetMonitorInfoW` (ordered primary monitor first) and checks `OpenInputDesktop` so locked or `Winlogon` / `Screen-saver` desktops are detected safely without attempting secure-desktop capture.

## Interactive Host Agent & Controller Milestone Wiring
- **`RemoteDesktop.Host.Agent`:** Enumerates monitors, runs local capture diagnostics (`Start Local Capture Test` in `MainWindow`), and during an authorised `ViewScreen` session serializes capture stop/restart under `_captureLifecycleLock` so prior loops/channels stop completely before replacement starts. Revokes capture immediately on `SessionLogoff` or IPC disconnect, validates `SessionRevocationCommand` session IDs, reuses backing arrays for JPEG encoding (`<= 120,000` raw bytes), and uses capacity-1 `DropOldest` bounded channels for IPC frames and throttled diagnostics so slow IPC never blocks capture.
- **`RemoteDesktop.Host.Service` -> `SignallingHub` -> `RemoteDesktop.Controller`:** Host Service validates `frame.SessionId` against the currently authorised `ViewScreen` session and forwards via a bounded capacity-1 `DropOldest` channel so WAN/SignalR latency never blocks the Named Pipe read loop. `SignallingHub` restricts `ForwardCapturedFrame` / `ForwardCaptureDiagnostics` strictly to the authenticated `HostDevice` of that session (`512,000`-byte SignalR message ceiling, `160,000`-char Base64 limit), verifies active `ViewScreen` permission on both session initiation and live frames, restricts `SubscribeControlEvents` to `Admin`, and `SessionClient` + `MainWindow` filter frames/diagnostics by `ActiveSessionId` and monotonic `FrameNumber`.
- **Honest Stage Scope:** Video codecs (H.264/HEVC), WASAPI audio, Win32 `SendInput`, and WebRTC media transport over TURN remain intentionally unimplemented until Stage 2B/3.

## Testing Instructions on Windows 10/11
1. Build and run automated unit + integration tests:
   ```powershell
   dotnet test RemoteDesktop.sln
   ```
2. Local interactive Host Agent capture test:
   - Run `RemoteDesktop.Host.Agent.exe` in an unlocked desktop session, select a monitor and FPS, and click **Start Local Capture Test**. Verify the live desktop preview, resolution, provider (`WindowsGraphicsCapture` or `DxgiDesktopDuplication`), and FPS.
   - Lock the workstation (`Win+L`) and unlock it; verify capture pauses safely during lock (`SessionUnavailable`) and resumes cleanly after unlock.
   - Change display resolution or attach/detach a second monitor; verify resolution updates cleanly without crashing or leaking memory.
3. End-to-end Host-to-Controller Stage 2A capture milestone:
   - Start Backend + Host Service + Host Agent + Controller, connect an unattended session from `RemoteDesktop.Controller.exe`, and verify live captured host frames appear in the Controller preview panel.
