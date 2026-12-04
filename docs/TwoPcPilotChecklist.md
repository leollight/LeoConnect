# Physical Two-PC Pilot Test Checklist (PC-A Host / PC-B Controller)

Execute on **two separate physical Windows 10/11 PCs**:
- **PC-A (Host):** Target machine running `Host\` (`RemoteDesktopHostService` + interactive Desktop Agent).
- **PC-B (Controller):** Administrator / Operator workstation running `Controller\RemoteDesktop.Controller.exe`.
- Replace `<BACKEND_URL>` with your staging/production HTTPS Backend URL. Do **not** use synthetic `Mock`/`Fake` substitutes during this pilot.

## Ordered Procedure
1. **Controller Install & Login (PC-B):** Extract `Controller\`, launch `RemoteDesktop.Controller.exe`, sign in with Admin account (+ MFA if enabled), confirm primary workstation trust becomes `Trusted` under **Settings & Trust**.
2. **Invitation Issuance (PC-B):** Open **Invitations & Pending**, create a single-use invitation (`StandardRemoteControl`, Unattended enabled, 30 min expiry), copy/transfer `enrolment-bootstrap.json` securely to PC-A.
3. **Host Install & Enrolment (PC-A, `[Administrator PowerShell]`):** Run `.\Host\RemoteDesktop.Host.Installer.exe --bootstrap .\enrolment-bootstrap.json --silent`. Verify `enrolment-bootstrap.json` was deleted automatically and `.\TestKit\Verify-WindowsHostInstall.ps1 -Action Check` reports `RUNNING`.
4. **Device & Trust Approval:** Confirm PC-A appears `Online` on PC-B (or approve manually if `AutoApprove=false`). Also test a second Controller/Viewer account to verify `PendingApproval` workstation trust blocks connections until approved in **Settings & Trust**.
5. **Permissions Check:** Grant a non-admin `Viewer` user `ViewScreen` (or `ViewAndAudio`) only, connect briefly, confirm keyboard/mouse input is rejected, then switch back to Admin/`StandardRemoteControl`.
6. **Session Establishment & Screen Capture:** Connect from PC-B to PC-A; confirm live desktop screen renders in Controller window and HUD (`F8` / diagnostics toggle) shows live decode FPS and resolution.
7. **Mouse, Keyboard, Multi-Monitor & DPI:** Move mouse to corners/taskbar, click buttons, scroll mouse wheel, type text + modifiers (`Ctrl+C`, `Alt+Tab`), drag window across multiple monitors (if attached), and verify pointer calibration under >100% Windows display scaling (e.g., 125%/150% DPI). Use `Ctrl+Alt+Pause` on PC-B to test keyboard grab release.
8. **Audio:** Play system audio on PC-A (e.g., browser video) and verify playback reaches PC-B clearly; test Controller Mute toggle (confirm microphone on PC-A remains off / blocked).
9. **Local Host Stop & Revoke:** On PC-A, click **Stop & Revoke Session** on the floating Host Agent banner while holding a key (`Shift`); confirm key releases cleanly on PC-A and PC-B disconnects with revocation message.
10. **Mid-Session Trust Revocation:** Reconnect from PC-B (operator workstation) and have another Admin revoke that Controller device or target Host device; verify active stream terminates immediately and subsequent connect attempts fail.
11. **Backend Restart Reconnection:** Start an active session, restart `remotedesktop-backend` on the server, verify SignalR + session recover cleanly without re-login.
12. **Host Restart Reconnection:** Run `.\Host\RemoteDesktop.Host.Installer.exe --restart` (`[Administrator PowerShell]` if not delegated) on PC-A; verify PC-A returns `Online` and accepts a new session cleanly.

## Pilot Test Results Record
| # | Test Area | Result (`PASS` / `FAIL` / `NOT RUN` / `BLOCKED`) | Tester Notes / Observed Diagnostics |
|---:|---|---|---|
| 1 | Host install & consumed bootstrap cleanup | | |
| 2 | Controller install & sign-in | | |
| 3 | Device enrolment & ECDSA identity | | |
| 4 | Controller & device trust approval | | |
| 5 | Single-use invitation generation & expiry | | |
| 6 | User authentication & MFA (if enabled) | | |
| 7 | Permission enforcement (`StandardRemoteControl` vs `Viewer`) | | |
| 8 | Session establishment & authorization | | |
| 9 | Live desktop screen capture rendering | | |
| 10 | Mouse movement, clicks & scroll wheel | | |
| 11 | Keyboard typing & modifier combinations | | |
| 12 | Audio playback loopback & mute toggle | | |
| 13 | Multi-monitor switching / spanning | | |
| 14 | Windows DPI scaling (>100%) accuracy | | |
| 15 | Revoke trust during active session | | |
| 16 | Host Agent **Stop & Revoke Session** | | |
| 17 | Reconnection after Backend restart | | |
| 18 | Reconnection after Host service restart | | |
| 19 | General network interruption & recovery | | |
