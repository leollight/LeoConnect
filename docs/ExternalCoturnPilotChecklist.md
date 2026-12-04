# External Coturn Pilot Test Checklist (`RelayOnly` Enforcement)

## 1. Secure Configuration Without Exposing TURN Secrets
- On the Backend server (`/etc/remotedesktop/server.env`, mode `0600`), set `Relay__Host`, `Relay__Port=3478`, `Relay__Realm`, `Relay__RelayOnly=true`, and your 32+ char `Relay__SharedSecret` matching Coturn `static-auth-secret`.
- **Do NOT pass your Coturn `SharedSecret` directly on an interactive command line** if shell history persistence is enabled. Instead, populate variables cleanly inside your current session using `Read-Host -AsSecureString`:
  ```powershell
  $secTurn = Read-Host -Prompt "Enter Coturn shared secret (input masked)" -AsSecureString
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secTurn)
  try { $env:COTURN_TEST_SECRET = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
  $env:COTURN_TEST_HOST = "turn.your-domain.example"
  ```
- Remember to clear `$env:COTURN_TEST_SECRET = $null` (and `Remove-Item Env:\COTURN_TEST_SECRET`) when finished. Never paste TURN secrets into chat, screenshots, or tickets.

## 2. How to Distinguish Direct ICE vs Relayed (`TURN`) Connections
Never assume TURN relay worked solely because Coturn port `3478` answered TCP/DNS! Confirm the nominated WebRTC ICE pair specifically shows **`relay`**:
1. In the WPF Controller remote session Diagnostics HUD (toggle HUD visibility), check the **ICE / Candidate Pair** field:
   - **Relayed (EXPECTED when `RelayOnly=true`):** `Local=relay ... | Remote=relay ...` (transport `udp`, `tcp`, or `tls`) and selected relay IP belongs to your Coturn VPS, not either PC's LAN/ISP IP.
   - **Direct / Reflexive (UNEXPECTED if `RelayOnly=true`):** `Local=host` or `Local=srflx` / `Remote=host` or `Remote=srflx`. This means peer-to-peer connectivity bypassed TURN; fail the `RelayOnly` check immediately.
2. You can also query `GET /api/sessions` (or **Sessions** view in Controller) to confirm `Media Path` / `SelectedCandidateType = "relay"`.

## 3. Pre-Flight & Separate-Network Test Steps
1. Verify DNS and port reachability from PC-A and PC-B using the non-destructive kit:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Run-UserValidationKit.ps1 -CoturnHost "turn.your-domain.example" -CoturnPort 3478
   ```
2. Put **PC-A (Host)** on Network A (e.g., corporate/home LAN) and **PC-B (Controller)** on an isolated Network B (e.g., mobile hotspot / separate ISP VPN).
3. *(Recommended strict isolation check):* Verify UDP ports between PC-A and PC-B direct WAN IPs are blocked/NATed so only Coturn relay (`3478` UDP/TCP or `5349` TLS) can bridge media.
4. Run optional automated Coturn verification from source if .NET 10 SDK is present (with `$env:COTURN_TEST_HOST` & `$env:COTURN_TEST_SECRET` set only in memory):
   ```powershell
   .\TestKit\Verify-CoturnMediaPaths.ps1
   ```
5. Connect live with `Controller\RemoteDesktop.Controller.exe` to PC-A and complete the table below:

| Check | Expected | Result (`PASS`/`FAIL`/`NOT RUN`) | Notes / HUD Candidate Pair |
|---|---|---|---|
| External Coturn DNS & port availability | Port `3478` (`5349` if TLS) responds | | |
| Ephemeral time-limited credential auth | Backend issues HMAC TURN creds; Coturn accepts `ALLOCATE` | | |
| Separate networks + `RelayOnly=true` | HUD reports `local=relay` & `remote=relay` | | |
| Live desktop VP8 video over TURN | Smooth rendering, non-zero relay bitrate & FPS | | |
| Audio loopback over TURN | Clear playback, mute works cleanly | | |
| Keyboard & mouse input over TURN session | Cursor/clicks/typing responsive | | |
| Temporary network drop & ICE/SignalR recovery | Toggle hotspot/Wi-Fi briefly; stream recovers cleanly | | |
| TURN failure diagnostics | Stop Coturn briefly -> Controller surfaces relay failure cleanly without hang/crash | | |
