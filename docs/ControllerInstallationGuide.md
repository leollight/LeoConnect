# Controller Installation & Onboarding Guide (`1.1.0-universal`)

All Controllers use the **same standard Windows Controller desktop application** (`LeoConnect.Controller.Installer.exe`).

## 1. Obtaining the Official Controller Package
- **Website Download:** Open `https://<your-domain>/download/controller` (or the Welcome page's **Download Controller Installer** button) to download `LeoConnect-Controller-Setup.zip` (strictly separate from Host invitations — contains zero Host tokens or `.rdinvite` handoff files).
- **Distribution Bundle:** Run `Install-LeoConnect.cmd` or `ControllerSetup\LeoConnect.Controller.Installer.exe` (or portable `Controller\LeoConnect.Controller.exe`).
- **Development Build SmartScreen Notice:** Until signed with a commercial OV/EV Authenticode certificate, Windows SmartScreen may warn on first launch. Verify SHA-256 hashes against `controller-package-manifest.json` or `Checksums\SHA256SUMS.txt` before proceeding.

## 2. Activation, Sign-In, Remember Me & Email 2FA
1. Launch **Leo Connect** (`LeoConnect.Controller.exe`).
2. Enter your platform server HTTPS address (for example `https://rdp.your-domain.example`).
3. Choose your account option:
   - **Activate Controller with Activation Key:** Enter the Administrator-issued activation key (`ACT_...`), your username, display name, email address, and password. Your account and initial Host-credit allocation are created transactionally.
   - **Sign In:** Enter your email and password. Optionally tick **Remember Me** to keep your session signed in across restarts using a Windows DPAPI–encrypted refresh token (your plaintext password is never stored on disk).
   - **Optional Email 2FA:** Enable or disable 6-digit email verification codes anytime in **My Profile -> Account Security**.
4. Your first Controller workstation is automatically trusted (`Trusted`) so you can manage your own Hosts immediately without waiting for an Administrator to be online.

## 3. Managing Host Credits, Invitations & Your Hosts
- **Host Credits:** Open **My Profile** to inspect your live Host-credit balance, view your credit transaction ledger, or redeem Administrator-issued single-use `CRD_...` credit codes. Exactly 1 credit is deducted only after a qualifying remote session actually reaches `Connected` (failed/cancelled attempts and invitation generation never deduct credits).
- **Generate Connection Invitation:** Click **Generate Invitation**, set expiry date/time, connection limit (`TotalConnections` or `SimultaneousUsers`), single-use or reusable policy, and access permissions (`ViewScreen`, `ControlMouse`, `ControlKeyboard`, `ClipboardAccess`, `FileTransfer`, `AudioAccess`), then click **Copy & Share Link**.
- **Autonomous Host Management:** Approve, reject, suspend, unsuspend, rename, revoke, and adjust permissions (within the Host-owner consent ceiling) for your own Hosts directly from **Computers** without requiring an Administrator online.

## 4. Network Visibility & Privacy
- Authorized Controllers can see genuine Host availability (`Last Connected`, `Last Disconnected`, `Last Seen`) and the current **Public IP** of their own authorized Hosts, plus live connection mode (Direct WebRTC vs TURN Relay), FPS, RTT, and packet loss.
- Private LAN IPs, other Controllers' IPs, proxy headers, internal TURN relay details, and network history remain strictly Administrator-only.
