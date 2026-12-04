# Uninstallation Guide

## 1. Standard Windows Uninstallation (Settings / Control Panel)
The unattended Host installer registers a standard Windows Add/Remove Programs entry (`RemoteDesktop Unattended Host`).
1. Open **Windows Settings -> Apps -> Installed apps** (or `appwiz.cpl`).
2. Select **RemoteDesktop Unattended Host** and click **Uninstall**.
3. Approve the standard Windows UAC elevation prompt.

## 2. Command-Line / Silent Uninstallation
From an elevated PowerShell prompt:
- **Standard uninstall** (stops and removes `RemoteDesktopHostService`, stops `RemoteDesktop.Host.Agent`, removes scheduled logon task, removes `%ProgramFiles%\RemoteDesktop\Host`, removes ARP registry entry, preserves logs/config):
  ```powershell
  & "$env:ProgramFiles\RemoteDesktop\Host\RemoteDesktop.Host.Installer.exe" --uninstall --silent
  ```
- **Full purge uninstall** (also deletes `%ProgramData%\RemoteDesktop`, including the DPAPI-protected ECDSA device private key and logs):
  ```powershell
  & "$env:ProgramFiles\RemoteDesktop\Host\RemoteDesktop.Host.Installer.exe" --uninstall --purge --silent
  ```

## 3. Revoking the Device on the Control Plane
Uninstalling the Host software stops local connectivity, and revoking the device in the Admin Dashboard (**Devices -> Revoke**) additionally marks the device and its ECDSA public keys as revoked in PostgreSQL and terminates any active sessions.

## 4. Uninstalling the Windows Controller
`RemoteDesktop.Controller` is portable and requires no Windows service. Delete the extracted `Controller` folder and, if desired, remove `%LOCALAPPDATA%\RemoteDesktop\controller-config.json`.
