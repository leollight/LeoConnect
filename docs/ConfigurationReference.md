# Configuration Reference (`1.0.0-stage2e`)

## 1. Backend Control Plane (`src/RemoteDesktop.Backend`)
Backend reads configuration from `appsettings.json`, `appsettings.<Environment>.json`, environment variables, and `deployment_settings` in PostgreSQL (`IEffectiveRelayService`).

| Key / Env Var | Default | Production Requirement / Notes |
|---|---|---|
| `ASPNETCORE_ENVIRONMENT` | `Production` (Linux unit) / `Development` | Non-Development environments enforce signing-key and TURN startup checks. |
| `REMOTEDESKTOP_DB` / `ConnectionStrings:DefaultConnection` | *(none)* | Required unless `Testing:UseInMemoryDatabase=true`. Supply least-privilege PostgreSQL role DSN. |
| `SESSION_SECRET` / `Security:SessionSecret` | *(none)* | Optional explicit secret (`>= 32` non-whitespace chars, no placeholders). Overrides file key when set. |
| `SESSION_SIGNING_KEY_PATH` / `Security:SessionSigningKeyPath` | `<ContentRoot>/App_Data/session-signing.key` | Production must point to a pre-provisioned `0600` key file if `SESSION_SECRET` is unset (auto-generation disabled outside Development). |
| `Security:AccessTokenLifetimeMinutes` | `60` | Short-lived JWT access token TTL. |
| `Security:RefreshTokenLifetimeDays` | `7` | Single-use rotated refresh token TTL with reuse detection. |
| `Security:DeviceTokenLifetimeMinutes` | `60` | ECDSA-authenticated device JWT TTL. |
| `Security:AuthRateLimitPermitCount` | `20` | Fixed-window limit per client IP on user auth endpoints. |
| `Security:DeviceAuthRateLimitPermitCount` | `60` | Fixed-window limit per client IP on device auth endpoints. |
| `Security:AuthRateLimitWindowSeconds` | `60` | Minimum `5` seconds. |
| `Sessions:CleanupIntervalSeconds` | `60` | Background sweep interval (`StaleSessionCleanupService`, minimum `5s`). |
| `Sessions:PendingAuthorisationTimeoutSeconds` | `300` | Expires abandoned `Created` / `AuthorisationPending` sessions (`>= 1s`). |
| `Sessions:SignallingConnectTimeoutSeconds` | `300` | Expires `Authorised` / `RelayConnecting` sessions that fail to connect (`>= 1s`). |
| `Sessions:OfflineActiveTimeoutSeconds` | `300` | Expires `Connected` / `Disconnected` sessions if Host stays non-`Online` (`>= 1s`). |
| `ReverseProxy:TrustLoopback` | `false` | Set `true` only when reverse proxy (Nginx) runs locally on loopback. |
| `ReverseProxy:KnownProxies` / `KnownNetworks` | `[]` | Restricts `X-Forwarded-For`/`X-Forwarded-Proto` processing to trusted proxy IPs/CIDRs. |
| `Cors:AllowedOrigins` | `[]` | Allowed SPA origins (`web/RemoteDesktop.WebDashboard`) in split-origin setups. |
| `Development:AllowUnconfiguredTurnForNonMediaStages` | `true` (Dev only) | Ignored outside Development; unconfigured TURN is a startup error in Production. |

## 2. Networking, STUN, Coturn TURN & Ports (`Relay`)
| Key | Default | Notes |
|---|---|---|
| `Relay:Host` | `""` | Public DNS name or IP of Coturn server (required in Production). |
| `Relay:Port` | `3478` | Primary TURN UDP/TCP listening port. |
| `Relay:TlsPort` | `null` (`5349` when fallback enabled) | Optional `turns:` port for TLS fallback. |
| `Relay:Transport` | `"udp"` | `udp`, `tcp`, or `tls`. |
| `Relay:EnableTcpFallback` | `false` | Appends `turn:<host>:<port>?transport=tcp` alongside UDP. |
| `Relay:EnableTlsFallback` | `false` | Appends `turns:<host>:<tlsPort>?transport=tcp`. |
| `Relay:Realm` | `"remotedesktop.local"` | Must match Coturn `realm`. |
| `Relay:RelayOnly` | `true` | Forces `IceTransportPolicy = RelayOnly` across SignalR candidate filtering and diagnostics. |
| `Relay:SharedSecret` | `""` | Server-only Coturn `static-auth-secret` (`>= 32` chars; time-limited HMAC credentials generated server-side, never persisted in client downloads). |
| `Relay:StunUrls` | `[]` | Optional `stun:`/`stuns:` URIs for non-RelayOnly (`All`) testing/diagnostics. |

## 3. Signing Key Handling & Emergency Bootstrap
- Live signing keys must **never** be committed to git or bundled into release archives.
- On Linux VPS (`deployment/vps/remotedesktop-backend.service.template`), keep `/etc/remotedesktop/server.env` mode `0600` (`root:remotedesktop`) and `session-signing.key` outside source trees with `0600` permissions.
- Existing `src/RemoteDesktop.Backend/App_Data/session-signing.key` in local workspaces is preserved by `ServerSecretProvisioner` (`FileMode.CreateNew` guard) and must never be overwritten.
- `ADMIN_PASSCODE` / `ADMIN_EMERGENCY_LOGIN_ENABLED=true` / `ADMIN_PASSCODE_EXPIRES_AT` exist solely for gated break-glass recovery without disabling MFA checks.

## 4. Windows Host Service, Agent & Installer
- **Portable/Machine Data:** `%ProgramData%\RemoteDesktop\` (DPAPI secrets & ECDSA device key under `HostSecrets\`, strict `SYSTEM` + `Administrators` NTFS ACLs; redacted logs under `Logs\`).
- **Installed Binaries:** `%ProgramFiles%\RemoteDesktop\Host\` (`RemoteDesktopHostService`, Session 0, `Tcpip` dependency, `AUTO_START`, SCM failure recovery `5s / 15s / 30s`, `RemoteDesktopInteractiveAgent` ONLOGON task).
- **Installer Manifest:** `asInvoker` UAC policy (`--version`, `--help`, `--status`, delegated `--start/--stop/--restart` never prompt for UAC).
- **Controller Workstation Trust:** `%LocalAppData%\RemoteDesktop\Controller\` stores workstation ECDSA P-256 keypair (DPAPI) and persistent `ControllerDeviceId`; untrusted additional workstations remain `PendingApproval` until approved by an Administrator.
