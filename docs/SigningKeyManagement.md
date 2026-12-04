# Signing Key Management (`session-signing.key` / `SESSION_SECRET`)

## 1. Purpose and Usage
`RemoteDesktop.Backend` loads a single cryptographic secret at startup through `ServerSecretProvisioner.LoadOrProvisionSigningKey` ([BackendOptions.cs](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/src/RemoteDesktop.Backend/Configuration/BackendOptions.cs)) and provides it via `LoadedSigningKey` ([Program.cs](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/src/RemoteDesktop.Backend/Program.cs)) to two security services:

1. **`JwtTokenService`:** Derives an HMAC-SHA256 signing key (`SymmetricSecurityKey`) used to issue and validate both administrator/user JWT bearer tokens and enrolled Windows host device JWT tokens.
2. **`TotpService`:** Protects stored TOTP MFA authenticator secrets and computes v2 salted HMAC-SHA256 digests for single-use MFA recovery codes.

## 2. Why `session-signing.key` Is Excluded From Distributable Source ZIPs
- `src/RemoteDesktop.Backend/App_Data/session-signing.key` is a **host-specific runtime secret** (on Windows, encrypted using `ProtectedData` with `DataProtectionScope.LocalMachine` entropy `RemoteDesktop.Backend.SessionSigningKey.v1`).
- It was inadvertently captured in an earlier Stage 2A.3 ZIP snapshot, and deliberately excluded (along with all `App_Data/`, `bin/`, and `obj/` paths) from Stage 2A.4 and subsequent release archives so runtime signing secrets are never distributed in source archives or installer payloads.
- The existing local key on the developer workstation remains preserved untouched at `src/RemoteDesktop.Backend/App_Data/session-signing.key`.

## 3. Resolution Priority, Safety Guarantees, and Fail-Closed Rules
`ServerSecretProvisioner.LoadOrProvisionSigningKey(configuration, contentRootPath, allowDevelopmentAutoGeneration)` enforces the following behavior:

1. **Environment / Secret Configuration Override:** Reads `Security:SessionSecret` or environment variable `SESSION_SECRET`. If present, validates that it is at least 32 characters, contains no control characters, and is not a placeholder (`CHANGE_ME`, `REPLACE_WITH`, `GENERATED_DURING`). Invalid configured values fail immediately rather than falling back to file generation.
2. **File Path Resolution:** Otherwise resolves `Security:SessionSigningKeyPath` / `SESSION_SIGNING_KEY_PATH`, defaulting to `<ContentRoot>/App_Data/session-signing.key`.
3. **Strict Preservation of Existing Keys:** If `session-signing.key` exists, `ServerSecretProvisioner` validates its length (`>= 32`), format, or Windows `DPAPI:` decryption. **Existing keys (valid or corrupted/unreadable) are never silently overwritten**, protecting active JWTs, TOTP secrets, and upgrade continuity.
4. **Environment-Gated Provisioning:**
   - **Production / Staging (`allowDevelopmentAutoGeneration == false`):** Fails closed with an `InvalidOperationException` if neither `SESSION_SECRET` nor an existing `session-signing.key` is provisioned.
   - **Development (`allowDevelopmentAutoGeneration == true`):** Safely generates 48 cryptographic random bytes (protected via DPAPI on Windows) using `FileMode.CreateNew` so concurrent startups cannot overwrite an existing key.

## 4. Production Setup
- Linux VPS deployments (`deployment/vps/deploy-backend.sh`) generate `SESSION_SECRET` into `/etc/remotedesktop/server.env` (`0640 root:remotedesktop`), outside the source repository and application publish folder.
- Windows deployments can supply `SESSION_SECRET` via protected service environment configuration, `Security:SessionSigningKeyPath` pointing to a machine-ACL-restricted directory, or `<ContentRoot>/App_Data/session-signing.key` protected by DPAPI `LocalMachine`.
- Never commit or archive `session-signing.key`, and never log `SESSION_SECRET`.
