# Leo Connect (`1.1.0-universal`)

RemoteDesktop / Leo Connect solution using the **One Universal Host Application** architecture.

## Key Features (`1.1.0-universal`)
- **Universal Host Application**: One standard Windows Host Agent and installer (`LeoConnectHost-Setup.exe`) used across all computers — no per-invitation Host executable builders.
- **Connection Invitations**: Time-limited, usage-limited, revocable server-enforced invitations generated from Administrator and Controller desktop apps.
- **Controller Onboarding & Activation**: Website download flow, Administrator-issued activation keys, initial Host credits, and verified email changes.
- **People & Accounts Management**: Account listings with credit balances, transaction history, direct credit issuance with email notifications, and separated Controller-owned Hosts.
- **Host-Credit Wallet & Redemption Codes**: Transactional credit ledger, single-use random redemption codes, idempotent consumption on qualifying connections, and zero-balance enforcement.
- **Real-Time Host Presence**: Live presence resolution with stale-session cleanup and startup reconciliation so only genuinely connected Hosts show as online.
- **Security & 2FA**: Optional/enforced TOTP 2FA, recovery codes, device approvals, audit logs, and zero-secret configuration templates.

## Repository Layout
- `RemoteDesktop.sln` — .NET solution file
- `src/RemoteDesktop.Backend/` — ASP.NET Core backend API, SignalR hubs, EF Core PostgreSQL/SQLite migrations, and hosted Web Dashboard static bundle (`wwwroot/`)
- `src/RemoteDesktop.Controller/` — Windows WPF Controller / Administrator desktop application
- `src/RemoteDesktop.Host.Service/` & `src/RemoteDesktop.Host.Agent/` — Universal Windows Host service and agent
- `src/RemoteDesktop.Host.Installer/` & `src/RemoteDesktop.Controller.Installer/` — Standard Windows installers
- `src/RemoteDesktop.Shared/`, `src/RemoteDesktop.Security/`, `src/RemoteDesktop.Protocol/`, `src/RemoteDesktop.Media/` — Shared contracts, security, protocol, and media libraries
- `web/RemoteDesktop.WebDashboard/` — React + TypeScript web dashboard source
- `tests/` — Unit and Windows integration tests
- `deployment/`, `installer/`, `scripts/`, `docs/` — Deployment templates, packaging scripts, and architecture docs

## Compiled Installers & Distribution
Large compiled binaries (`.exe`, `.zip`) are excluded from Git commits and published under **GitHub Releases**:
- [`v1.1.0-universal`](https://github.com/leollight/LeoConnect/releases/tag/v1.1.0-universal) — contains `LeoConnectHost-Setup.exe` and `LeoConnect-1.1.0-Universal-Windows-Distribution.zip`
