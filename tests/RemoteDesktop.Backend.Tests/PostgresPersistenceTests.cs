using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class PostgresFactAttribute : FactAttribute
{
    public PostgresFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("REMOTEDESKTOP_TEST_PG")))
        {
            Skip = "Real PostgreSQL integration test skipped because REMOTEDESKTOP_TEST_PG is not set. Set REMOTEDESKTOP_TEST_PG to a local PostgreSQL admin/test connection string to execute against PostgreSQL.";
        }
    }
}

public sealed class UnreachablePostgresTestFactory : WebApplicationFactory<Program>
{
    private readonly string _connectionString;

    public UnreachablePostgresTestFactory(string connectionString)
    {
        _connectionString = connectionString;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, cfg) =>
        {
            cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Testing:UseInMemoryDatabase"] = "false",
                ["ConnectionStrings:DefaultConnection"] = _connectionString,
                ["Security:SessionSecret"] = "test-signing-key-with-more-than-32-characters-0123456789",
                ["Relay:Host"] = "turn.test.local",
                ["Relay:Port"] = "3478",
                ["Relay:Transport"] = "udp",
                ["Relay:Realm"] = "turn.test.local",
                ["Relay:SharedSecret"] = "0123456789abcdef0123456789abcdef",
                ["Development:AllowUnconfiguredTurnForNonMediaStages"] = "true"
            });
        });
    }
}

public sealed class RealPostgresBackendFactory : WebApplicationFactory<Program>
{
    private readonly string _connectionString;

    public RealPostgresBackendFactory(string connectionString)
    {
        _connectionString = connectionString;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, cfg) =>
        {
            cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Testing:UseInMemoryDatabase"] = "false",
                ["ConnectionStrings:DefaultConnection"] = _connectionString,
                ["Security:SessionSecret"] = "postgres-restart-test-signing-key-more-than-32-chars-012345",
                ["Security:AuthRateLimitPermitCount"] = "200",
                ["Security:DeviceAuthRateLimitPermitCount"] = "200",
                ["Security:RequireEmailVerification"] = "false",
                ["Security:EnforceTwoFactorOnLogin"] = "true",
                ["Relay:Host"] = "turn.test.local",
                ["Relay:Port"] = "3478",
                ["Relay:Transport"] = "udp",
                ["Relay:Realm"] = "turn.test.local",
                ["Relay:SharedSecret"] = "0123456789abcdef0123456789abcdef",
                ["Development:AllowUnconfiguredTurnForNonMediaStages"] = "true"
            });
        });
    }
}

public sealed class PostgresPersistenceTests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public void DatabaseDiagnosticsHelper_ResolvesConnectionString_WithoutFallingBackToCommittedSecrets()
    {
        var previousEnv = Environment.GetEnvironmentVariable("REMOTEDESKTOP_DB");
        try
        {
            Environment.SetEnvironmentVariable("REMOTEDESKTOP_DB", "Host=localhost;Port=5432;Database=env_db;Username=rdp_app;Password=EnvOnlyValue");

            // Empty string in appsettings.json ("DefaultConnection": "") must still allow REMOTEDESKTOP_DB fallback
            var configWithBlankDefault = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:DefaultConnection"] = ""
                })
                .Build();
            Assert.Equal(
                "Host=localhost;Port=5432;Database=env_db;Username=rdp_app;Password=EnvOnlyValue",
                DatabaseDiagnosticsHelper.ResolveConnectionString(configWithBlankDefault));

            // Explicit non-empty DefaultConnection overrides REMOTEDESKTOP_DB
            var configWithExplicit = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:DefaultConnection"] = "Host=db.prod;Port=5432;Database=rdp_prod"
                })
                .Build();
            Assert.Equal(
                "Host=db.prod;Port=5432;Database=rdp_prod",
                DatabaseDiagnosticsHelper.ResolveConnectionString(configWithExplicit));
        }
        finally
        {
            Environment.SetEnvironmentVariable("REMOTEDESKTOP_DB", previousEnv);
        }
    }

    [Fact]
    public void DatabaseDiagnosticsHelper_ScrubsPasswordsAndSecrets_FromErrorStrings()
    {
        var ex = new InvalidOperationException(
            "Failed with Host=localhost;Port=5432;Username=postgres;Password=SuperSecretPgPass123!;Pwd=SecondSecret!;Url=postgresql://rdpuser:UriSecret99@db.local:5432/rdp");

        var scrubbed = DatabaseDiagnosticsHelper.SanitizeExceptionMessage(ex);

        Assert.DoesNotContain("SuperSecretPgPass123!", scrubbed);
        Assert.DoesNotContain("SecondSecret!", scrubbed);
        Assert.DoesNotContain("UriSecret99", scrubbed);
        Assert.Contains("Password=[REDACTED]", scrubbed);
        Assert.Contains("Pwd=[REDACTED]", scrubbed);
        Assert.Contains("postgresql://rdpuser:[REDACTED]@db.local:5432/rdp", scrubbed);
    }

    [Fact]
    public async Task HealthAndSetupEndpoints_Return503WithoutLeakingCredentials_WhenPostgresIsUnreachable()
    {
        const string sentinelSecret = "UnreachableSentinelPassword#2026!";
        var unreachableConn = $"Host=127.0.0.1;Port=1;Database=rdp_missing;Username=rdp_test;Password={sentinelSecret};Timeout=1;CommandTimeout=1";

        await using var factory = new UnreachablePostgresTestFactory(unreachableConn);
        using var client = factory.CreateClient();

        var healthRes = await client.GetAsync("/api/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, healthRes.StatusCode);
        var healthBody = await healthRes.Content.ReadAsStringAsync();
        Assert.DoesNotContain(sentinelSecret, healthBody);
        Assert.Contains("\"databaseReady\":false", healthBody);

        var setupRes = await client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin@remotedesktop.local",
            "Primary Admin",
            "AdminPassphrase#2026"));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, setupRes.StatusCode);
        var setupBody = await setupRes.Content.ReadAsStringAsync();
        Assert.DoesNotContain(sentinelSecret, setupBody);
        Assert.Contains("database_unavailable", setupBody);
    }

    [PostgresFact]
    public async Task RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd()
    {
        var adminBaseConn = Environment.GetEnvironmentVariable("REMOTEDESKTOP_TEST_PG")!;
        var dbName = $"rdp_stage2a2_{Guid.NewGuid():N}"[..28];

        var adminBuilder = new NpgsqlConnectionStringBuilder(adminBaseConn);
        var testDbBuilder = new NpgsqlConnectionStringBuilder(adminBaseConn)
        {
            Database = dbName
        };
        var testDbConn = testDbBuilder.ConnectionString;

        await using (var adminConn = new NpgsqlConnection(adminBuilder.ConnectionString))
        {
            await adminConn.OpenAsync();
            await using var createCmd = adminConn.CreateCommand();
            createCmd.CommandText = $"CREATE DATABASE \"{dbName}\";";
            await createCmd.ExecuteNonQueryAsync();
        }

        try
        {
            string? revocableAdminJwt;
            string? usedRecoveryCode;
            string? liveTotpSecret;
            string? operatorAccessToken;
            Guid deviceId;
            Guid sessionId;
            string? deviceAccessToken;
            byte[]? devicePrivKey;

            // --- Phase 1: Boot Backend Instance 1, run EF Core Migrations, verify schema & write persistent state ---
            await using (var factory1 = new RealPostgresBackendFactory(testDbConn))
            {
                using (var scope = factory1.Services.CreateScope())
                {
                    var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                    await db.Database.MigrateAsync();

                    var tables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    await using var conn = (NpgsqlConnection)db.Database.GetDbConnection();
                    if (conn.State != System.Data.ConnectionState.Open)
                        await conn.OpenAsync();
                    await using var cmd = conn.CreateCommand();
                    cmd.CommandText = "SELECT tablename FROM pg_tables WHERE schemaname = 'public';";
                    await using var reader = await cmd.ExecuteReaderAsync();
                    while (await reader.ReadAsync())
                    {
                        tables.Add(reader.GetString(0));
                    }

                    var expectedTables = new[]
                    {
                        "__EFMigrationsHistory",
                        "users",
                        "system_bootstrap",
                        "user_mfa",
                        "user_mfa_recovery_codes",
                        "refresh_tokens",
                        "devices",
                        "device_keys",
                        "device_challenges",
                        "enrolment_tokens",
                        "enrolment_packages",
                        "device_permissions",
                        "sessions",
                        "session_events",
                        "audit_events",
                        "authentication_events",
                        "revoked_credentials",
                        "deployment_settings",
                        "controller_devices"
                    };
                    foreach (var expected in expectedTables)
                    {
                        Assert.Contains(expected, tables);
                    }
                }

                using var client = factory1.CreateClient();
                var health = await client.GetAsync("/api/health");
                Assert.Equal(HttpStatusCode.OK, health.StatusCode);

                // 1. Admin setup
                var setupRes = await client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
                    "pg-admin@remotedesktop.local",
                    "Postgres Admin",
                    "AdminPassphrase#2026"));
                Assert.Equal(HttpStatusCode.Created, setupRes.StatusCode);
                var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
                Assert.NotNull(adminAuth);

                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

                // 2. MFA enrolment + verify + single-use recovery code consumption
                var enrolMfaRes = await client.PostAsync("/api/auth/mfa/enrol", null);
                Assert.Equal(HttpStatusCode.OK, enrolMfaRes.StatusCode);
                var enrolPayload = await enrolMfaRes.Content.ReadFromJsonAsync<MfaEnrolResponseDto>();
                liveTotpSecret = enrolPayload!.Base32Secret;

                var totp = factory1.Services.GetRequiredService<ITotpService>();
                var verifyRes = await client.PostAsJsonAsync("/api/auth/mfa/verify",
                    new MfaVerifyRequestDto(totp.ComputeCode(liveTotpSecret)));
                Assert.Equal(HttpStatusCode.OK, verifyRes.StatusCode);
                var verifyPayload = await verifyRes.Content.ReadFromJsonAsync<MfaVerifyResponseDto>();
                Assert.NotNull(verifyPayload?.RecoveryCodes);
                Assert.Equal(8, verifyPayload!.RecoveryCodes!.Count);
                usedRecoveryCode = verifyPayload.RecoveryCodes[0];

                using var anon = factory1.CreateClient();
                var recLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                    "pg-admin@remotedesktop.local", "AdminPassphrase#2026", null, usedRecoveryCode));
                Assert.Equal(HttpStatusCode.OK, recLogin.StatusCode);

                // 3. Secondary Controller user
                var opCreateRes = await client.PostAsJsonAsync("/api/users", new CreateUserRequestDto(
                    "pg-operator@remotedesktop.local", "PG Controller", AppRoles.Controller, "OperatorPass#2026"));
                Assert.Equal(HttpStatusCode.Created, opCreateRes.StatusCode);
                var createdOp = await opCreateRes.Content.ReadFromJsonAsync<UserDto>();
                Assert.NotNull(createdOp);

                var opLoginRes = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                    "pg-operator@remotedesktop.local", "OperatorPass#2026", null));
                Assert.Equal(HttpStatusCode.OK, opLoginRes.StatusCode);
                var opAuth = await opLoginRes.Content.ReadFromJsonAsync<LoginResponseDto>();
                operatorAccessToken = opAuth!.AccessToken;

                // 4. Device enrolment + replay check + approval + ECDSA challenge-response + challenge replay check
                var tokRes = await client.PostAsync("/api/devices/enrolment-token", null);
                Assert.Equal(HttpStatusCode.Created, tokRes.StatusCode);
                var enrolmentToken = await tokRes.Content.ReadFromJsonAsync<EnrolmentTokenDto>();

                var identity = new DeviceIdentityService();
                var (pubKey, privKey, _) = identity.CreateDeviceKeyPair();
                devicePrivKey = privKey;

                var enrolDevRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
                    "PG-HOST-01",
                    "Windows 11 Pro",
                    "1.0.0",
                    pubKey,
                    enrolmentToken!.Token,
                    new DeviceCapabilitiesDto(1, true, true, "Pending", false, false),
                    MachineHardwareId: "pg-hw-01"));
                Assert.Equal(HttpStatusCode.Created, enrolDevRes.StatusCode);
                var device = await enrolDevRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
                deviceId = device!.Id;

                // Generate a distinct second ECDSA device identity so single-use token replay is isolated
                // rather than colliding on the already-registered first device key fingerprint (409 Conflict).
                var (pubKey2, privKey2, _) = identity.CreateDeviceKeyPair();
                try
                {
                    var replayTok = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
                        "PG-HOST-DUP", "Windows 11", "1.0.0", pubKey2, enrolmentToken.Token,
                        new DeviceCapabilitiesDto(1, true, true, "Pending", false, false)));
                    Assert.Equal(HttpStatusCode.Forbidden, replayTok.StatusCode);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(privKey2);
                }

                var approveRes = await client.PostAsync($"/api/devices/{deviceId}/approve", null);
                Assert.Equal(HttpStatusCode.OK, approveRes.StatusCode);

                var chRes = await anon.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(deviceId));
                var ch = await chRes.Content.ReadFromJsonAsync<DeviceChallengeDto>();
                var sig = identity.SignChallenge(privKey, Convert.FromBase64String(ch!.NonceBase64));
                var devAuthRes = await anon.PostAsJsonAsync("/api/devices/authenticate",
                    new DeviceChallengeResponseDto(deviceId, ch.NonceBase64, Convert.ToBase64String(sig)));
                Assert.Equal(HttpStatusCode.OK, devAuthRes.StatusCode);
                var devAuth = await devAuthRes.Content.ReadFromJsonAsync<DeviceAuthResponseDto>();
                deviceAccessToken = devAuth!.AccessToken;

                var replayCh = await anon.PostAsJsonAsync("/api/devices/authenticate",
                    new DeviceChallengeResponseDto(deviceId, ch.NonceBase64, Convert.ToBase64String(sig)));
                Assert.Equal(HttpStatusCode.Unauthorized, replayCh.StatusCode);

                // 5. Device permissions persisted for Operator
                var permRes = await client.PutAsJsonAsync("/api/permissions", new UpsertPermissionDto(
                    createdOp!.Id,
                    deviceId,
                    DevicePermission.ViewScreen | DevicePermission.ControlMouse,
                    AllowUnattendedAccess: true));
                Assert.Equal(HttpStatusCode.OK, permRes.StatusCode);

                // 6. Session record + transition
                var sessRes = await client.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
                    deviceId, null, "PG-CONTROLLER", RequestUnattended: false));
                Assert.Equal(HttpStatusCode.Created, sessRes.StatusCode);
                var session = await sessRes.Content.ReadFromJsonAsync<SessionDto>(JsonOptions);
                sessionId = session!.Id;

                var transRes = await client.PostAsJsonAsync($"/api/sessions/{sessionId}/transition",
                    new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "PG restart test"));
                Assert.Equal(HttpStatusCode.OK, transRes.StatusCode);

                // 7. Refresh rotation & logout revocation persisted in PostgreSQL
                var refreshRes = await anon.PostAsJsonAsync("/api/auth/refresh",
                    new RefreshTokenRequestDto(adminAuth.RefreshToken!));
                Assert.Equal(HttpStatusCode.OK, refreshRes.StatusCode);
                var rotated = await refreshRes.Content.ReadFromJsonAsync<LoginResponseDto>();
                revocableAdminJwt = rotated!.AccessToken;

                using var logoutClient = factory1.CreateClient();
                logoutClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", revocableAdminJwt);
                var logoutRes = await logoutClient.PostAsJsonAsync("/api/auth/logout", new LogoutRequestDto(null));
                Assert.Equal(HttpStatusCode.OK, logoutRes.StatusCode);
            }

            // --- Phase 2: Simulate full backend restart with a fresh WebApplicationFactory & DI container ---
            await using (var factory2 = new RealPostgresBackendFactory(testDbConn))
            {
                using var anon2 = factory2.CreateClient();

                // Admin MFA requirement still enforced after restart
                var noMfaLogin = await anon2.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                    "pg-admin@remotedesktop.local", "AdminPassphrase#2026", null));
                Assert.Equal(HttpStatusCode.Unauthorized, noMfaLogin.StatusCode);

                // Consumed recovery code cannot be replayed after restart
                var replayRecovery = await anon2.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                    "pg-admin@remotedesktop.local", "AdminPassphrase#2026", null, usedRecoveryCode));
                Assert.Equal(HttpStatusCode.Unauthorized, replayRecovery.StatusCode);

                // Valid TOTP succeeds after restart
                var totp2 = factory2.Services.GetRequiredService<ITotpService>();
                var totpLogin = await anon2.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                    "pg-admin@remotedesktop.local", "AdminPassphrase#2026", totp2.ComputeCode(liveTotpSecret!)));
                Assert.Equal(HttpStatusCode.OK, totpLogin.StatusCode);
                var freshAdminAuth = await totpLogin.Content.ReadFromJsonAsync<LoginResponseDto>();

                // Logged-out JWT remains revoked after restart
                using var revokedClient = factory2.CreateClient();
                revokedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", revocableAdminJwt);
                var revokedCheck = await revokedClient.GetAsync("/api/config/runtime");
                Assert.Equal(HttpStatusCode.Unauthorized, revokedCheck.StatusCode);

                // Verify persisted Operator, Devices, Permissions, Sessions, Audits across restart
                using var adminClient2 = factory2.CreateClient();
                adminClient2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", freshAdminAuth!.AccessToken);

                var persistedDevices = await adminClient2.GetFromJsonAsync<List<DeviceDto>>("/api/devices", JsonOptions);
                Assert.Contains(persistedDevices!, d => d.Id == deviceId && d.IsApproved && !d.IsRevoked);

                var persistedSessions = await adminClient2.GetFromJsonAsync<List<SessionDto>>("/api/sessions", JsonOptions);
                Assert.Contains(persistedSessions!, s => s.Id == sessionId && s.State == SessionState.RelayConnecting);

                var persistedAudits = await adminClient2.GetFromJsonAsync<List<AuditEventDto>>("/api/audit", JsonOptions);
                Assert.NotEmpty(persistedAudits!);

                using var opClient2 = factory2.CreateClient();
                opClient2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", operatorAccessToken);
                var opPermissions = await opClient2.GetFromJsonAsync<List<PermissionDto>>("/api/permissions", JsonOptions);
                Assert.Contains(opPermissions!, p => p.DeviceId == deviceId && p.AllowUnattendedAccess);

                // Revoke device and confirm immediate & persisted rejection
                var revokeDevRes = await adminClient2.PostAsync($"/api/devices/{deviceId}/revoke", null);
                Assert.Equal(HttpStatusCode.OK, revokeDevRes.StatusCode);

                using var devClient2 = factory2.CreateClient();
                devClient2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", deviceAccessToken);
                var revokedDevJwt = await devClient2.GetAsync("/api/config/runtime");
                Assert.Equal(HttpStatusCode.Unauthorized, revokedDevJwt.StatusCode);

                var chDenied = await anon2.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(deviceId));
                Assert.Equal(HttpStatusCode.Forbidden, chDenied.StatusCode);

                // Keep identity check happy (devicePrivKey verified non-empty)
                Assert.NotNull(devicePrivKey);
                Assert.NotEmpty(devicePrivKey);
            }
        }
        finally
        {
            await using var adminConn = new NpgsqlConnection(adminBuilder.ConnectionString);
            await adminConn.OpenAsync();

            await using var termCmd = adminConn.CreateCommand();
            termCmd.CommandText =
                $"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{dbName}' AND pid <> pg_backend_pid();";
            await termCmd.ExecuteNonQueryAsync();

            await using var dropCmd = adminConn.CreateCommand();
            dropCmd.CommandText = $"DROP DATABASE IF EXISTS \"{dbName}\";";
            await dropCmd.ExecuteNonQueryAsync();
        }
    }
}
