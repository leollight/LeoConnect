using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class Stage2EProductionReadinessBackendTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task HealthEndpoint_ReportsBackendVersionAndEnvironment()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true);
        using var client = factory.CreateClient();

        var res = await client.GetAsync("/api/health");
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);

        var body = await res.Content.ReadFromJsonAsync<JsonElement>(WebJson);
        Assert.Equal("ok", body.GetProperty("status").GetString());
        Assert.Equal("RemoteDesktop.Backend", body.GetProperty("service").GetString());
        Assert.True(body.GetProperty("databaseReady").GetBoolean());
        Assert.True(body.GetProperty("relayOnly").GetBoolean());

        var version = body.GetProperty("version").GetString();
        Assert.False(string.IsNullOrWhiteSpace(version));
        Assert.StartsWith("1.1.0", version!, StringComparison.Ordinal);
    }

    [Fact]
    public void EfCoreModel_DefinesAllExpectedTablesMigrationsAndZeroPendingModelChanges()
    {
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=5432;Database=designcheck;Username=rdp;Password=designcheck")
            .Options;

        using var db = new ApplicationDbContext(options);

        var migrations = db.Database.GetMigrations().ToList();
        Assert.Contains(migrations, m => m.Contains("InitialCreate", StringComparison.Ordinal));
        Assert.Contains(migrations, m => m.Contains("Stage2DAdministrationAndControllerTrust", StringComparison.Ordinal));
        Assert.False(db.Database.HasPendingModelChanges());

        var tableNames = db.Model.GetEntityTypes()
            .Select(et => et.GetTableName())
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Distinct(StringComparer.Ordinal)
            .ToHashSet(StringComparer.Ordinal);

        string[] expectedTables =
        [
            "users",
            "user_mfa",
            "user_mfa_recovery_codes",
            "system_bootstrap",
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
        ];

        foreach (var table in expectedTables)
            Assert.Contains(table, tableNames);

        var idempotentSql = db.GetService<IMigrator>().GenerateScript(options: MigrationsSqlGenerationOptions.Idempotent);
        Assert.Contains("CREATE TABLE", idempotentSql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("controller_devices", idempotentSql, StringComparison.Ordinal);
        Assert.Contains("audit_events", idempotentSql, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StaleSessionCleanupService_ExpiresAbandonedSessionsAndPreservesFreshAndActiveOnlineSessions()
    {
        await using var factory = new BackendTestFactory(turnConfigured: false);
        using var client = factory.CreateClient();

        var setupRes = await client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("admin-stale@test.local", "Admin", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var auth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson);

        Guid adminUserId = auth!.UserId;
        var onlineHostId = Guid.NewGuid();
        var offlineHostId = Guid.NewGuid();
        var staleCreatedSessionId = Guid.NewGuid();
        var staleConnectingSessionId = Guid.NewGuid();
        var staleOfflineConnectedSessionId = Guid.NewGuid();
        var freshConnectingSessionId = Guid.NewGuid();
        var activeOnlineSessionId = Guid.NewGuid();

        var now = DateTimeOffset.UtcNow;
        var staleTime = now.AddMinutes(-15);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            db.Devices.AddRange(
                new DeviceEntity
                {
                    Id = onlineHostId,
                    DisplayName = "ONLINE-HOST",
                    OperatingSystem = "Windows 11",
                    AppVersion = "1.0.0-stage2e",
                    Status = DeviceStatus.Online,
                    IsApproved = true,
                    IsRevoked = false,
                    RegisteredAt = staleTime,
                    LastOnlineAt = now
                },
                new DeviceEntity
                {
                    Id = offlineHostId,
                    DisplayName = "OFFLINE-HOST",
                    OperatingSystem = "Windows 11",
                    AppVersion = "1.0.0-stage2e",
                    Status = DeviceStatus.Offline,
                    IsApproved = true,
                    IsRevoked = false,
                    RegisteredAt = staleTime,
                    LastOnlineAt = staleTime
                });

            db.Sessions.AddRange(
                new SessionEntity
                {
                    Id = staleCreatedSessionId,
                    HostDeviceId = onlineHostId,
                    ControllerUserId = adminUserId,
                    ControllerDeviceId = Guid.NewGuid(),
                    ControllerDeviceName = "CTRL-1",
                    State = SessionState.Created,
                    CreatedAt = staleTime
                },
                new SessionEntity
                {
                    Id = staleConnectingSessionId,
                    HostDeviceId = onlineHostId,
                    ControllerUserId = adminUserId,
                    ControllerDeviceId = Guid.NewGuid(),
                    ControllerDeviceName = "CTRL-2",
                    State = SessionState.RelayConnecting,
                    CreatedAt = staleTime
                },
                new SessionEntity
                {
                    Id = staleOfflineConnectedSessionId,
                    HostDeviceId = offlineHostId,
                    ControllerUserId = adminUserId,
                    ControllerDeviceId = Guid.NewGuid(),
                    ControllerDeviceName = "CTRL-3",
                    State = SessionState.Connected,
                    CreatedAt = staleTime,
                    ConnectedAt = staleTime
                },
                new SessionEntity
                {
                    Id = freshConnectingSessionId,
                    HostDeviceId = onlineHostId,
                    ControllerUserId = adminUserId,
                    ControllerDeviceId = Guid.NewGuid(),
                    ControllerDeviceName = "CTRL-4",
                    State = SessionState.RelayConnecting,
                    CreatedAt = now
                },
                new SessionEntity
                {
                    Id = activeOnlineSessionId,
                    HostDeviceId = onlineHostId,
                    ControllerUserId = adminUserId,
                    ControllerDeviceId = Guid.NewGuid(),
                    ControllerDeviceName = "CTRL-5",
                    State = SessionState.Connected,
                    CreatedAt = staleTime,
                    ConnectedAt = staleTime
                });

            await db.SaveChangesAsync();
        }

        // Listen on control-plane SignalR to confirm cleanup broadcasts live updates
        var updatedSessionIds = new List<Guid>();
        await using var hub = new HubConnectionBuilder()
            .WithUrl(new Uri(factory.Server.BaseAddress, "/hubs/signalling"), opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(auth!.AccessToken);
            })
            .AddJsonProtocol(opt => opt.PayloadSerializerOptions.Converters.Add(new JsonStringEnumConverter()))
            .Build();

        hub.On<SessionDto>("SessionUpdated", s =>
        {
            lock (updatedSessionIds)
                updatedSessionIds.Add(s.Id);
        });
        await hub.StartAsync();
        await hub.InvokeAsync("SubscribeControlEvents");

        var cleanup = factory.Services.GetRequiredService<IStaleSessionCleanupService>();
        var sweptCount = await cleanup.RunSweepAsync(now);
        Assert.Equal(3, sweptCount);

        using (var verifyScope = factory.Services.CreateScope())
        {
            var db = verifyScope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            Assert.Equal(SessionState.TimedOut, (await db.Sessions.FindAsync(staleCreatedSessionId))!.State);
            Assert.Equal(SessionState.TimedOut, (await db.Sessions.FindAsync(staleConnectingSessionId))!.State);
            Assert.Equal(SessionState.TimedOut, (await db.Sessions.FindAsync(staleOfflineConnectedSessionId))!.State);
            Assert.Equal(SessionState.RelayConnecting, (await db.Sessions.FindAsync(freshConnectingSessionId))!.State);
            Assert.Equal(SessionState.Connected, (await db.Sessions.FindAsync(activeOnlineSessionId))!.State);

            var cleanAudits = await db.AuditEvents
                .Where(a => a.EventType == "session.stale_cleaned")
                .ToListAsync();
            Assert.Equal(3, cleanAudits.Count);
        }

        // Verify notifications reached connected admin dashboard
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            lock (updatedSessionIds)
            {
                if (updatedSessionIds.Contains(staleCreatedSessionId)
                    && updatedSessionIds.Contains(staleConnectingSessionId)
                    && updatedSessionIds.Contains(staleOfflineConnectedSessionId))
                {
                    break;
                }
            }
            await Task.Delay(25);
        }

        lock (updatedSessionIds)
        {
            Assert.Contains(staleCreatedSessionId, updatedSessionIds);
            Assert.Contains(staleConnectingSessionId, updatedSessionIds);
            Assert.Contains(staleOfflineConnectedSessionId, updatedSessionIds);
        }
    }

    [Fact]
    public async Task SecurityFailureMatrix_RejectsUnauthorizedRolesBadSignaturesReusedTokensAndRevokedDevices()
    {
        await using var factory = new BackendTestFactory(turnConfigured: false, authRateLimitPermitCount: 100);
        using var anon = factory.CreateClient();

        // 1. Unauthenticated access must fail with 401
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.GetAsync("/api/devices")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.GetAsync("/api/audit")).StatusCode);

        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("admin-2e@test.local", "Admin 2E", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson);

        using var adminHttp = factory.CreateClient();
        adminHttp.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        // Create standard Controller user and verify RBAC denies admin-only endpoints
        var viewerCreateRes = await adminHttp.PostAsJsonAsync("/api/users", new CreateUserRequestDto("viewer-2e@test.local", "Controller 2E", AppRoles.Controller, "ViewerPass#2026"));
        viewerCreateRes.EnsureSuccessStatusCode();

        var viewerLoginRes = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            "viewer-2e@test.local",
            "ViewerPass#2026",
            MfaCode: null));
        viewerLoginRes.EnsureSuccessStatusCode();
        var viewerAuth = await viewerLoginRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson);

        using var viewerHttp = factory.CreateClient();
        viewerHttp.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", viewerAuth!.AccessToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerHttp.GetAsync("/api/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerHttp.GetAsync("/api/users")).StatusCode);

        // 2. Single-use enrolment token cannot be replayed
        var pkgRes = await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("FAIL-MATRIX-HOST", null, 30, AutoApprove: true, EnableUnattendedAccess: true));
        pkgRes.EnsureSuccessStatusCode();
        var pkgJson = await pkgRes.Content.ReadFromJsonAsync<JsonElement>(WebJson);
        var tok = pkgJson.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;

        var idSvc = new DeviceIdentityService();
        var (pub1, _, _) = idSvc.CreateDeviceKeyPair();
        var (pub2, _, _) = idSvc.CreateDeviceKeyPair();

        var enrol1 = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "FAIL-MATRIX-HOST", "Windows 11", "1.0.0-stage2e", pub1, tok,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "hw-2e-1"));
        Assert.Equal(HttpStatusCode.Created, enrol1.StatusCode);
        var dev1 = await enrol1.Content.ReadFromJsonAsync<DeviceDto>(WebJson);

        var replayEnrol = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "FAIL-MATRIX-HOST-2", "Windows 11", "1.0.0-stage2e", pub2, tok,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "hw-2e-2"));
        Assert.False(replayEnrol.IsSuccessStatusCode);

        // 3. Invalid ECDSA challenge signature must fail with 401
        var challengeRes = await anon.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(dev1!.Id));
        challengeRes.EnsureSuccessStatusCode();
        var challenge = await challengeRes.Content.ReadFromJsonAsync<DeviceChallengeDto>(WebJson);
        var forgedSig = Convert.ToBase64String(new byte[64]);
        var badAuthRes = await anon.PostAsJsonAsync("/api/devices/authenticate", new DeviceChallengeResponseDto(dev1.Id, challenge!.NonceBase64, forgedSig));
        Assert.Equal(HttpStatusCode.Unauthorized, badAuthRes.StatusCode);

        // 4. Revoked device cannot start sessions
        var revokeRes = await adminHttp.PostAsJsonAsync($"/api/devices/{dev1.Id}/revoke", new { reason = "Stage 2E security test" });
        Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);

        var sessionAfterRevoke = await adminHttp.PostAsJsonAsync("/api/sessions", new SessionRequestDto(dev1.Id, null, "ADMIN-PC", RequestUnattended: true));
        Assert.False(sessionAfterRevoke.IsSuccessStatusCode);
    }

    private sealed class TestHostEnv : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "RemoteDesktop.Backend";
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    [Fact]
    public async Task ConfigurationAndSecretHardening_RejectsWeakProductionConfig_AndNeverLeaksSecretsInApiResponses()
    {
        var emptyDir = Path.Combine(Path.GetTempPath(), $"rd-2e-cfg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(emptyDir);
        try
        {
            var missingCfg = new ConfigurationBuilder().Build();
            Assert.Throws<InvalidOperationException>(() =>
                ServerSecretProvisioner.LoadOrProvisionSigningKey(missingCfg, emptyDir, allowDevelopmentAutoGeneration: false));

            var weakCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["Security:SessionSecret"] = "too-short" })
                .Build();
            Assert.Throws<InvalidOperationException>(() =>
                ServerSecretProvisioner.LoadOrProvisionSigningKey(weakCfg, emptyDir, allowDevelopmentAutoGeneration: false));

            var placeholderCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["Security:SessionSecret"] = "CHANGE_ME_BEFORE_RUNNING_IN_PRODUCTION_123456" })
                .Build();
            Assert.Throws<InvalidOperationException>(() =>
                ServerSecretProvisioner.LoadOrProvisionSigningKey(placeholderCfg, emptyDir, allowDevelopmentAutoGeneration: false));

            var prodEnv = new TestHostEnv { EnvironmentName = Environments.Production, ContentRootPath = emptyDir };
            var validation = StartupConfigurationValidator.Validate(
                new ConfigurationBuilder().Build(),
                prodEnv,
                new RelayOptions());
            Assert.False(validation.IsValid);
            Assert.False(validation.TurnConfigured);
            Assert.True(validation.Errors.Count >= 2);
        }
        finally
        {
            if (Directory.Exists(emptyDir)) try { Directory.Delete(emptyDir, recursive: true); } catch { }
        }

        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 100);
        using var anon = factory.CreateClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("admin-leak@test.local", "Admin", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var auth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson);

        using var adminHttp = factory.CreateClient();
        adminHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth!.AccessToken);

        // Invalid role & invalid GUID checks return 4xx cleanly without leaking internal secrets
        var badRoleRes = await adminHttp.PostAsJsonAsync("/api/users", new CreateUserRequestDto("badrole@test.local", "Bad", "SuperRoot", "StrongPass#2026"));
        Assert.Equal(HttpStatusCode.BadRequest, badRoleRes.StatusCode);

        var badGuidRes = await adminHttp.GetAsync("/api/devices/not-a-guid");
        Assert.True((int)badGuidRes.StatusCode is >= 400 and < 500);

        string[] readEndpoints = ["/api/health", "/api/users", "/api/devices", "/api/sessions", "/api/controller-devices", "/api/audit"];
        foreach (var ep in readEndpoints)
        {
            var raw = await (await adminHttp.GetAsync(ep)).Content.ReadAsStringAsync();
            Assert.DoesNotContain("passwordHash", raw, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("protectedTotpSecret", raw, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sharedSecret", raw, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sessionSecret", raw, StringComparison.OrdinalIgnoreCase);
            Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(raw), $"Endpoint '{ep}' leaked sensitive pattern: {raw}");
        }
    }

    [Fact]
    public async Task TokensAndSessionAuth_RejectExpiredTamperedRevokedAndReplayedCredentials()
    {
        const string signingKey = "test-signing-key-with-more-than-32-characters-0123456789";
        var activeSvc = new JwtTokenService(new SecurityOptions(), signingKey);
        var (validJwt, _, _) = activeSvc.IssueUserToken(Guid.NewGuid(), "user@test.local", AppRoles.Administrator);

        // Tampered JWT signature must fail validation
        var parts = validJwt.Split('.');
        Assert.Equal(3, parts.Length);
        var tamperedSig = (parts[2][0] == 'a' ? 'b' : 'a') + parts[2][1..];
        var tamperedJwt = $"{parts[0]}.{parts[1]}.{tamperedSig}";
        Assert.ThrowsAny<Exception>(() => activeSvc.ValidateToken(tamperedJwt));

        // Expired JWT (well past clock skew) must fail validation
        var expiredSvc = new JwtTokenService(
            new SecurityOptions { AccessTokenLifetime = TimeSpan.FromMinutes(-15) },
            signingKey);
        var (expiredJwt, _, _) = expiredSvc.IssueUserToken(Guid.NewGuid(), "user@test.local", AppRoles.Administrator);
        Assert.ThrowsAny<Exception>(() => activeSvc.ValidateToken(expiredJwt));

        // API must reject tampered bearer token and revoked single-use enrolment tokens
        await using var factory = new BackendTestFactory(turnConfigured: false);
        using var badClient = factory.CreateClient();
        badClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tamperedJwt);
        Assert.Equal(HttpStatusCode.Unauthorized, (await badClient.GetAsync("/api/devices")).StatusCode);

        using var anon = factory.CreateClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("admin-tok@test.local", "Admin", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson);

        using var adminHttp = factory.CreateClient();
        adminHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        var tokRes = await adminHttp.PostAsJsonAsync("/api/devices/enrolment-token", new CreateEnrolmentTokenRequestDto(TargetDeviceName: "REVOKED-TOK-PC", ExpiresInMinutes: 15));
        tokRes.EnsureSuccessStatusCode();
        var issuedTok = await tokRes.Content.ReadFromJsonAsync<EnrolmentTokenDto>(WebJson);

        var revokeTokRes = await adminHttp.PostAsync($"/api/devices/enrolment-token/{issuedTok!.Id}/revoke", null);
        Assert.Equal(HttpStatusCode.OK, revokeTokRes.StatusCode);

        var (pub, _, _) = new DeviceIdentityService().CreateDeviceKeyPair();
        var enrolWithRevokedTok = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "REVOKED-TOK-PC", "Windows 11", "1.0.0-stage2e", pub, issuedTok.Token,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "hw-rev-tok"));
        Assert.False(enrolWithRevokedTok.IsSuccessStatusCode);
    }
}
