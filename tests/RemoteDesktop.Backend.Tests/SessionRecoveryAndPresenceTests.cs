using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class SessionRecoveryAndPresenceTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private const string TestJwtSecret = "unit-test-super-secret-jwt-key-do-not-leak-0123456789";

    private static WebApplicationFactory<Program> CreateFactory(string dbName)
    {
        var baseFactory = new BackendTestFactory(turnConfigured: false);
        return baseFactory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Security:JwtSigningKey"] = TestJwtSecret,
                    ["Security:EnforceTwoFactorOnLogin"] = "false",
                    ["Security:RequireEmailVerification"] = "false",
                    ["Relay:PublicBaseUrl"] = "https://leoconnect.example.test",
                    ["Hosts:HeartbeatTimeoutSeconds"] = "2"
                });
            });
            builder.ConfigureServices(services =>
            {
                services.RemoveAll(typeof(DbContextOptions<ApplicationDbContext>));
                services.RemoveAll(typeof(ApplicationDbContext));
                services.AddDbContext<ApplicationDbContext>(opt => opt.UseInMemoryDatabase(dbName));
            });
        });
    }

    private static async Task<(HttpClient AdminClient, LoginResponseDto AdminLogin, DeviceDto HostDevice, string DeviceToken)>
        BootstrapAdminAndHostAsync(WebApplicationFactory<Program> factory)
    {
        var admin = factory.CreateClient();
        var setupRes = await admin.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto("admin@leoconnect.test", "Platform Admin", "AdminPass!123"),
            WebJson);
        setupRes.EnsureSuccessStatusCode();
        var adminLogin = (await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminLogin.AccessToken);

        var tokRes = await admin.PostAsJsonAsync(
            "/api/devices/enrolment-token",
            new CreateEnrolmentTokenRequestDto(
                TargetDeviceName: "FriendLaptop-WIN11",
                OwnerUserId: adminLogin.UserId,
                ExpiresInMinutes: 30,
                AutoApprove: true,
                EnableUnattended: true,
                TargetDeviceId: null,
                GrantedPermissions: DevicePermissionBundles.StandardRemoteControl),
            WebJson);
        tokRes.EnsureSuccessStatusCode();
        var tokenDto = (await tokRes.Content.ReadFromJsonAsync<EnrolmentTokenDto>(WebJson))!;

        var identityService = factory.Services.GetRequiredService<IDeviceIdentityService>();
        var (pubKey, privKey, _) = identityService.CreateDeviceKeyPair();
        var anon = factory.CreateClient();
        var enrolRes = await anon.PostAsJsonAsync(
            "/api/devices/enrol",
            new DeviceRegistrationDto(
                "FriendLaptop-WIN11",
                "Windows 11 Home",
                "2.0.0",
                pubKey,
                tokenDto.Token,
                new DeviceCapabilitiesDto(1, true, true, "VP8", false, true),
                MachineHardwareId: "HW-LAPTOP-001"),
            WebJson);
        enrolRes.EnsureSuccessStatusCode();
        var enrolledDevice = (await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;

        var chalRes = await anon.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(enrolledDevice.Id), WebJson);
        chalRes.EnsureSuccessStatusCode();
        var chal = (await chalRes.Content.ReadFromJsonAsync<DeviceChallengeDto>(WebJson))!;
        var sig = identityService.SignChallenge(privKey, Convert.FromBase64String(chal.NonceBase64));
        var authRes = await anon.PostAsJsonAsync(
            "/api/devices/authenticate",
            new DeviceChallengeResponseDto(enrolledDevice.Id, chal.NonceBase64, Convert.ToBase64String(sig)),
            WebJson);
        authRes.EnsureSuccessStatusCode();
        var auth = (await authRes.Content.ReadFromJsonAsync<DeviceAuthResponseDto>(WebJson))!;

        return (admin, adminLogin, enrolledDevice, auth.AccessToken);
    }

    [Fact]
    public async Task SessionModesEndpoint_ReportsModeASupported_AndModeBUnsupportedHonestly()
    {
        await using var factory = CreateFactory($"modes-{Guid.NewGuid():N}");
        var (admin, _, host, deviceToken) = await BootstrapAdminAndHostAsync(factory);

        var modesRes = await admin.GetAsync("/api/sessions/modes");
        Assert.Equal(HttpStatusCode.OK, modesRes.StatusCode);
        var modes = await modesRes.Content.ReadFromJsonAsync<List<SessionModeCapabilityDto>>(WebJson);
        Assert.NotNull(modes);

        var modeA = Assert.Single(modes!, m => m.Mode == RemoteSessionMode.SharedDesktopSupport);
        Assert.True(modeA.IsSupported);
        Assert.Contains("Shared Screen", modeA.DisplayName, StringComparison.OrdinalIgnoreCase);

        var modeB = Assert.Single(modes!, m => m.Mode == RemoteSessionMode.SeparateIsolatedSession);
        Assert.False(modeB.IsSupported);
        Assert.Contains("Windows Server", modeB.LimitationOrRequirement ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // Bring host online and verify Mode B session creation is explicitly rejected (400) rather than faked
        var hostClient = factory.CreateClient();
        hostClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", deviceToken);
        var onlineRes = await hostClient.PatchAsJsonAsync(
            $"/api/devices/{host.Id}/status",
            new UpdateDeviceStatusDto(DeviceStatus.Online, "10.0.0.15", PowerState: "Awake", IsSessionLocked: false),
            WebJson);
        onlineRes.EnsureSuccessStatusCode();

        var modeBReq = await admin.PostAsJsonAsync(
            "/api/sessions",
            new SessionRequestDto(host.Id, null, "AdminPC", true, RemoteSessionMode.SeparateIsolatedSession),
            WebJson);
        Assert.Equal(HttpStatusCode.BadRequest, modeBReq.StatusCode);
        var modeBErr = await modeBReq.Content.ReadAsStringAsync();
        Assert.Contains("Separate isolated", modeBErr, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DeviceStatusApi_TracksSleepingUnreachableLockedStates_AndBlocksSessionsWithActionableConflict()
    {
        await using var factory = CreateFactory($"presence-{Guid.NewGuid():N}");
        var (admin, _, host, deviceToken) = await BootstrapAdminAndHostAsync(factory);

        var hostClient = factory.CreateClient();
        hostClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", deviceToken);

        // 1. Online + unlocked
        var r1 = await hostClient.PatchAsJsonAsync(
            $"/api/devices/{host.Id}/status",
            new UpdateDeviceStatusDto(DeviceStatus.Online, "192.168.1.50", PowerState: "Awake", IsSessionLocked: false, Reason: "Heartbeat"),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);

        // 2. Host enters Windows Sleep (lid closed)
        var r2 = await hostClient.PatchAsJsonAsync(
            $"/api/devices/{host.Id}/status",
            new UpdateDeviceStatusDto(DeviceStatus.Sleeping, "192.168.1.50", PowerState: "Suspend", IsSessionLocked: true, Reason: "Windows entered sleep (lid closed)"),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
        var sleepingDto = await r2.Content.ReadFromJsonAsync<DeviceDto>(WebJson);
        Assert.NotNull(sleepingDto);
        Assert.Equal(DeviceStatus.Sleeping, sleepingDto!.Status);
        Assert.True(sleepingDto.IsInteractiveSessionLocked);
        Assert.NotNull(sleepingDto.LastHeartbeatAt);
        Assert.Contains("sleep", sleepingDto.AvailabilityDetail ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 3. GET /api/devices reflects truthful Sleeping state (not false green Online)
        var list = await admin.GetFromJsonAsync<List<DeviceDto>>("/api/devices", WebJson);
        var fetched = Assert.Single(list!, d => d.Id == host.Id);
        Assert.Equal(DeviceStatus.Sleeping, fetched.Status);

        // 4. Attempting to open a session while sleeping returns 409 Conflict with truthful sleeping message
        var sleepSessionRes = await admin.PostAsJsonAsync(
            "/api/sessions",
            new SessionRequestDto(host.Id, null, "AdminPC", true),
            WebJson);
        Assert.Equal(HttpStatusCode.Conflict, sleepSessionRes.StatusCode);
        var sleepErr = await sleepSessionRes.Content.ReadAsStringAsync();
        Assert.Contains("asleep", sleepErr, StringComparison.OrdinalIgnoreCase);

        // 5. Host wakes and reconnects -> transitions back to Online
        var r3 = await hostClient.PatchAsJsonAsync(
            $"/api/devices/{host.Id}/status",
            new UpdateDeviceStatusDto(DeviceStatus.Online, "192.168.1.50", PowerState: "Resume", IsSessionLocked: false, Reason: "Windows resumed"),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, r3.StatusCode);
        var awakeDto = await r3.Content.ReadFromJsonAsync<DeviceDto>(WebJson);
        Assert.Equal(DeviceStatus.Online, awakeDto!.Status);
        Assert.False(awakeDto.IsInteractiveSessionLocked);
    }

    [Fact]
    public async Task StaleSessionCleanup_MarksStaleHostUnreachable_AndTimesOutExpiredDisconnectedSessions()
    {
        await using var factory = CreateFactory($"cleanup-{Guid.NewGuid():N}");
        var (admin, _, host, deviceToken) = await BootstrapAdminAndHostAsync(factory);

        var hostClient = factory.CreateClient();
        hostClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", deviceToken);
        await hostClient.PatchAsJsonAsync(
            $"/api/devices/{host.Id}/status",
            new UpdateDeviceStatusDto(DeviceStatus.Online, "10.0.0.22", PowerState: "Awake", IsSessionLocked: false),
            WebJson);

        var tracker = factory.Services.GetRequiredService<SignallingConnectionTracker>();
        var staleTimestamp = DateTimeOffset.UtcNow.AddMinutes(-10);
        tracker.RecordDeviceHeartbeat(host.Id, DeviceStatus.Online, powerState: "Awake", isSessionLocked: false, detail: "Old heartbeat", nowUtc: staleTimestamp);

        // Create a Disconnected session whose last event was 10 minutes ago (past grace period)
        Guid expiredSessionId;
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var sess = new SessionEntity
            {
                Id = Guid.NewGuid(),
                HostDeviceId = host.Id,
                ControllerUserId = (await db.Users.FirstAsync()).Id,
                ControllerDeviceId = Guid.NewGuid(),
                ControllerDeviceName = "CtrlPC",
                State = SessionState.Disconnected,
                RequestUnattended = true,
                CreatedAt = staleTimestamp.AddMinutes(-2),
                ConnectedAt = staleTimestamp.AddMinutes(-1)
            };
            db.Sessions.Add(sess);
            db.SessionEvents.Add(new SessionEventEntity
            {
                Id = Guid.NewGuid(),
                SessionId = sess.Id,
                PreviousState = SessionState.Connected,
                NewState = SessionState.Disconnected,
                ActorIdentity = "test:sleep-sim",
                OccurredAt = staleTimestamp,
                Note = "Simulated sleep disconnect"
            });
            await db.SaveChangesAsync();
            expiredSessionId = sess.Id;
        }

        // Run one cleanup sweep directly
        var cleanup = new StaleSessionCleanupService(
            factory.Services.GetRequiredService<IServiceScopeFactory>(),
            factory.Services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>(),
            NullLogger<StaleSessionCleanupService>.Instance);
        await cleanup.RunSweepAsync(nowOverride: DateTimeOffset.UtcNow, cancellationToken: CancellationToken.None);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var dev = await db.Devices.SingleAsync(d => d.Id == host.Id);
            var sess = await db.Sessions.SingleAsync(s => s.Id == expiredSessionId);

            Assert.Equal(DeviceStatus.Offline, dev.Status);
            Assert.Equal(SessionState.TimedOut, sess.State);
            Assert.NotNull(sess.EndedAt);
            Assert.Contains("grace period", sess.EndReason ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }
    }
}
