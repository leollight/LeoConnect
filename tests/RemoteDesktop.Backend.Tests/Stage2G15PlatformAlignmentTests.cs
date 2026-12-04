using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class Stage2G15PlatformAlignmentTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static async Task<LoginResponseDto> ProvisionPrimaryAdminAsync(
        HttpClient client,
        string email = "owner-admin@platform.local",
        string password = "OwnerAdminPass#2026!")
    {
        var res = await client.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto(email, "Platform Owner", password),
            WebJson);
        Assert.Equal(HttpStatusCode.Created, res.StatusCode);
        var auth = (await res.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.Equal(AppRoles.Administrator, auth.Role);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.AccessToken);
        return auth;
    }

    [Fact]
    [Trait("Category", "Stage2G15")]
    public async Task SingleAdministrator_AllSevenEscalationVectors_FailClosedWithoutLockingOutLegitimateAdmin()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200, relayOnly: false);
        using var anon = factory.CreateClient();

        // Vector 7: Concurrent initial registration storm -> strictly 1 succeeds, all others fail cleanly
        var storm = await Task.WhenAll(Enumerable.Range(0, 10).Select(async i =>
        {
            var r = await anon.PostAsJsonAsync(
                "/api/auth/setup",
                new AdminSetupRequestDto($"owner-{i}@platform.local", $"Owner {i}", "OwnerAdminPass#2026!"),
                WebJson);
            var dto = r.IsSuccessStatusCode ? await r.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson) : null;
            return (r.StatusCode, dto);
        }));

        var winner = Assert.Single(storm, x => x.StatusCode == HttpStatusCode.Created);
        Assert.Equal(9, storm.Count(x => x.StatusCode == HttpStatusCode.Conflict));
        Assert.Equal(AppRoles.Administrator, winner.dto!.Role);

        using var admin = factory.CreateClient();
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", winner.dto.AccessToken);

        // Vector 1: Subsequent public registration via /api/auth/setup fails 409 Conflict
        var publicRetry = await anon.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto("second-admin@platform.local", "Second Admin", "SecondPass#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.Conflict, publicRetry.StatusCode);

        // Vector 2: Activation keys cannot target Administrator, Admin, Operator, Viewer, or Technician
        foreach (var escalationRole in new[] { AppRoles.Administrator, "Admin", "SuperAdmin", "ADMIN" })
        {
            var res = await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(TargetRole: escalationRole), WebJson);
            Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);
        }
        foreach (var obsoleteRole in new[] { "Operator", "Viewer", "Technician", "Host" })
        {
            var res = await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(TargetRole: obsoleteRole), WebJson);
            Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        }

        // Issue valid Controller activation key and test RequestedRole manipulation
        var validKey = (await (await admin.PostAsJsonAsync(
            "/api/activation-keys",
            new CreateActivationKeyRequestDto(TargetRole: AppRoles.Controller, ExpiresInMinutes: 60, MaxUses: 2, MaxHostQuota: 5),
            WebJson)).Content.ReadFromJsonAsync<ActivationKeyCreatedDto>(WebJson))!;

        var manipulatedActivation = await anon.PostAsJsonAsync(
            "/api/auth/activate-controller",
            new ActivateControllerAccountRequestDto(validKey.RawActivationKey, "attacker@platform.local", "Attacker", "AttackPass#2026!", RequestedRole: AppRoles.Administrator),
            WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, manipulatedActivation.StatusCode);

        // Legitimate activation succeeds strictly as Controller
        var legitCtrlRes = await anon.PostAsJsonAsync(
            "/api/auth/activate-controller",
            new ActivateControllerAccountRequestDto(validKey.RawActivationKey, "ctrl1@platform.local", "Controller One", "CtrlPass#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.Created, legitCtrlRes.StatusCode);
        var ctrl1Auth = (await legitCtrlRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.Equal(AppRoles.Controller, ctrl1Auth.Role);

        // Vector 3: Direct API requests POST /api/users cannot create second Administrator or obsolete roles
        Assert.Equal(HttpStatusCode.Forbidden,
            (await admin.PostAsJsonAsync("/api/users", new CreateUserRequestDto("admin2@platform.local", "Admin Two", AppRoles.Administrator, "StrongPass#2026!"), WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await admin.PostAsJsonAsync("/api/users", new CreateUserRequestDto("admin3@platform.local", "Admin Three", "Admin", "StrongPass#2026!"), WebJson)).StatusCode);
        foreach (var invalidRole in new[] { "Operator", "Viewer", "Technician", "Host" })
        {
            Assert.Equal(HttpStatusCode.BadRequest,
                (await admin.PostAsJsonAsync("/api/users", new CreateUserRequestDto($"{invalidRole.ToLowerInvariant()}@platform.local", invalidRole, invalidRole, "StrongPass#2026!"), WebJson)).StatusCode);
        }

        // Vector 4: Role manipulation via PATCH /api/users/{id}/role cannot promote Controller or demote sole Administrator
        Assert.Equal(HttpStatusCode.Forbidden,
            (await admin.PatchAsJsonAsync($"/api/users/{ctrl1Auth.UserId}/role", new UpdateUserRoleDto(AppRoles.Administrator), WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await admin.PatchAsJsonAsync($"/api/users/{ctrl1Auth.UserId}/role", new UpdateUserRoleDto("Admin"), WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await admin.PatchAsJsonAsync($"/api/users/{ctrl1Auth.UserId}/role", new UpdateUserRoleDto("Operator"), WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await admin.PatchAsJsonAsync($"/api/users/{winner.dto.UserId}/role", new UpdateUserRoleDto(AppRoles.Controller), WebJson)).StatusCode);
        // Sole Administrator cannot be suspended/disabled either
        Assert.Equal(HttpStatusCode.Conflict,
            (await admin.PatchAsJsonAsync($"/api/users/{winner.dto.UserId}/status", new UpdateUserStatusDto(true), WebJson)).StatusCode);

        // Vector 5: Database-level privilege manipulation via ApplicationDbContext fails closed (DbUpdateException)
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();

            db.Users.Add(new UserEntity
            {
                Id = Guid.NewGuid(),
                Email = "rogue-db-admin@platform.local",
                DisplayName = "Rogue DB Admin",
                PasswordHash = hasher.HashPassword("RoguePass#2026!"),
                Role = AppRoles.Administrator,
                CreatedAt = DateTimeOffset.UtcNow
            });
            await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
            db.ChangeTracker.Clear();

            var existingCtrl = await db.Users.SingleAsync(u => u.Id == ctrl1Auth.UserId);
            existingCtrl.Role = AppRoles.Administrator;
            await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
            db.ChangeTracker.Clear();

            var existingCtrl2 = await db.Users.SingleAsync(u => u.Id == ctrl1Auth.UserId);
            existingCtrl2.Role = "Operator";
            await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
            db.ChangeTracker.Clear();

            // Tampered activation key row cannot be saved with Administrator TargetRole either
            db.ControllerActivationKeys.Add(new ControllerActivationKeyEntity
            {
                Id = Guid.NewGuid(),
                KeyHash = new string('a', 64),
                KeyPreview = "ACT_TAMP…",
                TargetRole = AppRoles.Administrator,
                IssuedByEmail = winner.dto.Email,
                CreatedAt = DateTimeOffset.UtcNow,
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(1)
            });
            await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
            db.ChangeTracker.Clear();
        }

        // Vector 6: Account recovery (ADMIN_PASSCODE) cannot create a second Administrator or elevate a Controller
        const string emergencyPass = "Emergency-Recovery-Passcode-2026-Strong!";
        try
        {
            Environment.SetEnvironmentVariable("ADMIN_PASSCODE", emergencyPass);
            Environment.SetEnvironmentVariable("ADMIN_EMERGENCY_LOGIN_ENABLED", "true");

            // Unknown email cannot create second Admin
            var newAdminAttempt = await anon.PostAsJsonAsync(
                "/api/auth/login",
                new LoginRequestDto("new-recovery-admin@platform.local", emergencyPass, null),
                WebJson);
            Assert.Equal(HttpStatusCode.Unauthorized, newAdminAttempt.StatusCode);

            // Existing Controller cannot elevate via emergency passcode
            var ctrlElevateAttempt = await anon.PostAsJsonAsync(
                "/api/auth/login",
                new LoginRequestDto(ctrl1Auth.Email, emergencyPass, null),
                WebJson);
            Assert.Equal(HttpStatusCode.Unauthorized, ctrlElevateAttempt.StatusCode);
        }
        finally
        {
            Environment.SetEnvironmentVariable("ADMIN_PASSCODE", null);
            Environment.SetEnvironmentVariable("ADMIN_EMERGENCY_LOGIN_ENABLED", null);
        }

        // Legitimate primary Administrator remains completely intact and able to sign in & inspect DB invariant
        var verifyLogin = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(winner.dto.Email, "OwnerAdminPass#2026!", null),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, verifyLogin.StatusCode);
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var admins = await db.Users.Where(u => u.Role == AppRoles.Administrator).ToListAsync();
            var soleAdmin = Assert.Single(admins);
            Assert.Equal(winner.dto.UserId, soleAdmin.Id);
            Assert.False(soleAdmin.IsDisabled);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G15")]
    public async Task ThreeRoleHierarchy_HostConsentCeiling_AndImmediateSessionTerminationOnRestrictionOrSuspension()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200, relayOnly: false);
        using var admin = factory.CreateClient();
        using var anon = factory.CreateClient();
        await ProvisionPrimaryAdminAsync(admin);

        // Create Controller account
        var ctrlUserRes = await admin.PostAsJsonAsync("/api/users",
            new CreateUserRequestDto("controller@pilot.local", "Pilot Controller", AppRoles.Controller, "PilotCtrlPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.Created, ctrlUserRes.StatusCode);
        var ctrlUser = (await ctrlUserRes.Content.ReadFromJsonAsync<UserDto>(WebJson))!;

        var ctrlLogin = (await (await anon.PostAsJsonAsync("/api/auth/login",
            new LoginRequestDto("controller@pilot.local", "PilotCtrlPass#2026!", null), WebJson))
            .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        using var ctrl = factory.CreateClient();
        ctrl.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", ctrlLogin.AccessToken);

        // Register & approve Controller workstation
        var ctrlDeviceId = Guid.NewGuid();
        (await ctrl.PostAsJsonAsync("/api/controller-devices/register",
            new RegisterControllerDeviceRequestDto(ctrlDeviceId, "PILOT-CTRL-PC", "Windows 11", "1.0.0-stage2g1.5",
                new DeviceIdentityService().CreateDeviceKeyPair().Fingerprint, "10.0.0.15"), WebJson)).EnsureSuccessStatusCode();
        (await admin.PostAsync($"/api/controller-devices/{ctrlDeviceId}/approve", null)).EnsureSuccessStatusCode();

        // Controller creates a Host invitation with ViewScreen | ControlMouse | ControlKeyboard (NO AudioAccess, NO Unattended)
        var consentedMask = DevicePermission.ViewScreen | DevicePermission.ControlMouse | DevicePermission.ControlKeyboard;
        var invRes = await ctrl.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
            TargetDeviceName: "FRIEND-PC",
            ExpiresInMinutes: 60,
            AutoApprove: true,
            EnableUnattended: false,
            GrantedPermissions: consentedMask), WebJson);
        Assert.Equal(HttpStatusCode.Created, invRes.StatusCode);
        var inv = (await invRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

        // Friend's Host consents & enrols directly -> immediately approved for Controller without Admin bottleneck
        var hostIdSvc = new DeviceIdentityService();
        var hostKp = hostIdSvc.CreateDeviceKeyPair();
        var enrolRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "FRIEND-PC", "Windows 11 Home", "1.0.0-stage2g1.5", hostKp.PublicKeyBase64, inv.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "HW-FRIEND-01", "192.168.1.44"), WebJson);
        Assert.Equal(HttpStatusCode.Created, enrolRes.StatusCode);
        var hostDevice = (await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;
        Assert.True(hostDevice.IsApproved);
        Assert.Equal(consentedMask, hostDevice.ConsentedPermissions);
        Assert.False(hostDevice.ConsentedUnattendedAccess);

        // Host authenticates and comes Online
        var ch = (await (await anon.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(hostDevice.Id), WebJson))
            .Content.ReadFromJsonAsync<DeviceChallengeDto>(WebJson))!;
        var sig = hostIdSvc.SignChallenge(hostKp.ProtectedPrivateKey, Convert.FromBase64String(ch.NonceBase64));
        var hostAuth = (await (await anon.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(hostDevice.Id, ch.NonceBase64, Convert.ToBase64String(sig)), WebJson))
            .Content.ReadFromJsonAsync<DeviceAuthResponseDto>(WebJson))!;
        using var hostClient = factory.CreateClient();
        hostClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", hostAuth.AccessToken);
        (await hostClient.PatchAsJsonAsync($"/api/devices/{hostDevice.Id}/status",
            new UpdateDeviceStatusDto(DeviceStatus.Online, "192.168.1.44"), WebJson)).EnsureSuccessStatusCode();

        // Host appears in Controller's device list
        var ctrlDevices = (await ctrl.GetFromJsonAsync<IReadOnlyList<DeviceDto>>("/api/devices", WebJson))!;
        var visibleHost = Assert.Single(ctrlDevices, d => d.Id == hostDevice.Id);
        Assert.Equal(DeviceStatus.Online, visibleHost.Status);

        // Administrator CANNOT expand permissions or unattended access beyond Host's consented ceiling (403 Forbidden)
        var expandPermRes = await admin.PutAsJsonAsync("/api/permissions", new UpsertPermissionDto(
            ctrlUser.Id, hostDevice.Id, DevicePermissionBundles.StandardRemoteControl, AllowUnattendedAccess: false), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, expandPermRes.StatusCode);

        var expandUnattendedRes = await admin.PatchAsJsonAsync($"/api/devices/{hostDevice.Id}/unattended",
            new ToggleUnattendedDto(true), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, expandUnattendedRes.StatusCode);

        // Controller starts active session -> Admin restricts permissions to ViewScreen only -> active session immediately revoked
        var sess1 = (await (await ctrl.PostAsJsonAsync("/api/sessions",
            new SessionRequestDto(hostDevice.Id, ctrlDeviceId, "PILOT-CTRL-PC", RequestUnattended: false), WebJson))
            .Content.ReadFromJsonAsync<SessionDto>(WebJson))!;
        Assert.Equal(consentedMask, sess1.GrantedPermissions);

        var restrictRes = await admin.PutAsJsonAsync("/api/permissions", new UpsertPermissionDto(
            ctrlUser.Id, hostDevice.Id, DevicePermission.ViewScreen, AllowUnattendedAccess: false), WebJson);
        Assert.Equal(HttpStatusCode.OK, restrictRes.StatusCode);

        var sess1AfterRestrict = (await admin.GetFromJsonAsync<SessionDto>($"/api/sessions/{sess1.Id}", WebJson))!;
        Assert.Equal(SessionState.Revoked, sess1AfterRestrict.State);

        // Controller starts second session (now ViewScreen only) -> Admin suspends Controller -> active session immediately revoked
        var sess2 = (await (await ctrl.PostAsJsonAsync("/api/sessions",
            new SessionRequestDto(hostDevice.Id, ctrlDeviceId, "PILOT-CTRL-PC", RequestUnattended: false), WebJson))
            .Content.ReadFromJsonAsync<SessionDto>(WebJson))!;
        Assert.Equal(DevicePermission.ViewScreen, sess2.GrantedPermissions);

        var suspendCtrlRes = await admin.PatchAsJsonAsync($"/api/users/{ctrlUser.Id}/status", new UpdateUserStatusDto(true), WebJson);
        Assert.Equal(HttpStatusCode.OK, suspendCtrlRes.StatusCode);

        var sess2AfterSuspend = (await admin.GetFromJsonAsync<SessionDto>($"/api/sessions/{sess2.Id}", WebJson))!;
        Assert.Equal(SessionState.Revoked, sess2AfterSuspend.State);

        // Suspended Controller cannot sign in (403 account_disabled) or use existing JWT to create sessions (401)
        Assert.Equal(HttpStatusCode.Forbidden,
            (await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("controller@pilot.local", "PilotCtrlPass#2026!", null), WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await ctrl.PostAsJsonAsync("/api/sessions", new SessionRequestDto(hostDevice.Id, ctrlDeviceId, "PILOT-CTRL-PC", RequestUnattended: false), WebJson)).StatusCode);
    }

    [Fact]
    [Trait("Category", "Stage2G15")]
    public async Task ControllerIpPrivacy_ZeroIpOrRelayLeakAcrossAllControllerEndpoints_WhileAdminRetainsFullAuditedVisibility()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200, relayOnly: false);
        using var admin = factory.CreateClient();
        using var anon = factory.CreateClient();
        await ProvisionPrimaryAdminAsync(admin, "privacy-admin@pilot.local");

        var ctrlUser = (await (await admin.PostAsJsonAsync("/api/users",
            new CreateUserRequestDto("privacy-ctrl@pilot.local", "Privacy Controller", AppRoles.Controller, "PrivCtrlPass#2026!"), WebJson))
            .Content.ReadFromJsonAsync<UserDto>(WebJson))!;
        var ctrlLogin = (await (await anon.PostAsJsonAsync("/api/auth/login",
            new LoginRequestDto("privacy-ctrl@pilot.local", "PrivCtrlPass#2026!", null), WebJson))
            .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        using var ctrl = factory.CreateClient();
        ctrl.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", ctrlLogin.AccessToken);

        var ctrlDevId = Guid.NewGuid();
        (await ctrl.PostAsJsonAsync("/api/controller-devices/register",
            new RegisterControllerDeviceRequestDto(ctrlDevId, "PRIV-CTRL", "Windows 11", "1.0.0-stage2g1.5",
                new DeviceIdentityService().CreateDeviceKeyPair().Fingerprint, "10.99.4.22"), WebJson)).EnsureSuccessStatusCode();
        (await admin.PostAsync($"/api/controller-devices/{ctrlDevId}/approve", null)).EnsureSuccessStatusCode();

        // Enrol a Host owned by Controller with private IP 192.168.88.14
        var inv = (await (await ctrl.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto("PRIV-HOST", ExpiresInMinutes: 60, AutoApprove: true, EnableUnattended: true), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var idSvc = new DeviceIdentityService();
        var kp = idSvc.CreateDeviceKeyPair();
        var host = (await (await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "PRIV-HOST", "Windows 11", "1.0.0-stage2g1.5", kp.PublicKeyBase64, inv.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "HW-PRIV-1", "192.168.88.14"), WebJson))
            .Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;

        // Seed public IPv4 + IPv6 + proxy + TURN observations and an audit event mentioning IPs
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var devEntity = await db.Devices.SingleAsync(d => d.Id == host.Id);
            devEntity.LastObservedPublicIp = "203.0.113.42";
            devEntity.LastReportedPrivateIp = "192.168.88.14";
            devEntity.Status = DeviceStatus.Online;

            var ctrlEntity = await db.ControllerDevices.SingleAsync(c => c.Id == ctrlDevId);
            ctrlEntity.LastObservedPublicIp = "2001:db8::42";
            ctrlEntity.LastReportedPrivateIp = "10.99.4.22";

            db.NetworkObservations.Add(new NetworkObservationEntity
            {
                Id = Guid.NewGuid(),
                EntityKind = NetworkObservationKind.Host,
                DeviceId = host.Id,
                DeviceName = host.DisplayName,
                UserId = ctrlUser.Id,
                ObservedPublicIp = "203.0.113.42",
                ReportedPrivateIp = "192.168.88.14",
                TurnRelayAddress = "turn.test.local:3478",
                IntermediaryProxyAddress = "198.51.100.5",
                ConnectionMode = NetworkConnectionMode.TurnRelay,
                IsCurrent = true,
                FirstObservedAt = DateTimeOffset.UtcNow,
                LastObservedAt = DateTimeOffset.UtcNow
            });

            db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "DiagnosticNetworkEvent",
                ActorUserId = ctrlUser.Id,
                ActorEmail = ctrlLogin.Email,
                TargetDeviceId = host.Id,
                Summary = "Host connected from 203.0.113.42 (private 192.168.88.14, ipv6 2001:db8::42) via turn.test.local:3478.",
                OccurredAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        // Prompt 6: Authorized Controller may see their own Host's ObservedPublicIp (203.0.113.42),
        // while private LAN IPs, other Controllers' IPs, proxy headers, and internal TURN endpoints remain strictly Admin-only.
        string[] alwaysForbiddenSecrets = ["192.168.88.14", "10.99.4.22", "2001:db8::42", "198.51.100.5", "turn.test.local"];
        string[] controllerReadPaths =
        [
            "/api/devices",
            "/api/overview",
            "/api/network/controller/self",
            $"/api/network/controller/hosts/{host.Id}",
            "/api/config/runtime"
        ];

        foreach (var path in controllerReadPaths)
        {
            var resp = await ctrl.GetAsync(path);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var raw = await resp.Content.ReadAsStringAsync();
            foreach (var secret in alwaysForbiddenSecrets)
            {
                Assert.DoesNotContain(secret, raw, StringComparison.OrdinalIgnoreCase);
            }

            if (path is "/api/devices" or "/api/overview" || path.StartsWith("/api/network/controller/hosts/", StringComparison.Ordinal))
            {
                Assert.Contains("203.0.113.42", raw, StringComparison.OrdinalIgnoreCase);
            }
            else
            {
                Assert.DoesNotContain("203.0.113.42", raw, StringComparison.OrdinalIgnoreCase);
            }
        }

        // Controller denied on all Admin network endpoints
        Assert.Equal(HttpStatusCode.Forbidden, (await ctrl.GetAsync("/api/network/admin/devices")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await ctrl.GetAsync("/api/network/admin/history")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await ctrl.PostAsJsonAsync("/api/network/admin/retention/purge", new NetworkRetentionPurgeRequestDto(7), WebJson)).StatusCode);

        // Administrator retains full distinct IP, TURN relay, proxy, and audit visibility
        var adminDevices = (await admin.GetFromJsonAsync<IReadOnlyList<AdminNetworkDeviceSummaryDto>>("/api/network/admin/devices", WebJson))!;
        var adminHost = Assert.Single(adminDevices, d => d.DeviceId == host.Id && d.EntityKind == NetworkObservationKind.Host);
        Assert.Equal("203.0.113.42", adminHost.Current.ObservedPublicIp);
        Assert.Equal("192.168.88.14", adminHost.Current.ReportedPrivateIp);
        Assert.Equal("turn.test.local:3478", adminHost.Current.TurnRelayAddress);
        Assert.Equal("198.51.100.5", adminHost.Current.IntermediaryProxyAddress);

        var adminCtrlRow = Assert.Single(adminDevices, d => d.DeviceId == ctrlDevId && d.EntityKind == NetworkObservationKind.Controller);
        Assert.Equal("2001:db8::42", adminCtrlRow.Current.ObservedPublicIp);
        Assert.Equal("10.99.4.22", adminCtrlRow.Current.ReportedPrivateIp);
    }

    [Fact]
    [Trait("Category", "Stage2G15")]
    public async Task AdaptiveConnectivity_DirectStunAndTurnFallback_DefaultToAllPolicy_AndSupportRelayOnlyOverride()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200, relayOnly: false);
        using var admin = factory.CreateClient();
        using var anon = factory.CreateClient();
        await ProvisionPrimaryAdminAsync(admin, "adaptive-admin@pilot.local");

        // 1. Health reports adaptive mode ("all") by default
        var health = await anon.GetFromJsonAsync<JsonElement>("/api/health", WebJson);
        Assert.True(health.GetProperty("ready").GetBoolean());
        Assert.True(health.GetProperty("turnConfigured").GetBoolean());
        Assert.False(health.GetProperty("relayOnly").GetBoolean());
        Assert.Equal("all", health.GetProperty("iceTransportPolicy").GetString());

        // Enrol an online Host
        var inv = (await (await admin.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto("ADAPTIVE-HOST", ExpiresInMinutes: 60, AutoApprove: true, EnableUnattended: true), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var idSvc = new DeviceIdentityService();
        var kp = idSvc.CreateDeviceKeyPair();
        var host = (await (await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "ADAPTIVE-HOST", "Windows 11", "1.0.0-stage2g1.5", kp.PublicKeyBase64, inv.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "HW-ADAPT-1", "192.168.10.10"), WebJson))
            .Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;
        (await admin.PatchAsJsonAsync($"/api/devices/{host.Id}/status", new UpdateDeviceStatusDto(DeviceStatus.Online), WebJson)).EnsureSuccessStatusCode();

        // 2. Session 1: Adaptive Direct WebRTC (STUN + TURN offered; direct srflx pair accepted)
        var sess1 = (await (await admin.PostAsJsonAsync("/api/sessions",
            new SessionRequestDto(host.Id, null, "ADMIN-CTRL", RequestUnattended: true), WebJson))
            .Content.ReadFromJsonAsync<SessionDto>(WebJson))!;
        Assert.False(sess1.RelayOnlyEnforced);

        var iceCfg = (await (await admin.PostAsync($"/api/sessions/{sess1.Id}/ice-config", null))
            .Content.ReadFromJsonAsync<IceServerConfigDto>(WebJson))!;
        Assert.Equal("all", iceCfg.IceTransportPolicy);
        Assert.NotEmpty(iceCfg.StunUrls);
        Assert.NotEmpty(iceCfg.TurnUrls);
        Assert.False(string.IsNullOrWhiteSpace(iceCfg.TurnUsername));
        Assert.False(string.IsNullOrWhiteSpace(iceCfg.TurnCredential));

        (await admin.PostAsJsonAsync($"/api/sessions/{sess1.Id}/transition",
            new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "ICE gathering"), WebJson)).EnsureSuccessStatusCode();
        var directConn = await admin.PostAsJsonAsync($"/api/sessions/{sess1.Id}/transition",
            new TransitionSessionRequestDto(
                SessionState.Connected,
                new SelectedCandidatePairDto(sess1.Id, "srflx", "srflx", "udp", string.Empty, "succeeded"),
                "Direct WebRTC established via STUN"), WebJson);
        Assert.Equal(HttpStatusCode.OK, directConn.StatusCode);

        // Terminate session 1 cleanly before testing TURN relay fallback (Connected -> Disconnected -> Completed)
        (await admin.PostAsJsonAsync($"/api/sessions/{sess1.Id}/transition",
            new TransitionSessionRequestDto(SessionState.Disconnected, null, "Disconnecting direct test"), WebJson)).EnsureSuccessStatusCode();
        (await admin.PostAsJsonAsync($"/api/sessions/{sess1.Id}/transition",
            new TransitionSessionRequestDto(SessionState.Completed, null, "Completed direct test"), WebJson)).EnsureSuccessStatusCode();

        // 3. Session 2: TURN relay fallback under adaptive policy
        var sess2 = (await (await admin.PostAsJsonAsync("/api/sessions",
            new SessionRequestDto(host.Id, null, "ADMIN-CTRL", RequestUnattended: true), WebJson))
            .Content.ReadFromJsonAsync<SessionDto>(WebJson))!;
        (await admin.PostAsJsonAsync($"/api/sessions/{sess2.Id}/transition",
            new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "Falling back to TURN"), WebJson)).EnsureSuccessStatusCode();
        var turnConn = await admin.PostAsJsonAsync($"/api/sessions/{sess2.Id}/transition",
            new TransitionSessionRequestDto(
                SessionState.Connected,
                new SelectedCandidatePairDto(sess2.Id, "relay", "relay", "tls", "turn.test.local:5349", "succeeded"),
                "Automatic TURN TLS fallback succeeded"), WebJson);
        Assert.Equal(HttpStatusCode.OK, turnConn.StatusCode);
        (await admin.PostAsJsonAsync($"/api/sessions/{sess2.Id}/transition",
            new TransitionSessionRequestDto(SessionState.Disconnected, null, "Disconnecting TURN test"), WebJson)).EnsureSuccessStatusCode();
        (await admin.PostAsJsonAsync($"/api/sessions/{sess2.Id}/transition",
            new TransitionSessionRequestDto(SessionState.Completed, null, "Completed TURN test"), WebJson)).EnsureSuccessStatusCode();

        // 4. Administrator switches RelayOnly = true via /api/config/relay -> new sessions enforce relay-only
        var toggleRelayRes = await admin.PutAsJsonAsync("/api/config/relay", new UpdateRelaySettingsDto(
            Environment: "Development",
            BackendBaseUrl: "https://rdp.pilot.example",
            TurnHost: "turn.test.local",
            TurnPort: 3478,
            TurnTransport: "udp",
            TurnRealm: "turn.test.local",
            LoadProfileDefaults: false,
            RelayOnly: true,
            StunUrls: ["stun:turn.test.local:3478"]), WebJson);
        Assert.Equal(HttpStatusCode.OK, toggleRelayRes.StatusCode);

        var sess3 = (await (await admin.PostAsJsonAsync("/api/sessions",
            new SessionRequestDto(host.Id, null, "ADMIN-CTRL", RequestUnattended: true), WebJson))
            .Content.ReadFromJsonAsync<SessionDto>(WebJson))!;
        Assert.True(sess3.RelayOnlyEnforced);
        var iceCfgRelay = (await (await admin.PostAsync($"/api/sessions/{sess3.Id}/ice-config", null))
            .Content.ReadFromJsonAsync<IceServerConfigDto>(WebJson))!;
        Assert.Equal("relay", iceCfgRelay.IceTransportPolicy);
    }
}
