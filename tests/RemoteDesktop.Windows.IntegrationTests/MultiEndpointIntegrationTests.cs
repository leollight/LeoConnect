using System.Net;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Ipc;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Host.Service;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class MultiEndpointIntegrationTests
{
    [Fact]
    [Trait("Category", "MultiEndpoint")]
    public async Task MultipleSimulatedHosts_EnrolApproveAuthenticate_AndConnectConcurrentSignalR_WithIsolatedIdentities()
    {
        await using var backend = new IsolatedKestrelBackend();
        await backend.StartAsync();

        using var anonClient = backend.CreateHttpClient();
        var setupRes = await anonClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "multi-admin@test.local",
            "Multi-Endpoint Admin",
            "TestAdminPass#2026"));
        Assert.Equal(HttpStatusCode.Created, setupRes.StatusCode);
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        Assert.NotNull(adminAuth);

        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        // Issue two manual single-use tokens and one unattended bootstrap package
        var tok1Res = await adminHttp.PostAsJsonAsync("/api/devices/enrolment-token",
            new CreateEnrolmentTokenRequestDto("SIM-HOST-01", AutoApprove: false, EnableUnattended: false));
        var tok2Res = await adminHttp.PostAsJsonAsync("/api/devices/enrolment-token",
            new CreateEnrolmentTokenRequestDto("SIM-HOST-02", AutoApprove: false, EnableUnattended: false));
        var pkg3Res = await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("SIM-HOST-03", null, 30, AutoApprove: true, EnableUnattendedAccess: true));

        var tok1 = (await tok1Res.Content.ReadFromJsonAsync<EnrolmentTokenDto>(MultiEndpointTestHelpers.WebJsonOptions))!.Token;
        var tok2 = (await tok2Res.Content.ReadFromJsonAsync<EnrolmentTokenDto>(MultiEndpointTestHelpers.WebJsonOptions))!.Token;
        var pkg3Json = await pkg3Res.Content.ReadFromJsonAsync<JsonElement>();
        var tok3 = pkg3Json.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);
        var statusUpdates = new List<(Guid Id, DeviceStatus Status)>();
        controller.DeviceUpdated += dto =>
        {
            lock (statusUpdates)
                statusUpdates.Add((dto.Id, dto.Status));
        };

        await controller.SignInAsync(backend.BaseUrl, "multi-admin@test.local", "TestAdminPass#2026");

        await using var host1 = new SimulatedHostEndpoint("SIM-HOST-01", $"sim-hw-01-{Guid.NewGuid():N}");
        await using var host2 = new SimulatedHostEndpoint("SIM-HOST-02", $"sim-hw-02-{Guid.NewGuid():N}");
        await using var host3 = new SimulatedHostEndpoint("SIM-HOST-03", $"sim-hw-03-{Guid.NewGuid():N}");

        try
        {
            var res1 = await host1.EnrolAsync(backend.BaseUrl, tok1);
            var res2 = await host2.EnrolAsync(backend.BaseUrl, tok2);
            var res3 = await host3.EnrolAsync(backend.BaseUrl, tok3);

            // Distinct device IDs, fingerprints, and isolated config/key files on disk
            Assert.NotEqual(res1.Device.Id, res2.Device.Id);
            Assert.NotEqual(res2.Device.Id, res3.Device.Id);
            Assert.NotEqual(res1.PublicKeyFingerprint, res2.PublicKeyFingerprint);
            Assert.NotEqual(res1.Configuration.IdentityFilePath, res2.Configuration.IdentityFilePath);
            Assert.False(res1.Device.IsApproved);
            Assert.False(res2.Device.IsApproved);
            Assert.True(res3.Device.IsApproved);

            // Unapproved devices must be rejected during challenge/authenticate until explicitly approved
            var ch1 = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(res1.Device.Id)))
                .Content.ReadFromJsonAsync<DeviceChallengeDto>(MultiEndpointTestHelpers.WebJsonOptions);
            var rawKey1 = await File.ReadAllBytesAsync(res1.Configuration.IdentityFilePath);
            var sig1 = host1.IdentityService.SignChallenge(rawKey1, Convert.FromBase64String(ch1!.NonceBase64));
            var unapprovedAuth = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
                new DeviceChallengeResponseDto(res1.Device.Id, ch1.NonceBase64, Convert.ToBase64String(sig1)));
            Assert.Equal(HttpStatusCode.Forbidden, unapprovedAuth.StatusCode);

            // Approve Host-1 and Host-2
            Assert.Equal(HttpStatusCode.OK, (await adminHttp.PostAsync($"/api/devices/{res1.Device.Id}/approve", null)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await adminHttp.PostAsync($"/api/devices/{res2.Device.Id}/approve", null)).StatusCode);

            // Start all 3 simulated HostWorkers concurrently
            await Task.WhenAll(
                host1.StartWorkerAsync(),
                host2.StartWorkerAsync(),
                host3.StartWorkerAsync());

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host1.Worker!.HubState == HubConnectionState.Connected
                    && host2.Worker!.HubState == HubConnectionState.Connected
                    && host3.Worker!.HubState == HubConnectionState.Connected,
                TimeSpan.FromSeconds(10),
                "All 3 simulated hosts did not reach SignalR Connected state.");

            var devices = await controller.GetAuthorisedDevicesAsync();
            Assert.Equal(DeviceStatus.Online, devices.Single(d => d.Id == res1.Device.Id).Status);
            Assert.Equal(DeviceStatus.Online, devices.Single(d => d.Id == res2.Device.Id).Status);
            Assert.Equal(DeviceStatus.Online, devices.Single(d => d.Id == res3.Device.Id).Status);

            // Gracefully stop Host-2 and confirm only Host-2 moves Offline while Host-1 and Host-3 stay Online
            await host2.StopWorkerAsync();
            await MultiEndpointTestHelpers.WaitUntilAsync(() =>
            {
                lock (statusUpdates)
                    return statusUpdates.Any(u => u.Id == res2.Device.Id && u.Status == DeviceStatus.Offline);
            }, TimeSpan.FromSeconds(5), "Controller did not observe Host-2 Offline SignalR notification.");

            var refreshed = await controller.GetAuthorisedDevicesAsync();
            Assert.Equal(DeviceStatus.Online, refreshed.Single(d => d.Id == res1.Device.Id).Status);
            Assert.Equal(DeviceStatus.Offline, refreshed.Single(d => d.Id == res2.Device.Id).Status);
            Assert.Equal(DeviceStatus.Online, refreshed.Single(d => d.Id == res3.Device.Id).Status);
        }
        finally
        {
            if (Directory.Exists(ctrlDir))
                try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "MultiEndpoint")]
    public async Task ConcurrentControllersAndHosts_SessionLifecycle_RelayVerification_AndCrossSessionIsolation()
    {
        await using var backend = new IsolatedKestrelBackend();
        await backend.StartAsync();

        using var anonClient = backend.CreateHttpClient();
        var setupRes = await anonClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "sess-admin@test.local",
            "Session Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        // Create second independent Controller user
        var userRes = await adminHttp.PostAsJsonAsync("/api/users", new CreateUserRequestDto(
            "operator@test.local",
            "Test Controller",
            AppRoles.Controller,
            "OperatorPass#2026"));
        Assert.Equal(HttpStatusCode.Created, userRes.StatusCode);
        var operatorUser = await userRes.Content.ReadFromJsonAsync<UserDto>(MultiEndpointTestHelpers.WebJsonOptions);

        // Enrol two independent unattended hosts
        var pkgA = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("SIM-PIPE-A", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();
        var pkgB = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("SIM-PIPE-B", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        await using var hostA = new SimulatedHostEndpoint("SIM-PIPE-A", $"sim-pipe-a-{Guid.NewGuid():N}");
        await using var hostB = new SimulatedHostEndpoint("SIM-PIPE-B", $"sim-pipe-b-{Guid.NewGuid():N}");
        var enrolA = await hostA.EnrolAsync(backend.BaseUrl, pkgA.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        var enrolB = await hostB.EnrolAsync(backend.BaseUrl, pkgB.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);

        // Grant Operator permission strictly to Host-B (not Host-A)
        var permRes = await adminHttp.PutAsJsonAsync("/api/permissions",
            new UpsertPermissionDto(operatorUser!.Id, enrolB.Device.Id, DevicePermission.ViewScreen | DevicePermission.ControlMouse | DevicePermission.ControlKeyboard, AllowUnattendedAccess: true));
        Assert.Equal(HttpStatusCode.OK, permRes.StatusCode);

        await hostA.StartWorkerAsync(enablePipeServerLoop: true);
        await hostB.StartWorkerAsync(enablePipeServerLoop: false);
        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => hostA.Worker!.HubState == HubConnectionState.Connected && hostB.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Both hosts must connect to SignalR.");

        await using var pipeAgentA = await hostA.ConnectPipeAgentAsync();

        var ctrlStoreA = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDirA);
        var ctrlStoreB = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDirB);
        await using var adminController = new SessionClient(ctrlStoreA);
        await using var opController = new SessionClient(ctrlStoreB);

        try
        {
            var receivedByAdmin = new List<CaptureFramePreviewDto>();
            var receivedByOperator = new List<CaptureFramePreviewDto>();
            adminController.CapturedFrameReceived += f => { lock (receivedByAdmin) receivedByAdmin.Add(f); };
            opController.CapturedFrameReceived += f => { lock (receivedByOperator) receivedByOperator.Add(f); };

            await adminController.SignInAsync(backend.BaseUrl, "sess-admin@test.local", "TestAdminPass#2026");
            await opController.SignInAsync(backend.BaseUrl, "operator@test.local", "OperatorPass#2026");
            await adminController.ApproveControllerDeviceAsync(opController.ControllerDeviceId);

            // Operator must be denied session to Host-A
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                opController.ConnectToDeviceAsync(enrolA.Device, unattended: true));

            // Launch concurrent sessions: Admin -> Host-A, Controller -> Host-B
            var (sessionA, relayDetailA) = await adminController.ConnectToDeviceAsync(enrolA.Device, unattended: true);
            var (sessionB, relayDetailB) = await opController.ConnectToDeviceAsync(enrolB.Device, unattended: true);
            Assert.Contains("Relay credentials issued", relayDetailA);
            Assert.Contains("Ephemeral media transport credentials issued", relayDetailB);
            Assert.DoesNotContain("turn.test.local", relayDetailB, StringComparison.OrdinalIgnoreCase);

            var pipeGrantA = await pipeAgentA.WaitForSessionGrantAsync(sessionA.Id, TimeSpan.FromSeconds(5));
            Assert.Equal(sessionA.Id, pipeGrantA.SessionId);
            Assert.True(pipeGrantA.RelayOnlyEnforced);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => hostA.Worker!.ActiveAuthorisedSessionId == sessionA.Id
                    && hostB.Worker!.ActiveAuthorisedSessionId == sessionB.Id,
                TimeSpan.FromSeconds(5),
                "Both hosts did not register distinct active sessions.");

            // Transition Session-A through RelayConnecting -> Connected (relay-only enforcement)
            using (var opHttp = backend.CreateHttpClient(opController.AccessToken))
            {
                // Cross-session tampering: Operator tries transitioning Admin's Session-A -> Forbidden
                var spoofRes = await opHttp.PostAsJsonAsync($"/api/sessions/{sessionA.Id}/transition",
                    new TransitionSessionRequestDto(SessionState.Completed, null, "Cross-controller hijack attempt"));
                Assert.Equal(HttpStatusCode.Forbidden, spoofRes.StatusCode);
            }

            var relConnRes = await adminHttp.PostAsJsonAsync($"/api/sessions/{sessionA.Id}/transition",
                new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "ICE relay gathering"));
            Assert.Equal(HttpStatusCode.OK, relConnRes.StatusCode);

            var connectedRes = await adminHttp.PostAsJsonAsync($"/api/sessions/{sessionA.Id}/transition",
                new TransitionSessionRequestDto(
                    SessionState.Connected,
                    new SelectedCandidatePairDto(sessionA.Id, "relay", "relay", "udp", "turn.test.local:3478", "succeeded"),
                    "Relay path established"));
            Assert.Equal(HttpStatusCode.OK, connectedRes.StatusCode);

            // Host-A enters InSession while Host-B stays Online
            var currentDevices = await adminController.GetAuthorisedDevicesAsync();
            Assert.Equal(DeviceStatus.InSession, currentDevices.Single(d => d.Id == enrolA.Device.Id).Status);
            Assert.Equal(DeviceStatus.Online, currentDevices.Single(d => d.Id == enrolB.Device.Id).Status);

            // Real NamedPipe -> HostWorker -> SignalR -> Controller delivery isolated strictly to Admin controller
            var tinyJpeg = Convert.ToBase64String(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9 });
            await pipeAgentA.SendPreviewFrameAsync(new CaptureFramePreviewPayload(
                sessionA.Id, 0, 1280, 720, "SimulatedDxgi", 1, tinyJpeg, DateTimeOffset.UtcNow));

            await MultiEndpointTestHelpers.WaitUntilAsync(() =>
            {
                lock (receivedByAdmin)
                    return receivedByAdmin.Any(f => f.SessionId == sessionA.Id && f.FrameNumber == 1);
            }, TimeSpan.FromSeconds(5), "Admin controller did not receive Host-A frame via real pipe and SignalR.");

            lock (receivedByOperator)
                Assert.Empty(receivedByOperator);

            // Transition Connected Session-A through valid Disconnected -> Completed lifecycle
            var discRes = await adminHttp.PostAsJsonAsync($"/api/sessions/{sessionA.Id}/transition",
                new TransitionSessionRequestDto(SessionState.Disconnected, null, "Controller ended media session"));
            Assert.Equal(HttpStatusCode.OK, discRes.StatusCode);

            var compRes = await adminHttp.PostAsJsonAsync($"/api/sessions/{sessionA.Id}/transition",
                new TransitionSessionRequestDto(SessionState.Completed, null, "Session completed cleanly"));
            Assert.Equal(HttpStatusCode.OK, compRes.StatusCode);

            // Session-A Host-A returns Online while Session-B on Host-B stays active
            var afterTermDevices = await adminController.GetAuthorisedDevicesAsync();
            Assert.Equal(DeviceStatus.Online, afterTermDevices.Single(d => d.Id == enrolA.Device.Id).Status);
            Assert.Equal(sessionB.Id, hostB.Worker!.ActiveAuthorisedSessionId);
            Assert.Equal(sessionB.Id, opController.ActiveSessionId);

            // Operator terminates Session-B (Authorised -> Cancelled) -> Host-B clears ActiveAuthorisedSessionId via SessionRevoked
            await opController.TerminateSessionAsync(sessionB.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => hostB.Worker!.ActiveAuthorisedSessionId is null,
                TimeSpan.FromSeconds(5),
                "Host-B did not clear active session after SessionRevoked.");
            Assert.Null(opController.ActiveSessionId);
        }
        finally
        {
            if (Directory.Exists(ctrlDirA)) try { Directory.Delete(ctrlDirA, recursive: true); } catch { }
            if (Directory.Exists(ctrlDirB)) try { Directory.Delete(ctrlDirB, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "MultiEndpoint")]
    public async Task HostWorker_And_SessionClient_RecoverFromBackendConnectionInterruption_AndReconnect()
    {
        await using var backend = new IsolatedKestrelBackend();
        await backend.StartAsync();

        using var anonClient = backend.CreateHttpClient();
        var setupRes = await anonClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "reconn-admin@test.local",
            "Reconnect Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("SIM-RECONNECT", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        await using var host = new SimulatedHostEndpoint("SIM-RECONNECT", $"sim-reconn-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        var originalDeviceId = enrolled.Device.Id;
        var originalFp = enrolled.PublicKeyFingerprint;

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(
            ctrlStore,
            hubReconnectDelays: [TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(250), TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)]);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, "reconn-admin@test.local", "TestAdminPass#2026");
            await host.StartWorkerAsync();

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.HubState == HubConnectionState.Connected
                    && controller.HubState == HubConnectionState.Connected,
                TimeSpan.FromSeconds(10),
                "Host and Controller did not connect initially.");

            // Hard network/backend interruption on the active loopback port
            await backend.StopAsync();

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.State == HostServiceRuntimeState.DegradedBackend
                    && host.Worker.FailedBackendAttempts >= 1,
                TimeSpan.FromSeconds(10),
                "HostWorker did not enter DegradedBackend during backend interruption.");

            // Identity and hardware fingerprint remain untouched across interruption
            Assert.Equal(originalDeviceId, host.Configuration!.DeviceId);
            Assert.Equal(originalFp, host.Configuration.PublicKeyFingerprint);

            // Controller call fails cleanly while backend is offline
            await Assert.ThrowsAnyAsync<HttpRequestException>(() => controller.GetAuthorisedDevicesAsync());

            // Restore backend on the exact same port + DB root + signing secret
            await backend.RestartSamePortAsync();

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.State == HostServiceRuntimeState.Running
                    && host.Worker.HubState == HubConnectionState.Connected,
                TimeSpan.FromSeconds(15),
                "HostWorker failed to reconnect after backend restoration.");

            await MultiEndpointTestHelpers.WaitUntilAsync(async () =>
            {
                var devices = await controller.GetAuthorisedDevicesAsync();
                return devices.Single(d => d.Id == originalDeviceId).Status == DeviceStatus.Online;
            }, TimeSpan.FromSeconds(10), "Device did not restore Online status after reconnection.");

            // Wait briefly for controller SignalR reconnect or re-establish session post-outage
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.HubState == HubConnectionState.Connected,
                TimeSpan.FromSeconds(10),
                "Controller SignalR connection did not recover.");

            var (postOutageSession, _) = await controller.ConnectToDeviceAsync(
                enrolled.Device with { Status = DeviceStatus.Online },
                unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveAuthorisedSessionId == postOutageSession.Id,
                TimeSpan.FromSeconds(5),
                "Recovered host did not receive new SessionAuthorised grant post-reconnection.");
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "MultiEndpoint")]
    public async Task NegativeSecurity_RejectsInvalidCredentials_RevokedIdentities_AndInvalidEnrolments()
    {
        await using var backend = new IsolatedKestrelBackend();
        await backend.StartAsync();

        using var anonClient = backend.CreateHttpClient();
        var setupRes = await anonClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "sec-admin@test.local",
            "Security Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        // 1. Invalid user password -> 401 Unauthorized
        var badLoginRes = await anonClient.PostAsJsonAsync("/api/auth/login",
            new LoginRequestDto("sec-admin@test.local", "WrongPassword!", null));
        Assert.Equal(HttpStatusCode.Unauthorized, badLoginRes.StatusCode);

        // 2. Rejected enrolments: invalid token (403), invalid ECDSA key (400), revoked token (403)
        var idSvc = new DeviceIdentityService();
        var (badTestPub, _, _) = idSvc.CreateDeviceKeyPair();
        var invalidTokEnrol = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "ROGUE-HOST", "Windows 11", "1.0.0", badTestPub, "ENR-DOES-NOT-EXIST",
            new DeviceCapabilitiesDto(1, true, true, "None", false, false),
            MachineHardwareId: "rogue-hw"));
        Assert.Equal(HttpStatusCode.Forbidden, invalidTokEnrol.StatusCode);

        var validTok = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-token",
            new CreateEnrolmentTokenRequestDto("TMP-HOST", AutoApprove: true, EnableUnattended: true)))
            .Content.ReadFromJsonAsync<EnrolmentTokenDto>(MultiEndpointTestHelpers.WebJsonOptions);

        var badKeyEnrol = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "BAD-KEY-HOST", "Windows 11", "1.0.0", "not-valid-spki-base64", validTok!.Token,
            new DeviceCapabilitiesDto(1, true, true, "None", false, false),
            MachineHardwareId: "bad-key-hw"));
        Assert.Equal(HttpStatusCode.BadRequest, badKeyEnrol.StatusCode);

        var revokedTok = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-token",
            new CreateEnrolmentTokenRequestDto("REVOKED-TOK-HOST", AutoApprove: true, EnableUnattended: true)))
            .Content.ReadFromJsonAsync<EnrolmentTokenDto>(MultiEndpointTestHelpers.WebJsonOptions);
        Assert.Equal(HttpStatusCode.OK, (await adminHttp.PostAsync($"/api/devices/enrolment-token/{revokedTok!.Id}/revoke", null)).StatusCode);

        var revokedTokEnrol = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "REVOKED-TOK-HOST", "Windows 11", "1.0.0", badTestPub, revokedTok.Token,
            new DeviceCapabilitiesDto(1, true, true, "None", false, false),
            MachineHardwareId: "revoked-tok-hw"));
        Assert.Equal(HttpStatusCode.Forbidden, revokedTokEnrol.StatusCode);

        // 3. Valid enrolment + duplicate hardware conflict + consumed token replay
        var pkgVictim = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("SIM-VICTIM", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();
        var pkgSafe = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("SIM-SAFE", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var sharedHwId = $"shared-hw-{Guid.NewGuid():N}";
        await using var victimHost = new SimulatedHostEndpoint("SIM-VICTIM", sharedHwId);
        await using var safeHost = new SimulatedHostEndpoint("SIM-SAFE", $"safe-hw-{Guid.NewGuid():N}");
        await using var dupHwHost = new SimulatedHostEndpoint("SIM-DUP-HW", sharedHwId);

        var victimTok = pkgVictim.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;
        var victimEnrol = await victimHost.EnrolAsync(backend.BaseUrl, victimTok);
        var safeEnrol = await safeHost.EnrolAsync(backend.BaseUrl, pkgSafe.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);

        // Replaying consumed single-use token fails (403)
        var (dupPub, _, _) = idSvc.CreateDeviceKeyPair();
        var replayTokRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "REPLAY-HOST", "Windows 11", "1.0.0", dupPub, victimTok,
            new DeviceCapabilitiesDto(1, true, true, "None", false, false),
            MachineHardwareId: "unique-hw-replay"));
        Assert.Equal(HttpStatusCode.Forbidden, replayTokRes.StatusCode);

        // Second simulated host reusing an active MachineHardwareId fails (409 Conflict)
        var dupEx = await Assert.ThrowsAsync<HttpRequestException>(() => dupHwHost.EnrolAsync(backend.BaseUrl, validTok.Token));
        Assert.Equal(HttpStatusCode.Conflict, dupEx.StatusCode);

        // Wrong ECDSA private key signature + challenge nonce replay fail (401 Unauthorized)
        var ch = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(victimEnrol.Device.Id)))
            .Content.ReadFromJsonAsync<DeviceChallengeDto>(MultiEndpointTestHelpers.WebJsonOptions);
        var (_, wrongPrivKey, _) = idSvc.CreateDeviceKeyPair();
        var wrongSig = idSvc.SignChallenge(wrongPrivKey, Convert.FromBase64String(ch!.NonceBase64));
        var wrongSigRes = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(victimEnrol.Device.Id, ch.NonceBase64, Convert.ToBase64String(wrongSig)));
        Assert.Equal(HttpStatusCode.Unauthorized, wrongSigRes.StatusCode);

        // Consumed valid challenge cannot be replayed
        var chValid = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(victimEnrol.Device.Id)))
            .Content.ReadFromJsonAsync<DeviceChallengeDto>(MultiEndpointTestHelpers.WebJsonOptions);
        var victimKeyBytes = await File.ReadAllBytesAsync(victimEnrol.Configuration.IdentityFilePath);
        var goodSig = idSvc.SignChallenge(victimKeyBytes, Convert.FromBase64String(chValid!.NonceBase64));
        Assert.Equal(HttpStatusCode.OK, (await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(victimEnrol.Device.Id, chValid.NonceBase64, Convert.ToBase64String(goodSig)))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(victimEnrol.Device.Id, chValid.NonceBase64, Convert.ToBase64String(goodSig)))).StatusCode);

        // 4. Start both simulated hosts concurrently, open session on SIM-VICTIM, then revoke SIM-VICTIM
        await Task.WhenAll(victimHost.StartWorkerAsync(), safeHost.StartWorkerAsync());
        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => victimHost.Worker!.HubState == HubConnectionState.Connected && safeHost.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Simulated hosts did not connect.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);
        var endedReasons = new List<string>();
        controller.SessionEnded += reason => { lock (endedReasons) endedReasons.Add(reason); };

        try
        {
            await controller.SignInAsync(backend.BaseUrl, "sec-admin@test.local", "TestAdminPass#2026");
            var (victimSession, _) = await controller.ConnectToDeviceAsync(victimEnrol.Device with { Status = DeviceStatus.Online }, unattended: true);

            var revokeRes = await adminHttp.PostAsync($"/api/devices/{victimEnrol.Device.Id}/revoke", null);
            Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => victimHost.Worker!.State == HostServiceRuntimeState.Revoked
                    && victimHost.Worker.HubState == HubConnectionState.Disconnected,
                TimeSpan.FromSeconds(8),
                "Victim HostWorker did not transition to Revoked and disconnect SignalR.");

            await MultiEndpointTestHelpers.WaitUntilAsync(() =>
            {
                lock (endedReasons)
                    return endedReasons.Any(r => r.Contains(victimSession.Id.ToString(), StringComparison.OrdinalIgnoreCase));
            }, TimeSpan.FromSeconds(5), "Controller did not receive SessionRevoked notice after device revocation.");

            // Revoked device challenge is rejected (403), while SafeHost remains healthy & Online
            var revokedChallengeRes = await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(victimEnrol.Device.Id));
            Assert.Equal(HttpStatusCode.Forbidden, revokedChallengeRes.StatusCode);

            Assert.Equal(HostServiceRuntimeState.Running, safeHost.Worker!.State);
            Assert.Equal(HubConnectionState.Connected, safeHost.Worker.HubState);
            var devices = await controller.GetAuthorisedDevicesAsync();
            Assert.Equal(DeviceStatus.Revoked, devices.Single(d => d.Id == victimEnrol.Device.Id).Status);
            Assert.Equal(DeviceStatus.Online, devices.Single(d => d.Id == safeEnrol.Device.Id).Status);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "MultiEndpoint")]
    public async Task ClientInvitationWorkflow_24HourToken_PendingApproval_ApproveRejectAndRevoke_WithAuditHistoryPreserved()
    {
        await using var backend = new IsolatedKestrelBackend();
        await backend.StartAsync();

        using var anonClient = backend.CreateHttpClient();
        var setupRes = await anonClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "invite-admin@test.local",
            "Invitation Admin",
            "TestAdminPass#2026"));
        Assert.Equal(HttpStatusCode.Created, setupRes.StatusCode);

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        await using var approveHost = new SimulatedHostEndpoint("CLIENT-APPROVE", $"inv-approve-{Guid.NewGuid():N}");
        await using var rejectHost = new SimulatedHostEndpoint("CLIENT-REJECT", $"inv-reject-{Guid.NewGuid():N}");

        try
        {
            var login = await controller.SignInAsync(backend.BaseUrl, "invite-admin@test.local", "TestAdminPass#2026");

            // 1. Controller generates 24-hour (1440m) invitations with explicit approval required and revokes one before use
            var invApprove = await controller.CreateClientInvitationTokenAsync("CLIENT-APPROVE", expiresInMinutes: 1440, autoApprove: false, enableUnattended: false);
            var invReject = await controller.CreateClientInvitationTokenAsync("CLIENT-REJECT", expiresInMinutes: 1440, autoApprove: false, enableUnattended: false);
            var invRevoke = await controller.CreateClientInvitationTokenAsync("CLIENT-REVOKED", expiresInMinutes: 1440, autoApprove: false, enableUnattended: false);

            Assert.InRange((invApprove.ExpiresAt - DateTimeOffset.UtcNow).TotalHours, 23.5, 24.5);

            await controller.RevokeEnrolmentTokenAsync(invRevoke.Id);
            var allTokens = await controller.ListPendingEnrolmentTokensAsync();
            Assert.True(allTokens.Single(t => t.Id == invRevoke.Id).Revoked);

            // Revoked invitation token cannot be used to enrol
            var idSvc = new DeviceIdentityService();
            var (roguePub, _, _) = idSvc.CreateDeviceKeyPair();
            var revokedEnrolRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
                "CLIENT-REVOKED", "Windows 11", "1.0.0", roguePub, invRevoke.Token,
                new DeviceCapabilitiesDto(1, true, true, "None", false, false),
                MachineHardwareId: $"inv-rev-{Guid.NewGuid():N}"));
            Assert.Equal(HttpStatusCode.Forbidden, revokedEnrolRes.StatusCode);

            // 2. Both real simulated clients install/enrol and await explicit Controller approval
            var approveEnrol = await approveHost.EnrolAsync(backend.BaseUrl, invApprove.Token);
            var rejectEnrol = await rejectHost.EnrolAsync(backend.BaseUrl, invReject.Token);
            Assert.False(approveEnrol.Device.IsApproved);
            Assert.Equal(DeviceStatus.PendingApproval, approveEnrol.Device.Status);
            Assert.False(rejectEnrol.Device.IsApproved);
            Assert.Equal(DeviceStatus.PendingApproval, rejectEnrol.Device.Status);

            // 3. Reject CLIENT-REJECT before approval -> becomes Revoked, cannot be approved or challenged
            var rejectedDto = await controller.RejectDeviceAsync(rejectEnrol.Device.Id);
            Assert.Equal(DeviceStatus.Revoked, rejectedDto.Status);
            Assert.True(rejectedDto.IsRevoked);
            Assert.False(rejectedDto.IsApproved);

            await Assert.ThrowsAsync<InvalidOperationException>(() => controller.RejectDeviceAsync(rejectEnrol.Device.Id));
            var chRejected = await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(rejectEnrol.Device.Id));
            Assert.Equal(HttpStatusCode.Forbidden, chRejected.StatusCode);

            // 4. Approve CLIENT-APPROVE -> HostWorker connects, authorised session starts, then Revoke retains audit trail
            var approvedDto = await controller.ApproveDeviceAsync(approveEnrol.Device.Id);
            Assert.True(approvedDto.IsApproved);
            Assert.Equal(DeviceStatus.Offline, approvedDto.Status);

            await approveHost.StartWorkerAsync();
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => approveHost.Worker!.HubState == HubConnectionState.Connected,
                TimeSpan.FromSeconds(10),
                "Approved client host failed to connect to SignalR.");

            var (session, _) = await controller.ConnectToDeviceAsync(approvedDto with { Status = DeviceStatus.Online }, unattended: false);
            Assert.Equal(approveEnrol.Device.Id, session.HostDeviceId);

            var revokedDto = await controller.RevokeDeviceAsync(approveEnrol.Device.Id);
            Assert.Equal(DeviceStatus.Revoked, revokedDto.Status);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => approveHost.Worker!.State == HostServiceRuntimeState.Revoked,
                TimeSpan.FromSeconds(8),
                "Revoked host worker did not halt.");

            // 5. Audit log preserves the complete invitation, rejection, approval, and revocation history
            using var adminHttp = backend.CreateHttpClient(login.AccessToken);
            var audits = await adminHttp.GetFromJsonAsync<List<AuditEventDto>>("/api/audit", MultiEndpointTestHelpers.WebJsonOptions);
            Assert.NotNull(audits);
            var eventTypes = audits!.Select(a => a.EventType).ToList();
            Assert.Contains("EnrolmentTokenIssued", eventTypes);
            Assert.Contains("EnrolmentTokenRevoked", eventTypes);
            Assert.Contains("DeviceEnrolled", eventTypes);
            Assert.Contains("DeviceRejected", eventTypes);
            Assert.Contains("DeviceApproved", eventTypes);
            Assert.Contains("DeviceRevoked", eventTypes);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "MultiEndpoint")]
    public async Task MultiDeviceControllers_DistinctControllerDeviceIds_TokenRefreshAndIndependentSignOut_WorkConcurrently()
    {
        await using var backend = new IsolatedKestrelBackend();
        await backend.StartAsync();

        using var anonClient = backend.CreateHttpClient();
        var setupRes = await anonClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "travel-admin@test.local",
            "Multi-PC Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        // Two simulated hosts online simultaneously
        var pkg1 = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("HOST-M1", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();
        var pkg2 = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("HOST-M2", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        await using var host1 = new SimulatedHostEndpoint("HOST-M1", $"m1-hw-{Guid.NewGuid():N}");
        await using var host2 = new SimulatedHostEndpoint("HOST-M2", $"m2-hw-{Guid.NewGuid():N}");
        var dev1 = await host1.EnrolAsync(backend.BaseUrl, pkg1.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        var dev2 = await host2.EnrolAsync(backend.BaseUrl, pkg2.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);

        await Task.WhenAll(host1.StartWorkerAsync(), host2.StartWorkerAsync());
        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => host1.Worker!.HubState == HubConnectionState.Connected && host2.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Both hosts did not connect.");

        // Prepare two isolated Controller installations (Main PC and Travel Laptop)
        var mainDir = Path.Combine(Path.GetTempPath(), $"rd-ctrl-main-{Guid.NewGuid():N}");
        var laptopDir = Path.Combine(Path.GetTempPath(), $"rd-ctrl-laptop-{Guid.NewGuid():N}");
        Directory.CreateDirectory(mainDir);
        Directory.CreateDirectory(laptopDir);

        var mainCfgPath = Path.Combine(mainDir, "controller-config.json");
        var laptopCfgPath = Path.Combine(laptopDir, "controller-config.json");
        var mainStore = new ControllerConfigStore(mainCfgPath);
        var laptopStore = new ControllerConfigStore(laptopCfgPath);

        mainStore.Save(new ControllerConfiguration { ControllerDeviceId = Guid.NewGuid(), ControllerDeviceName = "CTRL-MAIN-PC" });
        laptopStore.Save(new ControllerConfiguration { ControllerDeviceName = "CTRL-TRAVEL-LAPTOP" }); // ControllerDeviceId auto-generated & persisted

        await using var mainController = new SessionClient(mainStore);
        await using var laptopController = new SessionClient(laptopStore);

        try
        {
            Assert.NotEqual(Guid.Empty, mainController.ControllerDeviceId);
            Assert.NotEqual(Guid.Empty, laptopController.ControllerDeviceId);
            Assert.NotEqual(mainController.ControllerDeviceId, laptopController.ControllerDeviceId);

            // Re-loading the laptop config store must preserve the generated ControllerDeviceId
            Assert.Equal(laptopController.ControllerDeviceId, laptopStore.Load().ControllerDeviceId);

            await mainController.SignInAsync(backend.BaseUrl, "travel-admin@test.local", "TestAdminPass#2026");
            await laptopController.SignInAsync(backend.BaseUrl, "travel-admin@test.local", "TestAdminPass#2026");
            await mainController.ApproveControllerDeviceAsync(laptopController.ControllerDeviceId);

            // Independent refresh token rotation on the travelling laptop must not invalidate the main PC
            var oldLaptopJwt = laptopController.AccessToken;
            var refreshedLaptop = await laptopController.RefreshSessionAsync();
            Assert.False(string.IsNullOrWhiteSpace(refreshedLaptop.AccessToken));
            Assert.NotEmpty(refreshedLaptop.RefreshToken!);

            var (mainSess, _) = await mainController.ConnectToDeviceAsync(dev1.Device with { Status = DeviceStatus.Online }, unattended: true);
            var (laptopSess, _) = await laptopController.ConnectToDeviceAsync(dev2.Device with { Status = DeviceStatus.Online }, unattended: true);

            Assert.Equal(mainController.ControllerDeviceId, mainSess.ControllerDeviceId);
            Assert.Equal("CTRL-MAIN-PC", mainSess.ControllerDeviceName);
            Assert.Equal(laptopController.ControllerDeviceId, laptopSess.ControllerDeviceId);
            Assert.Equal("CTRL-TRAVEL-LAPTOP", laptopSess.ControllerDeviceName);

            // Signing out the travelling laptop keeps the Main PC signed in & operational
            await laptopController.SignOutAsync();
            Assert.False(laptopController.IsSignedIn);
            Assert.True(mainController.IsSignedIn);

            var mainRefresh = await mainController.RefreshSessionAsync();
            Assert.False(string.IsNullOrWhiteSpace(mainRefresh.AccessToken));
            var devices = await mainController.GetAuthorisedDevicesAsync();
            Assert.Contains(devices, d => d.Id == dev1.Device.Id);
            Assert.Contains(devices, d => d.Id == dev2.Device.Id);
        }
        finally
        {
            if (Directory.Exists(mainDir)) try { Directory.Delete(mainDir, recursive: true); } catch { }
            if (Directory.Exists(laptopDir)) try { Directory.Delete(laptopDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "MultiEndpoint")]
    public async Task NetworkConnectivityDiagnostics_ClassifiesHealthy_RemoteNonTlsWarning_UnreachablePort_AndInvalidUrl()
    {
        await using var backend = new IsolatedKestrelBackend();
        await backend.StartAsync();

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var client = new SessionClient(ctrlStore);

        try
        {
            var healthy = await client.CheckBackendConnectivityAsync(backend.BaseUrl);
            Assert.True(healthy.Reachable);
            Assert.False(healthy.UsesTls);
            Assert.False(healthy.RequiresTlsWarning);
            Assert.Equal(200, healthy.StatusCode);
            Assert.Equal("Healthy", healthy.Category);

            var invalid = await client.CheckBackendConnectivityAsync("not-a-valid-url");
            Assert.False(invalid.Reachable);
            Assert.Equal("InvalidUrl", invalid.Category);

            // Reserve then close an ephemeral loopback port to get a deterministic ConnectionRefused/Unreachable probe
            int closedPort;
            using (var l = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
            {
                l.Start();
                closedPort = ((IPEndPoint)l.LocalEndpoint).Port;
                l.Stop();
            }

            var closed = await client.CheckBackendConnectivityAsync($"http://127.0.0.1:{closedPort}");
            Assert.False(closed.Reachable);
            Assert.False(closed.RequiresTlsWarning);
            Assert.Equal("ConnectionRefusedOrFirewallBlocked", closed.Category);

            // Non-loopback HTTP warns on missing TLS, while HTTPS does not
            Assert.True(SessionClient.EvaluateEndpointTlsWarning(new Uri("http://vpn-gateway.internal:5000")));
            Assert.False(SessionClient.EvaluateEndpointTlsWarning(new Uri("https://rdp.example.com")));
            Assert.False(SessionClient.EvaluateEndpointTlsWarning(new Uri("http://127.0.0.1:5000")));
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }
}
