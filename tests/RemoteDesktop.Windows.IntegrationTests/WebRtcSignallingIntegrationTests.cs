using System.Net;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller.Services;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class WebRtcSignallingIntegrationTests
{
    private const string SampleOfferSdp =
        "v=0\r\no=- 123456 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=rtpmap:96 H264/90000\r\n";

    private const string SampleAnswerSdp =
        "v=0\r\no=- 789012 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=rtpmap:96 H264/90000\r\n";

    [Fact]
    [Trait("Category", "WebRtcSignalling")]
    public async Task WebRtcSignalling_AuthenticatedOfferAnswerIceAndIceRestart_ExchangeEndToEndBetweenControllerAndHost()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: true, turnConfigured: true);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "rtc-admin@test.local",
            "WebRTC Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("RTC-HOST-01", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        await using var host = new SimulatedHostEndpoint("RTC-HOST-01", $"rtc-hw-01-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        await host.StartWorkerAsync();

        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => host.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Host failed to connect to SignalR.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        try
        {
            var receivedOffer = new TaskCompletionSource<OfferDto>(TaskCreationOptions.RunContinuationsAsynchronously);
            var receivedAnswer = new TaskCompletionSource<AnswerDto>(TaskCreationOptions.RunContinuationsAsynchronously);
            var receivedHostCandidate = new TaskCompletionSource<IceCandidateDto>(TaskCreationOptions.RunContinuationsAsynchronously);
            var receivedCtrlCandidate = new TaskCompletionSource<IceCandidateDto>(TaskCreationOptions.RunContinuationsAsynchronously);
            var receivedRestart = new TaskCompletionSource<IceRestartRequestDto>(TaskCreationOptions.RunContinuationsAsynchronously);
            var receivedNegState = new TaskCompletionSource<WebRtcNegotiationStateDto>(TaskCreationOptions.RunContinuationsAsynchronously);

            host.Worker!.OfferReceived += o => receivedOffer.TrySetResult(o);
            host.Worker.IceCandidateReceived += c => receivedHostCandidate.TrySetResult(c);
            host.Worker.IceRestartRequested += r => receivedRestart.TrySetResult(r);

            controller.AnswerReceived += a => receivedAnswer.TrySetResult(a);
            controller.IceCandidateReceived += c => receivedCtrlCandidate.TrySetResult(c);
            controller.WebRtcNegotiationStateReceived += s => receivedNegState.TrySetResult(s);

            await controller.SignInAsync(backend.BaseUrl, "rtc-admin@test.local", "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker.ActiveAuthorisedSessionId == session.Id,
                TimeSpan.FromSeconds(5),
                "Host did not join authorised session channel.");

            var iceCfg = await controller.GetSessionIceConfigAsync(session.Id);
            Assert.Equal("relay", iceCfg.IceTransportPolicy);
            Assert.Empty(iceCfg.StunUrls);
            Assert.NotEmpty(iceCfg.TurnUrls);
            Assert.False(string.IsNullOrWhiteSpace(iceCfg.TurnCredential));

            // 1. Controller sends Offer -> Host receives -> Host sends Answer -> Controller receives
            await controller.SendWebRtcOfferAsync(new OfferDto(session.Id, SampleOfferSdp));
            var offerOnHost = await receivedOffer.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(SampleOfferSdp, offerOnHost.Sdp);

            await host.Worker.SendWebRtcAnswerAsync(new AnswerDto(session.Id, SampleAnswerSdp));
            var answerOnCtrl = await receivedAnswer.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(SampleAnswerSdp, answerOnCtrl.Sdp);

            // 2. Relay ICE candidate exchange both directions
            const string relayCand = "candidate:3 1 UDP 41885439 198.51.100.2 49152 typ relay raddr 203.0.113.10 rport 54122";
            await controller.SendWebRtcIceCandidateAsync(new IceCandidateDto(session.Id, relayCand, "0", 0, "relay"));
            var candOnHost = await receivedHostCandidate.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(relayCand, candOnHost.Candidate);

            await host.Worker.SendWebRtcIceCandidateAsync(new IceCandidateDto(session.Id, relayCand, "0", 0, "relay"));
            var candOnCtrl = await receivedCtrlCandidate.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(relayCand, candOnCtrl.Candidate);

            // 3. ICE restart + negotiation state propagation
            await controller.RequestIceRestartAsync(new IceRestartRequestDto(session.Id, "VPN interface switch", "corr-1"));
            var restartOnHost = await receivedRestart.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal("VPN interface switch", restartOnHost.Reason);
            Assert.Equal("corr-1", restartOnHost.CorrelationId);

            await host.Worker.ReportWebRtcNegotiationStateAsync(new WebRtcNegotiationStateDto(
                session.Id,
                "MediaVerified",
                "relay",
                "relay",
                MediaFramesVerified: true,
                "Negotiation and media path confirmed",
                DateTimeOffset.UtcNow));
            var negOnCtrl = await receivedNegState.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(negOnCtrl.MediaFramesVerified);
            Assert.Equal("MediaVerified", negOnCtrl.Phase);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "WebRtcSignalling")]
    public async Task WebRtcSignalling_RejectsOutsiderMalformedSdpAndRevokedDevice_AndIsolatesConcurrentSessions()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: true, turnConfigured: true);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "rtc-sec@test.local",
            "Security Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var opCreateRes = await adminHttp.PostAsJsonAsync("/api/users", new CreateUserRequestDto(
            "outsider@test.local",
            "Outsider User",
            AppRoles.Controller,
            "OperatorPass#2026"));
        Assert.Equal(HttpStatusCode.Created, opCreateRes.StatusCode);

        var pkg1 = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("RTC-ISO-1", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();
        var pkg2 = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("RTC-ISO-2", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        await using var host1 = new SimulatedHostEndpoint("RTC-ISO-1", $"rtc-iso1-{Guid.NewGuid():N}");
        await using var host2 = new SimulatedHostEndpoint("RTC-ISO-2", $"rtc-iso2-{Guid.NewGuid():N}");
        var dev1 = await host1.EnrolAsync(backend.BaseUrl, pkg1.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        var dev2 = await host2.EnrolAsync(backend.BaseUrl, pkg2.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);

        await Task.WhenAll(host1.StartWorkerAsync(), host2.StartWorkerAsync());
        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => host1.Worker!.HubState == HubConnectionState.Connected && host2.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Both hosts failed to connect.");

        var adminStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var adminDir);
        var outsiderStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var outsiderDir);
        await using var adminCtrl = new SessionClient(adminStore);
        await using var outsiderCtrl = new SessionClient(outsiderStore);

        try
        {
            var host2Offers = new List<OfferDto>();
            host2.Worker!.OfferReceived += o => { lock (host2Offers) host2Offers.Add(o); };

            await adminCtrl.SignInAsync(backend.BaseUrl, "rtc-sec@test.local", "TestAdminPass#2026");
            await outsiderCtrl.SignInAsync(backend.BaseUrl, "outsider@test.local", "OperatorPass#2026");

            var (sess1, _) = await adminCtrl.ConnectToDeviceAsync(dev1.Device with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host1.Worker!.ActiveAuthorisedSessionId == sess1.Id,
                TimeSpan.FromSeconds(5),
                "Host-1 did not bind session 1.");

            // Malformed SDP without RFC 4566 v=0 header must be rejected by SignallingHub
            await Assert.ThrowsAsync<HubException>(() =>
                adminCtrl.SendWebRtcOfferAsync(new OfferDto(sess1.Id, "not-valid-sdp")));

            // Outsider cannot read ICE config or inject Offer / ICE Restart into sess1
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => outsiderCtrl.GetSessionIceConfigAsync(sess1.Id));
            await Assert.ThrowsAsync<HubException>(() => outsiderCtrl.SendWebRtcOfferAsync(new OfferDto(sess1.Id, SampleOfferSdp)));
            await Assert.ThrowsAsync<HubException>(() => outsiderCtrl.RequestIceRestartAsync(new IceRestartRequestDto(sess1.Id, "Hijack attempt")));

            // Offer sent to sess1 must NOT leak to Host-2
            await adminCtrl.SendWebRtcOfferAsync(new OfferDto(sess1.Id, SampleOfferSdp));
            await Task.Delay(150);
            lock (host2Offers) Assert.Empty(host2Offers);

            // Revoking Host-1 terminates sess1 and rejects further offers on sess1
            await adminCtrl.RevokeDeviceAsync(dev1.Device.Id);
            await Assert.ThrowsAsync<HubException>(() => adminCtrl.SendWebRtcOfferAsync(new OfferDto(sess1.Id, SampleOfferSdp)));
        }
        finally
        {
            if (Directory.Exists(adminDir)) try { Directory.Delete(adminDir, recursive: true); } catch { }
            if (Directory.Exists(outsiderDir)) try { Directory.Delete(outsiderDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "WebRtcSignalling")]
    public async Task WebRtcSignalling_ConfigurableIcePolicy_EnforcesRelayOnlyByDefault_AndSupportsDirectStunTurnWhenConfigured()
    {
        // 1. Default RelayOnly policy blocks host/srflx ICE candidates
        await using (var relayBackend = new IsolatedKestrelBackend(relayOnly: true, turnConfigured: true))
        {
            await relayBackend.StartAsync();
            using var anon = relayBackend.CreateHttpClient();
            await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("r-admin@test.local", "Admin", "TestAdminPass#2026"));

            var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
            await using var ctrl = new SessionClient(ctrlStore);
            try
            {
                await ctrl.SignInAsync(relayBackend.BaseUrl, "r-admin@test.local", "TestAdminPass#2026");
                var tok = await ctrl.CreateClientInvitationTokenAsync("R-HOST", 30, autoApprove: true, enableUnattended: true);
                await using var host = new SimulatedHostEndpoint("R-HOST", $"r-hw-{Guid.NewGuid():N}");
                var enrolled = await host.EnrolAsync(relayBackend.BaseUrl, tok.Token);
                await host.StartWorkerAsync();
                await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host did not connect.");

                var (sess, _) = await ctrl.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
                Assert.True(sess.RelayOnlyEnforced);

                await Assert.ThrowsAsync<HubException>(() => ctrl.SendWebRtcIceCandidateAsync(
                    new IceCandidateDto(sess.Id, "candidate:1 1 UDP 2122252543 192.168.1.10 50000 typ host", "0", 0, "host")));
            }
            finally
            {
                if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
            }
        }

        // 2. Configurable All policy (direct + STUN + TURN, works even without TURN server) admits STUN/host candidates & SelectedCandidatePair
        await using (var adaptiveBackend = new IsolatedKestrelBackend(
            relayOnly: false,
            stunUrls: ["stun:stun.example.internal:3478"],
            turnConfigured: false))
        {
            await adaptiveBackend.StartAsync();
            using var anon = adaptiveBackend.CreateHttpClient();
            await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("a-admin@test.local", "Admin", "TestAdminPass#2026"));

            var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
            await using var ctrl = new SessionClient(ctrlStore);
            using var adminHttp = adaptiveBackend.CreateHttpClient();

            try
            {
                var login = await ctrl.SignInAsync(adaptiveBackend.BaseUrl, "a-admin@test.local", "TestAdminPass#2026");
                adminHttp.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", login.AccessToken);

                var tok = await ctrl.CreateClientInvitationTokenAsync("A-HOST", 30, autoApprove: true, enableUnattended: true);
                await using var host = new SimulatedHostEndpoint("A-HOST", $"a-hw-{Guid.NewGuid():N}");
                var enrolled = await host.EnrolAsync(adaptiveBackend.BaseUrl, tok.Token);
                await host.StartWorkerAsync();
                await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Adaptive host failed to connect.");

                var receivedStunCand = new TaskCompletionSource<IceCandidateDto>(TaskCreationOptions.RunContinuationsAsynchronously);
                host.Worker!.IceCandidateReceived += c => receivedStunCand.TrySetResult(c);

                var (sess, _) = await ctrl.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
                Assert.False(sess.RelayOnlyEnforced);

                var iceCfg = await ctrl.GetSessionIceConfigAsync(sess.Id);
                Assert.Equal("all", iceCfg.IceTransportPolicy);
                Assert.Contains("stun:stun.example.internal:3478", iceCfg.StunUrls);
                Assert.Empty(iceCfg.TurnUrls);

                const string srflxCand = "candidate:2 1 UDP 1686052607 203.0.113.10 54122 typ srflx raddr 192.168.1.10 rport 54122";
                await ctrl.SendWebRtcIceCandidateAsync(new IceCandidateDto(sess.Id, srflxCand, "0", 0, "srflx"));
                var delivered = await receivedStunCand.Task.WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal(srflxCand, delivered.Candidate);

                var relayConn = await adminHttp.PostAsJsonAsync($"/api/sessions/{sess.Id}/transition",
                    new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "ICE gathering with STUN/P2P"));
                Assert.Equal(HttpStatusCode.OK, relayConn.StatusCode);

                var connected = await adminHttp.PostAsJsonAsync($"/api/sessions/{sess.Id}/transition",
                    new TransitionSessionRequestDto(
                        SessionState.Connected,
                        new SelectedCandidatePairDto(sess.Id, "srflx", "srflx", "udp", string.Empty, "succeeded"),
                        "STUN direct traversal established"));
                Assert.Equal(HttpStatusCode.OK, connected.StatusCode);
                var dto = await connected.Content.ReadFromJsonAsync<SessionDto>(MultiEndpointTestHelpers.WebJsonOptions);
                Assert.Equal("srflx", dto!.SelectedCandidateType);
            }
            finally
            {
                if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
            }
        }
    }
}
