using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller.Rendering;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Media;
using RemoteDesktop.Media.WebRtc;
using RemoteDesktop.Security;
using SIPSorcery.Net;
using Xunit;
using Xunit.Abstractions;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class CoturnIcePathIntegrationTests
{
    private readonly ITestOutputHelper _output;

    public CoturnIcePathIntegrationTests(ITestOutputHelper output) => _output = output;

    [Fact]
    [Trait("Category", "CoturnIcePaths")]
    public async Task IcePath_Direct_NominatesHostPairAndRendersRealVp8Frames()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        var result = await RunEndToEndMediaPathAsync(
            backend,
            "direct@test.local",
            "DIRECT-HOST-01",
            expectedRelayOnly: false);

        Assert.Equal("host", result.ControllerDiagnostics.SelectedLocalCandidateType);
        Assert.Equal("host", result.ControllerDiagnostics.SelectedRemoteCandidateType);
        Assert.Null(result.ControllerDiagnostics.SelectedRelayServerAddress);
        Assert.NotNull(result.HostObservedPair);
        Assert.Equal("host", result.HostObservedPair!.LocalCandidateType);
        Assert.Equal("host", result.HostObservedPair.RemoteCandidateType);
        Assert.True(result.RenderedFrames >= 2);
        Assert.True(result.ControllerDiagnostics.EndToEndMediaVerified);
    }

    [Fact]
    [Trait("Category", "CoturnIcePaths")]
    public async Task IcePath_StunAssisted_QueriesStunNominatesPairAndRendersRealVp8Frames()
    {
        const string turnSecret = "coturn-stun-path-test-secret-0123456789abcdef";
        await using var stunTurnServer = new CoturnCompatibleTurnTestServer("127.0.0.1", turnSecret);
        stunTurnServer.Start();

        await using var backend = new IsolatedKestrelBackend(
            relayOnly: false,
            stunUrls: [stunTurnServer.StunUri],
            turnConfigured: false);
        await backend.StartAsync();

        var result = await RunEndToEndMediaPathAsync(
            backend,
            "stun@test.local",
            "STUN-HOST-01",
            expectedRelayOnly: false);

        Assert.True(stunTurnServer.StunBindingResponses >= 2,
            $"Expected both peers to query STUN server (observed responses={stunTurnServer.StunBindingResponses}).");
        Assert.NotNull(result.ControllerDiagnostics.SelectedLocalCandidateType);
        Assert.NotNull(result.ControllerDiagnostics.SelectedRemoteCandidateType);
        Assert.NotNull(result.HostObservedPair);
        Assert.True(result.RenderedFrames >= 2);
        Assert.True(result.ControllerDiagnostics.EndToEndMediaVerified);
    }

    [Fact]
    [Trait("Category", "CoturnIcePaths")]
    public async Task IcePath_TurnRelayed_EnforcesRelayOnlyAuthenticatesCoturnAndRendersRealVp8Frames()
    {
        const string turnSecret = "coturn-relay-path-test-secret-0123456789abcdef";
        await using var turnServer = new CoturnCompatibleTurnTestServer("127.0.0.1", turnSecret);
        turnServer.Start();

        await using var backend = new IsolatedKestrelBackend(
            relayOnly: true,
            stunUrls: [],
            turnConfigured: true,
            turnHost: "127.0.0.1",
            turnPort: turnServer.Port,
            turnTransport: "udp",
            turnRealm: "127.0.0.1",
            turnSharedSecret: turnSecret);
        await backend.StartAsync();

        var result = await RunEndToEndMediaPathAsync(
            backend,
            "relay@test.local",
            "RELAY-HOST-01",
            expectedRelayOnly: true,
            verifyCandidateRejection: true);

        Assert.True(turnServer.AuthenticatedAllocations >= 2,
            $"Expected authenticated TURN allocations for both Host and Controller (actual={turnServer.AuthenticatedAllocations}).");
        Assert.True(turnServer.PermissionsCreated >= 2,
            $"Expected TURN CreatePermission for peer endpoints (actual={turnServer.PermissionsCreated}).");
        Assert.True(turnServer.RelayedPacketsForwarded > 0,
            "Expected media/DTLS datagrams to be forwarded by TURN relay sockets.");
        Assert.Equal(0, turnServer.StunBindingResponses); // RelayOnly forbids STUN URLs

        Assert.Equal("relay", result.ControllerDiagnostics.SelectedLocalCandidateType);
        Assert.Equal("relay", result.ControllerDiagnostics.SelectedRemoteCandidateType);
        Assert.False(string.IsNullOrWhiteSpace(result.ControllerDiagnostics.SelectedRelayServerAddress));
        Assert.NotNull(result.HostObservedPair);
        Assert.Equal("relay", result.HostObservedPair!.LocalCandidateType);
        Assert.Equal("relay", result.HostObservedPair.RemoteCandidateType);
        Assert.True(result.RenderedFrames >= 2);
        Assert.True(result.ControllerDiagnostics.EndToEndMediaVerified);
    }

    [Fact]
    [Trait("Category", "CoturnIcePaths")]
    public async Task TurnRelayed_SessionRevocationAndDeviceRevocation_ImmediatelyStopRelayedMedia()
    {
        const string turnSecret = "coturn-revoke-secret-0123456789abcdef0123456";
        await using var turnServer = new CoturnCompatibleTurnTestServer("127.0.0.1", turnSecret);
        turnServer.Start();

        await using var backend = new IsolatedKestrelBackend(
            relayOnly: true,
            stunUrls: [],
            turnConfigured: true,
            turnHost: "127.0.0.1",
            turnPort: turnServer.Port,
            turnTransport: "udp",
            turnRealm: "127.0.0.1",
            turnSharedSecret: turnSecret);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("turn-rev@test.local", "TURN Revoke", "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);
        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("TURN-REV-HOST", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var capture = new PatternCaptureProvider(240, 176);
        await using var host = new SimulatedHostEndpoint("TURN-REV-HOST", $"turn-rev-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 240, MaxHeight: 176, MinFps: 5, TargetFps: 15),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host Hub connect failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);
        try
        {
            await controller.SignInAsync(backend.BaseUrl, "turn-rev@test.local", "TestAdminPass#2026");

            // 1. Session termination stops relayed media
            var (session1, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session1.Id, TimeSpan.FromSeconds(5), "Host did not join s1.");
            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            await controller.StartWebRtcMediaSessionAsync(session1.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveWebRtcSession is { EncodedFramesSent: >= 2 } && controller.ActiveWebRtcSession is { FramesDecoded: >= 2 },
                TimeSpan.FromSeconds(15),
                "TURN relayed media did not start for session 1.");

            var hostSess1 = host.Worker!.ActiveWebRtcSession!;
            var ctrlSess1 = controller.ActiveWebRtcSession!;
            await controller.TerminateSessionAsync(session1.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => hostSess1.IsDisposed && ctrlSess1.IsDisposed, TimeSpan.FromSeconds(5), "Session 1 not disposed.");
            await Task.Delay(250);
            var relayedAfterTerm = turnServer.RelayedPacketsForwarded;
            await Task.Delay(250);
            Assert.Equal(relayedAfterTerm, turnServer.RelayedPacketsForwarded);

            // 2. Device revocation immediately stops relayed media
            var (session2, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session2.Id, TimeSpan.FromSeconds(5), "Host did not join s2.");
            await controller.StartWebRtcMediaSessionAsync(session2.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveWebRtcSession is { EncodedFramesSent: >= 2 } && controller.ActiveWebRtcSession is { FramesDecoded: >= 2 },
                TimeSpan.FromSeconds(15),
                "TURN relayed media did not start for session 2.");

            var hostSess2 = host.Worker!.ActiveWebRtcSession!;
            var ctrlSess2 = controller.ActiveWebRtcSession!;
            await controller.RevokeDeviceAsync(enrolled.Device.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => hostSess2.IsDisposed && ctrlSess2.IsDisposed, TimeSpan.FromSeconds(5), "Session 2 not disposed on device revocation.");
            await Task.Delay(250);
            var relayedAfterRevoke = turnServer.RelayedPacketsForwarded;
            await Task.Delay(250);
            Assert.Equal(relayedAfterRevoke, turnServer.RelayedPacketsForwarded);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "CoturnIcePaths")]
    public async Task TurnCredentials_ExpiredInvalidOutageRecoveryAndNoSecretLeakage()
    {
        const string turnSecret = "super-sensitive-turn-shared-secret-0123456789";
        var fakeClockNow = DateTimeOffset.UtcNow;
        await using var turnServer = new CoturnCompatibleTurnTestServer("127.0.0.1", turnSecret, () => fakeClockNow);
        turnServer.Start();

        var provider = new TurnCredentialProvider(turnSecret, [turnServer.TurnUri]);
        var creds = provider.GenerateEphemeralCredentials(Guid.NewGuid(), TimeSpan.FromMinutes(2));

        // 1. Raw TURN Allocate: Valid succeeds; Invalid username, Invalid HMAC, and Expired all fail with 401
        using (var probeUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            probeUdp.Client.ReceiveTimeout = 2000;
            var serverEp = new IPEndPoint(IPAddress.Loopback, turnServer.Port);

            var validStatus = SendTurnAllocate(probeUdp, serverEp, creds.Username, creds.Credential, "127.0.0.1");
            Assert.Equal(STUNMessageTypesEnum.AllocateSuccessResponse, validStatus);

            var badUserStatus = SendTurnAllocate(probeUdp, serverEp, "9999999999:tampered", creds.Credential, "127.0.0.1");
            Assert.Equal(STUNMessageTypesEnum.AllocateErrorResponse, badUserStatus);

            var badCredStatus = SendTurnAllocate(probeUdp, serverEp, creds.Username, "dGFtcGVyZWQtY3JlZGVudGlhbA==", "127.0.0.1");
            Assert.Equal(STUNMessageTypesEnum.AllocateErrorResponse, badCredStatus);

            // Advance server clock past expiry
            fakeClockNow = creds.ExpiresAt.AddSeconds(5);
            var expiredStatus = SendTurnAllocate(probeUdp, serverEp, creds.Username, creds.Credential, "127.0.0.1");
            Assert.Equal(STUNMessageTypesEnum.AllocateErrorResponse, expiredStatus);
            Assert.True(turnServer.RejectedAuthRequests >= 3);
        }

        // Restore current clock and test TURN outage + recovery + secret non-leakage
        fakeClockNow = DateTimeOffset.UtcNow;
        await using var backend = new IsolatedKestrelBackend(
            relayOnly: true,
            stunUrls: [],
            turnConfigured: true,
            turnHost: "127.0.0.1",
            turnPort: turnServer.Port,
            turnTransport: "udp",
            turnRealm: "127.0.0.1",
            turnSharedSecret: turnSecret);
        await backend.StartAsync();

        // Simulate TURN outage: RelayOnly peer cannot allocate/connect
        await turnServer.SimulateOutageAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("sec-turn@test.local", "TURN Sec", "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        // Verify no secret leakage across runtime/validation endpoints
        var runtimeJson = await (await adminHttp.GetAsync("/api/config/runtime")).Content.ReadAsStringAsync();
        var validationJson = await (await adminHttp.GetAsync("/api/config/validation")).Content.ReadAsStringAsync();
        Assert.DoesNotContain(turnSecret, runtimeJson, StringComparison.Ordinal);
        Assert.DoesNotContain(turnSecret, validationJson, StringComparison.Ordinal);

        // Recover TURN server on same port and confirm new RelayOnly session streams real VP8 media
        turnServer.ResumeOnSamePort();
        var recoveryResult = await RunEndToEndMediaPathAsync(
            backend,
            "sec-turn@test.local",
            "RECOVERY-HOST",
            expectedRelayOnly: true,
            skipAdminSetup: true);

        Assert.Equal("relay", recoveryResult.ControllerDiagnostics.SelectedLocalCandidateType);
        Assert.True(recoveryResult.RenderedFrames >= 2);
        Assert.DoesNotContain(turnSecret, recoveryResult.IceConfigRawJson, StringComparison.Ordinal);
        Assert.DoesNotContain(turnSecret, recoveryResult.TurnCredentialsRawJson, StringComparison.Ordinal);
    }

    [SkippableLiveCoturnFact]
    [Trait("Category", "CoturnLive")]
    public async Task LiveExternalCoturn_SeparateNetwork_OptInVerification()
    {
        var liveHost = Environment.GetEnvironmentVariable("RD_LIVE_TURN_HOST") ?? string.Empty;
        var liveSecret = Environment.GetEnvironmentVariable("RD_LIVE_TURN_SECRET") ?? string.Empty;
        var livePort = int.TryParse(Environment.GetEnvironmentVariable("RD_LIVE_TURN_PORT"), out var p) ? p : 3478;
        var liveTransport = Environment.GetEnvironmentVariable("RD_LIVE_TURN_TRANSPORT") ?? "udp";

        if (string.IsNullOrWhiteSpace(liveHost) || liveSecret.Length < 32)
            return; // SkippableLiveCoturnFact skips when external TURN env vars are not set.

        await using var backend = new IsolatedKestrelBackend(
            relayOnly: true,
            stunUrls: [],
            turnConfigured: true,
            turnHost: liveHost,
            turnPort: livePort,
            turnTransport: liveTransport,
            turnRealm: liveHost,
            turnSharedSecret: liveSecret);
        await backend.StartAsync();

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var result = await RunEndToEndMediaPathAsync(backend, "live-turn@test.local", "LIVE-TURN-HOST", expectedRelayOnly: true);
        sw.Stop();

        Assert.Equal("relay", result.ControllerDiagnostics.SelectedLocalCandidateType);
        Assert.Equal("relay", result.ControllerDiagnostics.SelectedRemoteCandidateType);
        Assert.True(result.RenderedFrames >= 2);
        _output.WriteLine($"[LIVE COTURN VERIFIED] Local={result.ControllerDiagnostics.SelectedLocalCandidateType}, Remote={result.ControllerDiagnostics.SelectedRemoteCandidateType}, Protocol={result.ControllerDiagnostics.SelectedTransportProtocol}, Relay={result.ControllerDiagnostics.SelectedRelayServerAddress}, EstMs={sw.ElapsedMilliseconds}, RenderedFrames={result.RenderedFrames}");
    }

    public sealed class SkippableLiveCoturnFactAttribute : FactAttribute
    {
        public SkippableLiveCoturnFactAttribute()
        {
            if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("RD_LIVE_TURN_HOST")) ||
                (Environment.GetEnvironmentVariable("RD_LIVE_TURN_SECRET")?.Length ?? 0) < 32)
            {
                Skip = "Live external Coturn verification skipped: set RD_LIVE_TURN_HOST and RD_LIVE_TURN_SECRET (>=32 chars) to test across external/separate networks.";
            }
        }
    }

    private sealed record MediaPathRunResult(
        ControllerMediaDiagnosticsSnapshot ControllerDiagnostics,
        ObservedIceCandidatePair? HostObservedPair,
        long RenderedFrames,
        string IceConfigRawJson,
        string TurnCredentialsRawJson);

    private static async Task<MediaPathRunResult> RunEndToEndMediaPathAsync(
        IsolatedKestrelBackend backend,
        string adminEmail,
        string hostName,
        bool expectedRelayOnly,
        bool verifyCandidateRejection = false,
        bool skipAdminSetup = false)
    {
        using var anon = backend.CreateHttpClient();
        string adminToken;
        if (!skipAdminSetup)
        {
            var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(adminEmail, "ICE Path Admin", "TestAdminPass#2026"));
            var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
            adminToken = adminAuth!.AccessToken;
        }
        else
        {
            var loginRes = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(adminEmail, "TestAdminPass#2026", null, null));
            var adminAuth = await loginRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
            adminToken = adminAuth!.AccessToken;
        }

        using var adminHttp = backend.CreateHttpClient(adminToken);
        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto(hostName, null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var capture = new PatternCaptureProvider(320, 240);
        await using var host = new SimulatedHostEndpoint(hostName, $"hw-{hostName}-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1500),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host SignalR connect failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, adminEmail, "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
            Assert.Equal(expectedRelayOnly, session.RelayOnlyEnforced);

            using var ctrlHttp = backend.CreateHttpClient(controller.AccessToken);
            var iceConfigRaw = await (await ctrlHttp.PostAsync($"/api/sessions/{session.Id}/ice-config", null)).Content.ReadAsStringAsync();
            var turnCredsRaw = await (await ctrlHttp.PostAsync($"/api/sessions/{session.Id}/turn-credentials", null)).Content.ReadAsStringAsync();

            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session.Id, TimeSpan.FromSeconds(5), "Host did not join session channel.");

            // Drive actual STA WPF RemoteVideoRenderer end-to-end
            using var staRenderedReady = new ManualResetEventSlim(false);
            long staRenderedCount = 0;
            Dispatcher? staDispatcher = null;
            RemoteVideoRenderer? staRenderer = null;

            var staThread = new Thread(() =>
            {
                staDispatcher = Dispatcher.CurrentDispatcher;
                staRenderer = new RemoteVideoRenderer(
                    staDispatcher,
                    _ => { },
                    (sid, seq, w, h) =>
                    {
                        Interlocked.Increment(ref staRenderedCount);
                        controller.NotifyWebRtcFrameRendered(sid, seq, w, h);
                    });
                staRenderer.BeginSession(session.Id);
                staRenderedReady.Set();
                Dispatcher.Run();
            });
            staThread.SetApartmentState(ApartmentState.STA);
            staThread.IsBackground = true;
            staThread.Start();
            staRenderedReady.Wait(TimeSpan.FromSeconds(5));

            controller.WebRtcFrameDecoded += f => staRenderer!.SubmitFrame(f);
            await controller.StartWebRtcMediaSessionAsync(session.Id);

            if (verifyCandidateRejection)
            {
                foreach (var disallowed in new[] {
                    ("candidate:1 1 UDP 2122252543 192.168.1.50 51000 typ host", "host"),
                    ("candidate:2 1 UDP 1686052607 203.0.113.5 51001 typ srflx raddr 192.168.1.50 rport 51001", "srflx"),
                    ("candidate:3 1 UDP 1853824767 203.0.113.9 51002 typ prflx raddr 192.168.1.50 rport 51002", "prflx") })
                {
                    await Assert.ThrowsAsync<HubException>(() => controller.SendWebRtcIceCandidateAsync(
                        new IceCandidateDto(session.Id, disallowed.Item1, "0", 0, disallowed.Item2)));
                    Assert.False(await controller.ActiveWebRtcSession!.AddRemoteIceCandidateAsync(
                        new IceCandidateDto(session.Id, disallowed.Item1, "0", 0, disallowed.Item2)));
                }
            }

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => Interlocked.Read(ref staRenderedCount) >= 2 &&
                      controller.ActiveWebRtcSession is { EndToEndMediaVerified: true } &&
                      host.Worker!.ActiveWebRtcSession is { ControllerMediaVerified: true },
                TimeSpan.FromSeconds(15),
                $"End-to-end rendered VP8 media did not verify on path (Host={hostName}).");

            var ctrlDiag = controller.ActiveWebRtcSession!.GetDiagnosticsSnapshot();
            var hostPair = host.Worker!.ActiveWebRtcSession!.ObservedCandidatePair;
            var rendered = Interlocked.Read(ref staRenderedCount);

            staRenderer?.Dispose();
            staDispatcher?.InvokeShutdown();
            staThread.Join(TimeSpan.FromSeconds(2));

            await controller.TerminateSessionAsync(session.Id);
            return new MediaPathRunResult(ctrlDiag, hostPair, rendered, iceConfigRaw, turnCredsRaw);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    private static STUNMessageTypesEnum SendTurnAllocate(
        UdpClient udp,
        IPEndPoint serverEp,
        string username,
        string credential,
        string realm)
    {
        // First get nonce challenge
        var initReq = new STUNMessage(STUNMessageTypesEnum.Allocate);
        initReq.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.RequestedTransport, new byte[] { 17, 0, 0, 0 }));
        var initBytes = initReq.ToByteBuffer(null, false);
        udp.Send(initBytes, initBytes.Length, serverEp);
        IPEndPoint? remote = null;
        var rawChallenge = udp.Receive(ref remote);
        var challengeResp = STUNMessage.ParseSTUNMessage(rawChallenge, rawChallenge.Length);
        var nonce = Encoding.UTF8.GetString(challengeResp.GetFirstAttribute(STUNAttributeTypesEnum.Nonce)!.Value);

        var authReq = new STUNMessage(STUNMessageTypesEnum.Allocate);
        authReq.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.RequestedTransport, new byte[] { 17, 0, 0, 0 }));
        authReq.AddUsernameAttribute(username);
        authReq.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.Realm, Encoding.UTF8.GetBytes(realm)));
        authReq.AddNonceAttribute(nonce);
        var md5Key = MD5.HashData(Encoding.UTF8.GetBytes($"{username}:{realm}:{credential}"));
        var authBytes = authReq.ToByteBuffer(md5Key, false);
        udp.Send(authBytes, authBytes.Length, serverEp);
        var finalBytes = udp.Receive(ref remote);
        return STUNMessage.ParseSTUNMessage(finalBytes, finalBytes.Length).Header.MessageType;
    }

    private sealed class PatternCaptureProvider : IScreenCapture
    {
        private readonly int _width;
        private readonly int _height;
        private long _frames;
        private long _ts = 1000;

        public PatternCaptureProvider(int width, int height)
        {
            _width = width;
            _height = height;
        }

        public string ProviderName => "PatternCapture";
        public bool IsSupported() => true;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => [new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, _width, _height, true, 1)];
        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var f = (int)Interlocked.Increment(ref _frames);
            var stride = _width * 4;
            var data = new byte[stride * _height];
            for (var y = 0; y < _height; y++)
            {
                for (var x = 0; x < _width; x++)
                {
                    var idx = y * stride + x * 4;
                    data[idx] = (byte)((x + f * 7) & 255);
                    data[idx + 1] = (byte)((y + f * 5) & 255);
                    data[idx + 2] = (byte)(((x ^ y) + f * 11) & 255);
                    data[idx + 3] = 255;
                }
            }
            return Task.FromResult<VideoFrame?>(new VideoFrame(_width, _height, Interlocked.Add(ref _ts, 33), data, stride, 0));
        }

        public CaptureDiagnostics GetDiagnostics() => new(ProviderName, 0, _width, _height, Interlocked.Read(ref _frames), 15, "Streaming", null, false);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
