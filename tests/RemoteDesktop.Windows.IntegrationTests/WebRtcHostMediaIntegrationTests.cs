using System.Net.Http.Json;
using System.Runtime.Versioning;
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
using RemoteDesktop.Host.Service;
using RemoteDesktop.Media;
using RemoteDesktop.Media.WebRtc;
using SIPSorcery.Net;
using SIPSorceryMedia.Abstractions;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class WebRtcHostMediaIntegrationTests
{
    [Fact]
    [Trait("Category", "WebRtcMedia")]
    public async Task WebRtcHostMedia_AuthenticatedEndToEndLoopback_EncodesTransportsAndDecodesRealVp8Frames()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "media-admin@test.local",
            "Media Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("MEDIA-HOST-01", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var captureProvider = new SyntheticDesktopCaptureProvider(width: 320, height: 240);
        await using var host = new SimulatedHostEndpoint("MEDIA-HOST-01", $"media-hw-01-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);

        var quality = new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1500);
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([captureProvider]),
            qualityConfig: quality,
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => host.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Host failed to connect to SignalR hub.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        var decodedFrames = new List<DecodedBgr24Frame>();
        var latestDiagnostics = (ControllerMediaDiagnosticsSnapshot?)null;
        var hostReportedPrematureVerified = false;
        var controllerMediaVerifiedStateTcs = new TaskCompletionSource<WebRtcNegotiationStateDto>(TaskCreationOptions.RunContinuationsAsynchronously);
        var hostAckReceivedTcs = new TaskCompletionSource<ControllerMediaAcknowledgementDto>(TaskCreationOptions.RunContinuationsAsynchronously);

        try
        {
            controller.WebRtcFrameDecoded += frame =>
            {
                lock (decodedFrames)
                    decodedFrames.Add(frame);
            };
            controller.WebRtcDiagnosticsUpdated += snap => Volatile.Write(ref latestDiagnostics, snap);
            controller.WebRtcNegotiationStateReceived += s =>
            {
                // Host must NEVER report MediaFramesVerified=true on its own transmission.
                if (s.MediaFramesVerified)
                    hostReportedPrematureVerified = true;
            };
            host.Worker!.WebRtcNegotiationStateReceived += s =>
            {
                if (s.MediaFramesVerified && s.Phase == "MediaVerified")
                    controllerMediaVerifiedStateTcs.TrySetResult(s);
            };
            host.Worker.ControllerMediaAcknowledgementReceived += ack => hostAckReceivedTcs.TrySetResult(ack);

            await controller.SignInAsync(backend.BaseUrl, "media-admin@test.local", "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveAuthorisedSessionId == session.Id,
                TimeSpan.FromSeconds(5),
                "Host did not bind authorised session.");

            await controller.StartWebRtcMediaSessionAsync(session.Id);

            var activeCtrlSession = controller.ActiveWebRtcSession;
            Assert.NotNull(activeCtrlSession);
            Assert.False(activeCtrlSession!.EndToEndMediaVerified);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () =>
                {
                    lock (decodedFrames)
                        return decodedFrames.Count >= 2;
                },
                TimeSpan.FromSeconds(15),
                "Controller did not decode at least 2 real VP8 video frames from Host.");

            var activeHostSession = host.Worker!.ActiveWebRtcSession;
            Assert.NotNull(activeHostSession);
            Assert.False(activeHostSession!.ControllerMediaVerified);
            Assert.False(hostReportedPrematureVerified);

            // Simulate actual WPF UI rendering confirmation for the decoded frames
            List<DecodedBgr24Frame> snapshotFrames;
            lock (decodedFrames)
                snapshotFrames = [.. decodedFrames];
            foreach (var df in snapshotFrames)
            {
                Assert.Equal(320, df.Width);
                Assert.Equal(240, df.Height);
                Assert.Equal(320 * 3, df.Stride);
                Assert.True(df.Bgr24Pixels.Length >= 320 * 240 * 3);
                Assert.Contains(df.Bgr24Pixels, b => b != 0);
                controller.NotifyWebRtcFrameRendered(df.SessionId, df.FrameSequence, df.Width, df.Height);
            }

            var verifiedAck = await hostAckReceivedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(verifiedAck.EndToEndMediaVerified);
            Assert.True(verifiedAck.FramesDecoded >= 1);
            Assert.True(verifiedAck.FramesRendered >= 1);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => activeHostSession.ControllerMediaVerified,
                TimeSpan.FromSeconds(5),
                "Host did not record ControllerMediaVerified after Controller render acknowledgement.");

            var verifiedState = await controllerMediaVerifiedStateTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(verifiedState.MediaFramesVerified);

            var diag = activeCtrlSession.GetDiagnosticsSnapshot();
            Assert.Equal("connected", diag.ConnectionState.ToLowerInvariant());
            Assert.Equal("host", diag.SelectedLocalCandidateType);
            Assert.Equal(320, diag.VideoWidth);
            Assert.Equal(240, diag.VideoHeight);
            Assert.True(diag.FramesDecoded >= 2);
            Assert.True(diag.FramesRendered >= 2);
            Assert.True(diag.EstimatedBitrateKbps > 0);
            Assert.Null(diag.EndToEndLatencyMs);
            Assert.True(diag.EndToEndMediaVerified);
            Assert.True(activeHostSession.EncodedFramesSent > 0);

            // Terminate session and verify immediate Host + Controller WebRTC media teardown
            await controller.TerminateSessionAsync(session.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker.ActiveWebRtcSession is null &&
                      controller.ActiveWebRtcSession is null &&
                      activeHostSession.IsDisposed &&
                      activeCtrlSession.IsDisposed,
                TimeSpan.FromSeconds(5),
                "Terminating session did not immediately stop and dispose Host and Controller WebRTC sessions.");

            var sentAfterClose = activeHostSession.EncodedFramesSent;
            await Task.Delay(250);
            Assert.Equal(sentAfterClose, activeHostSession.EncodedFramesSent);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "WebRtcMedia")]
    public async Task WebRtcHostMedia_DeviceRevocation_ImmediatelyStopsAndDisposesActiveMediaPipeline()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "revoke-media@test.local",
            "Media Revoke Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("MEDIA-HOST-REV", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var captureProvider = new SyntheticDesktopCaptureProvider(width: 240, height: 180);
        await using var host = new SimulatedHostEndpoint("MEDIA-HOST-REV", $"media-rev-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([captureProvider]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 240, MaxHeight: 180, MinFps: 5, TargetFps: 15),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => host.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Host failed to connect to SignalR.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);
        using var encoderFormatsProbe = new Vp8VideoEncoderAdapter();
        using var receiverPc = new RTCPeerConnection(new RTCConfiguration { iceTransportPolicy = RTCIceTransportPolicy.all });
        receiverPc.addTrack(new MediaStreamTrack(encoderFormatsProbe.SupportedFormats.ToList(), MediaStreamStatusEnum.RecvOnly));

        var remoteDescApplied = false;
        var candidateBuffer = new List<IceCandidateDto>();
        var candidateLock = new object();
        var answerTcs = new TaskCompletionSource<AnswerDto>(TaskCreationOptions.RunContinuationsAsynchronously);

        try
        {
            controller.AnswerReceived += a => answerTcs.TrySetResult(a);
            controller.IceCandidateReceived += c =>
            {
                lock (candidateLock)
                {
                    if (!remoteDescApplied)
                    {
                        candidateBuffer.Add(c);
                        return;
                    }
                }
                receiverPc.addIceCandidate(new RTCIceCandidateInit
                {
                    candidate = c.Candidate,
                    sdpMid = c.SdpMid,
                    sdpMLineIndex = (ushort)Math.Max(0, c.SdpMLineIndex)
                });
            };

            await controller.SignInAsync(backend.BaseUrl, "revoke-media@test.local", "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveAuthorisedSessionId == session.Id,
                TimeSpan.FromSeconds(5),
                "Host did not join session channel.");

            receiverPc.onicecandidate += cand =>
            {
                var line = !string.IsNullOrWhiteSpace(cand.candidate) ? cand.candidate : cand.ToString();
                var normalized = line.StartsWith("candidate:", StringComparison.OrdinalIgnoreCase) ? line : $"candidate:{line}";
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await controller.SendWebRtcIceCandidateAsync(new IceCandidateDto(
                            session.Id,
                            normalized,
                            string.IsNullOrWhiteSpace(cand.sdpMid) ? "0" : cand.sdpMid,
                            cand.sdpMLineIndex,
                            cand.type.ToString().ToLowerInvariant()));
                    }
                    catch
                    {
                    }
                });
            };

            var offer = receiverPc.createOffer(new RTCOfferOptions());
            await receiverPc.setLocalDescription(offer);
            await controller.SendWebRtcOfferAsync(new OfferDto(session.Id, offer.sdp));

            var answer = await answerTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(SetDescriptionResultEnum.OK, receiverPc.setRemoteDescription(new RTCSessionDescriptionInit
            {
                type = RTCSdpType.answer,
                sdp = answer.Sdp
            }));

            List<IceCandidateDto> toFlush;
            lock (candidateLock)
            {
                remoteDescApplied = true;
                toFlush = [.. candidateBuffer];
                candidateBuffer.Clear();
            }
            foreach (var c in toFlush)
            {
                receiverPc.addIceCandidate(new RTCIceCandidateInit
                {
                    candidate = c.Candidate,
                    sdpMid = c.SdpMid,
                    sdpMLineIndex = (ushort)Math.Max(0, c.SdpMLineIndex)
                });
            }

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveWebRtcSession is { EncodedFramesSent: >= 1 },
                TimeSpan.FromSeconds(15),
                "Host WebRTC pipeline did not start sending VP8 frames.");

            var activeSession = host.Worker!.ActiveWebRtcSession!;

            await controller.RevokeDeviceAsync(enrolled.Device.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker.ActiveWebRtcSession is null && activeSession.IsDisposed,
                TimeSpan.FromSeconds(5),
                "Device revocation did not immediately dispose active Host WebRTC media session.");

            var countAtRevocation = activeSession.EncodedFramesSent;
            await Task.Delay(250);
            Assert.Equal(countAtRevocation, activeSession.EncodedFramesSent);
        }
        finally
        {
            receiverPc.Close("Revocation test finished");
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "WebRtcMedia")]
    public async Task WebRtcHostMedia_RelayOnlyPolicy_EnforcesRelayTransportAndRejectsHostCandidates()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: true, turnConfigured: true);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "relay-media@test.local",
            "Relay Media Admin",
            "TestAdminPass#2026"));

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);
        using var encoderFormatsProbe = new Vp8VideoEncoderAdapter();
        using var receiverPc = new RTCPeerConnection(new RTCConfiguration { iceTransportPolicy = RTCIceTransportPolicy.all });
        receiverPc.addTrack(new MediaStreamTrack(encoderFormatsProbe.SupportedFormats.ToList(), MediaStreamStatusEnum.RecvOnly));

        try
        {
            await controller.SignInAsync(backend.BaseUrl, "relay-media@test.local", "TestAdminPass#2026");
            var tok = await controller.CreateClientInvitationTokenAsync("MEDIA-RELAY-HOST", 30, autoApprove: true, enableUnattended: true);

            var captureProvider = new SyntheticDesktopCaptureProvider(width: 160, height: 120);
            await using var host = new SimulatedHostEndpoint("MEDIA-RELAY-HOST", $"media-relay-{Guid.NewGuid():N}");
            var enrolled = await host.EnrolAsync(backend.BaseUrl, tok.Token);
            await host.StartWorkerAsync(
                enablePipeServerLoop: false,
                enableWebRtcHostPipeline: true,
                captureManagerOverride: new CaptureManager([captureProvider]));

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.HubState == HubConnectionState.Connected,
                TimeSpan.FromSeconds(10),
                "Host failed to connect.");

            var answerTcs = new TaskCompletionSource<AnswerDto>(TaskCreationOptions.RunContinuationsAsynchronously);
            controller.AnswerReceived += a => answerTcs.TrySetResult(a);

            var (session, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
            Assert.True(session.RelayOnlyEnforced);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveAuthorisedSessionId == session.Id,
                TimeSpan.FromSeconds(5),
                "Host did not bind session.");

            var offer = receiverPc.createOffer(new RTCOfferOptions());
            await receiverPc.setLocalDescription(offer);
            await controller.SendWebRtcOfferAsync(new OfferDto(session.Id, offer.sdp));

            var answer = await answerTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Contains("m=video", answer.Sdp, StringComparison.Ordinal);

            var hostWebRtc = host.Worker!.ActiveWebRtcSession;
            Assert.NotNull(hostWebRtc);
            Assert.Equal(IceTransportPolicy.RelayOnly, hostWebRtc!.IcePolicy);

            var acceptedHostCand = await hostWebRtc.AddRemoteIceCandidateAsync(new IceCandidateDto(
                session.Id,
                "candidate:1 1 UDP 2122252543 192.168.1.25 51000 typ host",
                "0",
                0,
                "host"));
            Assert.False(acceptedHostCand);
            Assert.True(hostWebRtc.RejectedRemoteCandidates >= 1);

            await Assert.ThrowsAsync<HubException>(() => controller.SendWebRtcIceCandidateAsync(
                new IceCandidateDto(session.Id, "candidate:1 1 UDP 2122252543 192.168.1.25 51000 typ host", "0", 0, "host")));
        }
        finally
        {
            receiverPc.Close("RelayOnly test finished");
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "WebRtcMedia")]
    public async Task WebRtcControllerMedia_ReplacementSessionAndRoleGuard_RejectsForgedOrCrossSessionAck()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "guard-media@test.local",
            "Guard Media Admin",
            "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("GUARD-MEDIA-HOST", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var captureProvider = new SyntheticDesktopCaptureProvider(width: 240, height: 176);
        await using var host = new SimulatedHostEndpoint("GUARD-MEDIA-HOST", $"guard-hw-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([captureProvider]));

        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => host.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Host failed to connect.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, "guard-media@test.local", "TestAdminPass#2026");
            var (session1, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveAuthorisedSessionId == session1.Id,
                TimeSpan.FromSeconds(5),
                "Host did not join session 1.");

            // Controller cannot claim EndToEndMediaVerified=true with zero rendered frames
            await Assert.ThrowsAsync<HubException>(() => controller.ReportControllerMediaAcknowledgementAsync(
                new ControllerMediaAcknowledgementDto(session1.Id, 1, 1, 0, 0, 240, 176, 15, 0, 100, "Connected", "host", true, DateTimeOffset.UtcNow)));

            // Host device must be rejected if attempting to impersonate Controller acknowledgement via SignallingHub
            var hubField = typeof(HostWorker).GetField("_hubConnection", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
            var hostHub = hubField!.GetValue(host.Worker) as HubConnection;
            Assert.NotNull(hostHub);
            await Assert.ThrowsAsync<HubException>(() => hostHub!.InvokeAsync("ReportControllerMediaAcknowledgement",
                new ControllerMediaAcknowledgementDto(session1.Id, 1, 1, 1, 0, 240, 176, 15, 15, 100, "Connected", "host", true, DateTimeOffset.UtcNow)));

            // Replacing with Session 2 immediately tears down Session 1 Controller pipeline cleanly
            await controller.StartWebRtcMediaSessionAsync(session1.Id);
            var firstCtrlSession = controller.ActiveWebRtcSession;
            Assert.NotNull(firstCtrlSession);

            var (session2, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
            Assert.Null(controller.ActiveWebRtcSession);
            Assert.True(firstCtrlSession!.IsDisposed);

            await controller.StartWebRtcMediaSessionAsync(session2.Id);
            var secondCtrlSession = controller.ActiveWebRtcSession;
            Assert.NotNull(secondCtrlSession);
            Assert.Equal(session2.Id, secondCtrlSession!.SessionId);

            // Stale Session 1 acknowledgement must be rejected by Host session 2 if active
            if (host.Worker!.ActiveWebRtcSession is { } hostSess2)
            {
                Assert.False(hostSess2.RecordControllerAcknowledgement(
                    new ControllerMediaAcknowledgementDto(session1.Id, 1, 1, 1, 0, 240, 176, 15, 15, 100, "Connected", "host", true, DateTimeOffset.UtcNow)));
                Assert.False(hostSess2.ControllerMediaVerified);
            }
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "WebRtcMedia")]
    public async Task RemoteVideoRenderer_StaWpfThread_ReusesWriteableBitmapHandlesResolutionChangeAndIsolatesSessions()
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var thread = new Thread(() =>
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            try
            {
                BitmapSource? lastSource = null;
                var renderedCallbacks = new List<(Guid SessionId, long Seq, int W, int H)>();
                using var renderer = new RemoteVideoRenderer(
                    dispatcher,
                    src => lastSource = src,
                    (sid, seq, w, h) => renderedCallbacks.Add((sid, seq, w, h)));

                var session1 = Guid.NewGuid();
                var session2 = Guid.NewGuid();
                renderer.BeginSession(session1);

                // Pump first 320x240 frame
                renderer.SubmitFrame(new DecodedBgr24Frame(session1, 1, 320, 240, 320 * 3, new byte[320 * 240 * 3], 10, 11));
                PumpDispatcher(dispatcher);

                var bmp1 = renderer.CurrentBitmap;
                Assert.NotNull(bmp1);
                Assert.Same(bmp1, lastSource);
                Assert.Equal(PixelFormats.Bgr24, bmp1!.Format);
                Assert.Equal(320, bmp1.PixelWidth);
                Assert.Equal(240, bmp1.PixelHeight);

                // Second same-resolution frame must reuse the exact WriteableBitmap instance
                renderer.SubmitFrame(new DecodedBgr24Frame(session1, 2, 320, 240, 320 * 3, new byte[320 * 240 * 3], 40, 41));
                PumpDispatcher(dispatcher);
                Assert.Same(bmp1, renderer.CurrentBitmap);

                // Resolution change reallocates cleanly to 640x480
                renderer.SubmitFrame(new DecodedBgr24Frame(session1, 3, 640, 480, 640 * 3, new byte[640 * 480 * 3], 70, 71));
                PumpDispatcher(dispatcher);
                var bmp2 = renderer.CurrentBitmap;
                Assert.NotNull(bmp2);
                Assert.NotSame(bmp1, bmp2);
                Assert.Equal(640, bmp2!.PixelWidth);
                Assert.Equal(480, bmp2.PixelHeight);
                Assert.Equal(3, renderedCallbacks.Count);

                // Switch to Session 2: stale Session 1 frames must never render
                renderer.BeginSession(session2);
                PumpDispatcher(dispatcher);
                Assert.Null(renderer.CurrentBitmap);
                Assert.Null(lastSource);

                renderer.SubmitFrame(new DecodedBgr24Frame(session1, 4, 640, 480, 640 * 3, new byte[640 * 480 * 3], 100, 101));
                PumpDispatcher(dispatcher);
                Assert.Equal(3, renderedCallbacks.Count);
                Assert.Null(renderer.CurrentBitmap);

                tcs.SetResult();
            }
            catch (Exception ex)
            {
                tcs.SetException(ex);
            }
            finally
            {
                dispatcher.InvokeShutdown();
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();

        await tcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
    }

    private static void PumpDispatcher(Dispatcher dispatcher)
    {
        var frame = new DispatcherFrame();
        dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() => frame.Continue = false));
        Dispatcher.PushFrame(frame);
    }

    private sealed class SyntheticDesktopCaptureProvider : IScreenCapture
    {
        private readonly int _width;
        private readonly int _height;
        private long _frames;
        private long _timestampMs = 1000;

        public SyntheticDesktopCaptureProvider(int width, int height)
        {
            _width = width;
            _height = height;
        }

        public string ProviderName => "SyntheticDesktopCapture";

        public bool IsSupported() => true;

        public IReadOnlyList<MonitorInfo> EnumerateMonitors() =>
            [new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, _width, _height, true, 1)];

        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var frameNo = Interlocked.Increment(ref _frames);
            var stride = _width * 4 + 16; // Deliberately test non-compact padded stride end-to-end
            var buffer = new byte[stride * _height];
            var seed = (int)(frameNo % 200);

            for (var y = 0; y < _height; y++)
            {
                for (var x = 0; x < _width; x++)
                {
                    var idx = y * stride + x * 4;
                    var block = ((x / 32) + (y / 32) + (int)frameNo) % 3;
                    buffer[idx] = (byte)(block == 0 ? 220 : (x + seed) % 255);
                    buffer[idx + 1] = (byte)(block == 1 ? 220 : (y + seed) % 255);
                    buffer[idx + 2] = (byte)(block == 2 ? 220 : (x + y + seed) % 255);
                    buffer[idx + 3] = 255;
                }
            }

            var ts = Interlocked.Add(ref _timestampMs, 33);
            return Task.FromResult<VideoFrame?>(new VideoFrame(_width, _height, ts, buffer, stride, 0));
        }

        public CaptureDiagnostics GetDiagnostics() =>
            new(ProviderName, 0, _width, _height, Interlocked.Read(ref _frames), 15, "Streaming", LastError: null, IsSessionUnavailable: false);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
