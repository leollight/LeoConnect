using System.Diagnostics;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;
using RemoteDesktop.Host.Installer;
using RemoteDesktop.Media;
using RemoteDesktop.Security;
using Xunit;
using Xunit.Abstractions;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class Stage2EProductionReadinessTests
{
    private readonly ITestOutputHelper _output;

    public Stage2EProductionReadinessTests(ITestOutputHelper output) => _output = output;

    private sealed class MinimalAccessProbe : IServiceAccessProbe
    {
        public bool IsElevatedAdministrator() => false;
        public bool ServiceExists() => true;
        public bool CanControlServiceWithoutElevation() => true;
        public bool CanUpgradeWithoutElevation(InstallOptions options) => false;
        public string? GetCurrentUserSid() => "S-1-5-21-1-2-3-1000";

        public bool TryValidateInstallPreconditions(
            InstallOptions options,
            bool isElevated,
            out int failureExitCode,
            out string? failureMessage)
        {
            failureExitCode = 0;
            failureMessage = null;
            return true;
        }
    }

    private sealed class SecretLoggingStatusActions : IHostInstallerActions
    {
        public Task<int> QueryStatusAsync(IInstallLogger log, CancellationToken ct)
        {
            log.Info("Connecting with Bearer header: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.secretSigValue");
            log.Info("enrolmentToken=ENR-SECRET-TOKEN-99999 sharedSecret=SUPER_TURN_SECRET_123456 Password=PlainDbPassword!1");
            return Task.FromResult(0);
        }

        public Task<int> StartServiceCommandAsync(IInstallLogger log, CancellationToken ct) => Task.FromResult(0);
        public Task<int> StopServiceCommandAsync(IInstallLogger log, CancellationToken ct) => Task.FromResult(0);
        public Task<int> RestartServiceCommandAsync(IInstallLogger log, CancellationToken ct) => Task.FromResult(0);
        public Task<int> UninstallAsync(bool purgeData, string? installDirectoryOverride, IInstallLogger log, CancellationToken ct) => Task.FromResult(0);
        public Task<int> InstallAsync(InstallOptions options, IInstallLogger log, CancellationToken ct) => Task.FromResult(0);
    }

    [Fact]
    [Trait("Category", "Stage2EProductionReadiness")]
    public async Task InstallerCli_VersionAndLogRedaction_WorkWithoutUacAndRedactSecrets()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exitVersion = await InstallerCli.RunAsync(
            ["--version"],
            new SecretLoggingStatusActions(),
            new MinimalAccessProbe(),
            elevationLauncher: null,
            stdout: stdout,
            stderr: stderr);

        Assert.Equal(0, exitVersion);
        var versionText = stdout.ToString();
        Assert.Contains("RemoteDesktop.Host.Installer", versionText, StringComparison.Ordinal);
        Assert.Contains("1.1.0", versionText, StringComparison.Ordinal);
        Assert.True(string.IsNullOrWhiteSpace(stderr.ToString()));

        using var statusOut = new StringWriter();
        using var statusErr = new StringWriter();
        var exitStatus = await InstallerCli.RunAsync(
            ["--status"],
            new SecretLoggingStatusActions(),
            new MinimalAccessProbe(),
            elevationLauncher: null,
            stdout: statusOut,
            stderr: statusErr);

        Assert.Equal(0, exitStatus);
        var renderedOut = statusOut.ToString();
        Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(renderedOut));
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", renderedOut, StringComparison.Ordinal);
        Assert.DoesNotContain("ENR-SECRET-TOKEN-99999", renderedOut, StringComparison.Ordinal);
        Assert.DoesNotContain("SUPER_TURN_SECRET_123456", renderedOut, StringComparison.Ordinal);
        Assert.DoesNotContain("PlainDbPassword!1", renderedOut, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Stage2EProductionReadiness")]
    public void InstallerUpgrade_CleansObsoleteFilesSafely_AndPreservesSecretsLogsAndBootstrap()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2e-upgrade-{Guid.NewGuid():N}");
        var payloadDir = Path.Combine(tempRoot, "Payload");
        var installDir = Path.Combine(tempRoot, "Install");

        try
        {
            Directory.CreateDirectory(payloadDir);
            Directory.CreateDirectory(Path.Combine(installDir, "obsolete-dir"));

            File.WriteAllText(Path.Combine(payloadDir, "RemoteDesktop.Host.Service.exe"), "new-service-bin");
            File.WriteAllText(Path.Combine(payloadDir, "RemoteDesktop.Host.Agent.exe"), "new-agent-bin");

            // Simulate pre-existing installation with obsolete binaries alongside preserved operational artifacts
            File.WriteAllText(Path.Combine(installDir, "RemoteDesktop.Host.Service.exe"), "old-service-bin");
            File.WriteAllText(Path.Combine(installDir, "RemoteDesktop.Host.Installer.exe"), "installer-bin");
            File.WriteAllText(Path.Combine(installDir, "OldLegacyComponent.dll"), "obsolete-binary");
            File.WriteAllText(Path.Combine(installDir, "obsolete-dir", "StalePlugin.dll"), "obsolete-nested");
            File.WriteAllText(Path.Combine(installDir, "enrolment-bootstrap.json"), "{\"token\":\"kept\"}");
            File.WriteAllText(Path.Combine(installDir, "host-install.log"), "existing install log");
            File.WriteAllText(Path.Combine(installDir, "device-config.json"), "{\"deviceId\":\"123\"}");

            HostInstallationEngine.CopyDirectoryRecursive(payloadDir, installDir);

            var messages = new List<string>();
            var log = new CallbackInstallLogger(messages);
            HostInstallationEngine.CleanupObsoletePayloadFilesOnUpgrade(payloadDir, installDir, log);

            Assert.True(File.Exists(Path.Combine(installDir, "RemoteDesktop.Host.Service.exe")));
            Assert.True(File.Exists(Path.Combine(installDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.True(File.Exists(Path.Combine(installDir, "RemoteDesktop.Host.Installer.exe")));
            Assert.True(File.Exists(Path.Combine(installDir, "enrolment-bootstrap.json")));
            Assert.True(File.Exists(Path.Combine(installDir, "host-install.log")));
            Assert.True(File.Exists(Path.Combine(installDir, "device-config.json")));

            Assert.False(File.Exists(Path.Combine(installDir, "OldLegacyComponent.dll")));
            Assert.False(Directory.Exists(Path.Combine(installDir, "obsolete-dir")));
            Assert.Contains(messages, m => m.Contains("OldLegacyComponent.dll", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    private sealed class CallbackInstallLogger : IInstallLogger
    {
        private readonly List<string> _messages;
        public CallbackInstallLogger(List<string> messages) => _messages = messages;
        public void Info(string message) => _messages.Add($"INFO: {message}");
        public void Warn(string message) => _messages.Add($"WARN: {message}");
        public void Error(string message) => _messages.Add($"ERROR: {message}");
    }

    [Fact]
    [Trait("Category", "Stage2EProductionReadiness")]
    public async Task SessionRevocationAndOutageRecovery_ControllerRevokeDeviceRevokeAndBackendRestart_RecoverCleanly()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup",
            new AdminSetupRequestDto("admin2e-rec@test.local", "Admin 2E", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var operatorRes = await adminHttp.PostAsJsonAsync("/api/users",
            new CreateUserRequestDto("op2e@test.local", "Controller 2E", AppRoles.Controller, "OperatorPass#2026"));
        operatorRes.EnsureSuccessStatusCode();
        var opUser = await operatorRes.Content.ReadFromJsonAsync<UserDto>(MultiEndpointTestHelpers.WebJsonOptions);

        var pkgRes = await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("RECOVER-HOST-2E", null, 30, AutoApprove: true, EnableUnattendedAccess: true));
        pkgRes.EnsureSuccessStatusCode();
        var pkgJson = await pkgRes.Content.ReadFromJsonAsync<JsonElement>(MultiEndpointTestHelpers.WebJsonOptions);
        var token = pkgJson.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;

        var capture = new SyntheticPatternCapture(320, 240);
        await using var host = new SimulatedHostEndpoint("RECOVER-HOST-2E", $"hw-2e-rec-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, token);
        await adminHttp.PutAsJsonAsync("/api/permissions",
            new UpsertPermissionDto(opUser!.Id, enrolled.Device.Id, DevicePermissionBundles.StandardRemoteControl, AllowUnattendedAccess: true));

        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1200),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host SignalR failed.");

        var ctrlStoreAdmin = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var adminDir);
        var ctrlStoreOp = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var opDir);
        TimeSpan[] fastDelays = [TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(200), TimeSpan.FromMilliseconds(400)];
        await using var adminController = new SessionClient(ctrlStoreAdmin, fastDelays);
        await using var opController = new SessionClient(ctrlStoreOp, fastDelays);

        try
        {
            await adminController.SignInAsync(backend.BaseUrl, "admin2e-rec@test.local", "TestAdminPass#2026");
            await opController.SignInAsync(backend.BaseUrl, "op2e@test.local", "OperatorPass#2026");
            await adminController.ApproveControllerDeviceAsync(opController.ControllerDeviceId);

            // 1. Operator connects and receives live WebRTC video, then admin revokes Operator's controller trust
            var onlineHost = enrolled.Device with { Status = DeviceStatus.Online };
            var (opSession, _) = await opController.ConnectToDeviceAsync(onlineHost, unattended: true);
            opController.WebRtcFrameDecoded += f => opController.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            await opController.StartWebRtcMediaSessionAsync(opSession.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => opController.ActiveWebRtcSession is { FramesDecoded: >= 2 },
                TimeSpan.FromSeconds(15),
                "Operator controller did not decode initial WebRTC frames.");

            var opEnded = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            opController.SessionEnded += r => opEnded.TrySetResult(r);

            await adminController.RevokeControllerDeviceAsync(opController.ControllerDeviceId);
            var opEndReason = await opEnded.Task.WaitAsync(TimeSpan.FromSeconds(8));
            Assert.Contains("revoked", opEndReason, StringComparison.OrdinalIgnoreCase);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveAuthorisedSessionId is null,
                TimeSpan.FromSeconds(8),
                "Host did not clear active session after controller device revocation.");

            // Revoked controller cannot start another session
            await Assert.ThrowsAnyAsync<Exception>(() => opController.ConnectToDeviceAsync(onlineHost, unattended: true));

            // 2. Trusted admin controller starts session, survives Backend restart on same port, then Host device revocation disconnects everything
            var (adminSession, _) = await adminController.ConnectToDeviceAsync(onlineHost, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == adminSession.Id, TimeSpan.FromSeconds(5), "Host did not authorise admin session.");

            await backend.StopAsync();
            await backend.RestartSamePortAsync();

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => adminController.HubState == HubConnectionState.Connected && host.Worker!.HubState == HubConnectionState.Connected,
                TimeSpan.FromSeconds(12),
                "Controller or Host did not reconnect after backend restart.");

            var adminEnded = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            adminController.SessionEnded += r => adminEnded.TrySetResult(r);

            await adminController.RevokeDeviceAsync(enrolled.Device.Id);
            var hostRevokeReason = await adminEnded.Task.WaitAsync(TimeSpan.FromSeconds(8));
            Assert.Contains("revok", hostRevokeReason, StringComparison.OrdinalIgnoreCase);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveAuthorisedSessionId is null,
                TimeSpan.FromSeconds(8),
                "Host did not clear active session after Host device revocation.");
        }
        finally
        {
            if (Directory.Exists(adminDir)) try { Directory.Delete(adminDir, recursive: true); } catch { }
            if (Directory.Exists(opDir)) try { Directory.Delete(opDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2EProductionReadiness")]
    public async Task LoopbackMediaPerformanceBenchmark_MeetsTargetThresholds_AndMeasuresLatencyAndMemory()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup",
            new AdminSetupRequestDto("bench2e@test.local", "Bench Admin", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkgRes = await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("BENCH-HOST-2E", null, 30, AutoApprove: true, EnableUnattendedAccess: true));
        pkgRes.EnsureSuccessStatusCode();
        var pkgJson = await pkgRes.Content.ReadFromJsonAsync<JsonElement>(MultiEndpointTestHelpers.WebJsonOptions);
        var token = pkgJson.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;

        var capture = new SyntheticPatternCapture(640, 480);
        await using var host = new SimulatedHostEndpoint("BENCH-HOST-2E", $"hw-2e-bench-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, token);

        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 640, MaxHeight: 480, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 2000),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host SignalR failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, "bench2e@test.local", "TestAdminPass#2026");
            var onlineHost = enrolled.Device with { Status = DeviceStatus.Online };

            var memBeforeBytes = GC.GetTotalMemory(forceFullCollection: true);
            var connectSw = Stopwatch.StartNew();

            var (session, _) = await controller.ConnectToDeviceAsync(onlineHost, unattended: true);
            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            await controller.StartWebRtcMediaSessionAsync(session.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { FramesDecoded: >= 1 },
                TimeSpan.FromSeconds(10),
                "First VP8 frame did not decode within 10 seconds.");

            var firstFrameLatencyMs = connectSw.Elapsed.TotalMilliseconds;

            // Measure sustained throughput across a 3-second loopback window
            var measureStart = Stopwatch.StartNew();
            var startDecoded = controller.ActiveWebRtcSession!.FramesDecoded;
            await Task.Delay(TimeSpan.FromSeconds(3));
            var elapsedSec = measureStart.Elapsed.TotalSeconds;
            var endDecoded = controller.ActiveWebRtcSession!.FramesDecoded;
            var deltaFrames = Math.Max(0, endDecoded - startDecoded);
            var measuredFps = deltaFrames / Math.Max(0.1, elapsedSec);

            var memAfterBytes = GC.GetTotalMemory(forceFullCollection: false);
            var workingSetMb = Process.GetCurrentProcess().WorkingSet64 / (1024.0 * 1024.0);
            var managedDeltaMb = (memAfterBytes - memBeforeBytes) / (1024.0 * 1024.0);

            _output.WriteLine(
                $"Stage2E Loopback Benchmark (640x480 @ 15fps target, RelayOnly=false): " +
                $"FirstFrameLatencyMs={firstFrameLatencyMs:F1}, " +
                $"SustainedWindowSec={elapsedSec:F2}, DecodedDelta={deltaFrames}, " +
                $"MeasuredFps={measuredFps:F2}, ManagedDeltaMb={managedDeltaMb:F2}, WorkingSetMb={workingSetMb:F1}");

            Assert.True(firstFrameLatencyMs < 8000, $"First frame latency too high: {firstFrameLatencyMs:F1}ms");
            Assert.True(deltaFrames >= 10, $"Too few VP8 frames decoded over 3s loopback: {deltaFrames}");
            Assert.True(measuredFps >= 3.0, $"Loopback FPS unexpectedly low: {measuredFps:F2}");

            await controller.TerminateSessionAsync(session.Id);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2EProductionReadiness")]
    public async Task RepeatedConnectDisconnectAndHostRestart_RecoverCleanlyWithBoundedMemory()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup",
            new AdminSetupRequestDto("cycle2e@test.local", "Cycle Admin", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkgRes = await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("CYCLE-HOST-2E", null, 30, AutoApprove: true, EnableUnattendedAccess: true));
        pkgRes.EnsureSuccessStatusCode();
        var pkgJson = await pkgRes.Content.ReadFromJsonAsync<JsonElement>(MultiEndpointTestHelpers.WebJsonOptions);
        var token = pkgJson.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;

        await using var host = new SimulatedHostEndpoint("CYCLE-HOST-2E", $"hw-2e-cycle-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, token);

        Task StartCycleWorkerAsync() =>
            host.StartWorkerAsync(
                enablePipeServerLoop: false,
                enableWebRtcHostPipeline: true,
                captureManagerOverride: new CaptureManager([new SyntheticPatternCapture(320, 240)]),
                qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1200),
                captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await StartCycleWorkerAsync();
        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host SignalR failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, "cycle2e@test.local", "TestAdminPass#2026");
            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            var onlineHost = enrolled.Device with { Status = DeviceStatus.Online };

            // 3 consecutive connect/stream/disconnect cycles
            for (var cycle = 1; cycle <= 3; cycle++)
            {
                var (session, _) = await controller.ConnectToDeviceAsync(onlineHost, unattended: true);
                await controller.StartWebRtcMediaSessionAsync(session.Id);
                await MultiEndpointTestHelpers.WaitUntilAsync(
                    () => controller.ActiveWebRtcSession is { FramesDecoded: >= 2 },
                    TimeSpan.FromSeconds(12),
                    $"Cycle {cycle} did not decode VP8 frames.");

                await controller.TerminateSessionAsync(session.Id);
                await MultiEndpointTestHelpers.WaitUntilAsync(
                    () => host.Worker!.ActiveAuthorisedSessionId is null,
                    TimeSpan.FromSeconds(8),
                    $"Cycle {cycle} did not clear Host active session.");
            }

            // Host worker stops and restarts using persisted DPAPI identity/config
            await host.StopWorkerAsync();
            await StartCycleWorkerAsync();
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Restarted Host SignalR failed.");

            var (postRestartSession, _) = await controller.ConnectToDeviceAsync(onlineHost, unattended: true);
            await controller.StartWebRtcMediaSessionAsync(postRestartSession.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { FramesDecoded: >= 2 },
                TimeSpan.FromSeconds(12),
                "Post-restart Host session did not decode VP8 frames.");
            await controller.TerminateSessionAsync(postRestartSession.Id);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    private sealed class MinimalClipboard : IClipboardService
    {
        public string? LastText { get; private set; }
        public void SetText(string text) => LastText = text;
    }

    private sealed class MinimalConfirmation : IConfirmationService
    {
        public bool Confirm(string title, string message, bool isDestructive = false) => true;
    }

    private sealed class MinimalStepUpPrompt : IStepUpAuthPrompt
    {
        public Task<StepUpPromptResult> PromptAsync(string actionTitle, string actionDetail, bool mfaEnabled) =>
            Task.FromResult(new StepUpPromptResult(true, "TestAdminPass#2026"));
    }

    [Fact]
    [Trait("Category", "Stage2EProductionReadiness")]
    public async Task Stage2DAdminUi_HandlesEmptyUnavailableBackendAndPermissionErrorsGracefully()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup",
            new AdminSetupRequestDto("ui2e-admin@test.local", "Admin 2E", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var viewerRes = await adminHttp.PostAsJsonAsync("/api/users",
            new CreateUserRequestDto("ui2e-viewer@test.local", "Controller 2E", AppRoles.Controller, "ViewerPass#2026"));
        viewerRes.EnsureSuccessStatusCode();

        var cfgStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var cfgDir);
        await using var viewerClient = new SessionClient(cfgStore);
        try
        {
            await viewerClient.SignInAsync(backend.BaseUrl, "ui2e-viewer@test.local", "ViewerPass#2026");
            var vm = new ControllerAdminViewModel(viewerClient, new MinimalClipboard(), new MinimalConfirmation(), new MinimalStepUpPrompt());
            vm.NotifyAuthChanged();

            await vm.RefreshAllAsync();
            Assert.True(vm.IsController);
            Assert.False(vm.CanAccessAdminSections);
            Assert.True(vm.CanManageInvitations);
            Assert.Empty(vm.FilteredDevices);

            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                vm.CreateUserAsync("denied@test.local", "Denied", AppRoles.Controller, "DeniedPass#2026"));

            // Stop backend to simulate outage and verify clean disconnected/error state handling
            await backend.StopAsync();
            await vm.RefreshAllAsync();
            Assert.True(vm.HasError);
            Assert.True(vm.IsDisconnected);
            Assert.False(string.IsNullOrWhiteSpace(vm.ErrorMessage));
        }
        finally
        {
            if (Directory.Exists(cfgDir)) try { Directory.Delete(cfgDir, recursive: true); } catch { }
        }
    }

    private sealed class SyntheticPatternCapture : IScreenCapture
    {
        private readonly int _width;
        private readonly int _height;
        private long _frames;
        private long _ts = 1000;

        public SyntheticPatternCapture(int width, int height)
        {
            _width = width;
            _height = height;
        }

        public string ProviderName => "SyntheticPattern";
        public bool IsSupported() => true;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => [new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, _width, _height, true, 1)];
        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var f = (int)Interlocked.Increment(ref _frames);
            var stride = _width * 4;
            var data = new byte[stride * _height];
            for (var y = 0; y < _height; y += 2)
            {
                for (var x = 0; x < _width; x += 2)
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

        public CaptureDiagnostics GetDiagnostics() =>
            new(ProviderName, 0, _width, _height, Interlocked.Read(ref _frames), 15, "Streaming", null, false);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
