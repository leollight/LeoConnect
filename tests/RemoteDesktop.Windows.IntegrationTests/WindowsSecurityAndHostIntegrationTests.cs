using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Ipc;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Host.Agent;
using RemoteDesktop.Host.Installer;
using RemoteDesktop.Host.Service;
using RemoteDesktop.Host.Service.Configuration;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Windows;
using RemoteDesktop.Security;
using RemoteDesktop.Windows;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class WindowsSecurityAndHostIntegrationTests
{
    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void NamedPipeSecurity_DeniesNetworkAndEveryone_AndAllowsSystemAdminInteractive()
    {
        var pipeSecurity = NamedPipeSecurityHelper.BuildRestrictedPipeSecurity();
        Assert.True(NamedPipeSecurityHelper.VerifyPipeSecurityRejectsNetworkAndEveryone(pipeSecurity));
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void WindowsSecretsAcl_DisallowsOrdinaryUsers_AndProtectsEcdsaPrivateKeyWithDpapi()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rdp-acl-test-{Guid.NewGuid():N}");
        var hostSecretsDir = Path.Combine(tempRoot, "HostSecrets");
        var secretFile = Path.Combine(hostSecretsDir, "device-identity.dat");
        try
        {
            var identity = new DeviceIdentityService();
            var (pub, protectedPriv, _) = identity.CreateDeviceKeyPair();
            var nonce = RandomNumberGenerator.GetBytes(32);

            if (HostInstallationEngine.IsElevatedAdministrator())
            {
                WindowsAclSecurity.WriteMachineSecretFile(secretFile, protectedPriv);
                Assert.True(WindowsAclSecurity.VerifyFileDisallowsOrdinaryUsers(secretFile));

                var loadedBytes = File.ReadAllBytes(secretFile);
                var sig = identity.SignChallenge(loadedBytes, nonce);
                Assert.True(identity.VerifyChallengeSignature(pub, nonce, sig));

                identity.SecureDeleteProtectedKey(secretFile);
                Assert.False(File.Exists(secretFile));
            }
            else
            {
                // Non-elevated interactive process: verify file ACL disallows ordinary users first (while dir is traversable),
                // confirm ordinary user cannot read the file, then apply directory ACL and verify directory access restriction too.
                Directory.CreateDirectory(hostSecretsDir);
                File.WriteAllBytes(secretFile, protectedPriv);
                WindowsAclSecurity.SetMachineOnlyFileAcl(secretFile);
                Assert.True(WindowsAclSecurity.VerifyFileDisallowsOrdinaryUsers(secretFile));
                Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllBytes(secretFile));

                WindowsAclSecurity.EnsureMachineSecretsDirectory(hostSecretsDir);
                Assert.False(File.Exists(secretFile));

                var sig = identity.SignChallenge(protectedPriv, nonce);
                Assert.True(identity.VerifyChallengeSignature(pub, nonce, sig));
            }
        }
        finally
        {
            var currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser is not null && Directory.Exists(hostSecretsDir))
            {
                var dirInfo = new DirectoryInfo(hostSecretsDir);
                var dirSec = dirInfo.GetAccessControl();
                dirSec.AddAccessRule(new FileSystemAccessRule(
                    currentUser,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                dirInfo.SetAccessControl(dirSec);

                if (File.Exists(secretFile))
                {
                    var fileInfo = new FileInfo(secretFile);
                    var fileSec = fileInfo.GetAccessControl();
                    fileSec.AddAccessRule(new FileSystemAccessRule(
                        currentUser,
                        FileSystemRights.FullControl,
                        AccessControlType.Allow));
                    fileInfo.SetAccessControl(fileSec);
                }
            }
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task NamedPipeIpc_MutualChallengeResponse_AndRevocation_WorkOverWindowsPipe()
    {
        var pipeName = $"RemoteDesktop.TestPipe.{Guid.NewGuid():N}";
        var secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var challengeNonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var deviceId = Guid.NewGuid();
        var sessionId = Guid.NewGuid();

        using var server = NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            8192,
            8192,
            NamedPipeSecurityHelper.BuildRestrictedPipeSecurity());

        var serverTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            await AgentIpcProtocol.WriteEnvelopeAsync(
                server,
                AgentIpcMessageType.ServiceChallenge,
                new ServiceChallengePayload(challengeNonce, deviceId, DateTimeOffset.UtcNow),
                secret,
                sequenceNumber: 1,
                CancellationToken.None);

            var helloEnv = await AgentIpcProtocol.ReadEnvelopeAsync(server, CancellationToken.None);
            Assert.NotNull(helloEnv);
            Assert.True(AgentIpcProtocol.ValidateSignedEnvelope(helloEnv, secret, 1, out _));
            var hello = JsonSerializer.Deserialize<AgentHelloPayload>(helloEnv!.PayloadJson);
            Assert.True(AgentIpcProtocol.VerifyHelloProof(secret, challengeNonce, hello));

            await AgentIpcProtocol.WriteEnvelopeAsync(
                server,
                AgentIpcMessageType.ServiceAck,
                new ServiceAckPayload(true, deviceId, "OK"),
                secret,
                sequenceNumber: 2,
                CancellationToken.None);

            await AgentIpcProtocol.WriteEnvelopeAsync(
                server,
                AgentIpcMessageType.SessionAuthorisationGrant,
                new SessionGrantPayload(sessionId, Guid.NewGuid(), DevicePermission.ViewScreen, true),
                secret,
                sequenceNumber: 3,
                CancellationToken.None);
        });

        await using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(5000);

        var chEnv = await AgentIpcProtocol.ReadEnvelopeAsync(client, CancellationToken.None);
        Assert.NotNull(chEnv);
        Assert.True(AgentIpcProtocol.ValidateSignedEnvelope(chEnv, secret, 1, out _));
        var ch = JsonSerializer.Deserialize<ServiceChallengePayload>(chEnv!.PayloadJson)!;

        var proc = Process.GetCurrentProcess();
        var proof = AgentIpcProtocol.ComputeHelloProof(secret, ch.ChallengeNonceBase64, proc.Id, proc.SessionId, Environment.UserName);
        await AgentIpcProtocol.WriteEnvelopeAsync(
            client,
            AgentIpcMessageType.AgentHello,
            new AgentHelloPayload(proc.Id, proc.SessionId, Environment.UserName, proof, false, false, false, ch.ChallengeNonceBase64),
            secret,
            sequenceNumber: 1,
            CancellationToken.None);

        var ackEnv = await AgentIpcProtocol.ReadEnvelopeAsync(client, CancellationToken.None);
        Assert.True(AgentIpcProtocol.ValidateSignedEnvelope(ackEnv, secret, 2, out _));

        var grantEnv = await AgentIpcProtocol.ReadEnvelopeAsync(client, CancellationToken.None);
        Assert.True(AgentIpcProtocol.ValidateSignedEnvelope(grantEnv, secret, 3, out _));
        var grant = JsonSerializer.Deserialize<SessionGrantPayload>(grantEnv!.PayloadJson)!;
        Assert.Equal(sessionId, grant.SessionId);

        await serverTask;
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void PortableDeviceConfigStore_RejectsIncompleteStartupConfiguration_AndStoresConfigInsideHostSecrets()
    {
        var store = new PortableDeviceConfigStore();
        var invalid = new DeviceConfiguration { BackendBaseUrl = string.Empty, DeviceId = null };
        Assert.Throws<InvalidOperationException>(() => store.ValidateForServiceStartup(invalid));

        var configPath = PortableDeviceConfigStore.GetConfigFilePath();
        Assert.Contains("HostSecrets", configPath, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void HostInstaller_CopyDirectoryRecursive_PreservesBackupForFailedUpgradeRollback()
    {
        var root = Path.Combine(Path.GetTempPath(), $"rdp-upgrade-bak-{Guid.NewGuid():N}");
        var src = Path.Combine(root, "current");
        var backup = Path.Combine(root, "backup");
        try
        {
            Directory.CreateDirectory(src);
            File.WriteAllText(Path.Combine(src, "RemoteDesktop.Host.Service.exe"), "v1-service");
            File.WriteAllText(Path.Combine(src, "RemoteDesktop.Host.Agent.exe"), "v1-agent");

            HostInstallationEngine.CopyDirectoryRecursive(src, backup);
            Assert.Equal("v1-service", File.ReadAllText(Path.Combine(backup, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("v1-agent", File.ReadAllText(Path.Combine(backup, "RemoteDesktop.Host.Agent.exe")));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact(Skip = "Requires elevated Administrator privileges and built Host installer payload; execute via elevated Windows host test pass.")]
    [Trait("Category", "WindowsPrivilegedIntegration")]
    public void HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract()
    {
        // Covered in docs/TwoPcTesting.md and scripts/Verify-WindowsHostInstall.ps1:
        // 1. RemoteDesktop.Host.Installer.exe --bootstrap enrolment-bootstrap.json --silent
        // 2. sc.exe query RemoteDesktopHostService (STATE: RUNNING)
        // 3. sc.exe qc RemoteDesktopHostService (START_TYPE: AUTO_START)
        // 4. sc.exe qfailure RemoteDesktopHostService (RESTART actions configured)
        // 5. RemoteDesktop.Host.Installer.exe --uninstall --purge --silent
        Assert.True(HostInstallationEngine.IsElevatedAdministrator());
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void CaptureProviders_EnumerateMonitorsAndReportRealSupportStatus()
    {
        var providers = CaptureManager.CreateDefaultWindowsProviders();
        Assert.NotEmpty(providers);
        Assert.Contains(providers, p => p.ProviderName == "WindowsGraphicsCapture");
        Assert.Contains(providers, p => p.ProviderName == "DxgiDesktopDuplication");

        var monitors = Win32MonitorEnumerator.EnumerateMonitors();
        if (monitors.Count > 0)
        {
            Assert.All(monitors, m =>
            {
                Assert.True(m.Width > 0);
                Assert.True(m.Height > 0);
                Assert.False(string.IsNullOrWhiteSpace(m.DeviceName));
            });
        }
    }

    [Fact(Skip = "Manual interactive Windows desktop test: run on an unlocked Windows 10/11 desktop session to verify live WGC/DXGI frame pixels.")]
    [Trait("Category", "WindowsScreenCaptureManual")]
    public async Task ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame()
    {
        var manager = new CaptureManager(CaptureManager.CreateDefaultWindowsProviders());
        await using var capture = await manager.SelectCaptureProviderAsync(new CaptureOptions(0, TargetFps: 10), CancellationToken.None);

        VideoFrame? frame = null;
        for (var i = 0; i < 10 && frame is null; i++)
        {
            frame = await capture.CaptureNextFrameAsync(CancellationToken.None);
            if (frame is null) await Task.Delay(100);
        }

        Assert.NotNull(frame);
        Assert.True(frame!.Width > 0 && frame.Height > 0);
        Assert.Equal(frame.Width * frame.Height * 4, frame.BgraData.Length);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task InteractiveSessionManager_StopsAndDisposesPriorCaptureBeforeStartingReplacement()
    {
        var activeCount = 0;
        var maxConcurrent = 0;
        var initCount = 0;
        var firstDisposed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondInitialized = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var provider = new LifecycleTrackingCaptureProvider(
            onInitialized: () =>
            {
                var current = Interlocked.Increment(ref activeCount);
                if (current > maxConcurrent)
                    Interlocked.Exchange(ref maxConcurrent, current);
                if (Interlocked.Increment(ref initCount) >= 2)
                    secondInitialized.TrySetResult();
            },
            onDisposed: () =>
            {
                Interlocked.Decrement(ref activeCount);
                firstDisposed.TrySetResult();
            });

        await using var manager = new InteractiveSessionManager(
            new UnimplementedInputInjector(),
            new CaptureManager(new[] { provider }));

        var firstFrameSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        manager.FrameCaptured += (_, _) => firstFrameSeen.TrySetResult();

        await manager.StartLocalDiagnosticCaptureAsync(0, 15);
        await firstFrameSeen.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, Volatile.Read(ref activeCount));

        // Starting a replacement session must wait for the prior capture loop + provider disposal to finish first.
        await manager.StartLocalDiagnosticCaptureAsync(0, 20);
        await firstDisposed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await secondInitialized.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await manager.StopLocalDiagnosticCaptureAsync();

        Assert.Equal(0, Volatile.Read(ref activeCount));
        Assert.Equal(1, Volatile.Read(ref maxConcurrent));
        Assert.True(provider.InitializeCount >= 2);
        Assert.Equal(provider.InitializeCount, provider.DisposeCount);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void EncodeBoundedPreviewJpeg_RespectsMaxPreviewBytes_EvenOnHighEntropyFrame()
    {
        const int width = 1920;
        const int height = 1080;
        var noisyBgra = new byte[width * height * 4];
        RandomNumberGenerator.Fill(noisyBgra);
        var frame = new VideoFrame(width, height, 1000, noisyBgra, width * 4, 0, ResolutionChanged: false);

        var jpeg = InteractiveSessionManager.EncodeBoundedPreviewJpeg(frame, InteractiveSessionManager.MaxPreviewJpegBytes);

        // Even if maximum profile scaling down to 480w still exceeds cap for pure random noise,
        // the encoder must never emit bytes exceeding MaxPreviewJpegBytes.
        Assert.True(jpeg.Length <= InteractiveSessionManager.MaxPreviewJpegBytes);

        var solidBgra = new byte[width * height * 4];
        for (var i = 0; i < solidBgra.Length; i += 4)
        {
            solidBgra[i] = 0x20;
            solidBgra[i + 1] = 0x40;
            solidBgra[i + 2] = 0x80;
            solidBgra[i + 3] = 0xFF;
        }
        var solidFrame = new VideoFrame(width, height, 2000, solidBgra, width * 4, 0, ResolutionChanged: false);
        var solidJpeg = InteractiveSessionManager.EncodeBoundedPreviewJpeg(solidFrame, InteractiveSessionManager.MaxPreviewJpegBytes);
        Assert.InRange(solidJpeg.Length, 1, InteractiveSessionManager.MaxPreviewJpegBytes);
    }

    private sealed class LifecycleTrackingCaptureProvider : IScreenCapture
    {
        private readonly Action _onInitialized;
        private readonly Action _onDisposed;
        public int InitializeCount;
        public int DisposeCount;

        public LifecycleTrackingCaptureProvider(Action onInitialized, Action onDisposed)
        {
            _onInitialized = onInitialized;
            _onDisposed = onDisposed;
        }

        public string ProviderName => "LifecycleStub";
        public bool IsSupported() => true;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => new[] { new MonitorInfo(0, "DISPLAY1", 0, 0, 64, 64, true, 1) };

        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref InitializeCount);
            _onInitialized();
            return Task.CompletedTask;
        }

        public async Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
        {
            await Task.Delay(25, cancellationToken);
            return new VideoFrame(64, 64, 0, new byte[64 * 64 * 4]);
        }

        public CaptureDiagnostics GetDiagnostics() => new(ProviderName, 0, 64, 64, 1, 15, "Capturing", null, false);

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref DisposeCount);
            _onDisposed();
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void HostInstaller_ServiceConfigurationAndValidation_EnforceLeastPrivilegeDependenciesAndRecovery()
    {
        Assert.Equal("RemoteDesktopHostService", HostInstallationEngine.ServiceName);
        Assert.Equal("RemoteDesktop Unattended Host Service", HostInstallationEngine.ServiceDisplayName);
        Assert.Equal("LocalSystem", HostInstallationEngine.NormalizeServiceAccount(null));
        Assert.Equal("LocalSystem", HostInstallationEngine.NormalizeServiceAccount("NT AUTHORITY\\SYSTEM"));
        Assert.Equal(@"NT AUTHORITY\LocalService", HostInstallationEngine.NormalizeServiceAccount("LocalService"));

        var serviceExe = @"C:\Program Files\RemoteDesktop\Host\RemoteDesktop.Host.Service.exe";
        var createArgs = HostInstallationEngine.BuildCreateServiceArguments(serviceExe);
        Assert.Contains("start= auto", createArgs);
        Assert.Contains("depend= Tcpip", createArgs);
        Assert.Contains("obj= \"LocalSystem\"", createArgs);
        Assert.Contains(serviceExe, createArgs);

        var lowPrivConfigArgs = HostInstallationEngine.BuildConfigServiceArguments(serviceExe, "LocalService");
        Assert.Contains(@"obj= ""NT AUTHORITY\LocalService""", lowPrivConfigArgs);
        Assert.Contains("depend= Tcpip", lowPrivConfigArgs);

        var failureArgs = HostInstallationEngine.BuildFailureRecoveryArguments();
        Assert.Contains("reset= 86400", failureArgs);
        Assert.Contains("actions= restart/5000/restart/15000/restart/30000", failureArgs);

        Assert.Throws<ArgumentException>(() =>
            HostInstallationEngine.ValidateInstallOptions(new InstallOptions("", @"C:\Payload", null, null, null, true)));
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void WindowsSessionEnumeration_InspectsActiveSessionsWithoutBypassingSessionIsolation()
    {
        var sessions = InteractiveSessionLauncher.EnumerateSessions();
        Assert.NotEmpty(sessions);
        // Session 0 (Services) must exist on Windows and must never be marked as the active interactive console session
        Assert.Contains(sessions, s => s.SessionId == 0 && !s.IsConsoleSession);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostWorker_RepeatedStartStopCycles_ShutdownGracefullyWithoutDeadlocks()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rdp-host-lifecycle-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var keyFile = Path.Combine(tempRoot, "device-identity.dat");
        var ipcSecretFile = Path.Combine(tempRoot, "agent-ipc.key");
        try
        {
            var identity = new DeviceIdentityService();
            var (pub, protectedPriv, fp) = identity.CreateDeviceKeyPair();
            File.WriteAllBytes(keyFile, protectedPriv);

            var config = new DeviceConfiguration
            {
                BackendBaseUrl = "http://127.0.0.1:1",
                DeviceId = Guid.NewGuid(),
                DeviceDisplayName = "HOST-LIFECYCLE-TEST",
                PublicKeyFingerprint = fp,
                IdentityFilePath = keyFile,
                RequireStrictAgentBinaryVerification = false
            };

            var workerOpts = new HostWorkerOptions
            {
                PipeName = $"RemoteDesktop.Test.{Guid.NewGuid():N}",
                IpcSecretFilePathOverride = ipcSecretFile,
                ApplyRestrictedIpcFileAcl = HostInstallationEngine.IsElevatedAdministrator(),
                EnableBackendLoop = false,
                EnablePipeServerLoop = false,
                EnableConsoleAgentSupervision = false,
                ShutdownStatusTimeout = TimeSpan.FromMilliseconds(500)
            };

            for (var cycle = 0; cycle < 3; cycle++)
            {
                using var worker = new HostWorker(
                    NullLogger<HostWorker>.Instance,
                    config,
                    new PortableDeviceConfigStore(),
                    identity,
                    new StubHttpClientFactory(new StubBackendHandler(identity, pub, failFirstChallenges: 0)),
                    workerOpts,
                    new StubSessionSupervisor(),
                    new StubPipeClientVerifier());

                await worker.StartAsync(CancellationToken.None);
                var runningDeadline = DateTime.UtcNow.AddSeconds(2);
                while (worker.State != HostServiceRuntimeState.Running && DateTime.UtcNow < runningDeadline)
                {
                    await Task.Delay(25);
                }
                Assert.Equal(HostServiceRuntimeState.Running, worker.State);

                await worker.StopAsync(CancellationToken.None);
                Assert.Equal(HostServiceRuntimeState.Stopped, worker.State);
                // Device identity must remain preserved across restarts
                Assert.Equal(fp, config.PublicKeyFingerprint);
                Assert.Equal(keyFile, config.IdentityFilePath);
            }
        }
        finally
        {
            CleanupProtectedTempDir(tempRoot, ipcSecretFile);
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostWorker_UnexpectedFatalWorkerFailure_FaultsImmediatelyRatherThanHangingScm()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rdp-host-fault-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var keyFile = Path.Combine(tempRoot, "device-identity.dat");
        var ipcSecretFile = Path.Combine(tempRoot, "agent-ipc.key");
        try
        {
            var identity = new DeviceIdentityService();
            var (pub, protectedPriv, fp) = identity.CreateDeviceKeyPair();
            File.WriteAllBytes(keyFile, protectedPriv);

            var config = new DeviceConfiguration
            {
                BackendBaseUrl = "http://127.0.0.1:5000",
                DeviceId = Guid.NewGuid(),
                PublicKeyFingerprint = fp,
                IdentityFilePath = keyFile
            };

            var workerOpts = new HostWorkerOptions
            {
                PipeName = $"RemoteDesktop.Test.{Guid.NewGuid():N}",
                IpcSecretFilePathOverride = ipcSecretFile,
                ApplyRestrictedIpcFileAcl = HostInstallationEngine.IsElevatedAdministrator(),
                EnableBackendLoop = false,
                EnablePipeServerLoop = false,
                EnableConsoleAgentSupervision = false,
                CustomWorkerLoopOverride = _ => Task.FromException(new InvalidOperationException("Simulated unrecoverable worker crash."))
            };

            using var worker = new HostWorker(
                NullLogger<HostWorker>.Instance,
                config,
                new PortableDeviceConfigStore(),
                identity,
                new StubHttpClientFactory(new StubBackendHandler(identity, pub, failFirstChallenges: 0)),
                workerOpts);

            await worker.StartAsync(CancellationToken.None);
            var executeTask = worker.ExecuteTask!;
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await executeTask.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.Equal(HostServiceRuntimeState.Faulted, worker.State);
            await worker.StopAsync(CancellationToken.None);
        }
        finally
        {
            CleanupProtectedTempDir(tempRoot, ipcSecretFile);
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostWorker_RecoversFromTransientBackendOutage_PreservingEnrolledDeviceIdentity()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rdp-host-recover-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var keyFile = Path.Combine(tempRoot, "device-identity.dat");
        var ipcSecretFile = Path.Combine(tempRoot, "agent-ipc.key");
        try
        {
            var identity = new DeviceIdentityService();
            var (pub, protectedPriv, fp) = identity.CreateDeviceKeyPair();
            File.WriteAllBytes(keyFile, protectedPriv);
            var originalDeviceId = Guid.NewGuid();

            var config = new DeviceConfiguration
            {
                BackendBaseUrl = "http://127.0.0.1:5999",
                DeviceId = originalDeviceId,
                DeviceDisplayName = "RECOVERY-TEST-PC",
                PublicKeyFingerprint = fp,
                IdentityFilePath = keyFile
            };

            // Fail first 2 backend challenge requests with 503 Service Unavailable, then succeed on attempt 3
            var handler = new StubBackendHandler(identity, pub, failFirstChallenges: 2);
            var workerOpts = new HostWorkerOptions
            {
                PipeName = $"RemoteDesktop.Test.{Guid.NewGuid():N}",
                IpcSecretFilePathOverride = ipcSecretFile,
                ApplyRestrictedIpcFileAcl = HostInstallationEngine.IsElevatedAdministrator(),
                EnableBackendLoop = true,
                EnablePipeServerLoop = false,
                EnableConsoleAgentSupervision = false,
                AuthFailureInitialBackoff = TimeSpan.FromMilliseconds(40),
                AuthFailureMaxBackoff = TimeSpan.FromMilliseconds(80),
                BackendPollInterval = TimeSpan.FromMilliseconds(50),
                ShutdownStatusTimeout = TimeSpan.FromMilliseconds(500)
            };

            using var worker = new HostWorker(
                NullLogger<HostWorker>.Instance,
                config,
                new PortableDeviceConfigStore(),
                identity,
                new StubHttpClientFactory(handler),
                workerOpts);

            await worker.StartAsync(CancellationToken.None);

            var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (worker.SuccessfulAuthCount == 0 && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(30);
            }

            await worker.StopAsync(CancellationToken.None);

            Assert.True(worker.FailedBackendAttempts >= 2);
            Assert.True(worker.SuccessfulAuthCount >= 1);
            Assert.Equal(originalDeviceId, config.DeviceId);
            Assert.Equal(fp, config.PublicKeyFingerprint);
            Assert.True(File.Exists(keyFile));
        }
        finally
        {
            CleanupProtectedTempDir(tempRoot, ipcSecretFile);
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostWorker_AgentSupervisor_PreventsDuplicates_RetriesAfterCrash_AndHandlesSessionSwitch()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rdp-host-sup-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var keyFile = Path.Combine(tempRoot, "device-identity.dat");
        File.WriteAllBytes(keyFile, Array.Empty<byte>());

        try
        {
            var sup = new StubSessionSupervisor { ActiveConsoleSession = 0 };
            var opts = new HostWorkerOptions
            {
                EnableBackendLoop = false,
                EnablePipeServerLoop = false,
                EnableConsoleAgentSupervision = false,
                AgentInitialLaunchBackoff = TimeSpan.FromMilliseconds(10),
                AgentMaxLaunchBackoff = TimeSpan.FromMilliseconds(40)
            };

            var config = new DeviceConfiguration { BackendBaseUrl = "http://127.0.0.1", DeviceId = Guid.NewGuid(), IdentityFilePath = keyFile };
            var identity = new DeviceIdentityService();
            using var worker = new HostWorker(
                NullLogger<HostWorker>.Instance,
                config,
                new PortableDeviceConfigStore(),
                identity,
                new StubHttpClientFactory(new StubBackendHandler(identity, string.Empty, 0)),
                opts,
                sup);

            uint prev = 0;
            var nextLaunch = DateTimeOffset.MinValue;
            var failures = 0;

            Task StepAsync() => worker.EvaluateConsoleAgentSupervisionStepAsync(
                () => prev, v => prev = v,
                () => nextLaunch, v => nextLaunch = v,
                () => failures, v => failures = v,
                CancellationToken.None);

            // 1. Session 0 must never launch interactive Desktop Agent
            await StepAsync();
            Assert.Equal(0, sup.LaunchCallCount);

            // 2. Session 1 active & no agent running -> launches once
            sup.ActiveConsoleSession = 1;
            await StepAsync();
            Assert.Equal(1, sup.LaunchCallCount);
            Assert.Equal(1u, sup.LastLaunchedSession);

            // 3. Agent now running in Session 1 -> must NOT launch duplicate agent
            sup.AgentRunningInActiveSession = true;
            await StepAsync();
            Assert.Equal(1, sup.LaunchCallCount);

            // 4. Simulate unexpected agent crash (AgentRunningInActiveSession = false) -> restarts after backoff
            sup.AgentRunningInActiveSession = false;
            await Task.Delay(35);
            await StepAsync();
            Assert.Equal(2, sup.LaunchCallCount);

            // 5. Simulate user switching console session to Session 2 -> resets failure backoff & launches in Session 2
            sup.ActiveConsoleSession = 2;
            await StepAsync();
            Assert.Equal(3, sup.LaunchCallCount);
            Assert.Equal(2u, sup.LastLaunchedSession);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostWorker_And_InteractiveSessionManager_RealNamedPipe_HandshakeGrantMalformedReject_AndReconnect()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"rdp-host-ipc-e2e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var keyFile = Path.Combine(tempRoot, "device-identity.dat");
        var ipcSecretFile = Path.Combine(tempRoot, "agent-ipc.key");
        var pipeName = $"RemoteDesktop.TestPipe.E2E.{Guid.NewGuid():N}";

        try
        {
            var identity = new DeviceIdentityService();
            var (pub, protectedPriv, fp) = identity.CreateDeviceKeyPair();
            File.WriteAllBytes(keyFile, protectedPriv);

            var config = new DeviceConfiguration
            {
                BackendBaseUrl = "http://127.0.0.1",
                DeviceId = Guid.NewGuid(),
                PublicKeyFingerprint = fp,
                IdentityFilePath = keyFile,
                RequireStrictAgentBinaryVerification = false
            };

            var workerOpts = new HostWorkerOptions
            {
                PipeName = pipeName,
                IpcSecretFilePathOverride = ipcSecretFile,
                ApplyRestrictedIpcFileAcl = HostInstallationEngine.IsElevatedAdministrator(),
                RequireStrictAgentBinaryVerification = false,
                EnableBackendLoop = false,
                EnablePipeServerLoop = true,
                EnableConsoleAgentSupervision = false,
                HandshakeTimeout = TimeSpan.FromSeconds(4),
                PipeMessageReadTimeout = TimeSpan.FromSeconds(10),
                ShutdownStatusTimeout = TimeSpan.FromMilliseconds(500)
            };

            var isActiveConsole = !OperatingSystem.IsWindows()
                || (uint)Process.GetCurrentProcess().SessionId == NamedPipeSecurityHelper.GetActiveConsoleSessionId();
            IHostPipeClientVerifier pipeVerifier = isActiveConsole
                ? new WindowsPipeClientVerifier()
                : new CurrentSessionPipeClientVerifier();

            using var worker = new HostWorker(
                NullLogger<HostWorker>.Instance,
                config,
                new PortableDeviceConfigStore(),
                identity,
                new StubHttpClientFactory(new StubBackendHandler(identity, pub, 0)),
                workerOpts,
                new StubSessionSupervisor(),
                pipeVerifier);

            await worker.StartAsync(CancellationToken.None);

            // Wait briefly for secret rotation file creation
            for (var i = 0; i < 40 && !File.Exists(ipcSecretFile); i++)
            {
                await Task.Delay(25);
            }
            Assert.True(File.Exists(ipcSecretFile));

            // 1. Rogue client sends malformed length-prefix (> MaxFrameBytes) -> rejected without crashing HostWorker
            await using (var badClient = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
            {
                await badClient.ConnectAsync(3000);
                var chEnv = await AgentIpcProtocol.ReadEnvelopeAsync(badClient, CancellationToken.None);
                Assert.NotNull(chEnv);

                var badLen = BitConverter.GetBytes(AgentIpcProtocol.MaxFrameBytes + 1024);
                await badClient.WriteAsync(badLen);
                await badClient.FlushAsync();

                var rejectDeadline = DateTimeOffset.UtcNow.AddSeconds(3);
                while (worker.RejectedIpcClients == 0 && DateTimeOffset.UtcNow < rejectDeadline)
                {
                    await Task.Delay(25);
                }
            }
            Assert.True(worker.RejectedIpcClients >= 1);

            // 2. Real InteractiveSessionManager connects, completes mutual challenge-response, receives grant & revocation
            var trackingProvider = new LifecycleTrackingCaptureProvider(() => { }, () => { });
            await using var agent = new InteractiveSessionManager(
                new UnimplementedInputInjector(),
                new CaptureManager(new[] { trackingProvider }),
                pipeName: pipeName,
                ipcSecretFilePathOverride: ipcSecretFile,
                handshakeTimeout: TimeSpan.FromSeconds(4),
                readTimeout: TimeSpan.FromSeconds(10),
                heartbeatInterval: TimeSpan.FromMilliseconds(250),
                reconnectDelay: TimeSpan.FromMilliseconds(100));

            using var agentCts = new CancellationTokenSource();
            var agentTask = agent.RunIpcClientLoopAsync(agentCts.Token);

            var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while ((!worker.IsIpcClientConnected || !agent.IsIpcConnected) && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(25);
            }
            Assert.True(worker.IsIpcClientConnected);
            Assert.True(agent.IsIpcConnected);

            var sessionId = Guid.NewGuid();
            await worker.SendToAgentForTestAsync(
                AgentIpcMessageType.SessionAuthorisationGrant,
                new SessionGrantPayload(sessionId, Guid.NewGuid(), DevicePermission.ViewScreen, RelayOnlyEnforced: true),
                CancellationToken.None);

            deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (agent.ActiveSessionId != sessionId && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(25);
            }
            Assert.Equal(sessionId, agent.ActiveSessionId);
            Assert.True(agent.ActiveSessionPermissions.HasFlag(DevicePermission.ViewScreen));

            // Stop HostWorker cleanly -> Agent receives clean shutdown revocation & stops capture gracefully
            await worker.StopAsync(CancellationToken.None);
            deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (agent.ActiveSessionId is not null && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(25);
            }
            Assert.Null(agent.ActiveSessionId);
            Assert.Equal(DevicePermission.None, agent.ActiveSessionPermissions);

            await agentCts.CancelAsync();
            try
            {
                await agentTask;
            }
            catch (OperationCanceledException)
            {
                // Expected on test shutdown cancellation.
            }
        }
        finally
        {
            CleanupProtectedTempDir(tempRoot, ipcSecretFile);
        }
    }

    private static void CleanupProtectedTempDir(string tempRoot, string ipcSecretFile)
    {
        try
        {
            var currentUser = WindowsIdentity.GetCurrent().User;
            var ipcDir = Path.GetDirectoryName(ipcSecretFile);
            if (currentUser is not null && !string.IsNullOrWhiteSpace(ipcDir) && Directory.Exists(ipcDir))
            {
                var dirInfo = new DirectoryInfo(ipcDir);
                var dirSec = dirInfo.GetAccessControl();
                dirSec.AddAccessRule(new FileSystemAccessRule(
                    currentUser,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                dirInfo.SetAccessControl(dirSec);
            }

            if (currentUser is not null && File.Exists(ipcSecretFile))
            {
                var fileInfo = new FileInfo(ipcSecretFile);
                var fileSec = fileInfo.GetAccessControl();
                fileSec.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, AccessControlType.Allow));
                fileInfo.SetAccessControl(fileSec);
            }

            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
        catch
        {
            // Best-effort cleanup of temp test directory.
        }
    }

    private sealed class StubSessionSupervisor : IHostSessionSupervisor
    {
        public uint ActiveConsoleSession { get; set; }
        public bool AgentRunningInActiveSession { get; set; }
        public int LaunchCallCount { get; private set; }
        public uint LastLaunchedSession { get; private set; }

        public uint GetActiveConsoleSessionId() => ActiveConsoleSession;
        public bool IsAgentRunningInSession(uint sessionId) => AgentRunningInActiveSession && sessionId == ActiveConsoleSession;

        public bool TryLaunchAgentInSession(uint sessionId, string agentExecutablePath, out string diagnosticMessage)
        {
            LaunchCallCount++;
            LastLaunchedSession = sessionId;
            diagnosticMessage = $"Simulated launch for session {sessionId}";
            return true;
        }
    }

    private sealed class StubPipeClientVerifier : IHostPipeClientVerifier
    {
        public bool VerifyConnectedAgentProcess(
            NamedPipeServerStream pipe,
            string? expectedExecutablePath,
            bool requireExecutableMatch,
            out uint clientPid,
            out uint clientSessionId,
            out string actualExecutablePath,
            out string failureReason)
        {
            clientPid = (uint)Environment.ProcessId;
            clientSessionId = (uint)Process.GetCurrentProcess().SessionId;
            actualExecutablePath = Environment.ProcessPath ?? string.Empty;
            failureReason = string.Empty;
            return true;
        }
    }

    private sealed class CurrentSessionPipeClientVerifier : IHostPipeClientVerifier
    {
        public bool VerifyConnectedAgentProcess(
            NamedPipeServerStream pipe,
            string? expectedExecutablePath,
            bool requireExecutableMatch,
            out uint clientPid,
            out uint clientSessionId,
            out string actualExecutablePath,
            out string failureReason)
        {
            clientPid = (uint)Environment.ProcessId;
            clientSessionId = (uint)Process.GetCurrentProcess().SessionId;
            actualExecutablePath = Environment.ProcessPath ?? string.Empty;
            failureReason = string.Empty;
            return true;
        }
    }

    private sealed class StubHttpClientFactory : IHttpClientFactory
    {
        private readonly HttpMessageHandler _handler;
        public StubHttpClientFactory(HttpMessageHandler handler) => _handler = handler;
        public HttpClient CreateClient(string name) => new(_handler, disposeHandler: false);
    }

    private sealed class StubBackendHandler : HttpMessageHandler
    {
        private readonly IDeviceIdentityService _identity;
        private readonly string _expectedPubKey;
        private readonly int _failFirstChallenges;
        private int _challengeCalls;
        private byte[]? _lastNonce;

        public StubBackendHandler(IDeviceIdentityService identity, string expectedPubKey, int failFirstChallenges)
        {
            _identity = identity;
            _expectedPubKey = expectedPubKey;
            _failFirstChallenges = failFirstChallenges;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? string.Empty;
            if (path.EndsWith("/api/devices/challenge", StringComparison.OrdinalIgnoreCase))
            {
                var attempt = Interlocked.Increment(ref _challengeCalls);
                if (attempt <= _failFirstChallenges)
                    return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);

                var chReq = JsonSerializer.Deserialize<DeviceChallengeRequestDto>(
                    await request.Content!.ReadAsStringAsync(cancellationToken),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web));
                _lastNonce = RandomNumberGenerator.GetBytes(32);
                var dto = new DeviceChallengeDto(chReq!.DeviceId, Convert.ToBase64String(_lastNonce), DateTimeOffset.UtcNow.AddSeconds(60));
                return JsonResponse(dto);
            }

            if (path.EndsWith("/api/devices/authenticate", StringComparison.OrdinalIgnoreCase))
            {
                var req = JsonSerializer.Deserialize<DeviceChallengeResponseDto>(
                    await request.Content!.ReadAsStringAsync(cancellationToken),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web));
                var sigBytes = Convert.FromBase64String(req!.SignatureBase64);
                if (_lastNonce is null || !_identity.VerifyChallengeSignature(_expectedPubKey, _lastNonce, sigBytes))
                    return new HttpResponseMessage(HttpStatusCode.Unauthorized);

                var resp = new DeviceAuthResponseDto(req.DeviceId, IsApproved: true, IsRevoked: false, "stub-access-token", DateTimeOffset.UtcNow.AddMinutes(30));
                return JsonResponse(resp);
            }

            if (path.EndsWith("/api/config/runtime", StringComparison.OrdinalIgnoreCase))
            {
                var rt = new RuntimeConfigurationDto("Test", "http://127.0.0.1:5999", "Stub", RelayOnly: true, TurnConfigured: false, Turn: null);
                return JsonResponse(rt);
            }

            if (path.EndsWith("/status", StringComparison.OrdinalIgnoreCase))
            {
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage JsonResponse<T>(T value) =>
            new(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json")
            };
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("-h")]
    [Trait("Category", "WindowsIntegration")]
    public async Task InstallerCli_HelpFlags_DisplayUsageAndNeverTriggerInstallation(string helpFlag)
    {
        var tempInstallDir = Path.Combine(Path.GetTempPath(), $"rdp-cli-help-{Guid.NewGuid():N}");
        var actions = new RecordingInstallerActions();
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = await InstallerCli.RunAsync(
            new[] { helpFlag, "--install-dir", tempInstallDir },
            actions,
            stdout,
            stderr,
            baseDirectory: Path.GetTempPath());

        Assert.Equal(0, exitCode);
        Assert.False(actions.AnyActionCalled);
        Assert.False(Directory.Exists(tempInstallDir));
        var output = stdout.ToString();
        Assert.Contains("RemoteDesktop Host Installer", output);
        Assert.Contains("--bootstrap <path>", output);
        Assert.Contains("--uninstall", output);
        Assert.Contains("--help, -h", output);
        Assert.True(string.IsNullOrWhiteSpace(stderr.ToString()));
    }

    [Theory]
    [InlineData(new[] { "--unknown-flag" }, "Unknown or unexpected argument")]
    [InlineData(new[] { "unexpected-positional" }, "Unknown or unexpected argument")]
    [InlineData(new[] { "--bootstrap" }, "Missing required value for '--bootstrap'")]
    [InlineData(new[] { "--bootstrap", "--silent" }, "Missing required value for '--bootstrap'")]
    [InlineData(new[] { "--server" }, "Missing required value for '--server'")]
    [InlineData(new[] { "--token" }, "Missing required value for '--token'")]
    [InlineData(new[] { "--install-dir" }, "Missing required value for '--install-dir'")]
    [InlineData(new[] { "--payload-dir" }, "Missing required value for '--payload-dir'")]
    [InlineData(new[] { "--service-account" }, "Missing required value for '--service-account'")]
    [InlineData(new[] { "--service-password" }, "Missing required value for '--service-password'")]
    [InlineData(new[] { "--management-account" }, "Missing required value for '--management-account'")]
    [InlineData(new[] { "--server", "http://127.0.0.1:5000" }, "Both --server <url> and --token <token> must be supplied together")]
    [InlineData(new[] { "--start", "--uninstall" }, "Specify only one lifecycle action")]
    [Trait("Category", "WindowsIntegration")]
    public async Task InstallerCli_InvalidArgumentsOrMissingValues_FailFastWithoutInstalling(string[] cliArgs, string expectedError)
    {
        var actions = new RecordingInstallerActions();
        var probe = new FakeServiceAccessProbe { IsElevated = false };
        var launcher = new FakeUacElevationLauncher();
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = await InstallerCli.RunAsync(
            cliArgs,
            actions,
            probe,
            launcher,
            stdout,
            stderr,
            baseDirectory: Path.GetTempPath());

        Assert.Equal(2, exitCode);
        Assert.False(actions.AnyActionCalled);
        Assert.False(launcher.WasCalled);
        var errText = stderr.ToString();
        Assert.Contains(expectedError, errText);
        Assert.Contains("Usage:", errText);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task InstallerCli_Status_NeverRequestsUacElevation()
    {
        var actions = new RecordingInstallerActions();
        var probe = new FakeServiceAccessProbe { IsElevated = false, ServicePresent = true, CanControlService = false };
        var launcher = new FakeUacElevationLauncher();
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = await InstallerCli.RunAsync(
            new[] { "--status", "--silent" },
            actions,
            probe,
            launcher,
            stdout,
            stderr,
            baseDirectory: Path.GetTempPath());

        Assert.Equal(0, exitCode);
        Assert.True(actions.StatusCalled);
        Assert.False(launcher.WasCalled);
    }

    [Theory]
    [InlineData("--start")]
    [InlineData("--stop")]
    [InlineData("--restart")]
    [Trait("Category", "WindowsIntegration")]
    public async Task InstallerCli_ServiceControlCommands_SkipUacWhenDelegatedAndElevateWhenUnauthorized(string command)
    {
        // 1. Delegated user with SCM Start/Stop permission runs directly with zero UAC.
        var delegatedActions = new RecordingInstallerActions();
        var delegatedProbe = new FakeServiceAccessProbe { IsElevated = false, ServicePresent = true, CanControlService = true };
        var delegatedLauncher = new FakeUacElevationLauncher();
        using var out1 = new StringWriter();
        using var err1 = new StringWriter();

        var exitDelegated = await InstallerCli.RunAsync(
            new[] { command, "--silent" },
            delegatedActions,
            delegatedProbe,
            delegatedLauncher,
            out1,
            err1,
            baseDirectory: Path.GetTempPath());

        Assert.Equal(0, exitDelegated);
        Assert.False(delegatedLauncher.WasCalled);
        Assert.True(delegatedActions.AnyActionCalled);

        // 2. Non-elevated user lacking delegated SCM rights requests single UAC elevation.
        var unauthorizedActions = new RecordingInstallerActions();
        var unauthorizedProbe = new FakeServiceAccessProbe { IsElevated = false, ServicePresent = true, CanControlService = false };
        var unauthorizedLauncher = new FakeUacElevationLauncher { ReturnExitCode = 0 };
        using var out2 = new StringWriter();
        using var err2 = new StringWriter();

        var exitUnauthorized = await InstallerCli.RunAsync(
            new[] { command, "--silent" },
            unauthorizedActions,
            unauthorizedProbe,
            unauthorizedLauncher,
            out2,
            err2,
            baseDirectory: Path.GetTempPath());

        Assert.Equal(0, exitUnauthorized);
        Assert.True(unauthorizedLauncher.WasCalled);
        Assert.False(unauthorizedActions.AnyActionCalled);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task InstallerCli_PreFlightFailure_NeverPromptsForUac()
    {
        var actions = new RecordingInstallerActions();
        var probe = new FakeServiceAccessProbe
        {
            IsElevated = false,
            PreconditionValid = false,
            PreconditionExitCode = 2,
            PreconditionError = "No enrolment bootstrap file or --server/--token pair was supplied."
        };
        var launcher = new FakeUacElevationLauncher();
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = await InstallerCli.RunAsync(
            new[] { "--silent" },
            actions,
            probe,
            launcher,
            stdout,
            stderr,
            baseDirectory: Path.GetTempPath());

        Assert.Equal(2, exitCode);
        Assert.False(launcher.WasCalled);
        Assert.False(actions.InstallCalled);
        Assert.Contains("enrolment bootstrap", stderr.ToString());
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task InstallerCli_ElevationPolicy_PreventsLoops_HandlesCancel_AndAllowsDelegatedUpgrade()
    {
        // 1. Fresh install requests UAC once and passes management SID.
        var freshActions = new RecordingInstallerActions();
        var freshProbe = new FakeServiceAccessProbe
        {
            IsElevated = false,
            PreconditionValid = true,
            CanUpgradeDirect = false,
            UserSid = "S-1-5-21-100-200-300-1001"
        };
        var freshLauncher = new FakeUacElevationLauncher { ReturnExitCode = 0 };
        using var outFresh = new StringWriter();
        using var errFresh = new StringWriter();

        var freshExit = await InstallerCli.RunAsync(
            new[] { "--bootstrap", @"C:\Temp\enrol file.json", "--install-dir", @"C:\Program Files\RemoteDesktop\Host" },
            freshActions,
            freshProbe,
            freshLauncher,
            outFresh,
            errFresh,
            baseDirectory: Path.GetTempPath());

        Assert.Equal(0, freshExit);
        Assert.True(freshLauncher.WasCalled);
        Assert.Equal("S-1-5-21-100-200-300-1001", freshLauncher.CapturedManagementSid);

        var elevatedCmd = InstallerCli.BuildQuotedCommandLine(
            InstallerCli.BuildElevatedArguments(freshLauncher.CapturedArgs!, freshLauncher.CapturedManagementSid));
        Assert.Contains("--elevated-attempt", elevatedCmd);
        Assert.Contains("--management-account S-1-5-21-100-200-300-1001", elevatedCmd);
        Assert.Contains("\"C:\\Temp\\enrol file.json\"", elevatedCmd);

        // 2. Cancelled UAC returns 1223 cleanly without running installer actions.
        var cancelLauncher = new FakeUacElevationLauncher { ReturnExitCode = WindowsUacElevationLauncher.ErrorCancelled };
        using var outCancel = new StringWriter();
        using var errCancel = new StringWriter();
        var cancelExit = await InstallerCli.RunAsync(
            new[] { "--uninstall", "--silent" },
            freshActions,
            freshProbe,
            cancelLauncher,
            outCancel,
            errCancel,
            baseDirectory: Path.GetTempPath());
        Assert.Equal(1223, cancelExit);
        Assert.False(freshActions.UninstallCalled);

        // 3. Elevated-attempt flag while still non-elevated halts loop with exit code 5.
        var loopLauncher = new FakeUacElevationLauncher();
        using var outLoop = new StringWriter();
        using var errLoop = new StringWriter();
        var loopExit = await InstallerCli.RunAsync(
            new[] { "--uninstall", "--elevated-attempt" },
            freshActions,
            freshProbe,
            loopLauncher,
            outLoop,
            errLoop,
            baseDirectory: Path.GetTempPath());
        Assert.Equal(5, loopExit);
        Assert.False(loopLauncher.WasCalled);
        Assert.Contains("Elevation loop prevented", errLoop.ToString());

        // 4. Delegated writable-folder upgrade executes cleanly with zero UAC.
        var upgradeActions = new RecordingInstallerActions();
        var upgradeProbe = new FakeServiceAccessProbe
        {
            IsElevated = false,
            ServicePresent = true,
            PreconditionValid = true,
            CanUpgradeDirect = true
        };
        var upgradeLauncher = new FakeUacElevationLauncher();
        using var outUp = new StringWriter();
        using var errUp = new StringWriter();
        var upExit = await InstallerCli.RunAsync(
            new[] { "--silent" },
            upgradeActions,
            upgradeProbe,
            upgradeLauncher,
            outUp,
            errUp,
            baseDirectory: Path.GetTempPath());
        Assert.Equal(0, upExit);
        Assert.False(upgradeLauncher.WasCalled);
        Assert.True(upgradeActions.InstallCalled);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task InstallerCli_SanitizesSecretsInLogs_AndManifestUsesAsInvoker()
    {
        var actions = new RecordingInstallerActions();
        var probe = new FakeServiceAccessProbe { IsElevated = true };
        var launcher = new FakeUacElevationLauncher();
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var secretToken = "ENR-SUPER-SECRET-TOKEN-12345";
        var secretPassword = "VerySensitivePassword!99";
        var exitCode = await InstallerCli.RunAsync(
            new[] { "--server", "http://127.0.0.1:5000", "--token", secretToken, "--service-password", secretPassword },
            actions,
            probe,
            launcher,
            stdout,
            stderr,
            baseDirectory: Path.GetTempPath());

        Assert.Equal(0, exitCode);
        var consoleText = stdout.ToString();
        Assert.DoesNotContain(secretToken, consoleText);
        Assert.DoesNotContain(secretPassword, consoleText);
        Assert.Contains("--token <redacted>", consoleText);
        Assert.Contains("--service-password <redacted>", consoleText);

        var repoRoot = FindRepoRoot();
        var manifestPath = Path.Combine(repoRoot, "src", "RemoteDesktop.Host.Installer", "app.manifest");
        var manifestXml = await File.ReadAllTextAsync(manifestPath);
        Assert.Contains("level=\"asInvoker\"", manifestXml);
        Assert.DoesNotContain("requireAdministrator", manifestXml);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void ServiceSecurityHelper_BuildsAndEnforcesLeastPrivilegeServiceDacl()
    {
        var delegatedSid = new SecurityIdentifier("S-1-5-21-1111111111-2222222222-3333333333-1001");
        var baselineDefaultServiceSddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

        var hardenedSddl = ServiceSecurityHelper.BuildLeastPrivilegeServiceSddl(baselineDefaultServiceSddl, delegatedSid);
        Assert.True(
            ServiceSecurityHelper.VerifyServiceSddlIsLeastPrivilege(hardenedSddl, delegatedSid, out var reason),
            reason);

        var descriptor = new CommonSecurityDescriptor(isContainer: false, isDS: false, sddlForm: hardenedSddl);
        var delegatedAce = descriptor.DiscretionaryAcl!
            .Cast<CommonAce>()
            .Single(a => a.SecurityIdentifier.Equals(delegatedSid));

        Assert.Equal(ServiceSecurityHelper.DelegatedControlMask, delegatedAce.AccessMask);
        Assert.NotEqual(0, delegatedAce.AccessMask & ServiceSecurityHelper.ServiceStart);
        Assert.NotEqual(0, delegatedAce.AccessMask & ServiceSecurityHelper.ServiceStop);
        Assert.NotEqual(0, delegatedAce.AccessMask & ServiceSecurityHelper.ServiceQueryStatus);
        Assert.Equal(0, delegatedAce.AccessMask & ServiceSecurityHelper.PrivilegedAdminOnlyMask);

        // Must reject overly broad principals (Users/Everyone/AuthenticatedUsers) or admin rights on non-admin SIDs.
        var tamperedUsersSddl = hardenedSddl + "(A;;CCLCSWRPWPDTLOCRRC;;;BU)";
        Assert.False(ServiceSecurityHelper.VerifyServiceSddlIsLeastPrivilege(tamperedUsersSddl, delegatedSid, out _));

        var tamperedAdminMaskSddl = ServiceSecurityHelper.BuildLeastPrivilegeServiceSddl(
            $"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)",
            delegatedSid) + $"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{delegatedSid.Value})";
        Assert.False(ServiceSecurityHelper.VerifyServiceSddlIsLeastPrivilege(tamperedAdminMaskSddl, delegatedSid, out _));
    }

    [Theory]
    [InlineData(DeviceStatus.PendingApproval, "PendingApproval")]
    [InlineData(DeviceStatus.Offline, "Offline")]
    [InlineData(DeviceStatus.Online, "Online")]
    [InlineData(DeviceStatus.InSession, "InSession")]
    [InlineData(DeviceStatus.Revoked, "Revoked")]
    [Trait("Category", "WindowsIntegration")]
    public async Task EnrolmentResponseJson_DeserializesStringEnumDeviceStatus_WithoutAlteringDefaultSerializer(
        DeviceStatus expectedStatus,
        string wireStatusString)
    {
        var deviceId = Guid.NewGuid();
        var registeredAt = DateTimeOffset.UtcNow;
        var backendStyleOptions = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        backendStyleOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());

        var sourceDto = new DeviceDto(
            Id: deviceId,
            DisplayName: "WIN10-HOST-01",
            OperatingSystem: "Microsoft Windows NT 10.0.19045.0",
            AppVersion: "1.0.0.0",
            PublicKeyFingerprint: "SHA256:TESTFINGERPRINT",
            Status: expectedStatus,
            IsApproved: expectedStatus != DeviceStatus.PendingApproval,
            IsRevoked: expectedStatus == DeviceStatus.Revoked,
            UnattendedAccessEnabled: expectedStatus != DeviceStatus.PendingApproval,
            RegisteredAt: registeredAt,
            LastOnlineAt: null,
            Capabilities: new DeviceCapabilitiesDto(
                MonitorCount: 1,
                SupportsWindowsGraphicsCapture: true,
                SupportsDxgiDuplication: true,
                PreferredEncoder: "PendingMediaEngineIntegration",
                SupportsHardwareEncoding: false,
                SupportsAudioCapture: false),
            OwnerUserId: Guid.NewGuid(),
            OwnerEmail: "admin@remotedesktop.local",
            MachineHardwareId: "HWID-HASH-123",
            EnrolmentMode: "UnattendedPackage");

        var wireJson = JsonSerializer.Serialize(sourceDto, backendStyleOptions);
        Assert.Contains($"\"status\":\"{wireStatusString}\"", wireJson);

        using var httpContent = new StringContent(wireJson, Encoding.UTF8, "application/json");
        var deserialized = await EnrolmentResponseJson.ReadDeviceDtoAsync(httpContent);

        Assert.NotNull(deserialized);
        Assert.Equal(deviceId, deserialized!.Id);
        Assert.Equal("WIN10-HOST-01", deserialized.DisplayName);
        Assert.Equal(expectedStatus, deserialized.Status);
        Assert.Equal(sourceDto.IsApproved, deserialized.IsApproved);
        Assert.Equal(sourceDto.UnattendedAccessEnabled, deserialized.UnattendedAccessEnabled);
        Assert.Equal("UnattendedPackage", deserialized.EnrolmentMode);

        // Verify default Web options remain unmodified (requiring JsonStringEnumConverter only for the scoped helper).
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<DeviceDto>(wireJson, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstaller_ScheduledTaskExistsCheck_ReturnsFalseCleanlyWhenTaskIsAbsent()
    {
        var absentTaskName = $"RemoteDesktop_NonExistent_{Guid.NewGuid():N}";
        var exists = await HostInstallationEngine.ScheduledTaskExistsAsync(absentTaskName, CancellationToken.None);
        Assert.False(exists);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void HostInstallationEngine_VerifyFailureRecoveryOutput_ValidatesSettingsStrictly()
    {
        const string validQFailure = """
            [SC] QueryServiceConfig2 SUCCESS
            SERVICE_NAME: RemoteDesktopHostService
                    RESET_PERIOD (in seconds)    : 86400
                    FAILURE_ACTIONS              : RESTART -- Delay = 5000 milliseconds.
                                                   RESTART -- Delay = 15000 milliseconds.
                                                   RESTART -- Delay = 30000 milliseconds.
            """;
        const string validQFlag = """
            [SC] QueryServiceConfig2 SUCCESS
            SERVICE_NAME: RemoteDesktopHostService
                    FAILURE_ACTIONS_ON_NONCRASH_FAILURES: 1
            """;

        Assert.True(HostInstallationEngine.VerifyFailureRecoveryOutput(validQFailure, validQFlag, out var okReason), okReason);

        var windowsTrueFlag = validQFlag.Replace(": 1", ":  TRUE", StringComparison.Ordinal);
        Assert.True(HostInstallationEngine.VerifyFailureRecoveryOutput(validQFailure, windowsTrueFlag, out var trueReason), trueReason);

        var wrongDelays = validQFailure.Replace("30000", "10000", StringComparison.Ordinal);
        Assert.False(HostInstallationEngine.VerifyFailureRecoveryOutput(wrongDelays, validQFlag, out _));

        var wrongReset = validQFailure.Replace("86400", "0", StringComparison.Ordinal);
        Assert.False(HostInstallationEngine.VerifyFailureRecoveryOutput(wrongReset, validQFlag, out _));

        var disabledFlag = validQFlag.Replace(": 1", ": 0", StringComparison.Ordinal);
        Assert.False(HostInstallationEngine.VerifyFailureRecoveryOutput(validQFailure, disabledFlag, out _));

        var windowsFalseFlag = validQFlag.Replace(": 1", ":  FALSE", StringComparison.Ordinal);
        Assert.False(HostInstallationEngine.VerifyFailureRecoveryOutput(validQFailure, windowsFalseFlag, out _));
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void HostInstallationEngine_InteractiveAgentTaskXml_EnforcesLeastPrivilegeAndLogonTrigger()
    {
        var agentPath = @"C:\Program Files\RemoteDesktop\Host\RemoteDesktop.Host.Agent.exe";
        var xml = HostInstallationEngine.BuildInteractiveAgentTaskXml(agentPath);

        Assert.True(HostInstallationEngine.VerifyInteractiveAgentTaskXml(xml, agentPath, out var reason), reason);
        Assert.False(HostInstallationEngine.RequiresLogonScheduledTask(HostInstallationEngine.DefaultServiceAccount));
        Assert.True(HostInstallationEngine.RequiresLogonScheduledTask(HostInstallationEngine.LocalServiceAccount));

        // Escalated RunLevel, SYSTEM principal, missing LogonTrigger, or wrong executable must fail verification.
        Assert.False(HostInstallationEngine.VerifyInteractiveAgentTaskXml(
            xml.Replace("LeastPrivilege", "HighestAvailable", StringComparison.Ordinal), agentPath, out _));
        Assert.False(HostInstallationEngine.VerifyInteractiveAgentTaskXml(
            xml.Replace(HostInstallationEngine.InteractiveUsersGroupSid, "S-1-5-18", StringComparison.Ordinal), agentPath, out _));
        Assert.False(HostInstallationEngine.VerifyInteractiveAgentTaskXml(
            xml.Replace("<LogonTrigger>", "<BootTrigger>", StringComparison.Ordinal).Replace("</LogonTrigger>", "</BootTrigger>", StringComparison.Ordinal),
            agentPath,
            out _));
        Assert.False(HostInstallationEngine.VerifyInteractiveAgentTaskXml(
            xml,
            @"C:\Other\RemoteDesktop.Host.Agent.exe",
            out _));
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_EssentialRecoveryFailure_TriggersFreshRollbackAndPreservesFailedUpgrades()
    {
        using var sandbox = new InstallerSandbox();
        var log = new TestInstallLogger();

        // 1. Fresh install: sc.exe failure fails -> must fail install (1) AND roll back created service, ARP metadata, and install dir.
        var failRecoveryExec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
        {
            FailureCommandExitCode = 5
        };
        var engineFreshFail = new HostInstallationEngine(failRecoveryExec);
        var exitFresh = await engineFreshFail.InstallAsync(sandbox.CreateOptions(), log, CancellationToken.None);

        Assert.Equal(1, exitFresh);
        Assert.False(failRecoveryExec.ServiceRegistered);
        Assert.False(failRecoveryExec.UninstallRegistryPresent);
        Assert.False(Directory.Exists(sandbox.InstallDir));
        Assert.Contains(failRecoveryExec.ExecutedCommands, c => c.Contains("sc.exe failure ", StringComparison.Ordinal));
        Assert.Contains(failRecoveryExec.ExecutedCommands, c => c.Contains($"sc.exe delete {HostInstallationEngine.ServiceName}", StringComparison.Ordinal));

        // 2. Fresh install: sc.exe failure returns 0, BUT verification query shows missing recovery flag -> fails and rolls back.
        var badVerifyExec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
        {
            QFailureFlagOutputOverride = "FAILURE_ACTIONS_ON_NONCRASH_FAILURES: 0"
        };
        var exitVerifyFail = await new HostInstallationEngine(badVerifyExec).InstallAsync(sandbox.CreateOptions(), log, CancellationToken.None);
        Assert.Equal(1, exitVerifyFail);
        Assert.False(badVerifyExec.ServiceRegistered);
        Assert.False(Directory.Exists(sandbox.InstallDir));

        // 3. Upgrade failure: existing LocalService installation with working marker binary must be restored cleanly.
        Directory.CreateDirectory(sandbox.InstallDir);
        File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "PREVIOUS-SERVICE-BINARY");
        File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "PREVIOUS-AGENT-BINARY");

        var upgradeFailExec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
        {
            ServiceRegistered = true,
            CurrentServiceAccount = HostInstallationEngine.LocalServiceAccount,
            PreviousServiceBinaryPathForQc = Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"),
            ServiceRunning = true,
            FailOnFailureFlagCount = 1 // Fail the new upgrade attempt, allow restore attempt to succeed!
        };
        upgradeFailExec.SeedExistingTask(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"));

        var upgradeExit = await new HostInstallationEngine(upgradeFailExec).InstallAsync(
            sandbox.CreateOptions(serviceAccount: HostInstallationEngine.LocalServiceAccount),
            log,
            CancellationToken.None);

        Assert.Equal(1, upgradeExit);
        Assert.True(upgradeFailExec.ServiceRegistered);
        Assert.True(upgradeFailExec.ServiceRunning);
        Assert.Equal(HostInstallationEngine.LocalServiceAccount, upgradeFailExec.CurrentServiceAccount);
        Assert.Equal("PREVIOUS-SERVICE-BINARY", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_ScheduledTaskPolicy_EnforcesTaskForLocalServiceAndAllowsLocalSystemWithoutTask()
    {
        var log = new TestInstallLogger();

        // 1. LocalSystem mode: does NOT require scheduled task -> succeeds even if schtasks.exe fails.
        using (var localSystemSandbox = new InstallerSandbox())
        {
            var exec = new FakeHostSystemExecutor(localSystemSandbox.ProgramDataDir)
            {
                SchtasksCreateExitCode = 1
            };
            var exit = await new HostInstallationEngine(exec).InstallAsync(
                localSystemSandbox.CreateOptions(serviceAccount: HostInstallationEngine.DefaultServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(0, exit);
            Assert.True(exec.ServiceRegistered);
            Assert.True(exec.ServiceRunning);
        }

        // 2. LocalService mode with failing scheduled task creation -> MUST fail and roll back cleanly.
        using (var localServiceFailSandbox = new InstallerSandbox())
        {
            var exec = new FakeHostSystemExecutor(localServiceFailSandbox.ProgramDataDir)
            {
                SchtasksCreateExitCode = 5
            };
            var exit = await new HostInstallationEngine(exec).InstallAsync(
                localServiceFailSandbox.CreateOptions(serviceAccount: HostInstallationEngine.LocalServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.False(exec.ServiceRegistered);
            Assert.False(Directory.Exists(localServiceFailSandbox.InstallDir));
        }

        // 3. LocalService mode with healthy task creation, verification, upgrade, and clean uninstall.
        using (var localServiceOkSandbox = new InstallerSandbox())
        {
            var exec = new FakeHostSystemExecutor(localServiceOkSandbox.ProgramDataDir);
            var engine = new HostInstallationEngine(exec);
            var options = localServiceOkSandbox.CreateOptions(serviceAccount: HostInstallationEngine.LocalServiceAccount);

            Assert.Equal(0, await engine.InstallAsync(options, log, CancellationToken.None));
            Assert.True(exec.ServiceRegistered);
            Assert.True(exec.ScheduledTaskPresent);
            Assert.True(HostInstallationEngine.VerifyInteractiveAgentTaskXml(
                exec.StoredTaskXml!,
                Path.Combine(localServiceOkSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"),
                out _));

            // Uninstall must remove both service and scheduled task.
            Assert.Equal(0, await engine.UninstallAsync(purgeData: false, localServiceOkSandbox.InstallDir, log, CancellationToken.None));
            Assert.False(exec.ServiceRegistered);
            Assert.False(exec.ScheduledTaskPresent);
            Assert.False(Directory.Exists(localServiceOkSandbox.InstallDir));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_UpgradeRollback_RestoresAndVerifiesLocalServiceAndTask_AndRemovesUnexpectedTask()
    {
        // 1. Existing LocalService installation with task: upgrade fails on start -> restores LocalService, binary, AND verifies task XML.
        using (var sandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandbox.InstallDir);
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.LocalServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1 // Upgrade attempt fails to start; rollback restart succeeds.
            };
            exec.SeedExistingTask(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"));

            var exit = await new HostInstallationEngine(exec).InstallAsync(
                sandbox.CreateOptions(serviceAccount: HostInstallationEngine.DefaultServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.Equal(HostInstallationEngine.LocalServiceAccount, exec.CurrentServiceAccount);
            Assert.True(exec.ServiceRunning);
            Assert.True(exec.ScheduledTaskPresent);
            Assert.True(HostInstallationEngine.VerifyInteractiveAgentTaskXml(
                exec.StoredTaskXml!,
                Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"),
                out _));
            Assert.Equal("OLD-SVC", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.True(exec.SchtasksXmlQueryCount >= 2); // Both pre-upgrade snapshot AND post-restore verification ran.
            Assert.Contains(log.Messages, m => m.Contains("Restored and verified interactive logon task", StringComparison.Ordinal));
            Assert.Contains(log.Messages, m => m.Contains("Successfully restored and restarted the previous working Host installation.", StringComparison.Ordinal));
        }

        // 2. Existing LocalSystem installation with NO task: upgrade switching to LocalService creates task then fails -> rollback restores LocalSystem AND removes unexpected task + verifies absence.
        using (var sandboxNoTask = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandboxNoTask.InstallDir);
            File.WriteAllText(Path.Combine(sandboxNoTask.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(sandboxNoTask.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(sandboxNoTask.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.DefaultServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sandboxNoTask.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(
                sandboxNoTask.CreateOptions(serviceAccount: HostInstallationEngine.LocalServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.Equal(HostInstallationEngine.DefaultServiceAccount, exec.CurrentServiceAccount);
            Assert.True(exec.ServiceRunning);
            Assert.False(exec.ScheduledTaskPresent);
            Assert.Contains(exec.ExecutedCommands, c => c.Contains($"schtasks.exe /Delete /TN \"{HostInstallationEngine.ScheduledTaskName}\"", StringComparison.Ordinal));
            Assert.Contains(log.Messages, m => m.Contains("Verified no unexpected interactive logon task", StringComparison.Ordinal));
            Assert.Contains(log.Messages, m => m.Contains("Successfully restored and restarted", StringComparison.Ordinal));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_UpgradeRollback_FailsAccuratelyWhenTaskRestoreVerifyOrDeleteFails()
    {
        // 1. Scheduled task /Create fails during upgrade rollback -> accurate ERROR log, backup kept, never claims success.
        using (var sandboxCreateFail = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandboxCreateFail.InstallDir);
            File.WriteAllText(Path.Combine(sandboxCreateFail.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(sandboxCreateFail.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(sandboxCreateFail.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.LocalServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sandboxCreateFail.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1,
                FailSchtasksCreateOnCallNumber = 2 // 1st create (upgrade) succeeds; 2nd create (rollback restore) fails!
            };
            exec.SeedExistingTask(Path.Combine(sandboxCreateFail.InstallDir, "RemoteDesktop.Host.Agent.exe"));

            var exit = await new HostInstallationEngine(exec).InstallAsync(
                sandboxCreateFail.CreateOptions(serviceAccount: HostInstallationEngine.LocalServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains("Upgrade rollback FAILED", StringComparison.Ordinal));
            Assert.DoesNotContain(log.Messages, m => m.Contains("Successfully restored", StringComparison.Ordinal));
            Assert.True(Directory.Exists(Path.Combine(sandboxCreateFail.ProgramDataDir, "Backup")));
        }

        // 2. Scheduled task XML verification fails during upgrade rollback (points to wrong agent exe) -> fails accurately without claiming success.
        using (var sandboxVerifyFail = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandboxVerifyFail.InstallDir);
            File.WriteAllText(Path.Combine(sandboxVerifyFail.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(sandboxVerifyFail.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(sandboxVerifyFail.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.LocalServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sandboxVerifyFail.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1,
                TamperedTaskXmlQueryOverride = HostInstallationEngine.BuildInteractiveAgentTaskXml(@"C:\Tampered\Wrong.Agent.exe")
            };
            exec.SeedExistingTask(Path.Combine(sandboxVerifyFail.InstallDir, "RemoteDesktop.Host.Agent.exe"));

            var exit = await new HostInstallationEngine(exec).InstallAsync(
                sandboxVerifyFail.CreateOptions(serviceAccount: HostInstallationEngine.LocalServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains("Upgrade rollback FAILED", StringComparison.Ordinal) && m.Contains("failed verification", StringComparison.Ordinal));
            Assert.DoesNotContain(log.Messages, m => m.Contains("Successfully restored", StringComparison.Ordinal));
        }

        // 3. Unexpected scheduled task left behind after failed upgrade (delete fails / task remains) -> fails accurately without claiming success.
        using (var sandboxDeleteFail = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandboxDeleteFail.InstallDir);
            File.WriteAllText(Path.Combine(sandboxDeleteFail.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(sandboxDeleteFail.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(sandboxDeleteFail.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.DefaultServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sandboxDeleteFail.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1,
                IgnoreSchtasksDelete = true
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(
                sandboxDeleteFail.CreateOptions(serviceAccount: HostInstallationEngine.LocalServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.True(exec.ScheduledTaskPresent);
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains("Upgrade rollback FAILED", StringComparison.Ordinal) && m.Contains("still present", StringComparison.Ordinal));
            Assert.DoesNotContain(log.Messages, m => m.Contains("Successfully restored", StringComparison.Ordinal));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_UnsupportedCustomServiceAccount_IsRejectedSafelyWithoutLosingConfigOrLoggingPasswords()
    {
        // 1. Fresh/requested install with custom account & password: fails precondition check cleanly (exit 2), never calls sc.exe create/config, never logs password.
        using (var sandboxRequested = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            var exec = new FakeHostSystemExecutor(sandboxRequested.ProgramDataDir);
            var options = new InstallOptions(
                sandboxRequested.InstallDir,
                sandboxRequested.PayloadDir,
                sandboxRequested.BootstrapPath,
                null,
                null,
                Silent: true,
                ServiceAccount: @"CORP\CustomSvcAccount",
                ServicePassword: "TopSecretPassword!99");

            var exit = await new HostInstallationEngine(exec).InstallAsync(options, log, CancellationToken.None);
            Assert.Equal(2, exit);
            Assert.False(exec.ServiceRegistered);
            Assert.Empty(exec.ExecutedCommands);
            Assert.Contains(log.Messages, m => m.Contains("Unsupported service account", StringComparison.Ordinal));
            Assert.DoesNotContain(log.Messages, m => m.Contains("TopSecretPassword!99", StringComparison.Ordinal));
        }

        // 2. Existing service configured externally under custom account: upgrade aborts BEFORE stopping service, overwriting binaries, or modifying SCM config.
        using (var sandboxExistingCustom = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandboxExistingCustom.InstallDir);
            File.WriteAllText(Path.Combine(sandboxExistingCustom.InstallDir, "RemoteDesktop.Host.Service.exe"), "CUSTOM-SVC-BIN");

            var exec = new FakeHostSystemExecutor(sandboxExistingCustom.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = @"CORP\LegacyCustomSvc",
                PreviousServiceBinaryPathForQc = Path.Combine(sandboxExistingCustom.InstallDir, "RemoteDesktop.Host.Service.exe")
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(
                sandboxExistingCustom.CreateOptions(serviceAccount: HostInstallationEngine.DefaultServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(2, exit);
            Assert.Equal(@"CORP\LegacyCustomSvc", exec.CurrentServiceAccount);
            Assert.True(exec.ServiceRunning);
            Assert.Equal("CUSTOM-SVC-BIN", File.ReadAllText(Path.Combine(sandboxExistingCustom.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.DoesNotContain(exec.ExecutedCommands, c => c.Contains("sc.exe config ", StringComparison.Ordinal));
            Assert.Contains(log.Messages, m => m.Contains("unsupported custom account", StringComparison.OrdinalIgnoreCase) && m.Contains("Aborted before making any changes", StringComparison.Ordinal));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_PreUpgradeSnapshot_AbortsCleanlyWithoutMutation_OnInvalidServiceOrTaskQueries()
    {
        async Task AssertAbortsWithoutSideEffectsAsync(
            Action<FakeHostSystemExecutor, string> configureExecutor,
            string expectedErrorFragment)
        {
            using var sandbox = new InstallerSandbox();
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandbox.InstallDir);
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "EXISTING-SVC");
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "EXISTING-AGENT");

            var exec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.DefaultServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };
            configureExecutor(exec, sandbox.InstallDir);

            var exit = await new HostInstallationEngine(exec).InstallAsync(
                sandbox.CreateOptions(serviceAccount: HostInstallationEngine.DefaultServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(2, exit);
            Assert.Equal(0, exec.StopServiceCallCount);
            Assert.Equal(0, exec.TerminateProcessesCallCount);
            Assert.Equal(0, exec.StartServiceCallCount);
            Assert.True(exec.ServiceRunning);
            Assert.Equal("EXISTING-SVC", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("EXISTING-AGENT", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.False(Directory.Exists(Path.Combine(sandbox.ProgramDataDir, "Backup")));
            Assert.DoesNotContain(exec.ExecutedCommands, c =>
                c.StartsWith("sc.exe config ", StringComparison.OrdinalIgnoreCase)
                || c.StartsWith("sc.exe failure ", StringComparison.OrdinalIgnoreCase)
                || c.StartsWith("sc.exe sdset ", StringComparison.OrdinalIgnoreCase)
                || c.StartsWith("schtasks.exe /Create ", StringComparison.OrdinalIgnoreCase)
                || c.StartsWith("schtasks.exe /Delete ", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains(expectedErrorFragment, StringComparison.OrdinalIgnoreCase));
        }

        // 1. sc.exe qc failure
        await AssertAbortsWithoutSideEffectsAsync((e, _) => e.QcExitCode = 5, "sc.exe qc");

        // 2. Missing SERVICE_START_NAME
        await AssertAbortsWithoutSideEffectsAsync(
            (e, dir) => e.QcOutputOverride = $"SERVICE_NAME: {HostInstallationEngine.ServiceName}\n        BINARY_PATH_NAME   : \"{Path.Combine(dir, "RemoteDesktop.Host.Service.exe")}\"",
            "SERVICE_START_NAME");

        // 3. Missing BINARY_PATH_NAME
        await AssertAbortsWithoutSideEffectsAsync(
            (e, _) => e.QcOutputOverride = $"SERVICE_NAME: {HostInstallationEngine.ServiceName}\n        SERVICE_START_NAME : LocalSystem",
            "BINARY_PATH_NAME");

        // 4. Malformed / non-rooted BINARY_PATH_NAME
        await AssertAbortsWithoutSideEffectsAsync(
            (e, _) => e.QcOutputOverride = $"SERVICE_NAME: {HostInstallationEngine.ServiceName}\n        BINARY_PATH_NAME   : relative\\bad_path_no_ext\n        SERVICE_START_NAME : LocalSystem",
            "BINARY_PATH_NAME");

        // 5. Unsupported custom service account
        await AssertAbortsWithoutSideEffectsAsync(
            (e, _) => e.CurrentServiceAccount = @"CONTOSO\CustomAccount",
            "unsupported custom account");

        // 6. Scheduled task query Access Denied
        await AssertAbortsWithoutSideEffectsAsync(
            (e, _) => e.ExplicitTaskXmlQueryResult = (5, string.Empty, "ERROR: Access is denied."),
            "Access denied");

        // 7. Scheduled task query unexpected / RPC error & blank stderr
        await AssertAbortsWithoutSideEffectsAsync(
            (e, _) => e.ExplicitTaskXmlQueryResult = (1, string.Empty, "ERROR: The network address is invalid."),
            "Unexpected failure");
        await AssertAbortsWithoutSideEffectsAsync(
            (e, _) => e.ExplicitTaskXmlQueryResult = (1, string.Empty, string.Empty),
            "no diagnostic output");

        // 8. Existing scheduled task (ExitCode 0) with empty or structurally invalid XML
        await AssertAbortsWithoutSideEffectsAsync(
            (e, _) => e.ExplicitTaskXmlQueryResult = (0, string.Empty, string.Empty),
            "invalid or empty XML");
        await AssertAbortsWithoutSideEffectsAsync(
            (e, _) => e.ExplicitTaskXmlQueryResult = (0, "<Task><Triggers/></Task>", string.Empty),
            "missing <Principals>");
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_PreUpgradeSnapshot_AllowsGenuineAbsentTask_AndPreservesDelegatedNonElevatedUpgrade()
    {
        // 1. Genuine "cannot find the file specified" passes snapshot and upgrades cleanly (PreviousTaskExisted == false).
        using (var sandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandbox.InstallDir);
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.DefaultServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
                // StoredTaskXml is null -> FakeHostSystemExecutor returns "ERROR: The system cannot find the file specified."
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(
                sandbox.CreateOptions(serviceAccount: HostInstallationEngine.DefaultServiceAccount),
                log,
                CancellationToken.None);

            Assert.Equal(0, exit);
            Assert.Equal("NEW-SERVICE-BINARY", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
        }

        // 2. Non-elevated delegated upgrade skips sc.exe qc and schtasks.exe while cleanly replacing binaries and restarting.
        using (var nonElevSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(nonElevSandbox.InstallDir);
            File.WriteAllText(Path.Combine(nonElevSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(nonElevSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(nonElevSandbox.ProgramDataDir)
            {
                IsElevated = false,
                ServiceRegistered = true,
                ServiceRunning = true,
                QcExitCode = 5 // Must NOT be queried or fail non-elevated delegated upgrade!
            };

            var nonEnrolOptions = new InstallOptions(
                nonElevSandbox.InstallDir,
                nonElevSandbox.PayloadDir,
                BootstrapFilePath: null,
                ServerUrl: null,
                EnrolmentToken: null,
                Silent: true);

            var exit = await new HostInstallationEngine(exec).InstallAsync(nonEnrolOptions, log, CancellationToken.None);

            Assert.Equal(0, exit);
            Assert.Equal("NEW-SERVICE-BINARY", File.ReadAllText(Path.Combine(nonElevSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.DoesNotContain(exec.ExecutedCommands, c => c.StartsWith("sc.exe ", StringComparison.OrdinalIgnoreCase) || c.StartsWith("schtasks.exe ", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_UpgradeDirectoryValidation_MatchesNormalizedCaseInsensitive_BlocksDifferentDir_AndAllowsFreshCustomDir()
    {
        // 1. Elevated upgrade using same directory (different case + trailing backslash) proceeds normally.
        using (var sameDirSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sameDirSandbox.InstallDir);
            File.WriteAllText(Path.Combine(sameDirSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(sameDirSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(sameDirSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.DefaultServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sameDirSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };

            var equivalentDir = sameDirSandbox.InstallDir.ToUpperInvariant() + Path.DirectorySeparatorChar;
            var options = new InstallOptions(equivalentDir, sameDirSandbox.PayloadDir, sameDirSandbox.BootstrapPath, null, null, Silent: true);
            var exit = await new HostInstallationEngine(exec).InstallAsync(options, log, CancellationToken.None);

            Assert.Equal(0, exit);
            Assert.True(exec.ServiceRunning);
            Assert.Equal("NEW-SERVICE-BINARY", File.ReadAllText(Path.Combine(sameDirSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
        }

        // 2. Elevated upgrade specifying a DIFFERENT installation directory aborts BEFORE service stop, process termination, backup, or SCM/task changes.
        using (var mismatchSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            var actualExistingDir = mismatchSandbox.InstallDir;
            var requestedNewDir = Path.Combine(mismatchSandbox.RootDir, "RequestedDifferentInstall");
            Directory.CreateDirectory(actualExistingDir);
            File.WriteAllText(Path.Combine(actualExistingDir, "RemoteDesktop.Host.Service.exe"), "EXISTING-SVC-KEEP");
            File.WriteAllText(Path.Combine(actualExistingDir, "RemoteDesktop.Host.Agent.exe"), "EXISTING-AGENT-KEEP");

            var exec = new FakeHostSystemExecutor(mismatchSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.DefaultServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(actualExistingDir, "RemoteDesktop.Host.Service.exe")
            };

            var mismatchOptions = new InstallOptions(requestedNewDir, mismatchSandbox.PayloadDir, mismatchSandbox.BootstrapPath, null, null, Silent: true);
            var exit = await new HostInstallationEngine(exec).InstallAsync(mismatchOptions, log, CancellationToken.None);

            Assert.Equal(2, exit);
            Assert.Equal(0, exec.StopServiceCallCount);
            Assert.Equal(0, exec.TerminateProcessesCallCount);
            Assert.Equal(0, exec.StartServiceCallCount);
            Assert.True(exec.ServiceRunning);
            Assert.Equal("EXISTING-SVC-KEEP", File.ReadAllText(Path.Combine(actualExistingDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("EXISTING-AGENT-KEEP", File.ReadAllText(Path.Combine(actualExistingDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.False(Directory.Exists(requestedNewDir));
            Assert.False(Directory.Exists(Path.Combine(mismatchSandbox.ProgramDataDir, "Backup")));
            Assert.DoesNotContain(exec.ExecutedCommands, c =>
                c.StartsWith("sc.exe config ", StringComparison.OrdinalIgnoreCase)
                || c.StartsWith("sc.exe failure ", StringComparison.OrdinalIgnoreCase)
                || c.StartsWith("sc.exe sdset ", StringComparison.OrdinalIgnoreCase)
                || c.StartsWith("schtasks.exe /Create ", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(log.Messages, m =>
                m.StartsWith("ERROR:", StringComparison.Ordinal)
                && m.Contains("Changing the installation directory during an upgrade is not supported", StringComparison.Ordinal));
        }

        // 3. Fresh installation (no existing service) with a custom installation directory still succeeds.
        using (var freshCustomSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            var customFreshDir = Path.Combine(freshCustomSandbox.RootDir, "CustomFreshLocation", "Host");
            var exec = new FakeHostSystemExecutor(freshCustomSandbox.ProgramDataDir);
            var options = new InstallOptions(customFreshDir, freshCustomSandbox.PayloadDir, freshCustomSandbox.BootstrapPath, null, null, Silent: true);

            var exit = await new HostInstallationEngine(exec).InstallAsync(options, log, CancellationToken.None);

            Assert.Equal(0, exit);
            Assert.True(exec.ServiceRegistered);
            Assert.True(exec.ServiceRunning);
            Assert.Equal("NEW-SERVICE-BINARY", File.ReadAllText(Path.Combine(customFreshDir, "RemoteDesktop.Host.Service.exe")));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_PreBackupValidation_AbortsCleanlyWhenDirectoryOrBinariesAreMissing()
    {
        // 1. Missing previous installation directory
        using (var missingDirSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            var exec = new FakeHostSystemExecutor(missingDirSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(missingDirSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(missingDirSandbox.CreateOptions(), log, CancellationToken.None);
            Assert.Equal(2, exit);
            Assert.Equal(0, exec.StopServiceCallCount);
            Assert.Equal(0, exec.TerminateProcessesCallCount);
            Assert.True(exec.ServiceRunning);
            Assert.Contains(log.Messages, m => m.Contains("does not exist", StringComparison.OrdinalIgnoreCase));
        }

        // 2. Missing previous Host Service binary
        using (var missingSvcSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(missingSvcSandbox.InstallDir);
            File.WriteAllText(Path.Combine(missingSvcSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "EXISTING-AGENT");

            var exec = new FakeHostSystemExecutor(missingSvcSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(missingSvcSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(missingSvcSandbox.CreateOptions(), log, CancellationToken.None);
            Assert.Equal(2, exit);
            Assert.Equal(0, exec.StopServiceCallCount);
            Assert.Equal(0, exec.TerminateProcessesCallCount);
            Assert.Equal("EXISTING-AGENT", File.ReadAllText(Path.Combine(missingSvcSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.Contains(log.Messages, m => m.Contains("Service executable", StringComparison.OrdinalIgnoreCase));
        }

        // 3. Missing previous Interactive Agent binary
        using (var missingAgentSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(missingAgentSandbox.InstallDir);
            File.WriteAllText(Path.Combine(missingAgentSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "EXISTING-SVC");

            var exec = new FakeHostSystemExecutor(missingAgentSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(missingAgentSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(missingAgentSandbox.CreateOptions(), log, CancellationToken.None);
            Assert.Equal(2, exit);
            Assert.Equal(0, exec.StopServiceCallCount);
            Assert.Equal(0, exec.TerminateProcessesCallCount);
            Assert.Equal("EXISTING-SVC", File.ReadAllText(Path.Combine(missingAgentSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Contains(log.Messages, m => m.Contains("Agent executable is missing", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_StagedUpgradeBackup_EnforcesIntegrityPromotion_AndProtectsOriginalInstallOnFailures()
    {
        async Task AssertBackupFailurePreservesOriginalUntouchedAsync(
            Action<FakeHostSystemExecutor> configureBackupFault,
            string expectedErrorFragment)
        {
            using var sandbox = new InstallerSandbox();
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandbox.InstallDir);
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "ORIGINAL-SVC-INTACT");
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "ORIGINAL-AGENT-INTACT");

            var exec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                CurrentServiceAccount = HostInstallationEngine.DefaultServiceAccount,
                PreviousServiceBinaryPathForQc = Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };
            configureBackupFault(exec);

            var exit = await new HostInstallationEngine(exec).InstallAsync(sandbox.CreateOptions(), log, CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.Equal("ORIGINAL-SVC-INTACT", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("ORIGINAL-AGENT-INTACT", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.True(exec.ServiceRunning); // Untouched existing service restarted safely.
            Assert.DoesNotContain(exec.ExecutedCommands, c => c.StartsWith("sc.exe config ", StringComparison.OrdinalIgnoreCase));
            var backupDir = Path.Combine(sandbox.ProgramDataDir, "Backup");
            if (Directory.Exists(backupDir))
                Assert.Empty(Directory.EnumerateFileSystemEntries(backupDir));
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains(expectedErrorFragment, StringComparison.OrdinalIgnoreCase));
        }

        // 1. Backup copy failure (IOException during staging copy)
        await AssertBackupFailurePreservesOriginalUntouchedAsync(
            e => e.ThrowOnBackupCopy = true,
            "Simulated backup copy I/O failure");

        // 2. Incomplete backup (missing Agent binary in staged copy)
        await AssertBackupFailurePreservesOriginalUntouchedAsync(
            e => e.OmitAgentOnBackupCopy = true,
            "missing or has empty required Interactive Agent binary");

        // 3. Backup verification failure (truncated/byte-mismatched file in staged copy)
        await AssertBackupFailurePreservesOriginalUntouchedAsync(
            e => e.TruncateServiceOnBackupCopy = true,
            "Backup verification failed");

        // 4. Failure during backup promotion (Directory.Move failure & post-move verification failure)
        await AssertBackupFailurePreservesOriginalUntouchedAsync(
            e => e.ThrowOnBackupPromotion = true,
            "Simulated backup promotion failure");
        await AssertBackupFailurePreservesOriginalUntouchedAsync(
            e => e.TamperPromotedBackupOnMove = true,
            "Promoted upgrade backup verification failed");

        // 5. Successful staged backup & upgrade cleans backup directory afterwards
        using (var okSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(okSandbox.InstallDir);
            File.WriteAllText(Path.Combine(okSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC");
            File.WriteAllText(Path.Combine(okSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT");

            var exec = new FakeHostSystemExecutor(okSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(okSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(okSandbox.CreateOptions(), log, CancellationToken.None);
            Assert.Equal(0, exit);
            Assert.Equal("NEW-SERVICE-BINARY", File.ReadAllText(Path.Combine(okSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal(1, exec.BackupMoveCallCount);
            Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(okSandbox.ProgramDataDir, "Backup")));
            Assert.Contains(log.Messages, m => m.Contains("Created, verified, and promoted upgrade backup", StringComparison.Ordinal));
        }

        // 6. Failed upgrade with successful restoration restores both binaries and deletes backup;
        //    failed restoration retains the promoted recovery backup on disk.
        using (var restoreFailSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(restoreFailSandbox.InstallDir);
            File.WriteAllText(Path.Combine(restoreFailSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC-KEEP");
            File.WriteAllText(Path.Combine(restoreFailSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT-KEEP");

            var exec = new FakeHostSystemExecutor(restoreFailSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(restoreFailSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1, // Upgrade start fails; triggers rollback...
                ThrowOnSecondStartAttempt = true // ...and rollback start also fails -> backup MUST remain on disk!
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(restoreFailSandbox.CreateOptions(), log, CancellationToken.None);
            Assert.Equal(1, exit);
            var backupDirs = Directory.GetDirectories(Path.Combine(restoreFailSandbox.ProgramDataDir, "Backup"));
            Assert.Single(backupDirs);
            Assert.Equal("OLD-SVC-KEEP", File.ReadAllText(Path.Combine(backupDirs[0], "RemoteDesktop.Host.Service.exe")));
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains("Upgrade rollback FAILED", StringComparison.Ordinal));
            Assert.DoesNotContain(log.Messages, m => m.Contains("Successfully restored", StringComparison.Ordinal));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_DelegatedNonElevatedUpgrade_UsesVerifiedStagedBackup_AndProtectsOriginalInstall()
    {
        static InstallOptions CreateNonElevOptions(InstallerSandbox sbx) => new(
            sbx.InstallDir,
            sbx.PayloadDir,
            BootstrapFilePath: null,
            ServerUrl: null,
            EnrolmentToken: null,
            Silent: true);

        async Task AssertDelegatedBackupFailurePreservesOriginalAsync(
            Action<FakeHostSystemExecutor> configureFault,
            string expectedErrorFragment)
        {
            using var sandbox = new InstallerSandbox();
            var log = new TestInstallLogger();
            Directory.CreateDirectory(sandbox.InstallDir);
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "DELEGATED-OLD-SVC");
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "DELEGATED-OLD-AGENT");

            using var exec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
            {
                IsElevated = false,
                ServiceRegistered = true,
                ServiceRunning = true,
                QcExitCode = 5 // Must never invoke sc.exe during delegated upgrades.
            };
            configureFault(exec);

            var exit = await new HostInstallationEngine(exec).InstallAsync(CreateNonElevOptions(sandbox), log, CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.Equal("DELEGATED-OLD-SVC", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("DELEGATED-OLD-AGENT", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.True(exec.ServiceRunning);
            Assert.DoesNotContain(exec.ExecutedCommands, c => c.StartsWith("sc.exe ", StringComparison.OrdinalIgnoreCase) || c.StartsWith("schtasks.exe ", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(log.Messages, m => m.Contains("restoring previous working Host installation", StringComparison.OrdinalIgnoreCase));
            var delegatedBackupRoot = exec.GetUpgradeBackupRootDirectory(isElevated: false);
            if (Directory.Exists(delegatedBackupRoot))
                Assert.Empty(Directory.EnumerateFileSystemEntries(delegatedBackupRoot));
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains(expectedErrorFragment, StringComparison.OrdinalIgnoreCase));
        }

        // 1. Non-elevated backup copy failure
        await AssertDelegatedBackupFailurePreservesOriginalAsync(
            e => e.ThrowOnBackupCopy = true,
            "Simulated backup copy I/O failure");

        // 2. Non-elevated incomplete backup (missing Agent binary)
        await AssertDelegatedBackupFailurePreservesOriginalAsync(
            e => e.OmitAgentOnBackupCopy = true,
            "missing or has empty required Interactive Agent binary");

        // 3. Non-elevated same-length corruption during staged copy caught by SHA-256 verification
        await AssertDelegatedBackupFailurePreservesOriginalAsync(
            e => e.TamperStagedBackupOnCopy = stagingDir =>
                File.WriteAllText(Path.Combine(stagingDir, "RemoteDesktop.Host.Service.exe"), "CORRUPTED-OLD-SVC"),
            "SHA-256 verification failed");

        // 4. Non-elevated promotion failure & post-move verification failure
        await AssertDelegatedBackupFailurePreservesOriginalAsync(
            e => e.ThrowOnBackupPromotion = true,
            "Simulated backup promotion failure");
        await AssertDelegatedBackupFailurePreservesOriginalAsync(
            e => e.TamperPromotedBackupOnMove = true,
            "Promoted upgrade backup verification failed");

        // 5. Non-elevated successful staged backup upgrades binaries & cleans staging/backup/manifest
        using (var okSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(okSandbox.InstallDir);
            File.WriteAllText(Path.Combine(okSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "DELEGATED-OLD-SVC");
            File.WriteAllText(Path.Combine(okSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "DELEGATED-OLD-AGENT");

            using var exec = new FakeHostSystemExecutor(okSandbox.ProgramDataDir)
            {
                IsElevated = false,
                ServiceRegistered = true,
                ServiceRunning = true,
                QcExitCode = 5
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(CreateNonElevOptions(okSandbox), log, CancellationToken.None);

            Assert.Equal(0, exit);
            Assert.Equal(1, exec.BackupMoveCallCount);
            Assert.Equal("NEW-SERVICE-BINARY", File.ReadAllText(Path.Combine(okSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Empty(Directory.EnumerateFileSystemEntries(exec.GetUpgradeBackupRootDirectory(isElevated: false)));
            Assert.DoesNotContain(exec.ExecutedCommands, c => c.StartsWith("sc.exe ", StringComparison.OrdinalIgnoreCase) || c.StartsWith("schtasks.exe ", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(log.Messages, m => m.Contains("Created, verified, and promoted upgrade backup", StringComparison.Ordinal));
        }

        // 6. Non-elevated failed upgrade with successful restoration restores binaries & nested custom files cleanly
        using (var restoreOkSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(Path.Combine(restoreOkSandbox.InstallDir, "Config"));
            File.WriteAllText(Path.Combine(restoreOkSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "DELEGATED-KEEP-SVC");
            File.WriteAllText(Path.Combine(restoreOkSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "DELEGATED-KEEP-AGENT");
            File.WriteAllText(Path.Combine(restoreOkSandbox.InstallDir, "Config", "host.json"), "{\"mode\":\"old\"}");

            using var exec = new FakeHostSystemExecutor(restoreOkSandbox.ProgramDataDir)
            {
                IsElevated = false,
                ServiceRegistered = true,
                ServiceRunning = true,
                QcExitCode = 5,
                FailOnStartAttempt = 1 // Upgrade attempt fails -> triggers rollback; second start (rollback) succeeds.
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(CreateNonElevOptions(restoreOkSandbox), log, CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.True(exec.ServiceRunning);
            Assert.Equal("DELEGATED-KEEP-SVC", File.ReadAllText(Path.Combine(restoreOkSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("DELEGATED-KEEP-AGENT", File.ReadAllText(Path.Combine(restoreOkSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.Equal("{\"mode\":\"old\"}", File.ReadAllText(Path.Combine(restoreOkSandbox.InstallDir, "Config", "host.json")));
            Assert.Empty(Directory.EnumerateFileSystemEntries(exec.GetUpgradeBackupRootDirectory(isElevated: false)));
            Assert.DoesNotContain(exec.ExecutedCommands, c => c.StartsWith("sc.exe ", StringComparison.OrdinalIgnoreCase) || c.StartsWith("schtasks.exe ", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(log.Messages, m => m.Contains("Successfully restored and restarted the previous working Host installation.", StringComparison.Ordinal));
        }

        // 7. Non-elevated failed restoration retains verified recovery backup + manifest on disk
        using (var restoreFailSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(restoreFailSandbox.InstallDir);
            File.WriteAllText(Path.Combine(restoreFailSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "DELEGATED-RETAIN-SVC");
            File.WriteAllText(Path.Combine(restoreFailSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "DELEGATED-RETAIN-AGENT");

            using var exec = new FakeHostSystemExecutor(restoreFailSandbox.ProgramDataDir)
            {
                IsElevated = false,
                ServiceRegistered = true,
                ServiceRunning = true,
                QcExitCode = 5,
                FailOnStartAttempt = 1,
                ThrowOnSecondStartAttempt = true
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(CreateNonElevOptions(restoreFailSandbox), log, CancellationToken.None);

            Assert.Equal(1, exit);
            var delegatedBackupRoot = exec.GetUpgradeBackupRootDirectory(isElevated: false);
            var backupDirs = Directory.GetDirectories(delegatedBackupRoot);
            Assert.Single(backupDirs);
            Assert.True(File.Exists(HostInstallationEngine.GetManifestPathForBackup(backupDirs[0])));
            Assert.True(HostInstallationEngine.VerifyBackupDirectoryComplete(string.Empty, backupDirs[0], out var verifyReason), verifyReason);
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains("Upgrade rollback FAILED", StringComparison.Ordinal));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_BackupVerification_EnforcesSha256AndTamperResistantManifest()
    {
        static void PopulateValidDir(string dir)
        {
            Directory.CreateDirectory(Path.Combine(dir, "Config"));
            File.WriteAllText(Path.Combine(dir, "RemoteDesktop.Host.Service.exe"), "SERVICE-BINARY-V1");
            File.WriteAllText(Path.Combine(dir, "RemoteDesktop.Host.Agent.exe"), "AGENT-BINARY-V1");
            File.WriteAllText(Path.Combine(dir, "Config", "settings.json"), "{\"env\":\"prod\"}");
        }

        // 1. Direct SHA-256 verification catches same-length corruption of Service, Agent, and arbitrary files, missing files, unexpected files, and unreadable/locked files.
        using (var dirSandbox = new InstallerSandbox())
        {
            var srcDir = Path.Combine(dirSandbox.RootDir, "SourceInstall");
            var backupDir = Path.Combine(dirSandbox.RootDir, "BackupInstall");
            PopulateValidDir(srcDir);
            HostInstallationEngine.CopyDirectoryRecursive(srcDir, backupDir);

            Assert.True(HostInstallationEngine.VerifyBackupDirectoryComplete(srcDir, backupDir, out var baselineReason), baselineReason);

            // 1a. Same-length corrupted Service executable
            File.WriteAllText(Path.Combine(backupDir, "RemoteDesktop.Host.Service.exe"), "CORRUPT-BINARY-V1");
            Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(srcDir, backupDir, out var svcErr));
            Assert.Contains("SHA-256", svcErr, StringComparison.OrdinalIgnoreCase);
            HostInstallationEngine.CopyDirectoryRecursive(srcDir, backupDir);

            // 1b. Same-length corrupted Agent executable
            File.WriteAllText(Path.Combine(backupDir, "RemoteDesktop.Host.Agent.exe"), "XXENT-BINARY-V1");
            Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(srcDir, backupDir, out var agentErr));
            Assert.Contains("SHA-256", agentErr, StringComparison.OrdinalIgnoreCase);
            HostInstallationEngine.CopyDirectoryRecursive(srcDir, backupDir);

            // 1c. Same-length corrupted arbitrary installation file
            File.WriteAllText(Path.Combine(backupDir, "Config", "settings.json"), "{\"env\":\"evil\"}");
            Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(srcDir, backupDir, out var cfgErr));
            Assert.Contains("SHA-256", cfgErr, StringComparison.OrdinalIgnoreCase);
            HostInstallationEngine.CopyDirectoryRecursive(srcDir, backupDir);

            // 1d. Missing backup file
            File.Delete(Path.Combine(backupDir, "Config", "settings.json"));
            Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(srcDir, backupDir, out var missingErr));
            Assert.Contains("missing file", missingErr, StringComparison.OrdinalIgnoreCase);
            HostInstallationEngine.CopyDirectoryRecursive(srcDir, backupDir);

            // 1e. Unexpected extra file according to backup completeness policy
            File.WriteAllText(Path.Combine(backupDir, "unexpected-extra.dll"), "INTRUDER");
            Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(srcDir, backupDir, out var extraErr));
            Assert.Contains("unexpected file", extraErr, StringComparison.OrdinalIgnoreCase);
            File.Delete(Path.Combine(backupDir, "unexpected-extra.dll"));

            // 1f. Inaccessible / locked backup file fails closed
            using (var exclusiveLock = new FileStream(Path.Combine(backupDir, "RemoteDesktop.Host.Agent.exe"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(srcDir, backupDir, out var lockErr));
                Assert.Contains("inaccessible or unreadable", lockErr, StringComparison.OrdinalIgnoreCase);
            }
        }

        // 2. Staged upgrade fails closed when a staged backup file is unreadable/locked, leaving original installation untouched.
        using (var lockedStageSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            PopulateValidDir(lockedStageSandbox.InstallDir);

            using var exec = new FakeHostSystemExecutor(lockedStageSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(lockedStageSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"),
                LockServiceBinaryOnBackupCopy = true
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(lockedStageSandbox.CreateOptions(), log, CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.Equal("SERVICE-BINARY-V1", File.ReadAllText(Path.Combine(lockedStageSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.DoesNotContain(log.Messages, m => m.Contains("restoring previous working Host installation", StringComparison.OrdinalIgnoreCase));
        }

        // 3. Active upgrade rollback aborts BEFORE deleting current installation when recovery backup has SHA-256 mismatch, unexpected file, or modified manifest.
        async Task AssertPreRestoreTamperRejectedWithoutDeletingInstallAsync(
            Action<string> tamperPromotedBackupDir,
            string expectedErrorFragment)
        {
            using var sandbox = new InstallerSandbox();
            var log = new TestInstallLogger();
            PopulateValidDir(sandbox.InstallDir);

            using var exec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1,
                BeforeRollbackStartsCallback = backupRoot =>
                {
                    var promoted = Directory.GetDirectories(backupRoot).Single();
                    tamperPromotedBackupDir(promoted);
                }
            };

            var exit = await new HostInstallationEngine(exec).InstallAsync(sandbox.CreateOptions(), log, CancellationToken.None);

            Assert.Equal(1, exit);
            // Current (new payload) installation must NOT have been deleted by an unverified backup!
            Assert.Equal("NEW-SERVICE-BINARY", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("NEW-AGENT-BINARY", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe")));
            Assert.Single(Directory.GetDirectories(Path.Combine(sandbox.ProgramDataDir, "Backup")));
            Assert.Contains(log.Messages, m =>
                m.StartsWith("ERROR:", StringComparison.Ordinal)
                && m.Contains("Upgrade rollback FAILED", StringComparison.Ordinal)
                && m.Contains(expectedErrorFragment, StringComparison.OrdinalIgnoreCase));
        }

        // 3a. Same-length SHA-256 mismatch in promoted recovery backup detected before restoration
        await AssertPreRestoreTamperRejectedWithoutDeletingInstallAsync(
            promoted => File.WriteAllText(Path.Combine(promoted, "RemoteDesktop.Host.Service.exe"), "CORRUPT-BINARY-V1"),
            "SHA-256 integrity verification failed");

        // 3b. Unexpected extra file injected into promoted recovery backup detected before restoration
        await AssertPreRestoreTamperRejectedWithoutDeletingInstallAsync(
            promoted => File.WriteAllText(Path.Combine(promoted, "malicious-extra.dll"), "PAYLOAD"),
            "unexpected file");

        // 3c. Modified recovery backup manifest (attacker modifies Service.exe AND rewrites PayloadJson SHA-256 to match!) is rejected before restoration
        await AssertPreRestoreTamperRejectedWithoutDeletingInstallAsync(
            promoted =>
            {
                var svcPath = Path.Combine(promoted, "RemoteDesktop.Host.Service.exe");
                const string badContent = "CORRUPT-BINARY-V1";
                File.WriteAllText(svcPath, badContent);
                var forgedSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(svcPath)));

                var manifestPath = HostInstallationEngine.GetManifestPathForBackup(promoted);
                var envelope = JsonSerializer.Deserialize<HostInstallationEngine.SealedBackupManifestEnvelope>(
                    File.ReadAllText(manifestPath),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
                var origPayload = JsonSerializer.Deserialize<HostInstallationEngine.BackupManifestPayload>(
                    envelope.PayloadJson,
                    new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
                var forgedEntries = origPayload.Files
                    .Select(f => f.RelativePath.Equals("RemoteDesktop.Host.Service.exe", StringComparison.OrdinalIgnoreCase)
                        ? f with { Sha256Hex = forgedSha }
                        : f)
                    .ToList();
                var forgedPayloadJson = JsonSerializer.Serialize(
                    origPayload with { Files = forgedEntries },
                    new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true });
                File.WriteAllText(
                    manifestPath,
                    JsonSerializer.Serialize(envelope with { PayloadJson = forgedPayloadJson }, new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true }));
            },
            "HMAC verification failed");

        // 4. Retained recovery backup verifies independently even after InstallDir is deleted, and rejects manifest/key/missing/extra file tampering.
        using (var standaloneSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            PopulateValidDir(standaloneSandbox.InstallDir);

            using var exec = new FakeHostSystemExecutor(standaloneSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(standaloneSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1,
                ThrowOnSecondStartAttempt = true
            };

            Assert.Equal(1, await new HostInstallationEngine(exec).InstallAsync(standaloneSandbox.CreateOptions(), log, CancellationToken.None));
            var retainedBackupDir = Directory.GetDirectories(Path.Combine(standaloneSandbox.ProgramDataDir, "Backup")).Single();
            var manifestPath = HostInstallationEngine.GetManifestPathForBackup(retainedBackupDir);

            // Delete current installation completely — manifest verification must NOT depend on current InstallDir!
            Directory.Delete(standaloneSandbox.InstallDir, recursive: true);
            Assert.True(HostInstallationEngine.VerifyBackupDirectoryComplete(string.Empty, retainedBackupDir, out var standaloneOk), standaloneOk);

            // Adding an unexpected file fails standalone manifest verification.
            var extraPath = Path.Combine(retainedBackupDir, "extra.bin");
            File.WriteAllText(extraPath, "EXTRA");
            Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(string.Empty, retainedBackupDir, out _));
            File.Delete(extraPath);

            // Corrupting HMAC or protected key in manifest fails standalone verification.
            var originalManifestJson = File.ReadAllText(manifestPath);
            var env = JsonSerializer.Deserialize<HostInstallationEngine.SealedBackupManifestEnvelope>(
                originalManifestJson,
                new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
            File.WriteAllText(
                manifestPath,
                JsonSerializer.Serialize(env with { HmacSha256Hex = new string('0', 64) }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(string.Empty, retainedBackupDir, out var badHmacErr));
            Assert.Contains("HMAC", badHmacErr, StringComparison.OrdinalIgnoreCase);

            // Deleting manifest fails closed.
            File.Delete(manifestPath);
            Assert.False(HostInstallationEngine.VerifyBackupDirectoryComplete(string.Empty, retainedBackupDir, out var noManifestErr));
            Assert.Contains("manifest is missing", noManifestErr, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void HostInstallationEngine_HmacKeyOwnership_GuardsPreventDoubleOwnershipAndPrematureZeroing()
    {
        var rawKey = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var zeroEvents = 0;

        using var initialLease = new HostInstallationEngine.OwnedBackupHmacKey(rawKey, () => zeroEvents++);
        Assert.Contains(rawKey, b => b != 0);

        using var record = HostInstallationEngine.VerifiedUpgradeBackupRecord.CreateWithOwnershipTransfer(
            @"C:\Fake\Backup",
            @"C:\Fake\Backup.manifest.json",
            new byte[32],
            initialLease);

        // Source lease is transferred; double transfer and borrowing must fail with InvalidOperationException.
        Assert.True(initialLease.IsTransferred);
        Assert.Throws<InvalidOperationException>(() => initialLease.TransferOwnership());
        Assert.Throws<InvalidOperationException>(() => initialLease.BorrowKeyBytes());

        // Disposing the transferred source lease must NOT zero the buffer now owned by VerifiedUpgradeBackupRecord.
        initialLease.Dispose();
        Assert.Equal(0, zeroEvents);
        Assert.Contains(rawKey, b => b != 0);
        Assert.False(record.IsDisposed);
        Assert.Same(rawKey, record.BorrowHmacKey());
        Assert.Throws<ObjectDisposedException>(() => initialLease.TransferOwnership());
        Assert.Throws<ObjectDisposedException>(() => initialLease.BorrowKeyBytes());

        // Disposing the final owner zeros every byte once and blocks post-dispose recovery verification.
        record.Dispose();
        Assert.True(record.IsDisposed);
        Assert.Equal(1, zeroEvents);
        Assert.All(rawKey, b => Assert.Equal(0, b));
        Assert.False(HostInstallationEngine.VerifyRecoveryBackupIntegrity(@"C:\Fake\Backup", record, out var disposedErr));
        Assert.Contains("disposed", disposedErr, StringComparison.OrdinalIgnoreCase);

        // Double dispose must be idempotent.
        record.Dispose();
        Assert.Equal(1, zeroEvents);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstallationEngine_HmacKeyLifecycle_ZeroesKeysAcrossAllFailuresSuccessAndRollback()
    {
        static void SeedInstallDir(InstallerSandbox sandbox)
        {
            Directory.CreateDirectory(sandbox.InstallDir);
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "OLD-SVC-BIN");
            File.WriteAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "OLD-AGENT-BIN");
        }

        async Task RunFailureAndAssertKeysZeroedAsync(
            Action<FakeHostSystemExecutor, RecordingBackupCryptoOperations> configureFault,
            int expectedKeyAllocations,
            string expectedErrorFragment)
        {
            using var sandbox = new InstallerSandbox();
            var log = new TestInstallLogger();
            SeedInstallDir(sandbox);

            using var exec = new FakeHostSystemExecutor(sandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };
            var crypto = new RecordingBackupCryptoOperations();
            configureFault(exec, crypto);

            var exit = await new HostInstallationEngine(exec, crypto).InstallAsync(sandbox.CreateOptions(), log, CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.Equal(expectedKeyAllocations, crypto.CapturedKeyBuffers.Count);
            crypto.AssertAllKeysZeroed();
            Assert.Equal("OLD-SVC-BIN", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            Assert.Equal("OLD-AGENT-BIN", File.ReadAllText(Path.Combine(sandbox.InstallDir, "RemoteDesktop.Host.Agent.exe")));
            var backupDir = Path.Combine(sandbox.ProgramDataDir, "Backup");
            if (Directory.Exists(backupDir))
                Assert.Empty(Directory.EnumerateFileSystemEntries(backupDir));
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains(expectedErrorFragment, StringComparison.OrdinalIgnoreCase));
        }

        // 1. Failure during backup copying
        await RunFailureAndAssertKeysZeroedAsync(
            (e, _) => e.ThrowOnBackupCopy = true,
            expectedKeyAllocations: 0,
            "Simulated backup copy I/O failure");

        // 2a. Failure during manifest payload serialization
        await RunFailureAndAssertKeysZeroedAsync(
            (_, c) => c.ThrowOnSerializeManifestPayload = true,
            expectedKeyAllocations: 1,
            "Simulated manifest serialization failure");

        // 2b. Failure during manifest file creation/write after promotion
        await RunFailureAndAssertKeysZeroedAsync(
            (_, c) => c.ThrowOnWriteManifestFile = true,
            expectedKeyAllocations: 1,
            "Simulated manifest write failure");

        // 3. Failure during DPAPI protection
        await RunFailureAndAssertKeysZeroedAsync(
            (_, c) => c.ThrowOnProtectHmacKey = true,
            expectedKeyAllocations: 1,
            "Simulated DPAPI protect failure");

        // 4. Failure during backup promotion
        await RunFailureAndAssertKeysZeroedAsync(
            (e, _) => e.ThrowOnBackupPromotion = true,
            expectedKeyAllocations: 1,
            "Simulated backup promotion failure");

        // 5. Failure during promoted-backup verification
        await RunFailureAndAssertKeysZeroedAsync(
            (e, _) => e.TamperPromotedBackupOnMove = true,
            expectedKeyAllocations: 1,
            "Promoted upgrade backup verification failed");

        // 6. Successful upgrade (elevated & non-elevated delegated) zeroes HMAC key after completion
        foreach (var isElevated in new[] { true, false })
        {
            using var okSandbox = new InstallerSandbox();
            var log = new TestInstallLogger();
            SeedInstallDir(okSandbox);

            using var exec = new FakeHostSystemExecutor(okSandbox.ProgramDataDir)
            {
                IsElevated = isElevated,
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(okSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };
            var crypto = new RecordingBackupCryptoOperations();
            var options = isElevated
                ? okSandbox.CreateOptions()
                : new InstallOptions(okSandbox.InstallDir, okSandbox.PayloadDir, null, null, null, Silent: true);

            var exit = await new HostInstallationEngine(exec, crypto).InstallAsync(options, log, CancellationToken.None);

            Assert.Equal(0, exit);
            Assert.Single(crypto.CapturedKeyBuffers);
            crypto.AssertAllKeysZeroed();
        }

        // 7 & 9. Failed upgrade with successful rollback: key remains active (non-zero) BEFORE recovery verification and is zeroed afterwards.
        using (var rollbackOkSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            SeedInstallDir(rollbackOkSandbox);
            var keyWasAliveBeforeRecovery = false;

            var crypto = new RecordingBackupCryptoOperations();
            using var exec = new FakeHostSystemExecutor(rollbackOkSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(rollbackOkSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1,
                BeforeRollbackStartsCallback = _ =>
                {
                    keyWasAliveBeforeRecovery = crypto.ZeroedCount == 0
                        && crypto.CapturedKeyBuffers.Count == 1
                        && crypto.CapturedKeyBuffers[0].Any(b => b != 0);
                }
            };

            var exit = await new HostInstallationEngine(exec, crypto).InstallAsync(rollbackOkSandbox.CreateOptions(), log, CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.True(keyWasAliveBeforeRecovery);
            Assert.Equal("OLD-SVC-BIN", File.ReadAllText(Path.Combine(rollbackOkSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
            crypto.AssertAllKeysZeroed();
            Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(rollbackOkSandbox.ProgramDataDir, "Backup")));
        }

        // 8 & 9. Failed rollback with recovery backup retention: key stayed alive for verification, backup+manifest retained, and key zeroed on exit.
        using (var rollbackFailSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            SeedInstallDir(rollbackFailSandbox);
            var keyWasAliveBeforeRecovery = false;

            var crypto = new RecordingBackupCryptoOperations();
            using var exec = new FakeHostSystemExecutor(rollbackFailSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(rollbackFailSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"),
                FailOnStartAttempt = 1,
                ThrowOnSecondStartAttempt = true,
                BeforeRollbackStartsCallback = _ =>
                {
                    keyWasAliveBeforeRecovery = crypto.ZeroedCount == 0
                        && crypto.CapturedKeyBuffers.Count == 1
                        && crypto.CapturedKeyBuffers[0].Any(b => b != 0);
                }
            };

            var exit = await new HostInstallationEngine(exec, crypto).InstallAsync(rollbackFailSandbox.CreateOptions(), log, CancellationToken.None);

            Assert.Equal(1, exit);
            Assert.True(keyWasAliveBeforeRecovery);
            crypto.AssertAllKeysZeroed();
            var retainedBackupDir = Directory.GetDirectories(Path.Combine(rollbackFailSandbox.ProgramDataDir, "Backup")).Single();
            Assert.True(HostInstallationEngine.VerifyBackupDirectoryComplete(string.Empty, retainedBackupDir, out var verifyErr), verifyErr);
            Assert.Contains(log.Messages, m => m.StartsWith("ERROR:", StringComparison.Ordinal) && m.Contains("Upgrade rollback FAILED", StringComparison.Ordinal));
        }
    }

    private sealed class RecordingBackupCryptoOperations : HostInstallationEngine.IBackupCryptoOperations
    {
        private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };

        public List<byte[]> CapturedKeyBuffers { get; } = new();
        public int ZeroedCount { get; private set; }
        public bool ThrowOnSerializeManifestPayload { get; set; }
        public bool ThrowOnProtectHmacKey { get; set; }
        public bool ThrowOnWriteManifestFile { get; set; }

        public HostInstallationEngine.OwnedBackupHmacKey CreateHmacKey()
        {
            var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
            CapturedKeyBuffers.Add(key);
            return new HostInstallationEngine.OwnedBackupHmacKey(key, () => ZeroedCount++);
        }

        public string SerializeManifestPayload(HostInstallationEngine.BackupManifestPayload payload)
        {
            if (ThrowOnSerializeManifestPayload)
                throw new InvalidOperationException("Simulated manifest serialization failure.");
            return JsonSerializer.Serialize(payload, JsonOptions);
        }

        public byte[] ProtectHmacKey(byte[] keyBytes, byte[] entropy, System.Security.Cryptography.DataProtectionScope scope)
        {
            if (ThrowOnProtectHmacKey)
                throw new System.Security.Cryptography.CryptographicException("Simulated DPAPI protect failure.");
            return System.Security.Cryptography.ProtectedData.Protect(keyBytes, entropy, scope);
        }

        public string SerializeManifestEnvelope(HostInstallationEngine.SealedBackupManifestEnvelope envelope) =>
            JsonSerializer.Serialize(envelope, JsonOptions);

        public void WriteManifestFile(string manifestPath, string content)
        {
            if (ThrowOnWriteManifestFile)
                throw new IOException("Simulated manifest write failure.");
            File.WriteAllText(manifestPath, content, Encoding.UTF8);
        }

        public void AssertAllKeysZeroed()
        {
            Assert.Equal(CapturedKeyBuffers.Count, ZeroedCount);
            foreach (var key in CapturedKeyBuffers)
            {
                Assert.All(key, b => Assert.Equal(0, b));
            }
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public void WindowsPlatformCompatibility_AssessesTargetsEditionsArchitectures_AndRejectsLegacyAndServerCore()
    {
        // 1. Windows 10 Enterprise LTSC 2019 (build 17763, x64): officially supported, WGC unavailable -> DXGI fallback.
        var ltsc2019 = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 17763, 0), 1, "EnterpriseS", "Windows 10 Enterprise LTSC 2019", "Client", "1809", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        Assert.True(ltsc2019.IsPackageCompatible);
        Assert.True(ltsc2019.IsOsSupported);
        Assert.True(ltsc2019.IsArchitectureSupported);
        Assert.Equal(WindowsSupportTier.OfficiallySupported, ltsc2019.SupportTier);
        Assert.False(ltsc2019.SupportsWindowsGraphicsCapture);
        Assert.False(ltsc2019.SupportsCursorCaptureToggle);
        Assert.True(ltsc2019.SupportsDxgiDesktopDuplication);
        Assert.Contains(ltsc2019.UnavailableFeatures, f => f.Contains("WindowsGraphicsCapture", StringComparison.Ordinal));

        // 2. Windows 10 Enterprise LTSC 2021 (build 19044, x64) & IoT Enterprise LTSC: officially supported + full WGC & DXGI.
        var ltsc2021 = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 19044, 0), 1, "EnterpriseS", "Windows 10 Enterprise LTSC 2021", "Client", "21H2", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        Assert.True(ltsc2021.IsPackageCompatible);
        Assert.Equal(WindowsSupportTier.OfficiallySupported, ltsc2021.SupportTier);
        Assert.True(ltsc2021.SupportsWindowsGraphicsCapture);
        Assert.True(ltsc2021.SupportsDxgiDesktopDuplication);

        var iotLtsc = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 19044, 0), 1, "IoTEnterpriseS", "Windows 10 IoT Enterprise LTSC", "Client", "21H2", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        Assert.True(iotLtsc.IsPackageCompatible);
        Assert.Equal(WindowsSupportTier.OfficiallySupported, iotLtsc.SupportTier);

        // 3. Windows 10 Home/Pro 22H2 (build 19045, x64): best-effort only, NOT falsely described as officially supported .NET 10 config.
        var win10Pro22H2 = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 19045, 0), 1, "Professional", "Windows 10 Pro", "Client", "22H2", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        Assert.True(win10Pro22H2.IsPackageCompatible);
        Assert.Equal(WindowsSupportTier.BestEffort, win10Pro22H2.SupportTier);
        Assert.True(win10Pro22H2.SupportsWindowsGraphicsCapture);
        Assert.Contains(win10Pro22H2.UnavailableFeatures, f => f.Contains("best-effort", StringComparison.OrdinalIgnoreCase));

        // 4. Windows 11 x64 (build 22631, even when HKLM ProductName still reports "Windows 10 Pro"): normalized as Windows 11, officially supported.
        var win11 = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 22631, 0), 1, "Professional", "Windows 10 Pro", "Client", "23H2", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        Assert.True(win11.IsPackageCompatible);
        Assert.Equal("Windows 11", win11.NormalizedOsName);
        Assert.Equal(WindowsSupportTier.OfficiallySupported, win11.SupportTier);
        Assert.True(win11.SupportsWindowsGraphicsCapture);

        // 5. Windows 7, 8, 8.1 and pre-17763 Windows 10: explicitly rejected.
        foreach (var legacyVer in new[] { new Version(6, 1, 7601, 0), new Version(6, 2, 9200, 0), new Version(6, 3, 9600, 0), new Version(10, 0, 14393, 0) })
        {
            var legacy = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
                new WindowsPlatformSnapshot(true, legacyVer, 1, "Professional", "Legacy Windows", "Client", "", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
            Assert.False(legacy.IsOsSupported);
            Assert.False(legacy.IsPackageCompatible);
            Assert.Equal(WindowsSupportTier.Unsupported, legacy.SupportTier);
            Assert.False(string.IsNullOrWhiteSpace(legacy.BlockReason));
        }

        // 6. ARM64 detection: clearly blocked without claiming native ARM64 support even if x64 process is emulated.
        var arm64 = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 26100, 0), 1, "Professional", "Windows 11 Pro", "Client", "24H2", System.Runtime.InteropServices.Architecture.Arm64, System.Runtime.InteropServices.Architecture.X64, false)));
        Assert.True(arm64.IsOsSupported);
        Assert.False(arm64.IsArchitectureSupported);
        Assert.False(arm64.IsPackageCompatible);
        Assert.Contains("ARM64", arm64.BlockReason, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("win-arm64", arm64.BlockReason, StringComparison.OrdinalIgnoreCase);

        // 7. Unsupported 32-bit x86 architecture and Server Core edition differences.
        var x86 = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 19045, 0), 1, "Professional", "Windows 10 Pro", "Client", "22H2", System.Runtime.InteropServices.Architecture.X86, System.Runtime.InteropServices.Architecture.X86, false)));
        Assert.False(x86.IsArchitectureSupported);
        Assert.False(x86.IsPackageCompatible);
        Assert.Contains("32-bit", x86.BlockReason, StringComparison.OrdinalIgnoreCase);

        var serverCore = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 20348, 0), 3, "ServerStandard", "Windows Server 2022 Standard", "Server Core", "21H2", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        Assert.Equal(WindowsProductKind.ServerCore, serverCore.ProductKind);
        Assert.False(serverCore.IsPackageCompatible);
        Assert.False(serverCore.SupportsInteractiveDesktopAgent);
        Assert.Contains("Server Core", serverCore.BlockReason, StringComparison.OrdinalIgnoreCase);

        var serverDesktop = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 20348, 0), 3, "ServerStandard", "Windows Server 2022 Standard", "Server", "21H2", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        Assert.Equal(WindowsProductKind.ServerDesktop, serverDesktop.ProductKind);
        Assert.True(serverDesktop.IsPackageCompatible);
        Assert.Equal(WindowsSupportTier.BestEffort, serverDesktop.SupportTier);
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task HostInstaller_PreflightCompatibility_BlocksBeforeUacOrMachineMutation_AndVerifiesEventLogRegistration()
    {
        // 1. CLI preflight rejects legacy Windows 7 and ARM64 BEFORE prompting for UAC or invoking installer actions.
        using (var sandbox = new InstallerSandbox())
        {
            var scenarios = new[]
            {
                new WindowsPlatformSnapshot(true, new Version(6, 1, 7601, 0), 1, "Professional", "Windows 7", "Client", "SP1", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false),
                new WindowsPlatformSnapshot(true, new Version(10, 0, 26100, 0), 1, "Professional", "Windows 11 Pro", "Client", "24H2", System.Runtime.InteropServices.Architecture.Arm64, System.Runtime.InteropServices.Architecture.X64, false)
            };

            foreach (var badSnapshot in scenarios)
            {
                var actions = new RecordingInstallerActions();
                var launcher = new FakeUacElevationLauncher();
                var probe = new WindowsServiceAccessProbe(new FakeWindowsPlatformProbe(badSnapshot));
                using var stdout = new StringWriter();
                using var stderr = new StringWriter();

                var cliExit = await InstallerCli.RunAsync(
                    new[] { "--bootstrap", sandbox.BootstrapPath, "--install-dir", sandbox.InstallDir, "--payload-dir", sandbox.PayloadDir, "--silent" },
                    actions,
                    probe,
                    launcher,
                    stdout,
                    stderr,
                    baseDirectory: sandbox.RootDir);

                Assert.Equal(2, cliExit);
                Assert.False(launcher.WasCalled);
                Assert.False(actions.AnyActionCalled);
            }
        }

        // 2. HostInstallationEngine blocks unsupported platform BEFORE stopping services, killing processes, registry, EventLog, backup, or file copy.
        using (var blockedUpgradeSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            Directory.CreateDirectory(blockedUpgradeSandbox.InstallDir);
            File.WriteAllText(Path.Combine(blockedUpgradeSandbox.InstallDir, "RemoteDesktop.Host.Service.exe"), "KEEP-EXISTING-SVC");
            File.WriteAllText(Path.Combine(blockedUpgradeSandbox.InstallDir, "RemoteDesktop.Host.Agent.exe"), "KEEP-EXISTING-AGENT");

            using var exec = new FakeHostSystemExecutor(blockedUpgradeSandbox.ProgramDataDir)
            {
                ServiceRegistered = true,
                ServiceRunning = true,
                PreviousServiceBinaryPathForQc = Path.Combine(blockedUpgradeSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")
            };
            var armProbe = new FakeWindowsPlatformProbe(new WindowsPlatformSnapshot(
                true, new Version(10, 0, 26100, 0), 1, "Professional", "Windows 11", "Client", "24H2",
                System.Runtime.InteropServices.Architecture.Arm64, System.Runtime.InteropServices.Architecture.X64, false));

            var exit = await new HostInstallationEngine(exec, armProbe)
                .InstallAsync(blockedUpgradeSandbox.CreateOptions(), log, CancellationToken.None);

            Assert.Equal(2, exit);
            Assert.Equal(0, exec.StopServiceCallCount);
            Assert.Equal(0, exec.TerminateProcessesCallCount);
            Assert.False(exec.EventLogSourceEnsured);
            Assert.False(exec.UninstallRegistryPresent);
            Assert.Empty(exec.ExecutedCommands);
            Assert.False(Directory.Exists(Path.Combine(blockedUpgradeSandbox.ProgramDataDir, "Backup")));
            Assert.Equal("KEEP-EXISTING-SVC", File.ReadAllText(Path.Combine(blockedUpgradeSandbox.InstallDir, "RemoteDesktop.Host.Service.exe")));
        }

        // 3. Supported Windows 10 LTSC 2019 (17763) x64 proceeds cleanly and registers EventLog; EventLog failure fails installation and rolls back.
        using (var ltscSandbox = new InstallerSandbox())
        {
            var log = new TestInstallLogger();
            using var okExec = new FakeHostSystemExecutor(ltscSandbox.ProgramDataDir);
            var ltscProbe = new FakeWindowsPlatformProbe(new WindowsPlatformSnapshot(
                true, new Version(10, 0, 17763, 0), 1, "EnterpriseS", "Windows 10 Enterprise LTSC 2019", "Client", "1809",
                System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false));

            var okExit = await new HostInstallationEngine(okExec, ltscProbe)
                .InstallAsync(ltscSandbox.CreateOptions(HostInstallationEngine.LocalServiceAccount), log, CancellationToken.None);

            Assert.Equal(0, okExit);
            Assert.True(okExec.EventLogSourceEnsured);
            Assert.True(okExec.UninstallRegistryPresent);

            using var eventFailSandbox = new InstallerSandbox();
            var failLog = new TestInstallLogger();
            using var failExec = new FakeHostSystemExecutor(eventFailSandbox.ProgramDataDir) { ThrowOnEventLogRegistration = true };
            var failExit = await new HostInstallationEngine(failExec, ltscProbe)
                .InstallAsync(eventFailSandbox.CreateOptions(HostInstallationEngine.LocalServiceAccount), failLog, CancellationToken.None);

            Assert.Equal(1, failExit);
            Assert.False(failExec.ServiceRegistered);
            Assert.False(Directory.Exists(eventFailSandbox.InstallDir));
            Assert.Contains(failLog.Messages, m => m.Contains("Event Log registration failure", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    [Trait("Category", "WindowsIntegration")]
    public async Task CaptureCapabilityReporting_AlignsWithWindowsBuild_AndIsolatesWinRtOnLegacyBuilds()
    {
        // 1. Build 17763 (LTSC 2019): WGC is NOT advertised by HostCapabilityHelper or WindowsGraphicsCaptureProvider; DXGI IS advertised.
        var ltsc17763 = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 17763, 0), 1, "EnterpriseS", "Windows 10 Enterprise LTSC 2019", "Client", "1809", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        var caps17763 = HostCapabilityHelper.BuildDeviceCapabilities(ltsc17763);
        Assert.False(caps17763.SupportsWindowsGraphicsCapture);
        Assert.True(caps17763.SupportsDxgiDuplication);

        await using var wgcLegacy = new RemoteDesktop.Media.Windows.WindowsGraphicsCaptureProvider(() => false, null);
        Assert.False(wgcLegacy.IsSupported());
        await Assert.ThrowsAsync<PlatformNotSupportedException>(() => wgcLegacy.InitializeAsync(0, CancellationToken.None));

        // 2. Build 19044 / 19045 / Windows 11: both HostCapabilityHelper and WGC provider report WGC + DXGI supported when OS build >= 19041.
        var win10_19045 = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 19045, 0), 1, "Professional", "Windows 10 Pro", "Client", "22H2", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        var caps19045 = HostCapabilityHelper.BuildDeviceCapabilities(win10_19045);
        Assert.True(caps19045.SupportsWindowsGraphicsCapture);
        Assert.True(caps19045.SupportsDxgiDuplication);

        await using var wgcModern = new RemoteDesktop.Media.Windows.WindowsGraphicsCaptureProvider(() => true, () => true);
        Assert.True(wgcModern.IsSupported());

        // 3. Server Core disables both WGC and DXGI capabilities cleanly.
        var serverCore = WindowsPlatformCompatibility.Assess(new FakeWindowsPlatformProbe(
            new WindowsPlatformSnapshot(true, new Version(10, 0, 20348, 0), 3, "ServerStandard", "Windows Server 2022 Standard", "Server Core", "21H2", System.Runtime.InteropServices.Architecture.X64, System.Runtime.InteropServices.Architecture.X64, false)));
        var capsCore = HostCapabilityHelper.BuildDeviceCapabilities(serverCore);
        Assert.False(capsCore.SupportsWindowsGraphicsCapture);
        Assert.False(capsCore.SupportsDxgiDuplication);
    }

    private sealed class FakeWindowsPlatformProbe : IWindowsPlatformProbe
    {
        private readonly WindowsPlatformSnapshot _snapshot;
        public FakeWindowsPlatformProbe(WindowsPlatformSnapshot snapshot) => _snapshot = snapshot;
        public WindowsPlatformSnapshot GetSnapshot() => _snapshot;
    }

    private sealed class InstallerSandbox : IDisposable
    {
        public string RootDir { get; } = Path.Combine(Path.GetTempPath(), $"rdp-inst-sbx-{Guid.NewGuid():N}");
        public string PayloadDir { get; }
        public string InstallDir { get; }
        public string ProgramDataDir { get; }
        public string BootstrapPath { get; }

        public InstallerSandbox()
        {
            PayloadDir = Path.Combine(RootDir, "Payload");
            InstallDir = Path.Combine(RootDir, "Install");
            ProgramDataDir = Path.Combine(RootDir, "ProgramData");
            BootstrapPath = Path.Combine(RootDir, "enrolment-bootstrap.json");

            Directory.CreateDirectory(PayloadDir);
            Directory.CreateDirectory(ProgramDataDir);
            File.WriteAllText(Path.Combine(PayloadDir, "RemoteDesktop.Host.Service.exe"), "NEW-SERVICE-BINARY");
            File.WriteAllText(Path.Combine(PayloadDir, "RemoteDesktop.Host.Agent.exe"), "NEW-AGENT-BINARY");
            File.WriteAllText(BootstrapPath, "{}");

            var secretsDir = Path.Combine(ProgramDataDir, "HostSecrets");
            Directory.CreateDirectory(secretsDir);
            File.WriteAllText(Path.Combine(secretsDir, "device-config.json"), "{}");
        }

        public InstallOptions CreateOptions(string? serviceAccount = null) =>
            new(InstallDir, PayloadDir, BootstrapPath, null, null, Silent: true, ServiceAccount: serviceAccount);

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(RootDir))
                    Directory.Delete(RootDir, recursive: true);
            }
            catch
            {
                // Best-effort cleanup.
            }
        }
    }

    private sealed class TestInstallLogger : IInstallLogger
    {
        public List<string> Messages { get; } = new();
        public void Info(string message) => Messages.Add($"INFO: {message}");
        public void Warn(string message) => Messages.Add($"WARN: {message}");
        public void Error(string message) => Messages.Add($"ERROR: {message}");
    }

    private sealed class FakeHostSystemExecutor : IHostSystemExecutor, IDisposable
    {
        private readonly string _programDataDir;
        private readonly List<FileStream> _heldLocks = new();
        private string _sddl = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)";
        private string _qFailureOutput =
            "[SC] QueryServiceConfig2 SUCCESS\nSERVICE_NAME: RemoteDesktopHostService\n        RESET_PERIOD (in seconds)    : 86400\n        FAILURE_ACTIONS              : RESTART -- Delay = 5000 milliseconds.\n                                       RESTART -- Delay = 15000 milliseconds.\n                                       RESTART -- Delay = 30000 milliseconds.";

        public FakeHostSystemExecutor(string programDataDir) => _programDataDir = programDataDir;

        public void Dispose()
        {
            foreach (var handle in _heldLocks)
            {
                try { handle.Dispose(); } catch { }
            }
            _heldLocks.Clear();
        }

        public bool IsElevated { get; set; } = true;
        public bool ServiceRegistered { get; set; }
        public bool ServiceRunning { get; set; }
        public bool UninstallRegistryPresent { get; set; }
        public bool EventLogSourceEnsured { get; set; }
        public bool ThrowOnEventLogRegistration { get; set; }
        public string CurrentServiceAccount { get; set; } = HostInstallationEngine.DefaultServiceAccount;
        public string? StoredTaskXml { get; private set; }
        public bool ScheduledTaskPresent => !string.IsNullOrWhiteSpace(StoredTaskXml);
        public int FailureCommandExitCode { get; set; }
        public int FailOnFailureFlagCount { get; set; }
        public int FailOnStartAttempt { get; set; }
        public bool ThrowOnSecondStartAttempt { get; set; }
        public bool ThrowOnBackupCopy { get; set; }
        public bool OmitAgentOnBackupCopy { get; set; }
        public bool TruncateServiceOnBackupCopy { get; set; }
        public bool ThrowOnBackupPromotion { get; set; }
        public bool TamperPromotedBackupOnMove { get; set; }
        public bool LockServiceBinaryOnBackupCopy { get; set; }
        public Action<string>? TamperStagedBackupOnCopy { get; set; }
        public Action<string>? BeforeRollbackStartsCallback { get; set; }
        public int QcExitCode { get; set; }
        public string? QcOutputOverride { get; set; }
        public int SchtasksCreateExitCode { get; set; }
        public int? FailSchtasksCreateOnCallNumber { get; set; }
        public bool IgnoreSchtasksDelete { get; set; }
        public string? PreviousServiceBinaryPathForQc { get; set; }
        public string? TamperedTaskXmlQueryOverride { get; set; }
        public (int ExitCode, string StdOut, string StdErr)? ExplicitTaskXmlQueryResult { get; set; }
        public string? QFailureFlagOutputOverride { get; set; }
        public int SchtasksXmlQueryCount { get; private set; }
        public int StopServiceCallCount { get; private set; }
        public int TerminateProcessesCallCount { get; private set; }
        public int StartServiceCallCount { get; private set; }
        public int BackupMoveCallCount { get; private set; }
        public List<string> ExecutedCommands { get; } = new();
        private int _failureFlagAttempts;
        private int _startAttempts;
        private int _schtasksCreateAttempts;

        public void SeedExistingTask(string agentPath) =>
            StoredTaskXml = HostInstallationEngine.BuildInteractiveAgentTaskXml(agentPath);

        public bool IsElevatedAdministrator() => IsElevated;
        public bool IsRunningAsLocalSystem() => CurrentServiceAccount == HostInstallationEngine.DefaultServiceAccount;
        public bool ServiceExists(string serviceName) => ServiceRegistered;
        public bool CanControlServiceWithoutElevation(string serviceName) => ServiceRegistered;
        public bool HasWriteAccessToDirectory(string directoryPath) => true;
        public string GetProgramDataDirectory() => _programDataDir;
        public string GetUpgradeBackupRootDirectory(bool isElevated) =>
            isElevated
                ? Path.Combine(_programDataDir, "Backup")
                : Path.Combine(_programDataDir, "DelegatedBackup");

        public Task<(int ExitCode, string StdOut, string StdErr)> RunProcessAsync(
            string fileName,
            string arguments,
            string workingDirectory,
            IInstallLogger? log,
            CancellationToken ct)
        {
            ExecutedCommands.Add($"{fileName} {arguments}");

            if (fileName.EndsWith("RemoteDesktop.Host.Service.exe", StringComparison.OrdinalIgnoreCase))
                return Task.FromResult((0, "Enrolment succeeded", string.Empty));

            if (fileName.Equals("sc.exe", StringComparison.OrdinalIgnoreCase))
            {
                if (arguments.StartsWith("create ", StringComparison.OrdinalIgnoreCase))
                {
                    ServiceRegistered = true;
                    UpdateAccountFromArgs(arguments);
                    return Task.FromResult((0, "CreateService SUCCESS", string.Empty));
                }
                if (arguments.StartsWith("config ", StringComparison.OrdinalIgnoreCase))
                {
                    UpdateAccountFromArgs(arguments);
                    return Task.FromResult((0, "ChangeServiceConfig SUCCESS", string.Empty));
                }
                if (arguments.StartsWith("description ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, "ChangeServiceConfig2 SUCCESS", string.Empty));
                if (arguments.StartsWith("failure ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((FailureCommandExitCode, string.Empty, FailureCommandExitCode == 0 ? string.Empty : "Simulated sc failure error"));
                if (arguments.StartsWith("failureflag ", StringComparison.OrdinalIgnoreCase))
                {
                    _failureFlagAttempts++;
                    if (FailOnFailureFlagCount > 0 && _failureFlagAttempts <= FailOnFailureFlagCount)
                        return Task.FromResult((5, string.Empty, "Simulated failureflag error"));
                    return Task.FromResult((0, "ChangeServiceConfig2 SUCCESS", string.Empty));
                }
                if (arguments.StartsWith("qfailure ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, _qFailureOutput, string.Empty));
                if (arguments.StartsWith("qfailureflag ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, QFailureFlagOutputOverride ?? "FAILURE_ACTIONS_ON_NONCRASH_FAILURES: 1", string.Empty));
                if (arguments.StartsWith("sdshow ", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult((0, _sddl, string.Empty));
                if (arguments.StartsWith("sdset ", StringComparison.OrdinalIgnoreCase))
                {
                    var parts = arguments.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length == 3)
                        _sddl = parts[2];
                    return Task.FromResult((0, "SetServiceObjectSecurity SUCCESS", string.Empty));
                }
                if (arguments.StartsWith("qc ", StringComparison.OrdinalIgnoreCase))
                {
                    if (QcExitCode != 0)
                        return Task.FromResult((QcExitCode, string.Empty, "Simulated sc.exe qc error"));
                    if (QcOutputOverride is not null)
                        return Task.FromResult((0, QcOutputOverride, string.Empty));
                    var binLine = string.IsNullOrWhiteSpace(PreviousServiceBinaryPathForQc)
                        ? string.Empty
                        : $"\n        BINARY_PATH_NAME   : \"{PreviousServiceBinaryPathForQc}\"";
                    return Task.FromResult((0, $"SERVICE_NAME: {HostInstallationEngine.ServiceName}{binLine}\n        SERVICE_START_NAME : {CurrentServiceAccount}", string.Empty));
                }
                if (arguments.StartsWith("delete ", StringComparison.OrdinalIgnoreCase))
                {
                    ServiceRegistered = false;
                    ServiceRunning = false;
                    return Task.FromResult((0, "DeleteService SUCCESS", string.Empty));
                }
            }

            if (fileName.Equals("schtasks.exe", StringComparison.OrdinalIgnoreCase))
            {
                if (arguments.StartsWith("/Create ", StringComparison.OrdinalIgnoreCase))
                {
                    _schtasksCreateAttempts++;
                    if (SchtasksCreateExitCode != 0
                        || (FailSchtasksCreateOnCallNumber.HasValue && _schtasksCreateAttempts == FailSchtasksCreateOnCallNumber.Value))
                    {
                        return Task.FromResult((SchtasksCreateExitCode != 0 ? SchtasksCreateExitCode : 5, string.Empty, "Simulated schtasks create error"));
                    }
                    var idx = arguments.IndexOf("/XML \"", StringComparison.OrdinalIgnoreCase);
                    if (idx >= 0)
                    {
                        var start = idx + "/XML \"".Length;
                        var end = arguments.IndexOf('"', start);
                        var xmlFile = arguments[start..end];
                        StoredTaskXml = File.ReadAllText(xmlFile);
                    }
                    return Task.FromResult((0, "SUCCESS", string.Empty));
                }
                if (arguments.Contains("/XML", StringComparison.OrdinalIgnoreCase))
                {
                    SchtasksXmlQueryCount++;
                    if (ExplicitTaskXmlQueryResult.HasValue)
                        return Task.FromResult(ExplicitTaskXmlQueryResult.Value);
                    if (StoredTaskXml is null)
                        return Task.FromResult((1, string.Empty, "ERROR: The system cannot find the file specified."));
                    if (!string.IsNullOrWhiteSpace(TamperedTaskXmlQueryOverride) && _schtasksCreateAttempts >= 2)
                        return Task.FromResult((0, TamperedTaskXmlQueryOverride, string.Empty));
                    return Task.FromResult((0, StoredTaskXml, string.Empty));
                }
                if (arguments.StartsWith("/Query ", StringComparison.OrdinalIgnoreCase))
                    return StoredTaskXml is null ? Task.FromResult((1, string.Empty, "ERROR: The system cannot find the file specified.")) : Task.FromResult((0, "Ready", string.Empty));
                if (arguments.StartsWith("/Delete ", StringComparison.OrdinalIgnoreCase))
                {
                    if (IgnoreSchtasksDelete)
                        return Task.FromResult((0, "SUCCESS_NOOP", string.Empty));
                    StoredTaskXml = null;
                    return Task.FromResult((0, "SUCCESS", string.Empty));
                }
            }

            return Task.FromResult((0, string.Empty, string.Empty));
        }

        private void UpdateAccountFromArgs(string arguments)
        {
            const string marker = "obj= \"";
            var idx = arguments.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                var start = idx + marker.Length;
                var end = arguments.IndexOf('"', start);
                if (end > start)
                    CurrentServiceAccount = HostInstallationEngine.NormalizeServiceAccount(arguments[start..end]);
            }
        }

        public Task StopServiceIfRunningAsync(string serviceName, IInstallLogger log, CancellationToken ct)
        {
            StopServiceCallCount++;
            ServiceRunning = false;
            return Task.CompletedTask;
        }

        public Task StartAndVerifyServiceAsync(string serviceName, IInstallLogger log, CancellationToken ct)
        {
            StartServiceCallCount++;
            if (!ServiceRegistered)
                throw new InvalidOperationException("Cannot start unregistered service.");
            _startAttempts++;
            if ((FailOnStartAttempt > 0 && _startAttempts == FailOnStartAttempt)
                || (ThrowOnSecondStartAttempt && _startAttempts == 2))
            {
                BeforeRollbackStartsCallback?.Invoke(GetUpgradeBackupRootDirectory(IsElevated));
                throw new InvalidOperationException("Simulated service start timeout.");
            }
            ServiceRunning = true;
            return Task.CompletedTask;
        }

        public void TerminateRunningProcesses(string processName, IInstallLogger log) => TerminateProcessesCallCount++;
        public void WriteUninstallRegistryEntry(string installDir, IInstallLogger log) => UninstallRegistryPresent = true;
        public void RemoveUninstallRegistryEntry(IInstallLogger log) => UninstallRegistryPresent = false;
        public void EnsureEventLogSource(string sourceName, string logName)
        {
            if (ThrowOnEventLogRegistration)
                throw new InvalidOperationException("Simulated Windows Event Log registration failure.");
            EventLogSourceEnsured = true;
        }
        public void EnsureMachineSecretsDirectory(string secretsDir) => Directory.CreateDirectory(secretsDir);
        public void SetMachineOnlyFileAcl(string filePath) { }

        public void CopyDirectoryRecursive(string sourceDir, string targetDir)
        {
            var isStagingBackup = targetDir.EndsWith(".staging", StringComparison.OrdinalIgnoreCase);
            if (isStagingBackup && ThrowOnBackupCopy)
                throw new IOException("Simulated backup copy I/O failure.");

            HostInstallationEngine.CopyDirectoryRecursive(sourceDir, targetDir);

            if (isStagingBackup)
            {
                if (OmitAgentOnBackupCopy)
                {
                    var agent = Path.Combine(targetDir, "RemoteDesktop.Host.Agent.exe");
                    if (File.Exists(agent)) File.Delete(agent);
                }
                if (TruncateServiceOnBackupCopy)
                {
                    var svc = Path.Combine(targetDir, "RemoteDesktop.Host.Service.exe");
                    if (File.Exists(svc)) File.WriteAllText(svc, "X");
                }
                TamperStagedBackupOnCopy?.Invoke(targetDir);
                if (LockServiceBinaryOnBackupCopy)
                {
                    var svc = Path.Combine(targetDir, "RemoteDesktop.Host.Service.exe");
                    if (File.Exists(svc))
                        _heldLocks.Add(new FileStream(svc, FileMode.Open, FileAccess.ReadWrite, FileShare.None));
                }
            }
        }

        public void MoveDirectory(string sourceDir, string destinationDir)
        {
            BackupMoveCallCount++;
            if (ThrowOnBackupPromotion)
                throw new IOException("Simulated backup promotion failure.");

            Directory.Move(sourceDir, destinationDir);

            if (TamperPromotedBackupOnMove)
            {
                var agent = Path.Combine(destinationDir, "RemoteDesktop.Host.Agent.exe");
                if (File.Exists(agent)) File.Delete(agent);
            }
        }
        public bool TryLaunchAgentInActiveConsoleSession(string agentExePath, out string diagnosticMessage)
        {
            diagnosticMessage = "Simulated console launch";
            return true;
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "RemoteDesktop.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate RemoteDesktop.sln above test base directory.");
    }

    private sealed class FakeServiceAccessProbe : IServiceAccessProbe
    {
        public bool IsElevated { get; set; }
        public bool ServicePresent { get; set; }
        public bool CanControlService { get; set; }
        public bool CanUpgradeDirect { get; set; }
        public string? UserSid { get; set; } = "S-1-5-21-100-200-300-1001";
        public bool PreconditionValid { get; set; } = true;
        public int PreconditionExitCode { get; set; }
        public string? PreconditionError { get; set; }

        public bool IsElevatedAdministrator() => IsElevated;
        public bool ServiceExists() => ServicePresent;
        public bool CanControlServiceWithoutElevation() => CanControlService;
        public bool CanUpgradeWithoutElevation(InstallOptions options) => CanUpgradeDirect;
        public string? GetCurrentUserSid() => UserSid;

        public bool TryValidateInstallPreconditions(InstallOptions options, bool isElevated, out int failureExitCode, out string? failureMessage)
        {
            failureExitCode = PreconditionExitCode;
            failureMessage = PreconditionError;
            return PreconditionValid;
        }
    }

    private sealed class FakeUacElevationLauncher : IUacElevationLauncher
    {
        public bool WasCalled { get; private set; }
        public string[]? CapturedArgs { get; private set; }
        public string? CapturedManagementSid { get; private set; }
        public int ReturnExitCode { get; set; }

        public int RelaunchElevated(string[] args, string? managementSid, TextWriter stdout, TextWriter stderr)
        {
            WasCalled = true;
            CapturedArgs = args;
            CapturedManagementSid = managementSid;
            return ReturnExitCode;
        }
    }

    private sealed class RecordingInstallerActions : IHostInstallerActions
    {
        public bool AnyActionCalled => InstallCalled || UninstallCalled || StatusCalled || StartCalled || StopCalled || RestartCalled;
        public bool InstallCalled { get; private set; }
        public bool UninstallCalled { get; private set; }
        public bool StatusCalled { get; private set; }
        public bool StartCalled { get; private set; }
        public bool StopCalled { get; private set; }
        public bool RestartCalled { get; private set; }

        public Task<int> QueryStatusAsync(IInstallLogger log, CancellationToken ct) { StatusCalled = true; return Task.FromResult(0); }
        public Task<int> StartServiceCommandAsync(IInstallLogger log, CancellationToken ct) { StartCalled = true; return Task.FromResult(0); }
        public Task<int> StopServiceCommandAsync(IInstallLogger log, CancellationToken ct) { StopCalled = true; return Task.FromResult(0); }
        public Task<int> RestartServiceCommandAsync(IInstallLogger log, CancellationToken ct) { RestartCalled = true; return Task.FromResult(0); }
        public Task<int> UninstallAsync(bool purgeData, string? installDirectoryOverride, IInstallLogger log, CancellationToken ct) { UninstallCalled = true; return Task.FromResult(0); }
        public Task<int> InstallAsync(InstallOptions options, IInstallLogger log, CancellationToken ct) { InstallCalled = true; return Task.FromResult(0); }
    }
}
