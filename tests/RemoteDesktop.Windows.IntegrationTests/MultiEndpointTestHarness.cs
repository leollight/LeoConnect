extern alias BackendApp;

using System.IO.Pipes;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Ipc;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Host.Service;
using RemoteDesktop.Host.Service.Configuration;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Audio;
using RemoteDesktop.Security;
using RemoteDesktop.Windows;

namespace RemoteDesktop.Windows.IntegrationTests;

/// <summary>
/// Isolated loopback Kestrel host for RemoteDesktop.Backend backed by an in-memory store.
/// Never touches PostgreSQL, workspace App_Data, firewall rules, or Windows Services.
/// </summary>
internal sealed class IsolatedKestrelBackend : IAsyncDisposable
{
    private readonly string _contentRoot;
    private readonly string _dbName = $"rd-multi-{Guid.NewGuid():N}";
    private readonly InMemoryDatabaseRoot _dbRoot = new();
    private readonly string _sessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
    private readonly bool _relayOnly;
    private readonly string[] _stunUrls;
    private readonly bool _turnConfigured;
    private readonly string _turnHost;
    private readonly int _turnPort;
    private readonly int? _turnTlsPort;
    private readonly string _turnTransport;
    private readonly bool _enableTcpFallback;
    private readonly bool _enableTlsFallback;
    private readonly string _turnRealm;
    private readonly string _turnSharedSecret;
    private readonly string? _hostPackageDirectory;
    private readonly bool _requireStagedHostBinaries;
    private readonly bool _requireEmailVerification;
    private InnerFactory? _factory;

    public string BaseUrl { get; private set; } = string.Empty;

    public IsolatedKestrelBackend(
        bool relayOnly = true,
        string[]? stunUrls = null,
        bool turnConfigured = true,
        string? turnHost = null,
        int turnPort = 3478,
        string turnTransport = "udp",
        string? turnRealm = null,
        string? turnSharedSecret = null,
        int? turnTlsPort = null,
        bool enableTcpFallback = false,
        bool enableTlsFallback = false,
        string? hostPackageDirectory = null,
        bool requireStagedHostBinaries = false,
        bool requireEmailVerification = false)
    {
        _relayOnly = relayOnly;
        _stunUrls = stunUrls ?? Array.Empty<string>();
        _turnConfigured = turnConfigured;
        _turnHost = string.IsNullOrWhiteSpace(turnHost) ? "turn.test.local" : turnHost;
        _turnPort = turnPort;
        _turnTlsPort = turnTlsPort;
        _turnTransport = string.IsNullOrWhiteSpace(turnTransport) ? "udp" : turnTransport;
        _enableTcpFallback = enableTcpFallback;
        _enableTlsFallback = enableTlsFallback;
        _turnRealm = string.IsNullOrWhiteSpace(turnRealm) ? _turnHost : turnRealm;
        _turnSharedSecret = string.IsNullOrWhiteSpace(turnSharedSecret) ? "0123456789abcdef0123456789abcdef" : turnSharedSecret;
        _hostPackageDirectory = hostPackageDirectory;
        _requireStagedHostBinaries = requireStagedHostBinaries;
        _requireEmailVerification = requireEmailVerification;
        _contentRoot = Path.Combine(Path.GetTempPath(), $"rd-kestrel-root-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_contentRoot);
    }

    public async Task StartAsync(int? fixedPort = null)
    {
        if (_factory is not null)
            return;

        var port = fixedPort ?? ReserveLoopbackPort();
        BaseUrl = $"http://127.0.0.1:{port}";
        _factory = new InnerFactory(
            _contentRoot,
            _dbName,
            _dbRoot,
            _sessionSecret,
            BaseUrl,
            _relayOnly,
            _stunUrls,
            _turnConfigured,
            _turnHost,
            _turnPort,
            _turnTlsPort,
            _turnTransport,
            _enableTcpFallback,
            _enableTlsFallback,
            _turnRealm,
            _turnSharedSecret,
            _hostPackageDirectory,
            _requireStagedHostBinaries,
            _requireEmailVerification);
        _factory.StartServer();

        var addresses = _factory.Services
            .GetRequiredService<IServer>()
            .Features
            .Get<IServerAddressesFeature>()?
            .Addresses;

        if (addresses is { Count: > 0 })
            BaseUrl = addresses.First().TrimEnd('/');

        using var healthClient = CreateHttpClient();
        var deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                using var res = await healthClient.GetAsync("/api/health");
                if (res.IsSuccessStatusCode)
                    return;
            }
            catch
            {
                await Task.Delay(50);
            }
        }

        throw new TimeoutException($"Isolated backend at {BaseUrl} did not respond to /api/health within 10 seconds.");
    }

    public int Port => new Uri(BaseUrl).Port;

    public async Task StopAsync()
    {
        if (_factory is null)
            return;

        await _factory.DisposeAsync();
        _factory = null;
    }

    public Task RestartSamePortAsync() => StartAsync(Port);

    public HttpClient CreateHttpClient(string? bearerToken = null)
    {
        var client = new HttpClient { BaseAddress = new Uri(BaseUrl), Timeout = TimeSpan.FromSeconds(15) };
        if (!string.IsNullOrWhiteSpace(bearerToken))
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        return client;
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        if (Directory.Exists(_contentRoot))
        {
            try { Directory.Delete(_contentRoot, recursive: true); } catch { }
        }
    }

    private static int ReserveLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private sealed class InnerFactory : WebApplicationFactory<BackendApp::Program>
    {
        private readonly string _contentRoot;
        private readonly string _dbName;
        private readonly InMemoryDatabaseRoot _dbRoot;
        private readonly string _sessionSecret;
        private readonly string _listenUrl;
        private readonly bool _relayOnly;
        private readonly string[] _stunUrls;
        private readonly bool _turnConfigured;
        private readonly string _turnHost;
        private readonly int _turnPort;
        private readonly int? _turnTlsPort;
        private readonly string _turnTransport;
        private readonly bool _enableTcpFallback;
        private readonly bool _enableTlsFallback;
        private readonly string _turnRealm;
        private readonly string _turnSharedSecret;
        private readonly string? _hostPackageDirectory;
        private readonly bool _requireStagedHostBinaries;
        private readonly bool _requireEmailVerification;

        public InnerFactory(
            string contentRoot,
            string dbName,
            InMemoryDatabaseRoot dbRoot,
            string sessionSecret,
            string listenUrl,
            bool relayOnly,
            string[] stunUrls,
            bool turnConfigured,
            string turnHost,
            int turnPort,
            int? turnTlsPort,
            string turnTransport,
            bool enableTcpFallback,
            bool enableTlsFallback,
            string turnRealm,
            string turnSharedSecret,
            string? hostPackageDirectory,
            bool requireStagedHostBinaries,
            bool requireEmailVerification)
        {
            _contentRoot = contentRoot;
            _dbName = dbName;
            _dbRoot = dbRoot;
            _sessionSecret = sessionSecret;
            _listenUrl = listenUrl;
            _relayOnly = relayOnly;
            _stunUrls = stunUrls;
            _turnConfigured = turnConfigured;
            _turnHost = turnHost;
            _turnPort = turnPort;
            _turnTlsPort = turnTlsPort;
            _turnTransport = turnTransport;
            _enableTcpFallback = enableTcpFallback;
            _enableTlsFallback = enableTlsFallback;
            _turnRealm = turnRealm;
            _turnSharedSecret = turnSharedSecret;
            _hostPackageDirectory = hostPackageDirectory;
            _requireStagedHostBinaries = requireStagedHostBinaries;
            _requireEmailVerification = requireEmailVerification;
            UseKestrel();
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Development");
            builder.UseContentRoot(_contentRoot);
            builder.UseUrls(_listenUrl);
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                var configEntries = new Dictionary<string, string?>
                {
                    ["Testing:UseInMemoryDatabase"] = "true",
                    ["Security:SessionSecret"] = _sessionSecret,
                    ["Security:AuthRateLimitPermitCount"] = "500",
                    ["Security:DeviceAuthRateLimitPermitCount"] = "500",
                    ["Security:RequireEmailVerification"] = _requireEmailVerification.ToString(),
                    ["Security:EnforceTwoFactorOnLogin"] = "false",
                    ["Relay:RelayOnly"] = _relayOnly.ToString(),
                    ["Relay:Host"] = _turnConfigured ? _turnHost : string.Empty,
                    ["Relay:Port"] = _turnPort.ToString(),
                    ["Relay:TlsPort"] = _turnTlsPort?.ToString(),
                    ["Relay:Transport"] = _turnTransport,
                    ["Relay:EnableTcpFallback"] = _enableTcpFallback.ToString(),
                    ["Relay:EnableTlsFallback"] = _enableTlsFallback.ToString(),
                    ["Relay:Realm"] = _turnRealm,
                    ["Relay:SharedSecret"] = _turnConfigured ? _turnSharedSecret : string.Empty,
                    ["Development:AllowUnconfiguredTurnForNonMediaStages"] = "true",
                    ["HostPackage:Directory"] = _hostPackageDirectory,
                    ["HostPackage:RequireStagedBinaries"] = _requireStagedHostBinaries.ToString(),
                    ["Security:InvitationRateLimitPermitCount"] = "500"
                };

                for (var i = 0; i < _stunUrls.Length; i++)
                {
                    configEntries[$"Relay:StunUrls:{i}"] = _stunUrls[i];
                }

                cfg.AddInMemoryCollection(configEntries);
            });

            builder.ConfigureServices(services =>
            {
                services.AddDbContext<ApplicationDbContext>(opt =>
                    opt.UseInMemoryDatabase(_dbName, _dbRoot));
            });
        }
    }
}

/// <summary>
/// Simulated host endpoint using real PortableDeviceConfigStore (isolated dir), DeviceIdentityService (DPAPI),
/// HostEnrolmentClient, and HostWorker without installing a Windows Service.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class SimulatedHostEndpoint : IAsyncDisposable
{
    public string DataDirectory { get; }
    public PortableDeviceConfigStore ConfigStore { get; }
    public DeviceIdentityService IdentityService { get; } = new();
    public string DisplayName { get; }
    public string MachineHardwareId { get; }
    public string PipeName { get; }

    public DeviceConfiguration? Configuration { get; private set; }
    public HostWorker? Worker { get; private set; }

    private readonly IHttpClientFactory _httpClientFactory = new LoopbackHttpClientFactory();

    public SimulatedHostEndpoint(string displayName, string machineHardwareId)
    {
        DisplayName = displayName;
        MachineHardwareId = machineHardwareId;
        DataDirectory = Path.Combine(Path.GetTempPath(), $"rd-sim-host-{displayName}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(DataDirectory);
        ConfigStore = new PortableDeviceConfigStore(DataDirectory, applyRestrictedWindowsAcl: false);
        PipeName = $"RemoteDesktop.MultiSim.{Guid.NewGuid():N}";
    }

    public async Task<HostEnrolmentResult> EnrolAsync(string backendBaseUrl, string enrolmentToken)
    {
        var result = await HostEnrolmentClient.EnrolAsync(
            ConfigStore,
            IdentityService,
            backendBaseUrl,
            enrolmentToken,
            customDisplayName: DisplayName,
            machineHardwareIdOverride: MachineHardwareId);

        Configuration = result.Configuration;
        return result;
    }

    public Task StartWorkerWithAudioAsync(IScreenCapture captureProvider, IAudioCaptureSource audioCaptureSource) =>
        StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([captureProvider]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1500),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15),
            enableWebRtcAudio: true,
            audioCaptureSourceFactory: () => audioCaptureSource);

    public async Task StartWorkerAsync(
        bool enablePipeServerLoop = false,
        bool enableWebRtcHostPipeline = false,
        CaptureManager? captureManagerOverride = null,
        MediaQualityConfigDto? qualityConfig = null,
        CaptureOptions? captureOptions = null,
        bool? enableWebRtcAudio = null,
        Func<IAudioCaptureSource>? audioCaptureSourceFactory = null)
    {
        if (Configuration is null)
            throw new InvalidOperationException("Enrol host before starting HostWorker.");

        if (Worker is not null)
            throw new InvalidOperationException("Worker already started.");

        var opts = new HostWorkerOptions
        {
            PipeName = PipeName,
            IpcSecretFilePathOverride = ConfigStore.ResolveIpcSecretFilePath(),
            ApplyRestrictedIpcFileAcl = false,
            EnableBackendLoop = true,
            EnablePipeServerLoop = enablePipeServerLoop,
            EnableConsoleAgentSupervision = false,
            RequireStrictAgentBinaryVerification = false,
            EnableWebRtcHostPipeline = enableWebRtcHostPipeline,
            WebRtcCaptureManagerOverride = captureManagerOverride,
            WebRtcQualityConfig = qualityConfig ?? new MediaQualityConfigDto(),
            WebRtcCaptureOptions = captureOptions ?? new CaptureOptions(),
            EnableWebRtcAudio = enableWebRtcAudio ?? false,
            WebRtcAudioCaptureSourceFactory = audioCaptureSourceFactory,
            BackendPollInterval = TimeSpan.FromMilliseconds(150),
            AuthFailureInitialBackoff = TimeSpan.FromMilliseconds(80),
            AuthFailureMaxBackoff = TimeSpan.FromMilliseconds(300),
            HubReconnectDelays =
            [
                TimeSpan.FromMilliseconds(50),
                TimeSpan.FromMilliseconds(100),
                TimeSpan.FromMilliseconds(200),
                TimeSpan.FromMilliseconds(400)
            ],
            ShutdownStatusTimeout = TimeSpan.FromSeconds(2)
        };

        var pipeVerifier = !OperatingSystem.IsWindows() || (uint)System.Diagnostics.Process.GetCurrentProcess().SessionId == NamedPipeSecurityHelper.GetActiveConsoleSessionId()
            ? (IHostPipeClientVerifier)new WindowsPipeClientVerifier()
            : new CurrentSessionPipeClientVerifier();

        Worker = new HostWorker(
            NullLogger<HostWorker>.Instance,
            Configuration,
            ConfigStore,
            IdentityService,
            _httpClientFactory,
            opts,
            pipeVerifier: pipeVerifier);

        await Worker.StartAsync(CancellationToken.None);
    }

    public async Task StopWorkerAsync()
    {
        if (Worker is null)
            return;

        await Worker.StopAsync(CancellationToken.None);
        Worker.Dispose();
        Worker = null;
    }

    public async Task<SimulatedPipeAgent> ConnectPipeAgentAsync()
    {
        var secretPath = ConfigStore.ResolveIpcSecretFilePath();
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (!File.Exists(secretPath) && DateTimeOffset.UtcNow < deadline)
            await Task.Delay(25);

        var ipcSecret = (await File.ReadAllTextAsync(secretPath)).Trim();
        var pipeClient = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipeClient.ConnectAsync(5000);

        var challengeEnv = await AgentIpcProtocol.ReadEnvelopeAsync(pipeClient, CancellationToken.None);
        var challenge = JsonSerializer.Deserialize<ServiceChallengePayload>(challengeEnv!.PayloadJson)!;
        var proc = System.Diagnostics.Process.GetCurrentProcess();
        var username = Environment.UserName;
        var proof = AgentIpcProtocol.ComputeHelloProof(
            ipcSecret,
            challenge.ChallengeNonceBase64,
            proc.Id,
            proc.SessionId,
            username);

        await AgentIpcProtocol.WriteEnvelopeAsync(
            pipeClient,
            AgentIpcMessageType.AgentHello,
            new AgentHelloPayload(
                proc.Id,
                proc.SessionId,
                username,
                proof,
                MediaPipelineCapabilities.Current.CaptureImplemented,
                MediaPipelineCapabilities.Current.InputInjectionImplemented,
                MediaPipelineCapabilities.Current.WebRtcMediaEngineImplemented,
                challenge.ChallengeNonceBase64,
                Environment.ProcessPath ?? string.Empty),
            ipcSecret,
            sequenceNumber: 1,
            CancellationToken.None);

        var ackEnv = await AgentIpcProtocol.ReadEnvelopeAsync(pipeClient, CancellationToken.None);
        var ack = JsonSerializer.Deserialize<ServiceAckPayload>(ackEnv!.PayloadJson)!;
        if (!ack.Accepted)
            throw new InvalidOperationException($"Pipe agent handshake rejected: {ack.Message}");

        return new SimulatedPipeAgent(pipeClient, ipcSecret);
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
            clientSessionId = (uint)System.Diagnostics.Process.GetCurrentProcess().SessionId;
            actualExecutablePath = Environment.ProcessPath ?? string.Empty;
            failureReason = string.Empty;
            return true;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopWorkerAsync();
        if (Directory.Exists(DataDirectory))
        {
            try { Directory.Delete(DataDirectory, recursive: true); } catch { }
        }
    }

    private sealed class LoopbackHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new() { Timeout = TimeSpan.FromSeconds(15) };
    }
}

internal sealed class SimulatedPipeAgent : IAsyncDisposable
{
    private readonly NamedPipeClientStream _pipe;
    private readonly string _ipcSecret;
    private long _seq = 1;

    public SimulatedPipeAgent(NamedPipeClientStream pipe, string ipcSecret)
    {
        _pipe = pipe;
        _ipcSecret = ipcSecret;
    }

    public async Task<SessionGrantPayload> WaitForSessionGrantAsync(Guid sessionId, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        while (!cts.IsCancellationRequested)
        {
            var env = await AgentIpcProtocol.ReadEnvelopeAsync(_pipe, cts.Token);
            if (env is null)
                throw new EndOfStreamException("Named pipe closed before SessionAuthorisationGrant arrived.");

            if (env.MessageType == AgentIpcMessageType.SessionAuthorisationGrant)
            {
                var grant = JsonSerializer.Deserialize<SessionGrantPayload>(env.PayloadJson);
                if (grant is not null && grant.SessionId == sessionId)
                    return grant;
            }
        }

        throw new TimeoutException($"Timed out waiting for SessionAuthorisationGrant for session {sessionId}.");
    }

    public Task SendPreviewFrameAsync(CaptureFramePreviewPayload payload) =>
        AgentIpcProtocol.WriteEnvelopeAsync(
            _pipe,
            AgentIpcMessageType.CaptureFramePreview,
            payload,
            _ipcSecret,
            Interlocked.Increment(ref _seq),
            CancellationToken.None);

    public Task SendDiagnosticsAsync(CaptureDiagnosticsPayload payload) =>
        AgentIpcProtocol.WriteEnvelopeAsync(
            _pipe,
            AgentIpcMessageType.CaptureDiagnostics,
            payload,
            _ipcSecret,
            Interlocked.Increment(ref _seq),
            CancellationToken.None);

    public ValueTask DisposeAsync() => _pipe.DisposeAsync();
}

internal static class MultiEndpointTestHelpers
{
    public static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static ControllerConfigStore CreateIsolatedControllerConfigStore(out string tempDir)
    {
        tempDir = Path.Combine(Path.GetTempPath(), $"rd-ctrl-sim-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        return new ControllerConfigStore(Path.Combine(tempDir, "controller-config.json"));
    }

    public static async Task WaitUntilAsync(Func<bool> predicate, TimeSpan timeout, string failureMessage)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (!predicate() && DateTimeOffset.UtcNow < deadline)
            await Task.Delay(30);

        if (!predicate())
            throw new TimeoutException(failureMessage);
    }

    public static async Task WaitUntilAsync(Func<Task<bool>> predicate, TimeSpan timeout, string failureMessage)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (await predicate())
                return;
            await Task.Delay(40);
        }

        throw new TimeoutException(failureMessage);
    }
}
