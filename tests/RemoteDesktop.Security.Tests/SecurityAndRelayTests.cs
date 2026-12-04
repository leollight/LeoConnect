using System.Buffers.Binary;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Ipc;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Media;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Security.Tests;

public sealed class SecurityAndRelayTests
{
    [Fact]
    public void PasswordHasher_VerifiesCorrectPasswordAndRejectsWrongPassword()
    {
        var hasher = new Pbkdf2PasswordHasher();
        var hash = hasher.HashPassword("StrongPassphrase#2026");

        Assert.True(hasher.VerifyPassword("StrongPassphrase#2026", hash));
        Assert.False(hasher.VerifyPassword("WrongPassphrase", hash));
        Assert.False(hasher.VerifyPassword("StrongPassphrase#2026", "malformed-hash"));
    }

    [Fact]
    public void JwtTokenService_IssuesAndValidatesUserAndDeviceTokens_AndEnforcesIssuerAudienceAndExpiry()
    {
        var opts = new SecurityOptions
        {
            JwtIssuer = "IssuerA",
            JwtAudience = "AudienceA",
            AccessTokenLifetime = TimeSpan.FromMinutes(15)
        };
        var service = new JwtTokenService(opts, "server-only-signing-key-at-least-32-chars-long");
        var userId = Guid.NewGuid();
        var (token, _, _) = service.IssueUserToken(userId, "admin@remotedesktop.local", AppRoles.Administrator);

        var principal = service.ValidateToken(token);
        Assert.Equal("user", principal.FindFirst("participant_type")?.Value);
        Assert.True(principal.IsInRole(AppRoles.Administrator));

        var wrongIssuer = new JwtTokenService(
            new SecurityOptions { JwtIssuer = "WrongIssuer", JwtAudience = "AudienceA" },
            "server-only-signing-key-at-least-32-chars-long");
        Assert.ThrowsAny<SecurityTokenException>(() => wrongIssuer.ValidateToken(token));

        var wrongAudience = new JwtTokenService(
            new SecurityOptions { JwtIssuer = "IssuerA", JwtAudience = "WrongAudience" },
            "server-only-signing-key-at-least-32-chars-long");
        Assert.ThrowsAny<SecurityTokenException>(() => wrongAudience.ValidateToken(token));

        var expiredOpts = new SecurityOptions
        {
            JwtIssuer = "IssuerA",
            JwtAudience = "AudienceA",
            AccessTokenLifetime = TimeSpan.FromMinutes(-5)
        };
        var expiredService = new JwtTokenService(expiredOpts, "server-only-signing-key-at-least-32-chars-long");
        var (expiredToken, _, _) = expiredService.IssueUserToken(userId, "admin@remotedesktop.local", AppRoles.Administrator);
        Assert.Throws<SecurityTokenExpiredException>(() => service.ValidateToken(expiredToken));

        // Legacy/invalid roles cannot be issued user tokens
        Assert.Throws<ArgumentException>(() => service.IssueUserToken(userId, "bad@remotedesktop.local", "Operator"));
        Assert.Throws<ArgumentException>(() => service.IssueUserToken(userId, "bad@remotedesktop.local", "Viewer"));

        // Host device tokens emit canonical Host role
        var (devToken, _, _) = service.IssueDeviceToken(Guid.NewGuid(), "HOST-01", "fp-host-1");
        var devPrincipal = service.ValidateToken(devToken);
        Assert.True(devPrincipal.IsInRole(AppRoles.Host));
    }

    [Fact]
    public void DeviceIdentityService_VerifiesValidEcdsaSignatureAndRejectsTamperedNonceOrInvalidKey()
    {
        var identity = new DeviceIdentityService();
        var (pub, priv, fp) = identity.CreateDeviceKeyPair();
        var nonce = RandomNumberGenerator.GetBytes(32);
        var sig = identity.SignChallenge(priv, nonce);

        Assert.False(string.IsNullOrWhiteSpace(fp));
        Assert.True(identity.IsValidEcdsaPublicKey(pub));
        Assert.False(identity.IsValidEcdsaPublicKey(Convert.ToBase64String(new byte[32])));
        Assert.True(identity.VerifyChallengeSignature(pub, nonce, sig));

        nonce[0] ^= 0xFF;
        Assert.False(identity.VerifyChallengeSignature(pub, nonce, sig));
    }

    [Fact]
    public void SessionAuthorisation_EnforcesApprovalRevocationDualUnattendedConsentAndRoles()
    {
        var auth = new SessionAuthorisationService();

        Assert.False(auth.CanInitiateSession(true, true, false, false, false, DevicePermission.ViewScreen, true));
        Assert.False(auth.CanInitiateSession(false, false, false, false, false, DevicePermission.ViewScreen, true));
        Assert.False(auth.CanInitiateSession(true, false, false, false, false, DevicePermission.None, false));
        Assert.False(auth.CanInitiateSession(true, false, true, false, true, DevicePermission.ViewScreen, false));
        Assert.False(auth.CanInitiateSession(true, false, true, true, false, DevicePermission.ViewScreen, false));
        Assert.True(auth.CanInitiateSession(true, false, true, true, true, DevicePermission.ViewScreen, false));

        // Obsolete/unknown roles (Viewer, Operator, Technician) receive zero permissions
        Assert.Equal(DevicePermission.None, auth.ResolveEffectivePermissions("Viewer", DevicePermissionBundles.StandardRemoteControl, isDeviceOwner: false));
        Assert.Equal(DevicePermission.None, auth.ResolveEffectivePermissions("Operator", DevicePermissionBundles.StandardRemoteControl, isDeviceOwner: true));

        // Host consent ceiling clamps permissions so neither Controller nor Administrator can exceed Host consent
        var clampedPerms = auth.ResolveEffectivePermissions(
            AppRoles.Controller,
            DevicePermissionBundles.StandardRemoteControl,
            isDeviceOwner: true,
            hasExplicitGrantRecord: true,
            hostConsentedCeiling: DevicePermission.ViewScreen);
        Assert.Equal(DevicePermission.ViewScreen, clampedPerms);

        // Explicit DevicePermission.None grant overrides implicit owner and admin permissions
        var explicitDenyOwner = auth.ResolveEffectivePermissions(
            AppRoles.Controller,
            DevicePermission.None,
            isDeviceOwner: true,
            hasExplicitGrantRecord: true);
        Assert.Equal(DevicePermission.None, explicitDenyOwner);

        var explicitDenyAdmin = auth.ResolveEffectivePermissions(
            AppRoles.Administrator,
            DevicePermission.None,
            isDeviceOwner: true,
            hasExplicitGrantRecord: true);
        Assert.Equal(DevicePermission.None, explicitDenyAdmin);

        // Even an Administrator without ViewScreen permission cannot initiate a capture session
        Assert.False(auth.CanInitiateSession(true, false, true, true, true, DevicePermission.None, callerIsAdmin: true));
    }

    [Fact]
    public void TotpService_GeneratesVerifiesAndProtectsSecrets()
    {
        var totp = new TotpService("server-only-signing-key-at-least-32-chars-long");
        var secret = totp.GenerateBase32Secret();
        var now = DateTimeOffset.UtcNow;
        var code = totp.ComputeCode(secret, now);

        Assert.Equal(6, code.Length);
        Assert.True(totp.VerifyCode(secret, code, now));
        Assert.True(totp.VerifyCode(secret, code, now.AddSeconds(25)));
        Assert.False(totp.VerifyCode(secret, "000000", now.AddMinutes(10)));

        var protectedSecret = totp.ProtectSecret(secret);
        Assert.NotEqual(secret, protectedSecret);
        Assert.Equal(secret, totp.UnprotectSecret(protectedSecret));

        var codes = totp.GenerateRecoveryCodes(8);
        Assert.Equal(8, codes.Count);
        Assert.Equal(8, codes.Distinct().Count());
        var firstHash = totp.HashRecoveryCode(codes[0]);
        var secondHash = totp.HashRecoveryCode(codes[0]);
        Assert.StartsWith("v2$", firstHash, StringComparison.Ordinal);
        Assert.NotEqual(firstHash, secondHash);
        Assert.True(totp.VerifyRecoveryCodeHash(codes[0], firstHash));
        Assert.True(totp.VerifyRecoveryCodeHash(codes[0].Replace("-", string.Empty).ToLowerInvariant(), firstHash));
        Assert.False(totp.VerifyRecoveryCodeHash("WRONG-CODE", firstHash));
    }

    [Fact]
    public void TurnCredentialProvider_ThrowsWhenUnconfiguredAndGeneratesHmacWhenConfigured()
    {
        var unconfigured = new TurnCredentialProvider(string.Empty, Array.Empty<string>());
        Assert.False(unconfigured.IsConfigured);
        Assert.Throws<InvalidOperationException>(() => unconfigured.GenerateEphemeralCredentials(Guid.NewGuid(), TimeSpan.FromMinutes(10)));

        var configured = new TurnCredentialProvider("0123456789abcdef0123456789abcdef", new[] { "turns:turn.example:5349?transport=tcp" });
        Assert.True(configured.IsConfigured);
        var creds = configured.GenerateEphemeralCredentials(Guid.NewGuid(), TimeSpan.FromMinutes(5));
        Assert.Equal("relay", creds.IceTransportPolicy);
        Assert.True(creds.RelayOnly);
        Assert.False(string.IsNullOrWhiteSpace(creds.Credential));
    }

    [Fact]
    public void RelayPolicy_RejectsDirectCandidatesAndNonRelayCandidatePairs()
    {
        Assert.False(TurnRelayConfiguration.IsCandidateAllowed("candidate:1 1 UDP 2122252543 192.168.1.50 54122 typ host", IceTransportPolicy.RelayOnly));
        Assert.False(TurnRelayConfiguration.IsCandidateAllowed("candidate:2 1 UDP 1686052607 203.0.113.10 54122 typ srflx", IceTransportPolicy.RelayOnly));
        Assert.False(TurnRelayConfiguration.IsCandidateAllowed("candidate:4 1 UDP 1686052607 203.0.113.10 54122 typ prflx", IceTransportPolicy.RelayOnly));
        Assert.True(TurnRelayConfiguration.IsCandidateAllowed("candidate:3 1 UDP 41885439 198.51.100.2 49152 typ relay", IceTransportPolicy.RelayOnly));

        var sessionId = Guid.NewGuid();
        var hostPair = new SelectedCandidatePairDto(sessionId, "host", "relay", "udp", "198.51.100.2:49152", "succeeded");
        Assert.False(TurnRelayConfiguration.VerifySelectedCandidatePair(hostPair, IceTransportPolicy.RelayOnly).IsRelayVerified);

        var remoteSrflxPair = new SelectedCandidatePairDto(sessionId, "relay", "srflx", "udp", "198.51.100.2:49152", "succeeded");
        Assert.False(TurnRelayConfiguration.VerifySelectedCandidatePair(remoteSrflxPair, IceTransportPolicy.RelayOnly).IsRelayVerified);

        var validRelayPair = new SelectedCandidatePairDto(sessionId, "relay", "relay", "udp", "198.51.100.2:49152", "succeeded");
        Assert.True(TurnRelayConfiguration.VerifySelectedCandidatePair(validRelayPair, IceTransportPolicy.RelayOnly).IsRelayVerified);
    }

    [Fact]
    public void IceTransportPolicyAll_AllowsDirectStunAndRelayCandidates_AndRejectsMalformedCandidates()
    {
        Assert.True(TurnRelayConfiguration.IsCandidateAllowed("candidate:1 1 UDP 2122252543 192.168.1.50 54122 typ host", IceTransportPolicy.All));
        Assert.True(TurnRelayConfiguration.IsCandidateAllowed("candidate:2 1 UDP 1686052607 203.0.113.10 54122 typ srflx raddr 192.168.1.50 rport 54122", IceTransportPolicy.All));
        Assert.True(TurnRelayConfiguration.IsCandidateAllowed("candidate:3 1 UDP 41885439 198.51.100.2 49152 typ relay raddr 203.0.113.10 rport 54122", IceTransportPolicy.All));
        Assert.False(TurnRelayConfiguration.IsCandidateAllowed("candidate:4 1 UDP 12345 192.168.1.50 54122 typ invalid", IceTransportPolicy.All));
        Assert.False(TurnRelayConfiguration.IsCandidateAllowed("   ", IceTransportPolicy.All));

        var sessionId = Guid.NewGuid();
        Assert.True(TurnRelayConfiguration.VerifySelectedCandidatePair(
            new SelectedCandidatePairDto(sessionId, "host", "host", "udp", string.Empty, "succeeded"),
            IceTransportPolicy.All).IsRelayVerified);

        Assert.True(TurnRelayConfiguration.VerifySelectedCandidatePair(
            new SelectedCandidatePairDto(sessionId, "srflx", "srflx", "udp", string.Empty, "succeeded"),
            IceTransportPolicy.All).IsRelayVerified);

        Assert.False(TurnRelayConfiguration.VerifySelectedCandidatePair(
            new SelectedCandidatePairDto(sessionId, "relay", "srflx", "udp", string.Empty, "succeeded"),
            IceTransportPolicy.All).IsRelayVerified);

        Assert.True(TurnRelayConfiguration.VerifySelectedCandidatePair(
            new SelectedCandidatePairDto(sessionId, "relay", "relay", "tls", "turn.example:5349", "succeeded"),
            IceTransportPolicy.All).IsRelayVerified);
    }

    [Fact]
    public void UnimplementedInputInjector_ThrowsNotSupportedRatherThanReturningFakeTrue()
    {
        var injector = new UnimplementedInputInjector();
        Assert.False(injector.IsImplemented);
        Assert.Throws<UnauthorizedAccessException>(() => injector.InjectMouseMoveOrClick(10, 20, DevicePermission.ViewScreen));
        Assert.Throws<NotSupportedException>(() => injector.InjectMouseMoveOrClick(10, 20, DevicePermission.ControlMouse));
    }

    [Fact]
    public async Task AgentIpcProtocol_ValidatesSignedEnvelopes_RejectsTamperingReplayAndOversizedFrames()
    {
        const string secret = "super-secret-ipc-key-with-at-least-32-bytes";
        var challengeNonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var proof = AgentIpcProtocol.ComputeHelloProof(secret, challengeNonce, 1234, 1, "desktop-user");
        var hello = new AgentHelloPayload(1234, 1, "desktop-user", proof, false, false, false, challengeNonce, "C:\\Program Files\\RemoteDesktop\\Host\\RemoteDesktop.Host.Agent.exe");

        Assert.True(AgentIpcProtocol.VerifyHelloProof(secret, challengeNonce, hello));
        Assert.False(AgentIpcProtocol.VerifyHelloProof(secret, "wrong-nonce", hello));

        var validEnv = AgentIpcProtocol.CreateSignedEnvelope(AgentIpcMessageType.AgentHello, hello, secret, sequenceNumber: 1);
        Assert.True(AgentIpcProtocol.ValidateSignedEnvelope(validEnv, secret, expectedMinSequence: 1, out _));

        // Replay sequence check
        Assert.False(AgentIpcProtocol.ValidateSignedEnvelope(validEnv, secret, expectedMinSequence: 2, out _));

        // Tampered payload check
        var tampered = validEnv with { PayloadJson = "{}" };
        Assert.False(AgentIpcProtocol.ValidateSignedEnvelope(tampered, secret, expectedMinSequence: 1, out _));

        // Unsupported protocol version
        var badVersion = validEnv with { ProtocolVersion = 99 };
        Assert.False(AgentIpcProtocol.ValidateSignedEnvelope(badVersion, secret, expectedMinSequence: 1, out _));

        // Oversized frame rejection
        await using var ms = new MemoryStream();
        var oversizedPrefix = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(oversizedPrefix, AgentIpcProtocol.MaxFrameBytes + 1);
        await ms.WriteAsync(oversizedPrefix);
        ms.Position = 0;
        await Assert.ThrowsAsync<InvalidDataException>(() => AgentIpcProtocol.ReadEnvelopeAsync(ms, CancellationToken.None));
    }

    [Fact]
    public async Task CaptureManager_FallsBackToSecondaryProvider_HandlesLockedSession_AndRespectsCancellation()
    {
        var failingProvider = new StubScreenCapture("PrimaryFailing", supported: true, failInit: true);
        var workingProvider = new StubScreenCapture("SecondaryWorking", supported: true, failInit: false);
        var manager = new CaptureManager(new[] { failingProvider, workingProvider });

        await using var selected = await manager.SelectCaptureProviderAsync(new CaptureOptions(0, TargetFps: 15), CancellationToken.None);
        Assert.Equal("SecondaryWorking", selected.ProviderName);

        var frame = await selected.CaptureNextFrameAsync(CancellationToken.None);
        Assert.NotNull(frame);
        Assert.Equal(1920, frame!.Width);
        Assert.Equal(1080, frame.Height);

        using var cts = new CancellationTokenSource();
        var lockReportingProvider = new StubScreenCapture("LockReporter", supported: true, failInit: false, throwSessionUnavailable: true);
        var lockManager = new CaptureManager(new[] { lockReportingProvider });
        CaptureDiagnostics? observedDiag = null;
        await lockManager.RunCaptureLoopAsync(
            new CaptureOptions(0, TargetFps: 10),
            (_, _, _) => Task.CompletedTask,
            diag =>
            {
                observedDiag = diag;
                if (diag.IsSessionUnavailable)
                    cts.Cancel();
            },
            cts.Token);

        Assert.NotNull(observedDiag);
        Assert.True(observedDiag!.IsSessionUnavailable);
    }

    [Fact]
    public async Task CaptureManager_PreservesSessionUnavailableException_AndDisposesFailedProviders()
    {
        var genericFailure = new StubScreenCapture("PrimaryGenericFail", supported: true, failInit: true);
        var lockedDesktop = new StubScreenCapture("SecondaryLocked", supported: true, failInit: false, throwUnavailableOnInit: true);
        var manager = new CaptureManager(new[] { genericFailure, lockedDesktop });

        await Assert.ThrowsAsync<CaptureSessionUnavailableException>(() =>
            manager.SelectCaptureProviderAsync(new CaptureOptions(0, TargetFps: 10), CancellationToken.None));

        Assert.True(genericFailure.Disposed);
        Assert.True(lockedDesktop.Disposed);
    }

    [Fact]
    public async Task CaptureManager_HandlesResolutionChanges_MonitorRemovalReinit_AndCancellationDuringBackoff()
    {
        var dynamicProvider = new DynamicTopologyStubCapture();
        var manager = new CaptureManager(new[] { dynamicProvider });
        var frames = new List<VideoFrame>();
        var statuses = new List<string>();
        using var cts = new CancellationTokenSource();

        await manager.RunCaptureLoopAsync(
            new CaptureOptions(MonitorIndex: 1, TargetFps: 30),
            (frame, _, _) =>
            {
                frames.Add(frame);
                if (frames.Count >= 3)
                    cts.Cancel();
                return Task.CompletedTask;
            },
            diag => statuses.Add(diag.Status),
            cts.Token);

        Assert.Contains(frames, f => f.Width == 1920 && f.Height == 1080);
        Assert.Contains(frames, f => f.Width == 2560 && f.Height == 1440 && f.ResolutionChanged);
        Assert.Contains("Reinitializing", statuses);
        Assert.True(dynamicProvider.DisposeCount >= 2);

        // Verify cancelling during CaptureManager's backoff delay completes cleanly without throwing
        var alwaysFailing = new StubScreenCapture("AlwaysFailing", supported: true, failInit: true);
        var failManager = new CaptureManager(new[] { alwaysFailing });
        using var backoffCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        await failManager.RunCaptureLoopAsync(
            new CaptureOptions(0, 10),
            (_, _, _) => Task.CompletedTask,
            null,
            backoffCts.Token);
    }

    private sealed class DynamicTopologyStubCapture : IScreenCapture
    {
        private int _step;
        private int _monitorIndex = 1;
        private int _width = 1920;
        private int _height = 1080;
        public int DisposeCount { get; private set; }

        public string ProviderName => "DynamicStub";
        public bool IsSupported() => true;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => new[] { new MonitorInfo(0, "DISPLAY1", 0, 0, _width, _height, true, 1) };

        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken)
        {
            _monitorIndex = _step >= 2 ? 0 : monitorIndex;
            return Task.CompletedTask;
        }

        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
        {
            _step++;
            if (_step == 1)
            {
                return Task.FromResult<VideoFrame?>(new VideoFrame(1920, 1080, 10, new byte[64], 64, _monitorIndex, false));
            }
            if (_step == 2)
            {
                // Simulate unlocked monitor removal forcing reinitialization onto remaining monitor
                throw new InvalidOperationException("Monitor capture item closed due to display removal.");
            }
            _width = 2560;
            _height = 1440;
            return Task.FromResult<VideoFrame?>(new VideoFrame(2560, 1440, 20, new byte[64], 64, 0, ResolutionChanged: true));
        }

        public CaptureDiagnostics GetDiagnostics() => new(ProviderName, _monitorIndex, _width, _height, _step, 30, "Capturing", null, false);

        public ValueTask DisposeAsync()
        {
            DisposeCount++;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class StubScreenCapture : IScreenCapture
    {
        private readonly bool _supported;
        private readonly bool _failInit;
        private readonly bool _throwSessionUnavailable;
        private readonly bool _throwUnavailableOnInit;

        public StubScreenCapture(
            string name,
            bool supported,
            bool failInit,
            bool throwSessionUnavailable = false,
            bool throwUnavailableOnInit = false)
        {
            ProviderName = name;
            _supported = supported;
            _failInit = failInit;
            _throwSessionUnavailable = throwSessionUnavailable;
            _throwUnavailableOnInit = throwUnavailableOnInit;
        }

        public bool Disposed { get; private set; }
        public string ProviderName { get; }
        public bool IsSupported() => _supported;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => new[] { new MonitorInfo(0, "DISPLAY1", 0, 0, 1920, 1080, true, 1) };

        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken)
        {
            if (_throwUnavailableOnInit) throw new CaptureSessionUnavailableException("Simulated locked desktop during init");
            if (_failInit) throw new InvalidOperationException("Simulated WGC init failure");
            return Task.CompletedTask;
        }

        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
        {
            if (_throwSessionUnavailable)
                throw new CaptureSessionUnavailableException("Simulated locked desktop");

            return Task.FromResult<VideoFrame?>(new VideoFrame(1920, 1080, 100, new byte[1920 * 1080 * 4]));
        }

        public CaptureDiagnostics GetDiagnostics() => new(ProviderName, 0, 1920, 1080, 1, 10, "Capturing", null, false);
        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }
}
