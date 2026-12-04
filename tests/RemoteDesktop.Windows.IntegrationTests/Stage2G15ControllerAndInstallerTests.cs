using System.Runtime.Versioning;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;
using RemoteDesktop.Media;
using RemoteDesktop.Media.WebRtc;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class Stage2G15ControllerAndInstallerTests
{
    [Fact]
    [Trait("Category", "Stage2G15")]
    public void ControllerTransportHudFormatting_HidesRelayAddressForControllers_WhileAdminRetainsRelayDetails()
    {
        var turnSnapshot = new ControllerMediaDiagnosticsSnapshot(
            SessionId: Guid.NewGuid(),
            ConnectionState: "connected",
            IcePolicy: IceTransportPolicy.All,
            SelectedLocalCandidateType: "relay",
            SelectedRemoteCandidateType: "relay",
            SelectedTransportProtocol: "tls",
            VideoWidth: 1920,
            VideoHeight: 1080,
            RtpFramesReceived: 120,
            FramesDecoded: 120,
            FramesRendered: 118,
            FramesDropped: 2,
            DecodeErrors: 0,
            DecodedFps: 30,
            RenderedFps: 30,
            EstimatedBitrateKbps: 1800,
            DecodeProcessingMs: 4.2,
            EndToEndLatencyMs: 62.0,
            EndToEndMediaVerified: true,
            LastError: null,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            SelectedRelayServerAddress: "203.0.113.55:5349",
            MeasuredRttMs: 48.5,
            MeasuredPacketLossPercent: 0.2);

        var controllerText = ControllerAdminViewModel.FormatTransportCandidateSummary(turnSnapshot, includeRelayAddress: false);
        Assert.Equal("TURN Relay (tls)", controllerText);
        Assert.DoesNotContain("203.0.113.55", controllerText, StringComparison.Ordinal);
        Assert.DoesNotContain("5349", controllerText, StringComparison.Ordinal);

        var adminText = ControllerAdminViewModel.FormatTransportCandidateSummary(turnSnapshot, includeRelayAddress: true);
        Assert.Contains("TURN Relay", adminText, StringComparison.Ordinal);
        Assert.Contains("203.0.113.55:5349", adminText, StringComparison.Ordinal);

        var directSnapshot = turnSnapshot with
        {
            SelectedLocalCandidateType = "srflx",
            SelectedRemoteCandidateType = "srflx",
            SelectedTransportProtocol = "udp",
            SelectedRelayServerAddress = null
        };
        Assert.Equal("Direct WebRTC (udp)", ControllerAdminViewModel.FormatTransportCandidateSummary(directSnapshot, includeRelayAddress: false));
    }

    [Fact]
    [Trait("Category", "Stage2G15")]
    public void AuditSecretRedactor_RedactsIpv4AndIpv6AddressesForNonAdminDisplays()
    {
        const string input = "Peer 198.51.100.77 and private 192.168.1.44 and ipv6 2001:db8:85a3::8a2e:370:7334 connected.";
        Assert.True(AuditSecretRedactor.ContainsIpAddress(input));

        var redacted = AuditSecretRedactor.RedactIpAddresses(input);
        Assert.False(AuditSecretRedactor.ContainsIpAddress(redacted));
        Assert.DoesNotContain("198.51.100.77", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.1.44", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("2001:db8", redacted, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Category", "Stage2G15")]
    public void FirstRunWizardState_SupportsControllerActivationKeyMode_AndRequiresExplicitServerUrl()
    {
        var state = new FirstRunWizardState();
        Assert.False(state.TryAdvance(out var missingUrlErr));
        Assert.Contains("https://", missingUrlErr, StringComparison.OrdinalIgnoreCase);

        state.ServerUrl = "https://rdp.pilot.example/";
        Assert.True(state.TryAdvance(out _));
        Assert.Equal("https://rdp.pilot.example", state.ServerUrl);
        Assert.Equal(1, state.StepIndex);

        state.AccountMode = SetupAccountMode.ActivateControllerAccount;
        Assert.Equal("Activate Your Controller Account", state.CurrentStepTitle);
        Assert.False(state.TryAdvance(out var notActivatedErr));
        Assert.Contains("activation key", notActivatedErr, StringComparison.OrdinalIgnoreCase);

        state.IsSignedInOrRegistered = true;
        Assert.True(state.TryAdvance(out _));
        Assert.Equal(2, state.StepIndex);
    }
}
