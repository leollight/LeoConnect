using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Input;

namespace RemoteDesktop.Backend.Hubs;

[Authorize]
public sealed class SignallingHub : Hub
{
    public const string ControlPlaneGroup = "control-plane-observers";

    private const int MaxSdpBytes = 65_536;
    private const int MaxCandidateBytes = 4_096;
    private const int MaxPreviewBase64Bytes = 160_000;

    private readonly ISessionParticipantAuthorizer _authorizer;
    private readonly SignallingConnectionTracker _tracker;
    private readonly ApplicationDbContext _db;
    private readonly ControlPlaneNotifier _notifier;

    public SignallingHub(
        ISessionParticipantAuthorizer authorizer,
        SignallingConnectionTracker tracker,
        ApplicationDbContext db,
        ControlPlaneNotifier notifier)
    {
        _authorizer = authorizer;
        _tracker = tracker;
        _db = db;
        _notifier = notifier;
    }

    public static string SessionGroupName(Guid sessionId) => $"session-{sessionId:N}";
    public static string DeviceGroupName(Guid deviceId) => $"device-{deviceId:N}";

    public override async Task OnConnectedAsync()
    {
        var participantType = Context.User?.FindFirst("participant_type")?.Value;
        if (string.Equals(participantType, "device", StringComparison.OrdinalIgnoreCase))
        {
            var (isValid, failureReason) = await _authorizer.VerifyActiveDeviceCredentialAsync(Context.User, Context.ConnectionAborted);
            if (!isValid)
            {
                Context.Abort();
                throw new HubException($"Device connection rejected: {failureReason}");
            }

            var callerContext = Context;
            var deviceIdStr = callerContext.User?.FindFirst("device_id")?.Value;
            var fpClaim = callerContext.User?.FindFirst("device_fingerprint")?.Value ?? string.Empty;
            var jti = callerContext.User?.FindFirst("jti")?.Value;
            if (Guid.TryParse(deviceIdStr, out var deviceId) && deviceId != Guid.Empty)
            {
                var now = DateTimeOffset.UtcNow;
                _tracker.RegisterDeviceConnection(deviceId, callerContext.ConnectionId, fpClaim, jti, () => callerContext.Abort());
                _tracker.RecordDeviceHubConnected(deviceId, now);
                await Groups.AddToGroupAsync(callerContext.ConnectionId, DeviceGroupName(deviceId));

                try
                {
                    var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == deviceId, Context.ConnectionAborted);
                    if (device is not null && device.IsApproved && !device.IsRevoked)
                    {
                        var wasOffline = device.Status is DeviceStatus.Offline or DeviceStatus.Unreachable or DeviceStatus.Sleeping or DeviceStatus.Reconnecting;
                        device.LastSeenAt = now;
                        device.LastOnlineAt = now;
                        if (wasOffline)
                        {
                            device.Status = DeviceStatus.Online;
                            device.ReconnectedAt = now;
                        }
                        await _db.SaveChangesAsync(Context.ConnectionAborted);
                        await _notifier.NotifyDeviceUpdatedAsync(
                            EntityMappers.ToDto(device, presence: _tracker.GetDevicePresence(deviceId)),
                            Context.ConnectionAborted);
                    }
                }
                catch
                {
                    // Best-effort live presence update on hub connect.
                }
            }
        }

        await base.OnConnectedAsync();
    }

    public async Task SubscribeControlEvents()
    {
        var participantType = Context.User?.FindFirst("participant_type")?.Value;
        if (!string.Equals(participantType, "user", StringComparison.OrdinalIgnoreCase)
            || Context.User?.IsInRole(AppRoles.Administrator) != true)
        {
            throw new HubException("Only the authenticated Administrator may subscribe to global dashboard control events.");
        }

        await Groups.AddToGroupAsync(Context.ConnectionId, ControlPlaneGroup);
    }

    public async Task JoinSessionChannel(Guid sessionId)
    {
        if (sessionId == Guid.Empty)
            throw new HubException("Invalid session identifier.");

        await EnsureDeviceConnectionValidAsync();

        var verification = await _authorizer.VerifyParticipantAsync(Context.User, sessionId, Context.ConnectionAborted);
        if (!verification.IsAuthorised)
        {
            throw new HubException($"Session channel access denied: {verification.FailureReason}");
        }

        _tracker.RegisterMembership(Context.ConnectionId, sessionId, verification.ParticipantRole);
        await Groups.AddToGroupAsync(Context.ConnectionId, SessionGroupName(sessionId));
    }

    public async Task LeaveSessionChannel(Guid sessionId)
    {
        await EnsureDeviceConnectionValidAsync();

        if (sessionId == Guid.Empty)
            return;

        _tracker.RemoveSessionMembership(Context.ConnectionId, sessionId);
        await Groups.RemoveFromGroupAsync(Context.ConnectionId, SessionGroupName(sessionId));
    }

    public async Task ForwardOffer(OfferDto offer)
    {
        if (offer is null || !IsValidSdpPayload(offer.Sdp))
            throw new HubException("Offer SDP is missing, malformed, or exceeds size limit.");

        await EnsureActiveMembershipAsync(offer.SessionId);
        await Clients.OthersInGroup(SessionGroupName(offer.SessionId))
            .SendAsync("ReceiveOffer", offer);
    }

    public async Task ForwardAnswer(AnswerDto answer)
    {
        if (answer is null || !IsValidSdpPayload(answer.Sdp))
            throw new HubException("Answer SDP is missing, malformed, or exceeds size limit.");

        await EnsureActiveMembershipAsync(answer.SessionId);
        await Clients.OthersInGroup(SessionGroupName(answer.SessionId))
            .SendAsync("ReceiveAnswer", answer);
    }

    public async Task ForwardIceCandidate(IceCandidateDto candidate)
    {
        if (candidate is null
            || candidate.SdpMLineIndex < 0
            || string.IsNullOrWhiteSpace(candidate.Candidate)
            || candidate.Candidate.Length > MaxCandidateBytes
            || !candidate.Candidate.TrimStart().StartsWith("candidate:", StringComparison.OrdinalIgnoreCase))
        {
            throw new HubException("ICE candidate is missing, malformed, or exceeds size limit.");
        }

        var verification = await EnsureActiveMembershipAsync(candidate.SessionId);
        var policy = verification.RelayOnlyEnforced ? IceTransportPolicy.RelayOnly : IceTransportPolicy.All;

        if (!TurnRelayConfiguration.IsCandidateAllowed(candidate.Candidate, policy))
        {
            throw new HubException(policy == IceTransportPolicy.RelayOnly
                ? "Non-relay ICE candidates are rejected by relay-only policy."
                : "ICE candidate contains an unsupported or malformed candidate type.");
        }

        await Clients.OthersInGroup(SessionGroupName(candidate.SessionId))
            .SendAsync("ReceiveIceCandidate", candidate);
    }

    public async Task<RelayVerificationResultDto> VerifySelectedCandidatePair(SelectedCandidatePairDto pair)
    {
        if (pair is null)
            throw new HubException("Candidate pair is required.");

        var verification = await EnsureActiveMembershipAsync(pair.SessionId);
        var policy = verification.RelayOnlyEnforced ? IceTransportPolicy.RelayOnly : IceTransportPolicy.All;

        var result = TurnRelayConfiguration.VerifySelectedCandidatePair(pair, policy);
        if (!result.IsRelayVerified)
        {
            throw new HubException(result.Reason);
        }

        return result;
    }

    public async Task RequestIceRestart(IceRestartRequestDto request)
    {
        if (request is null
            || request.SessionId == Guid.Empty
            || string.IsNullOrWhiteSpace(request.Reason)
            || request.Reason.Length > 256)
        {
            throw new HubException("ICE restart request is missing a valid session identifier or reason.");
        }

        await EnsureActiveMembershipAsync(request.SessionId);
        await Clients.OthersInGroup(SessionGroupName(request.SessionId))
            .SendAsync("ReceiveIceRestart", request);
    }

    public async Task ReportWebRtcNegotiationState(WebRtcNegotiationStateDto state)
    {
        if (state is null
            || state.SessionId == Guid.Empty
            || string.IsNullOrWhiteSpace(state.Phase)
            || state.Phase.Length > 64)
        {
            throw new HubException("WebRTC negotiation state report is invalid.");
        }

        await EnsureActiveMembershipAsync(state.SessionId);
        await Clients.OthersInGroup(SessionGroupName(state.SessionId))
            .SendAsync("ReceiveWebRtcNegotiationState", state);
    }

    public async Task ReportControllerMediaAcknowledgement(ControllerMediaAcknowledgementDto ack)
    {
        if (ack is null
            || ack.SessionId == Guid.Empty
            || ack.FramesReceived < 0
            || ack.FramesDecoded < 0
            || ack.FramesRendered < 0
            || ack.FramesDropped < 0
            || ack.VideoWidth is < 0 or > 16384
            || ack.VideoHeight is < 0 or > 16384
            || string.IsNullOrWhiteSpace(ack.ConnectionState)
            || ack.ConnectionState.Length > 64
            || (ack.SelectedCandidateType is not null && ack.SelectedCandidateType.Length > 32)
            || !IsOptionalMetricValid(ack.DecodeProcessingMs, max: 60_000)
            || !IsOptionalMetricValid(ack.PacketLossPercent, max: 100)
            || !IsOptionalMetricValid(ack.RttMs, max: 60_000))
        {
            throw new HubException("Controller media acknowledgement payload is invalid.");
        }

        if (ack.EndToEndMediaVerified && (ack.FramesDecoded <= 0 || ack.FramesRendered <= 0))
        {
            throw new HubException("EndToEndMediaVerified cannot be true without decoded and rendered frames.");
        }

        var verification = await EnsureActiveMembershipAsync(ack.SessionId);
        if (!string.Equals(verification.ParticipantRole, "ControllerUser", StringComparison.Ordinal))
        {
            throw new HubException("Only the authenticated Controller user may report decoded/rendered media acknowledgements.");
        }

        await Clients.OthersInGroup(SessionGroupName(ack.SessionId))
            .SendAsync("ReceiveControllerMediaAcknowledgement", ack);
    }

    public async Task ReportAdaptiveQualityStatus(AdaptiveQualityStatusDto status)
    {
        if (status is null
            || status.SessionId == Guid.Empty
            || status.TargetWidth is <= 0 or > 16384
            || status.TargetHeight is <= 0 or > 16384
            || status.TargetFps is <= 0 or > 240
            || status.TargetBitrateKbps is <= 0 or > 50_000
            || status.QuantizerIndex is < 0 or > 63
            || status.KeyFramesRequested < 0
            || status.IceRestartCount < 0
            || string.IsNullOrWhiteSpace(status.AdaptationReason)
            || status.AdaptationReason.Length > 256
            || !IsOptionalMetricValid(status.MeasuredEncodeMs, max: 60_000)
            || !IsOptionalMetricValid(status.MeasuredDecodeMs, max: 60_000)
            || !IsOptionalMetricValid(status.MeasuredRttMs, max: 60_000)
            || !IsOptionalMetricValid(status.MeasuredPacketLossPercent, max: 100))
        {
            throw new HubException("Adaptive quality status payload is invalid.");
        }

        var verification = await EnsureActiveMembershipAsync(status.SessionId);
        if (!string.Equals(verification.ParticipantRole, "HostDevice", StringComparison.Ordinal))
        {
            throw new HubException("Only the authenticated Host device may report adaptive quality status.");
        }

        await Clients.OthersInGroup(SessionGroupName(status.SessionId))
            .SendAsync("ReceiveAdaptiveQualityStatus", status);
    }

    public async Task ForwardRemoteInput(RemoteInputEventDto input)
    {
        if (!RemoteInputSessionGuard.TryValidatePayload(input, out var payloadError))
        {
            throw new HubException($"Remote input rejected: {payloadError}");
        }

        var verification = await EnsureActiveMembershipAsync(input.SessionId);
        if (!string.Equals(verification.ParticipantRole, "ControllerUser", StringComparison.Ordinal))
        {
            throw new HubException("Only the authenticated Controller user may transmit remote input.");
        }

        if (!RemoteInputSessionGuard.IsPermissionGrantedForEvent(input.Kind, verification.EffectivePermissions))
        {
            await RecordAuditedSecurityEventAsync(
                eventType: "InputPermissionDenied",
                verification: verification,
                sessionId: input.SessionId,
                summary: $"Denied remote input '{input.Kind}' for {verification.ActorIdentity}: insufficient permission ({verification.EffectivePermissions}).",
                throttleKey: $"deny-input:{input.SessionId}:{input.Kind}",
                cooldown: TimeSpan.FromSeconds(5));
            throw new HubException($"Remote input '{input.Kind}' denied: session lacks required Control permission.");
        }

        var exemptFromRateLimit = input.Kind is RemoteInputEventKind.KeyUp
            or RemoteInputEventKind.MouseButtonUp
            or RemoteInputEventKind.ReleaseAll;

        if (!_tracker.TryValidateAndRecordRemoteInput(
            input.SessionId,
            input.SequenceNumber,
            RemoteInputSessionGuard.DefaultMaxEventsPerSecond,
            exemptFromRateLimit,
            DateTimeOffset.UtcNow,
            out var seqError))
        {
            throw new HubException(seqError);
        }

        await Clients.OthersInGroup(SessionGroupName(input.SessionId))
            .SendAsync("ReceiveRemoteInput", input);
    }

    public async Task ReportRemoteControlState(RemoteControlStateDto state)
    {
        if (state is null || state.SessionId == Guid.Empty)
            throw new HubException("Remote control state payload is invalid.");

        var verification = await EnsureActiveMembershipAsync(state.SessionId);
        if (!string.Equals(verification.ParticipantRole, "ControllerUser", StringComparison.Ordinal))
            throw new HubException("Only the authenticated Controller user may report remote control state.");

        if (state.ControlActive &&
            (!verification.EffectivePermissions.HasFlag(DevicePermission.ControlMouse)
             && !verification.EffectivePermissions.HasFlag(DevicePermission.ControlKeyboard)))
        {
            await RecordAuditedSecurityEventAsync(
                "InputPermissionDenied",
                verification,
                state.SessionId,
                $"Denied activation of remote keyboard/mouse control for {verification.ActorIdentity}: permissions={verification.EffectivePermissions}.");
            throw new HubException("Remote control activation denied: ControlMouse/ControlKeyboard permission not granted.");
        }

        await RecordAuditedSecurityEventAsync(
            state.ControlActive ? "ControlSessionStarted" : "ControlSessionStopped",
            verification,
            state.SessionId,
            $"Controller {verification.ActorIdentity} set ControlActive={state.ControlActive}, AudioEnabled={state.AudioEnabled} (Permissions={verification.EffectivePermissions}).");

        await Clients.OthersInGroup(SessionGroupName(state.SessionId))
            .SendAsync("ReceiveRemoteControlState", state);
    }

    public async Task ReportRemoteInputDiagnostics(RemoteInputDiagnosticsDto diag)
    {
        if (diag is null
            || diag.SessionId == Guid.Empty
            || diag.InjectedEvents < 0
            || diag.RejectedEvents < 0
            || diag.HeldKeysCount < 0
            || diag.HeldMouseButtonsCount < 0
            || string.IsNullOrWhiteSpace(diag.Status)
            || diag.Status.Length > 128
            || (diag.LastError is not null && diag.LastError.Length > 512))
        {
            throw new HubException("Remote input diagnostics payload is invalid.");
        }

        var verification = await EnsureActiveMembershipAsync(diag.SessionId);
        if (!string.Equals(verification.ParticipantRole, "HostDevice", StringComparison.Ordinal))
            throw new HubException("Only the authenticated Host device may report remote input diagnostics.");

        await Clients.OthersInGroup(SessionGroupName(diag.SessionId))
            .SendAsync("ReceiveRemoteInputDiagnostics", diag);
    }

    public async Task RequestLocalHostSessionRevoke(SessionTerminationDto request)
    {
        if (request is null
            || request.SessionId == Guid.Empty
            || string.IsNullOrWhiteSpace(request.Reason)
            || request.Reason.Length > 256)
        {
            throw new HubException("Local session stop/revoke request is invalid.");
        }

        var verification = await EnsureActiveMembershipAsync(request.SessionId);
        if (!string.Equals(verification.ParticipantRole, "HostDevice", StringComparison.Ordinal))
            throw new HubException("Only the authenticated Host device may initiate local Host session revocation.");

        var session = await _db.Sessions.FirstOrDefaultAsync(s => s.Id == request.SessionId, Context.ConnectionAborted);
        if (session is not null && !SessionStateTransitions.IsTerminal(session.State))
        {
            var prev = session.State;
            var now = DateTimeOffset.UtcNow;
            var safeReason = request.Reason.Trim();
            session.State = SessionState.Revoked;
            session.EndedAt = now;
            session.EndReason = safeReason;

            _db.SessionEvents.Add(new SessionEventEntity
            {
                Id = Guid.NewGuid(),
                SessionId = session.Id,
                PreviousState = prev,
                NewState = SessionState.Revoked,
                ActorIdentity = verification.ActorIdentity,
                Note = safeReason,
                OccurredAt = now
            });

            var audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "LocalHostRevokedSession",
                ActorUserId = verification.ActorUserId,
                ActorEmail = verification.ActorIdentity,
                TargetDeviceId = session.HostDeviceId,
                SessionId = session.Id,
                Summary = $"Host '{verification.ActorIdentity}' initiated immediate local Stop & Revoke for session {session.Id}: {safeReason}",
                OccurredAt = now
            };
            _db.AuditEvents.Add(audit);
            await _db.SaveChangesAsync(Context.ConnectionAborted);

            _tracker.ClearRemoteInputState(session.Id);
            await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(session, verification.EffectivePermissions), Context.ConnectionAborted);
            await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), Context.ConnectionAborted);
            await _notifier.NotifySessionRevokedAsync(session.Id, safeReason, Context.ConnectionAborted);
        }
    }

    private async Task RecordAuditedSecurityEventAsync(
        string eventType,
        SessionParticipantVerification verification,
        Guid sessionId,
        string summary,
        string? throttleKey = null,
        TimeSpan? cooldown = null)
    {
        if (!string.IsNullOrWhiteSpace(throttleKey) && cooldown is TimeSpan cd &&
            !_tracker.ShouldRecordThrottledAudit(throttleKey, cd))
        {
            return;
        }

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = eventType,
            ActorUserId = verification.ActorUserId,
            ActorEmail = verification.ActorIdentity,
            TargetDeviceId = verification.TargetDeviceId == Guid.Empty ? null : verification.TargetDeviceId,
            SessionId = sessionId,
            Summary = summary,
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(Context.ConnectionAborted);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), Context.ConnectionAborted);
    }

    private static bool IsOptionalMetricValid(double? value, double max) =>
        value is null || (double.IsFinite(value.Value) && value.Value >= 0 && value.Value <= max);

    private static bool IsValidSdpPayload(string? sdp)
    {
        if (string.IsNullOrWhiteSpace(sdp) || sdp.Length > MaxSdpBytes || sdp.IndexOf('\0') >= 0)
            return false;

        return sdp.StartsWith("v=0", StringComparison.Ordinal)
            || sdp.Contains("\nv=0", StringComparison.Ordinal);
    }

    public async Task ForwardCapturedFrame(CaptureFramePreviewDto frame)
    {
        if (frame is null
            || frame.SessionId == Guid.Empty
            || frame.MonitorIndex < 0
            || frame.FrameNumber < 0
            || string.IsNullOrWhiteSpace(frame.ProviderName)
            || frame.ProviderName.Length > 64
            || frame.Width is <= 0 or > 16384
            || frame.Height is <= 0 or > 16384
            || string.IsNullOrWhiteSpace(frame.JpegBase64)
            || frame.JpegBase64.Length > MaxPreviewBase64Bytes)
        {
            throw new HubException("Captured frame preview is invalid or exceeds size limit.");
        }

        var verification = await EnsureActiveMembershipAsync(frame.SessionId);
        if (!string.Equals(verification.ParticipantRole, "HostDevice", StringComparison.Ordinal))
        {
            throw new HubException("Only the authenticated host device for this session may publish captured frames.");
        }

        await Clients.OthersInGroup(SessionGroupName(frame.SessionId))
            .SendAsync("ReceiveCapturedFrame", frame);
    }

    public async Task ForwardCaptureDiagnostics(CaptureDiagnosticsDto diagnostics)
    {
        if (diagnostics is null
            || diagnostics.SessionId == Guid.Empty
            || string.IsNullOrWhiteSpace(diagnostics.ProviderName)
            || diagnostics.ProviderName.Length > 64
            || diagnostics.Status.Length > 64
            || (diagnostics.LastError is not null && diagnostics.LastError.Length > 512))
        {
            throw new HubException("Capture diagnostics payload is invalid.");
        }

        var verification = await EnsureActiveMembershipAsync(diagnostics.SessionId);
        if (!string.Equals(verification.ParticipantRole, "HostDevice", StringComparison.Ordinal))
        {
            throw new HubException("Only the authenticated host device for this session may publish capture diagnostics.");
        }

        await Clients.OthersInGroup(SessionGroupName(diagnostics.SessionId))
            .SendAsync("ReceiveCaptureDiagnostics", diagnostics);
    }

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        _tracker.RemoveConnection(Context.ConnectionId);
        var deviceIdStr = Context.User?.FindFirst("device_id")?.Value;
        if (Guid.TryParse(deviceIdStr, out var deviceId) && deviceId != Guid.Empty)
        {
            _tracker.UnregisterDeviceConnection(deviceId, Context.ConnectionId);
            if (!_tracker.HasActiveDeviceConnection(deviceId))
            {
                var now = DateTimeOffset.UtcNow;
                _tracker.RecordDeviceHubDisconnected(deviceId, now);
                var presence = _tracker.GetDevicePresence(deviceId);
                var isSleeping = string.Equals(presence?.PowerState, "Suspend", StringComparison.OrdinalIgnoreCase);

                try
                {
                    var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == deviceId);
                    if (device is not null && device.IsApproved && !device.IsRevoked
                        && device.Status is DeviceStatus.Online or DeviceStatus.InSession or DeviceStatus.Reconnecting)
                    {
                        device.Status = isSleeping ? DeviceStatus.Sleeping : DeviceStatus.Unreachable;
                        device.LastDisconnectedAt = now;
                        device.LastSeenAt = now;

                        // Preserve active sessions in recoverable Disconnected state (bounded by StaleSessionCleanupService grace period)
                        var activeSessions = await _db.Sessions
                            .Where(s => s.HostDeviceId == deviceId
                                && (s.State == SessionState.Connected || s.State == SessionState.RelayConnecting))
                            .ToListAsync();

                        var reason = isSleeping
                            ? "Host laptop entered Windows Sleep/Suspend; preserving session for bounded wake recovery."
                            : "Host signalling connection dropped; preserving session for bounded network/wake recovery.";

                        foreach (var sess in activeSessions)
                        {
                            var prev = sess.State;
                            sess.State = SessionState.Disconnected;
                            sess.EndReason = reason;
                            _db.SessionEvents.Add(new SessionEventEntity
                            {
                                Id = Guid.NewGuid(),
                                SessionId = sess.Id,
                                PreviousState = prev,
                                NewState = SessionState.Disconnected,
                                ActorIdentity = "system:signalling-disconnect",
                                Note = reason,
                                OccurredAt = now
                            });
                        }

                        await _db.SaveChangesAsync();
                        await _notifier.NotifyDeviceUpdatedAsync(EntityMappers.ToDto(device, presence: presence), CancellationToken.None);

                        foreach (var sess in activeSessions)
                        {
                            await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(sess), CancellationToken.None);
                            await Clients.Group(SessionGroupName(sess.Id)).SendAsync(
                                "ReceiveWebRtcNegotiationState",
                                new WebRtcNegotiationStateDto(
                                    sess.Id,
                                    isSleeping ? "HostSleeping" : "HostUnreachable",
                                    sess.RelayOnlyEnforced ? "relay" : "all",
                                    sess.SelectedCandidateType,
                                    false,
                                    reason,
                                    now));
                        }
                    }
                }
                catch
                {
                    // Best-effort status/session update on unexpected disconnect.
                }
            }
        }

        await base.OnDisconnectedAsync(exception);
    }

    private async Task EnsureDeviceConnectionValidAsync()
    {
        if (_tracker.IsConnectionInvalidated(Context.ConnectionId))
        {
            Context.Abort();
            throw new HubException("Connection credential has been invalidated.");
        }

        var participantType = Context.User?.FindFirst("participant_type")?.Value;
        if (string.Equals(participantType, "device", StringComparison.OrdinalIgnoreCase))
        {
            var (isValid, failureReason) = await _authorizer.VerifyActiveDeviceCredentialAsync(Context.User, Context.ConnectionAborted);
            if (!isValid)
            {
                var deviceIdStr = Context.User?.FindFirst("device_id")?.Value;
                if (Guid.TryParse(deviceIdStr, out var deviceId) && deviceId != Guid.Empty)
                {
                    _tracker.UnregisterDeviceConnection(deviceId, Context.ConnectionId);
                }
                _tracker.RemoveConnection(Context.ConnectionId);
                Context.Abort();
                throw new HubException($"Device signalling rejected: {failureReason}");
            }
        }
    }

    private async Task<SessionParticipantVerification> EnsureActiveMembershipAsync(Guid sessionId)
    {
        await EnsureDeviceConnectionValidAsync();

        if (!_tracker.IsSessionMember(Context.ConnectionId, sessionId))
        {
            throw new HubException("Connection has not joined this session channel.");
        }

        var verification = await _authorizer.VerifyParticipantAsync(Context.User, sessionId, Context.ConnectionAborted);
        if (!verification.IsAuthorised)
        {
            _tracker.RemoveSessionMembership(Context.ConnectionId, sessionId);
            await Groups.RemoveFromGroupAsync(Context.ConnectionId, SessionGroupName(sessionId));
            throw new HubException($"Session signalling rejected: {verification.FailureReason}");
        }

        return verification;
    }
}
