export type LiveConnectionState =
  | 'Connected'
  | 'Connecting'
  | 'Disconnected'
  | 'ServerUnavailable'
  | 'NetworkUnavailable'
  | 'AccessRevoked'
  | 'Unknown';

export type BadgeTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

export interface LiveConnectionStatusSnapshot {
  state: LiveConnectionState;
  label: string;
  detail: string;
  tone: BadgeTone;
  showOverviewBanner: boolean;
  overviewBannerTitle: string;
  overviewBannerMessage: string;
}

export interface LiveConnectionEvaluationInput {
  isSignedIn: boolean;
  isBrowserOnline: boolean;
  signalRState: 'Connected' | 'Connecting' | 'Reconnecting' | 'Disconnected' | 'Error';
  hasCompletedInitialProbe: boolean;
  lastProbeSucceeded: boolean;
  lastProbeWasNetworkError: boolean;
  lastProbeDatabaseConnected: boolean;
  lastProbeError?: string | null;
  lastVerifiedHeartbeatMs: number | null;
  nowMs: number;
  controllerTrustStatus?: string | null;
  userDisabled?: boolean;
  revocationReason?: string | null;
  staleHeartbeatThresholdMs?: number;
}

export const DEFAULT_STALE_HEARTBEAT_MS = 40_000;

export function evaluateLiveConnectionStatus(input: LiveConnectionEvaluationInput): LiveConnectionStatusSnapshot {
  if (!input.isSignedIn) {
    return {
      state: 'Disconnected',
      label: 'Disconnected',
      detail: 'Sign in to connect to the Leo Connect server.',
      tone: 'neutral',
      showOverviewBanner: false,
      overviewBannerTitle: '',
      overviewBannerMessage: ''
    };
  }

  if (!input.isBrowserOnline || (!input.lastProbeSucceeded && input.lastProbeWasNetworkError)) {
    return {
      state: 'NetworkUnavailable',
      label: 'Network unavailable',
      detail: 'Your browser appears to be offline. Waiting for connectivity to recover.',
      tone: 'danger',
      showOverviewBanner: true,
      overviewBannerTitle: 'Network unavailable',
      overviewBannerMessage:
        'Internet connectivity is currently unavailable. Leo Connect will reconnect automatically once your network returns.'
    };
  }

  const isRevoked =
    input.userDisabled === true ||
    (input.controllerTrustStatus ?? '').toLowerCase() === 'revoked';

  if (isRevoked) {
    const reason = input.revocationReason ? ` (${input.revocationReason})` : '';
    return {
      state: 'AccessRevoked',
      label: 'Access revoked',
      detail: input.userDisabled
        ? 'Your account has been disabled by an administrator.'
        : `Workstation access has been revoked${reason}.`,
      tone: 'danger',
      showOverviewBanner: true,
      overviewBannerTitle: 'Access revoked',
      overviewBannerMessage: input.userDisabled
        ? 'This account is currently disabled. Contact an administrator to restore access.'
        : 'Remote control access has been revoked for this workstation. Contact an administrator to restore access.'
    };
  }

  const staleThreshold = input.staleHeartbeatThresholdMs ?? DEFAULT_STALE_HEARTBEAT_MS;
  const heartbeatIsStale =
    input.lastVerifiedHeartbeatMs !== null &&
    input.nowMs - input.lastVerifiedHeartbeatMs > staleThreshold;

  if (
    input.hasCompletedInitialProbe &&
    (!input.lastProbeSucceeded || !input.lastProbeDatabaseConnected || heartbeatIsStale)
  ) {
    const reason =
      input.lastProbeSucceeded && !input.lastProbeDatabaseConnected
        ? 'The Leo Connect server reported a database readiness issue.'
        : heartbeatIsStale
          ? 'No recent server heartbeat has been confirmed.'
          : input.lastProbeError || 'Unable to reach the Leo Connect server.';

    return {
      state: 'ServerUnavailable',
      label: 'Server unavailable',
      detail: reason,
      tone: 'danger',
      showOverviewBanner: true,
      overviewBannerTitle: 'Server unavailable',
      overviewBannerMessage: `${reason} Check Help & Diagnostics for details.`
    };
  }

  if (
    !input.hasCompletedInitialProbe ||
    input.signalRState === 'Connecting' ||
    input.signalRState === 'Reconnecting'
  ) {
    return {
      state: 'Connecting',
      label: 'Connecting…',
      detail: 'Verifying live connection with the Leo Connect server…',
      tone: 'warning',
      showOverviewBanner: false,
      overviewBannerTitle: '',
      overviewBannerMessage: ''
    };
  }

  if (input.lastProbeSucceeded && input.lastProbeDatabaseConnected && input.signalRState === 'Connected') {
    const verifiedAt = input.lastVerifiedHeartbeatMs
      ? new Date(input.lastVerifiedHeartbeatMs).toLocaleTimeString()
      : null;
    return {
      state: 'Connected',
      label: 'Connected',
      detail: verifiedAt ? `Verified server heartbeat at ${verifiedAt}.` : 'Connected to Leo Connect server.',
      tone: 'success',
      showOverviewBanner: false,
      overviewBannerTitle: '',
      overviewBannerMessage: ''
    };
  }

  if (input.signalRState === 'Disconnected' || input.signalRState === 'Error') {
    return {
      state: 'Disconnected',
      label: 'Disconnected',
      detail: 'Live updates channel is disconnected. Select Refresh to reconnect.',
      tone: 'neutral',
      showOverviewBanner: false,
      overviewBannerTitle: '',
      overviewBannerMessage: ''
    };
  }

  return {
    state: 'Unknown',
    label: 'Status unknown',
    detail: 'Connection state could not be determined yet.',
    tone: 'neutral',
    showOverviewBanner: false,
    overviewBannerTitle: '',
    overviewBannerMessage: ''
  };
}
