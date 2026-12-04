import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it } from 'node:test';
import {
  DEFAULT_STALE_HEARTBEAT_MS,
  evaluateLiveConnectionStatus
} from '../src/utils/liveConnectionStatus.js';

describe('evaluateLiveConnectionStatus', () => {
  const now = 1_700_000_100_000;

  it('reports Disconnected when signed out', () => {
    const res = evaluateLiveConnectionStatus({
      isSignedIn: false,
      isBrowserOnline: true,
      signalRState: 'Disconnected',
      hasCompletedInitialProbe: false,
      lastProbeSucceeded: false,
      lastProbeWasNetworkError: false,
      lastProbeDatabaseConnected: false,
      lastVerifiedHeartbeatMs: null,
      nowMs: now
    });
    assert.equal(res.state, 'Disconnected');
    assert.equal(res.showOverviewBanner, false);
  });

  it('reports Connecting while initial authenticated probe is pending', () => {
    const res = evaluateLiveConnectionStatus({
      isSignedIn: true,
      isBrowserOnline: true,
      signalRState: 'Connecting',
      hasCompletedInitialProbe: false,
      lastProbeSucceeded: false,
      lastProbeWasNetworkError: false,
      lastProbeDatabaseConnected: false,
      lastVerifiedHeartbeatMs: null,
      nowMs: now
    });
    assert.equal(res.state, 'Connecting');
    assert.equal(res.tone, 'warning');
    assert.equal(res.showOverviewBanner, false);
  });

  it('reports Connected only when backend health, DB, fresh heartbeat, and SignalR are all healthy', () => {
    const res = evaluateLiveConnectionStatus({
      isSignedIn: true,
      isBrowserOnline: true,
      signalRState: 'Connected',
      hasCompletedInitialProbe: true,
      lastProbeSucceeded: true,
      lastProbeWasNetworkError: false,
      lastProbeDatabaseConnected: true,
      lastVerifiedHeartbeatMs: now - 5_000,
      nowMs: now,
      controllerTrustStatus: 'WebSession'
    });
    assert.equal(res.state, 'Connected');
    assert.equal(res.tone, 'success');
    assert.equal(res.showOverviewBanner, false);
  });

  it('transitions to ServerUnavailable when heartbeat goes stale even if SignalR still appears Connected', () => {
    const res = evaluateLiveConnectionStatus({
      isSignedIn: true,
      isBrowserOnline: true,
      signalRState: 'Connected',
      hasCompletedInitialProbe: true,
      lastProbeSucceeded: true,
      lastProbeWasNetworkError: false,
      lastProbeDatabaseConnected: true,
      lastVerifiedHeartbeatMs: now - (DEFAULT_STALE_HEARTBEAT_MS + 10_000),
      nowMs: now
    });
    assert.equal(res.state, 'ServerUnavailable');
    assert.equal(res.tone, 'danger');
    assert.equal(res.showOverviewBanner, true);
  });

  it('transitions to NetworkUnavailable when browser goes offline', () => {
    const res = evaluateLiveConnectionStatus({
      isSignedIn: true,
      isBrowserOnline: false,
      signalRState: 'Connected',
      hasCompletedInitialProbe: true,
      lastProbeSucceeded: true,
      lastProbeWasNetworkError: false,
      lastProbeDatabaseConnected: true,
      lastVerifiedHeartbeatMs: now - 2_000,
      nowMs: now
    });
    assert.equal(res.state, 'NetworkUnavailable');
    assert.equal(res.label, 'Network unavailable');
    assert.equal(res.showOverviewBanner, true);
  });

  it('reports AccessRevoked when controller workstation or user account is revoked', () => {
    const res = evaluateLiveConnectionStatus({
      isSignedIn: true,
      isBrowserOnline: true,
      signalRState: 'Connected',
      hasCompletedInitialProbe: true,
      lastProbeSucceeded: true,
      lastProbeWasNetworkError: false,
      lastProbeDatabaseConnected: true,
      lastVerifiedHeartbeatMs: now - 2_000,
      nowMs: now,
      controllerTrustStatus: 'Revoked',
      revocationReason: 'Administrator action'
    });
    assert.equal(res.state, 'AccessRevoked');
    assert.equal(res.label, 'Access revoked');
    assert.equal(res.showOverviewBanner, true);
  });

  it('recovers automatically to Connected once fresh heartbeat and SignalR return', () => {
    const recovered = evaluateLiveConnectionStatus({
      isSignedIn: true,
      isBrowserOnline: true,
      signalRState: 'Connected',
      hasCompletedInitialProbe: true,
      lastProbeSucceeded: true,
      lastProbeWasNetworkError: false,
      lastProbeDatabaseConnected: true,
      lastVerifiedHeartbeatMs: now,
      nowMs: now + 1000
    });
    assert.equal(recovered.state, 'Connected');
    assert.equal(recovered.showOverviewBanner, false);
  });
});

describe('My Computers UI consolidation', () => {
  it('uses Add Computer and removes Invite Someone on ControllerDashboardPage', () => {
    const src = readFileSync(resolve(process.cwd(), 'src/pages/ControllerDashboardPage.tsx'), 'utf8');
    assert.ok(src.includes('Add Computer'));
    assert.ok(!src.includes('Invite Someone'));
  });
});
