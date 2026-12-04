import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Alert, ConfirmModal, EmptyState, LoadingBlock, StatusBadge, deviceStatusTone, formatDeviceStatusLabel, formatDateTime } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import type { InvitationSummaryDto } from '../types/api';

export function ControllerDashboardPage() {
  const { api, overview, invitations, controllerSelfNetwork, liveStatus, refreshData, setGlobalError, setGlobalNotice } = useAuth();
  const [revokeTarget, setRevokeTarget] = useState<InvitationSummaryDto | null>(null);
  const [revoking, setRevoking] = useState(false);

  const handleConfirmRevoke = async () => {
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await api.revokeInvitation(revokeTarget.id);
      setGlobalNotice('Invitation revoked.');
      setRevokeTarget(null);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setRevoking(false);
    }
  };

  const stats = useMemo(() => {
    const devs = overview?.devices ?? [];
    const sessions = overview?.sessions ?? [];
    return {
      total: devs.length,
      online: devs.filter(d => d.status === 'Online' || d.status === 'InSession').length,
      offline: devs.filter(d => d.status === 'Offline' || d.status === 'Sleeping' || d.status === 'Unreachable').length,
      pending: devs.filter(d => d.status === 'PendingApproval').length,
      activeSessions: sessions.filter(s => ['Authorised', 'RelayConnecting', 'Connected', 'Disconnected'].includes(s.state)).length,
      openInvitations: invitations.filter(i => !i.usedAt && !i.revokedAt && new Date(i.expiresAt) > new Date()).length
    };
  }, [overview, invitations]);

  if (!overview) {
    return <LoadingBlock message="Loading your computers..." />;
  }

  const onlineDevices = overview.devices.filter(d => d.status === 'Online' || d.status === 'InSession');
  const pendingDevices = overview.devices.filter(d => d.status === 'PendingApproval');
  const recentSessions = overview.sessions.slice(0, 6);

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>My Computers</h2>
          <p>View your authorised Windows computers, track invitations, and review active connections.</p>
        </div>
        <div className="lc-btn-row">
          <Link to="/controller/invitations" className="lc-btn lc-btn-primary">
            Add Computer
          </Link>
          <a href="/download/controller" target="_blank" rel="noreferrer" className="lc-btn lc-btn-secondary">
            Windows Controller App
          </a>
        </div>
      </div>

      {liveStatus.showOverviewBanner && (
        <Alert tone={liveStatus.state === 'AccessRevoked' ? 'error' : 'warning'}>
          <strong>{liveStatus.overviewBannerTitle}:</strong> {liveStatus.overviewBannerMessage}
        </Alert>
      )}

      <div className="lc-stat-grid">
        <div className="lc-stat-card">
          <div className="lc-stat-label">Saved Computers</div>
          <div className="lc-stat-value">{stats.total}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Online Now</div>
          <div className="lc-stat-value success">{stats.online}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Sleeping / Offline</div>
          <div className="lc-stat-value">{stats.offline}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Waiting Approval</div>
          <div className="lc-stat-value warning">{stats.pending}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Active Connections</div>
          <div className="lc-stat-value primary">{stats.activeSessions}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Open Invitations</div>
          <div className="lc-stat-value">{stats.openInvitations}</div>
        </div>
      </div>

      <div className="lc-grid-2">
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Ready to Connect</h3>
              <p className="lc-card-subtitle">Online computers you are authorised to access</p>
            </div>
            <Link to="/controller/computers" className="lc-btn lc-btn-secondary lc-btn-sm">
              All Computers
            </Link>
          </div>

          {onlineDevices.length === 0 ? (
            <EmptyState
              title="No computers online right now"
              description="Send an invitation to enrol a Windows Host computer, or wait for an existing computer to come online."
              action={
                <Link to="/controller/invitations" className="lc-btn lc-btn-primary lc-btn-sm">
                  Create Host Invitation
                </Link>
              }
            />
          ) : (
            <div className="lc-table-wrap">
              <table className="lc-table" style={{ minWidth: 420 }}>
                <thead>
                  <tr>
                    <th>Computer</th>
                    <th>Status</th>
                    <th>Unattended</th>
                  </tr>
                </thead>
                <tbody>
                  {onlineDevices.map(d => (
                    <tr key={d.id}>
                      <td>
                        <strong>{d.displayName}</strong>
                        <div className="lc-cell-sub">{d.operatingSystem}</div>
                      </td>
                      <td>
                        <StatusBadge label={formatDeviceStatusLabel(d.status)} tone={deviceStatusTone(d.status)} dot />
                        {d.isInteractiveSessionLocked && (
                          <div className="lc-cell-sub">Locked — waiting for Windows unlock</div>
                        )}
                        {d.availabilityDetail && (
                          <div className="lc-cell-sub">{d.availabilityDetail}</div>
                        )}
                      </td>
                      <td>{d.unattendedAccessEnabled ? 'Enabled' : 'Interactive only'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="lc-cell-sub" style={{ marginTop: 12 }}>
            Live remote screen streaming, keyboard/mouse control, and audio run in the{' '}
            <a href="/download/controller" target="_blank" rel="noreferrer">
              Leo Connect Windows Desktop Controller
            </a>{' '}
            using <strong>Shared Screen / Remote Support mode (Mode A)</strong>: remote cursor and opened windows are visible on the Host desktop, and the computer owner can stop access anytime.
          </div>
        </section>

        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Pending Approvals &amp; Recent Connections</h3>
              <p className="lc-card-subtitle">Status of newly invited hosts and recent sessions</p>
            </div>
            <Link to="/controller/connections" className="lc-btn lc-btn-secondary lc-btn-sm">
              All Connections
            </Link>
          </div>

          {pendingDevices.length > 0 && (
            <div style={{ marginBottom: 14 }}>
              <div style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--lc-warning)', marginBottom: 6 }}>
                Waiting for Administrator Approval ({pendingDevices.length})
              </div>
              <div className="lc-stack" style={{ gap: 8 }}>
                {pendingDevices.map(d => (
                  <div
                    key={d.id}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      padding: '8px 12px',
                      background: 'var(--lc-warning-bg)',
                      border: '1px solid var(--lc-warning-border)',
                      borderRadius: 8
                    }}
                  >
                    <span><strong>{d.displayName}</strong> ({d.enrolmentMode})</span>
                    <StatusBadge label="Pending Approval" tone="warning" />
                  </div>
                ))}
              </div>
            </div>
          )}

          {recentSessions.length === 0 ? (
            <EmptyState
              title="No recent connections"
              description="Connections started from your Leo Connect Windows Controller app will appear here."
            />
          ) : (
            <div className="lc-table-wrap">
              <table className="lc-table" style={{ minWidth: 420 }}>
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>State</th>
                    <th>Started</th>
                  </tr>
                </thead>
                <tbody>
                  {recentSessions.map(s => (
                    <tr key={s.id}>
                      <td>
                        <strong>{overview.devices.find(d => d.id === s.hostDeviceId)?.displayName ?? s.hostDeviceId.slice(0, 8)}</strong>
                        <div className="lc-cell-sub">{s.requestUnattended ? 'Unattended' : 'Interactive'}</div>
                      </td>
                      <td><StatusBadge label={s.state} tone={deviceStatusTone(s.state)} /></td>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(s.createdAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Recent Invitations */}
      <section className="lc-card" data-testid="my-computers-recent-invitations">
        <div className="lc-card-header">
          <div>
            <h3 className="lc-card-title">Recent Invitations</h3>
            <p className="lc-card-subtitle">Manage universal Host invitation links, connection status, and revocations</p>
          </div>
          <div className="lc-btn-row">
            <Link to="/controller/invitations" className="lc-btn lc-btn-primary lc-btn-sm">
              Generate Invitation
            </Link>
            <a href="/download/host" className="lc-btn lc-btn-secondary lc-btn-sm">
              Universal Host App
            </a>
          </div>
        </div>

        {invitations.length === 0 ? (
          <EmptyState
            title="No invitations yet"
            description="Generate an invitation link to connect a Windows computer using the standard universal Host app."
            action={
              <Link to="/controller/invitations" className="lc-btn lc-btn-primary lc-btn-sm">
                Generate Invitation Link
              </Link>
            }
          />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Computer / Host</th>
                  <th>Invitation Policy</th>
                  <th>Status</th>
                  <th>Last Activity / Expiry</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {invitations.slice(0, 12).map((inv) => {
                  const isActive = !inv.revokedAt && !inv.usedAt && new Date(inv.expiresAt) > new Date();
                  return (
                    <tr key={inv.id}>
                      <td>
                        <strong>{inv.targetDeviceName || inv.controllerDeviceName || 'Any Windows PC'}</strong>
                        <div className="lc-cell-sub">{inv.organisationName || inv.issuedByEmail}</div>
                      </td>
                      <td>{inv.isReusable ? `Reusable (${inv.usedCount ?? 0}/${inv.maxUses ?? 1})` : 'Single-use (Universal Host)'}</td>
                      <td>
                        <StatusBadge
                          label={inv.lifecycleState || (inv.revokedAt ? 'Revoked' : inv.usedAt ? 'Used' : isActive ? 'Active' : 'Expired')}
                          tone={deviceStatusTone(inv.enrolledDeviceStatus || (inv.revokedAt ? 'Revoked' : isActive ? 'Online' : 'Offline'))}
                        />
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div>{formatDateTime(inv.usedAt ?? inv.downloadedAt ?? inv.openedAt ?? inv.createdAt)}</div>
                        <div className="lc-cell-sub">Expires {formatDateTime(inv.expiresAt)}</div>
                      </td>
                      <td>
                        <div className="lc-btn-row" style={{ gap: 6 }}>
                          <Link to="/controller/invitations" className="lc-btn lc-btn-secondary lc-btn-sm">
                            New Link
                          </Link>
                          {!inv.revokedAt && !inv.usedAt && (
                            <button
                              type="button"
                              className="lc-btn lc-btn-danger lc-btn-sm"
                              onClick={() => setRevokeTarget(inv)}
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {controllerSelfNetwork.length > 0 && (
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">My Controller Workstations</h3>
              <p className="lc-card-subtitle">Trust and availability status of your registered desktop controllers</p>
            </div>
            <Link to="/controller/settings" className="lc-btn lc-btn-secondary lc-btn-sm">
              View Settings
            </Link>
          </div>
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Workstation</th>
                  <th>Trust Status</th>
                  <th>Availability</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {controllerSelfNetwork.map(w => (
                  <tr key={w.controllerDeviceId}>
                    <td><strong>{w.deviceName}</strong></td>
                    <td><StatusBadge label={w.trustStatus} tone={deviceStatusTone(w.trustStatus)} /></td>
                    <td><StatusBadge label={w.isOnline ? 'Active' : 'Idle'} tone={w.isOnline ? 'success' : 'neutral'} dot /></td>
                    <td>{formatDateTime(w.lastObservedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <ConfirmModal
        open={revokeTarget !== null}
        title="Revoke Invitation?"
        description={`Revoke the invitation for "${revokeTarget?.targetDeviceName || 'Any Windows PC'}"? The link will stop working immediately.`}
        confirmLabel="Revoke Invitation"
        danger
        busy={revoking}
        onConfirm={() => void handleConfirmRevoke()}
        onCancel={() => setRevokeTarget(null)}
      />
    </div>
  );
}
