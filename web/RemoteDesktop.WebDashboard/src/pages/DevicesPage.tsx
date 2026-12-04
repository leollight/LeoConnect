import { useMemo, useState } from 'react';
import {
  Alert,
  ConfirmModal,
  EmptyState,
  LoadingBlock,
  StatusBadge,
  deviceStatusTone,
  formatDeviceStatusLabel,
  formatDateTime
} from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import type { ControllerHostNetworkDto, DeviceDto, EnrolmentTokenDto } from '../types/api';

interface DevicesPageProps {
  mode: 'admin' | 'controller';
}

export function DevicesPage({ mode }: DevicesPageProps) {
  const { api, overview, refreshData, setGlobalError, setGlobalNotice } = useAuth();
  const isAdmin = mode === 'admin';

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('All');
  const [latestManualToken, setLatestManualToken] = useState<EnrolmentTokenDto | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmRevoke, setConfirmRevoke] = useState<DeviceDto | null>(null);
  const [renameTarget, setRenameTarget] = useState<DeviceDto | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [hostNetStatus, setHostNetStatus] = useState<Record<string, ControllerHostNetworkDto>>({});

  const devices = overview?.devices ?? [];
  const filteredDevices = useMemo(() => {
    const term = search.trim().toLowerCase();
    return devices.filter(d => {
      if (statusFilter !== 'All' && d.status !== statusFilter) return false;
      if (!term) return true;
      return (
        d.displayName.toLowerCase().includes(term) ||
        d.operatingSystem.toLowerCase().includes(term) ||
        (d.ownerEmail ?? '').toLowerCase().includes(term) ||
        d.publicKeyFingerprint.toLowerCase().includes(term)
      );
    });
  }, [devices, search, statusFilter]);

  if (!overview) {
    return <LoadingBlock message="Loading Host devices..." />;
  }

  const runAction = async (id: string, fn: () => Promise<unknown>, successMsg: string) => {
    setBusyId(id);
    setGlobalError(null);
    try {
      await fn();
      setGlobalNotice(successMsg);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleIssueManualToken = async () => {
    setBusyId('manual-token');
    setGlobalError(null);
    try {
      const tok = await api.issueEnrolmentToken(15);
      setLatestManualToken(tok);
      setGlobalNotice('Issued 15-minute single-use manual enrolment token.');
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleCheckHostConnectivity = async (device: DeviceDto) => {
    setBusyId(device.id);
    try {
      const status = await api.getControllerHostNetwork(device.id);
      setHostNetStatus(prev => ({ ...prev, [device.id]: status }));
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleSaveRename = async () => {
    if (!renameTarget || !renameValue.trim()) return;
    await runAction(
      renameTarget.id,
      () => api.renameDevice(renameTarget.id, renameValue.trim()),
      `Renamed host computer to "${renameValue.trim()}".`
    );
    setRenameTarget(null);
    setRenameValue('');
  };

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>{isAdmin ? 'Host Devices & Approvals' : 'All Computers'}</h2>
          <p>
            {isAdmin
              ? 'Approve, suspend, rename, configure unattended access, or revoke enrolled Windows Host devices.'
              : 'Browse all Windows computers you own or have permission to access.'}
          </p>
        </div>
        {isAdmin && (
          <button
            type="button"
            className="lc-btn lc-btn-primary"
            onClick={() => void handleIssueManualToken()}
            disabled={busyId === 'manual-token'}
          >
            {busyId === 'manual-token' && <span className="lc-spinner" />}
            Issue Manual 15m Token
          </button>
        )}
      </div>

      {latestManualToken && (
        <Alert tone="info" onDismiss={() => setLatestManualToken(null)}>
          <div>
            <strong>Manual Enrolment Token (expires {formatDateTime(latestManualToken.expiresAt)}):</strong>{' '}
            <code className="lc-code-inline">{latestManualToken.token}</code>
          </div>
          <div style={{ marginTop: 6, fontSize: '0.82rem' }}>
            CLI:{' '}
            <code className="lc-code-inline">
              RemoteDesktop.Host.Service.exe enrol --server {window.location.origin} --token {latestManualToken.token}
            </code>
          </div>
        </Alert>
      )}

      <section className="lc-card">
        <div className="lc-toolbar">
          <input
            type="search"
            className="lc-input"
            placeholder="Search by computer name, OS, or fingerprint..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            aria-label="Search computers"
          />
          <select
            className="lc-select"
            value={statusFilter}
            onChange={e => setStatusFilter(e.target.value)}
            aria-label="Filter by status"
          >
            <option value="All">All Statuses</option>
            <option value="Online">Online</option>
            <option value="InSession">In Session</option>
            <option value="Sleeping">Sleeping</option>
            <option value="Unreachable">Unreachable</option>
            <option value="Reconnecting">Reconnecting</option>
            <option value="Offline">Offline</option>
            <option value="PendingApproval">Pending Approval</option>
            <option value="Revoked">Revoked</option>
          </select>
        </div>

        {filteredDevices.length === 0 ? (
          <EmptyState
            title="No matching computers"
            description={
              devices.length === 0
                ? 'No Windows Host devices have been enrolled yet.'
                : 'Try adjusting your search query or status filter.'
            }
          />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Computer</th>
                  <th>Owner</th>
                  <th>Identity &amp; Mode</th>
                  <th>Status</th>
                  <th>Unattended</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredDevices.map(d => {
                  const netInfo = hostNetStatus[d.id];
                  return (
                    <tr key={d.id}>
                      <td>
                        <strong>{d.displayName}</strong>
                        <div className="lc-cell-sub">
                          {d.operatingSystem} ({d.appVersion})
                        </div>
                        <div className="lc-cell-sub">Last online: {formatDateTime(d.lastOnlineAt)}</div>
                      </td>
                      <td>{d.ownerEmail || '—'}</td>
                      <td>
                        <div>{d.enrolmentMode}</div>
                        <code className="lc-code-inline">{d.publicKeyFingerprint}</code>
                        {netInfo && (
                          <div className="lc-cell-sub">
                            Path: <strong>{netInfo.connectionMode}</strong>
                            {netInfo.hasActiveSession ? ` • Session ${netInfo.activeSessionState}` : ''}
                          </div>
                        )}
                      </td>
                      <td>
                        <StatusBadge label={formatDeviceStatusLabel(d.status)} tone={deviceStatusTone(d.status)} dot />
                        {d.isInteractiveSessionLocked && (
                          <div className="lc-cell-sub">Windows Lock Screen (waiting for unlock)</div>
                        )}
                        {d.availabilityDetail && (
                          <div className="lc-cell-sub">{d.availabilityDetail}</div>
                        )}
                      </td>
                      <td>
                        <div>{d.unattendedAccessEnabled ? 'Enabled' : 'Disabled'}</div>
                        {isAdmin && d.isApproved && !d.isRevoked && (
                          <button
                            type="button"
                            className="lc-btn lc-btn-secondary lc-btn-sm"
                            style={{ marginTop: 6 }}
                            disabled={busyId === d.id}
                            onClick={() =>
                              void runAction(
                                d.id,
                                () => api.toggleUnattended(d.id, !d.unattendedAccessEnabled),
                                `${!d.unattendedAccessEnabled ? 'Enabled' : 'Disabled'} unattended access for "${d.displayName}".`
                              )
                            }
                          >
                            {d.unattendedAccessEnabled ? 'Disable' : 'Enable'}
                          </button>
                        )}
                      </td>
                      <td>
                        <div className="lc-btn-row">
                          {!isAdmin && (
                            <button
                              type="button"
                              className="lc-btn lc-btn-secondary lc-btn-sm"
                              disabled={busyId === d.id}
                              onClick={() => void handleCheckHostConnectivity(d)}
                            >
                              Check Status
                            </button>
                          )}

                          {isAdmin && !d.isApproved && !d.isRevoked && (
                            <>
                              <button
                                type="button"
                                className="lc-btn lc-btn-success lc-btn-sm"
                                disabled={busyId === d.id}
                                onClick={() =>
                                  void runAction(d.id, () => api.approveDevice(d.id), `Approved "${d.displayName}".`)
                                }
                              >
                                Approve
                              </button>
                              <button
                                type="button"
                                className="lc-btn lc-btn-secondary lc-btn-sm"
                                disabled={busyId === d.id}
                                onClick={() =>
                                  void runAction(d.id, () => api.unsuspendDevice(d.id), `Unsuspended "${d.displayName}".`)
                                }
                              >
                                Unsuspend
                              </button>
                              <button
                                type="button"
                                className="lc-btn lc-btn-danger lc-btn-sm"
                                disabled={busyId === d.id}
                                onClick={() =>
                                  void runAction(d.id, () => api.rejectDevice(d.id), `Rejected "${d.displayName}".`)
                                }
                              >
                                Reject
                              </button>
                            </>
                          )}

                          {isAdmin && d.isApproved && !d.isRevoked && (
                            <>
                              <button
                                type="button"
                                className="lc-btn lc-btn-secondary lc-btn-sm"
                                disabled={busyId === d.id}
                                onClick={() => {
                                  setRenameTarget(d);
                                  setRenameValue(d.displayName);
                                }}
                              >
                                Rename
                              </button>
                              <button
                                type="button"
                                className="lc-btn lc-btn-secondary lc-btn-sm"
                                disabled={busyId === d.id}
                                onClick={() =>
                                  void runAction(d.id, () => api.suspendDevice(d.id), `Suspended "${d.displayName}".`)
                                }
                              >
                                Suspend
                              </button>
                            </>
                          )}

                          {isAdmin && !d.isRevoked && (
                            <button
                              type="button"
                              className="lc-btn lc-btn-danger lc-btn-sm"
                              disabled={busyId === d.id}
                              onClick={() => setConfirmRevoke(d)}
                            >
                              Revoke
                            </button>
                          )}

                          {isAdmin && d.isRevoked && (
                            <button
                              type="button"
                              className="lc-btn lc-btn-secondary lc-btn-sm"
                              disabled={busyId === d.id}
                              onClick={() => {
                                setBusyId(d.id);
                                api
                                  .issueReEnrolToken(d.id)
                                  .then(tok => {
                                    setLatestManualToken(tok);
                                    setGlobalNotice(`Issued re-enrolment token for "${d.displayName}".`);
                                    return refreshData();
                                  })
                                  .catch(err => setGlobalError((err as Error).message))
                                  .finally(() => setBusyId(null));
                              }}
                            >
                              Re-enrol Token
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

      {isAdmin && overview.enrolmentTokens.length > 0 && (
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Active Unused Enrolment Tokens</h3>
              <p className="lc-card-subtitle">Single-use tokens awaiting Host service enrolment</p>
            </div>
          </div>
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Token Preview</th>
                  <th>Target Computer</th>
                  <th>Auto-Approve</th>
                  <th>Expires</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {overview.enrolmentTokens.map(t => (
                  <tr key={t.id}>
                    <td><code className="lc-code-inline">{t.token}</code></td>
                    <td>{t.targetDeviceName || 'Any'}</td>
                    <td>{t.autoApprove ? 'Yes' : 'No'}</td>
                    <td>{formatDateTime(t.expiresAt)}</td>
                    <td>
                      <button
                        type="button"
                        className="lc-btn lc-btn-danger lc-btn-sm"
                        onClick={() =>
                          void runAction(t.id, () => api.revokeEnrolmentToken(t.id), 'Revoked enrolment token.')
                        }
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <ConfirmModal
        open={confirmRevoke !== null}
        title={`Revoke "${confirmRevoke?.displayName ?? ''}"?`}
        description="Revoking a Host device immediately invalidates its device identity keys and disconnects active sessions. A new re-enrolment token will be required to restore access."
        confirmLabel="Revoke Device"
        danger
        busy={busyId === confirmRevoke?.id}
        onCancel={() => setConfirmRevoke(null)}
        onConfirm={() => {
          if (!confirmRevoke) return;
          const target = confirmRevoke;
          setConfirmRevoke(null);
          void runAction(target.id, () => api.revokeDevice(target.id), `Revoked "${target.displayName}".`);
        }}
      />

      {renameTarget && (
        <div className="lc-modal-backdrop" role="dialog" aria-modal="true" aria-label="Rename Host Computer">
          <div className="lc-modal">
            <h3>Rename Host Computer</h3>
            <p>Update the display name for <strong>{renameTarget.displayName}</strong>.</p>
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="rename-host-input">
                New Display Name
              </label>
              <input
                id="rename-host-input"
                type="text"
                className="lc-input"
                value={renameValue}
                onChange={e => setRenameValue(e.target.value)}
                autoFocus
              />
            </div>
            <div className="lc-btn-row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="lc-btn lc-btn-secondary" onClick={() => setRenameTarget(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="lc-btn lc-btn-primary"
                disabled={!renameValue.trim() || busyId === renameTarget.id}
                onClick={() => void handleSaveRename()}
              >
                Save Name
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
