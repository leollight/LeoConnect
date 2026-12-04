import { useState } from 'react';
import { ConfirmModal, EmptyState, StatusBadge, deviceStatusTone, formatDateTime } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import type { ControllerDeviceDto } from '../types/api';

export function WorkstationsPage() {
  const { api, controllerDevices, refreshData, setGlobalError, setGlobalNotice } = useAuth();
  const [revokeTarget, setRevokeTarget] = useState<ControllerDeviceDto | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const handleApprove = async (device: ControllerDeviceDto) => {
    setBusyId(device.id);
    try {
      await api.approveControllerDevice(device.id);
      setGlobalNotice(`Approved Controller workstation "${device.deviceName}".`);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleRevoke = async (device: ControllerDeviceDto) => {
    setBusyId(device.id);
    try {
      await api.revokeControllerDevice(device.id);
      setGlobalNotice(`Revoked Controller workstation "${device.deviceName}" and ended its active sessions.`);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Trusted Controller Workstations</h2>
          <p>Review, approve, or revoke desktop Controller installations before they initiate remote sessions.</p>
        </div>
      </div>

      <section className="lc-card">
        {controllerDevices.length === 0 ? (
          <EmptyState
            title="No Controller workstations registered"
            description="When a user signs into the Leo Connect Windows Controller app, their workstation appears here for trust approval."
          />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Workstation</th>
                  <th>Account</th>
                  <th>Trust Status</th>
                  <th>Fingerprint</th>
                  <th>Last Seen</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {controllerDevices.map(c => (
                  <tr key={c.id}>
                    <td>
                      <strong>{c.deviceName}</strong>
                      <div className="lc-cell-sub">
                        {c.operatingSystem} ({c.appVersion})
                      </div>
                    </td>
                    <td>{c.userEmail}</td>
                    <td>
                      <StatusBadge label={c.trustStatus} tone={deviceStatusTone(c.trustStatus)} dot />
                      {c.approvedByEmail && (
                        <div className="lc-cell-sub">Approved by {c.approvedByEmail}</div>
                      )}
                    </td>
                    <td>
                      <code className="lc-code-inline">{c.publicKeyFingerprint}</code>
                    </td>
                    <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(c.lastSeenAt ?? c.registeredAt)}</td>
                    <td>
                      <div className="lc-btn-row">
                        {c.trustStatus === 'PendingApproval' && (
                          <button
                            type="button"
                            className="lc-btn lc-btn-success lc-btn-sm"
                            disabled={busyId === c.id}
                            onClick={() => void handleApprove(c)}
                          >
                            Approve
                          </button>
                        )}
                        {c.trustStatus !== 'Revoked' && (
                          <button
                            type="button"
                            className="lc-btn lc-btn-danger lc-btn-sm"
                            disabled={busyId === c.id}
                            onClick={() => setRevokeTarget(c)}
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmModal
        open={revokeTarget !== null}
        title={`Revoke "${revokeTarget?.deviceName ?? ''}"?`}
        description="Revoking this Controller workstation immediately terminates all active remote sessions started from it and prevents future connections from this installation."
        confirmLabel="Revoke Workstation"
        danger
        busy={busyId === revokeTarget?.id}
        onCancel={() => setRevokeTarget(null)}
        onConfirm={() => {
          if (!revokeTarget) return;
          const target = revokeTarget;
          setRevokeTarget(null);
          void handleRevoke(target);
        }}
      />
    </div>
  );
}
