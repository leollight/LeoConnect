import { useMemo } from 'react';
import { Link } from 'react-router-dom';
import { Alert, EmptyState, LoadingBlock, StatusBadge, deviceStatusTone, formatDateTime } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';

export function AdminDashboardPage() {
  const { api, overview, controllerDevices, activationKeys, refreshData, setGlobalError, setGlobalNotice } = useAuth();

  const stats = useMemo(() => {
    const devs = overview?.devices ?? [];
    const sessions = overview?.sessions ?? [];
    const users = overview?.users ?? [];
    return {
      onlineHosts: devs.filter(d => d.status === 'Online' || d.status === 'InSession').length,
      pendingHosts: devs.filter(d => d.status === 'PendingApproval').length,
      totalHosts: devs.length,
      activeSessions: sessions.filter(s => ['Authorised', 'RelayConnecting', 'Connected'].includes(s.state)).length,
      controllers: users.filter(u => u.role === 'Controller').length,
      pendingWorkstations: controllerDevices.filter(c => c.trustStatus === 'PendingApproval').length,
      activeKeys: activationKeys.filter(k => k.isActive).length
    };
  }, [overview, controllerDevices, activationKeys]);

  if (!overview) {
    return <LoadingBlock message="Loading Administrator overview..." />;
  }

  const pendingDevices = overview.devices.filter(d => d.status === 'PendingApproval' && !d.isRevoked);
  const pendingWorkstations = controllerDevices.filter(c => c.trustStatus === 'PendingApproval');

  const handleQuickApproveHost = async (deviceId: string, name: string) => {
    try {
      await api.approveDevice(deviceId);
      setGlobalNotice(`Approved Host device "${name}".`);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    }
  };

  const handleQuickApproveWorkstation = async (id: string, name: string) => {
    try {
      await api.approveControllerDevice(id);
      setGlobalNotice(`Approved Controller workstation "${name}".`);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    }
  };

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Administrator Overview</h2>
          <p>Monitor enrolled Windows hosts, pending approvals, Controller accounts, and transport readiness.</p>
        </div>
        <div className="lc-btn-row">
          <Link to="/admin/users" className="lc-btn lc-btn-primary">
            Manage Controllers &amp; Keys
          </Link>
          <Link to="/admin/packages" className="lc-btn lc-btn-secondary">
            Prepare Host Package
          </Link>
        </div>
      </div>

      {pendingDevices.length > 0 && (
        <Alert tone="warning">
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
            <span>
              <strong>{pendingDevices.length}</strong> Host computer{pendingDevices.length === 1 ? ' is' : 's are'} waiting for Administrator approval.
            </span>
            <Link to="/admin/devices" className="lc-btn lc-btn-secondary lc-btn-sm">
              Review Devices
            </Link>
          </div>
        </Alert>
      )}

      <div className="lc-stat-grid">
        <div className="lc-stat-card">
          <div className="lc-stat-label">Online Hosts</div>
          <div className="lc-stat-value success">{stats.onlineHosts}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Pending Approval</div>
          <div className="lc-stat-value warning">{stats.pendingHosts + stats.pendingWorkstations}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Total Enrolled Hosts</div>
          <div className="lc-stat-value">{stats.totalHosts}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Active Sessions</div>
          <div className="lc-stat-value primary">{stats.activeSessions}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">Controller Accounts</div>
          <div className="lc-stat-value">{stats.controllers}</div>
        </div>
        <div className="lc-stat-card">
          <div className="lc-stat-label">TURN Relay</div>
          <div className="lc-stat-value" style={{ fontSize: '1.1rem', marginTop: 12 }}>
            <StatusBadge
              label={overview.configValidation.turnStatus}
              tone={overview.configValidation.turnConfigured ? 'success' : 'warning'}
              dot
            />
          </div>
        </div>
      </div>

      <div className="lc-grid-2">
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Pending Approvals Queue</h3>
              <p className="lc-card-subtitle">Hosts and Controller workstations awaiting trust approval</p>
            </div>
            <Link to="/admin/devices" className="lc-btn lc-btn-secondary lc-btn-sm">
              All Devices
            </Link>
          </div>

          {pendingDevices.length === 0 && pendingWorkstations.length === 0 ? (
            <EmptyState
              title="No pending approvals"
              description="All registered Host computers and Controller workstations have been reviewed."
            />
          ) : (
            <div className="lc-stack" style={{ gap: 10 }}>
              {pendingDevices.map(d => (
                <div
                  key={d.id}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 12,
                    padding: 12,
                    border: '1px solid var(--lc-border)',
                    borderRadius: 10
                  }}
                >
                  <div>
                    <strong>{d.displayName}</strong>
                    <div className="lc-cell-sub">
                      Host • {d.operatingSystem} • {d.ownerEmail || 'Unassigned'}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="lc-btn lc-btn-success lc-btn-sm"
                    onClick={() => void handleQuickApproveHost(d.id, d.displayName)}
                  >
                    Approve Host
                  </button>
                </div>
              ))}
              {pendingWorkstations.map(c => (
                <div
                  key={c.id}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 12,
                    padding: 12,
                    border: '1px solid var(--lc-border)',
                    borderRadius: 10
                  }}
                >
                  <div>
                    <strong>{c.deviceName}</strong>
                    <div className="lc-cell-sub">
                      Controller Workstation • {c.userEmail}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="lc-btn lc-btn-success lc-btn-sm"
                    onClick={() => void handleQuickApproveWorkstation(c.id, c.deviceName)}
                  >
                    Approve Workstation
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Environment &amp; Transport Summary</h3>
              <p className="lc-card-subtitle">Live server policy and STUN / TURN posture</p>
            </div>
            <Link to="/admin/relay" className="lc-btn lc-btn-secondary lc-btn-sm">
              Configure
            </Link>
          </div>
          <div className="lc-table-wrap">
            <table className="lc-table" style={{ minWidth: 0 }}>
              <tbody>
                <tr>
                  <th>Environment</th>
                  <td><strong>{overview.configValidation.environment}</strong></td>
                </tr>
                <tr>
                  <th>Transport Policy</th>
                  <td>
                    <StatusBadge
                      label={overview.relayConfig.relayOnly ? 'TURN Relay-Only Enforced' : 'Adaptive Direct WebRTC + TURN Fallback'}
                      tone="info"
                    />
                  </td>
                </tr>
                <tr>
                  <th>TURN Host</th>
                  <td><code className="lc-code-inline">{overview.relayConfig.turnHost || 'Not configured'}</code></td>
                </tr>
                <tr>
                  <th>Active Activation Keys</th>
                  <td>{stats.activeKeys}</td>
                </tr>
                <tr>
                  <th>Configuration Valid</th>
                  <td>
                    <StatusBadge
                      label={overview.configValidation.valid ? 'Healthy' : 'Attention Needed'}
                      tone={overview.configValidation.valid ? 'success' : 'danger'}
                      dot
                    />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section className="lc-card">
        <div className="lc-card-header">
          <div>
            <h3 className="lc-card-title">Recent Platform Activity</h3>
            <p className="lc-card-subtitle">Latest control-plane audit events</p>
          </div>
          <Link to="/admin/audit" className="lc-btn lc-btn-secondary lc-btn-sm">
            Full Audit Log
          </Link>
        </div>

        {overview.auditEvents.length === 0 ? (
          <EmptyState title="No audit events yet" description="Platform activity will appear here automatically." />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Actor</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {overview.auditEvents.slice(0, 8).map(ev => (
                  <tr key={ev.id}>
                    <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(ev.occurredAt)}</td>
                    <td><StatusBadge label={ev.eventType} tone={deviceStatusTone(ev.eventType)} /></td>
                    <td>{ev.actorEmail}</td>
                    <td>{ev.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
