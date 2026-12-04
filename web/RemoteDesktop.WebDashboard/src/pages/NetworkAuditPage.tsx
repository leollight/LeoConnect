import { useMemo, useState } from 'react';
import { ConfirmModal, EmptyState, StatusBadge, deviceStatusTone, formatDateTime } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';

export function NetworkAuditPage() {
  const { api, networkDevices, networkHistory, refreshData, setGlobalError, setGlobalNotice } = useAuth();
  const [search, setSearch] = useState('');
  const [kindFilter, setKindFilter] = useState('All');
  const [retentionDays, setRetentionDays] = useState(30);
  const [confirmPurge, setConfirmPurge] = useState(false);
  const [purging, setPurging] = useState(false);

  const filteredDevices = useMemo(() => {
    const term = search.trim().toLowerCase();
    return networkDevices.filter(d => {
      if (kindFilter !== 'All' && d.entityKind !== kindFilter) return false;
      if (!term) return true;
      return (
        d.deviceName.toLowerCase().includes(term) ||
        (d.ownerEmail ?? '').toLowerCase().includes(term) ||
        (d.current.observedPublicIp ?? '').toLowerCase().includes(term) ||
        (d.current.reportedPrivateIp ?? '').toLowerCase().includes(term) ||
        (d.current.turnRelayAddress ?? '').toLowerCase().includes(term)
      );
    });
  }, [networkDevices, search, kindFilter]);

  const handlePurge = async () => {
    setPurging(true);
    setGlobalError(null);
    try {
      const res = await api.purgeNetworkHistory(retentionDays);
      setGlobalNotice(`Purged ${res.purgedRecords} expired network observation record(s) older than ${res.retentionDaysUsed} day(s).`);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setPurging(false);
      setConfirmPurge(false);
    }
  };

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Network &amp; IP Diagnostics (Administrator Only)</h2>
          <p>
            Audited visibility into observed public IPs, reported LAN addresses, TURN relay paths, and connection mode history.
          </p>
        </div>
        <div className="lc-btn-row">
          <input
            type="number"
            className="lc-input"
            style={{ width: 92 }}
            min={1}
            max={365}
            value={retentionDays}
            onChange={e => setRetentionDays(Number(e.target.value))}
            aria-label="Retention days"
          />
          <button type="button" className="lc-btn lc-btn-secondary" onClick={() => setConfirmPurge(true)}>
            Purge History &gt; {retentionDays}d
          </button>
        </div>
      </div>

      <section className="lc-card">
        <div className="lc-toolbar">
          <input
            type="search"
            className="lc-input"
            placeholder="Search by device, owner, or IP..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            aria-label="Search network devices"
          />
          <select
            className="lc-select"
            value={kindFilter}
            onChange={e => setKindFilter(e.target.value)}
            aria-label="Filter device kind"
          >
            <option value="All">All Endpoints</option>
            <option value="Host">Hosts Only</option>
            <option value="Controller">Controllers Only</option>
          </select>
        </div>

        {filteredDevices.length === 0 ? (
          <EmptyState
            title="No network observations available"
            description="Network observations appear once Host services or Controller workstations connect."
          />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Device</th>
                  <th>Public IP</th>
                  <th>Private IP</th>
                  <th>TURN Relay</th>
                  <th>Mode</th>
                  <th>Last Observed</th>
                </tr>
              </thead>
              <tbody>
                {filteredDevices.map(d => (
                  <tr key={`${d.entityKind}-${d.deviceId}`}>
                    <td><StatusBadge label={d.entityKind} tone={d.entityKind === 'Host' ? 'info' : 'navy'} /></td>
                    <td>
                      <strong>{d.deviceName}</strong>
                      <div className="lc-cell-sub">{d.ownerEmail || '—'}</div>
                    </td>
                    <td><code className="lc-code-inline">{d.current.observedPublicIp || '—'}</code></td>
                    <td><code className="lc-code-inline">{d.current.reportedPrivateIp || '—'}</code></td>
                    <td><code className="lc-code-inline">{d.current.turnRelayAddress || '—'}</code></td>
                    <td><StatusBadge label={d.current.connectionMode} tone={deviceStatusTone(d.status)} /></td>
                    <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(d.current.lastObservedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="lc-card">
        <div className="lc-card-header">
          <div>
            <h3 className="lc-card-title">Recent IP &amp; Connection Path Timeline</h3>
            <p className="lc-card-subtitle">Historical changes recorded by the backend</p>
          </div>
        </div>

        {networkHistory.length === 0 ? (
          <EmptyState title="No historical observations" description="Path and IP changes will appear here." />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Last Seen</th>
                  <th>Endpoint</th>
                  <th>Public / Private IP</th>
                  <th>Relay / Proxy</th>
                  <th>Mode</th>
                </tr>
              </thead>
              <tbody>
                {networkHistory.map(h => (
                  <tr key={h.id}>
                    <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(h.lastObservedAt)}</td>
                    <td>
                      <strong>{h.deviceName}</strong>
                      <div className="lc-cell-sub">{h.entityKind}</div>
                    </td>
                    <td>
                      <code className="lc-code-inline">{h.observedPublicIp || '—'}</code> /{' '}
                      <code className="lc-code-inline">{h.reportedPrivateIp || '—'}</code>
                    </td>
                    <td>
                      <code className="lc-code-inline">{h.turnRelayAddress || '—'}</code> /{' '}
                      <code className="lc-code-inline">{h.intermediaryProxyAddress || '—'}</code>
                    </td>
                    <td>{h.connectionMode}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmModal
        open={confirmPurge}
        title="Purge historical network observations?"
        description={`This deletes non-current network history entries older than ${retentionDays} day(s) and logs the retention purge in the audit trail.`}
        confirmLabel="Purge Expired Records"
        danger
        busy={purging}
        onCancel={() => setConfirmPurge(false)}
        onConfirm={() => void handlePurge()}
      />
    </div>
  );
}
