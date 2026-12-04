import { useMemo, useState } from 'react';
import { EmptyState, LoadingBlock, StatusBadge, formatDateTime } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';

export function AuditLogPage() {
  const { overview, authEvents } = useAuth();
  const [search, setSearch] = useState('');

  const filteredAudit = useMemo(() => {
    const list = overview?.auditEvents ?? [];
    const term = search.trim().toLowerCase();
    if (!term) return list;
    return list.filter(
      a =>
        a.eventType.toLowerCase().includes(term) ||
        a.actorEmail.toLowerCase().includes(term) ||
        a.summary.toLowerCase().includes(term)
    );
  }, [overview?.auditEvents, search]);

  const filteredAuth = useMemo(() => {
    const term = search.trim().toLowerCase();
    if (!term) return authEvents;
    return authEvents.filter(
      e =>
        e.subjectIdentifier.toLowerCase().includes(term) ||
        e.remoteIp.toLowerCase().includes(term) ||
        e.failureReason.toLowerCase().includes(term)
    );
  }, [authEvents, search]);

  if (!overview) {
    return <LoadingBlock message="Loading audit history..." />;
  }

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Audit &amp; Authentication Log</h2>
          <p>Review security-relevant administrative actions, sign-in attempts, and device trust changes.</p>
        </div>
      </div>

      <div className="lc-toolbar">
        <input
          type="search"
          className="lc-input"
          placeholder="Search events, actors, emails, or IPs..."
          value={search}
          onChange={e => setSearch(e.target.value)}
          aria-label="Search audit events"
        />
      </div>

      <div className="lc-grid-2">
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Control-Plane Audit History</h3>
              <p className="lc-card-subtitle">{filteredAudit.length} matching event(s)</p>
            </div>
          </div>

          {filteredAudit.length === 0 ? (
            <EmptyState title="No matching audit events" description="Adjust your filter or refresh to check for new events." />
          ) : (
            <div className="lc-table-wrap">
              <table className="lc-table" style={{ minWidth: 500 }}>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event</th>
                    <th>Actor</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAudit.map(a => (
                    <tr key={a.id}>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(a.occurredAt)}</td>
                      <td><strong>{a.eventType}</strong></td>
                      <td>{a.actorEmail}</td>
                      <td>{a.summary}</td>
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
              <h3 className="lc-card-title">Authentication Events</h3>
              <p className="lc-card-subtitle">{filteredAuth.length} recorded attempt(s)</p>
            </div>
          </div>

          {filteredAuth.length === 0 ? (
            <EmptyState title="No matching auth events" description="User and device authentication attempts appear here." />
          ) : (
            <div className="lc-table-wrap">
              <table className="lc-table" style={{ minWidth: 460 }}>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Subject</th>
                    <th>Result</th>
                    <th>IP / Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAuth.map(ev => (
                    <tr key={ev.id}>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(ev.occurredAt)}</td>
                      <td>
                        <strong>{ev.subjectIdentifier}</strong>
                        <div className="lc-cell-sub">{ev.subjectType}</div>
                      </td>
                      <td>
                        <StatusBadge label={ev.succeeded ? 'Success' : 'Failed'} tone={ev.succeeded ? 'success' : 'danger'} />
                      </td>
                      <td>
                        <code className="lc-code-inline">{ev.remoteIp}</code>
                        {ev.failureReason && <div className="lc-cell-sub">{ev.failureReason}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
