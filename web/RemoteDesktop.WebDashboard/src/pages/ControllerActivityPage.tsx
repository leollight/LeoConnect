import { useMemo, useState } from 'react';
import { EmptyState, LoadingBlock, formatDateTime } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';

export function ControllerActivityPage() {
  const { overview } = useAuth();
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const items = overview?.auditEvents ?? [];
    const term = search.trim().toLowerCase();
    if (!term) return items;
    return items.filter(
      a =>
        a.eventType.toLowerCase().includes(term) ||
        a.actorEmail.toLowerCase().includes(term) ||
        a.summary.toLowerCase().includes(term)
    );
  }, [overview?.auditEvents, search]);

  if (!overview) {
    return <LoadingBlock message="Loading activity log..." />;
  }

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Activity Log</h2>
          <p>Scoped timeline of your account actions, invitations, and authorised Host events.</p>
        </div>
      </div>

      <section className="lc-card">
        <div className="lc-toolbar">
          <input
            type="search"
            className="lc-input"
            placeholder="Filter activity by event or summary..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            aria-label="Filter activity"
          />
        </div>

        {filtered.length === 0 ? (
          <EmptyState
            title="No activity recorded yet"
            description="Events related to your account and authorised computers will appear here."
          />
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
                {filtered.map(a => (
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
    </div>
  );
}
