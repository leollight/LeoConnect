import { useMemo, useState } from 'react';
import {
  ConfirmModal,
  EmptyState,
  LoadingBlock,
  StatusBadge,
  deviceStatusTone,
  formatDateTime
} from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import type { SessionDto } from '../types/api';

interface SessionsPageProps {
  mode: 'admin' | 'controller';
}

const ACTIVE_STATES = new Set(['Authorised', 'RelayConnecting', 'Connected', 'Disconnected']);

export function SessionsPage({ mode }: SessionsPageProps) {
  const { api, overview, refreshData, setGlobalError, setGlobalNotice } = useAuth();
  const isAdmin = mode === 'admin';

  const [filter, setFilter] = useState<'all' | 'active'>('all');
  const [search, setSearch] = useState('');
  const [terminateTarget, setTerminateTarget] = useState<SessionDto | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const sessions = overview?.sessions ?? [];
  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return sessions.filter(s => {
      if (filter === 'active' && !ACTIVE_STATES.has(s.state)) return false;
      if (!term) return true;
      const hostName = overview?.devices.find(d => d.id === s.hostDeviceId)?.displayName ?? '';
      return (
        hostName.toLowerCase().includes(term) ||
        s.controllerDeviceName.toLowerCase().includes(term) ||
        s.state.toLowerCase().includes(term) ||
        s.id.toLowerCase().includes(term)
      );
    });
  }, [sessions, filter, search, overview?.devices]);

  if (!overview) {
    return <LoadingBlock message="Loading connection history..." />;
  }

  const handleTerminate = async (s: SessionDto) => {
    setBusyId(s.id);
    setGlobalError(null);
    try {
      await api.terminateSession(
        s.id,
        'Revoked',
        isAdmin ? 'Terminated from Administrator Portal' : 'Ended by Controller'
      );
      setGlobalNotice(`Terminated session ${s.id.slice(0, 8)}.`);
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
          <h2>{isAdmin ? 'Connections & Session Oversight' : 'Connections'}</h2>
          <p>
            {isAdmin
              ? 'Monitor adaptive WebRTC and TURN relay sessions across the platform and terminate active sessions immediately.'
              : 'Review your active and recent remote sessions. Start live screen control from the Leo Connect Windows Controller app.'}
          </p>
        </div>
      </div>

      <section className="lc-card">
        <div className="lc-toolbar">
          <input
            type="search"
            className="lc-input"
            placeholder="Search by computer, workstation, or state..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            aria-label="Search sessions"
          />
          <select
            className="lc-select"
            value={filter}
            onChange={e => setFilter(e.target.value as 'all' | 'active')}
            aria-label="Filter sessions"
          >
            <option value="all">All Sessions</option>
            <option value="active">Active Only</option>
          </select>
        </div>

        {filtered.length === 0 ? (
          <EmptyState
            title="No sessions match your filter"
            description="Remote sessions started between a trusted Controller and an online Host appear here in real time."
          />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Session</th>
                  <th>Host Computer</th>
                  <th>Controller Workstation</th>
                  <th>State</th>
                  <th>Transport</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map(s => {
                  const hostName =
                    overview.devices.find(d => d.id === s.hostDeviceId)?.displayName ?? s.hostDeviceId.slice(0, 8);
                  const isActive = ACTIVE_STATES.has(s.state);
                  return (
                    <tr key={s.id}>
                      <td>
                        <code className="lc-code-inline">{s.id.slice(0, 8)}</code>
                        <div className="lc-cell-sub">{formatDateTime(s.createdAt)}</div>
                      </td>
                      <td>
                        <strong>{hostName}</strong>
                        <div className="lc-cell-sub">{s.requestUnattended ? 'Unattended' : 'Interactive'}</div>
                      </td>
                      <td>{s.controllerDeviceName}</td>
                      <td>
                        <StatusBadge label={s.state} tone={deviceStatusTone(s.state)} dot />
                        {s.endReason && <div className="lc-cell-sub">{s.endReason}</div>}
                      </td>
                      <td>
                        <StatusBadge
                          label={s.selectedCandidateType || (s.relayOnlyEnforced ? 'TURN Relay-Only' : 'Adaptive WebRTC')}
                          tone="info"
                        />
                      </td>
                      <td>
                        {isActive ? (
                          <button
                            type="button"
                            className="lc-btn lc-btn-danger lc-btn-sm"
                            disabled={busyId === s.id}
                            onClick={() => setTerminateTarget(s)}
                          >
                            Terminate
                          </button>
                        ) : (
                          <span className="lc-cell-sub">Ended {formatDateTime(s.endedAt)}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmModal
        open={terminateTarget !== null}
        title="Terminate remote session?"
        description="This immediately ends the remote connection and notifies both Host and Controller endpoints."
        confirmLabel="Terminate Session"
        danger
        busy={busyId === terminateTarget?.id}
        onCancel={() => setTerminateTarget(null)}
        onConfirm={() => {
          if (!terminateTarget) return;
          const target = terminateTarget;
          setTerminateTarget(null);
          void handleTerminate(target);
        }}
      />
    </div>
  );
}
