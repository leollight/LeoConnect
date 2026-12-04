import { useEffect, useRef, useState } from 'react';
import { Alert, StatusBadge } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import type { DiagnosticCheckStatus, DiagnosticRunDto } from '../types/api';

function checkStatusTone(status: DiagnosticCheckStatus): 'success' | 'warning' | 'danger' | 'info' | 'neutral' {
  switch (status) {
    case 'Passed':
      return 'success';
    case 'Warning':
    case 'UnableToPerform':
      return 'warning';
    case 'Failed':
    case 'TimedOut':
      return 'danger';
    case 'Running':
      return 'info';
    default:
      return 'neutral';
  }
}

function formatRunForClipboard(run: DiagnosticRunDto): string {
  const lines: string[] = [
    `Leo Connect System Diagnostics (${run.scope} Scope)`,
    `Run ID      : ${run.runId}`,
    `Status      : ${run.status}`,
    `Started UTC : ${run.startedAtUtc}`,
    run.completedAtUtc ? `Completed   : ${run.completedAtUtc} (${run.totalDurationMs} ms)` : `Elapsed     : ${run.totalDurationMs} ms`,
    `Summary     : ${run.overallSummary}`,
    `Totals      : ${run.passedCount} passed, ${run.warningCount} warnings, ${run.failedCount} failed, ${run.skippedCount} skipped, ${run.timedOutCount} timed out`,
    '------------------------------------------------------------------------'
  ];

  for (const c of run.checks) {
    const dur = c.durationMs != null ? `${c.durationMs} ms` : 'pending';
    lines.push(`[${c.status.toUpperCase()}] ${c.name} (${c.affectedService}) — ${dur}`);
    lines.push(`  ${c.summary}`);
    if (c.detail) lines.push(`  Detail: ${c.detail}`);
    if (c.remediation) lines.push(`  Action: ${c.remediation}`);
  }
  return lines.join('\n');
}

export function HelpDiagnosticsPage({ mode }: { mode?: 'admin' | 'controller' } = {}) {
  const { api, isAdmin: authIsAdmin, liveStatus, refreshLiveStatus, setGlobalError, setGlobalNotice } = useAuth();
  const isAdmin = mode ? mode === 'admin' : authIsAdmin;
  const [run, setRun] = useState<DiagnosticRunDto | null>(null);
  const [running, setRunning] = useState(false);
  const [clientError, setClientError] = useState<string | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  const stopPolling = () => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      stopPolling();
    };
  }, []);

  const pollRun = async (runId: string) => {
    try {
      const updated = await api.getDiagnosticsRun(runId);
      if (!mountedRef.current) return;
      setRun(updated);

      if (updated.status === 'Running') {
        pollTimerRef.current = window.setTimeout(() => {
          void pollRun(runId);
        }, 450);
      } else {
        setRunning(false);
        void refreshLiveStatus();
      }
    } catch (err) {
      if (!mountedRef.current) return;
      setRunning(false);
      const msg = (err as Error).message || 'Lost connection while polling diagnostics.';
      setClientError(msg);
      setGlobalError(msg);
    }
  };

  const handleRunDiagnostics = async () => {
    if (running) return;
    stopPolling();
    setClientError(null);
    setRunning(true);

    try {
      const started = await api.startDiagnosticsRun();
      if (!mountedRef.current) return;
      setRun(started);

      if (started.status === 'Running') {
        pollTimerRef.current = window.setTimeout(() => {
          void pollRun(started.runId);
        }, 350);
      } else {
        setRunning(false);
        void refreshLiveStatus();
      }
    } catch (err) {
      if (!mountedRef.current) return;
      setRunning(false);
      const msg = (err as Error).message || 'Unable to start backend diagnostics.';
      setClientError(msg);
      setGlobalError(msg);
    }
  };

  const handleCancelDiagnostics = async () => {
    stopPolling();
    if (!run) {
      setRunning(false);
      return;
    }
    try {
      const cancelled = await api.cancelDiagnosticsRun(run.runId);
      if (mountedRef.current) {
        setRun(cancelled);
      }
    } catch {
      // Ignore cancel errors if run already finished.
    } finally {
      if (mountedRef.current) {
        setRunning(false);
      }
    }
  };

  const handleCopyReport = async () => {
    if (!run) return;
    try {
      await navigator.clipboard.writeText(formatRunForClipboard(run));
      setGlobalNotice('Redacted diagnostics report copied to clipboard.');
    } catch {
      setGlobalError('Could not access clipboard.');
    }
  };

  const overallTone =
    !run
      ? 'neutral'
      : run.status === 'Completed'
        ? 'success'
        : run.status === 'CompletedWithWarnings'
          ? 'warning'
          : run.status === 'Running'
            ? 'info'
            : run.status === 'Cancelled'
              ? 'neutral'
              : 'danger';

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>{isAdmin ? 'System Diagnostics & Support' : 'Help & Diagnostics'}</h2>
          <p>
            {isAdmin
              ? 'Run real multi-stage checks across API connectivity, database, installer SHA-256 integrity, invitations, authentication, TURN/STUN reachability, build pipeline, and code signing.'
              : 'Run real service connectivity and readiness checks for your Leo Connect workspace.'}
          </p>
        </div>
        <div className="lc-btn-row">
          <button
            type="button"
            className="lc-btn lc-btn-primary"
            onClick={() => void handleRunDiagnostics()}
            disabled={running}
          >
            {running ? <span className="lc-spinner" /> : null}
            {running ? 'Running Diagnostics…' : run ? 'Run Diagnostics Again' : 'Run Diagnostics'}
          </button>
          {running && (
            <button
              type="button"
              className="lc-btn lc-btn-danger"
              onClick={() => void handleCancelDiagnostics()}
            >
              Cancel
            </button>
          )}
          {run && !running && (
            <button
              type="button"
              className="lc-btn lc-btn-secondary"
              onClick={() => void handleCopyReport()}
            >
              Copy Redacted Report
            </button>
          )}
        </div>
      </div>

      <section className="lc-card">
        <div className="lc-card-header">
          <div>
            <h3 className="lc-card-title">Live Connection &amp; Diagnostic Job</h3>
            <p className="lc-card-subtitle">
              All tokens, passwords, connection strings, and signing keys are automatically redacted.
            </p>
          </div>
          <StatusBadge label={liveStatus.label} tone={liveStatus.tone} dot />
        </div>

        {clientError && (
          <Alert tone="error">
            <strong>Diagnostic check could not reach the backend API:</strong> {clientError}
            <div style={{ marginTop: 8 }}>
              <button
                type="button"
                className="lc-btn lc-btn-secondary lc-btn-sm"
                onClick={() => void handleRunDiagnostics()}
                disabled={running}
              >
                Retry Diagnostics
              </button>
            </div>
          </Alert>
        )}

        {!run && !clientError && (
          <div style={{ color: 'var(--lc-text-muted)', fontSize: 13.5, padding: '8px 0' }}>
            Select <strong>Run Diagnostics</strong> to execute live backend checks and inspect real service health.
          </div>
        )}

        {run && (
          <div className="lc-stack" style={{ gap: 14 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <StatusBadge label={run.status} tone={overallTone} dot />
                <strong style={{ fontSize: 14 }}>{run.overallSummary}</strong>
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--lc-text-muted)' }}>
                Scope: <strong>{run.scope}</strong> &middot; {run.completedChecks}/{run.totalChecks} checks &middot; {run.totalDurationMs} ms
              </div>
            </div>

            <div
              role="progressbar"
              aria-valuenow={run.progressPercent}
              aria-valuemin={0}
              aria-valuemax={100}
              style={{
                height: 8,
                borderRadius: 999,
                background: '#e2e8f0',
                overflow: 'hidden'
              }}
            >
              <div
                style={{
                  width: `${Math.min(100, Math.max(0, run.progressPercent))}%`,
                  height: '100%',
                  background:
                    run.status === 'Failed'
                      ? '#dc2626'
                      : run.status === 'CompletedWithWarnings'
                        ? '#d97706'
                        : '#1d63ed',
                  transition: 'width 200ms ease'
                }}
              />
            </div>

            {run.currentCheckName && run.status === 'Running' && (
              <div style={{ fontSize: 12.5, color: 'var(--lc-text-muted)' }}>
                Currently checking: <strong>{run.currentCheckName}</strong>…
              </div>
            )}

            <div className="lc-stat-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))' }}>
              <div className="lc-stat-card">
                <div className="lc-stat-label">Passed</div>
                <div className="lc-stat-value success">{run.passedCount}</div>
              </div>
              <div className="lc-stat-card">
                <div className="lc-stat-label">Warnings</div>
                <div className="lc-stat-value warning">{run.warningCount}</div>
              </div>
              <div className="lc-stat-card">
                <div className="lc-stat-label">Failed</div>
                <div className="lc-stat-value" style={{ color: run.failedCount > 0 ? '#dc2626' : undefined }}>{run.failedCount}</div>
              </div>
              <div className="lc-stat-card">
                <div className="lc-stat-label">Skipped</div>
                <div className="lc-stat-value">{run.skippedCount}</div>
              </div>
              <div className="lc-stat-card">
                <div className="lc-stat-label">Timed Out</div>
                <div className="lc-stat-value" style={{ color: run.timedOutCount > 0 ? '#dc2626' : undefined }}>{run.timedOutCount}</div>
              </div>
            </div>

            <div className="lc-table-wrap">
              <table className="lc-table" style={{ minWidth: 680 }}>
                <thead>
                  <tr>
                    <th>Check</th>
                    <th>Affected Service</th>
                    <th>Status</th>
                    <th>Duration</th>
                    <th>Result &amp; Guidance</th>
                  </tr>
                </thead>
                <tbody>
                  {run.checks.map(check => (
                    <tr key={check.key}>
                      <td>
                        <strong>{check.name}</strong>
                        <div className="lc-cell-sub">{check.category}</div>
                      </td>
                      <td>{check.affectedService}</td>
                      <td>
                        <StatusBadge label={check.status} tone={checkStatusTone(check.status)} dot />
                      </td>
                      <td>{check.durationMs != null ? `${check.durationMs} ms` : '—'}</td>
                      <td>
                        <div>{check.summary}</div>
                        {check.detail && (
                          <div className="lc-cell-sub" style={{ marginTop: 3 }}>
                            {check.detail}
                          </div>
                        )}
                        {check.remediation && (
                          <div style={{ marginTop: 4, fontSize: 12, color: '#92400e', fontWeight: 500 }}>
                            Suggested action: {check.remediation}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      <div className="lc-grid-2">
        <section className="lc-card">
          <h3 className="lc-card-title">How Leo Connect Works</h3>
          <ol className="lc-list" style={{ marginTop: 10 }}>
            <li>Generate a single-use Host invitation from <strong>Add Computer</strong> / <strong>Invitations</strong>.</li>
            <li>Send the invitation link to the Windows Host user so they can download the installer.</li>
            <li>The Host user reviews permissions and gives explicit consent inside the Windows installer wizard.</li>
            <li>Connect using the Leo Connect Windows Controller app whenever the computer is online.</li>
          </ol>
        </section>

        <section className="lc-card">
          <h3 className="lc-card-title">Security &amp; Consent Guarantees</h3>
          <ul className="lc-list" style={{ marginTop: 10 }}>
            <li>Downloading the installer never silently grants access — consent is confirmed inside the Windows setup wizard.</li>
            <li>Revoked credentials and revoked workstations remain blocked until explicitly restored by an Administrator.</li>
            <li>The Host always sees an active session banner with a one-click <strong>Stop &amp; Revoke Now</strong> button.</li>
          </ul>
        </section>
      </div>
    </div>
  );
}
