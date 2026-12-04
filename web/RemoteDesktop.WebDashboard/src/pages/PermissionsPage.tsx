import { useState, type FormEvent } from 'react';
import {
  EmptyState,
  LoadingBlock,
  StatusBadge,
  formatDateTime,
  formatPermissionSummary
} from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import { PERMISSION_BUNDLES, PERMISSION_FLAGS } from '../types/api';

interface PermissionsPageProps {
  mode: 'admin' | 'controller';
}

export function PermissionsPage({ mode }: PermissionsPageProps) {
  const { api, overview, refreshData, setGlobalError, setGlobalNotice } = useAuth();
  const isAdmin = mode === 'admin';

  const [permUserId, setPermUserId] = useState('');
  const [permDeviceId, setPermDeviceId] = useState('');
  const [permBits, setPermBits] = useState<number>(PERMISSION_BUNDLES.standardControl);
  const [permUnattended, setPermUnattended] = useState(false);
  const [saving, setSaving] = useState(false);

  if (!overview) {
    return <LoadingBlock message="Loading access permissions..." />;
  }

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    if (!permUserId || !permDeviceId) return;
    setSaving(true);
    setGlobalError(null);
    try {
      await api.upsertPermission(permUserId, permDeviceId, permBits, permUnattended);
      setGlobalNotice('Access permission grant updated.');
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Access Permissions</h2>
          <p>
            {isAdmin
              ? 'Grant or adjust per-device screen viewing, input control, system audio, and unattended access rights.'
              : 'Review the access permissions granted to your account across authorised Windows computers.'}
          </p>
        </div>
      </div>

      <section className="lc-card">
        <h3 className="lc-card-title" style={{ marginBottom: 8 }}>How Permissions Work</h3>
        <div className="lc-grid-3">
          <div style={{ padding: 12, background: 'var(--lc-surface-subtle)', borderRadius: 8, border: '1px solid var(--lc-border)' }}>
            <strong>View Screen</strong>
            <div className="lc-cell-sub">Shows Host desktop video in read-only mode without sending mouse or keyboard input.</div>
          </div>
          <div style={{ padding: 12, background: 'var(--lc-surface-subtle)', borderRadius: 8, border: '1px solid var(--lc-border)' }}>
            <strong>Mouse &amp; Keyboard Control</strong>
            <div className="lc-cell-sub">Enables remote input on unlocked sessions; stoppable immediately on either end.</div>
          </div>
          <div style={{ padding: 12, background: 'var(--lc-surface-subtle)', borderRadius: 8, border: '1px solid var(--lc-border)' }}>
            <strong>System Audio</strong>
            <div className="lc-cell-sub">Streams Host playback audio via WASAPI loopback only; microphone remains blocked by default.</div>
          </div>
        </div>
      </section>

      <div className={isAdmin ? 'lc-grid-2' : 'lc-stack'}>
        {isAdmin && (
          <section className="lc-card">
            <div className="lc-card-header">
              <div>
                <h3 className="lc-card-title">Grant or Update Permission</h3>
                <p className="lc-card-subtitle">Assign least-privilege rights to a user for a specific Host computer</p>
              </div>
            </div>

            <form onSubmit={handleSave}>
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="perm-user">
                  Account
                </label>
                <select
                  id="perm-user"
                  className="lc-select"
                  required
                  value={permUserId}
                  onChange={e => setPermUserId(e.target.value)}
                  disabled={saving}
                >
                  <option value="">Select user account...</option>
                  {overview.users.map(u => (
                    <option key={u.id} value={u.id}>
                      {u.displayName} ({u.email} — {u.role})
                    </option>
                  ))}
                </select>
              </div>

              <div className="lc-field">
                <label className="lc-field-label" htmlFor="perm-device">
                  Host Computer
                </label>
                <select
                  id="perm-device"
                  className="lc-select"
                  required
                  value={permDeviceId}
                  onChange={e => setPermDeviceId(e.target.value)}
                  disabled={saving}
                >
                  <option value="">Select Host computer...</option>
                  {overview.devices.map(d => (
                    <option key={d.id} value={d.id}>
                      {d.displayName} ({d.status})
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ marginBottom: 14 }}>
                <div className="lc-field-label" style={{ marginBottom: 8 }}>Quick Presets</div>
                <div className="lc-btn-row">
                  <button
                    type="button"
                    className="lc-btn lc-btn-secondary lc-btn-sm"
                    onClick={() => setPermBits(PERMISSION_BUNDLES.standardControl)}
                  >
                    Standard Control
                  </button>
                  <button
                    type="button"
                    className="lc-btn lc-btn-secondary lc-btn-sm"
                    onClick={() => setPermBits(PERMISSION_BUNDLES.viewAndAudio)}
                  >
                    View + Audio
                  </button>
                  <button
                    type="button"
                    className="lc-btn lc-btn-secondary lc-btn-sm"
                    onClick={() => setPermBits(PERMISSION_BUNDLES.viewOnly)}
                  >
                    View Only
                  </button>
                </div>
              </div>

              <div style={{ marginBottom: 14 }}>
                <div className="lc-field-label" style={{ marginBottom: 8 }}>Permission Flags</div>
                {PERMISSION_FLAGS.map(f => (
                  <label key={f.label} className="lc-checkbox-row">
                    <input
                      type="checkbox"
                      checked={(permBits & f.bit) !== 0}
                      onChange={e =>
                        setPermBits(prev => (e.target.checked ? prev | f.bit : prev & ~f.bit))
                      }
                    />
                    <span>
                      <strong>{f.friendly}</strong> <span className="lc-cell-sub">({f.label})</span>
                    </span>
                  </label>
                ))}
              </div>

              <label className="lc-checkbox-row">
                <input
                  type="checkbox"
                  checked={permUnattended}
                  onChange={e => setPermUnattended(e.target.checked)}
                />
                <span>Allow unattended remote access for this user</span>
              </label>

              <button type="submit" className="lc-btn lc-btn-primary" style={{ marginTop: 8 }} disabled={saving}>
                {saving && <span className="lc-spinner" />}
                Save Permission Grant
              </button>
            </form>
          </section>
        )}

        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Current Permission Grants</h3>
              <p className="lc-card-subtitle">Effective explicit grants stored on the backend</p>
            </div>
          </div>

          {overview.permissions.length === 0 ? (
            <EmptyState
              title="No explicit permission grants"
              description={
                isAdmin
                  ? 'Use the form to assign permissions to a Controller account.'
                  : 'Devices you own inherit your Host-consented permissions; shared grants assigned by your Administrator appear here.'
              }
            />
          ) : (
            <div className="lc-table-wrap">
              <table className="lc-table">
                <thead>
                  <tr>
                    <th>Account</th>
                    <th>Computer</th>
                    <th>Granted Capabilities</th>
                    <th>Unattended</th>
                    <th>Granted</th>
                  </tr>
                </thead>
                <tbody>
                  {overview.permissions.map(p => (
                    <tr key={p.id}>
                      <td>{overview.users.find(u => u.id === p.userId)?.email ?? p.userId}</td>
                      <td>
                        <strong>{overview.devices.find(d => d.id === p.deviceId)?.displayName ?? p.deviceId}</strong>
                      </td>
                      <td>{formatPermissionSummary(p.permissions)}</td>
                      <td>
                        <StatusBadge
                          label={p.allowUnattendedAccess ? 'Allowed' : 'Interactive Only'}
                          tone={p.allowUnattendedAccess ? 'success' : 'neutral'}
                        />
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(p.grantedAt)}</td>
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
