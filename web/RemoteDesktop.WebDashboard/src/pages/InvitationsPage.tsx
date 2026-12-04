import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import {
  Alert,
  EmptyState,
  StatusBadge,
  deviceStatusTone,
  formatDateTime,
  formatPermissionSummary
} from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import {
  PERMISSION_BUNDLES,
  type InvitationCreatedDto,
  type InvitationLimitMode
} from '../types/api';

interface InvitationsPageProps {
  mode: 'admin' | 'controller';
}

export function InvitationsPage({ mode }: InvitationsPageProps) {
  const { api, session, invitations, overview, refreshData, setGlobalError, setGlobalNotice } = useAuth();
  const isAdmin = mode === 'admin';
  const senderDisplayName =
    session?.displayName && !session.displayName.includes('@')
      ? session.displayName.trim()
      : '';

  const [targetName, setTargetName] = useState('');
  const [expiresInMinutes, setExpiresInMinutes] = useState(60);
  const [maxUses, setMaxUses] = useState(1);
  const [limitMode, setLimitMode] = useState<InvitationLimitMode>('TotalConnections');
  const [isReusable, setIsReusable] = useState(false);
  const [bundle, setBundle] = useState<'fullSupport' | 'standard' | 'viewAudio' | 'viewOnly'>('fullSupport');
  const [enableUnattended, setEnableUnattended] = useState(true);
  const [autoApprove, setAutoApprove] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [latestCreated, setLatestCreated] = useState<InvitationCreatedDto | null>(null);

  const permissionMask =
    bundle === 'viewOnly'
      ? PERMISSION_BUNDLES.viewOnly
      : bundle === 'viewAudio'
        ? PERMISSION_BUNDLES.viewAndAudio
        : bundle === 'standard'
          ? PERMISSION_BUNDLES.standardControl
          : PERMISSION_BUNDLES.fullSupport;

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setGlobalError(null);
    try {
      const created = await api.createInvitation({
        targetDeviceName: targetName.trim() || undefined,
        expiresInMinutes,
        autoApprove,
        enableUnattended,
        grantedPermissions: permissionMask,
        organisationName: 'Leo Connect',
        maxUses,
        limitMode,
        isReusable
      });
      setLatestCreated(created);
      setTargetName('');
      setGlobalNotice('Created connection invitation for the standard universal Host application.');
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopy = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setGlobalNotice(`${label} copied to clipboard.`);
    } catch {
      setGlobalError('Could not access clipboard automatically. Please copy the value manually.');
    }
  };

  const pendingDevices = (overview?.devices ?? []).filter(d => d.status === 'PendingApproval' && !d.isRevoked);

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Invitations &amp; Approvals</h2>
          <p>
            Generate a secure connection invitation link for the single universal Leo Connect Host application. No custom Host builds are needed.
          </p>
        </div>
        <a href="/download/host" className="lc-btn lc-btn-secondary lc-btn-sm">
          Download Universal Host App
        </a>
      </div>

      <div className="lc-grid-2">
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Generate Connection Invitation</h3>
              <p className="lc-card-subtitle">
                Invited by:{' '}
                <strong>{senderDisplayName || 'Leo Connect Support'}</strong>{' '}
                (edit in{' '}
                <Link to={isAdmin ? '/admin/profile' : '/controller/profile'}>
                  My Profile
                </Link>
                )
              </p>
            </div>
          </div>

          <form onSubmit={handleCreate}>
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="inv-target-name">
                Friendly Computer Name (optional)
              </label>
              <input
                id="inv-target-name"
                type="text"
                className="lc-input"
                value={targetName}
                onChange={e => setTargetName(e.target.value)}
                placeholder="e.g. Office Desktop or Sarah's Laptop"
                disabled={submitting}
              />
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="inv-bundle">
                Access Permissions
              </label>
              <select
                id="inv-bundle"
                className="lc-select"
                value={bundle}
                onChange={e => setBundle(e.target.value as 'fullSupport' | 'standard' | 'viewAudio' | 'viewOnly')}
                disabled={submitting}
              >
                <option value="fullSupport">Full Remote Control (View + Mouse + Keyboard + Clipboard + File Transfer + Audio)</option>
                <option value="standard">Standard Control (View + Mouse + Keyboard + Audio)</option>
                <option value="viewAudio">View Screen + System Audio (Read-Only)</option>
                <option value="viewOnly">View Screen Only (Read-Only)</option>
              </select>
            </div>

            <div className="lc-grid-2">
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="inv-ttl">
                  Link Expiry (minutes)
                </label>
                <input
                  id="inv-ttl"
                  type="number"
                  className="lc-input"
                  min={5}
                  max={43200}
                  value={expiresInMinutes}
                  onChange={e => setExpiresInMinutes(Number(e.target.value))}
                  disabled={submitting}
                />
              </div>

              <div className="lc-field">
                <label className="lc-field-label" htmlFor="inv-max-uses">
                  Max Connections / Users (1–100)
                </label>
                <input
                  id="inv-max-uses"
                  type="number"
                  className="lc-input"
                  min={1}
                  max={100}
                  value={maxUses}
                  onChange={e => setMaxUses(Math.max(1, Math.min(100, Number(e.target.value) || 1)))}
                  disabled={submitting}
                />
              </div>
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="inv-limit-mode">
                Connection Limit Policy
              </label>
              <select
                id="inv-limit-mode"
                className="lc-select"
                value={limitMode}
                onChange={e => setLimitMode(e.target.value as InvitationLimitMode)}
                disabled={submitting}
              >
                <option value="TotalConnections">Total Permitted Connections / Enrolments</option>
                <option value="SimultaneousUsers">Maximum Simultaneous Users</option>
              </select>
            </div>

            <label className="lc-checkbox-row">
              <input
                type="checkbox"
                checked={isReusable}
                onChange={e => setIsReusable(e.target.checked)}
                disabled={submitting}
              />
              <span>Reusable invitation (valid until max uses or expiration)</span>
            </label>

            <label className="lc-checkbox-row">
              <input
                type="checkbox"
                checked={enableUnattended}
                onChange={e => setEnableUnattended(e.target.checked)}
                disabled={submitting}
              />
              <span>Request permanent unattended access on the Host computer</span>
            </label>

            <label className="lc-checkbox-row">
              <input
                type="checkbox"
                checked={autoApprove}
                onChange={e => setAutoApprove(e.target.checked)}
                disabled={submitting}
              />
              <span>Auto-approve device immediately upon Host consent</span>
            </label>

            <button type="submit" className="lc-btn lc-btn-primary" style={{ marginTop: 8 }} disabled={submitting}>
              {submitting && <span className="lc-spinner" />}
              Generate Invitation Link
            </button>
          </form>

          {latestCreated && (
            <div style={{ marginTop: 18 }}>
              <Alert tone="info">
                <div style={{ fontWeight: 700, marginBottom: 6 }}>Invitation Link Ready (shown once)</div>
                <div style={{ marginBottom: 8 }}>
                  <div className="lc-cell-sub">Share this link with the recipient (works with the standard universal Host app):</div>
                  <code className="lc-code-inline">{latestCreated.invitationUrl}</code>
                </div>
                <div style={{ marginBottom: 10 }}>
                  <div className="lc-cell-sub">Expires: {formatDateTime(latestCreated.invitation.expiresAt)}</div>
                </div>
                <div className="lc-btn-row">
                  <button
                    type="button"
                    className="lc-btn lc-btn-primary lc-btn-sm"
                    onClick={() => void handleCopy(latestCreated.invitationUrl, 'Invitation link')}
                  >
                    Copy &amp; Share Link
                  </button>
                  <button
                    type="button"
                    className="lc-btn lc-btn-secondary lc-btn-sm"
                    onClick={() => void handleCopy(latestCreated.rawToken, 'Invitation code')}
                  >
                    Copy Code
                  </button>
                  <a href="/download/host" className="lc-btn lc-btn-secondary lc-btn-sm">
                    Universal Host Installer
                  </a>
                </div>
              </Alert>
            </div>
          )}
        </section>

        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Pending Computer Approvals</h3>
              <p className="lc-card-subtitle">
                Approve or reject newly enrolled computers below — Controllers can approve their own Hosts directly without waiting for an Administrator.
              </p>
            </div>
          </div>

          {pendingDevices.length === 0 ? (
            <EmptyState
              title="No computers waiting for approval"
              description="When a Host machine completes enrolment without auto-approve, it will appear here."
            />
          ) : (
            <div className="lc-stack" style={{ gap: 10 }}>
              {pendingDevices.map(d => (
                <div
                  key={d.id}
                  style={{
                    display: 'flex',
                    flexWrap: 'wrap',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                    padding: 12,
                    border: '1px solid var(--lc-border)',
                    borderRadius: 10
                  }}
                >
                  <div>
                    <strong>{d.displayName}</strong>
                    <div className="lc-cell-sub">
                      {d.operatingSystem} • Registered {formatDateTime(d.registeredAt)}
                    </div>
                  </div>
                  <div className="lc-btn-row">
                    <button
                      type="button"
                      className="lc-btn lc-btn-success lc-btn-sm"
                      onClick={() =>
                        api
                          .approveDevice(d.id)
                          .then(() => {
                            setGlobalNotice(`Approved "${d.displayName}".`);
                            return refreshData();
                          })
                          .catch(err => setGlobalError((err as Error).message))
                      }
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      className="lc-btn lc-btn-danger lc-btn-sm"
                      onClick={() =>
                        api
                          .rejectDevice(d.id)
                          .then(() => {
                            setGlobalNotice(`Rejected "${d.displayName}".`);
                            return refreshData();
                          })
                          .catch(err => setGlobalError((err as Error).message))
                      }
                    >
                      Reject
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="lc-card">
        <div className="lc-card-header">
          <div>
            <h3 className="lc-card-title">Invitation History</h3>
            <p className="lc-card-subtitle">Track lifecycle status, usage limits, and revoke invitations immediately</p>
          </div>
        </div>

        {invitations.length === 0 ? (
          <EmptyState
            title="No invitations yet"
            description="Generate an invitation link above to connect a Windows Host computer."
          />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Target / Preview</th>
                  <th>Permissions &amp; Policy</th>
                  <th>Lifecycle State</th>
                  <th>Uses</th>
                  <th>Expires</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {invitations.map(inv => {
                  const canRevoke =
                    !inv.revokedAt &&
                    inv.lifecycleState !== 'Revoked' &&
                    inv.lifecycleState !== 'Consumed' &&
                    inv.lifecycleState !== 'Expired';
                  return (
                    <tr key={inv.id}>
                      <td>
                        <strong>{inv.targetDeviceName || 'Any Windows Host'}</strong>
                        <div className="lc-cell-sub">
                          <code className="lc-code-inline">{inv.maskedPreview}</code> • Invited by{' '}
                          {inv.issuedByDisplayName || 'Leo Connect Support'}
                          {isAdmin && inv.issuedByEmail ? ` (${inv.issuedByEmail})` : ''}
                        </div>
                      </td>
                      <td>
                        <div>{formatPermissionSummary(inv.grantedPermissions)}</div>
                        <div className="lc-cell-sub">
                          {inv.limitMode === 'SimultaneousUsers' ? 'Simultaneous limit' : 'Total limit'} •{' '}
                          {inv.isReusable ? 'Reusable' : 'Single-use'} • Unattended: {inv.enableUnattended ? 'Yes' : 'No'}
                        </div>
                      </td>
                      <td>
                        <StatusBadge label={inv.lifecycleState} tone={deviceStatusTone(inv.lifecycleState)} dot />
                        {inv.lastLifecycleError && (
                          <div className="lc-cell-sub" style={{ color: 'var(--lc-danger)' }}>
                            {inv.lastLifecycleError}
                          </div>
                        )}
                      </td>
                      <td>
                        {inv.usedCount ?? 0}/{inv.maxUses ?? 1}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(inv.expiresAt)}</td>
                      <td>
                        {canRevoke ? (
                          <button
                            type="button"
                            className="lc-btn lc-btn-danger lc-btn-sm"
                            onClick={() =>
                              api
                                .revokeInvitation(inv.id)
                                .then(() => {
                                  setGlobalNotice('Invitation revoked immediately.');
                                  return refreshData();
                                })
                                .catch(err => setGlobalError((err as Error).message))
                            }
                          >
                            Revoke
                          </button>
                        ) : (
                          <span className="lc-cell-sub">—</span>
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
    </div>
  );
}
