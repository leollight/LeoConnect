import { useState, type FormEvent } from 'react';
import {
  Alert,
  ConfirmModal,
  EmptyState,
  LoadingBlock,
  PasswordInput,
  PasswordPolicyChecklist,
  StatusBadge,
  deviceStatusTone,
  formatDateTime,
  validatePasswordClient
} from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import type { ControllerAccountDetailDto, UserDto } from '../types/api';

export function UsersPage() {
  const { api, overview, session, activationKeys, refreshData, setGlobalError, setGlobalNotice } = useAuth();

  const [newEmail, setNewEmail] = useState('');
  const [newName, setNewName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [creatingUser, setCreatingUser] = useState(false);

  const [keyNote, setKeyNote] = useState('');
  const [keyAssignedEmail, setKeyAssignedEmail] = useState('');
  const [keyMaxUses, setKeyMaxUses] = useState(1);
  const [keyInitialCredits, setKeyInitialCredits] = useState(5);
  const [keyQuota, setKeyQuota] = useState(10);
  const [keyExpiryHours, setKeyExpiryHours] = useState(24);
  const [issuingKey, setIssuingKey] = useState(false);
  const [latestKey, setLatestKey] = useState<string | null>(null);

  const [selectedUserId, setSelectedUserId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<ControllerAccountDetailDto | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [issueCreditsAmount, setIssueCreditsAmount] = useState(5);
  const [issueCreditsReason, setIssueCreditsReason] = useState('Administrator credit top-up');
  const [issuingCredits, setIssuingCredits] = useState(false);

  const [suspendTarget, setSuspendTarget] = useState<UserDto | null>(null);

  if (!overview) {
    return <LoadingBlock message="Loading accounts and activation keys..." />;
  }

  const loadAccountDetails = async (userId: string) => {
    setSelectedUserId(userId);
    setLoadingDetail(true);
    setGlobalError(null);
    try {
      const detail = await api.getControllerAccountDetails(userId);
      setSelectedDetail(detail);
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    setGlobalError(null);
    const pwErr = validatePasswordClient(newPassword);
    if (pwErr) {
      setGlobalError(pwErr);
      return;
    }
    setCreatingUser(true);
    try {
      await api.createUser(newEmail.trim(), newName.trim(), 'Controller', newPassword);
      setNewEmail('');
      setNewName('');
      setNewPassword('');
      setGlobalNotice('Controller account created (email verification required before first sign-in).');
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setCreatingUser(false);
    }
  };

  const handleIssueKey = async (e: FormEvent) => {
    e.preventDefault();
    setIssuingKey(true);
    setGlobalError(null);
    try {
      const created = await api.createActivationKey({
        expiresInMinutes: Math.max(1, keyExpiryHours) * 60,
        maxUses: Math.max(1, keyMaxUses),
        maxHostQuota: Math.max(0, keyQuota),
        initialHostCredits: Math.max(0, keyInitialCredits),
        assignedEmail: keyAssignedEmail.trim() || undefined,
        note: keyNote.trim() || undefined
      });
      setLatestKey(created.rawActivationKey);
      setKeyNote('');
      setKeyAssignedEmail('');
      setGlobalNotice(`Issued Controller activation key (${created.key.keyPreview}) with ${keyInitialCredits} initial Host credits.`);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setIssuingKey(false);
    }
  };

  const handleIssueCredits = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedDetail) return;
    setIssuingCredits(true);
    setGlobalError(null);
    try {
      const res = await api.issueHostCredits(
        selectedDetail.account.id,
        Math.max(1, issueCreditsAmount),
        issueCreditsReason.trim() || 'Administrator credit issuance'
      );
      setGlobalNotice(
        `Issued +${res.creditsIssued} Host credit(s) to ${selectedDetail.account.email} (new balance: ${res.newBalance}).`
      );
      await loadAccountDetails(selectedDetail.account.id);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setIssuingCredits(false);
    }
  };

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>People &amp; Accounts</h2>
          <p>
            Select any Controller account below to inspect their activation details, registered Hosts, security settings, and Host-credit history.
          </p>
        </div>
      </div>

      <section className="lc-card">
        <div className="lc-card-header">
          <div>
            <h3 className="lc-card-title">Controller &amp; Platform Accounts</h3>
            <p className="lc-card-subtitle">Click any email address or row to open full account details, registered Hosts, and Host-credit management</p>
          </div>
        </div>

        {overview.users.length === 0 ? (
          <EmptyState title="No accounts found" description="No user accounts are loaded." />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Username</th>
                  <th>Activated (UTC)</th>
                  <th>Host Credits</th>
                </tr>
              </thead>
              <tbody>
                {overview.users.map(u => {
                  const isSelected = selectedUserId === u.id;
                  return (
                    <tr
                      key={u.id}
                      onClick={() => void loadAccountDetails(u.id)}
                      style={{
                        cursor: 'pointer',
                        background: isSelected ? 'rgba(29, 99, 237, 0.08)' : undefined
                      }}
                    >
                      <td>
                        <strong style={{ color: 'var(--lc-primary, #1D63ED)' }}>{u.email}</strong>
                        <div className="lc-cell-sub">{u.role}</div>
                      </td>
                      <td>{u.username || u.displayName}</td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        {formatDateTime(u.activatedAt ?? u.createdAt)}
                      </td>
                      <td>
                        <StatusBadge
                          label={u.role === 'Administrator' ? 'Unlimited' : `${u.hostCreditBalance ?? 0} credits`}
                          tone={u.role === 'Administrator' ? 'navy' : (u.hostCreditBalance ?? 0) > 0 ? 'success' : 'warning'}
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {(loadingDetail || selectedDetail) && (
        <section className="lc-card">
          {loadingDetail ? (
            <LoadingBlock message="Loading Controller account details..." />
          ) : selectedDetail ? (
            <div className="lc-stack">
              <div className="lc-card-header">
                <div>
                  <h3 className="lc-card-title">
                    {selectedDetail.account.email} ({selectedDetail.account.username || selectedDetail.account.displayName})
                  </h3>
                  <p className="lc-card-subtitle">
                    Activated: {formatDateTime(selectedDetail.activatedAt ?? selectedDetail.account.createdAt)}
                    {selectedDetail.activatedViaKeyPreview ? ` • Key ${selectedDetail.activatedViaKeyPreview}` : ''}
                    {' • '}Host Credits: <strong>{selectedDetail.hostCreditBalance}</strong>
                  </p>
                </div>
                <div className="lc-btn-row">
                  <StatusBadge
                    label={selectedDetail.account.isDisabled ? 'Suspended' : 'Active'}
                    tone={selectedDetail.account.isDisabled ? 'danger' : 'success'}
                    dot
                  />
                  <StatusBadge
                    label={selectedDetail.account.emailTwoFactorEnabled || selectedDetail.account.mfaEnabled ? '2FA Enabled' : '2FA Off'}
                    tone={selectedDetail.account.emailTwoFactorEnabled || selectedDetail.account.mfaEnabled ? 'success' : 'neutral'}
                  />
                  {selectedDetail.account.id !== session?.userId && selectedDetail.account.role !== 'Administrator' && (
                    <button
                      type="button"
                      className={`lc-btn lc-btn-sm ${selectedDetail.account.isDisabled ? 'lc-btn-success' : 'lc-btn-danger'}`}
                      onClick={() => {
                        if (selectedDetail.account.isDisabled) {
                          api
                            .updateUserStatus(selectedDetail.account.id, false)
                            .then(() => {
                              setGlobalNotice(`Restored ${selectedDetail.account.email}.`);
                              return Promise.all([loadAccountDetails(selectedDetail.account.id), refreshData()]);
                            })
                            .catch(err => setGlobalError((err as Error).message));
                        } else {
                          setSuspendTarget(selectedDetail.account);
                        }
                      }}
                    >
                      {selectedDetail.account.isDisabled ? 'Restore Account' : 'Suspend Account'}
                    </button>
                  )}
                </div>
              </div>

              <div className="lc-grid-2">
                <div>
                  <h4 style={{ marginTop: 0 }}>Issue Additional Host Credits</h4>
                  <form onSubmit={handleIssueCredits}>
                    <div className="lc-grid-2" style={{ gap: 10 }}>
                      <div className="lc-field">
                        <label className="lc-field-label" htmlFor="issue-credits-qty">
                          Quantity
                        </label>
                        <input
                          id="issue-credits-qty"
                          type="number"
                          className="lc-input"
                          min={1}
                          max={10000}
                          value={issueCreditsAmount}
                          onChange={e => setIssueCreditsAmount(Number(e.target.value))}
                          disabled={issuingCredits}
                        />
                      </div>
                      <div className="lc-field">
                        <label className="lc-field-label" htmlFor="issue-credits-reason">
                          Reason / Note
                        </label>
                        <input
                          id="issue-credits-reason"
                          type="text"
                          className="lc-input"
                          value={issueCreditsReason}
                          onChange={e => setIssueCreditsReason(e.target.value)}
                          disabled={issuingCredits}
                        />
                      </div>
                    </div>
                    <button type="submit" className="lc-btn lc-btn-primary lc-btn-sm" disabled={issuingCredits}>
                      {issuingCredits && <span className="lc-spinner" />}
                      Issue Host Credits &amp; Notify User
                    </button>
                  </form>
                </div>

                <div>
                  <h4 style={{ marginTop: 0 }}>Registered Hosts ({selectedDetail.hosts.length})</h4>
                  {selectedDetail.hosts.length === 0 ? (
                    <p className="lc-cell-sub">This Controller does not have any registered Hosts yet.</p>
                  ) : (
                    <div className="lc-table-wrap">
                      <table className="lc-table">
                        <thead>
                          <tr>
                            <th>Computer</th>
                            <th>Availability</th>
                            <th>Last Seen</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedDetail.hosts.map(h => (
                            <tr key={h.id}>
                              <td>
                                <strong>{h.displayName}</strong>
                                <div className="lc-cell-sub">{h.observedPublicIp || h.operatingSystem}</div>
                              </td>
                              <td>
                                <StatusBadge label={h.status} tone={deviceStatusTone(h.status)} dot />
                              </td>
                              <td style={{ whiteSpace: 'nowrap' }}>
                                {formatDateTime(h.lastSeenAt ?? h.lastOnlineAt ?? h.registeredAt)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>

              <div>
                <h4>Credit Transaction History</h4>
                {selectedDetail.creditHistory.length === 0 ? (
                  <p className="lc-cell-sub">No credit transactions recorded yet.</p>
                ) : (
                  <div className="lc-table-wrap">
                    <table className="lc-table">
                      <thead>
                        <tr>
                          <th>Date (UTC)</th>
                          <th>Type</th>
                          <th>Delta</th>
                          <th>Balance After</th>
                          <th>Reason</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedDetail.creditHistory.map(tx => (
                          <tr key={tx.id}>
                            <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(tx.createdAt)}</td>
                            <td>{tx.transactionType}</td>
                            <td>{tx.delta >= 0 ? `+${tx.delta}` : tx.delta}</td>
                            <td>{tx.balanceAfter}</td>
                            <td>{tx.reason}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          ) : null}
        </section>
      )}

      <div className="lc-grid-2">
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Create Controller Account</h3>
              <p className="lc-card-subtitle">Provision a Controller directly (verification email sent automatically)</p>
            </div>
          </div>

          <form onSubmit={handleCreateUser}>
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="user-email">
                Email Address
              </label>
              <input
                id="user-email"
                type="email"
                className="lc-input"
                required
                value={newEmail}
                onChange={e => setNewEmail(e.target.value)}
                placeholder="controller@company.com"
                disabled={creatingUser}
              />
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="user-name">
                Display Name
              </label>
              <input
                id="user-name"
                type="text"
                className="lc-input"
                required
                value={newName}
                onChange={e => setNewName(e.target.value)}
                placeholder="Jordan Lee"
                disabled={creatingUser}
              />
            </div>

            <PasswordInput
              id="user-password"
              label="Initial Password"
              value={newPassword}
              onChange={setNewPassword}
              autoComplete="new-password"
              minLength={8}
              disabled={creatingUser}
            />
            <div style={{ marginTop: -8, marginBottom: 14 }}>
              <PasswordPolicyChecklist password={newPassword} />
            </div>

            <button type="submit" className="lc-btn lc-btn-primary" disabled={creatingUser}>
              {creatingUser && <span className="lc-spinner" />}
              Create Controller Account
            </button>
          </form>
        </section>

        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Controller Activation Keys</h3>
              <p className="lc-card-subtitle">Assign initial Host credits and controlled redemption limits</p>
            </div>
          </div>

          <form onSubmit={handleIssueKey}>
            <div className="lc-grid-2" style={{ gap: 10 }}>
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="key-email">
                  Bind to Email (optional)
                </label>
                <input
                  id="key-email"
                  type="email"
                  className="lc-input"
                  value={keyAssignedEmail}
                  onChange={e => setKeyAssignedEmail(e.target.value)}
                  placeholder="Optional email restriction"
                  disabled={issuingKey}
                />
              </div>
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="key-note">
                  Note / Recipient
                </label>
                <input
                  id="key-note"
                  type="text"
                  className="lc-input"
                  value={keyNote}
                  onChange={e => setKeyNote(e.target.value)}
                  placeholder="Support Team"
                  disabled={issuingKey}
                />
              </div>
            </div>

            <div className="lc-grid-2" style={{ gap: 10 }}>
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="key-credits">
                  Initial Host Credits
                </label>
                <input
                  id="key-credits"
                  type="number"
                  className="lc-input"
                  min={0}
                  max={10000}
                  value={keyInitialCredits}
                  onChange={e => setKeyInitialCredits(Number(e.target.value))}
                  disabled={issuingKey}
                />
              </div>
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="key-hours">
                  Expiry (hours)
                </label>
                <input
                  id="key-hours"
                  type="number"
                  className="lc-input"
                  min={1}
                  max={720}
                  value={keyExpiryHours}
                  onChange={e => setKeyExpiryHours(Number(e.target.value))}
                  disabled={issuingKey}
                />
              </div>
            </div>

            <div className="lc-grid-2" style={{ gap: 10 }}>
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="key-uses">
                  Max Uses
                </label>
                <input
                  id="key-uses"
                  type="number"
                  className="lc-input"
                  min={1}
                  max={50}
                  value={keyMaxUses}
                  onChange={e => setKeyMaxUses(Number(e.target.value))}
                  disabled={issuingKey}
                />
              </div>
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="key-quota">
                  Host Quota
                </label>
                <input
                  id="key-quota"
                  type="number"
                  className="lc-input"
                  min={0}
                  max={1000}
                  value={keyQuota}
                  onChange={e => setKeyQuota(Number(e.target.value))}
                  disabled={issuingKey}
                />
              </div>
            </div>

            <button type="submit" className="lc-btn lc-btn-primary" disabled={issuingKey}>
              {issuingKey && <span className="lc-spinner" />}
              Issue Activation Key
            </button>
          </form>

          {latestKey && (
            <div style={{ marginTop: 14 }}>
              <Alert tone="info" onDismiss={() => setLatestKey(null)}>
                <strong>Activation Key (shown once):</strong>{' '}
                <code className="lc-code-inline">{latestKey}</code>
              </Alert>
            </div>
          )}

          {activationKeys.length > 0 && (
            <div className="lc-table-wrap" style={{ marginTop: 14 }}>
              <table className="lc-table" style={{ minWidth: 440 }}>
                <thead>
                  <tr>
                    <th>Preview</th>
                    <th>Credits</th>
                    <th>Uses</th>
                    <th>Expires</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {activationKeys.map(k => (
                    <tr key={k.id}>
                      <td>
                        <code className="lc-code-inline">{k.keyPreview}</code>
                        {k.note && <div className="lc-cell-sub">{k.note}</div>}
                      </td>
                      <td>{k.initialHostCredits ?? 0}</td>
                      <td>
                        {k.usedCount}/{k.maxUses}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(k.expiresAt)}</td>
                      <td>
                        {k.isActive ? (
                          <button
                            type="button"
                            className="lc-btn lc-btn-danger lc-btn-sm"
                            onClick={() =>
                              api
                                .revokeActivationKey(k.id)
                                .then(() => {
                                  setGlobalNotice('Revoked activation key.');
                                  return refreshData();
                                })
                                .catch(err => setGlobalError((err as Error).message))
                            }
                          >
                            Revoke
                          </button>
                        ) : (
                          <StatusBadge label={k.revokedAt ? 'Revoked' : 'Used/Expired'} tone="neutral" />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <ConfirmModal
        open={suspendTarget !== null}
        title={`Suspend ${suspendTarget?.email ?? ''}?`}
        description="Suspending this Controller account immediately revokes their refresh tokens, rotates their security stamp, and terminates all active remote sessions."
        confirmLabel="Suspend Account"
        danger
        onCancel={() => setSuspendTarget(null)}
        onConfirm={() => {
          if (!suspendTarget) return;
          const target = suspendTarget;
          setSuspendTarget(null);
          api
            .updateUserStatus(target.id, true)
            .then(() => {
              setGlobalNotice(`Suspended Controller account "${target.email}".`);
              return Promise.all([
                selectedUserId === target.id ? loadAccountDetails(target.id) : Promise.resolve(),
                refreshData()
              ]);
            })
            .catch(err => setGlobalError((err as Error).message));
        }}
      />
    </div>
  );
}
