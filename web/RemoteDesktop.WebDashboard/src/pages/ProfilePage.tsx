import { useEffect, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Alert,
  ConfirmModal,
  PasswordInput,
  PasswordPolicyChecklist,
  StatusBadge,
  formatDateTime,
  validatePasswordClient
} from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import type { MfaEnrolResponseDto } from '../types/api';

export function ProfilePage() {
  const {
    api,
    session,
    currentUser,
    applySession,
    refreshCurrentUser,
    signOut,
    setGlobalError,
    setGlobalNotice
  } = useAuth();
  const navigate = useNavigate();

  const [displayName, setDisplayName] = useState(currentUser?.displayName ?? session?.displayName ?? '');
  const [savingProfile, setSavingProfile] = useState(false);

  // Email change
  const [newEmail, setNewEmail] = useState('');
  const [emailChangePassword, setEmailChangePassword] = useState('');
  const [emailChangeToken, setEmailChangeToken] = useState('');
  const [requestingEmail, setRequestingEmail] = useState(false);
  const [confirmingEmail, setConfirmingEmail] = useState(false);

  // Password change
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwMfaCode, setPwMfaCode] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  // MFA management
  const [mfaEnrolment, setMfaEnrolment] = useState<MfaEnrolResponseDto | null>(null);
  const [mfaVerifyCode, setMfaVerifyCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disableMfaPassword, setDisableMfaPassword] = useState('');
  const [disableMfaCode, setDisableMfaCode] = useState('');
  const [mfaBusy, setMfaBusy] = useState(false);

  // Sign out confirmation
  const [confirmSignOut, setConfirmSignOut] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  useEffect(() => {
    setDisplayName(currentUser?.displayName ?? session?.displayName ?? '');
  }, [currentUser?.displayName, session?.displayName]);

  const userEmail = currentUser?.email ?? session?.email ?? '';
  const userRole = currentUser?.role ?? session?.role ?? '';
  const mfaEnabled = currentUser?.mfaEnabled ?? session?.mfaEnabled ?? false;

  const handleSaveProfile = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = displayName.trim().replace(/\s+/g, ' ');
    if (cleaned.length < 2 || cleaned.length > 80) {
      setGlobalError('Display name must be between 2 and 80 characters.');
      return;
    }
    setSavingProfile(true);
    setGlobalError(null);
    try {
      const updated = await api.updateProfile(cleaned);
      setDisplayName(updated.displayName);
      await refreshCurrentUser();
      setGlobalNotice('Your display name has been updated and will be shown as your inviter name on future Host invitations.');
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setSavingProfile(false);
    }
  };

  const handleRequestEmailChange = async (e: FormEvent) => {
    e.preventDefault();
    if (!newEmail.trim() || !newEmail.includes('@')) {
      setGlobalError('Enter a valid new email address.');
      return;
    }
    if (!emailChangePassword) {
      setGlobalError('Enter your current password to request an email change.');
      return;
    }
    setRequestingEmail(true);
    setGlobalError(null);
    try {
      const res = await api.requestEmailChange(newEmail.trim(), emailChangePassword);
      setEmailChangePassword('');
      setGlobalNotice(res.message);
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setRequestingEmail(false);
    }
  };

  const handleConfirmEmailChange = async (e: FormEvent) => {
    e.preventDefault();
    if (!emailChangeToken.trim()) return;
    setConfirmingEmail(true);
    setGlobalError(null);
    try {
      const res = await api.confirmEmailChange(emailChangeToken.trim());
      setEmailChangeToken('');
      await signOut();
      navigate(userRole === 'Administrator' ? '/login/admin' : '/login/controller', { replace: true });
      setGlobalNotice(res.message);
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setConfirmingEmail(false);
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setGlobalError(null);
    const pwErr = validatePasswordClient(newPassword);
    if (pwErr) {
      setGlobalError(pwErr);
      return;
    }
    if (newPassword !== confirmPassword) {
      setGlobalError('New passwords do not match.');
      return;
    }
    setChangingPassword(true);
    try {
      const nextSession = await api.changePassword({
        currentPassword,
        newPassword,
        confirmPassword,
        mfaCode: pwMfaCode.trim() || undefined
      });
      applySession(nextSession);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPwMfaCode('');
      setGlobalNotice(nextSession.message || 'Password updated successfully.');
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setChangingPassword(false);
    }
  };

  const handleEnrolMfa = async () => {
    setMfaBusy(true);
    setGlobalError(null);
    try {
      const res = await api.enrolMfa();
      setMfaEnrolment(res);
      setRecoveryCodes(null);
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setMfaBusy(false);
    }
  };

  const handleVerifyMfa = async (e: FormEvent) => {
    e.preventDefault();
    if (!mfaVerifyCode.trim()) return;
    setMfaBusy(true);
    setGlobalError(null);
    try {
      const res = await api.verifyMfa(mfaVerifyCode.trim());
      setRecoveryCodes(res.recoveryCodes);
      setMfaEnrolment(null);
      setMfaVerifyCode('');
      await refreshCurrentUser();
      setGlobalNotice('Two-factor authentication enabled. Save your single-use recovery codes securely.');
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setMfaBusy(false);
    }
  };

  const handleDisableMfa = async (e: FormEvent) => {
    e.preventDefault();
    if (!disableMfaPassword) {
      setGlobalError('Enter your current password to disable 2FA.');
      return;
    }
    setMfaBusy(true);
    setGlobalError(null);
    try {
      await api.disableMfa(disableMfaPassword, disableMfaCode.trim() || undefined);
      setDisableMfaPassword('');
      setDisableMfaCode('');
      setRecoveryCodes(null);
      await refreshCurrentUser();
      setGlobalNotice('Two-factor authentication has been disabled.');
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setMfaBusy(false);
    }
  };

  const handleSignOut = async () => {
    setSigningOut(true);
    try {
      await signOut();
      navigate(userRole === 'Administrator' ? '/login/admin' : '/login/controller', { replace: true });
    } finally {
      setSigningOut(false);
      setConfirmSignOut(false);
    }
  };

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>My Profile</h2>
          <p>Manage your display name (used to identify you on Host invitations), verified email address, password, two-factor authentication, and active session.</p>
        </div>
        <button type="button" className="lc-btn lc-btn-danger" onClick={() => setConfirmSignOut(true)}>
          Sign Out
        </button>
      </div>

      {/* Account Overview Summary */}
      <section className="lc-card">
        <div className="lc-card-header">
          <div>
            <h3 className="lc-card-title">Account Summary</h3>
            <p className="lc-card-subtitle">Roles are strictly enforced server-side and cannot be modified here</p>
          </div>
          <div className="lc-btn-row">
            <StatusBadge label={`Role: ${userRole}`} tone={userRole === 'Administrator' ? 'navy' : 'info'} dot />
            <StatusBadge
              label={currentUser?.emailVerified === false ? 'Email Unverified' : 'Email Verified'}
              tone={currentUser?.emailVerified === false ? 'warning' : 'success'}
            />
            <StatusBadge
              label={mfaEnabled ? '2FA Enabled' : '2FA Disabled'}
              tone={mfaEnabled ? 'success' : 'neutral'}
            />
          </div>
        </div>
        <div className="lc-grid-3">
          <div>
            <div className="lc-stat-label">Username / Display Name</div>
            <div style={{ fontWeight: 700, marginTop: 4 }}>{currentUser?.displayName || session?.displayName}</div>
          </div>
          <div>
            <div className="lc-stat-label">Email Address</div>
            <div style={{ fontWeight: 700, marginTop: 4 }}>{userEmail}</div>
          </div>
          <div>
            <div className="lc-stat-label">Member Since</div>
            <div style={{ fontWeight: 700, marginTop: 4 }}>{formatDateTime(currentUser?.createdAt)}</div>
          </div>
        </div>
      </section>

      <div className="lc-grid-2">
        {/* Change Display Name */}
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Change Username / Display Name</h3>
              <p className="lc-card-subtitle">Shown across Leo Connect dashboards and audit trails</p>
            </div>
          </div>
          <form onSubmit={handleSaveProfile}>
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="prof-name">
                Display Name
              </label>
              <input
                id="prof-name"
                type="text"
                className="lc-input"
                maxLength={128}
                required
                value={displayName}
                onChange={e => setDisplayName(e.target.value)}
                disabled={savingProfile}
              />
            </div>
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="prof-role">
                Assigned Role (Read-Only)
              </label>
              <input id="prof-role" type="text" className="lc-input" value={userRole} disabled />
            </div>
            <button type="submit" className="lc-btn lc-btn-primary" disabled={savingProfile}>
              {savingProfile && <span className="lc-spinner" />}
              Save Display Name
            </button>
          </form>
        </section>

        {/* Change Email Address */}
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Change Email Address</h3>
              <p className="lc-card-subtitle">Requires current password and verification at the new address</p>
            </div>
          </div>
          <form onSubmit={handleRequestEmailChange}>
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="prof-new-email">
                New Email Address
              </label>
              <input
                id="prof-new-email"
                type="email"
                className="lc-input"
                required
                value={newEmail}
                onChange={e => setNewEmail(e.target.value)}
                placeholder="new-address@company.com"
                disabled={requestingEmail}
              />
            </div>
            <PasswordInput
              id="prof-email-pw"
              label="Current Password"
              value={emailChangePassword}
              onChange={setEmailChangePassword}
              disabled={requestingEmail}
            />
            <button type="submit" className="lc-btn lc-btn-primary" disabled={requestingEmail}>
              {requestingEmail && <span className="lc-spinner" />}
              Send Verification Link to New Email
            </button>
          </form>

          <hr style={{ border: 0, borderTop: '1px solid var(--lc-border)', margin: '18px 0' }} />

          <form onSubmit={handleConfirmEmailChange}>
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="prof-email-token">
                Already have an email-change token?
              </label>
              <input
                id="prof-email-token"
                type="text"
                className="lc-input lc-input-mono"
                value={emailChangeToken}
                onChange={e => setEmailChangeToken(e.target.value)}
                placeholder="EMC...."
                disabled={confirmingEmail}
              />
            </div>
            <button type="submit" className="lc-btn lc-btn-secondary lc-btn-sm" disabled={confirmingEmail || !emailChangeToken.trim()}>
              {confirmingEmail && <span className="lc-spinner" />}
              Confirm Email Change
            </button>
          </form>
        </section>
      </div>

      <div className="lc-grid-2">
        {/* Change Password */}
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Change Password</h3>
              <p className="lc-card-subtitle">Revokes all other signed-in sessions immediately</p>
            </div>
          </div>

          <form onSubmit={handleChangePassword}>
            <PasswordInput
              id="cp-current"
              label="Current Password"
              value={currentPassword}
              onChange={setCurrentPassword}
              disabled={changingPassword}
            />

            <PasswordInput
              id="cp-new"
              label="New Password"
              value={newPassword}
              onChange={setNewPassword}
              autoComplete="new-password"
              minLength={8}
              disabled={changingPassword}
            />
            <div style={{ marginTop: -8, marginBottom: 14 }}>
              <PasswordPolicyChecklist password={newPassword} />
            </div>

            <PasswordInput
              id="cp-confirm"
              label="Confirm New Password"
              value={confirmPassword}
              onChange={setConfirmPassword}
              autoComplete="new-password"
              minLength={8}
              disabled={changingPassword}
            />

            {mfaEnabled && (
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="cp-mfa">
                  2FA Authenticator Code (if required by server policy)
                </label>
                <input
                  id="cp-mfa"
                  type="text"
                  inputMode="numeric"
                  className="lc-input lc-input-mono"
                  value={pwMfaCode}
                  onChange={e => setPwMfaCode(e.target.value)}
                  placeholder="Optional 6-digit code"
                  disabled={changingPassword}
                />
              </div>
            )}

            <button type="submit" className="lc-btn lc-btn-primary" disabled={changingPassword}>
              {changingPassword && <span className="lc-spinner" />}
              Update Password
            </button>
          </form>
        </section>

        {/* Two-Factor Authentication */}
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Two-Factor Authentication (TOTP)</h3>
              <p className="lc-card-subtitle">Protect your account with an authenticator app and single-use recovery codes</p>
            </div>
            <StatusBadge label={mfaEnabled ? 'Enabled' : 'Not Enabled'} tone={mfaEnabled ? 'success' : 'neutral'} dot />
          </div>

          {recoveryCodes && (
            <Alert tone="warning">
              <div style={{ fontWeight: 700, marginBottom: 6 }}>Save these single-use recovery codes now (shown once):</div>
              <pre className="lc-code-block">{recoveryCodes.join('\n')}</pre>
            </Alert>
          )}

          {!mfaEnabled && !mfaEnrolment && (
            <div>
              <p style={{ margin: '0 0 14px', color: 'var(--lc-text-secondary)' }}>
                Pair an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password, or Authy) with your Leo Connect account.
              </p>
              <button type="button" className="lc-btn lc-btn-primary" onClick={() => void handleEnrolMfa()} disabled={mfaBusy}>
                {mfaBusy && <span className="lc-spinner" />}
                Set Up Two-Factor Authentication
              </button>
            </div>
          )}

          {!mfaEnabled && mfaEnrolment && (
            <form onSubmit={handleVerifyMfa}>
              <Alert tone="info">
                <div>Add this secret key to your authenticator app, then enter the 6-digit code below to activate 2FA:</div>
                <div style={{ marginTop: 8 }}>
                  <strong>Secret:</strong> <code className="lc-code-inline">{mfaEnrolment.base32Secret}</code>
                </div>
                <div style={{ marginTop: 6, fontSize: '0.78rem', wordBreak: 'break-all' }}>
                  <strong>URI:</strong> <code>{mfaEnrolment.otpAuthUri}</code>
                </div>
              </Alert>

              <div className="lc-field">
                <label className="lc-field-label" htmlFor="mfa-verify-input">
                  6-Digit Verification Code
                </label>
                <input
                  id="mfa-verify-input"
                  type="text"
                  inputMode="numeric"
                  className="lc-input lc-input-mono"
                  required
                  value={mfaVerifyCode}
                  onChange={e => setMfaVerifyCode(e.target.value)}
                  placeholder="123456"
                  disabled={mfaBusy}
                />
              </div>
              <div className="lc-btn-row">
                <button type="submit" className="lc-btn lc-btn-primary" disabled={mfaBusy}>
                  {mfaBusy && <span className="lc-spinner" />}
                  Verify &amp; Enable 2FA
                </button>
                <button type="button" className="lc-btn lc-btn-secondary" onClick={() => setMfaEnrolment(null)}>
                  Cancel
                </button>
              </div>
            </form>
          )}

          {mfaEnabled && (
            <form onSubmit={handleDisableMfa}>
              <p style={{ margin: '0 0 12px', color: 'var(--lc-text-secondary)' }}>
                Two-factor authentication is active on your account. Enter your password (and code if required) to disable it.
              </p>
              <PasswordInput
                id="mfa-disable-pw"
                label="Current Password"
                value={disableMfaPassword}
                onChange={setDisableMfaPassword}
                disabled={mfaBusy}
              />
              <div className="lc-field">
                <label className="lc-field-label" htmlFor="mfa-disable-code">
                  Current 6-Digit Authenticator Code
                </label>
                <input
                  id="mfa-disable-code"
                  type="text"
                  inputMode="numeric"
                  className="lc-input lc-input-mono"
                  value={disableMfaCode}
                  onChange={e => setDisableMfaCode(e.target.value)}
                  placeholder="123456"
                  disabled={mfaBusy}
                />
              </div>
              <button type="submit" className="lc-btn lc-btn-danger" disabled={mfaBusy}>
                {mfaBusy && <span className="lc-spinner" />}
                Disable Two-Factor Authentication
              </button>
            </form>
          )}
        </section>
      </div>

      <ConfirmModal
        open={confirmSignOut}
        title="Sign out of Leo Connect?"
        description="Your access token and refresh token will be revoked on the server and cleared from this browser."
        confirmLabel="Sign Out"
        danger
        busy={signingOut}
        onCancel={() => setConfirmSignOut(false)}
        onConfirm={() => void handleSignOut()}
      />
    </div>
  );
}
