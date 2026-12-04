import { useState, type FormEvent } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { ApiRequestError } from '../../api/client';
import { Alert, PasswordInput, StatusBadge } from '../../components/UiPrimitives';
import { useAuth } from '../../context/AuthContext';
import type { UserRole } from '../../types/api';
import { AuthLayout } from './AuthLayout';

interface LoginPageProps {
  portal: UserRole;
}

export function LoginPage({ portal }: LoginPageProps) {
  const { api, authStatus, applySession } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaStep, setMfaStep] = useState(false);
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [resending, setResending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [unverifiedEmail, setUnverifiedEmail] = useState<string | null>(null);
  const [wrongPortalSwitchTo, setWrongPortalSwitchTo] = useState<UserRole | null>(null);

  if (authStatus?.needsSetup) {
    return <Navigate to="/setup" replace />;
  }

  const isAdminPortal = portal === 'Administrator';
  const otherPortal: UserRole = isAdminPortal ? 'Controller' : 'Administrator';
  const otherPortalPath = isAdminPortal ? '/login/controller' : '/login/admin';

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setUnverifiedEmail(null);
    setWrongPortalSwitchTo(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setError('Please enter a valid email address.');
      return;
    }
    if (!password) {
      setError('Please enter your password.');
      return;
    }
    if (mfaStep && !useRecoveryCode && mfaCode.trim().length < 6) {
      setError('Enter the 6-digit verification code from your authenticator app.');
      return;
    }
    if (mfaStep && useRecoveryCode && !recoveryCode.trim()) {
      setError('Enter one of your unused single-use recovery codes.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.login(trimmedEmail, password, {
        expectedRole: portal,
        mfaCode: mfaStep && !useRecoveryCode ? mfaCode.trim() : undefined,
        recoveryCode: mfaStep && useRecoveryCode ? recoveryCode.trim() : undefined
      });

      if (res.role !== portal) {
        await api.logout();
        setWrongPortalSwitchTo(res.role === 'Administrator' ? 'Administrator' : 'Controller');
        setError(
          res.role === 'Administrator'
            ? 'This is an Administrator account. Please sign in through the Administrator portal.'
            : 'This account is a Controller account. Please sign in through the Controller portal.'
        );
        return;
      }

      applySession(res);
      setPassword('');
      setMfaCode('');
      setRecoveryCode('');
      navigate(portal === 'Administrator' ? '/admin' : '/controller', { replace: true });
    } catch (err) {
      if (err instanceof ApiRequestError) {
        if (err.mfaRequired || err.code === 'mfa_required') {
          setMfaStep(true);
          setError(
            mfaStep
              ? err.message
              : 'Two-factor authentication is enabled on this account. Enter your 6-digit authenticator code or a recovery code to continue.'
          );
          return;
        }
        if (err.canResendVerification) {
          setUnverifiedEmail(err.email || trimmedEmail);
        }
        if (err.code === 'wrong_portal_role') {
          setWrongPortalSwitchTo(otherPortal);
        }
        setError(err.message);
      } else {
        setError((err as Error).message || 'Unable to sign in right now.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleResendVerification = async () => {
    const target = unverifiedEmail || email.trim();
    if (!target) return;
    setResending(true);
    setError(null);
    try {
      const res = await api.resendVerification(target);
      setNotice(res.message);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setResending(false);
    }
  };

  return (
    <AuthLayout
      badge={isAdminPortal ? 'Administrator Portal' : 'Controller Portal'}
      tagline={
        isAdminPortal
          ? 'Central governance for Leo Connect.'
          : 'Connect, invite, and manage your computers.'
      }
      description={
        isAdminPortal
          ? 'Sign in with the platform Administrator account to manage Controllers, approve devices, configure STUN/TURN, and audit platform activity.'
          : 'Sign in with your verified Controller account to view your authorised computers, issue host invitations, and manage active connections.'
      }
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <StatusBadge label={isAdminPortal ? 'Administrator Sign-In' : 'Controller Sign-In'} tone={isAdminPortal ? 'navy' : 'info'} dot />
        <Link to="/" style={{ fontSize: '0.82rem', fontWeight: 600 }}>
          All Portals
        </Link>
      </div>

      <h2 className="lc-auth-heading">
        {isAdminPortal ? 'Administrator Sign-In' : 'Controller Sign-In'}
      </h2>
      <p className="lc-auth-subheading">
        {mfaStep
          ? 'Complete two-factor verification to finish signing in.'
          : `Enter your verified ${portal} credentials to continue.`}
      </p>

      {error && (
        <Alert tone="error" onDismiss={() => setError(null)}>
          <div>{error}</div>
          {wrongPortalSwitchTo && (
            <div style={{ marginTop: 8 }}>
              <Link
                to={wrongPortalSwitchTo === 'Administrator' ? '/login/admin' : '/login/controller'}
                className="lc-btn lc-btn-secondary lc-btn-sm"
              >
                Go to {wrongPortalSwitchTo} Sign-In
              </Link>
            </div>
          )}
        </Alert>
      )}

      {notice && (
        <Alert tone="info" onDismiss={() => setNotice(null)}>
          {notice}
        </Alert>
      )}

      {unverifiedEmail && (
        <div style={{ marginBottom: 14 }}>
          <button
            type="button"
            className="lc-btn lc-btn-secondary lc-btn-block"
            onClick={handleResendVerification}
            disabled={resending}
          >
            {resending && <span className="lc-spinner" />}
            Resend Verification Email ({unverifiedEmail})
          </button>
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        <div className="lc-field">
          <label className="lc-field-label" htmlFor="login-email">
            Email Address
          </label>
          <input
            id="login-email"
            type="email"
            className="lc-input"
            value={email}
            onChange={e => setEmail(e.target.value)}
            placeholder={isAdminPortal ? 'admin@company.com' : 'controller@company.com'}
            autoComplete="username"
            required
            disabled={submitting}
          />
        </div>

        <PasswordInput
          id="login-password"
          label="Password"
          value={password}
          onChange={setPassword}
          placeholder="Enter your password"
          autoComplete="current-password"
          disabled={submitting}
        />

        {mfaStep && (
          <div
            style={{
              background: 'var(--lc-surface-subtle)',
              border: '1px solid var(--lc-border)',
              borderRadius: 10,
              padding: 14,
              marginBottom: 14
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
              <strong style={{ fontSize: '0.86rem', color: 'var(--lc-navy-900)' }}>
                Two-Factor Verification
              </strong>
              <button
                type="button"
                className="lc-btn lc-btn-ghost lc-btn-sm"
                onClick={() => {
                  setUseRecoveryCode(prev => !prev);
                  setError(null);
                }}
              >
                {useRecoveryCode ? 'Use authenticator code' : 'Use recovery code'}
              </button>
            </div>

            {!useRecoveryCode ? (
              <div className="lc-field" style={{ marginBottom: 0 }}>
                <label className="lc-field-label" htmlFor="login-mfa">
                  6-Digit Authenticator Code
                </label>
                <input
                  id="login-mfa"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  className="lc-input lc-input-mono"
                  maxLength={10}
                  value={mfaCode}
                  onChange={e => setMfaCode(e.target.value)}
                  placeholder="123456"
                  disabled={submitting}
                  autoFocus
                />
              </div>
            ) : (
              <div className="lc-field" style={{ marginBottom: 0 }}>
                <label className="lc-field-label" htmlFor="login-recovery">
                  Single-Use Recovery Code
                </label>
                <input
                  id="login-recovery"
                  type="text"
                  className="lc-input lc-input-mono"
                  value={recoveryCode}
                  onChange={e => setRecoveryCode(e.target.value)}
                  placeholder="XXXX-XXXX-XXXX"
                  disabled={submitting}
                  autoFocus
                />
              </div>
            )}
          </div>
        )}

        <button
          type="submit"
          className={`lc-btn lc-btn-block ${isAdminPortal ? 'lc-btn-navy' : 'lc-btn-primary'}`}
          disabled={submitting}
        >
          {submitting && <span className="lc-spinner" />}
          {submitting ? 'Signing in...' : mfaStep ? 'Verify & Sign In' : `Sign In to ${portal} Portal`}
        </button>
      </form>

      <div className="lc-auth-footer">
        <Link to="/forgot-password">Forgot password?</Link>
        <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
          {!isAdminPortal && <Link to="/register">Activate Controller Account</Link>}
          <Link to={otherPortalPath}>Switch to {otherPortal} Sign-In</Link>
        </div>
      </div>
    </AuthLayout>
  );
}
