import { useState, type FormEvent } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import {
  Alert,
  PasswordInput,
  PasswordPolicyChecklist,
  StatusBadge,
  validatePasswordClient
} from '../../components/UiPrimitives';
import { useAuth } from '../../context/AuthContext';
import { AuthLayout } from './AuthLayout';

export function InitialAdminSetupPage() {
  const { api, authStatus, authReady, applySession, refreshAuthStatus } = useAuth();
  const navigate = useNavigate();

  const [displayName, setDisplayName] = useState('Primary Administrator');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [verificationPendingEmail, setVerificationPendingEmail] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (authReady && authStatus && !authStatus.needsSetup && !verificationPendingEmail) {
    return <Navigate to="/login/admin" replace />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    const cleanEmail = email.trim();
    if (!cleanEmail || !cleanEmail.includes('@')) {
      setError('Please enter a valid Administrator email address.');
      return;
    }
    if (!displayName.trim()) {
      setError('Please enter a display name.');
      return;
    }
    const pwErr = validatePasswordClient(password);
    if (pwErr) {
      setError(pwErr);
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.setupInitialAdmin(cleanEmail, displayName.trim(), password);
      await refreshAuthStatus();
      if (res.emailVerificationRequired || !res.accessToken) {
        setVerificationPendingEmail(res.email);
        setNotice(
          res.message ||
            'Primary Administrator account created. Please check your inbox and verify your email address before signing in.'
        );
        setPassword('');
        setConfirmPassword('');
        return;
      }
      applySession(res);
      navigate('/admin', { replace: true });
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      badge="First-Run Provisioning"
      tagline="Provision your Leo Connect Administrator."
      description="Create the single platform Administrator account to govern Controller onboarding, Host approvals, and transport settings."
    >
      <div style={{ marginBottom: 12 }}>
        <StatusBadge label="One-Time Initial Setup" tone="navy" dot />
      </div>
      <h2 className="lc-auth-heading">Create Primary Administrator</h2>
      <p className="lc-auth-subheading">
        Exactly one Administrator account exists platform-wide. Subsequent users are created as Controllers.
      </p>

      {error && (
        <Alert tone="error" onDismiss={() => setError(null)}>
          {error}
        </Alert>
      )}
      {notice && <Alert tone="success">{notice}</Alert>}

      {verificationPendingEmail ? (
        <div className="lc-stack">
          <p style={{ margin: 0, color: 'var(--lc-text-secondary)' }}>
            Once you have opened the verification link sent to <strong>{verificationPendingEmail}</strong>, continue to the Administrator sign-in screen.
          </p>
          <div className="lc-btn-row">
            <Link to="/login/admin" className="lc-btn lc-btn-navy">
              Go to Administrator Sign-In
            </Link>
            <button
              type="button"
              className="lc-btn lc-btn-secondary"
              onClick={() =>
                api
                  .resendVerification(verificationPendingEmail)
                  .then(r => setNotice(r.message))
                  .catch(err => setError((err as Error).message))
              }
            >
              Resend Verification Email
            </button>
          </div>
        </div>
      ) : (
        <form onSubmit={handleSubmit} noValidate>
          <div className="lc-field">
            <label className="lc-field-label" htmlFor="setup-name">
              Administrator Display Name
            </label>
            <input
              id="setup-name"
              type="text"
              className="lc-input"
              value={displayName}
              onChange={e => setDisplayName(e.target.value)}
              required
              disabled={submitting}
            />
          </div>

          <div className="lc-field">
            <label className="lc-field-label" htmlFor="setup-email">
              Administrator Email Address
            </label>
            <input
              id="setup-email"
              type="email"
              className="lc-input"
              value={email}
              onChange={e => setEmail(e.target.value)}
              placeholder="admin@company.com"
              autoComplete="username"
              required
              disabled={submitting}
            />
          </div>

          <PasswordInput
            id="setup-password"
            label="Password"
            value={password}
            onChange={setPassword}
            autoComplete="new-password"
            minLength={8}
            disabled={submitting}
          />
          <div style={{ marginTop: -8, marginBottom: 14 }}>
            <PasswordPolicyChecklist password={password} />
          </div>

          <PasswordInput
            id="setup-confirm"
            label="Confirm Password"
            value={confirmPassword}
            onChange={setConfirmPassword}
            autoComplete="new-password"
            minLength={8}
            disabled={submitting}
          />

          <button type="submit" className="lc-btn lc-btn-navy lc-btn-block" disabled={submitting}>
            {submitting && <span className="lc-spinner" />}
            {submitting ? 'Provisioning account...' : 'Create Administrator Account'}
          </button>
        </form>
      )}
    </AuthLayout>
  );
}
