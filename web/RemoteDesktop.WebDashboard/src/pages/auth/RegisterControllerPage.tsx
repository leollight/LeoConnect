import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Alert,
  PasswordInput,
  PasswordPolicyChecklist,
  StatusBadge,
  validatePasswordClient
} from '../../components/UiPrimitives';
import { useAuth } from '../../context/AuthContext';
import { AuthLayout } from './AuthLayout';

export function RegisterControllerPage() {
  const { api, applySession } = useAuth();
  const navigate = useNavigate();

  const [activationKey, setActivationKey] = useState('');
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pendingVerificationEmail, setPendingVerificationEmail] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (!activationKey.trim()) {
      setError('Enter the Controller Activation Key issued by your Administrator.');
      return;
    }
    if (!displayName.trim()) {
      setError('Please enter your name.');
      return;
    }
    if (!email.trim() || !email.includes('@')) {
      setError('Please enter a valid email address.');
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
      const res = await api.activateController({
        activationKey: activationKey.trim(),
        username: username.trim() || undefined,
        displayName: displayName.trim(),
        email: email.trim(),
        password
      });

      if (res.emailVerificationRequired || !res.accessToken) {
        setPendingVerificationEmail(res.email);
        setNotice(
          res.message ||
            'Your Controller account has been created. Please verify your email address before signing in.'
        );
        setPassword('');
        setConfirmPassword('');
        return;
      }

      applySession(res);
      navigate('/controller', { replace: true });
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      badge="Controller Onboarding"
      tagline="Activate your Controller account."
      description="Redeem an Administrator-issued activation key to create your personal Controller account on Leo Connect."
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <StatusBadge label="Controller Activation" tone="info" dot />
        <Link to="/login/controller" style={{ fontSize: '0.82rem', fontWeight: 600 }}>
          Back to Sign-In
        </Link>
      </div>

      <h2 className="lc-auth-heading">Create Controller Account</h2>
      <p className="lc-auth-subheading">
        Account creation requires a valid single-use or quota-bound activation key from your Administrator.
      </p>

      {error && (
        <Alert tone="error" onDismiss={() => setError(null)}>
          {error}
        </Alert>
      )}
      {notice && <Alert tone="success">{notice}</Alert>}

      {pendingVerificationEmail ? (
        <div className="lc-stack">
          <p style={{ margin: 0, color: 'var(--lc-text-secondary)' }}>
            We sent a single-use verification link to <strong>{pendingVerificationEmail}</strong>. Once verified, sign in through the Controller portal.
          </p>
          <div className="lc-btn-row">
            <Link to="/login/controller" className="lc-btn lc-btn-primary">
              Go to Controller Sign-In
            </Link>
            <button
              type="button"
              className="lc-btn lc-btn-secondary"
              onClick={() =>
                api
                  .resendVerification(pendingVerificationEmail)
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
            <label className="lc-field-label" htmlFor="reg-key">
              Activation Key
            </label>
            <input
              id="reg-key"
              type="text"
              className="lc-input lc-input-mono"
              value={activationKey}
              onChange={e => setActivationKey(e.target.value)}
              placeholder="Paste activation key from your Administrator"
              required
              disabled={submitting}
            />
          </div>

          <div className="lc-field">
            <label className="lc-field-label" htmlFor="reg-username">
              Username
            </label>
            <input
              id="reg-username"
              type="text"
              className="lc-input"
              value={username}
              onChange={e => setUsername(e.target.value)}
              placeholder="alex.morgan"
              required
              disabled={submitting}
            />
          </div>

          <div className="lc-field">
            <label className="lc-field-label" htmlFor="reg-name">
              Full Name
            </label>
            <input
              id="reg-name"
              type="text"
              className="lc-input"
              value={displayName}
              onChange={e => setDisplayName(e.target.value)}
              placeholder="Alex Morgan"
              required
              disabled={submitting}
            />
          </div>

          <div className="lc-field">
            <label className="lc-field-label" htmlFor="reg-email">
              Email Address
            </label>
            <input
              id="reg-email"
              type="email"
              className="lc-input"
              value={email}
              onChange={e => setEmail(e.target.value)}
              placeholder="alex@company.com"
              autoComplete="username"
              required
              disabled={submitting}
            />
          </div>

          <PasswordInput
            id="reg-password"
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
            id="reg-confirm"
            label="Confirm Password"
            value={confirmPassword}
            onChange={setConfirmPassword}
            autoComplete="new-password"
            minLength={8}
            disabled={submitting}
          />

          <button type="submit" className="lc-btn lc-btn-primary lc-btn-block" disabled={submitting}>
            {submitting && <span className="lc-spinner" />}
            {submitting ? 'Creating account...' : 'Activate Controller Account'}
          </button>
        </form>
      )}

      <div className="lc-auth-footer">
        <span>Already have an account?</span>
        <Link to="/login/controller" style={{ fontWeight: 600 }}>
          Controller Sign-In
        </Link>
      </div>
    </AuthLayout>
  );
}
