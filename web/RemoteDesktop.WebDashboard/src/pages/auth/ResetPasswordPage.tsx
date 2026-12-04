import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Alert,
  PasswordInput,
  PasswordPolicyChecklist,
  validatePasswordClient
} from '../../components/UiPrimitives';
import { useAuth } from '../../context/AuthContext';
import { AuthLayout } from './AuthLayout';

export function ResetPasswordPage() {
  const { api } = useAuth();
  const [searchParams] = useSearchParams();
  const [token, setToken] = useState(searchParams.get('token') ?? '');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [completedMessage, setCompletedMessage] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!token.trim()) {
      setError('Enter the single-use password reset token from your email.');
      return;
    }
    const pwErr = validatePasswordClient(newPassword);
    if (pwErr) {
      setError(pwErr);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.resetPassword(token.trim(), newPassword, confirmPassword);
      setCompletedMessage(res.message);
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      badge="Password Reset"
      tagline="Choose a strong new password."
      description="Completing a reset immediately invalidates all prior sessions across browsers and desktop controllers."
    >
      <h2 className="lc-auth-heading">Reset Password</h2>
      <p className="lc-auth-subheading">
        Paste your single-use reset token and enter your new password below.
      </p>

      {error && (
        <Alert tone="error" onDismiss={() => setError(null)}>
          {error}
        </Alert>
      )}

      {completedMessage ? (
        <div className="lc-stack">
          <Alert tone="success">{completedMessage}</Alert>
          <Link to="/" className="lc-btn lc-btn-primary lc-btn-block">
            Return to Sign-In
          </Link>
        </div>
      ) : (
        <form onSubmit={handleSubmit} noValidate>
          <div className="lc-field">
            <label className="lc-field-label" htmlFor="reset-token">
              Reset Token
            </label>
            <input
              id="reset-token"
              type="text"
              className="lc-input lc-input-mono"
              value={token}
              onChange={e => setToken(e.target.value)}
              placeholder="RST_..."
              required
              disabled={submitting}
            />
          </div>

          <PasswordInput
            id="reset-new-pw"
            label="New Password"
            value={newPassword}
            onChange={setNewPassword}
            autoComplete="new-password"
            minLength={8}
            disabled={submitting}
          />
          <div style={{ marginTop: -8, marginBottom: 14 }}>
            <PasswordPolicyChecklist password={newPassword} />
          </div>

          <PasswordInput
            id="reset-confirm-pw"
            label="Confirm New Password"
            value={confirmPassword}
            onChange={setConfirmPassword}
            autoComplete="new-password"
            minLength={8}
            disabled={submitting}
          />

          <button type="submit" className="lc-btn lc-btn-primary lc-btn-block" disabled={submitting}>
            {submitting && <span className="lc-spinner" />}
            {submitting ? 'Updating password...' : 'Update Password'}
          </button>
        </form>
      )}

      <div className="lc-auth-footer">
        <Link to="/forgot-password">Request a new reset link</Link>
        <Link to="/">Back to Sign-In</Link>
      </div>
    </AuthLayout>
  );
}
