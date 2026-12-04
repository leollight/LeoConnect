import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Alert } from '../../components/UiPrimitives';
import { useAuth } from '../../context/AuthContext';
import { AuthLayout } from './AuthLayout';

export function VerifyEmailPage() {
  const { api } = useAuth();
  const [searchParams] = useSearchParams();
  const [token, setToken] = useState(searchParams.get('token') ?? '');
  const [resendEmail, setResendEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [resending, setResending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const handleVerify = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    if (!token.trim()) {
      setError('Enter the verification token from your email.');
      return;
    }
    setSubmitting(true);
    try {
      const trimmed = token.trim();
      const res = trimmed.startsWith('EMC.')
        ? await api.confirmEmailChange(trimmed)
        : await api.verifyEmail(trimmed);
      setSuccess(res.message);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleResend = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    if (!resendEmail.trim() || !resendEmail.includes('@')) {
      setError('Enter a valid email address to resend verification.');
      return;
    }
    setResending(true);
    try {
      const res = await api.resendVerification(resendEmail.trim());
      setSuccess(res.message);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setResending(false);
    }
  };

  return (
    <AuthLayout badge="Email Verification">
      <h2 className="lc-auth-heading">Verify Email Address</h2>
      <p className="lc-auth-subheading">
        Confirm a verification or email-change token below, or request a fresh verification email.
      </p>

      {error && <Alert tone="error" onDismiss={() => setError(null)}>{error}</Alert>}
      {success && <Alert tone="success">{success}</Alert>}

      <form onSubmit={handleVerify}>
        <div className="lc-field">
          <label className="lc-field-label" htmlFor="verify-token">
            Verification Token
          </label>
          <input
            id="verify-token"
            type="text"
            className="lc-input lc-input-mono"
            value={token}
            onChange={e => setToken(e.target.value)}
            placeholder="VER_... or EMC...."
            disabled={submitting}
          />
        </div>
        <button type="submit" className="lc-btn lc-btn-primary lc-btn-block" disabled={submitting}>
          {submitting && <span className="lc-spinner" />}
          Confirm Verification Token
        </button>
      </form>

      <hr style={{ border: 0, borderTop: '1px solid var(--lc-border)', margin: '22px 0' }} />

      <form onSubmit={handleResend}>
        <div className="lc-field">
          <label className="lc-field-label" htmlFor="resend-email">
            Need a new verification link?
          </label>
          <input
            id="resend-email"
            type="email"
            className="lc-input"
            value={resendEmail}
            onChange={e => setResendEmail(e.target.value)}
            placeholder="you@company.com"
            disabled={resending}
          />
        </div>
        <button type="submit" className="lc-btn lc-btn-secondary lc-btn-block" disabled={resending}>
          {resending && <span className="lc-spinner" />}
          Resend Verification Email
        </button>
      </form>

      <div className="lc-auth-footer">
        <Link to="/">Back to Sign-In</Link>
      </div>
    </AuthLayout>
  );
}
