import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Alert } from '../../components/UiPrimitives';
import { useAuth } from '../../context/AuthContext';
import { AuthLayout } from './AuthLayout';

export function ForgotPasswordPage() {
  const { api } = useAuth();
  const [email, setEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!email.trim() || !email.includes('@')) {
      setError('Please enter a valid email address.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.forgotPassword(email.trim());
      setNotice(res.message);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      badge="Account Recovery"
      tagline="Recover access securely."
      description="We send a single-use, time-limited password reset link to verified accounts and revoke active sessions automatically once changed."
    >
      <h2 className="lc-auth-heading">Forgot your password?</h2>
      <p className="lc-auth-subheading">
        Enter your account email address to receive password reset instructions.
      </p>

      {error && (
        <Alert tone="error" onDismiss={() => setError(null)}>
          {error}
        </Alert>
      )}
      {notice && <Alert tone="success">{notice}</Alert>}

      <form onSubmit={handleSubmit} noValidate>
        <div className="lc-field">
          <label className="lc-field-label" htmlFor="forgot-email">
            Account Email Address
          </label>
          <input
            id="forgot-email"
            type="email"
            className="lc-input"
            value={email}
            onChange={e => setEmail(e.target.value)}
            placeholder="you@company.com"
            autoComplete="username"
            required
            disabled={submitting}
          />
        </div>

        <button type="submit" className="lc-btn lc-btn-primary lc-btn-block" disabled={submitting}>
          {submitting && <span className="lc-spinner" />}
          {submitting ? 'Sending link...' : 'Send Password Reset Link'}
        </button>
      </form>

      <div className="lc-auth-footer">
        <Link to="/account/reset-password">Already have a reset token?</Link>
        <Link to="/">Back to Sign-In</Link>
      </div>
    </AuthLayout>
  );
}
