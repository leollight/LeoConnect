import { Link, Navigate } from 'react-router-dom';
import { IconMonitor, IconShield } from '../../components/Icons';
import { Alert, LoadingBlock } from '../../components/UiPrimitives';
import { useAuth } from '../../context/AuthContext';
import { AuthLayout } from './AuthLayout';

export function WelcomePage() {
  const { authStatus, authReady, globalError } = useAuth();

  if (!authReady) {
    return (
      <AuthLayout>
        <LoadingBlock message="Checking server status..." />
      </AuthLayout>
    );
  }

  if (authStatus?.needsSetup) {
    return <Navigate to="/setup" replace />;
  }

  return (
    <AuthLayout wideCard badge="Choose Your Portal">
      <h2 className="lc-auth-heading">Welcome to Leo Connect</h2>
      <p className="lc-auth-subheading">
        Select your account type to sign in. Administrator and Controller workspaces are kept strictly separate.
      </p>

      {globalError && <Alert tone="error">{globalError}</Alert>}

      <div className="lc-portal-cards">
        <Link to="/login/controller" className="lc-portal-card">
          <div className="lc-portal-icon controller">
            <IconMonitor size={22} />
          </div>
          <div>
            <div className="lc-portal-card-title">Controller Sign-In</div>
            <div className="lc-portal-card-desc">
              Access your authorised computers, send host invitations, inspect permissions, and monitor your connections.
            </div>
          </div>
        </Link>

        <Link to="/login/admin" className="lc-portal-card">
          <div className="lc-portal-icon admin">
            <IconShield size={22} />
          </div>
          <div>
            <div className="lc-portal-card-title">Administrator Sign-In</div>
            <div className="lc-portal-card-desc">
              Manage Controller accounts and activation keys, approve hosts and workstations, configure STUN/TURN, and review security audits.
            </div>
          </div>
        </Link>
      </div>

      <div
        style={{
          marginTop: 18,
          padding: 16,
          borderRadius: 10,
          border: '1px solid var(--lc-border)',
          background: 'var(--lc-surface-subtle, rgba(29, 99, 237, 0.04))'
        }}
      >
        <div style={{ fontWeight: 700, fontSize: '0.95rem', marginBottom: 4 }}>
          Download Standard Windows Applications
        </div>
        <p style={{ margin: '0 0 12px', fontSize: '0.84rem', color: 'var(--lc-text-secondary)' }}>
          All Controllers use the same standard Controller desktop app, and all remote computers use the single universal Leo Connect Host app.
        </p>
        <div className="lc-btn-row">
          <a href="/download/controller" className="lc-btn lc-btn-primary lc-btn-sm">
            Download Controller Installer (Windows)
          </a>
          <a href="/download/host" className="lc-btn lc-btn-secondary lc-btn-sm">
            Download Universal Host Installer (Windows)
          </a>
        </div>
      </div>

      <div className="lc-auth-footer">
        <span>
          Have a Controller activation key?{' '}
          <Link to="/register" style={{ fontWeight: 600 }}>
            Create Controller Account
          </Link>
        </span>
        <Link to="/forgot-password">Forgot password?</Link>
      </div>
    </AuthLayout>
  );
}
