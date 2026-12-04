import { Link } from 'react-router-dom';
import { EmptyState, StatusBadge, deviceStatusTone, formatDateTime } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';

export function ControllerSettingsPage() {
  const { controllerDevices, controllerSelfNetwork, currentUser, session } = useAuth();

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Settings &amp; Workstations</h2>
          <p>Review your trusted desktop Controller installations, download the Windows app, and manage account security.</p>
        </div>
      </div>

      <div className="lc-grid-2">
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Leo Connect Desktop Controller</h3>
              <p className="lc-card-subtitle">Windows desktop client for live WebRTC screen, keyboard, mouse, and audio control</p>
            </div>
          </div>
          <p style={{ margin: '0 0 14px', color: 'var(--lc-text-secondary)' }}>
            Use the Windows desktop app to start interactive or unattended remote screen sessions with adaptive WebRTC + TURN relay transport.
          </p>
          <a href="/download/controller" target="_blank" rel="noreferrer" className="lc-btn lc-btn-primary">
            Download Windows Controller
          </a>
        </section>

        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Account &amp; Security</h3>
              <p className="lc-card-subtitle">Manage display name, email, password, and two-factor authentication</p>
            </div>
          </div>
          <p style={{ margin: '0 0 12px', color: 'var(--lc-text-secondary)' }}>
            Signed in as <strong>{currentUser?.displayName || session?.displayName}</strong>. Manage your display name, email address, password, and two-factor authentication in My Profile.
          </p>
          <div className="lc-btn-row" style={{ marginBottom: 14 }}>
            <StatusBadge
              label={currentUser?.mfaEnabled ? '2FA Enabled' : '2FA Not Configured'}
              tone={currentUser?.mfaEnabled ? 'success' : 'warning'}
              dot
            />
            <StatusBadge
              label={currentUser?.emailVerified === false ? 'Email Unverified' : 'Email Verified'}
              tone={currentUser?.emailVerified === false ? 'warning' : 'success'}
            />
          </div>
          <Link to="/controller/profile" className="lc-btn lc-btn-secondary">
            Open My Profile
          </Link>
        </section>
      </div>

      <section className="lc-card">
        <div className="lc-card-header">
          <div>
            <h3 className="lc-card-title">My Registered Controller Workstations</h3>
            <p className="lc-card-subtitle">Workstations registered under your Controller account (IP details are Administrator-only)</p>
          </div>
        </div>

        {controllerDevices.length === 0 && controllerSelfNetwork.length === 0 ? (
          <EmptyState
            title="No desktop workstations registered yet"
            description="Sign into the Leo Connect Windows Controller app on your computer to register it for remote sessions."
          />
        ) : (
          <div className="lc-table-wrap">
            <table className="lc-table">
              <thead>
                <tr>
                  <th>Workstation Name</th>
                  <th>Platform</th>
                  <th>Trust Status</th>
                  <th>Key Fingerprint</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {controllerDevices.map(c => (
                  <tr key={c.id}>
                    <td><strong>{c.deviceName}</strong></td>
                    <td>{c.operatingSystem} ({c.appVersion})</td>
                    <td><StatusBadge label={c.trustStatus} tone={deviceStatusTone(c.trustStatus)} dot /></td>
                    <td><code className="lc-code-inline">{c.publicKeyFingerprint}</code></td>
                    <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(c.lastSeenAt ?? c.registeredAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
