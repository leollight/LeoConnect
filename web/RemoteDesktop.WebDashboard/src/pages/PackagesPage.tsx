import { useState, type FormEvent } from 'react';
import { EmptyState, LoadingBlock, StatusBadge, formatDateTime } from '../components/UiPrimitives';
import { useAuth } from '../context/AuthContext';
import type { EnrolmentBootstrapDto } from '../types/api';

export function PackagesPage() {
  const { api, overview, session, refreshData, setGlobalError, setGlobalNotice } = useAuth();

  const [pkgDeviceName, setPkgDeviceName] = useState('');
  const [pkgOwnerId, setPkgOwnerId] = useState('');
  const [pkgTtlMinutes, setPkgTtlMinutes] = useState(60);
  const [pkgAutoApprove, setPkgAutoApprove] = useState(true);
  const [pkgUnattended, setPkgUnattended] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [latestBootstrap, setLatestBootstrap] = useState<EnrolmentBootstrapDto | null>(null);

  if (!overview) {
    return <LoadingBlock message="Loading unattended enrolment packages..." />;
  }

  const handleCreatePackage = async (e: FormEvent) => {
    e.preventDefault();
    if (!pkgDeviceName.trim()) return;
    setSubmitting(true);
    setGlobalError(null);
    try {
      const result = await api.createEnrolmentPackage({
        targetDeviceName: pkgDeviceName.trim(),
        ownerUserId: pkgOwnerId || undefined,
        expiresInMinutes: pkgTtlMinutes,
        autoApprove: pkgAutoApprove,
        enableUnattendedAccess: pkgUnattended
      });
      setLatestBootstrap(result.bootstrap);
      setPkgDeviceName('');
      setGlobalNotice(`Prepared unattended enrolment package for "${result.package.targetDeviceName}".`);
      await refreshData();
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleDownloadBundle = async (bootstrap: EnrolmentBootstrapDto) => {
    setDownloading(true);
    setGlobalError(null);
    try {
      const blob = await api.downloadPackageBundle(bootstrap);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `LeoConnect-Host-${bootstrap.intendedDeviceName}.zip`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setDownloading(false);
    }
  };

  const packages = overview.enrolmentPackages ?? [];

  return (
    <div className="lc-stack">
      <div className="lc-page-intro">
        <div>
          <h2>Unattended Host Installation Packages</h2>
          <p>
            Generate short-lived, device-specific enrolment bootstrap packages. No administrator password or permanent secret is embedded.
          </p>
        </div>
      </div>

      <div className="lc-grid-2">
        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Prepare Device-Specific Package</h3>
              <p className="lc-card-subtitle">Bind an unattended Host bootstrap package to a target name and owner</p>
            </div>
          </div>

          <form onSubmit={handleCreatePackage}>
            <div className="lc-field">
              <label className="lc-field-label" htmlFor="pkg-name">
                Target Device Name
              </label>
              <input
                id="pkg-name"
                type="text"
                className="lc-input"
                required
                value={pkgDeviceName}
                onChange={e => setPkgDeviceName(e.target.value)}
                placeholder="WORKSTATION-FINANCE-01"
                disabled={submitting}
              />
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="pkg-owner">
                Assigned Owner Account
              </label>
              <select
                id="pkg-owner"
                className="lc-select"
                value={pkgOwnerId}
                onChange={e => setPkgOwnerId(e.target.value)}
                disabled={submitting}
              >
                <option value="">Current Administrator ({session?.email})</option>
                {overview.users
                  .filter(u => !u.isDisabled)
                  .map(u => (
                    <option key={u.id} value={u.id}>
                      {u.displayName} ({u.email} — {u.role})
                    </option>
                  ))}
              </select>
            </div>

            <div className="lc-field">
              <label className="lc-field-label" htmlFor="pkg-ttl">
                Package Expiry (minutes)
              </label>
              <input
                id="pkg-ttl"
                type="number"
                className="lc-input"
                min={5}
                max={1440}
                value={pkgTtlMinutes}
                onChange={e => setPkgTtlMinutes(Number(e.target.value))}
                disabled={submitting}
              />
            </div>

            <label className="lc-checkbox-row">
              <input
                type="checkbox"
                checked={pkgAutoApprove}
                onChange={e => setPkgAutoApprove(e.target.checked)}
                disabled={submitting}
              />
              <span>Auto-approve device on enrolment</span>
            </label>

            <label className="lc-checkbox-row">
              <input
                type="checkbox"
                checked={pkgUnattended}
                onChange={e => setPkgUnattended(e.target.checked)}
                disabled={submitting}
              />
              <span>Pre-authorise unattended remote access</span>
            </label>

            <button type="submit" className="lc-btn lc-btn-primary" style={{ marginTop: 8 }} disabled={submitting}>
              {submitting && <span className="lc-spinner" />}
              Generate Device-Specific Package
            </button>
          </form>

          {latestBootstrap && (
            <div style={{ marginTop: 18 }} className="lc-stack">
              <strong style={{ color: 'var(--lc-navy-900)' }}>One-Time Bootstrap Generated</strong>
              <pre className="lc-code-block">{JSON.stringify(latestBootstrap, null, 2)}</pre>
              <div>
                <button
                  type="button"
                  className="lc-btn lc-btn-primary"
                  disabled={downloading}
                  onClick={() => void handleDownloadBundle(latestBootstrap)}
                >
                  {downloading && <span className="lc-spinner" />}
                  Download Unattended Package (.zip)
                </button>
              </div>
            </div>
          )}
        </section>

        <section className="lc-card">
          <div className="lc-card-header">
            <div>
              <h3 className="lc-card-title">Prepared Enrolment Packages</h3>
              <p className="lc-card-subtitle">Track consumption and revoke unused packages</p>
            </div>
          </div>

          {packages.length === 0 ? (
            <EmptyState
              title="No prepared packages"
              description="Generate a device-specific package on the left to prepare an unattended Windows Host install."
            />
          ) : (
            <div className="lc-table-wrap">
              <table className="lc-table">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Owner</th>
                    <th>Status</th>
                    <th>Expires</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {packages.map(p => (
                    <tr key={p.id}>
                      <td>
                        <strong>{p.targetDeviceName}</strong>
                        <div className="lc-cell-sub">
                          Auto-Approve: {p.autoApprove ? 'Yes' : 'No'} • Unattended: {p.enableUnattendedAccess ? 'Yes' : 'No'}
                        </div>
                      </td>
                      <td>{p.ownerEmail}</td>
                      <td>
                        {p.used ? (
                          <StatusBadge label="Consumed" tone="success" />
                        ) : p.revoked ? (
                          <StatusBadge label="Revoked" tone="danger" />
                        ) : (
                          <StatusBadge label="Ready" tone="warning" />
                        )}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(p.expiresAt)}</td>
                      <td>
                        {!p.used && !p.revoked ? (
                          <button
                            type="button"
                            className="lc-btn lc-btn-danger lc-btn-sm"
                            onClick={() =>
                              api
                                .revokeEnrolmentPackage(p.id)
                                .then(() => {
                                  setGlobalNotice(`Revoked package for "${p.targetDeviceName}".`);
                                  return refreshData();
                                })
                                .catch(err => setGlobalError((err as Error).message))
                            }
                          >
                            Revoke
                          </button>
                        ) : (
                          <span className="lc-cell-sub">—</span>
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
    </div>
  );
}
