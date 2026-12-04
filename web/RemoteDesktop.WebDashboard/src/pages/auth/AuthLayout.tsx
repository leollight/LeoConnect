import type { ReactNode } from 'react';
import { BrandLogo } from '../../components/BrandLogo';

interface AuthLayoutProps {
  badge?: string;
  tagline?: string;
  description?: string;
  wideCard?: boolean;
  children: ReactNode;
}

export function AuthLayout({
  badge,
  tagline = 'Fast, verified remote access built for clarity and control.',
  description = 'Manage Windows hosts, grant least-privilege access, and audit every connection from a single unified control plane.',
  wideCard = false,
  children
}: AuthLayoutProps) {
  return (
    <div className="lc-auth-page">
      <section className="lc-auth-brand" aria-label="Leo Connect branding">
        <div>
          <BrandLogo variant="dark" size="lg" subtitle="Secure Remote Access Platform" />
          {badge && (
            <div style={{ marginTop: 18 }}>
              <span
                className="lc-badge"
                style={{
                  background: 'rgba(56, 189, 248, 0.16)',
                  color: '#bae6fd',
                  borderColor: 'rgba(56, 189, 248, 0.34)'
                }}
              >
                {badge}
              </span>
            </div>
          )}
          <h1 className="lc-auth-brand-tagline">{tagline}</h1>
          <p className="lc-auth-brand-desc">{description}</p>
          <ul className="lc-auth-pillars">
            <li>
              <span className="lc-auth-pillar-dot" />
              Separate Administrator and Controller workspaces with server-enforced roles
            </li>
            <li>
              <span className="lc-auth-pillar-dot" />
              Hardware-bound ECDSA host identities with explicit consent and audit trails
            </li>
            <li>
              <span className="lc-auth-pillar-dot" />
              Adaptive WebRTC + TURN relay transport with instant session revocation
            </li>
          </ul>
        </div>

        <div className="lc-auth-host-note">
          <strong style={{ color: '#ffffff' }}>Windows Host Devices:</strong> Host computers enrol via single-use invitation or
          unattended package and authenticate automatically using their device keypair. No human sign-in is required on Host machines.
        </div>
      </section>

      <main className="lc-auth-main">
        <div className={`lc-auth-card ${wideCard ? 'lc-auth-card-wide' : ''}`}>{children}</div>
      </main>
    </div>
  );
}
