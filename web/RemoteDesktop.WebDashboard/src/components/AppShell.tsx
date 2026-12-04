import { useState, type ReactNode } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { BrandLogo } from './BrandLogo';
import {
  IconClipboard,
  IconDashboard,
  IconGlobe,
  IconHelp,
  IconLaptop,
  IconLink,
  IconLock,
  IconMail,
  IconMenu,
  IconMonitor,
  IconPackage,
  IconRefresh,
  IconServer,
  IconSettings,
  IconUser,
  IconUsers
} from './Icons';
import { Alert, ConfirmModal, StatusBadge } from './UiPrimitives';

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  end?: boolean;
  badge?: number;
}

interface NavGroup {
  section: string;
  items: NavItem[];
}

interface AppShellProps {
  portal: 'Administrator' | 'Controller';
}

export function AppShell({ portal }: AppShellProps) {
  const {
    session,
    currentUser,
    overview,
    liveStatus,
    refreshLiveStatus,
    dataLoading,
    toasts,
    dismissToast,
    refreshData,
    signOut
  } = useAuth();

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [confirmSignOut, setConfirmSignOut] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();

  const pendingDevices = (overview?.devices ?? []).filter(d => d.status === 'PendingApproval').length;
  const activeSessions = (overview?.sessions ?? []).filter(s =>
    ['Authorised', 'RelayConnecting', 'Connected'].includes(s.state)
  ).length;

  const adminNav: NavGroup[] = [
    {
      section: 'Platform Oversight',
      items: [
        { to: '/admin', label: 'Admin Dashboard', icon: <IconDashboard />, end: true },
        { to: '/admin/profile', label: 'My Profile', icon: <IconUser /> },
        { to: '/admin/devices', label: 'Host Devices', icon: <IconMonitor />, badge: pendingDevices || undefined },
        { to: '/admin/packages', label: 'Universal Host Packages', icon: <IconPackage /> },
        { to: '/admin/invitations', label: 'Invitations & Approvals', icon: <IconMail /> },
        { to: '/admin/sessions', label: 'Connections & Sessions', icon: <IconLink />, badge: activeSessions || undefined }
      ]
    },
    {
      section: 'Access & Governance',
      items: [
        { to: '/admin/users', label: 'People & Accounts', icon: <IconUsers /> },
        { to: '/admin/workstations', label: 'Controller Workstations', icon: <IconLaptop /> },
        { to: '/admin/permissions', label: 'Access Permissions', icon: <IconLock /> },
        { to: '/admin/audit', label: 'Audit & Auth Log', icon: <IconClipboard /> },
        { to: '/admin/network', label: 'Network & IP Audit', icon: <IconGlobe /> }
      ]
    },
    {
      section: 'Infrastructure & Diagnostics',
      items: [
        { to: '/admin/relay', label: 'STUN / TURN Transport', icon: <IconServer /> },
        { to: '/admin/diagnostics', label: 'System Diagnostics', icon: <IconHelp /> }
      ]
    }
  ];

  const controllerNav: NavGroup[] = [
    {
      section: 'Workspace',
      items: [
        { to: '/controller', label: 'My Computers', icon: <IconDashboard />, end: true },
        { to: '/controller/profile', label: 'My Profile', icon: <IconUser /> },
        { to: '/controller/computers', label: 'All Computers', icon: <IconMonitor /> },
        { to: '/controller/invitations', label: 'Invitations & Approvals', icon: <IconMail />, badge: pendingDevices || undefined },
        { to: '/controller/connections', label: 'Connections', icon: <IconLink />, badge: activeSessions || undefined }
      ]
    },
    {
      section: 'Visibility & Support',
      items: [
        { to: '/controller/permissions', label: 'Access Permissions', icon: <IconLock /> },
        { to: '/controller/activity', label: 'Activity Log', icon: <IconClipboard /> },
        { to: '/controller/settings', label: 'Settings & Workstations', icon: <IconSettings /> },
        { to: '/controller/help', label: 'Help & Support', icon: <IconHelp /> }
      ]
    }
  ];

  const navGroups = portal === 'Administrator' ? adminNav : controllerNav;
  const allItems = navGroups.flatMap(g => g.items);
  const currentTitle =
    allItems.find(item => (item.end ? location.pathname === item.to : location.pathname.startsWith(item.to)))?.label ??
    (portal === 'Administrator' ? 'Admin Dashboard' : 'My Computers');

  const displayName = currentUser?.displayName || session?.displayName || 'Account';
  const profilePath = portal === 'Administrator' ? '/admin/profile' : '/controller/profile';

  const handleConfirmSignOut = async () => {
    setSigningOut(true);
    try {
      await signOut();
      navigate(portal === 'Administrator' ? '/login/admin' : '/login/controller', { replace: true });
    } finally {
      setSigningOut(false);
      setConfirmSignOut(false);
    }
  };

  return (
    <div className="lc-shell">
      <div
        className={`lc-sidebar-backdrop ${drawerOpen ? 'open' : ''}`}
        onClick={() => setDrawerOpen(false)}
      />

      <aside className={`lc-sidebar ${drawerOpen ? 'open' : ''}`} aria-label="Main navigation">
        <div className="lc-sidebar-brand">
          <BrandLogo variant="dark" size="sm" subtitle="Secure Remote Access" />
          <div>
            <span className={`lc-sidebar-role-pill ${portal === 'Administrator' ? 'admin' : 'controller'}`}>
              {portal === 'Administrator' ? 'Administrator Portal' : 'Controller Portal'}
            </span>
          </div>
        </div>

        <nav className="lc-nav">
          {navGroups.map(group => (
            <div key={group.section}>
              <div className="lc-nav-section">{group.section}</div>
              {group.items.map(item => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) => `lc-nav-link ${isActive ? 'active' : ''}`}
                  onClick={() => setDrawerOpen(false)}
                >
                  {item.icon}
                  <span>{item.label}</span>
                  {item.badge !== undefined && <span className="lc-nav-badge">{item.badge}</span>}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

        <div className="lc-sidebar-footer">
          <div className="lc-sidebar-user-name">{displayName}</div>
          <div className="lc-btn-row" style={{ marginTop: 10 }}>
            <button
              type="button"
              className="lc-btn lc-btn-sm"
              style={{
                background: 'rgba(255,255,255,0.09)',
                color: '#e2e8f0',
                borderColor: 'rgba(255,255,255,0.14)',
                flex: 1
              }}
              onClick={() => {
                setDrawerOpen(false);
                navigate(profilePath);
              }}
            >
              My Profile
            </button>
            <button
              type="button"
              className="lc-btn lc-btn-sm"
              style={{
                background: 'rgba(220,38,38,0.2)',
                color: '#fecaca',
                borderColor: 'rgba(248,113,113,0.35)'
              }}
              onClick={() => setConfirmSignOut(true)}
            >
              Sign Out
            </button>
          </div>
        </div>
      </aside>

      <div className="lc-main-col">
        <header className="lc-header">
          <div className="lc-header-left">
            <button
              type="button"
              className="lc-mobile-menu-btn"
              onClick={() => setDrawerOpen(prev => !prev)}
              aria-label="Toggle navigation menu"
            >
              <IconMenu />
            </button>
            <h1 className="lc-page-title">{currentTitle}</h1>
          </div>

          <div className="lc-header-right">
            <span title={liveStatus.detail} aria-label={`${liveStatus.label}: ${liveStatus.detail}`}>
              <StatusBadge
                label={liveStatus.label}
                tone={liveStatus.tone}
                dot
              />
            </span>
            <button
              type="button"
              className="lc-btn lc-btn-secondary lc-btn-sm"
              onClick={() => {
                void refreshLiveStatus();
                void refreshData();
              }}
              disabled={dataLoading}
            >
              {dataLoading ? <span className="lc-spinner" /> : <IconRefresh size={14} />}
              Refresh
            </button>
            <button
              type="button"
              className="lc-btn lc-btn-secondary lc-btn-sm"
              onClick={() => navigate(profilePath)}
            >
              <IconUser size={14} />
              {displayName}
            </button>
          </div>
        </header>

        <main className="lc-content">
          {portal === 'Administrator' &&
            overview?.configValidation.warnings.map((warning, idx) => (
              <Alert key={idx} tone="warning">
                {warning}
              </Alert>
            ))}

          <Outlet />
        </main>
      </div>

      {/* Floating auto-expiring toast notifications (never shifts or clutters workspace) */}
      {toasts.length > 0 && (
        <div className="lc-toast-stack" role="region" aria-label="Notifications" aria-live="polite">
          {toasts.map(toast => (
            <div
              key={toast.id}
              className={`lc-toast lc-toast-${toast.tone}`}
              role={toast.tone === 'error' ? 'alert' : 'status'}
            >
              <div className="lc-toast-body">{toast.message}</div>
              <button
                type="button"
                className="lc-toast-close"
                aria-label="Dismiss notification"
                onClick={() => dismissToast(toast.id)}
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}

      <ConfirmModal
        open={confirmSignOut}
        title="Sign out of Leo Connect?"
        description="Your current session token and refresh token will be revoked immediately. You will need to sign in again to continue."
        confirmLabel="Sign Out"
        danger
        busy={signingOut}
        onConfirm={handleConfirmSignOut}
        onCancel={() => setConfirmSignOut(false)}
      />
    </div>
  );
}
