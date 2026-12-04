import type { ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/AppShell';
import { LoadingBlock } from './components/UiPrimitives';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AdminDashboardPage } from './pages/AdminDashboardPage';
import { AuditLogPage } from './pages/AuditLogPage';
import { ControllerActivityPage } from './pages/ControllerActivityPage';
import { ControllerDashboardPage } from './pages/ControllerDashboardPage';
import { ControllerSettingsPage } from './pages/ControllerSettingsPage';
import { DevicesPage } from './pages/DevicesPage';
import { HelpDiagnosticsPage } from './pages/HelpDiagnosticsPage';
import { InvitationsPage } from './pages/InvitationsPage';
import { NetworkAuditPage } from './pages/NetworkAuditPage';
import { PackagesPage } from './pages/PackagesPage';
import { PermissionsPage } from './pages/PermissionsPage';
import { ProfilePage } from './pages/ProfilePage';
import { RelayConfigPage } from './pages/RelayConfigPage';
import { SessionsPage } from './pages/SessionsPage';
import { UsersPage } from './pages/UsersPage';
import { WorkstationsPage } from './pages/WorkstationsPage';
import { ForgotPasswordPage } from './pages/auth/ForgotPasswordPage';
import { InitialAdminSetupPage } from './pages/auth/InitialAdminSetupPage';
import { LoginPage } from './pages/auth/LoginPage';
import { RegisterControllerPage } from './pages/auth/RegisterControllerPage';
import { ResetPasswordPage } from './pages/auth/ResetPasswordPage';
import { VerifyEmailPage } from './pages/auth/VerifyEmailPage';
import { WelcomePage } from './pages/auth/WelcomePage';
import type { UserRole } from './types/api';

function FullPageBootScreen() {
  return (
    <div style={{ minHeight: '100vh', display: 'grid', placeItems: 'center', padding: 24 }}>
      <LoadingBlock message="Verifying Leo Connect session..." />
    </div>
  );
}

function PublicOnlyRoute({ children }: { children: ReactNode }) {
  const { authReady, session, isAdmin, isController } = useAuth();
  if (!authReady) return <FullPageBootScreen />;
  if (session && isAdmin) return <Navigate to="/admin" replace />;
  if (session && isController) return <Navigate to="/controller" replace />;
  return <>{children}</>;
}

function RequireRole({ role, children }: { role: UserRole; children: ReactNode }) {
  const { authReady, session, isAdmin, isController } = useAuth();
  if (!authReady) return <FullPageBootScreen />;

  if (!session) {
    return <Navigate to={role === 'Administrator' ? '/login/admin' : '/login/controller'} replace />;
  }

  if (role === 'Administrator' && !isAdmin) {
    return <Navigate to={isController ? '/controller' : '/login/admin'} replace />;
  }

  if (role === 'Controller' && !isController) {
    return <Navigate to={isAdmin ? '/admin' : '/login/controller'} replace />;
  }

  return <>{children}</>;
}

function CatchAllRedirect() {
  const { authReady, session, isAdmin, isController } = useAuth();
  if (!authReady) return <FullPageBootScreen />;
  if (session && isAdmin) return <Navigate to="/admin" replace />;
  if (session && isController) return <Navigate to="/controller" replace />;
  return <Navigate to="/" replace />;
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Public Welcome & Authentication Routes */}
          <Route
            path="/"
            element={
              <PublicOnlyRoute>
                <WelcomePage />
              </PublicOnlyRoute>
            }
          />
          <Route path="/login" element={<Navigate to="/" replace />} />
          <Route
            path="/login/controller"
            element={
              <PublicOnlyRoute>
                <LoginPage portal="Controller" />
              </PublicOnlyRoute>
            }
          />
          <Route
            path="/login/admin"
            element={
              <PublicOnlyRoute>
                <LoginPage portal="Administrator" />
              </PublicOnlyRoute>
            }
          />
          <Route
            path="/setup"
            element={
              <PublicOnlyRoute>
                <InitialAdminSetupPage />
              </PublicOnlyRoute>
            }
          />
          <Route
            path="/register"
            element={
              <PublicOnlyRoute>
                <RegisterControllerPage />
              </PublicOnlyRoute>
            }
          />
          <Route
            path="/forgot-password"
            element={
              <PublicOnlyRoute>
                <ForgotPasswordPage />
              </PublicOnlyRoute>
            }
          />
          <Route path="/account/reset-password" element={<ResetPasswordPage />} />
          <Route path="/account/verify-email" element={<VerifyEmailPage />} />

          {/* Strictly Separated Administrator Portal */}
          <Route
            path="/admin"
            element={
              <RequireRole role="Administrator">
                <AppShell portal="Administrator" />
              </RequireRole>
            }
          >
            <Route index element={<AdminDashboardPage />} />
            <Route path="devices" element={<DevicesPage mode="admin" />} />
            <Route path="packages" element={<PackagesPage />} />
            <Route path="invitations" element={<InvitationsPage mode="admin" />} />
            <Route path="sessions" element={<SessionsPage mode="admin" />} />
            <Route path="users" element={<UsersPage />} />
            <Route path="workstations" element={<WorkstationsPage />} />
            <Route path="permissions" element={<PermissionsPage mode="admin" />} />
            <Route path="audit" element={<AuditLogPage />} />
            <Route path="network" element={<NetworkAuditPage />} />
            <Route path="relay" element={<RelayConfigPage />} />
            <Route path="diagnostics" element={<HelpDiagnosticsPage mode="admin" />} />
            <Route path="profile" element={<ProfilePage />} />
          </Route>

          {/* Strictly Separated Controller Portal */}
          <Route
            path="/controller"
            element={
              <RequireRole role="Controller">
                <AppShell portal="Controller" />
              </RequireRole>
            }
          >
            <Route index element={<ControllerDashboardPage />} />
            <Route path="computers" element={<DevicesPage mode="controller" />} />
            <Route path="invitations" element={<InvitationsPage mode="controller" />} />
            <Route path="connections" element={<SessionsPage mode="controller" />} />
            <Route path="permissions" element={<PermissionsPage mode="controller" />} />
            <Route path="activity" element={<ControllerActivityPage />} />
            <Route path="settings" element={<ControllerSettingsPage />} />
            <Route path="help" element={<HelpDiagnosticsPage mode="controller" />} />
            <Route path="profile" element={<ProfilePage />} />
          </Route>

          <Route path="*" element={<CatchAllRedirect />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
