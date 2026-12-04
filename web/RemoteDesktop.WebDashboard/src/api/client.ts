import type {
  ActivationKeyCreatedDto,
  ActivationKeySummaryDto,
  AdminNetworkDeviceSummaryDto,
  AuthActionMessageDto,
  AuthStatusDto,
  AuthenticationEventDto,
  ControllerAccountDetailDto,
  ControllerDeviceDto,
  ControllerHostNetworkDto,
  ControllerSelfNetworkDto,
  CreateEnrolmentPackageResponse,
  DeviceDto,
  DiagnosticRunDto,
  EnrolmentBootstrapDto,
  EnrolmentPackageDto,
  EnrolmentTokenDto,
  HealthResponseDto,
  HostCreditWalletDto,
  InvitationCreatedDto,
  InvitationLimitMode,
  InvitationSummaryDto,
  IssueHostCreditsResponseDto,
  LiveConnectionStatusDto,
  LoginResponseDto,
  MfaEnrolResponseDto,
  MfaVerifyResponseDto,
  NetworkHistoryEntryDto,
  NetworkRetentionPurgeResultDto,
  OverviewDto,
  PermissionDto,
  ReauthenticateResponseDto,
  RedeemCreditCodeResponseDto,
  SessionDto,
  UserDto,
  UserRole,
  VerifyEmailResponseDto
} from '../types/api';

export class ApiRequestError extends Error {
  public readonly statusCode: number;
  public readonly code?: string;
  public readonly canResendVerification?: boolean;
  public readonly email?: string;
  public readonly mfaRequired?: boolean;

  constructor(
    message: string,
    statusCode: number,
    code?: string,
    canResendVerification?: boolean,
    email?: string,
    mfaRequired?: boolean
  ) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
    this.canResendVerification = canResendVerification;
    this.email = email;
    this.mfaRequired = mfaRequired;
  }
}

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, '') ?? '';

export function getApiBase(): string {
  return API_BASE;
}

export class ApiClient {
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private onAuthUpdated?: (session: LoginResponseDto | null) => void;

  public setSession(session: LoginResponseDto | null, onAuthUpdated?: (session: LoginResponseDto | null) => void) {
    this.accessToken = session?.accessToken ?? null;
    this.refreshToken = session?.refreshToken ?? null;
    if (onAuthUpdated) this.onAuthUpdated = onAuthUpdated;
  }

  public getAccessToken(): string | null {
    return this.accessToken;
  }

  private async request<T>(path: string, init: RequestInit = {}, retryOn401 = true): Promise<T> {
    const headers = new Headers(init.headers);
    if (!headers.has('Content-Type') && init.body && !(init.body instanceof FormData)) {
      headers.set('Content-Type', 'application/json');
    }
    if (this.accessToken) {
      headers.set('Authorization', `Bearer ${this.accessToken}`);
    }

    const res = await fetch(`${API_BASE}${path}`, { ...init, headers });

    if (res.status === 401 && retryOn401 && this.refreshToken) {
      const refreshed = await this.tryRefresh();
      if (refreshed) {
        return this.request<T>(path, init, false);
      }
    }

    if (!res.ok) {
      let message = `Request failed (HTTP ${res.status})`;
      let code: string | undefined;
      let canResendVerification: boolean | undefined;
      let email: string | undefined;
      let mfaRequired: boolean | undefined;
      let parsedJsonError = false;
      try {
        const body = await res.json();
        if (body.error || body.message) {
          message = body.error || body.message;
          parsedJsonError = true;
        }
        code = body.code;
        canResendVerification = body.canResendVerification;
        email = body.email;
        mfaRequired = body.mfaRequired || body.code === 'mfa_required';
      } catch {
        // Ignore JSON parse failures on non-JSON error responses.
      }
      if (
        res.status === 404 &&
        !parsedJsonError &&
        path.startsWith('/api/auth/profile')
      ) {
        message = `Endpoint ${path} returned 404 Not Found. The connected backend server is running an older build.`;
      }
      throw new ApiRequestError(message, res.status, code, canResendVerification, email, mfaRequired);
    }

    if (res.status === 204) return undefined as T;
    return (await res.json()) as T;
  }

  public async tryRefresh(): Promise<boolean> {
    if (!this.refreshToken) return false;
    try {
      const res = await fetch(`${API_BASE}/api/auth/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refreshToken: this.refreshToken })
      });
      if (!res.ok) {
        this.accessToken = null;
        this.refreshToken = null;
        this.onAuthUpdated?.(null);
        return false;
      }
      const next = (await res.json()) as LoginResponseDto;
      this.accessToken = next.accessToken;
      this.refreshToken = next.refreshToken ?? null;
      this.onAuthUpdated?.(next);
      return true;
    } catch {
      return false;
    }
  }

  public getHealth(): Promise<HealthResponseDto> {
    return this.request<HealthResponseDto>('/api/health', { cache: 'no-store' }, false);
  }

  public async getLiveStatus(timeoutMs = 8000): Promise<LiveConnectionStatusDto> {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await this.request<LiveConnectionStatusDto>('/api/health/live-status', {
        cache: 'no-store',
        signal: controller.signal
      });
    } finally {
      window.clearTimeout(timer);
    }
  }

  public startDiagnosticsRun(): Promise<DiagnosticRunDto> {
    return this.request<DiagnosticRunDto>('/api/diagnostics/runs', {
      method: 'POST',
      body: JSON.stringify({}),
      cache: 'no-store'
    });
  }

  public getDiagnosticsRun(runId: string): Promise<DiagnosticRunDto> {
    return this.request<DiagnosticRunDto>(`/api/diagnostics/runs/${encodeURIComponent(runId)}`, {
      cache: 'no-store'
    });
  }

  public cancelDiagnosticsRun(runId: string): Promise<DiagnosticRunDto> {
    return this.request<DiagnosticRunDto>(`/api/diagnostics/runs/${encodeURIComponent(runId)}/cancel`, {
      method: 'POST',
      body: JSON.stringify({}),
      cache: 'no-store'
    });
  }

  public getAuthStatus(): Promise<AuthStatusDto> {
    return this.request<AuthStatusDto>('/api/auth/status', {}, false);
  }

  public setupInitialAdmin(email: string, displayName: string, password: string): Promise<LoginResponseDto> {
    return this.request<LoginResponseDto>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ email, displayName, password })
    }, false);
  }

  public login(
    email: string,
    password: string,
    options?: { mfaCode?: string; recoveryCode?: string; expectedRole?: UserRole }
  ): Promise<LoginResponseDto> {
    return this.request<LoginResponseDto>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        email,
        password,
        mfaCode: options?.mfaCode || null,
        recoveryCode: options?.recoveryCode || null,
        expectedRole: options?.expectedRole || null
      })
    }, false);
  }

  public activateController(payload: {
    activationKey: string;
    email: string;
    displayName: string;
    password: string;
    username?: string;
  }): Promise<LoginResponseDto> {
    return this.request<LoginResponseDto>('/api/auth/activate-controller', {
      method: 'POST',
      body: JSON.stringify({ ...payload, requestedRole: 'Controller' })
    }, false);
  }

  public getMe(): Promise<UserDto> {
    return this.request<UserDto>('/api/auth/me');
  }

  public async updateProfile(displayName: string): Promise<UserDto> {
    try {
      return await this.request<UserDto>('/api/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({ displayName })
      });
    } catch (err) {
      if (err instanceof ApiRequestError && (err.statusCode === 405 || err.statusCode === 501)) {
        return this.request<UserDto>('/api/auth/profile', {
          method: 'POST',
          body: JSON.stringify({ displayName })
        });
      }
      throw err;
    }
  }

  public changePassword(payload: {
    currentPassword: string;
    newPassword: string;
    confirmPassword: string;
    mfaCode?: string;
    recoveryCode?: string;
  }): Promise<LoginResponseDto> {
    return this.request<LoginResponseDto>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({
        currentPassword: payload.currentPassword,
        newPassword: payload.newPassword,
        confirmPassword: payload.confirmPassword,
        mfaCode: payload.mfaCode || null,
        recoveryCode: payload.recoveryCode || null
      })
    });
  }

  public requestEmailChange(newEmail: string, currentPassword: string): Promise<AuthActionMessageDto> {
    return this.request<AuthActionMessageDto>('/api/auth/profile/email/request-change', {
      method: 'POST',
      body: JSON.stringify({ newEmail, currentPassword })
    });
  }

  public confirmEmailChange(token: string): Promise<VerifyEmailResponseDto> {
    return this.request<VerifyEmailResponseDto>('/api/auth/profile/email/confirm-change', {
      method: 'POST',
      body: JSON.stringify({ token })
    }, false);
  }

  public forgotPassword(email: string): Promise<AuthActionMessageDto> {
    return this.request<AuthActionMessageDto>('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email })
    }, false);
  }

  public resetPassword(token: string, newPassword: string, confirmPassword: string): Promise<AuthActionMessageDto> {
    return this.request<AuthActionMessageDto>('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({ token, newPassword, confirmPassword })
    }, false);
  }

  public resendVerification(email: string): Promise<AuthActionMessageDto> {
    return this.request<AuthActionMessageDto>('/api/auth/resend-verification', {
      method: 'POST',
      body: JSON.stringify({ email })
    }, false);
  }

  public verifyEmail(token: string): Promise<VerifyEmailResponseDto> {
    return this.request<VerifyEmailResponseDto>('/api/auth/verify-email', {
      method: 'POST',
      body: JSON.stringify({ token })
    }, false);
  }

  public enrolMfa(): Promise<MfaEnrolResponseDto> {
    return this.request<MfaEnrolResponseDto>('/api/auth/mfa/enrol', { method: 'POST' });
  }

  public verifyMfa(code: string): Promise<MfaVerifyResponseDto> {
    return this.request<MfaVerifyResponseDto>('/api/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ code })
    });
  }

  public regenerateRecoveryCodes(password: string, code: string): Promise<MfaVerifyResponseDto> {
    return this.request<MfaVerifyResponseDto>('/api/auth/mfa/recovery-codes/regenerate', {
      method: 'POST',
      body: JSON.stringify({ password, code })
    });
  }

  public disableMfa(password: string, code?: string, recoveryCode?: string): Promise<{ mfaEnabled: boolean }> {
    return this.request<{ mfaEnabled: boolean }>('/api/auth/mfa/disable', {
      method: 'POST',
      body: JSON.stringify({ password, code: code || null, recoveryCode: recoveryCode || null })
    });
  }

  public reauthenticate(password: string, mfaCode?: string, recoveryCode?: string): Promise<ReauthenticateResponseDto> {
    return this.request<ReauthenticateResponseDto>('/api/auth/reauthenticate', {
      method: 'POST',
      body: JSON.stringify({ password, mfaCode: mfaCode || null, recoveryCode: recoveryCode || null })
    });
  }

  public async logout(): Promise<void> {
    if (this.accessToken) {
      try {
        await this.request('/api/auth/logout', {
          method: 'POST',
          body: JSON.stringify({ refreshToken: this.refreshToken })
        }, false);
      } catch {
        // Ignore network errors during logout cleanup.
      }
    }
    this.accessToken = null;
    this.refreshToken = null;
  }

  public getOverview(): Promise<OverviewDto> {
    return this.request<OverviewDto>('/api/overview');
  }

  public getAuthEvents(): Promise<AuthenticationEventDto[]> {
    return this.request<AuthenticationEventDto[]>('/api/auth/events');
  }

  public createUser(email: string, displayName: string, role: string, password: string): Promise<UserDto> {
    return this.request<UserDto>('/api/users', {
      method: 'POST',
      body: JSON.stringify({ email, displayName, role, password })
    });
  }

  public updateUserStatus(userId: string, isDisabled: boolean): Promise<UserDto> {
    return this.request<UserDto>(`/api/users/${userId}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ isDisabled })
    });
  }

  public unlockUser(userId: string): Promise<UserDto> {
    return this.request<UserDto>(`/api/users/${userId}/unlock`, { method: 'POST' });
  }

  public updateUserQuota(userId: string, maxHostQuota: number): Promise<UserDto> {
    return this.request<UserDto>(`/api/users/${userId}/quota`, {
      method: 'PATCH',
      body: JSON.stringify({ maxHostQuota })
    });
  }

  public upsertPermission(
    userId: string,
    deviceId: string,
    permissions: number,
    allowUnattendedAccess: boolean
  ): Promise<PermissionDto> {
    return this.request<PermissionDto>('/api/permissions', {
      method: 'PUT',
      body: JSON.stringify({ userId, deviceId, permissions, allowUnattendedAccess })
    });
  }

  public issueEnrolmentToken(expiresInMinutes = 15): Promise<EnrolmentTokenDto> {
    return this.request<EnrolmentTokenDto>('/api/devices/enrolment-token', {
      method: 'POST',
      body: JSON.stringify({ expiresInMinutes })
    });
  }

  public revokeEnrolmentToken(tokenId: string): Promise<void> {
    return this.request(`/api/devices/enrolment-token/${tokenId}/revoke`, { method: 'POST' });
  }

  public listEnrolmentPackages(): Promise<EnrolmentPackageDto[]> {
    return this.request<EnrolmentPackageDto[]>('/api/devices/enrolment-packages');
  }

  public createEnrolmentPackage(payload: {
    targetDeviceName: string;
    ownerUserId?: string;
    expiresInMinutes: number;
    autoApprove: boolean;
    enableUnattendedAccess: boolean;
  }): Promise<CreateEnrolmentPackageResponse> {
    return this.request<CreateEnrolmentPackageResponse>('/api/devices/enrolment-packages', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
  }

  public revokeEnrolmentPackage(packageId: string): Promise<void> {
    return this.request(`/api/devices/enrolment-packages/${packageId}/revoke`, { method: 'POST' });
  }

  public async downloadPackageBundle(bootstrap: EnrolmentBootstrapDto): Promise<Blob> {
    const headers = new Headers({ 'Content-Type': 'application/json' });
    if (this.accessToken) headers.set('Authorization', `Bearer ${this.accessToken}`);
    const res = await fetch(`${API_BASE}/api/devices/enrolment-packages/bundle`, {
      method: 'POST',
      headers,
      body: JSON.stringify(bootstrap)
    });
    if (!res.ok) {
      throw new Error(`Failed to download package bundle (HTTP ${res.status})`);
    }
    return res.blob();
  }

  public listInvitations(): Promise<InvitationSummaryDto[]> {
    return this.request<InvitationSummaryDto[]>('/api/invitations');
  }

  public createInvitation(payload: {
    targetDeviceName?: string;
    expiresInMinutes: number;
    autoApprove: boolean;
    enableUnattended: boolean;
    grantedPermissions: number;
    organisationName?: string;
    maxUses?: number;
    limitMode?: InvitationLimitMode;
    isReusable?: boolean;
  }): Promise<InvitationCreatedDto> {
    return this.request<InvitationCreatedDto>('/api/invitations', {
      method: 'POST',
      body: JSON.stringify({
        targetDeviceName: payload.targetDeviceName || null,
        expiresInMinutes: payload.expiresInMinutes,
        autoApprove: payload.autoApprove,
        enableUnattended: payload.enableUnattended,
        grantedPermissions: payload.grantedPermissions,
        organisationName: payload.organisationName || 'Leo Connect',
        maxUses: payload.maxUses ?? 1,
        limitMode: payload.limitMode ?? 'TotalConnections',
        isReusable: payload.isReusable ?? (payload.maxUses ?? 1) > 1
      })
    });
  }

  public revokeInvitation(invitationId: string): Promise<void> {
    return this.request(`/api/invitations/${invitationId}/revoke`, { method: 'POST' });
  }

  public async downloadInvitationSetupExe(invitationId: string, rawToken: string): Promise<Blob> {
    const headers = new Headers({ 'Content-Type': 'application/json' });
    if (this.accessToken) headers.set('Authorization', `Bearer ${this.accessToken}`);
    const res = await fetch(`${API_BASE}/api/invitations/${invitationId}/package-exe`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ rawToken })
    });
    if (!res.ok) {
      let msg = `Failed to download Windows Host installer (HTTP ${res.status})`;
      try {
        const body = await res.json();
        msg = body.error || body.message || msg;
      } catch {
        // Ignore parse failure
      }
      throw new Error(msg);
    }
    return res.blob();
  }

  public async downloadInvitationPackageZip(invitationId: string, rawToken: string): Promise<Blob> {
    const headers = new Headers({ 'Content-Type': 'application/json' });
    if (this.accessToken) headers.set('Authorization', `Bearer ${this.accessToken}`);
    const res = await fetch(`${API_BASE}/api/invitations/${invitationId}/package-zip`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ rawToken })
    });
    if (!res.ok) {
      let msg = `Failed to download Host package (HTTP ${res.status})`;
      try {
        const body = await res.json();
        msg = body.error || body.message || msg;
      } catch {
        // Ignore parse failure
      }
      throw new Error(msg);
    }
    return res.blob();
  }

  public approveDevice(deviceId: string): Promise<DeviceDto> {
    return this.request<DeviceDto>(`/api/devices/${deviceId}/approve`, { method: 'POST' });
  }

  public rejectDevice(deviceId: string): Promise<DeviceDto> {
    return this.request<DeviceDto>(`/api/devices/${deviceId}/reject`, { method: 'POST' });
  }

  public renameDevice(deviceId: string, displayName: string): Promise<DeviceDto> {
    return this.request<DeviceDto>(`/api/devices/${deviceId}/rename`, {
      method: 'PATCH',
      body: JSON.stringify({ displayName })
    });
  }

  public revokeDevice(deviceId: string): Promise<DeviceDto> {
    return this.request<DeviceDto>(`/api/devices/${deviceId}/revoke`, { method: 'POST' });
  }

  public issueReEnrolToken(deviceId: string): Promise<EnrolmentTokenDto> {
    return this.request<EnrolmentTokenDto>(`/api/devices/${deviceId}/re-enrol-token`, { method: 'POST' });
  }

  public toggleUnattended(deviceId: string, enabled: boolean): Promise<DeviceDto> {
    return this.request<DeviceDto>(`/api/devices/${deviceId}/unattended`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled })
    });
  }

  public suspendDevice(deviceId: string, reason?: string): Promise<DeviceDto> {
    return this.request<DeviceDto>(`/api/devices/${deviceId}/suspend`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason ?? 'Suspended from Leo Connect Console' })
    });
  }

  public unsuspendDevice(deviceId: string): Promise<DeviceDto> {
    return this.request<DeviceDto>(`/api/devices/${deviceId}/unsuspend`, { method: 'POST' });
  }

  public listControllerDevices(): Promise<ControllerDeviceDto[]> {
    return this.request<ControllerDeviceDto[]>('/api/controller-devices');
  }

  public approveControllerDevice(deviceId: string): Promise<ControllerDeviceDto> {
    return this.request<ControllerDeviceDto>(`/api/controller-devices/${deviceId}/approve`, { method: 'POST' });
  }

  public revokeControllerDevice(deviceId: string): Promise<ControllerDeviceDto> {
    return this.request<ControllerDeviceDto>(`/api/controller-devices/${deviceId}/revoke`, { method: 'POST' });
  }

  public terminateSession(sessionId: string, nextState: 'Cancelled' | 'Revoked' | 'Completed', reason: string): Promise<SessionDto> {
    return this.request<SessionDto>(`/api/sessions/${sessionId}/transition`, {
      method: 'POST',
      body: JSON.stringify({ nextState, selectedCandidatePair: null, reason })
    });
  }

  public listActivationKeys(): Promise<ActivationKeySummaryDto[]> {
    return this.request<ActivationKeySummaryDto[]>('/api/activation-keys');
  }

  public createActivationKey(payload: {
    expiresInMinutes: number;
    maxUses: number;
    maxHostQuota: number;
    initialHostCredits?: number;
    assignedEmail?: string;
    note?: string;
  }): Promise<ActivationKeyCreatedDto> {
    return this.request<ActivationKeyCreatedDto>('/api/activation-keys', {
      method: 'POST',
      body: JSON.stringify({ targetRole: 'Controller', ...payload })
    });
  }

  public revokeActivationKey(keyId: string): Promise<ActivationKeySummaryDto> {
    return this.request<ActivationKeySummaryDto>(`/api/activation-keys/${keyId}/revoke`, { method: 'POST' });
  }

  public getAdminNetworkDevices(): Promise<AdminNetworkDeviceSummaryDto[]> {
    return this.request<AdminNetworkDeviceSummaryDto[]>('/api/network/admin/devices');
  }

  public getAdminNetworkHistory(limit = 100): Promise<NetworkHistoryEntryDto[]> {
    return this.request<NetworkHistoryEntryDto[]>(`/api/network/admin/history?limit=${limit}`);
  }

  public purgeNetworkHistory(retentionDays?: number): Promise<NetworkRetentionPurgeResultDto> {
    return this.request<NetworkRetentionPurgeResultDto>('/api/network/admin/retention/purge', {
      method: 'POST',
      body: JSON.stringify({ retentionDays: retentionDays ?? null })
    });
  }

  public getControllerSelfNetwork(): Promise<ControllerSelfNetworkDto[]> {
    return this.request<ControllerSelfNetworkDto[]>('/api/network/controller/self');
  }

  public getControllerHostNetwork(deviceId: string): Promise<ControllerHostNetworkDto> {
    return this.request<ControllerHostNetworkDto>(`/api/network/controller/hosts/${deviceId}`);
  }

  public updateRelaySettings(payload: {
    environment: string;
    backendBaseUrl?: string;
    turnHost?: string;
    turnPort?: number;
    turnTransport?: string;
    turnRealm?: string;
    loadProfileDefaults?: boolean;
    relayOnly?: boolean;
    stunUrls?: string[];
  }): Promise<unknown> {
    return this.request('/api/config/relay', {
      method: 'PUT',
      body: JSON.stringify(payload)
    });
  }

  public getControllerAccountDetails(userId: string): Promise<ControllerAccountDetailDto> {
    return this.request<ControllerAccountDetailDto>(`/api/users/${userId}/details`);
  }

  public issueHostCredits(userId: string, credits: number, reason: string): Promise<IssueHostCreditsResponseDto> {
    return this.request<IssueHostCreditsResponseDto>(`/api/users/${userId}/credits`, {
      method: 'POST',
      body: JSON.stringify({ credits, reason })
    });
  }

  public getCreditWallet(): Promise<HostCreditWalletDto> {
    return this.request<HostCreditWalletDto>('/api/credits/wallet');
  }

  public redeemCreditCode(code: string): Promise<RedeemCreditCodeResponseDto> {
    return this.request<RedeemCreditCodeResponseDto>('/api/credits/redeem', {
      method: 'POST',
      body: JSON.stringify({ code })
    });
  }
}
