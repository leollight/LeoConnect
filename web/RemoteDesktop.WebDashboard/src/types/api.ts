export type UserRole = 'Administrator' | 'Controller';

export interface AuthStatusDto {
  needsSetup: boolean;
  envPasscodeMode: boolean;
  emailVerificationRequired?: boolean;
  emailDeliveryConfigured?: boolean;
  twoFactorEnforcedOnLogin?: boolean;
}

export interface LoginResponseDto {
  userId: string;
  email: string;
  displayName: string;
  role: UserRole | string;
  accessToken: string;
  expiresAt: string;
  refreshToken?: string | null;
  refreshTokenExpiresAt?: string | null;
  mfaEnabled?: boolean;
  emailTwoFactorEnabled?: boolean;
  emailVerified?: boolean;
  emailVerificationRequired?: boolean;
  message?: string | null;
  username?: string | null;
  hostCreditBalance?: number;
}

export interface AuthActionMessageDto {
  accepted: boolean;
  message: string;
  code?: string | null;
}

export interface VerifyEmailResponseDto {
  verified: boolean;
  status: string;
  message: string;
  email?: string | null;
}

export interface MfaEnrolResponseDto {
  base32Secret: string;
  otpAuthUri: string;
}

export interface MfaVerifyResponseDto {
  mfaEnabled: boolean;
  recoveryCodes: string[];
}

export interface ReauthenticateResponseDto {
  verified: boolean;
  validUntilUtc: string;
  stepUpToken: string;
}

export interface UserDto {
  id: string;
  email: string;
  displayName: string;
  role: UserRole | string;
  mfaEnabled: boolean;
  createdAt: string;
  isDisabled: boolean;
  lockoutEnd?: string | null;
  maxHostQuota?: number;
  emailVerified?: boolean;
  emailVerifiedAt?: string | null;
  username?: string | null;
  activatedAt?: string | null;
  hostCreditBalance?: number;
  emailTwoFactorEnabled?: boolean;
}

export interface HostCreditTransactionDto {
  id: string;
  userId: string;
  delta: number;
  balanceAfter: number;
  transactionType: string;
  reason: string;
  actorEmail: string;
  sessionId?: string | null;
  hostDeviceId?: string | null;
  creditCodeId?: string | null;
  createdAt: string;
}

export interface HostCreditWalletDto {
  userId: string;
  balance: number;
  transactions: HostCreditTransactionDto[];
}

export interface IssueHostCreditsResponseDto {
  userId: string;
  creditsIssued: number;
  newBalance: number;
  emailNotificationSent: boolean;
  transaction: HostCreditTransactionDto;
}

export interface CreditCodeSummaryDto {
  id: string;
  codePreview: string;
  credits: number;
  issuedByEmail: string;
  note?: string | null;
  createdAt: string;
  expiresAt: string;
  revokedAt?: string | null;
  redeemedAt?: string | null;
  redeemedByEmail?: string | null;
  isActive: boolean;
}

export interface RedeemCreditCodeResponseDto {
  creditsAdded: number;
  newBalance: number;
  transaction: HostCreditTransactionDto;
}

export interface ControllerAccountDetailDto {
  account: UserDto;
  activatedAt?: string | null;
  activatedViaKeyPreview?: string | null;
  hostCreditBalance: number;
  hosts: DeviceDto[];
  creditHistory: HostCreditTransactionDto[];
}

export interface ActivationKeySummaryDto {
  id: string;
  keyPreview: string;
  targetRole: string;
  issuedByEmail: string;
  assignedEmail?: string | null;
  maxUses: number;
  usedCount: number;
  maxHostQuota: number;
  initialHostCredits?: number;
  note?: string | null;
  createdAt: string;
  expiresAt: string;
  revokedAt?: string | null;
  lastUsedAt?: string | null;
  isActive: boolean;
}

export interface ActivationKeyCreatedDto {
  key: ActivationKeySummaryDto;
  rawActivationKey: string;
}

export interface NetworkAddressSnapshotDto {
  observedPublicIp?: string | null;
  reportedPrivateIp?: string | null;
  turnRelayAddress?: string | null;
  intermediaryProxyAddress?: string | null;
  connectionMode: string;
  firstObservedAt?: string | null;
  lastObservedAt?: string | null;
}

export interface NetworkHistoryEntryDto {
  id: string;
  deviceId: string;
  entityKind: string;
  deviceName: string;
  userId?: string | null;
  sessionId?: string | null;
  observedPublicIp?: string | null;
  reportedPrivateIp?: string | null;
  turnRelayAddress?: string | null;
  intermediaryProxyAddress?: string | null;
  connectionMode: string;
  firstObservedAt: string;
  lastObservedAt: string;
  isCurrent: boolean;
}

export interface AdminNetworkDeviceSummaryDto {
  deviceId: string;
  entityKind: string;
  deviceName: string;
  userId?: string | null;
  ownerEmail?: string | null;
  status: string;
  current: NetworkAddressSnapshotDto;
  historyCount: number;
  history?: NetworkHistoryEntryDto[];
}

export interface ControllerSelfNetworkDto {
  controllerDeviceId: string;
  deviceName: string;
  trustStatus: string;
  isOnline: boolean;
  lastObservedAt?: string | null;
}

export interface ControllerHostNetworkDto {
  hostDeviceId: string;
  hostDeviceName: string;
  deviceStatus: string;
  isOnline: boolean;
  connectionMode: string;
  hasActiveSession: boolean;
  activeSessionState?: string | null;
  lastOnlineAt?: string | null;
  observedPublicIp?: string | null;
}

export interface NetworkRetentionPurgeResultDto {
  purgedRecords: number;
  retentionDaysUsed: number;
  cutoffUtc: string;
}

export interface DeviceCapabilitiesDto {
  monitorCount: number;
  supportsWindowsGraphicsCapture: boolean;
  supportsDxgiDuplication: boolean;
  preferredEncoder: string;
  supportsHardwareEncoding: boolean;
  supportsAudioCapture: boolean;
}

export type DeviceStatus =
  | 'PendingApproval'
  | 'Offline'
  | 'Online'
  | 'InSession'
  | 'Revoked'
  | 'Sleeping'
  | 'Unreachable'
  | 'Reconnecting';

export interface SessionModeCapabilityDto {
  mode: 'SharedDesktopSupport' | 'SeparateIsolatedSession' | string;
  displayName: string;
  isSupported: boolean;
  summary: string;
  limitationOrRequirement?: string | null;
}

export interface DeviceDto {
  id: string;
  displayName: string;
  operatingSystem: string;
  appVersion: string;
  publicKeyFingerprint: string;
  status: DeviceStatus;
  isApproved: boolean;
  isRevoked: boolean;
  unattendedAccessEnabled: boolean;
  registeredAt: string;
  lastOnlineAt?: string | null;
  capabilities: DeviceCapabilitiesDto;
  ownerUserId?: string | null;
  ownerEmail?: string | null;
  machineHardwareId?: string | null;
  enrolmentMode: string;
  observedPublicIp?: string | null;
  reportedPrivateIp?: string | null;
  consentedPermissions?: number;
  consentedUnattendedAccess?: boolean;
  lastHeartbeatAt?: string | null;
  availabilityDetail?: string | null;
  isInteractiveSessionLocked?: boolean | null;
  lastConnectedAt?: string | null;
  lastDisconnectedAt?: string | null;
  lastSeenAt?: string | null;
  reconnectedAt?: string | null;
}

export type ControllerTrustStatus = 'PendingApproval' | 'Trusted' | 'Revoked';

export interface ControllerDeviceDto {
  id: string;
  userId: string;
  userEmail: string;
  deviceName: string;
  operatingSystem: string;
  appVersion: string;
  publicKeyFingerprint: string;
  trustStatus: ControllerTrustStatus | string;
  registeredAt: string;
  lastSeenAt?: string | null;
  approvedAt?: string | null;
  approvedByEmail?: string | null;
  revokedAt?: string | null;
  revokedByEmail?: string | null;
  revocationReason?: string | null;
}

export interface EnrolmentTokenDto {
  id: string;
  token: string;
  issuedByEmail: string;
  expiresAt: string;
  used: boolean;
  revoked: boolean;
  targetDeviceName?: string | null;
  ownerUserId?: string | null;
  autoApprove: boolean;
  enableUnattended: boolean;
  targetDeviceId?: string | null;
}

export interface EnrolmentPackageDto {
  id: string;
  tokenId: string;
  targetDeviceName: string;
  ownerUserId: string;
  ownerEmail: string;
  autoApprove: boolean;
  enableUnattendedAccess: boolean;
  createdAt: string;
  expiresAt: string;
  used: boolean;
  revoked: boolean;
  enrolledDeviceId?: string | null;
  tokenPreview?: string | null;
}

export interface EnrolmentBootstrapDto {
  packageId: string;
  backendBaseUrl: string;
  enrolmentToken: string;
  intendedDeviceName: string;
  expiresAt: string;
}

export interface CreateEnrolmentPackageResponse {
  package: EnrolmentPackageDto;
  bootstrap: EnrolmentBootstrapDto;
}

export type InvitationLimitMode = 'TotalConnections' | 'SimultaneousUsers';

export interface InvitationSummaryDto {
  id: string;
  maskedPreview: string;
  issuedByEmail: string;
  controllerDeviceName?: string | null;
  organisationName?: string | null;
  configuredBackendUrl: string;
  targetDeviceName?: string | null;
  ownerUserId?: string | null;
  grantedPermissions: number;
  autoApprove: boolean;
  enableUnattended: boolean;
  lifecycleState: string;
  createdAt: string;
  expiresAt: string;
  deliveredAt?: string | null;
  openedAt?: string | null;
  downloadedAt?: string | null;
  downloadCount: number;
  usedAt?: string | null;
  revokedAt?: string | null;
  enrolledDeviceId?: string | null;
  enrolledDeviceStatus?: DeviceStatus | null;
  lastLifecycleError?: string | null;
  maxUses?: number;
  usedCount?: number;
  issuedByDisplayName?: string | null;
  limitMode?: InvitationLimitMode;
  isReusable?: boolean;
}

export interface InvitationCreatedDto {
  invitation: InvitationSummaryDto;
  rawToken: string;
  invitationUrl: string;
}

export interface PermissionDto {
  id: string;
  userId: string;
  deviceId: string;
  permissions: number;
  allowUnattendedAccess: boolean;
  grantedAt: string;
}

export interface SessionDto {
  id: string;
  hostDeviceId: string;
  controllerUserId: string;
  controllerDeviceId: string;
  controllerDeviceName: string;
  state: string;
  relayOnlyEnforced: boolean;
  selectedCandidateType?: string | null;
  requestUnattended: boolean;
  createdAt: string;
  connectedAt?: string | null;
  endedAt?: string | null;
  endReason?: string | null;
  grantedPermissions?: number;
}

export interface AuditEventDto {
  id: string;
  eventType: string;
  actorEmail: string;
  targetDeviceId?: string | null;
  sessionId?: string | null;
  summary: string;
  occurredAt: string;
}

export interface AuthenticationEventDto {
  id: string;
  subjectType: string;
  subjectIdentifier: string;
  succeeded: boolean;
  failureReason: string;
  remoteIp: string;
  occurredAt: string;
}

export interface RelaySettingsDto {
  environment: string;
  backendBaseUrl: string;
  turnHost: string;
  turnPort: number;
  turnTransport: string;
  turnRealm: string;
  relayOnly: boolean;
  stunUrls?: string[] | null;
}

export interface ConfigValidationDto {
  environment: string;
  valid: boolean;
  adminConfigured: boolean;
  sessionSecretProvisioned: boolean;
  turnConfigured: boolean;
  turnStatus: string;
  warnings: string[];
  errors: string[];
}

export interface OverviewDto {
  users: UserDto[];
  devices: DeviceDto[];
  permissions: PermissionDto[];
  sessions: SessionDto[];
  auditEvents: AuditEventDto[];
  relayConfig: RelaySettingsDto;
  configValidation: ConfigValidationDto;
  enrolmentTokens: EnrolmentTokenDto[];
  enrolmentPackages?: EnrolmentPackageDto[] | null;
  controllerDevices?: ControllerDeviceDto[] | null;
}

export interface HealthResponseDto {
  status: string;
  ready?: boolean;
  service?: string;
  version?: string;
  environment?: string;
  serverTimeUtc?: string;
  databaseReady?: boolean;
  databaseConnected?: boolean;
  turnConfigured?: boolean;
  turnStatus?: string;
  timestampUtc?: string;
}

export interface LiveConnectionStatusDto {
  status: string;
  ready: boolean;
  databaseConnected: boolean;
  serverTimeUtc: string;
  serviceVersion: string;
  environment: string;
  controllerTrustStatus: string;
  controllerOwnershipConflict: boolean;
  revocationReason?: string | null;
  userDisabled: boolean;
  activeSessionsCount: number;
  warnings: string[];
}

export type DiagnosticCheckStatus =
  | 'Pending'
  | 'Running'
  | 'Passed'
  | 'Warning'
  | 'Failed'
  | 'Skipped'
  | 'TimedOut'
  | 'UnableToPerform';

export type DiagnosticRunStatus =
  | 'Running'
  | 'Completed'
  | 'CompletedWithWarnings'
  | 'Failed'
  | 'Cancelled';

export interface DiagnosticCheckResultDto {
  key: string;
  name: string;
  category: string;
  affectedService: string;
  status: DiagnosticCheckStatus;
  summary: string;
  detail?: string | null;
  remediation?: string | null;
  durationMs?: number | null;
  startedAtUtc?: string | null;
  completedAtUtc?: string | null;
}

export interface DiagnosticRunDto {
  runId: string;
  status: DiagnosticRunStatus;
  scope: string;
  requestedByEmail: string;
  startedAtUtc: string;
  completedAtUtc?: string | null;
  totalDurationMs: number;
  totalChecks: number;
  completedChecks: number;
  passedCount: number;
  warningCount: number;
  failedCount: number;
  skippedCount: number;
  timedOutCount: number;
  progressPercent: number;
  currentCheckName?: string | null;
  overallSummary: string;
  checks: DiagnosticCheckResultDto[];
}

export const PERMISSION_FLAGS = [
  { label: 'ViewScreen', friendly: 'View Screen', bit: 1 << 0 },
  { label: 'ControlMouse', friendly: 'Mouse Control', bit: 1 << 1 },
  { label: 'ControlKeyboard', friendly: 'Keyboard Control', bit: 1 << 2 },
  { label: 'AudioAccess', friendly: 'System Audio', bit: 1 << 3 },
  { label: 'ClipboardAccess', friendly: 'Clipboard Sharing', bit: 1 << 4 },
  { label: 'FileTransfer', friendly: 'File Transfer', bit: 1 << 5 },
  { label: 'DeviceManage', friendly: 'Device Management', bit: 1 << 6 },
  { label: 'SessionManage', friendly: 'Session Management', bit: 1 << 7 }
] as const;

export const PERMISSION_BUNDLES = {
  viewOnly: 1 << 0,
  viewAndAudio: (1 << 0) | (1 << 3),
  standardControl: (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3),
  fullSupport: (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5)
} as const;
