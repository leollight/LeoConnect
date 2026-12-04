import { useState, type ReactNode } from 'react';
import { PERMISSION_FLAGS } from '../types/api';

interface AlertProps {
  tone: 'error' | 'warning' | 'success' | 'info';
  children: ReactNode;
  onDismiss?: () => void;
}

export function Alert({ tone, children, onDismiss }: AlertProps) {
  return (
    <div className={`lc-alert lc-alert-${tone}`} role={tone === 'error' ? 'alert' : 'status'}>
      <div style={{ flex: 1 }}>{children}</div>
      {onDismiss && (
        <button type="button" className="lc-alert-close" onClick={onDismiss} aria-label="Dismiss message">
          ✕
        </button>
      )}
    </div>
  );
}

export type BadgeTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral' | 'navy';

export function StatusBadge({
  label,
  tone,
  dot = false
}: {
  label: string;
  tone: BadgeTone;
  dot?: boolean;
}) {
  return (
    <span className={`lc-badge lc-badge-${tone}`}>
      {dot && <span className="lc-badge-dot" />}
      {label}
    </span>
  );
}

export function deviceStatusTone(status: string): BadgeTone {
  switch (status) {
    case 'Online':
    case 'Trusted':
    case 'Connected':
    case 'Active':
    case 'Approved':
      return 'success';
    case 'PendingApproval':
    case 'Authorised':
    case 'RelayConnecting':
    case 'AwaitingHostConsent':
    case 'EnrolmentPending':
    case 'Sleeping':
    case 'Unreachable':
    case 'Disconnected':
      return 'warning';
    case 'InSession':
    case 'Reconnecting':
      return 'info';
    case 'Revoked':
    case 'Failed':
    case 'Rejected':
    case 'Expired':
    case 'TimedOut':
      return 'danger';
    default:
      return 'neutral';
  }
}

export function formatDeviceStatusLabel(status: string): string {
  switch (status) {
    case 'InSession':
      return 'In Session';
    case 'PendingApproval':
      return 'Pending Approval';
    case 'Sleeping':
      return 'Sleeping';
    case 'Unreachable':
      return 'Unreachable';
    case 'Reconnecting':
      return 'Reconnecting';
    default:
      return status;
  }
}

interface PasswordInputProps {
  id?: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  autoComplete?: string;
  required?: boolean;
  minLength?: number;
  disabled?: boolean;
  hint?: string;
  error?: string;
}

export function PasswordInput({
  id,
  label,
  value,
  onChange,
  placeholder,
  autoComplete = 'current-password',
  required = true,
  minLength,
  disabled = false,
  hint,
  error
}: PasswordInputProps) {
  const [visible, setVisible] = useState(false);

  return (
    <div className="lc-field">
      <label className="lc-field-label" htmlFor={id}>
        {label}
      </label>
      <div className="lc-password-wrap">
        <input
          id={id}
          type={visible ? 'text' : 'password'}
          className="lc-input"
          value={value}
          onChange={e => onChange(e.target.value)}
          placeholder={placeholder}
          autoComplete={autoComplete}
          required={required}
          minLength={minLength}
          disabled={disabled}
        />
        <button
          type="button"
          className="lc-password-toggle"
          onClick={() => setVisible(prev => !prev)}
          aria-label={visible ? 'Hide password' : 'Show password'}
          disabled={disabled}
        >
          {visible ? 'Hide' : 'Show'}
        </button>
      </div>
      {hint && <span className="lc-field-hint">{hint}</span>}
      {error && <span className="lc-field-error">{error}</span>}
    </div>
  );
}

export function PasswordPolicyChecklist({ password }: { password: string }) {
  const hasMinLen = password.length >= 8;
  const hasLetter = /[A-Za-z]/.test(password);
  const hasNumberOrSymbol = /[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?`~]/.test(password);

  return (
    <div className="lc-pw-rules" aria-live="polite">
      <span className={hasMinLen ? 'lc-pw-rule-ok' : 'lc-pw-rule-pending'}>
        {hasMinLen ? '✓' : '○'} 8+ characters
      </span>
      <span className={hasLetter ? 'lc-pw-rule-ok' : 'lc-pw-rule-pending'}>
        {hasLetter ? '✓' : '○'} At least 1 letter
      </span>
      <span className={hasNumberOrSymbol ? 'lc-pw-rule-ok' : 'lc-pw-rule-pending'}>
        {hasNumberOrSymbol ? '✓' : '○'} Number or symbol
      </span>
    </div>
  );
}

export function validatePasswordClient(password: string): string | null {
  if (password.length < 8) return 'Password must be at least 8 characters long.';
  if (!/[A-Za-z]/.test(password)) return 'Password must include at least one letter.';
  if (!/[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?`~]/.test(password)) {
    return 'Password must include at least one number or symbol.';
  }
  return null;
}

interface ConfirmModalProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmModal({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  danger = false,
  busy = false,
  onConfirm,
  onCancel
}: ConfirmModalProps) {
  if (!open) return null;

  return (
    <div className="lc-modal-backdrop" role="dialog" aria-modal="true" aria-label={title}>
      <div className="lc-modal">
        <h3>{title}</h3>
        <p>{description}</p>
        <div className="lc-btn-row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="lc-btn lc-btn-secondary" onClick={onCancel} disabled={busy}>
            {cancelLabel}
          </button>
          <button
            type="button"
            className={`lc-btn ${danger ? 'lc-btn-danger' : 'lc-btn-primary'}`}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy && <span className="lc-spinner" />}
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="lc-empty">
      <div className="lc-empty-title">{title}</div>
      <div style={{ fontSize: '0.86rem', maxWidth: 420, margin: '0 auto 14px' }}>{description}</div>
      {action}
    </div>
  );
}

export function LoadingBlock({ message = 'Loading data...' }: { message?: string }) {
  return (
    <div className="lc-card" style={{ display: 'flex', alignItems: 'center', gap: 12, padding: 28 }}>
      <span className="lc-spinner" style={{ color: 'var(--lc-blue-600)' }} />
      <span style={{ color: 'var(--lc-text-muted)', fontWeight: 500 }}>{message}</span>
    </div>
  );
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString();
}

export function formatPermissionSummary(mask: number): string {
  const labels = PERMISSION_FLAGS.filter(f => (mask & f.bit) !== 0).map(f => f.friendly);
  return labels.length > 0 ? labels.join(', ') : 'None';
}
