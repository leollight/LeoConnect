export type ToastTone = 'success' | 'info' | 'warning' | 'error';

export interface ToastItem {
  id: string;
  tone: ToastTone;
  message: string;
  durationMs: number | null; // null = persistent until user dismisses
  createdAt: number;
}

export const TOAST_SUCCESS_MS = 4000; // 3–5 seconds
export const TOAST_INFO_MS = 4500;
export const TOAST_WARNING_MS = 6000;
export const TOAST_RECOVERABLE_ERROR_MS = 6500; // 5–8 seconds

export function resolveToastDuration(tone: ToastTone, persistent = false): number | null {
  if (persistent) return null;
  switch (tone) {
    case 'success':
      return TOAST_SUCCESS_MS;
    case 'info':
      return TOAST_INFO_MS;
    case 'warning':
      return TOAST_WARNING_MS;
    case 'error':
      return TOAST_RECOVERABLE_ERROR_MS;
  }
}

/**
 * Adds a toast to the queue, deduplicating identical active messages and capping visible toasts.
 */
export function enqueueToast(
  current: ToastItem[],
  message: string,
  tone: ToastTone,
  options?: { persistent?: boolean; now?: number }
): { list: ToastItem[]; added: ToastItem | null } {
  const clean = message.trim();
  if (!clean) return { list: current, added: null };

  const duplicate = current.find((t) => t.tone === tone && t.message === clean);
  if (duplicate) {
    return { list: current, added: null };
  }

  const now = options?.now ?? Date.now();
  const item: ToastItem = {
    id: `toast-${now.toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
    tone,
    message: clean,
    durationMs: resolveToastDuration(tone, options?.persistent ?? false),
    createdAt: now
  };

  const next = [...current, item].slice(-5);
  return { list: next, added: item };
}

export function dismissToast(current: ToastItem[], id: string): ToastItem[] {
  return current.filter((t) => t.id !== id);
}

export function pruneExpiredToasts(current: ToastItem[], now: number): ToastItem[] {
  return current.filter((t) => t.durationMs === null || now - t.createdAt < t.durationMs);
}
