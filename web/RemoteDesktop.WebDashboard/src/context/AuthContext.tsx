import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import * as signalR from '@microsoft/signalr';
import { ApiClient, getApiBase } from '../api/client';
import {
  dismissToast as removeToastById,
  enqueueToast,
  type ToastItem,
  type ToastTone
} from '../utils/toastQueue';
import {
  evaluateLiveConnectionStatus,
  type LiveConnectionStatusSnapshot
} from '../utils/liveConnectionStatus';
import type {
  ActivationKeySummaryDto,
  AdminNetworkDeviceSummaryDto,
  AuthStatusDto,
  AuthenticationEventDto,
  ControllerDeviceDto,
  ControllerSelfNetworkDto,
  InvitationSummaryDto,
  LoginResponseDto,
  NetworkHistoryEntryDto,
  OverviewDto,
  UserDto
} from '../types/api';

const SESSION_STORAGE_KEY = 'leoconnect.tab.session.v1';

interface StoredSessionSnapshot {
  session: LoginResponseDto;
}

function readStoredSession(): LoginResponseDto | null {
  try {
    const raw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredSessionSnapshot;
    if (!parsed?.session?.accessToken || !parsed?.session?.role) return null;
    return parsed.session;
  } catch {
    return null;
  }
}

function writeStoredSession(session: LoginResponseDto | null) {
  try {
    if (!session || !session.accessToken) {
      window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
      return;
    }
    window.sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify({ session }));
  } catch {
    // Ignore storage quota or private-mode restrictions.
  }
}

export interface AuthContextValue {
  api: ApiClient;
  authStatus: AuthStatusDto | null;
  authReady: boolean;
  session: LoginResponseDto | null;
  currentUser: UserDto | null;
  isAdmin: boolean;
  isController: boolean;
  overview: OverviewDto | null;
  invitations: InvitationSummaryDto[];
  controllerDevices: ControllerDeviceDto[];
  controllerSelfNetwork: ControllerSelfNetworkDto[];
  authEvents: AuthenticationEventDto[];
  activationKeys: ActivationKeySummaryDto[];
  networkDevices: AdminNetworkDeviceSummaryDto[];
  networkHistory: NetworkHistoryEntryDto[];
  signalRState: 'Connected' | 'Connecting' | 'Reconnecting' | 'Disconnected' | 'Error';
  liveStatus: LiveConnectionStatusSnapshot;
  refreshLiveStatus: () => Promise<void>;
  dataLoading: boolean;
  toasts: ToastItem[];
  pushToast: (message: string, tone?: ToastTone, options?: { persistent?: boolean }) => void;
  dismissToast: (id: string) => void;
  globalError: string | null;
  globalNotice: string | null;
  setGlobalError: (msg: string | null, options?: { persistent?: boolean }) => void;
  setGlobalNotice: (msg: string | null) => void;
  applySession: (next: LoginResponseDto | null) => void;
  refreshAuthStatus: () => Promise<AuthStatusDto | null>;
  refreshData: () => Promise<void>;
  refreshCurrentUser: () => Promise<UserDto | null>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const apiRef = useRef(new ApiClient());
  const api = apiRef.current;

  const [authStatus, setAuthStatus] = useState<AuthStatusDto | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [session, setSession] = useState<LoginResponseDto | null>(null);
  const [currentUser, setCurrentUser] = useState<UserDto | null>(null);
  const [overview, setOverview] = useState<OverviewDto | null>(null);
  const [invitations, setInvitations] = useState<InvitationSummaryDto[]>([]);
  const [controllerDevices, setControllerDevices] = useState<ControllerDeviceDto[]>([]);
  const [controllerSelfNetwork, setControllerSelfNetwork] = useState<ControllerSelfNetworkDto[]>([]);
  const [authEvents, setAuthEvents] = useState<AuthenticationEventDto[]>([]);
  const [activationKeys, setActivationKeys] = useState<ActivationKeySummaryDto[]>([]);
  const [networkDevices, setNetworkDevices] = useState<AdminNetworkDeviceSummaryDto[]>([]);
  const [networkHistory, setNetworkHistory] = useState<NetworkHistoryEntryDto[]>([]);
  const [signalRState, setSignalRState] = useState<'Connected' | 'Connecting' | 'Reconnecting' | 'Disconnected' | 'Error'>('Disconnected');
  const [browserOnline, setBrowserOnline] = useState<boolean>(() =>
    typeof navigator === 'undefined' ? true : navigator.onLine
  );
  const [liveProbeState, setLiveProbeState] = useState<{
    hasCompletedInitialProbe: boolean;
    lastProbeSucceeded: boolean;
    lastProbeWasNetworkError: boolean;
    lastProbeDatabaseConnected: boolean;
    lastProbeError: string | null;
    lastVerifiedHeartbeatMs: number | null;
    controllerTrustStatus: string | null;
    userDisabled: boolean;
    revocationReason: string | null;
  }>({
    hasCompletedInitialProbe: false,
    lastProbeSucceeded: false,
    lastProbeWasNetworkError: false,
    lastProbeDatabaseConnected: false,
    lastProbeError: null,
    lastVerifiedHeartbeatMs: null,
    controllerTrustStatus: null,
    userDisabled: false,
    revocationReason: null
  });
  const [liveClockTick, setLiveClockTick] = useState<number>(() => Date.now());
  const [dataLoading, setDataLoading] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastTimersRef = useRef<Map<string, number>>(new Map());

  const dismissToast = useCallback((id: string) => {
    const existingTimer = toastTimersRef.current.get(id);
    if (existingTimer !== undefined) {
      window.clearTimeout(existingTimer);
      toastTimersRef.current.delete(id);
    }
    setToasts((prev) => removeToastById(prev, id));
  }, []);

  const pushToast = useCallback(
    (message: string, tone: ToastTone = 'info', options?: { persistent?: boolean }) => {
      let created: ToastItem | null = null;
      setToasts((prev) => {
        const res = enqueueToast(prev, message, tone, options);
        created = res.added;
        return res.list;
      });
      if (created) {
        const item = created as ToastItem;
        if (item.durationMs !== null) {
          const timer = window.setTimeout(() => {
            toastTimersRef.current.delete(item.id);
            setToasts((prev) => removeToastById(prev, item.id));
          }, item.durationMs);
          toastTimersRef.current.set(item.id, timer);
        }
      }
    },
    []
  );

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      timers.forEach((t) => window.clearTimeout(t));
      timers.clear();
    };
  }, []);

  const setGlobalError = useCallback(
    (msg: string | null, options?: { persistent?: boolean }) => {
      if (!msg) {
        setToasts((prev) => prev.filter((t) => t.tone !== 'error'));
        return;
      }
      pushToast(msg, 'error', options);
    },
    [pushToast]
  );

  const setGlobalNotice = useCallback(
    (msg: string | null) => {
      if (!msg) {
        setToasts((prev) => prev.filter((t) => t.tone !== 'success'));
        return;
      }
      pushToast(msg, 'success');
    },
    [pushToast]
  );

  const globalError = toasts.find((t) => t.tone === 'error')?.message ?? null;
  const globalNotice = toasts.find((t) => t.tone === 'success')?.message ?? null;

  const clearSignedOutState = useCallback(() => {
    api.setSession(null);
    writeStoredSession(null);
    setSession(null);
    setCurrentUser(null);
    setOverview(null);
    setInvitations([]);
    setControllerDevices([]);
    setControllerSelfNetwork([]);
    setAuthEvents([]);
    setActivationKeys([]);
    setNetworkDevices([]);
    setNetworkHistory([]);
    setSignalRState('Disconnected');
    setLiveProbeState({
      hasCompletedInitialProbe: false,
      lastProbeSucceeded: false,
      lastProbeWasNetworkError: false,
      lastProbeDatabaseConnected: false,
      lastProbeError: null,
      lastVerifiedHeartbeatMs: null,
      controllerTrustStatus: null,
      userDisabled: false,
      revocationReason: null
    });
  }, [api]);

  const applySession = useCallback(
    (next: LoginResponseDto | null) => {
      if (!next || !next.accessToken) {
        clearSignedOutState();
        return;
      }
      api.setSession(next, updated => {
        if (!updated) {
          clearSignedOutState();
        } else {
          writeStoredSession(updated);
          setSession(updated);
        }
      });
      writeStoredSession(next);
      setSession(next);
    },
    [api, clearSignedOutState]
  );

  const refreshAuthStatus = useCallback(async (): Promise<AuthStatusDto | null> => {
    try {
      const status = await api.getAuthStatus();
      setAuthStatus(status);
      return status;
    } catch (err) {
      setGlobalError((err as Error).message);
      return null;
    }
  }, [api]);

  const refreshCurrentUser = useCallback(async (): Promise<UserDto | null> => {
    if (!api.getAccessToken()) return null;
    try {
      const me = await api.getMe();
      setCurrentUser(me);
      setSession(prev => {
        if (!prev) return prev;
        const synced: LoginResponseDto = {
          ...prev,
          email: me.email,
          displayName: me.displayName,
          role: me.role,
          mfaEnabled: me.mfaEnabled,
          emailVerified: me.emailVerified
        };
        writeStoredSession(synced);
        return synced;
      });
      return me;
    } catch {
      return null;
    }
  }, [api]);

  const refreshData = useCallback(async () => {
    if (!api.getAccessToken()) return;
    setDataLoading(true);
    try {
      const [overviewRes, meRes, invitesRes, ctrlDevicesRes] = await Promise.all([
        api.getOverview(),
        api.getMe().catch(() => null),
        api.listInvitations().catch(() => []),
        api.listControllerDevices().catch(() => [])
      ]);

      setOverview(overviewRes);
      if (meRes) {
        setCurrentUser(meRes);
      }
      setInvitations(invitesRes);
      setControllerDevices(ctrlDevicesRes);

      const authoritativeRole = meRes?.role ?? session?.role;
      if (authoritativeRole === 'Administrator') {
        const [events, keys, netDevices, netHist] = await Promise.all([
          api.getAuthEvents().catch(() => []),
          api.listActivationKeys().catch(() => []),
          api.getAdminNetworkDevices().catch(() => []),
          api.getAdminNetworkHistory(150).catch(() => [])
        ]);
        setAuthEvents(events);
        setActivationKeys(keys);
        setNetworkDevices(netDevices);
        setNetworkHistory(netHist);
      } else {
        const selfNet = await api.getControllerSelfNetwork().catch(() => []);
        setControllerSelfNetwork(selfNet);
        setAuthEvents([]);
        setActivationKeys([]);
        setNetworkDevices([]);
        setNetworkHistory([]);
      }
    } catch (err) {
      setGlobalError((err as Error).message);
    } finally {
      setDataLoading(false);
    }
  }, [api, session?.role]);

  const signOut = useCallback(async () => {
    await api.logout();
    clearSignedOutState();
    setGlobalError(null);
    setGlobalNotice(null);
  }, [api, clearSignedOutState]);

  // Bootstrap auth status and validate any existing tab session against the backend.
  useEffect(() => {
    let active = true;
    async function bootstrap() {
      await refreshAuthStatus();
      const cached = readStoredSession();
      if (cached && active) {
        api.setSession(cached, updated => {
          if (!active) return;
          if (!updated) clearSignedOutState();
          else {
            writeStoredSession(updated);
            setSession(updated);
          }
        });
        try {
          const me = await api.getMe();
          if (!active) return;
          const verified: LoginResponseDto = {
            ...cached,
            email: me.email,
            displayName: me.displayName,
            role: me.role,
            mfaEnabled: me.mfaEnabled,
            emailVerified: me.emailVerified
          };
          setCurrentUser(me);
          writeStoredSession(verified);
          setSession(verified);
        } catch {
          if (active) clearSignedOutState();
        }
      }
      if (active) setAuthReady(true);
    }
    bootstrap();
    return () => {
      active = false;
    };
  }, [api, clearSignedOutState, refreshAuthStatus]);

  const refreshLiveStatus = useCallback(async () => {
    if (!api.getAccessToken()) {
      setLiveClockTick(Date.now());
      return;
    }

    if (typeof navigator !== 'undefined' && !navigator.onLine) {
      setBrowserOnline(false);
      setLiveProbeState(prev => ({
        ...prev,
        hasCompletedInitialProbe: true,
        lastProbeSucceeded: false,
        lastProbeWasNetworkError: true,
        lastProbeError: 'Network connectivity appears unavailable.'
      }));
      setLiveClockTick(Date.now());
      return;
    }

    try {
      const live = await api.getLiveStatus(8000);
      setBrowserOnline(true);
      setLiveProbeState({
        hasCompletedInitialProbe: true,
        lastProbeSucceeded: true,
        lastProbeWasNetworkError: false,
        lastProbeDatabaseConnected: live.databaseConnected,
        lastProbeError: live.databaseConnected ? null : 'Server database is unavailable.',
        lastVerifiedHeartbeatMs: Date.now(),
        controllerTrustStatus: live.controllerTrustStatus,
        userDisabled: live.userDisabled,
        revocationReason: live.revocationReason ?? null
      });
    } catch (err) {
      const isAbortOrNetwork =
        err instanceof TypeError ||
        (err instanceof DOMException && err.name === 'AbortError') ||
        (typeof navigator !== 'undefined' && !navigator.onLine);
      const isOffline = typeof navigator !== 'undefined' && !navigator.onLine;
      setLiveProbeState(prev => ({
        ...prev,
        hasCompletedInitialProbe: true,
        lastProbeSucceeded: false,
        lastProbeWasNetworkError: isOffline,
        lastProbeDatabaseConnected: false,
        lastProbeError: isOffline
          ? 'Network connectivity appears unavailable.'
          : isAbortOrNetwork
            ? 'Could not reach the Leo Connect server.'
            : (err as Error).message || 'Server health check failed.'
      }));
    } finally {
      setLiveClockTick(Date.now());
    }
  }, [api]);

  // Listen to browser online/offline transitions and periodically verify authenticated live status.
  useEffect(() => {
    const handleOnline = () => {
      setBrowserOnline(true);
      void refreshLiveStatus();
    };
    const handleOffline = () => {
      setBrowserOnline(false);
      setLiveClockTick(Date.now());
    };
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, [refreshLiveStatus]);

  useEffect(() => {
    if (!session || !session.accessToken) return;
    void refreshLiveStatus();
    const pollTimer = window.setInterval(() => {
      void refreshLiveStatus();
    }, 15_000);
    const staleTimer = window.setInterval(() => {
      setLiveClockTick(Date.now());
    }, 10_000);
    return () => {
      window.clearInterval(pollTimer);
      window.clearInterval(staleTimer);
    };
  }, [session?.userId, session?.accessToken, refreshLiveStatus]);

  // Connect SignalR live updates whenever authenticated.
  useEffect(() => {
    if (!session || !session.accessToken) return;
    setSignalRState('Connecting');
    refreshData();

    const hubUrl = `${getApiBase()}/hubs/signalling`;
    const hub = new signalR.HubConnectionBuilder()
      .withUrl(hubUrl, {
        accessTokenFactory: () => api.getAccessToken() ?? ''
      })
      .withAutomaticReconnect()
      .build();

    hub.on('DeviceUpdated', () => {
      void refreshData();
    });
    hub.on('SessionUpdated', () => {
      void refreshData();
    });
    hub.on('PermissionUpdated', () => {
      void refreshData();
    });
    hub.on('AuditCreated', () => {
      void refreshData();
    });
    hub.on('InvitationUpdated', () => {
      void refreshData();
    });
    hub.on('ControllerDeviceUpdated', () => {
      void refreshData();
    });

    hub.onreconnecting(() => setSignalRState('Reconnecting'));
    hub.onreconnected(() => {
      setSignalRState('Connected');
      void hub.invoke('SubscribeControlEvents').catch(() => undefined);
      void refreshData();
    });
    hub.onclose(() => setSignalRState('Disconnected'));

    hub
      .start()
      .then(() => {
        setSignalRState('Connected');
        return hub.invoke('SubscribeControlEvents');
      })
      .catch(() => setSignalRState('Error'));

    return () => {
      void hub.stop().catch(() => undefined);
    };
  }, [session?.userId, session?.role, api, refreshData]);

  const effectiveRole = currentUser?.role ?? session?.role ?? '';
  const isAdmin = effectiveRole === 'Administrator';
  const isController = effectiveRole === 'Controller';

  const liveStatus = useMemo(
    () =>
      evaluateLiveConnectionStatus({
        isSignedIn: Boolean(session?.accessToken),
        isBrowserOnline: browserOnline,
        signalRState,
        hasCompletedInitialProbe: liveProbeState.hasCompletedInitialProbe,
        lastProbeSucceeded: liveProbeState.lastProbeSucceeded,
        lastProbeWasNetworkError: liveProbeState.lastProbeWasNetworkError,
        lastProbeDatabaseConnected: liveProbeState.lastProbeDatabaseConnected,
        lastProbeError: liveProbeState.lastProbeError,
        lastVerifiedHeartbeatMs: liveProbeState.lastVerifiedHeartbeatMs,
        nowMs: liveClockTick,
        controllerTrustStatus: liveProbeState.controllerTrustStatus,
        userDisabled: liveProbeState.userDisabled || currentUser?.isDisabled === true,
        revocationReason: liveProbeState.revocationReason
      }),
    [session?.accessToken, browserOnline, signalRState, liveProbeState, liveClockTick, currentUser?.isDisabled]
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      api,
      authStatus,
      authReady,
      session,
      currentUser,
      isAdmin,
      isController,
      overview,
      invitations,
      controllerDevices,
      controllerSelfNetwork,
      authEvents,
      activationKeys,
      networkDevices,
      networkHistory,
      signalRState,
      liveStatus,
      refreshLiveStatus,
      dataLoading,
      toasts,
      pushToast,
      dismissToast,
      globalError,
      globalNotice,
      setGlobalError,
      setGlobalNotice,
      applySession,
      refreshAuthStatus,
      refreshData,
      refreshCurrentUser,
      signOut
    }),
    [
      api,
      authStatus,
      authReady,
      session,
      currentUser,
      isAdmin,
      isController,
      overview,
      invitations,
      controllerDevices,
      controllerSelfNetwork,
      authEvents,
      activationKeys,
      networkDevices,
      networkHistory,
      signalRState,
      liveStatus,
      refreshLiveStatus,
      dataLoading,
      toasts,
      pushToast,
      dismissToast,
      globalError,
      globalNotice,
      setGlobalError,
      setGlobalNotice,
      applySession,
      refreshAuthStatus,
      refreshData,
      refreshCurrentUser,
      signOut
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
