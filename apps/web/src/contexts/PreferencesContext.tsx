import React, { createContext, useContext, useMemo, useState } from 'react';
import type { NotificationItem, OperatorPreferences, TableDensity } from '@/src/types/security';

const PREFS_STORAGE_KEY = 'firewaml:preferences:v2';

const DEFAULT_PREFERENCES: Omit<OperatorPreferences, 'theme'> = {
  sidebarCollapsed: false,
  tableDensity: 'compact',
  defaultLandingRoute: '/inspector',
  notifications: {
    criticalThreats: true,
    policyBlocks: true,
    grantExpirations: true,
    providerHealth: false,
  },
};

type StoredPrefs = Omit<OperatorPreferences, 'theme'>;

interface PreferencesContextValue {
  preferences: StoredPrefs;
  setSidebarCollapsed: (collapsed: boolean) => void;
  toggleSidebar: () => void;
  setTableDensity: (density: TableDensity) => void;
  setDefaultLandingRoute: (route: string) => void;
  updateNotificationPref: (key: keyof StoredPrefs['notifications'], enabled: boolean) => void;
  resetPreferences: () => void;
  notifications: NotificationItem[];
  unreadCount: number;
  markNotificationRead: (id: string) => void;
  markAllNotificationsRead: () => void;
  clearNotification: (id: string) => void;
}

const PreferencesContext = createContext<PreferencesContextValue | null>(null);

function loadPreferences(): StoredPrefs {
  try {
    const raw = localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return DEFAULT_PREFERENCES;
    const parsed = JSON.parse(raw) as Partial<StoredPrefs>;
    return {
      sidebarCollapsed: typeof parsed.sidebarCollapsed === 'boolean' ? parsed.sidebarCollapsed : DEFAULT_PREFERENCES.sidebarCollapsed,
      tableDensity: parsed.tableDensity === 'comfortable' || parsed.tableDensity === 'compact' ? parsed.tableDensity : DEFAULT_PREFERENCES.tableDensity,
      defaultLandingRoute: typeof parsed.defaultLandingRoute === 'string' ? parsed.defaultLandingRoute : DEFAULT_PREFERENCES.defaultLandingRoute,
      notifications: {
        ...DEFAULT_PREFERENCES.notifications,
        ...(parsed.notifications ?? {}),
      },
    };
  } catch {
    return DEFAULT_PREFERENCES;
  }
}

export function PreferencesProvider({ children }: { children: React.ReactNode }) {
  const [preferences, setPreferences] = useState<StoredPrefs>(loadPreferences);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);

  const persist = (next: StoredPrefs) => {
    setPreferences(next);
    try {
      localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Ignore storage unavailability
    }
  };

  const setSidebarCollapsed = (collapsed: boolean) => {
    persist({ ...preferences, sidebarCollapsed: collapsed });
  };

  const toggleSidebar = () => {
    persist({ ...preferences, sidebarCollapsed: !preferences.sidebarCollapsed });
  };

  const setTableDensity = (density: TableDensity) => {
    persist({ ...preferences, tableDensity: density });
  };

  const setDefaultLandingRoute = (route: string) => {
    persist({ ...preferences, defaultLandingRoute: route });
  };

  const updateNotificationPref = (key: keyof StoredPrefs['notifications'], enabled: boolean) => {
    persist({
      ...preferences,
      notifications: {
        ...preferences.notifications,
        [key]: enabled,
      },
    });
  };

  const resetPreferences = () => {
    persist(DEFAULT_PREFERENCES);
  };

  const markNotificationRead = (id: string) => {
    setNotifications((prev) => prev.map((item) => (item.id === id ? { ...item, read: true } : item)));
  };

  const markAllNotificationsRead = () => {
    setNotifications((prev) => prev.map((item) => ({ ...item, read: true })));
  };

  const clearNotification = (id: string) => {
    setNotifications((prev) => prev.filter((item) => item.id !== id));
  };

  const unreadCount = useMemo(() => notifications.filter((item) => !item.read).length, [notifications]);

  const value = useMemo(
    () => ({
      preferences,
      setSidebarCollapsed,
      toggleSidebar,
      setTableDensity,
      setDefaultLandingRoute,
      updateNotificationPref,
      resetPreferences,
      notifications,
      unreadCount,
      markNotificationRead,
      markAllNotificationsRead,
      clearNotification,
    }),
    [preferences, notifications, unreadCount]
  );

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): PreferencesContextValue {
  const ctx = useContext(PreferencesContext);
  if (!ctx) {
    throw new Error('usePreferences must be used within a PreferencesProvider');
  }
  return ctx;
}
