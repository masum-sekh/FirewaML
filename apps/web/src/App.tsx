import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Toaster } from 'sonner';
import { ThemeProvider, useTheme } from '@/src/contexts/ThemeContext';
import { PreferencesProvider, usePreferences } from '@/src/contexts/PreferencesContext';
import { DashboardLayout } from '@/src/components/layout/DashboardLayout';
import { OverviewPage } from '@/src/pages/OverviewPage';
import { InspectorPage } from '@/src/pages/InspectorPage';
import { ThreatIntelligencePage } from '@/src/pages/ThreatIntelligencePage';
import { AuditLogsPage } from '@/src/pages/AuditLogsPage';
import { PoliciesPage } from '@/src/pages/PoliciesPage';
import { AuthorizationPage } from '@/src/pages/AuthorizationPage';
import { ProvidersPage } from '@/src/pages/ProvidersPage';
import { AnalyticsPage } from '@/src/pages/AnalyticsPage';
import { SettingsPage } from '@/src/pages/SettingsPage';
import { InformationPage } from '@/src/pages/InformationPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function ThemedToaster() {
  const { resolvedTheme } = useTheme();
  return (
    <Toaster
      theme={resolvedTheme}
      position="bottom-right"
      richColors
      closeButton
      toastOptions={{
        className: 'font-sans text-xs',
      }}
    />
  );
}

function DefaultRedirect() {
  const { preferences } = usePreferences();
  const validRoutes = [
    '/inspector',
    '/overview',
    '/threats',
    '/audit-logs',
    '/policies',
    '/authorization',
    '/providers',
    '/analytics',
    '/information',
    '/settings',
  ];
  const target = validRoutes.includes(preferences.defaultLandingRoute)
    ? preferences.defaultLandingRoute
    : '/inspector';
  return <Navigate to={target} replace />;
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <PreferencesProvider>
          <BrowserRouter>
            <Routes>
              <Route element={<DashboardLayout />}>
                <Route index element={<DefaultRedirect />} />
                <Route path="/inspector" element={<InspectorPage />} />
                <Route path="/overview" element={<OverviewPage />} />
                <Route path="/threats" element={<ThreatIntelligencePage />} />
                <Route path="/audit-logs" element={<AuditLogsPage />} />
                <Route path="/policies" element={<PoliciesPage />} />
                <Route path="/authorization" element={<AuthorizationPage />} />
                <Route path="/providers" element={<ProvidersPage />} />
                <Route path="/analytics" element={<AnalyticsPage />} />
                <Route path="/information" element={<InformationPage />} />
                <Route path="/settings" element={<SettingsPage />} />
                <Route path="*" element={<Navigate to="/inspector" replace />} />
              </Route>
            </Routes>
          </BrowserRouter>
          <ThemedToaster />
        </PreferencesProvider>
      </ThemeProvider>
    </QueryClientProvider>
  );
}
