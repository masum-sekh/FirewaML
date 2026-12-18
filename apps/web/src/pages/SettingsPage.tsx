import React from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowRight, Info, Monitor, Moon, RotateCcw, Sun } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/src/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
} from '@/src/components/ui/primitives';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { useTheme } from '@/src/contexts/ThemeContext';
import { usePreferences } from '@/src/contexts/PreferencesContext';
import type { TableDensity, ThemePreference } from '@/src/types/security';

export function SettingsPage() {
  const navigate = useNavigate();
  const { theme, resolvedTheme, setTheme } = useTheme();
  const {
    preferences,
    setSidebarCollapsed,
    setTableDensity,
    setDefaultLandingRoute,
    updateNotificationPref,
    resetPreferences,
  } = usePreferences();

  const themeCards: Array<{
    id: ThemePreference;
    title: string;
    description: string;
    Icon: React.ComponentType<{ className?: string }>;
  }> = [
    {
      id: 'light',
      title: 'Light Neumorphism',
      description: 'Soft cool-clay monochrome canvas, subtle extruded depth, and #18C971 emerald accents.',
      Icon: Sun,
    },
    {
      id: 'dark',
      title: 'Dark Neumorphism',
      description: 'Matte charcoal-slate surfaces, tactile soft shadows, and luminous #18C971 focus cues.',
      Icon: Moon,
    },
    {
      id: 'system',
      title: 'System Preference',
      description: `Default mode — tracks your OS appearance automatically (currently ${resolvedTheme}).`,
      Icon: Monitor,
    },
  ];

  const handleResetAll = () => {
    setTheme('system');
    resetPreferences();
    toast.success('Console appearance and preferences restored to defaults');
  };

  return (
    <div className="space-y-6">
      <PageHeader
        meta="Preferences Persisted Locally · Accent #18C971"
        title="Settings"
        description="Customize Soft Neumorphism appearance, workspace layout density, default landing view, and alert preferences."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => navigate('/information')}>
              <Info className="h-3.5 w-3.5" />
              System Information
            </Button>
            <Button variant="outline" size="sm" onClick={handleResetAll}>
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Preferences
            </Button>
          </>
        }
      />

      {/* Appearance */}
      <section className="neu-raised rounded-2xl p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-foreground">Appearance</h2>
          <p className="text-xs text-muted-foreground">
            Switch between Light Neumorphism, Dark Neumorphism, or follow system preference with zero flash.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          {themeCards.map(({ id, title, description, Icon }) => {
            const active = theme === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setTheme(id);
                  toast.success(`Theme switched to ${title}`);
                }}
                className={`rounded-2xl p-4 text-left transition-all cursor-pointer ${
                  active
                    ? 'neu-inset ring-1 ring-primary/70'
                    : 'neu-raised-sm hover:translate-y-[-1px]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Icon className="h-4 w-4 text-primary" aria-hidden="true" />
                    <span className="text-sm font-semibold text-foreground">{title}</span>
                  </div>
                  {active && <span className="text-xs font-medium text-[var(--accent-text)]">Active</span>}
                </div>
                <p className="mt-2 text-xs text-muted-foreground leading-relaxed">{description}</p>
              </button>
            );
          })}
        </div>
      </section>

      {/* Workspace Preferences & Notifications */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="neu-raised rounded-2xl p-6 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Workspace Preferences</h2>
            <p className="text-xs text-muted-foreground">
              Saved to local browser storage across sessions.
            </p>
          </div>

          <div className="space-y-4">
            <div className="flex items-center justify-between gap-4">
              <div>
                <p className="text-sm font-medium text-foreground">Data Table Density</p>
                <p className="text-xs text-muted-foreground">Controls row height in Audit Logs, Threats, and Policies</p>
              </div>
              <Select
                value={preferences.tableDensity}
                onValueChange={(v) => {
                  setTableDensity(v as TableDensity);
                  toast.success(`Table density set to ${v}`);
                }}
              >
                <SelectTrigger className="w-[150px]" aria-label="Table density">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="compact">Compact</SelectItem>
                  <SelectItem value="comfortable">Comfortable</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center justify-between gap-4 border-t border-border pt-4">
              <div>
                <p className="text-sm font-medium text-foreground">Default Landing Route</p>
                <p className="text-xs text-muted-foreground">Initial screen loaded when opening FirewaML</p>
              </div>
              <Select
                value={preferences.defaultLandingRoute}
                onValueChange={(v) => {
                  setDefaultLandingRoute(v);
                  toast.success(`Default landing route updated to ${v}`);
                }}
              >
                <SelectTrigger className="w-[175px]" aria-label="Default landing route">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="/inspector">Prompt Inspector (Main)</SelectItem>
                  <SelectItem value="/overview">Telemetry</SelectItem>
                  <SelectItem value="/threats">Threat Intelligence</SelectItem>
                  <SelectItem value="/audit-logs">Audit Logs</SelectItem>
                  <SelectItem value="/information">System Information</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center justify-between gap-4 border-t border-border pt-4">
              <div>
                <p className="text-sm font-medium text-foreground">Collapsed Navigation Rail</p>
                <p className="text-xs text-muted-foreground">Keep the left sidebar collapsed to icon tooltips</p>
              </div>
              <Switch
                checked={preferences.sidebarCollapsed}
                onCheckedChange={(checked) => setSidebarCollapsed(checked)}
                aria-label="Toggle collapsed sidebar"
              />
            </div>
          </div>
        </section>

        <section className="neu-raised rounded-2xl p-6 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Notification Preferences</h2>
            <p className="text-xs text-muted-foreground">
              Choose which security alert classes surface in your console feed.
            </p>
          </div>

          <div className="divide-y divide-border">
            {(
              [
                {
                  key: 'criticalThreats',
                  title: 'Critical Threat Detections',
                  desc: 'Prompt injection, privilege escalation, and covert egress blocks',
                },
                {
                  key: 'policyBlocks',
                  title: 'Policy Enforcement Blocks',
                  desc: 'Requests halted at ingress due to threshold or rule violations',
                },
                {
                  key: 'grantExpirations',
                  title: 'Capability Grant Lifecycle',
                  desc: 'Automated revocations and pending privileged-effect grants',
                },
                {
                  key: 'providerHealth',
                  title: 'Provider Runtime Health',
                  desc: 'Latency spikes or standby state changes on LM Studio and local nodes',
                },
              ] as const
            ).map((item) => (
              <div key={item.key} className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div>
                  <p className="text-sm font-medium text-foreground">{item.title}</p>
                  <p className="text-xs text-muted-foreground">{item.desc}</p>
                </div>
                <Switch
                  checked={preferences.notifications[item.key]}
                  onCheckedChange={(checked) => {
                    updateNotificationPref(item.key, checked);
                    toast.info(`${item.title} ${checked ? 'enabled' : 'muted'}`);
                  }}
                  aria-label={item.title}
                />
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Pointer to Relocated System Information Hub */}
      <section className="neu-raised rounded-2xl p-5 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl neu-inset-sm text-primary shrink-0">
            <Info className="h-4 w-4" aria-hidden="true" />
          </span>
          <div>
            <h2 className="text-sm font-semibold text-foreground">Gateway, Provider & Application Information</h2>
            <p className="text-xs text-muted-foreground">
              Environment bindings, mock sandbox disclosures, and build metadata now live in the dedicated Information section.
            </p>
          </div>
        </div>
        <Button variant="outline" size="sm" onClick={() => navigate('/information')}>
          Open Information
          <ArrowRight className="h-3.5 w-3.5" />
        </Button>
      </section>
    </div>
  );
}
