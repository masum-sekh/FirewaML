import type React from 'react';
import {
  Activity,
  BarChart3,
  Cpu,
  Info,
  KeyRound,
  LayoutDashboard,
  ScanSearch,
  ScrollText,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react';

export interface NavItem {
  path: string;
  label: string;
  group: 'Inspect' | 'Monitor' | 'Governance' | 'System';
  description: string;
  Icon: React.ComponentType<{ className?: string }>;
}

export const NAV_GROUPS: Array<NavItem['group']> = [
  'Inspect',
  'Monitor',
  'Governance',
  'System',
];

export const NAV_ITEMS: NavItem[] = [
  {
    path: '/inspector',
    label: 'Prompt Inspector',
    group: 'Inspect',
    description: 'Main interactive prompt inspection workspace with policy tracing',
    Icon: ScanSearch,
  },
  {
    path: '/threats',
    label: 'Threat Intelligence',
    group: 'Inspect',
    description: 'Threat taxonomy, severity breakdowns, and active detections',
    Icon: ShieldAlert,
  },
  {
    path: '/audit-logs',
    label: 'Audit Logs',
    group: 'Inspect',
    description: 'Searchable, sortable ledger of inspected gateway requests',
    Icon: ScrollText,
  },
  {
    path: '/overview',
    label: 'Telemetry',
    group: 'Monitor',
    description: 'Fleet security posture, request volume trends, and risk distribution',
    Icon: LayoutDashboard,
  },
  {
    path: '/analytics',
    label: 'Analytics',
    group: 'Monitor',
    description: 'Time-series risk trends, block ratios, and latency telemetry',
    Icon: BarChart3,
  },
  {
    path: '/policies',
    label: 'Policy Engine',
    group: 'Governance',
    description: 'Enforcement rules, risk thresholds, and privileged-effect gates',
    Icon: SlidersHorizontal,
  },
  {
    path: '/authorization',
    label: 'Authorization',
    group: 'Governance',
    description: 'Capability grants, verification state, TTLs, and revocation',
    Icon: KeyRound,
  },
  {
    path: '/providers',
    label: 'Providers',
    group: 'System',
    description: 'Model runtimes including LM Studio and local inference routing',
    Icon: Cpu,
  },
  {
    path: '/information',
    label: 'Information',
    group: 'System',
    description: 'Gateway status, environment readout, mock disclosures, and app details',
    Icon: Info,
  },
  {
    path: '/settings',
    label: 'Settings',
    group: 'System',
    description: 'Neumorphic theme, table density, and alert preferences',
    Icon: Settings,
  },
];

export function getNavItemByPath(pathname: string): NavItem {
  return NAV_ITEMS.find((item) => pathname.startsWith(item.path)) ?? NAV_ITEMS[0];
}

export { Activity };
