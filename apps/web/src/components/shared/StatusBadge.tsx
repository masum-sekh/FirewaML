import React from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { cn } from '@/src/lib/utils';
import type {
  GrantVerificationStatus,
  PolicyDecision,
  SeverityLevel,
} from '@/src/types/security';

export type StatusVariant =
  | PolicyDecision
  | SeverityLevel
  | GrantVerificationStatus
  | 'connected'
  | 'standby'
  | 'degraded'
  | 'enforced'
  | 'monitoring'
  | 'requires_review';

interface StatusBadgeProps {
  variant: StatusVariant;
  label?: string;
  className?: string;
}

const VARIANT_CONFIG: Record<
  StatusVariant,
  { label: string; colorClass: string; Icon: React.ComponentType<{ className?: string }> }
> = {
  allow: {
    label: 'Allow',
    colorClass: 'text-[var(--status-allow)]',
    Icon: CheckCircle2,
  },
  flag: {
    label: 'Flag',
    colorClass: 'text-[var(--status-warn)]',
    Icon: AlertTriangle,
  },
  block: {
    label: 'Block',
    colorClass: 'text-[var(--status-block)]',
    Icon: Ban,
  },
  require_grant: {
    label: 'Require Grant',
    colorClass: 'text-[var(--status-grant)]',
    Icon: KeyRound,
  },
  low: {
    label: 'Low',
    colorClass: 'text-[var(--status-allow)]',
    Icon: ShieldCheck,
  },
  medium: {
    label: 'Medium',
    colorClass: 'text-[var(--status-warn)]',
    Icon: AlertTriangle,
  },
  high: {
    label: 'High',
    colorClass: 'text-[var(--status-warn)]',
    Icon: ShieldAlert,
  },
  critical: {
    label: 'Critical',
    colorClass: 'text-[var(--status-block)]',
    Icon: XCircle,
  },
  verified: {
    label: 'Verified',
    colorClass: 'text-[var(--status-allow)]',
    Icon: ShieldCheck,
  },
  consumed: {
    label: 'Consumed',
    colorClass: 'text-muted-foreground',
    Icon: CheckCircle2,
  },
  expired: {
    label: 'Expired',
    colorClass: 'text-[var(--status-warn)]',
    Icon: Clock,
  },
  revoked: {
    label: 'Revoked',
    colorClass: 'text-[var(--status-block)]',
    Icon: Ban,
  },
  connected: {
    label: 'Connected',
    colorClass: 'text-[var(--status-allow)]',
    Icon: CheckCircle2,
  },
  standby: {
    label: 'Standby',
    colorClass: 'text-muted-foreground',
    Icon: Clock,
  },
  degraded: {
    label: 'Degraded',
    colorClass: 'text-[var(--status-warn)]',
    Icon: AlertTriangle,
  },
  enforced: {
    label: 'Enforced',
    colorClass: 'text-[var(--status-allow)]',
    Icon: ShieldCheck,
  },
  monitoring: {
    label: 'Monitoring',
    colorClass: 'text-[var(--status-warn)]',
    Icon: AlertTriangle,
  },
  requires_review: {
    label: 'Needs Review',
    colorClass: 'text-[var(--status-grant)]',
    Icon: ShieldAlert,
  },
};

export function StatusBadge({ variant, label, className }: StatusBadgeProps) {
  const cfg = VARIANT_CONFIG[variant];
  const Icon = cfg.Icon;

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap shrink-0',
        cfg.colorClass,
        className
      )}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{label ?? cfg.label}</span>
    </span>
  );
}
