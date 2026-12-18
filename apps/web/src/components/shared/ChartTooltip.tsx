import React from 'react';
import { formatNumber } from '@/src/lib/utils';

interface TooltipPayloadEntry {
  name?: string;
  value?: number | string;
  color?: string;
}

interface ChartTooltipProps {
  active?: boolean;
  label?: string;
  payload?: TooltipPayloadEntry[];
  valueSuffix?: string;
}

export function ChartTooltip({ active, label, payload, valueSuffix = '' }: ChartTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;

  return (
    <div className="rounded-lg border border-border bg-popover px-3 py-2.5 text-xs text-popover-foreground shadow-[var(--shadow-popover)]">
      {label && <p className="mb-1.5 font-medium text-foreground">{label}</p>}
      <div className="space-y-1">
        {payload.map((entry, idx) => (
          <div key={`${entry.name ?? 'item'}-${idx}`} className="flex items-center justify-between gap-4">
            <span className="inline-flex items-center gap-1.5 text-muted-foreground">
              <span
                className="h-2 w-2 rounded-full shrink-0"
                style={{ backgroundColor: entry.color ?? 'var(--chart-1)' }}
                aria-hidden="true"
              />
              {entry.name}
            </span>
            <span className="font-mono font-medium text-foreground tabular-nums">
              {typeof entry.value === 'number' ? formatNumber(entry.value) : entry.value}
              {valueSuffix}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
