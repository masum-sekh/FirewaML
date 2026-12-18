import React from 'react';
import { ArrowDownRight, ArrowUpRight, Minus } from 'lucide-react';
import { cn } from '@/src/lib/utils';

interface MetricCardProps {
  label: string;
  value: string;
  delta?: string;
  deltaTrend?: 'up' | 'down' | 'neutral';
  deltaPositive?: boolean;
  caption?: string;
  className?: string;
}

export function MetricCard({
  label,
  value,
  delta,
  deltaTrend = 'neutral',
  deltaPositive = true,
  caption,
  className,
}: MetricCardProps) {
  const TrendIcon = deltaTrend === 'up' ? ArrowUpRight : deltaTrend === 'down' ? ArrowDownRight : Minus;
  const deltaColor =
    deltaTrend === 'neutral'
      ? 'text-muted-foreground'
      : deltaPositive
        ? 'text-[var(--status-allow)]'
        : 'text-[var(--status-block)]';

  return (
    <div className={cn('neu-raised rounded-2xl p-5 transition-colors', className)}>
      <p className="text-xs font-medium text-muted-foreground">{label}</p>
      <div className="mt-2.5 flex items-baseline justify-between gap-3">
        <span className="font-mono text-2xl font-semibold tracking-tight text-foreground tabular-nums">
          {value}
        </span>
        {delta && (
          <span className={cn('inline-flex items-center gap-0.5 text-xs font-medium tabular-nums shrink-0', deltaColor)}>
            <TrendIcon className="h-3.5 w-3.5" aria-hidden="true" />
            {delta}
          </span>
        )}
      </div>
      {caption && (
        <p className="mt-2 text-xs text-muted-foreground truncate">
          {caption}
        </p>
      )}
    </div>
  );
}
