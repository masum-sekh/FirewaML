import React from 'react';
import { cn } from '@/src/lib/utils';

interface ChartCardProps {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  footer?: React.ReactNode;
  className?: string;
}

export function ChartCard({ title, subtitle, action, children, footer, className }: ChartCardProps) {
  return (
    <section className={cn('neu-raised rounded-2xl p-5 flex flex-col', className)}>
      <div className="flex items-start justify-between gap-4 pb-4">
        <div className="min-w-0 space-y-0.5">
          <h2 className="text-sm font-semibold text-foreground">{title}</h2>
          {subtitle && <p className="text-xs text-muted-foreground">{subtitle}</p>}
        </div>
        {action && <div className="shrink-0">{action}</div>}
      </div>
      <div className="flex-1 min-h-0">{children}</div>
      {footer && (
        <div className="mt-4 pt-3 border-t border-border text-xs text-muted-foreground">
          {footer}
        </div>
      )}
    </section>
  );
}
