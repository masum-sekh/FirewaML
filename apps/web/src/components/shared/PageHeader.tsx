import React from 'react';
import { cn } from '@/src/lib/utils';

interface PageHeaderProps {
  title: string;
  description: string;
  meta?: string;
  actions?: React.ReactNode;
  className?: string;
}

export function PageHeader({ title, description, meta, actions, className }: PageHeaderProps) {
  return (
    <div className={cn('flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between pb-5 border-b border-border', className)}>
      <div className="min-w-0 space-y-1">
        {meta && (
          <p className="text-xs font-medium text-muted-foreground tracking-normal">
            {meta}
          </p>
        )}
        <h1 className="text-2xl font-semibold tracking-tight text-foreground sm:text-[1.65rem]">
          {title}
        </h1>
        <p className="text-sm text-muted-foreground max-w-2xl leading-relaxed">
          {description}
        </p>
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {actions}
        </div>
      )}
    </div>
  );
}
