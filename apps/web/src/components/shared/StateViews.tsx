import React from 'react';
import { AlertCircle, Inbox, Info, RefreshCw } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { cn } from '@/src/lib/utils';

interface EmptyStateProps {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  className?: string;
}

export function EmptyState({ title, description, actionLabel, onAction, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        'ethereal-surface rounded-xl flex flex-col items-center justify-center px-6 py-12 text-center',
        className
      )}
    >
      <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-muted text-muted-foreground">
        <Inbox className="h-5 w-5" aria-hidden="true" />
      </div>
      <h3 className="mt-4 text-sm font-semibold text-foreground">{title}</h3>
      <p className="mt-1.5 max-w-md text-xs text-muted-foreground leading-relaxed">{description}</p>
      {actionLabel && onAction && (
        <Button variant="outline" size="sm" onClick={onAction} className="mt-4">
          {actionLabel}
        </Button>
      )}
    </div>
  );
}

interface ErrorStateProps {
  title?: string;
  message: string;
  onRetry?: () => void;
  className?: string;
}

export function ErrorState({
  title = 'Unable to load gateway data',
  message,
  onRetry,
  className,
}: ErrorStateProps) {
  return (
    <div
      role="alert"
      className={cn(
        'ethereal-surface rounded-xl flex flex-col items-center justify-center px-6 py-10 text-center',
        className
      )}
    >
      <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-[var(--status-block-bg)] text-[var(--status-block)]">
        <AlertCircle className="h-5 w-5" aria-hidden="true" />
      </div>
      <h3 className="mt-4 text-sm font-semibold text-foreground">{title}</h3>
      <p className="mt-1.5 max-w-md text-xs text-muted-foreground leading-relaxed">{message}</p>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry} className="mt-4">
          <RefreshCw className="h-3.5 w-3.5" />
          Try again
        </Button>
      )}
    </div>
  );
}

interface LoadingSkeletonProps {
  variant?: 'cards' | 'table' | 'page';
  rows?: number;
  className?: string;
}

export function LoadingSkeleton({ variant = 'page', rows = 5, className }: LoadingSkeletonProps) {
  if (variant === 'cards') {
    return (
      <div className={cn('grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4', className)} aria-busy="true">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="ethereal-surface rounded-xl p-5 space-y-3 animate-pulse">
            <div className="h-3 w-24 rounded bg-muted" />
            <div className="h-7 w-28 rounded bg-muted" />
            <div className="h-3 w-36 rounded bg-muted/70" />
          </div>
        ))}
      </div>
    );
  }

  if (variant === 'table') {
    return (
      <div className={cn('ethereal-surface rounded-xl overflow-hidden', className)} aria-busy="true">
        <div className="border-b border-border bg-muted/40 px-4 py-3">
          <div className="h-3.5 w-48 rounded bg-muted animate-pulse" />
        </div>
        <div className="divide-y divide-border">
          {Array.from({ length: rows }).map((_, i) => (
            <div key={i} className="flex items-center justify-between gap-4 px-4 py-3.5 animate-pulse">
              <div className="h-3.5 w-32 rounded bg-muted" />
              <div className="h-3.5 w-48 rounded bg-muted/80" />
              <div className="h-3.5 w-20 rounded bg-muted/70" />
              <div className="h-3.5 w-16 rounded bg-muted/70" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className={cn('space-y-6', className)} aria-busy="true">
      <LoadingSkeleton variant="cards" />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="ethereal-surface rounded-xl p-5 lg:col-span-2 h-72 animate-pulse bg-muted/20" />
        <div className="ethereal-surface rounded-xl p-5 h-72 animate-pulse bg-muted/20" />
      </div>
    </div>
  );
}

interface MockNoticeProps {
  title: string;
  description: string;
  action?: React.ReactNode;
  className?: string;
}

export function MockNotice({ title, description, action, className }: MockNoticeProps) {
  return (
    <div
      className={cn(
        'flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between rounded-xl border border-border bg-muted/45 px-4 py-3 text-xs',
        className
      )}
    >
      <div className="flex items-start gap-2.5 min-w-0">
        <Info className="h-4 w-4 text-primary shrink-0 mt-0.5" aria-hidden="true" />
        <div className="space-y-0.5">
          <p className="font-medium text-foreground">{title}</p>
          <p className="text-muted-foreground leading-relaxed">{description}</p>
        </div>
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}
