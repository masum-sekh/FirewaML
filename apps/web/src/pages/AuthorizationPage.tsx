import React, { useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { Controller, useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Ban, Info, KeyRound, Plus, RotateCcw, ShieldCheck } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/src/components/ui/button';
import { Input, Textarea } from '@/src/components/ui/input';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
} from '@/src/components/ui/primitives';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { MetricCard } from '@/src/components/shared/MetricCard';
import { DataTable, type DataTableColumn } from '@/src/components/shared/DataTable';
import { FilterBar, SearchInput } from '@/src/components/shared/FilterBar';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { DetailDrawer } from '@/src/components/shared/DetailDrawer';
import {
  EmptyState,
  ErrorState,
  LoadingSkeleton,
} from '@/src/components/shared/StateViews';
import {
  useAuthorizationGrants,
  useIssueMockGrantMutation,
  useResetMockGrantsMutation,
  useRevokeMockGrantMutation,
} from '@/src/hooks/useGatewayQueries';
import {
  EFFECT_LABELS,
  type AuthorizationGrant,
  type GrantVerificationStatus,
  type RequestedEffect,
} from '@/src/types/security';
import { formatRelativeTime, formatTimestamp } from '@/src/lib/utils';

const issueGrantSchema = z.object({
  subject: z.string().trim().min(3, 'Subject identifier must be at least 3 characters.'),
  scopeEffect: z.enum(['read_only', 'tool_call', 'file_write', 'external_http', 'privilege_escalation']),
  resourcePattern: z.string().trim().min(2, 'Specify a scoped resource path or endpoint pattern.'),
  ttlMinutes: z
    .number({ message: 'Enter a valid TTL in minutes.' })
    .int('TTL must be a whole number.')
    .min(1, 'TTL must be at least 1 minute.')
    .max(240, 'Max sandbox TTL is 240 minutes.'),
  oneTimeUse: z.boolean(),
  notes: z.string().max(240).optional(),
});

type IssueGrantFormValues = z.infer<typeof issueGrantSchema>;

export function AuthorizationPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const { data: grants = [], isLoading, error, refetch } = useAuthorizationGrants();
  const revokeMutation = useRevokeMockGrantMutation();
  const issueMutation = useIssueMockGrantMutation();
  const resetMutation = useResetMockGrantsMutation();

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | GrantVerificationStatus>('all');
  const [selectedGrant, setSelectedGrant] = useState<AuthorizationGrant | null>(null);
  const [issueDialogOpen, setIssueDialogOpen] = useState(false);

  const form = useForm<IssueGrantFormValues>({
    resolver: zodResolver(issueGrantSchema),
    defaultValues: {
      subject: 'ops.release-bot',
      scopeEffect: 'file_write',
      resourcePattern: '/var/reports/firewaml/*.json',
      ttlMinutes: 15,
      oneTimeUse: true,
      notes: '',
    },
  });

  useEffect(() => {
    const state = location.state as { focusId?: string } | null;
    if (state?.focusId && grants.length > 0) {
      const match = grants.find((g) => g.id === state.focusId);
      if (match) setSelectedGrant(match);
    }
  }, [location.state, grants]);

  useEffect(() => {
    if (selectedGrant) {
      const refreshed = grants.find((g) => g.id === selectedGrant.id) ?? null;
      setSelectedGrant(refreshed);
    }
  }, [grants, selectedGrant?.id]);

  const filteredGrants = useMemo(() => {
    const q = search.trim().toLowerCase();
    return grants.filter((grant) => {
      if (statusFilter !== 'all' && grant.verificationStatus !== statusFilter) return false;
      if (!q) return true;
      return `${grant.id} ${grant.subject} ${grant.resourcePattern} ${grant.issuer} ${grant.scopeEffect}`
        .toLowerCase()
        .includes(q);
    });
  }, [grants, search, statusFilter]);

  const counts = useMemo(() => {
    return {
      verified: grants.filter((g) => g.verificationStatus === 'verified').length,
      oneTime: grants.filter((g) => g.oneTimeUse).length,
      revoked: grants.filter((g) => g.verificationStatus === 'revoked').length,
      expiredOrConsumed: grants.filter(
        (g) => g.verificationStatus === 'expired' || g.verificationStatus === 'consumed'
      ).length,
    };
  }, [grants]);

  const handleRevoke = async (grant: AuthorizationGrant) => {
    try {
      await revokeMutation.mutateAsync({
        grantId: grant.id,
        reason: 'Operator initiated revocation in local Mock Sandbox.',
      });
      toast.success(`Grant ${grant.id} revoked in local mock sandbox`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to revoke grant.');
    }
  };

  const handleIssueSubmit = async (values: IssueGrantFormValues) => {
    try {
      await issueMutation.mutateAsync({
        subject: values.subject,
        scopeEffect: values.scopeEffect,
        resourcePattern: values.resourcePattern,
        ttlMinutes: values.ttlMinutes,
        oneTimeUse: values.oneTimeUse,
        notes: values.notes ?? '',
      });
      setIssueDialogOpen(false);
      form.reset();
      toast.success('Simulated preview grant created (no signing secret used in browser)');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to issue sandbox grant.');
    }
  };

  const handleReset = async () => {
    await resetMutation.mutateAsync();
    toast.info('Authorization sandbox grants restored to baseline');
  };

  const columns = useMemo<DataTableColumn<AuthorizationGrant>[]>(
    () => [
      {
        id: 'grant',
        header: 'Grant & Subject',
        sortable: true,
        sortValue: (row) => row.subject,
        cell: (row) => (
          <div className="min-w-[180px]">
            <p className="font-mono text-xs font-medium text-foreground">{row.subject}</p>
            <p className="font-mono text-[11px] text-muted-foreground">{row.id}</p>
          </div>
        ),
      },
      {
        id: 'scope',
        header: 'Effect & Scope',
        cell: (row) => (
          <div className="min-w-[200px] text-xs">
            <p className="font-medium text-foreground">{EFFECT_LABELS[row.scopeEffect]}</p>
            <p className="font-mono text-[11px] text-muted-foreground truncate max-w-[240px]">
              {row.resourcePattern}
            </p>
          </div>
        ),
      },
      {
        id: 'status',
        header: 'Verification',
        sortable: true,
        sortValue: (row) => row.verificationStatus,
        cell: (row) => <StatusBadge variant={row.verificationStatus} />,
      },
      {
        id: 'oneTime',
        header: 'Usage Mode',
        cell: (row) => (
          <div className="text-xs">
            <p className="text-foreground">{row.oneTimeUse ? 'One-Time Use' : 'Bounded Multi-Use'}</p>
            <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
              {row.usedCount} / {row.maxUses} consumed
            </p>
          </div>
        ),
      },
      {
        id: 'expires',
        header: 'Expiration',
        align: 'right',
        sortable: true,
        sortValue: (row) => new Date(row.expiresAt).getTime(),
        cell: (row) => (
          <span className="font-mono text-xs text-muted-foreground whitespace-nowrap">
            {formatRelativeTime(row.expiresAt)}
          </span>
        ),
      },
    ],
    []
  );

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Authorization"
          description="Cryptographic capability grants, verification status, expiration windows, and revocation audit."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Authorization"
          description="Cryptographic capability grants, verification status, expiration windows, and revocation audit."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to fetch capability grants.'}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        meta="Capability Grant Ledger · Mock Sandbox · Public Verification Fingerprints Only"
        title="Authorization"
        description="Inspect signed privileged-effect grants, verification status, one-time-use consumption, expiration windows, and revocations."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => navigate('/information')}>
              <Info className="h-3.5 w-3.5" />
              Security Posture
            </Button>
            <Button variant="outline" size="sm" onClick={handleReset} disabled={resetMutation.isPending}>
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Sandbox
            </Button>
            <Button size="sm" onClick={() => setIssueDialogOpen(true)}>
              <Plus className="h-3.5 w-3.5" />
              Simulate Grant
            </Button>
          </>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard label="Verified Active Grants" value={String(counts.verified)} caption="Eligible for scoped execution" />
        <MetricCard label="One-Time-Use Grants" value={String(counts.oneTime)} caption="Single consumption enforced" />
        <MetricCard label="Revoked Grants" value={String(counts.revoked)} caption="Invalidated prior to expiry" />
        <MetricCard
          label="Expired / Consumed"
          value={String(counts.expiredOrConsumed)}
          caption="Closed lifecycle grants"
        />
      </div>

      <FilterBar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search grant ID, subject, issuer, or resource pattern..."
        />
        <Select
          value={statusFilter}
          onValueChange={(v) => setStatusFilter(v as 'all' | GrantVerificationStatus)}
        >
          <SelectTrigger className="w-[175px]" aria-label="Filter grants by verification status">
            <SelectValue placeholder="All Statuses" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Statuses</SelectItem>
            <SelectItem value="verified">Verified</SelectItem>
            <SelectItem value="consumed">Consumed</SelectItem>
            <SelectItem value="revoked">Revoked</SelectItem>
            <SelectItem value="expired">Expired</SelectItem>
          </SelectContent>
        </Select>
      </FilterBar>

      <DataTable
        data={filteredGrants}
        columns={columns}
        getRowId={(row) => row.id}
        onRowClick={(row) => setSelectedGrant(row)}
        selectedRowId={selectedGrant?.id}
        initialSort={{ columnId: 'expires', direction: 'desc' }}
        emptyState={
          <EmptyState
            title="No capability grants match your filters"
            description="Adjust your search query or verification status filter to inspect authorization records."
            actionLabel="Clear filters"
            onAction={() => {
              setSearch('');
              setStatusFilter('all');
            }}
          />
        }
      />

      {/* Grant Detail Drawer */}
      <DetailDrawer
        open={Boolean(selectedGrant)}
        onOpenChange={(open) => {
          if (!open) setSelectedGrant(null);
        }}
        title={selectedGrant ? `${selectedGrant.subject} · ${EFFECT_LABELS[selectedGrant.scopeEffect]}` : ''}
        subtitle={selectedGrant ? `Grant ${selectedGrant.id} · Issued by ${selectedGrant.issuer}` : undefined}
        headerMeta={
          selectedGrant && (
            <>
              <StatusBadge variant={selectedGrant.verificationStatus} />
              <span aria-hidden="true">·</span>
              <span>{selectedGrant.oneTimeUse ? 'One-Time Use' : 'Bounded Multi-Use'}</span>
            </>
          )
        }
        footer={
          selectedGrant &&
          selectedGrant.verificationStatus === 'verified' && (
            <Button
              variant="destructive"
              size="sm"
              onClick={() => handleRevoke(selectedGrant)}
              disabled={revokeMutation.isPending}
            >
              <Ban className="h-3.5 w-3.5" />
              Revoke Grant (Mock)
            </Button>
          )
        }
      >
        {selectedGrant && (
          <div className="space-y-5 text-sm">
            <dl className="grid grid-cols-2 gap-4 rounded-lg border border-border bg-muted/35 p-4 text-xs">
              <div className="col-span-2">
                <dt className="text-muted-foreground">Scoped Resource Pattern</dt>
                <dd className="font-mono text-foreground mt-1 break-all">{selectedGrant.resourcePattern}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-muted-foreground">Public Verification Key Fingerprint</dt>
                <dd className="font-mono text-foreground mt-1">{selectedGrant.keyFingerprint}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Issued At</dt>
                <dd className="font-mono text-foreground tabular-nums mt-1">
                  {formatTimestamp(selectedGrant.issuedAt)}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Expires At</dt>
                <dd className="font-mono text-foreground tabular-nums mt-1">
                  {formatTimestamp(selectedGrant.expiresAt)}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Consumption Count</dt>
                <dd className="font-mono text-foreground tabular-nums mt-1">
                  {selectedGrant.usedCount} / {selectedGrant.maxUses}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">One-Time-Use Enforced</dt>
                <dd className="text-foreground font-medium mt-1">{selectedGrant.oneTimeUse ? 'Yes' : 'No'}</dd>
              </div>
            </dl>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">Audit Notes</h3>
              <p className="text-sm text-foreground leading-relaxed">{selectedGrant.notes}</p>
            </div>

            {selectedGrant.revokedAt && (
              <div className="rounded-lg border border-border bg-[var(--status-block-bg)] p-4 text-xs space-y-1">
                <p className="font-medium text-[var(--status-block)]">
                  Revoked at {formatTimestamp(selectedGrant.revokedAt)}
                </p>
                <p className="text-foreground">{selectedGrant.revocationReason}</p>
              </div>
            )}

            <div className="flex items-start gap-2.5 rounded-lg border border-border bg-muted/25 p-3.5 text-xs text-muted-foreground">
              <ShieldCheck className="h-4 w-4 text-primary shrink-0 mt-0.5" aria-hidden="true" />
              <p>
                Private signing material is never transmitted to or stored in the FirewaML frontend. Only
                public verification state and fingerprints are exposed for inspection.
              </p>
            </div>
          </div>
        )}
      </DetailDrawer>

      {/* Simulate Grant Modal */}
      <Dialog open={issueDialogOpen} onOpenChange={setIssueDialogOpen}>
        <DialogContent className="max-w-lg">
          <div className="space-y-1">
            <DialogTitle className="flex items-center gap-2 text-base font-semibold text-foreground">
              <KeyRound className="h-4 w-4 text-primary" />
              Simulate Capability Grant (Mock Sandbox)
            </DialogTitle>
            <DialogDescription className="text-xs text-muted-foreground">
              Preview a scoped short-lived capability grant locally. No cryptographic signing keys are used in the browser.
            </DialogDescription>
          </div>

          <form onSubmit={form.handleSubmit(handleIssueSubmit)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="grant-subject" className="text-xs font-medium text-foreground">
                Subject / Agent Identifier
              </label>
              <Input id="grant-subject" {...form.register('subject')} />
              {form.formState.errors.subject && (
                <p className="text-xs text-destructive">{form.formState.errors.subject.message}</p>
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label htmlFor="grant-effect" className="text-xs font-medium text-foreground">
                  Scoped Effect
                </label>
                <Controller
                  control={form.control}
                  name="scopeEffect"
                  render={({ field }) => (
                    <Select value={field.value} onValueChange={field.onChange}>
                      <SelectTrigger id="grant-effect">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {(Object.keys(EFFECT_LABELS) as RequestedEffect[]).map((effect) => (
                          <SelectItem key={effect} value={effect}>
                            {EFFECT_LABELS[effect]}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  )}
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="grant-ttl" className="text-xs font-medium text-foreground">
                  TTL (Minutes)
                </label>
                <Input
                  id="grant-ttl"
                  type="number"
                  min={1}
                  max={240}
                  {...form.register('ttlMinutes', { valueAsNumber: true })}
                />
                {form.formState.errors.ttlMinutes && (
                  <p className="text-xs text-destructive">{form.formState.errors.ttlMinutes.message}</p>
                )}
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="grant-resource" className="text-xs font-medium text-foreground">
                Resource Scope Pattern
              </label>
              <Input id="grant-resource" {...form.register('resourcePattern')} />
              {form.formState.errors.resourcePattern && (
                <p className="text-xs text-destructive">{form.formState.errors.resourcePattern.message}</p>
              )}
            </div>

            <div className="flex items-center justify-between rounded-lg border border-border bg-muted/35 px-3.5 py-3">
              <div>
                <p className="text-xs font-medium text-foreground">Enforce One-Time Use</p>
                <p className="text-[11px] text-muted-foreground">Invalidate automatically after first verified execution</p>
              </div>
              <Controller
                control={form.control}
                name="oneTimeUse"
                render={({ field }) => (
                  <Switch checked={field.value} onCheckedChange={field.onChange} aria-label="Enforce one-time use" />
                )}
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="grant-notes" className="text-xs font-medium text-foreground">
                Justification Notes (Optional)
              </label>
              <Textarea id="grant-notes" rows={2} placeholder="Reason for temporary privileged access..." {...form.register('notes')} />
            </div>

            <div className="flex items-center justify-end gap-2 pt-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setIssueDialogOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={issueMutation.isPending}>
                Create Sandbox Grant
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
