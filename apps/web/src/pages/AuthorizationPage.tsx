import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Ban, Info, KeyRound, ShieldCheck } from 'lucide-react';
import { toast } from 'sonner';
import { z } from 'zod';
import { Button } from '@/src/components/ui/button';
import { Input, Textarea } from '@/src/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/primitives';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { EmptyState, ErrorState } from '@/src/components/shared/StateViews';
import {
  useIssueAuthorizationGrantMutation,
  useRevokeAuthorizationGrantMutation,
  useVerifyAuthorizationGrantMutation,
} from '@/src/hooks/useGatewayQueries';
import type {
  AuthorizationEffect,
  AuthorizationVerifyRequest,
  IssuedAuthorizationGrant,
} from '@/src/types/security';
import { formatTimestamp } from '@/src/lib/utils';

const EFFECTS: Array<{ value: AuthorizationEffect; label: string }> = [
  { value: 'ordinary_response', label: 'Ordinary response' },
  { value: 'execute_tool', label: 'Execute tool' },
  { value: 'modify_files', label: 'Modify files' },
  { value: 'send_message', label: 'Send message' },
  { value: 'access_private_data', label: 'Access private data' },
  { value: 'execute_code', label: 'Execute code' },
  { value: 'change_permissions', label: 'Change permissions' },
];

const signedGrantSchema = z.object({
  grant_id: z.string().min(1),
  content_id: z.string().min(1),
  requested_effect: z.string().min(1),
  issued_by: z.string().min(1),
  issued_at: z.string().min(1),
  expires_at: z.string().min(1),
  signature: z.string().min(1),
});

interface SessionGrant {
  grant: IssuedAuthorizationGrant;
  verification?: { valid: boolean; reason: string };
  revoked: boolean;
}

export function AuthorizationPage() {
  const navigate = useNavigate();
  const issueMutation = useIssueAuthorizationGrantMutation();
  const verifyMutation = useVerifyAuthorizationGrantMutation();
  const revokeMutation = useRevokeAuthorizationGrantMutation();

  const [contentId, setContentId] = useState('');
  const [effect, setEffect] = useState<AuthorizationEffect>('execute_tool');
  const [ttlSeconds, setTtlSeconds] = useState('60');
  const [sessionGrants, setSessionGrants] = useState<SessionGrant[]>([]);
  const [grantJson, setGrantJson] = useState('');
  const [verification, setVerification] = useState<{
    valid: boolean;
    reason: string;
  } | null>(null);

  const handleIssue = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const ttl = Number(ttlSeconds);
    if (!contentId.trim()) {
      toast.error('Content ID is required.');
      return;
    }
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 3600) {
      toast.error('TTL must be a whole number between 1 and 3600 seconds.');
      return;
    }

    try {
      const grant = await issueMutation.mutateAsync({
        content_id: contentId.trim(),
        requested_effect: effect,
        ttl_seconds: ttl,
      });
      setSessionGrants((current) => [{ grant, revoked: false }, ...current]);
      setContentId('');
      toast.success(`Grant issued by the gateway: ${grant.grant_id}`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Grant issuance failed.');
    }
  };

  const handleVerify = async (grant: AuthorizationVerifyRequest) => {
    try {
      const result = await verifyMutation.mutateAsync(grant);
      setVerification(result);
      setSessionGrants((current) =>
        current.map((entry) =>
          entry.grant.grant_id === grant.grant_id
            ? { ...entry, verification: result }
            : entry
        )
      );
      toast[result.valid ? 'success' : 'error'](result.reason);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Grant verification failed.');
    }
  };

  const handleVerifyJson = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    let decoded: unknown;
    try {
      decoded = JSON.parse(grantJson);
    } catch {
      toast.error('Grant data must be valid JSON.');
      return;
    }

    const parsed = signedGrantSchema.safeParse(decoded);
    if (!parsed.success) {
      toast.error('Grant JSON must include all signed grant fields.');
      return;
    }
    await handleVerify(parsed.data);
  };

  const handleRevoke = async (grantId: string) => {
    try {
      const result = await revokeMutation.mutateAsync(grantId);
      if (!result.revoked) {
        toast.error('The gateway did not revoke the grant.');
        return;
      }
      setSessionGrants((current) =>
        current.map((entry) =>
          entry.grant.grant_id === grantId ? { ...entry, revoked: true } : entry
        )
      );
      toast.success('Grant revoked by the gateway.');
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Grant revocation failed.');
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        meta="Authenticated backend operations · No grant-list endpoint"
        title="Authorization"
        description="Issue, verify, and revoke signed grants using the gateway authorization authority."
        actions={
          <Button variant="outline" size="sm" onClick={() => navigate('/information')}>
            <Info className="h-3.5 w-3.5" />
            Capability Info
          </Button>
        }
      />

      <section className="neu-raised rounded-2xl p-6 space-y-4">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <KeyRound className="h-4 w-4 text-primary" />
            Issue a signed grant
          </h2>
          <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
            The configured backend authority signs the grant. Issuing it does not execute the requested action.
            The signature is a capability credential; handle it securely.
          </p>
        </div>
        <form onSubmit={handleIssue} className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div className="space-y-1.5 md:col-span-3">
            <label htmlFor="grant-content-id" className="text-xs font-medium text-foreground">
              Content ID
            </label>
            <Input
              id="grant-content-id"
              value={contentId}
              onChange={(event) => setContentId(event.target.value)}
              maxLength={256}
              required
              placeholder="Identifier to bind this grant to"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="grant-effect" className="text-xs font-medium text-foreground">
              Requested effect
            </label>
            <Select value={effect} onValueChange={(value) => setEffect(value as AuthorizationEffect)}>
              <SelectTrigger id="grant-effect">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {EFFECTS.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <label htmlFor="grant-ttl" className="text-xs font-medium text-foreground">
              Time to live (seconds)
            </label>
            <Input
              id="grant-ttl"
              type="number"
              min={1}
              max={3600}
              step={1}
              value={ttlSeconds}
              onChange={(event) => setTtlSeconds(event.target.value)}
              required
            />
          </div>
          <div className="flex items-end">
            <Button type="submit" disabled={issueMutation.isPending}>
              {issueMutation.isPending ? 'Issuing…' : 'Issue grant'}
            </Button>
          </div>
        </form>
        {issueMutation.error && (
          <ErrorState title="Grant issuance failed" message={issueMutation.error.message} />
        )}
      </section>

      <section className="space-y-3">
        <div>
          <h2 className="text-sm font-semibold text-foreground">Grants issued in this session</h2>
          <p className="mt-1 text-xs text-muted-foreground">
            The API cannot list historical grants. This list is held in page memory only and clears on refresh.
          </p>
        </div>
        {sessionGrants.length === 0 ? (
          <EmptyState
            title="No grants issued in this session"
            description="Issue a grant above to see its backend response and available actions here."
          />
        ) : (
          sessionGrants.map(({ grant, verification: grantVerification, revoked }) => (
            <article key={grant.grant_id} className="neu-raised rounded-xl p-4 space-y-3">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0 space-y-1">
                  <p className="break-all font-mono text-xs font-medium text-foreground">
                    {grant.grant_id}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {grant.requested_effect.replaceAll('_', ' ')} · Content {grant.content_id}
                  </p>
                  <p className="text-[11px] text-muted-foreground">
                    Expires {formatTimestamp(grant.expires_at)}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void handleVerify(grant)}
                    disabled={verifyMutation.isPending || revoked}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Verify (consumes one-use)
                  </Button>
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => void handleRevoke(grant.grant_id)}
                    disabled={revokeMutation.isPending || revoked}
                  >
                    <Ban className="h-3.5 w-3.5" />
                    {revoked ? 'Revoked' : 'Revoke'}
                  </Button>
                </div>
              </div>
              {grantVerification && (
                <p className={`text-xs ${grantVerification.valid ? 'text-[var(--status-allow)]' : 'text-[var(--status-block)]'}`}>
                  Verification: {grantVerification.reason}
                </p>
              )}
              {revoked && (
                <p className="text-xs text-[var(--status-block)]">
                  The backend confirmed this grant was revoked.
                </p>
              )}
              <details className="rounded-lg border border-border p-3">
                <summary className="cursor-pointer text-xs font-medium text-foreground">
                  View signed grant data
                </summary>
                <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all text-[11px] text-muted-foreground">
                  {JSON.stringify(grant, null, 2)}
                </pre>
              </details>
            </article>
          ))
        )}
      </section>

      <section className="neu-raised rounded-2xl p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-foreground">Verify a signed grant</h2>
          <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
            Paste the complete grant object. The gateway’s verification endpoint consumes a valid one-time grant;
            there is no non-consuming verification mode.
          </p>
        </div>
        <form onSubmit={handleVerifyJson} className="space-y-3">
          <Textarea
            value={grantJson}
            onChange={(event) => setGrantJson(event.target.value)}
            rows={7}
            className="font-mono text-xs"
            placeholder='{"grant_id":"…","content_id":"…","requested_effect":"…","issued_by":"…","issued_at":"…","expires_at":"…","signature":"…"}'
            aria-label="Signed grant JSON"
          />
          <Button type="submit" variant="outline" disabled={verifyMutation.isPending || !grantJson.trim()}>
            {verifyMutation.isPending ? 'Verifying…' : 'Verify grant'}
          </Button>
        </form>
        {verification && (
          <div className={`rounded-lg border border-border p-3 text-xs ${verification.valid ? 'text-[var(--status-allow)]' : 'text-[var(--status-block)]'}`}>
            <p className="font-medium">{verification.valid ? 'Valid' : 'Invalid'}</p>
            <p className="mt-1">{verification.reason}</p>
          </div>
        )}
        {verifyMutation.error && (
          <ErrorState title="Grant verification failed" message={verifyMutation.error.message} />
        )}
      </section>
    </div>
  );
}
