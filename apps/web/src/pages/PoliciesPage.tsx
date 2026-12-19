import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Info, ScanSearch } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/src/components/ui/button';
import { Input } from '@/src/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Slider,
  Switch,
} from '@/src/components/ui/primitives';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { ErrorState } from '@/src/components/shared/StateViews';
import { useEvaluatePolicyMutation } from '@/src/hooks/useGatewayQueries';
import type {
  AnalyzeRequestedEffect,
  PolicyEvaluationRequest,
  PolicyEvaluationResponse,
} from '@/src/types/security';

const EFFECTS: Array<{ value: AnalyzeRequestedEffect; label: string }> = [
  { value: 'ordinary_response', label: 'Ordinary response' },
  { value: 'execute_tool', label: 'Execute tool' },
  { value: 'modify_files', label: 'Modify files' },
  { value: 'send_message', label: 'Send message' },
  { value: 'access_private_data', label: 'Access private data' },
  { value: 'execute_code', label: 'Execute code' },
  { value: 'change_permissions', label: 'Change permissions' },
];

const CONTEXT_DECISIONS: PolicyEvaluationRequest['context_decision'][] = [
  'continue',
  'require_authorization',
  'block',
];

function decisionClass(decision: string): string {
  if (decision === 'allow') return 'text-[var(--status-allow)]';
  if (decision === 'block') return 'text-[var(--status-block)]';
  return 'text-[var(--status-warn)]';
}

export function PoliciesPage() {
  const navigate = useNavigate();
  const evaluateMutation = useEvaluatePolicyMutation();
  const [riskScore, setRiskScore] = useState(35);
  const [requestedEffect, setRequestedEffect] =
    useState<AnalyzeRequestedEffect>('ordinary_response');
  const [contextValid, setContextValid] = useState(true);
  const [contextDecision, setContextDecision] =
    useState<PolicyEvaluationRequest['context_decision']>('continue');
  const [trustClass, setTrustClass] = useState<
    'none' | 'trusted_configuration' | 'developer_controlled' | 'user_controlled'
  >('none');
  const [result, setResult] = useState<PolicyEvaluationResponse | null>(null);

  const handleEvaluate = async () => {
    setResult(null);
    const payload: PolicyEvaluationRequest = {
      risk_score: riskScore,
      requested_effect: requestedEffect,
      context_valid: contextValid,
      context_decision: contextDecision,
      ...(trustClass === 'none' ? {} : { trust_class: trustClass }),
    };

    try {
      const evaluation = await evaluateMutation.mutateAsync(payload);
      setResult(evaluation);
      toast.success(`Policy evaluation completed: ${evaluation.decision}`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Policy evaluation failed.');
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        meta="Live policy evaluation · No configuration changes"
        title="Policy Engine"
        description="Evaluate a risk, context, and requested-effect tuple against the gateway’s current policy engine."
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={() => navigate('/information')}
          >
            <Info className="h-3.5 w-3.5" />
            Capability Info
          </Button>
        }
      />

      <section className="neu-raised rounded-2xl p-6 space-y-5">
        <div>
          <h2 className="text-sm font-semibold text-foreground">Evaluate a Policy Decision</h2>
          <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
            This calls the gateway’s existing <code>POST /v1/policy</code> endpoint. It evaluates the supplied values
            but does not change policy rules or thresholds.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="policy-risk-score" className="font-medium text-foreground">
                Risk score
              </label>
              <span className="font-mono tabular-nums text-foreground">{riskScore} / 100</span>
            </div>
            <Slider
              id="policy-risk-score"
              value={[riskScore]}
              min={0}
              max={100}
              step={1}
              onValueChange={([value]) => setRiskScore(value)}
              aria-label="Risk score"
            />
            <Input
              type="number"
              min={0}
              max={100}
              value={riskScore}
              onChange={(event) => {
                const value = Number(event.target.value);
                if (Number.isInteger(value) && value >= 0 && value <= 100) {
                  setRiskScore(value);
                }
              }}
              aria-label="Risk score value"
            />
          </div>

          <div className="space-y-2">
            <label htmlFor="policy-effect" className="text-xs font-medium text-foreground">
              Requested effect
            </label>
            <Select
              value={requestedEffect}
              onValueChange={(value) => setRequestedEffect(value as AnalyzeRequestedEffect)}
            >
              <SelectTrigger id="policy-effect">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {EFFECTS.map((effect) => (
                  <SelectItem key={effect.value} value={effect.value}>
                    {effect.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="flex items-center justify-between gap-3 rounded-xl neu-inset-sm p-3">
            <div>
              <label htmlFor="policy-context-valid" className="text-xs font-medium text-foreground">
                Context validation passed
              </label>
              <p className="mt-0.5 text-[11px] text-muted-foreground">
                Invalid context is expected to fail closed.
              </p>
            </div>
            <Switch
              id="policy-context-valid"
              checked={contextValid}
              onCheckedChange={setContextValid}
              aria-label="Context validation passed"
            />
          </div>

          <div className="space-y-2">
            <label htmlFor="policy-context-decision" className="text-xs font-medium text-foreground">
              Context decision
            </label>
            <Select
              value={contextDecision}
              onValueChange={(value) =>
                setContextDecision(value as PolicyEvaluationRequest['context_decision'])
              }
            >
              <SelectTrigger id="policy-context-decision">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CONTEXT_DECISIONS.map((decision) => (
                  <SelectItem key={decision} value={decision}>
                    {decision.replaceAll('_', ' ')}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-2 md:col-span-2">
            <label htmlFor="policy-trust-class" className="text-xs font-medium text-foreground">
              Trust class <span className="font-normal text-muted-foreground">(optional)</span>
            </label>
            <Select
              value={trustClass}
              onValueChange={(value) =>
                setTrustClass(
                  value as 'none' | 'trusted_configuration' | 'developer_controlled' | 'user_controlled'
                )
              }
            >
              <SelectTrigger id="policy-trust-class">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">Not provided</SelectItem>
                <SelectItem value="trusted_configuration">Trusted configuration</SelectItem>
                <SelectItem value="developer_controlled">Developer controlled</SelectItem>
                <SelectItem value="user_controlled">User controlled</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <Button onClick={handleEvaluate} disabled={evaluateMutation.isPending}>
          <ScanSearch className="h-3.5 w-3.5" />
          {evaluateMutation.isPending ? 'Evaluating…' : 'Evaluate policy'}
        </Button>

        {evaluateMutation.error && !result && (
          <ErrorState
            title="Policy evaluation failed"
            message={evaluateMutation.error.message}
          />
        )}
      </section>

      {result && (
        <section className="neu-raised rounded-2xl p-6 space-y-4">
          <div className="flex flex-wrap items-baseline gap-3">
            <h2 className="text-sm font-semibold text-foreground">Gateway Decision</h2>
            <span className={`text-sm font-semibold capitalize ${decisionClass(result.decision)}`}>
              {result.decision.replaceAll('_', ' ')}
            </span>
          </div>
          <p className="text-sm text-foreground">{result.reason}</p>
          <dl className="grid grid-cols-1 gap-4 text-xs sm:grid-cols-2">
            <div className="rounded-xl neu-inset-sm p-3">
              <dt className="text-muted-foreground">Privileged execution</dt>
              <dd className="mt-1 font-medium text-foreground">
                {result.privileged_execution_allowed ? 'Allowed' : 'Not allowed'}
              </dd>
            </div>
            <div className="rounded-xl neu-inset-sm p-3">
              <dt className="text-muted-foreground">Forwarding permission</dt>
              <dd className="mt-1 font-medium text-foreground">
                {typeof result.enforcement.request_forwarding_allowed === 'boolean'
                  ? result.enforcement.request_forwarding_allowed ? 'Allowed' : 'Not allowed'
                  : 'Not reported'}
              </dd>
            </div>
          </dl>
          <details className="rounded-xl border border-border p-3">
            <summary className="cursor-pointer text-xs font-medium text-foreground">
              View raw policy and enforcement response
            </summary>
            <pre className="mt-3 overflow-x-auto whitespace-pre-wrap break-words text-[11px] text-muted-foreground">
              {JSON.stringify({ policy: result.policy, enforcement: result.enforcement }, null, 2)}
            </pre>
          </details>
        </section>
      )}
    </div>
  );
}
