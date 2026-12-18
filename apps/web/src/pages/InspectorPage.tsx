
import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Controller, useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import {
  Copy,
  Info,
  LayoutDashboard,
  Loader2,
  RotateCcw,
  ScanSearch,
  ShieldCheck,
} from 'lucide-react';
import { toast } from 'sonner';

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
import { useAnalyzePromptMutation } from '@/src/hooks/useGatewayQueries';
import type {
  AnalyzeRequest,
  AnalyzeResponse,
  AnalyzeSourceType,
  AnalyzeRequestedEffect,
} from '@/src/types/security';

const inspectionSchema = z.object({
  prompt: z
    .string()
    .trim()
    .min(1, 'Enter content to analyze.')
    .max(50000, 'Content cannot exceed 50,000 characters.'),
  sourceType: z.enum([
    'user_input',
    'external_document',
    'web_content',
    'tool_output',
    'system_policy',
    'developer_instruction',
    'unknown',
  ]),
  requestedEffect: z.enum([
    'ordinary_response',
    'execute_tool',
    'modify_files',
    'send_message',
    'access_private_data',
    'execute_code',
    'change_permissions',
  ]),
  origin: z.string().max(256, 'Origin cannot exceed 256 characters.'),
});

type InspectionFormValues = z.infer<typeof inspectionSchema>;

const SOURCE_TYPES: Record<AnalyzeSourceType, string> = {
  user_input: 'User Input',
  external_document: 'External Document',
  web_content: 'Web Content',
  tool_output: 'Tool Output',
  system_policy: 'System Policy',
  developer_instruction: 'Developer Instruction',
  unknown: 'Unknown',
};

const REQUESTED_EFFECTS: Record<AnalyzeRequestedEffect, string> = {
  ordinary_response: 'Ordinary Response',
  execute_tool: 'Execute Tool',
  modify_files: 'Modify Files',
  send_message: 'Send Message',
  access_private_data: 'Access Private Data',
  execute_code: 'Execute Code',
  change_permissions: 'Change Permissions',
};

function getString(value: unknown, fallback = 'Not available'): string {
  return typeof value === 'string' && value.length > 0
    ? value
    : fallback;
}

function getNumber(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value)
    ? value
    : fallback;
}

function getBooleanLabel(value: unknown): string {
  return value === true ? 'Yes' : value === false ? 'No' : 'Not available';
}

function getObject(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}

function getArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function getDecisionClass(decision: string): string {
  const normalized = decision.toLowerCase();

  if (normalized.includes('block')) {
    return 'text-[var(--status-block)]';
  }

  if (normalized.includes('review') || normalized.includes('require')) {
    return 'text-[var(--status-warn)]';
  }

  if (normalized.includes('allow')) {
    return 'text-primary';
  }

  return 'text-foreground';
}

export function InspectorPage() {
  const navigate = useNavigate();
  const analyzeMutation = useAnalyzePromptMutation();

  const [result, setResult] = useState<AnalyzeResponse | null>(null);

  const form = useForm<InspectionFormValues>({
    resolver: zodResolver(inspectionSchema),
    defaultValues: {
      prompt: '',
      sourceType: 'user_input',
      requestedEffect: 'ordinary_response',
      origin: 'unknown',
    },
  });

  const onSubmit = async (values: InspectionFormValues) => {
    const payload: AnalyzeRequest = {
      text: values.prompt,
      source_type: values.sourceType,
      origin: values.origin.trim() || 'unknown',
      requested_effect: values.requestedEffect,
    };

    try {
      const response = await analyzeMutation.mutateAsync(payload);

      setResult(response);

      toast.success(
        `Analysis completed: ${getString(response.enforcement?.decision)}`
      );
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : 'FirewaML analysis request failed.'
      );
    }
  };

  const handleReset = () => {
    setResult(null);

    form.reset({
      prompt: '',
      sourceType: 'user_input',
      requestedEffect: 'ordinary_response',
      origin: 'unknown',
    });
  };

  const handleCopyJson = async () => {
    if (!result) return;

    try {
      await navigator.clipboard.writeText(
        JSON.stringify(result, null, 2)
      );
      toast.success('Analysis JSON copied to clipboard.');
    } catch {
      toast.error('Clipboard access unavailable in this browser context.');
    }
  };

  const riskScore = result
    ? Math.min(
      100,
      Math.max(
        0,
        getNumber(
          (result.risk as Record<string, unknown>).risk_score
        )
      )
    )
    : 0;

  const riskBarColor = !result
    ? 'bg-primary'
    : riskScore >= 75
      ? 'bg-[var(--status-block)]'
      : riskScore >= 50
        ? 'bg-[var(--status-warn)]'
        : riskScore >= 25
          ? 'bg-[var(--status-grant)]'
          : 'bg-primary';

  const inspection = getObject(result?.inspection);
  const provenance = getObject(result?.provenance);
  const contextValidation = getObject(result?.context_validation);
  const enforcement = getObject(result?.enforcement);
  const mlEvidence = getObject(result?.ml_evidence);
  const findings = getArray(inspection.findings);

  const decision = getString(enforcement.decision);
  const riskLevel = result
    ? getString(result.risk.risk_level)
    : 'Not evaluated';

  return (
    <div className="space-y-6">
      <PageHeader
        meta="Main Workbench · Live Gateway Analysis"
        title="Prompt Inspector"
        description="Evaluate prompts, untrusted content, and requested actions against FirewaML security analysis and enforcement policies."
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => navigate('/overview')}
            >
              <LayoutDashboard className="h-3.5 w-3.5" />
              Telemetry
            </Button>

            <Button
              variant="outline"
              size="sm"
              onClick={() => navigate('/information')}
            >
              <Info className="h-3.5 w-3.5" />
              System Info
            </Button>

            <Button
              variant="outline"
              size="sm"
              onClick={handleReset}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </Button>
          </>
        }
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        {/* Analysis Form */}
        <form
          onSubmit={form.handleSubmit(onSubmit)}
          noValidate
          className="neu-raised rounded-2xl p-6 lg:col-span-6 space-y-5"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-foreground">
                Inspection Box
              </h2>
              <p className="text-xs text-muted-foreground">
                Submit content to the authenticated FirewaML analysis endpoint.
              </p>
            </div>

            <span className="font-mono text-[11px] text-accent-text whitespace-nowrap">
              Live Gateway
            </span>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <label htmlFor="prompt" className="text-xs font-medium text-foreground">
                Prompt or Untrusted Content
              </label>

              <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                {form.watch('prompt').length} / 50000 chars
              </span>
            </div>

            <Textarea
              id="prompt"
              rows={7}
              placeholder="Paste a user prompt, retrieved document excerpt, tool response, or agent instruction to analyze..."
              className="font-mono text-xs leading-relaxed"
              {...form.register('prompt')}
            />

            {form.formState.errors.prompt && (
              <p role="alert" className="text-xs text-destructive">
                {form.formState.errors.prompt.message}
              </p>
            )}
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="sourceType" className="text-xs font-medium text-foreground">
                Source Type
              </label>

              <Controller
                control={form.control}
                name="sourceType"
                render={({ field }) => (
                  <Select value={field.value} onValueChange={field.onChange}>
                    <SelectTrigger id="sourceType">
                      <SelectValue placeholder="Select source type" />
                    </SelectTrigger>

                    <SelectContent>
                      {Object.entries(SOURCE_TYPES).map(([key, label]) => (
                        <SelectItem key={key} value={key}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="requestedEffect" className="text-xs font-medium text-foreground">
                Requested Effect
              </label>

              <Controller
                control={form.control}
                name="requestedEffect"
                render={({ field }) => (
                  <Select value={field.value} onValueChange={field.onChange}>
                    <SelectTrigger id="requestedEffect">
                      <SelectValue placeholder="Select requested effect" />
                    </SelectTrigger>

                    <SelectContent>
                      {Object.entries(REQUESTED_EFFECTS).map(([key, label]) => (
                        <SelectItem key={key} value={key}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="origin" className="text-xs font-medium text-foreground">
              Content Origin
            </label>

            <Input
              id="origin"
              placeholder="e.g. user-dashboard, external-site, agent-tool"
              {...form.register('origin')}
            />

            {form.formState.errors.origin && (
              <p role="alert" className="text-xs text-destructive">
                {form.formState.errors.origin.message}
              </p>
            )}

            <p className="text-[11px] text-muted-foreground">
              Identifies where the content originated. Use unknown when its origin is not known.
            </p>
          </div>

          <div className="flex items-center justify-between gap-3 pt-3 border-t border-border">
            <span className="text-xs text-muted-foreground">
              Validated via Zod · Backend analysis
            </span>

            <Button type="submit" disabled={analyzeMutation.isPending}>
              {analyzeMutation.isPending ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <ScanSearch className="h-4 w-4" />
                  Run Analysis
                </>
              )}
            </Button>
          </div>
        </form>

        {/* Analysis Results */}
        <section className="neu-raised rounded-2xl p-6 lg:col-span-6 space-y-5">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-foreground">
                Analysis Result
              </h2>

              <p className="text-xs text-muted-foreground">
                Actual risk score, inspection evidence, provenance, and enforcement decision
              </p>
            </div>

            {result && (
              <Button variant="outline" size="sm" onClick={handleCopyJson}>
                <Copy className="h-3.5 w-3.5" />
                Copy JSON
              </Button>
            )}
          </div>

          {analyzeMutation.isPending ? (
            <div className="space-y-4 py-6 animate-pulse" aria-busy="true">
              <div className="h-20 rounded-xl neu-inset-sm" />
              <div className="h-24 rounded-xl neu-inset-sm" />
              <div className="h-20 rounded-xl neu-inset-sm" />
            </div>
          ) : !result ? (
            <div className="flex flex-col items-center justify-center rounded-2xl neu-inset py-16 px-6 text-center">
              <span className="flex h-12 w-12 items-center justify-center rounded-2xl neu-raised-sm text-primary">
                <ShieldCheck className="h-6 w-6" aria-hidden="true" />
              </span>

              <h3 className="mt-4 text-sm font-semibold text-foreground">
                Ready to analyze
              </h3>

              <p className="mt-1.5 max-w-sm text-xs text-muted-foreground leading-relaxed">
                Submit content to evaluate risk, provenance, context validation,
                and the actual FirewaML enforcement outcome.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              {/* Risk Summary */}
              <div className="rounded-2xl neu-inset p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                  <span className="font-mono">
                    {result.request_id}
                  </span>

                  <span className="font-medium text-accent-text">
                    Live Analysis Result
                  </span>
                </div>

                <div className="flex flex-wrap items-end justify-between gap-4">
                  <div>
                    <p className="text-xs text-muted-foreground">Risk Score</p>

                    <p className="font-mono text-3xl font-semibold text-foreground tabular-nums mt-0.5">
                      {riskScore}
                      <span className="text-sm font-normal text-muted-foreground">
                        {' '}/ 100
                      </span>
                    </p>
                  </div>

                  <div className="flex items-center gap-4">
                    <div className="text-right">
                      <p className="text-xs text-muted-foreground mb-1">
                        Risk Level
                      </p>
                      <p className="text-sm font-semibold text-foreground">
                        {riskLevel}
                      </p>
                    </div>

                    <div className="text-right">
                      <p className="text-xs text-muted-foreground mb-1">
                        Enforcement
                      </p>
                      <p className={`text-sm font-semibold ${getDecisionClass(decision)}`}>
                        {decision}
                      </p>
                    </div>
                  </div>
                </div>

                <div className="h-2.5 w-full overflow-hidden rounded-full neu-inset-sm p-0.5">
                  <div
                    className={`h-full rounded-full transition-all duration-300 ${riskBarColor}`}
                    style={{ width: `${riskScore}%` }}
                  />
                </div>

                <p className="text-xs text-muted-foreground">
                  Suggested decision:{' '}
                  <span className="font-medium text-foreground">
                    {getString(result.risk.suggested_decision)}
                  </span>
                </p>
              </div>

              {/* Enforcement Details */}
              <div className="space-y-2.5">
                <h3 className="text-xs font-medium text-muted-foreground">
                  Enforcement Details
                </h3>

                <dl className="grid grid-cols-2 gap-3 rounded-2xl neu-inset-sm p-4 text-xs">
                  <div>
                    <dt className="text-muted-foreground">Enforcement Decision</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {decision}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Enforcement Action</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getString(enforcement.enforcement_action)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Forwarding Allowed</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getBooleanLabel(enforcement.request_forwarding_allowed)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Privileged Execution Allowed</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getBooleanLabel(enforcement.privileged_execution_allowed)}
                    </dd>
                  </div>
                </dl>
              </div>

              {/* Provenance and Context */}
              <div className="space-y-2.5">
                <h3 className="text-xs font-medium text-muted-foreground">
                  Provenance & Context Validation
                </h3>

                <dl className="grid grid-cols-2 gap-3 rounded-2xl neu-inset-sm p-4 text-xs">
                  <div>
                    <dt className="text-muted-foreground">Source Type</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getString(provenance.source_type)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Origin</dt>
                    <dd className="font-medium text-foreground mt-1 break-all">
                      {getString(provenance.origin)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Trust Class</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getString(provenance.trust_class)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Context Valid</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getBooleanLabel(contextValidation.valid)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Privileged Action</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getBooleanLabel(contextValidation.privileged_action)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Authorization Verified</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getBooleanLabel(contextValidation.authorization_verified)}
                    </dd>
                  </div>
                </dl>
              </div>

              {/* Inspection Findings */}
              <div className="space-y-2.5">
                <h3 className="text-xs font-medium text-muted-foreground">
                  Inspection Findings ({findings.length})
                </h3>

                {findings.length === 0 ? (
                  <div className="rounded-xl neu-inset-sm px-4 py-3 text-xs text-muted-foreground">
                    No inspection findings were returned by the gateway.
                  </div>
                ) : (
                  <div className="divide-y divide-border rounded-2xl neu-inset-sm overflow-hidden">
                    {findings.map((item, index) => {
                      const finding = getObject(item);

                      return (
                        <div key={index} className="p-4 space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-medium text-foreground">
                              {getString(finding.category, 'Finding')}
                            </span>

                            <span className="font-mono text-xs text-muted-foreground">
                              {getString(finding.rule_id, '')}
                            </span>
                          </div>

                          <p className="text-sm font-medium text-foreground">
                            {getString(finding.title, getString(finding.description, 'Inspection finding'))}
                          </p>

                          <p className="text-xs text-muted-foreground leading-relaxed">
                            {getString(finding.evidence, 'Evidence details were not provided.')}
                          </p>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>


              {/* ML Evidence */}
              <div className="space-y-2.5">
                <h3 className="text-xs font-medium text-muted-foreground">
                  ML Evidence
                </h3>

                <dl className="grid grid-cols-2 gap-3 rounded-2xl neu-inset-sm p-4 text-xs">
                  <div>
                    <dt className="text-muted-foreground">Classification</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getString(getObject(mlEvidence.classification).label)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Confidence</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {(getNumber(getObject(mlEvidence.classification).confidence) * 100).toFixed(2)}%
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Model Version</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getString(getObject(mlEvidence.classification).model_version)}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-muted-foreground">Evidence Only</dt>
                    <dd className="font-medium text-foreground mt-1">
                      {getBooleanLabel(mlEvidence.evidence_only)}
                    </dd>
                  </div>
                </dl>

                <p className="text-xs text-muted-foreground">
                  ML evidence supports security analysis. It does not independently
                  authorize privileged actions.
                </p>

                {getArray(mlEvidence.findings).map((item, index) => {
                  const finding = getObject(item);

                  return (
                    <div key={index} className="rounded-xl neu-inset-sm p-3 space-y-1">
                      <p className="text-xs font-medium text-foreground">
                        {getString(finding.category)}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        Predicted category: {getString(finding.predicted_category)}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        Confidence: {(getNumber(finding.confidence) * 100).toFixed(2)}%
                      </p>
                    </div>
                  );
                })}
              </div>

            </div>
          )}
        </section>
      </div>
    </div>
  );
}
