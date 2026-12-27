import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cpu, Loader2, PlugZap, SlidersHorizontal } from "lucide-react";
import { api, type DetectionRule, type LLMTestResponse } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Button, Card, CardContent, CardHeader, CardTitle, Input, Select } from "@/components/ui/primitives";
import {
  ErrorBanner,
  LoadingState,
  ModeBadge,
  PageHeader,
  SuccessBanner,
} from "@/components/common";

export const SettingsPage: React.FC = () => {
  const { canMutate } = useAuth();
  const qc = useQueryClient();

  const [testResult, setTestResult] = useState<LLMTestResponse | null>(null);
  const [provider, setProvider] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [ruleFeedback, setRuleFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const { data: llm, isLoading: llmLoading } = useQuery({
    queryKey: ["llm-status"],
    queryFn: api.getLLMStatus,
  });

  const { data: rules = [], isLoading: rulesLoading, error: rulesError } = useQuery({
    queryKey: ["settings", "rules"],
    queryFn: api.listRules,
  });

  const testMut = useMutation({
    mutationFn: () =>
      api.testLLMConnection({
        provider: provider || undefined,
        base_url: baseUrl || undefined,
        model: model || undefined,
        api_key: apiKey || undefined,
      }),
    onSuccess: (res) => {
      setTestResult(res);
      setApiKey(""); // Clear entered key from component state immediately
    },
    onError: (err) =>
      setTestResult({
        success: false,
        provider: provider || llm?.provider || "openrouter",
        base_url: baseUrl || llm?.base_url || "",
        model: model || llm?.model || "",
        latency_ms: 0,
        message: err instanceof Error ? err.message : "Test request failed.",
      }),
  });

  const ruleMut = useMutation({
    mutationFn: ({ id, update }: { id: string; update: Partial<Pick<DetectionRule, "enabled" | "severity" | "threshold" | "window_minutes">> }) =>
      api.updateRule(id, update),
    onSuccess: (updated) => {
      setRuleFeedback({ type: "ok", text: `Updated rule ${updated.id} thresholds.` });
      qc.invalidateQueries({ queryKey: ["settings", "rules"] });
      qc.invalidateQueries({ queryKey: ["audit"] });
    },
    onError: (err) => setRuleFeedback({ type: "err", text: err instanceof Error ? err.message : "Failed to update rule." }),
  });

  if (llmLoading || rulesLoading) return <LoadingState label="Loading system configuration..." />;

  return (
    <div className="space-y-6">
      <PageHeader
        title="System Settings"
        subtitle="Configure OpenAI-compatible LLM connectivity testing and deterministic threat detection thresholds"
      />

      {/* LLM Provider */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-emerald-400" />
            LLM Provider Configuration
          </CardTitle>
          {llm && <ModeBadge mode={llm.mode} />}
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          {llm && (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="rounded-lg bg-soc-surface border border-soc-border p-3">
                <div className="text-soc-subtle">Provider</div>
                <div className="font-mono text-white font-semibold mt-0.5">{llm.provider}</div>
              </div>
              <div className="rounded-lg bg-soc-surface border border-soc-border p-3">
                <div className="text-soc-subtle">Base URL</div>
                <div className="font-mono text-sky-300 truncate mt-0.5">{llm.base_url}</div>
              </div>
              <div className="rounded-lg bg-soc-surface border border-soc-border p-3">
                <div className="text-soc-subtle">Model</div>
                <div className="font-mono text-white truncate mt-0.5">{llm.model || "(not set)"}</div>
              </div>
              <div className="rounded-lg bg-soc-surface border border-soc-border p-3">
                <div className="text-soc-subtle">API Key (.env)</div>
                <div className="font-mono text-emerald-300 mt-0.5">
                  {llm.api_key_masked || "Not configured"}
                </div>
              </div>
            </div>
          )}

          <p className="text-soc-muted">
            API keys are loaded strictly from your server <code className="font-mono text-sky-300">.env</code> file and are never exposed in logs or API responses. Use the connection test below to validate environment settings or temporarily test an OpenAI-compatible provider key without saving it.
          </p>

          {canMutate && (
            <div className="rounded-lg bg-soc-surface border border-soc-border p-4 space-y-3">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <Input placeholder={`Provider override (${llm?.provider || "openrouter"})`} value={provider} onChange={(e) => setProvider(e.target.value)} />
                <Input placeholder={`Base URL override (${llm?.base_url || "https://openrouter.ai/api/v1"})`} value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
                <Input placeholder="Model ID (e.g. openai/gpt-4o-mini)" value={model} onChange={(e) => setModel(e.target.value)} />
                <Input type="password" placeholder="Optional API key for one-shot probe" value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
              </div>
              <Button size="sm" onClick={() => testMut.mutate()} disabled={testMut.isPending}>
                {testMut.isPending ? <Loader2 className="w-4 h-4 animate-spin" /> : <PlugZap className="w-4 h-4" />}
                Test LLM Connection
              </Button>
            </div>
          )}

          {testResult && (
            testResult.success ? (
              <SuccessBanner message={`Connected to ${testResult.provider}/${testResult.model} in ${testResult.latency_ms}ms — ${testResult.message}`} />
            ) : (
              <ErrorBanner message={`${testResult.message} ${testResult.status_code ? `(HTTP ${testResult.status_code})` : ""}`} />
            )
          )}
        </CardContent>
      </Card>

      {/* Detection Rules */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <SlidersHorizontal className="w-4 h-4 text-sky-400" />
            Deterministic Detection Rules & Thresholds ({rules.length})
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {ruleFeedback && (ruleFeedback.type === "ok" ? <SuccessBanner message={ruleFeedback.text} /> : <ErrorBanner message={ruleFeedback.text} />)}
          {rulesError ? (
            <ErrorBanner message="Failed to load detection rules." />
          ) : (
            <div className="space-y-2.5">
              {rules.map((r) => (
                <div
                  key={r.id}
                  className="rounded-lg bg-soc-surface border border-soc-border p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs"
                >
                  <div className="space-y-1 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-bold text-emerald-400">{r.id}</span>
                      <span className="font-semibold text-white">{r.name}</span>
                      <span className="text-[10px] font-mono text-sky-300">{r.mitre_techniques.join(", ")}</span>
                    </div>
                    <p className="text-soc-muted">{r.description}</p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                    <label className="flex items-center gap-1.5 text-[11px] text-soc-muted">
                      <span>Threshold</span>
                      <Input
                        type="number"
                        min={1}
                        max={200}
                        disabled={!canMutate}
                        className="w-16 py-1 px-2 text-xs font-mono"
                        defaultValue={r.threshold}
                        onBlur={(e) => {
                          const val = parseInt(e.target.value, 10);
                          if (val >= 1 && val !== r.threshold) ruleMut.mutate({ id: r.id, update: { threshold: val } });
                        }}
                      />
                    </label>
                    <label className="flex items-center gap-1.5 text-[11px] text-soc-muted">
                      <span>Window (m)</span>
                      <Input
                        type="number"
                        min={1}
                        max={1440}
                        disabled={!canMutate}
                        className="w-20 py-1 px-2 text-xs font-mono"
                        defaultValue={r.window_minutes}
                        onBlur={(e) => {
                          const val = parseInt(e.target.value, 10);
                          if (val >= 1 && val !== r.window_minutes) ruleMut.mutate({ id: r.id, update: { window_minutes: val } });
                        }}
                      />
                    </label>
                    <Select
                      disabled={!canMutate}
                      className="text-xs py-1"
                      value={r.severity}
                      onChange={(e) => ruleMut.mutate({ id: r.id, update: { severity: e.target.value as DetectionRule["severity"] } })}
                    >
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="critical">Critical</option>
                    </Select>
                    <Button
                      variant={r.enabled ? "primary" : "outline"}
                      size="sm"
                      disabled={!canMutate}
                      onClick={() => ruleMut.mutate({ id: r.id, update: { enabled: !r.enabled } })}
                    >
                      {r.enabled ? "Enabled" : "Disabled"}
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
