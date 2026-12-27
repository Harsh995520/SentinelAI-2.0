import React from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ArrowRight, Bot, RefreshCw } from "lucide-react";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/utils";
import { Button, Card, CardContent, CardHeader, CardTitle } from "@/components/ui/primitives";
import { ErrorBanner, LoadingState, ModeBadge, PageHeader, StatusBadge } from "@/components/common";

const PIPELINE = [
  { name: "Detection Agent", role: "Analyzes correlated events & patterns" },
  { name: "Investigation Agent", role: "Separates evidence from hypotheses" },
  { name: "Threat Intelligence Agent", role: "Maps catalog-verified MITRE ATT&CK" },
  { name: "RAG Knowledge Agent", role: "Retrieves cited security playbooks" },
  { name: "Risk Assessment Agent", role: "Scores & explains incident risk" },
  { name: "Response Recommendation Agent", role: "Proposes human-approved actions" },
  { name: "Reporting Agent", role: "Generates evidence-based SOC report" },
];

export const AgentsPage: React.FC = () => {
  const { data: sessions = [], isLoading, error, refetch } = useQuery({
    queryKey: ["agents", "sessions"],
    queryFn: () => api.listAgentSessions(20),
    refetchInterval: 20_000,
  });

  if (isLoading) return <LoadingState label="Loading AI agent execution telemetry..." />;
  if (error) {
    return (
      <ErrorBanner
        message={error instanceof Error ? error.message : "Failed to load agent sessions."}
        onRetry={() => refetch()}
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Agent Execution Monitor"
        subtitle="Real LangGraph 7-agent orchestration topology, live traces, latency, and LLM vs fallback telemetry"
        actions={
          <Button variant="secondary" size="sm" onClick={() => refetch()}>
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </Button>
        }
      />

      {/* LangGraph Topology */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-emerald-400" />
            LangGraph StateGraph Pipeline
          </CardTitle>
          <span className="text-[11px] font-mono text-soc-subtle">Sequential shared-state orchestration</span>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <div className="flex items-center gap-2 min-w-[900px]">
            {PIPELINE.map((node, idx) => (
              <React.Fragment key={node.name}>
                <div className="flex-1 rounded-xl border border-soc-borderBright bg-soc-surface p-3 min-w-[125px]">
                  <div className="text-[10px] font-mono text-emerald-400">STEP {idx + 1}</div>
                  <div className="text-xs font-semibold text-white mt-0.5 leading-snug">{node.name}</div>
                  <div className="text-[10px] text-soc-subtle mt-1 leading-tight">{node.role}</div>
                </div>
                {idx < PIPELINE.length - 1 && <ArrowRight className="w-4 h-4 text-emerald-500/60 shrink-0" />}
              </React.Fragment>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Recent Investigation Sessions */}
      <div className="space-y-4">
        <h2 className="text-sm font-semibold text-white">Recent Investigation Sessions ({sessions.length})</h2>
        {sessions.map((s) => (
          <Card key={s.id}>
            <CardHeader className="py-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-mono text-xs text-emerald-400">Session {s.id.slice(0, 8)}</span>
                <StatusBadge status={s.status} />
                <ModeBadge mode={s.execution_mode} />
                <span className="text-[11px] text-soc-subtle font-mono">{s.total_duration_ms}ms</span>
              </div>
              <div className="flex items-center gap-3 text-xs">
                <span className="text-soc-subtle">{formatDateTime(s.started_at)}</span>
                <Link to={`/incidents/${s.incident_id}`} className="text-sky-400 hover:underline font-medium">
                  Open Incident
                </Link>
              </div>
            </CardHeader>
            <CardContent className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-2.5">
              {s.agent_executions.map((ae) => (
                <div key={ae.id} className="rounded-lg bg-soc-surface border border-soc-border p-2.5 text-[11px] space-y-1">
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-semibold text-white truncate">
                      {ae.step_order}. {ae.agent_name}
                    </span>
                    <span className="font-mono text-soc-subtle">{ae.duration_ms}ms</span>
                  </div>
                  <div className="flex items-center justify-between gap-1">
                    <ModeBadge mode={ae.execution_mode} />
                  </div>
                  <p className="text-soc-muted truncate">{ae.input_summary}</p>
                </div>
              ))}
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
};
