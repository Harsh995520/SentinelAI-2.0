import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  Bot,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileText,
  Loader2,
  Play,
  ShieldAlert,
  Target,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatDateTime, riskBarColor, riskColor } from "@/lib/utils";
import { Button, Card, CardContent, CardHeader, CardTitle, Input, Select } from "@/components/ui/primitives";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  ModeBadge,
  SeverityBadge,
  StatusBadge,
  SuccessBanner,
} from "@/components/common";

export const InvestigationPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { canMutate } = useAuth();
  const qc = useQueryClient();

  const [tab, setTab] = useState<"overview" | "agents" | "report" | "responses" | "events">("overview");
  const [preferLlm, setPreferLlm] = useState(true);
  const [comments, setComments] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const { data: incident, isLoading, error, refetch } = useQuery({
    queryKey: ["incident", id],
    queryFn: () => api.getIncident(id!),
    enabled: !!id,
  });

  const { data: investigations = [] } = useQuery({
    queryKey: ["incident", id, "investigations"],
    queryFn: () => api.listIncidentInvestigations(id!),
    enabled: !!id,
  });

  const { data: responses = [] } = useQuery({
    queryKey: ["responses", id],
    queryFn: () => api.listResponses().then((all) => all.filter((r) => r.incident_id === incident?.id || r.incident_id === id)),
    enabled: !!id,
  });

  const investigateMut = useMutation({
    mutationFn: () => api.investigate(id!, preferLlm, 4),
    onSuccess: (session) => {
      const modeLabel = session.execution_mode === "llm" ? "Live LLM" : "Deterministic Fallback";
      setFeedback({
        type: "ok",
        text: `7-agent LangGraph investigation completed in ${session.total_duration_ms}ms (${modeLabel}).`,
      });
      setTab("agents");
      qc.invalidateQueries({ queryKey: ["incident", id] });
      qc.invalidateQueries({ queryKey: ["responses"] });
      qc.invalidateQueries({ queryKey: ["agents"] });
      qc.invalidateQueries({ queryKey: ["analytics"] });
    },
    onError: (err) => setFeedback({ type: "err", text: err instanceof Error ? err.message : "Investigation failed." }),
  });

  const statusMut = useMutation({
    mutationFn: (newStatus: string) => api.updateIncidentStatus(id!, newStatus),
    onSuccess: () => {
      setFeedback({ type: "ok", text: "Incident status updated and audited." });
      qc.invalidateQueries({ queryKey: ["incident", id] });
      qc.invalidateQueries({ queryKey: ["incidents"] });
    },
    onError: (err) => setFeedback({ type: "err", text: err instanceof Error ? err.message : "Status update failed." }),
  });

  const decideMut = useMutation({
    mutationFn: ({ recId, decision }: { recId: string; decision: "approved" | "rejected" }) =>
      api.decideResponse(recId, decision, comments[recId] || ""),
    onSuccess: (updated) => {
      setFeedback({
        type: "ok",
        text: `Recommendation marked '${updated.status.replace(/_/g, " ")}' and recorded in audit trail.`,
      });
      qc.invalidateQueries({ queryKey: ["responses"] });
      qc.invalidateQueries({ queryKey: ["audit"] });
      qc.invalidateQueries({ queryKey: ["analytics"] });
    },
    onError: (err) => setFeedback({ type: "err", text: err instanceof Error ? err.message : "Approval failed." }),
  });

  if (isLoading) return <LoadingState label="Loading incident investigation workspace..." />;
  if (error || !incident) {
    return (
      <ErrorBanner
        message={error instanceof Error ? error.message : "Incident not found."}
        onRetry={() => refetch()}
      />
    );
  }

  const latestSession = investigations[0];
  const report = incident.latest_report || latestSession?.final_report || null;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col gap-3">
        <button
          onClick={() => navigate("/incidents")}
          className="inline-flex items-center gap-1.5 text-xs text-soc-muted hover:text-white w-fit"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Incidents
        </button>

        <Card>
          <CardContent className="p-5 flex flex-col xl:flex-row xl:items-start justify-between gap-5">
            <div className="space-y-2.5 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-bold text-emerald-400">{incident.incident_code}</span>
                <SeverityBadge severity={incident.severity} />
                <StatusBadge status={incident.status} />
                {report && <ModeBadge mode={report.generation_mode} />}
              </div>
              <h1 className="text-xl font-bold text-white">{incident.title}</h1>
              <p className="text-xs text-soc-muted leading-relaxed">{incident.description}</p>
              <div className="flex flex-wrap items-center gap-4 text-[11px] font-mono text-soc-subtle pt-1">
                <span>Source IP: <strong className="text-soc-text">{incident.source_ip || "n/a"}</strong></span>
                <span>Rule: <strong className="text-sky-300">{incident.detection_rule_id || "MANUAL"}</strong></span>
                <span>Events: <strong className="text-soc-text">{incident.event_count}</strong></span>
                <span>Users: <strong className="text-soc-text">{incident.affected_users?.join(", ") || "—"}</strong></span>
                <span>Hosts: <strong className="text-soc-text">{incident.affected_hosts?.join(", ") || "—"}</strong></span>
              </div>
            </div>

            <div className="flex flex-col gap-3 shrink-0 min-w-[260px]">
              <div className="rounded-lg bg-soc-surface border border-soc-border p-3">
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <span className="text-soc-muted">Risk Score</span>
                  <span className={`font-mono text-lg font-bold ${riskColor(incident.risk_score)}`}>
                    {incident.risk_score}/100
                  </span>
                </div>
                <div className="h-2 rounded-full bg-soc-card overflow-hidden">
                  <div
                    className={`h-full rounded-full ${riskBarColor(incident.risk_score)}`}
                    style={{ width: `${Math.min(100, incident.risk_score)}%` }}
                  />
                </div>
              </div>

              {canMutate && (
                <div className="flex flex-col gap-2">
                  <div className="flex items-center gap-2">
                    <Select
                      className="flex-1 text-xs"
                      value={incident.status}
                      onChange={(e) => statusMut.mutate(e.target.value)}
                    >
                      <option value="open">Status: Open</option>
                      <option value="investigating">Status: Investigating</option>
                      <option value="contained">Status: Contained</option>
                      <option value="resolved">Status: Resolved</option>
                      <option value="closed">Status: Closed</option>
                      <option value="false_positive">Status: False Positive</option>
                    </Select>
                  </div>
                  <label className="flex items-center gap-2 text-[11px] text-soc-muted cursor-pointer">
                    <input
                      type="checkbox"
                      checked={preferLlm}
                      onChange={(e) => setPreferLlm(e.target.checked)}
                      className="rounded border-soc-borderBright accent-emerald-500"
                    />
                    Use configured LLM (fallback safely if unavailable)
                  </label>
                  <Button
                    onClick={() => investigateMut.mutate()}
                    disabled={investigateMut.isPending}
                    className="w-full"
                  >
                    {investigateMut.isPending ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" /> Running 7 AI Agents...
                      </>
                    ) : (
                      <>
                        <Play className="w-4 h-4" /> Run Multi-Agent Investigation
                      </>
                    )}
                  </Button>
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {feedback && (feedback.type === "ok" ? <SuccessBanner message={feedback.text} /> : <ErrorBanner message={feedback.text} />)}

      {/* Explicit Fallback Transparency Notice */}
      {latestSession && latestSession.execution_mode !== "llm" && latestSession.llm_fallback_reason && (
        <div className="rounded-xl border border-yellow-500/35 bg-yellow-950/25 px-4 py-3 text-xs text-yellow-200 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-yellow-400 shrink-0 mt-0.5" />
          <div>
            <strong className="text-yellow-300">Deterministic Fallback Active:</strong>{" "}
            {latestSession.llm_fallback_reason} No fabricated AI output was generated. Configure a valid provider API key in System Settings to enable live LLM synthesis.
          </div>
        </div>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-soc-border pb-2">
        {[
          { id: "overview", label: "Overview & MITRE", icon: Target },
          { id: "agents", label: `Agent Trace (${latestSession?.agent_executions.length || 0}/7)`, icon: Bot },
          { id: "report", label: "Investigation Report", icon: FileText },
          { id: "responses", label: `Approvals (${responses.length})`, icon: ShieldAlert },
          { id: "events", label: `Event Timeline (${incident.events.length})`, icon: Clock },
        ].map(({ id: tid, label, icon: Icon }) => (
          <button
            key={tid}
            onClick={() => setTab(tid as typeof tab)}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
              tab === tid
                ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                : "text-soc-muted hover:text-white hover:bg-soc-cardHover border border-transparent"
            }`}
          >
            <Icon className="w-3.5 h-3.5" />
            {label}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {tab === "overview" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <Card>
            <CardHeader>
              <CardTitle>Detection Rule Explanation</CardTitle>
              <span className="font-mono text-xs text-sky-300">{incident.detection_rule_id}</span>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <div className="font-semibold text-white">{incident.detection_rule_name}</div>
              <p className="text-soc-muted leading-relaxed">{incident.detection_explanation}</p>
              <div className="pt-2 border-t border-soc-border">
                <div className="text-[11px] uppercase tracking-wider text-soc-subtle mb-2">Risk Factor Breakdown</div>
                <div className="grid grid-cols-2 gap-2">
                  {Object.entries(incident.risk_breakdown || {}).map(([k, v]) => (
                    <div key={k} className="flex justify-between rounded bg-soc-surface px-2.5 py-1.5 border border-soc-border">
                      <span className="text-soc-muted">{k.replace(/_/g, " ")}</span>
                      <span className="font-mono text-white">{String(v)}</span>
                    </div>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Verified MITRE ATT&CK Mapping</CardTitle>
              <span className="text-[11px] text-emerald-400">Catalog-validated</span>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {incident.mitre_mappings?.length ? (
                incident.mitre_mappings.map((m) => (
                  <div key={m.technique_id} className="rounded-lg bg-soc-surface border border-soc-border p-3 text-xs space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold text-sky-300">{m.technique_id}</span>
                        <span className="font-semibold text-white">{m.name}</span>
                      </div>
                      <a
                        href={m.url}
                        target="_blank"
                        rel="noreferrer"
                        className="text-soc-subtle hover:text-emerald-400 inline-flex items-center gap-1"
                      >
                        {m.tactic} <ExternalLink className="w-3 h-3" />
                      </a>
                    </div>
                    <p className="text-soc-muted">{m.reason}</p>
                  </div>
                ))
              ) : (
                <p className="text-xs text-soc-muted">Run investigation to map techniques.</p>
              )}
            </CardContent>
          </Card>

          {report?.rag_references && report.rag_references.length > 0 && (
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BookOpen className="w-4 h-4 text-sky-400" />
                  Grounded RAG Playbook References
                </CardTitle>
              </CardHeader>
              <CardContent className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {report.rag_references.map((ref) => (
                  <div key={ref.chunk_id} className="rounded-lg bg-soc-surface border border-soc-border p-3 text-xs space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-emerald-300">{ref.document_title}</span>
                      <span className="font-mono text-[10px] text-soc-subtle">score {ref.score}</span>
                    </div>
                    <div className="text-[10px] text-sky-300 font-mono">
                      {ref.filename} {ref.section_title ? `• ${ref.section_title}` : ""}
                    </div>
                    <p className="text-soc-muted line-clamp-4">{ref.excerpt}</p>
                  </div>
                ))}
              </CardContent>
            </Card>
          )}
        </div>
      )}

      {tab === "agents" && (
        <div className="space-y-3">
          {!latestSession ? (
            <EmptyState
              title="No investigations executed yet"
              description="Click 'Run Multi-Agent Investigation' above to execute all 7 specialist LangGraph agents."
            />
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-soc-muted">
                <span>
                  Session <span className="font-mono text-white">{latestSession.id.slice(0, 8)}</span> • Total duration:{" "}
                  <span className="font-mono text-emerald-400">{latestSession.total_duration_ms}ms</span>
                </span>
                <ModeBadge mode={latestSession.execution_mode} />
              </div>
              {latestSession.agent_executions.map((ae) => (
                <Card key={ae.id}>
                  <CardContent className="p-4 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <span className="w-6 h-6 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-xs font-mono font-bold flex items-center justify-center">
                          {ae.step_order}
                        </span>
                        <span className="text-sm font-semibold text-white">{ae.agent_name}</span>
                        <StatusBadge status={ae.status} />
                        <ModeBadge mode={ae.execution_mode} />
                      </div>
                      <span className="font-mono text-[11px] text-soc-subtle">{ae.duration_ms}ms</span>
                    </div>
                    <p className="text-xs text-soc-muted">{ae.input_summary}</p>
                    {ae.error_message && (
                      <div className="text-[11px] text-yellow-300 bg-yellow-950/30 border border-yellow-500/30 rounded px-2.5 py-1.5">
                        Fallback reason: {ae.error_message}
                      </div>
                    )}
                    <pre className="rounded-lg bg-soc-surface border border-soc-border p-3 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-56">
                      {JSON.stringify(ae.output_data, null, 2)}
                    </pre>
                  </CardContent>
                </Card>
              ))}
            </>
          )}
        </div>
      )}

      {tab === "report" && (
        report ? (
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Evidence-Based SOC Investigation Report</CardTitle>
                <p className="text-[11px] text-soc-subtle mt-0.5">
                  Generated {formatDateTime(report.generated_at)}
                </p>
              </div>
              <ModeBadge mode={report.generation_mode} />
            </CardHeader>
            <CardContent className="space-y-5 text-xs">
              <div>
                <h4 className="text-[11px] uppercase tracking-wider text-emerald-400 font-semibold mb-1.5">
                  Executive Summary
                </h4>
                <p className="text-soc-text leading-relaxed bg-soc-surface p-3.5 rounded-lg border border-soc-border">
                  {report.executive_summary}
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <h4 className="text-[11px] uppercase tracking-wider text-sky-400 font-semibold mb-1.5">
                    Observed Evidence (Facts)
                  </h4>
                  <ul className="space-y-1.5 list-disc list-inside text-soc-muted">
                    {report.observed_evidence.map((ev, i) => (
                      <li key={i} className="font-mono text-[11px] break-words">{ev}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h4 className="text-[11px] uppercase tracking-wider text-yellow-400 font-semibold mb-1.5">
                    Analytical Hypotheses
                  </h4>
                  <ul className="space-y-1.5 list-disc list-inside text-soc-muted">
                    {report.hypotheses.map((h, i) => (
                      <li key={i}>{h}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div>
                <h4 className="text-[11px] uppercase tracking-wider text-soc-subtle font-semibold mb-1.5">
                  Missing Information & Limitations
                </h4>
                <ul className="space-y-1 list-disc list-inside text-soc-muted">
                  {[...report.missing_information, ...report.limitations].map((item, i) => (
                    <li key={i}>{item}</li>
                  ))}
                </ul>
              </div>
            </CardContent>
          </Card>
        ) : (
          <EmptyState
            title="No investigation report yet"
            description="Run the 7-agent workflow to generate an evidence-based SOC report."
          />
        )
      )}

      {tab === "responses" && (
        <div className="space-y-3">
          {responses.length === 0 ? (
            <EmptyState
              title="No response recommendations"
              description="Run the multi-agent investigation to generate human-approval containment proposals."
            />
          ) : (
            responses.map((rec) => (
              <Card key={rec.id}>
                <CardContent className="p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={rec.priority} />
                      <StatusBadge status={rec.status} />
                      {rec.is_destructive && (
                        <span className="text-[10px] font-mono uppercase text-orange-300 bg-orange-500/10 border border-orange-500/30 px-2 py-0.5 rounded">
                          Approval Required
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] text-soc-subtle">target: {rec.target || "n/a"}</span>
                  </div>
                  <div>
                    <h4 className="text-sm font-semibold text-white">{rec.title}</h4>
                    <p className="text-xs text-soc-muted mt-1">{rec.description}</p>
                    <p className="text-[11px] text-sky-300 mt-1.5">Rationale: {rec.rationale}</p>
                  </div>

                  {rec.execution_result && (
                    <div className="rounded-lg bg-soc-surface border border-soc-border p-2.5 text-[11px] text-soc-muted">
                      {rec.execution_result}
                    </div>
                  )}

                  {rec.status === "pending_approval" && canMutate && (
                    <div className="flex flex-col sm:flex-row gap-2 pt-2 border-t border-soc-border">
                      <Input
                        placeholder="Analyst approval/rejection rationale (optional)"
                        value={comments[rec.id] || ""}
                        onChange={(e) => setComments((c) => ({ ...c, [rec.id]: e.target.value }))}
                      />
                      <Button
                        size="sm"
                        disabled={decideMut.isPending}
                        onClick={() => decideMut.mutate({ recId: rec.id, decision: "approved" })}
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" /> Approve (Simulated)
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        disabled={decideMut.isPending}
                        onClick={() => decideMut.mutate({ recId: rec.id, decision: "rejected" })}
                      >
                        <XCircle className="w-3.5 h-3.5" /> Reject
                      </Button>
                    </div>
                  )}
                </CardContent>
              </Card>
            ))
          )}
        </div>
      )}

      {tab === "events" && (
        <Card>
          <CardHeader>
            <CardTitle>Correlated Event Timeline</CardTitle>
            <span className="text-[11px] text-soc-subtle">{incident.events.length} events</span>
          </CardHeader>
          <CardContent className="space-y-3">
            {incident.events.map((ev) => (
              <div key={ev.id} className="flex gap-3 border-l-2 border-emerald-500/40 pl-3.5 py-1 text-xs">
                <div className="space-y-1 flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[11px] text-emerald-400">{formatDateTime(ev.timestamp)}</span>
                    <SeverityBadge severity={ev.severity} />
                    <span className="font-mono text-sky-300">{ev.event_type}</span>
                    <span className="font-mono text-soc-subtle">{ev.status || ""}</span>
                  </div>
                  <p className="text-soc-text">{ev.message}</p>
                  {ev.command_line && (
                    <pre className="rounded bg-soc-surface border border-soc-border px-2.5 py-1.5 font-mono text-[11px] text-orange-300 overflow-x-auto">
                      {ev.command_line}
                    </pre>
                  )}
                  <div className="text-[10px] font-mono text-soc-subtle">
                    src={ev.source_ip || "n/a"} • user={ev.username || "n/a"} • host={ev.hostname || "n/a"} • geo={ev.geo_country || "n/a"}
                  </div>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
};
