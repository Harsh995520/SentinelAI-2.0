import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ArrowRight, Plus, Search, Sparkles, X } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatRelative, riskBarColor, riskColor } from "@/lib/utils";
import { Button, Card, CardContent, Input, Select, Textarea } from "@/components/ui/primitives";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  SeverityBadge,
  StatusBadge,
  SuccessBanner,
} from "@/components/common";

export const IncidentsPage: React.FC = () => {
  const { canMutate } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [urlParams] = useSearchParams();

  const [severity, setSeverity] = useState(urlParams.get("severity") || "");
  const [statusFilter, setStatusFilter] = useState("");
  const [search, setSearch] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [newSev, setNewSev] = useState("high");
  const [srcIp, setSrcIp] = useState("");
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const params = new URLSearchParams({ page: "1", page_size: "100" });
  if (severity) params.set("severity", severity);
  if (statusFilter) params.set("status", statusFilter);
  if (search) params.set("search", search);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["incidents", severity, statusFilter, search],
    queryFn: () => api.listIncidents(params),
  });

  const createMut = useMutation({
    mutationFn: () =>
      api.createIncident({
        title,
        description,
        severity: newSev,
        source_ip: srcIp || undefined,
      }),
    onSuccess: (inc) => {
      setShowCreate(false);
      setTitle("");
      setDescription("");
      setSrcIp("");
      setFeedback({ type: "ok", text: `Created incident ${inc.incident_code}.` });
      qc.invalidateQueries({ queryKey: ["incidents"] });
      qc.invalidateQueries({ queryKey: ["analytics"] });
    },
    onError: (err) => setFeedback({ type: "err", text: err instanceof Error ? err.message : "Failed to create incident." }),
  });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Incident Management"
        subtitle="Correlated security incidents prioritized by deterministic risk score"
        actions={
          canMutate && (
            <Button size="sm" onClick={() => setShowCreate((v) => !v)}>
              <Plus className="w-3.5 h-3.5" />
              New Incident
            </Button>
          )
        }
      />

      {feedback && (feedback.type === "ok" ? <SuccessBanner message={feedback.text} /> : <ErrorBanner message={feedback.text} />)}

      {showCreate && (
        <Card className="border-emerald-500/30">
          <CardContent className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-white">Create Manual Incident</span>
              <button onClick={() => setShowCreate(false)} className="text-soc-muted hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="md:col-span-2">
                <Input placeholder="Incident title" value={title} onChange={(e) => setTitle(e.target.value)} />
              </div>
              <Select value={newSev} onChange={(e) => setNewSev(e.target.value)}>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
            </div>
            <Input placeholder="Source IP (optional)" value={srcIp} onChange={(e) => setSrcIp(e.target.value)} />
            <Textarea
              rows={3}
              placeholder="Observed activity description..."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <Button variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
              <Button size="sm" disabled={title.length < 3 || createMut.isPending} onClick={() => createMut.mutate()}>
                Create Incident
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardContent className="py-3.5 flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-soc-subtle absolute left-3 top-2.5" />
            <Input
              className="pl-9"
              placeholder="Search code, title, source IP, rule..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
          <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="contained">Contained</option>
            <option value="resolved">Resolved</option>
            <option value="closed">Closed</option>
            <option value="false_positive">False Positive</option>
          </Select>
        </CardContent>
      </Card>

      {isLoading ? (
        <LoadingState />
      ) : error ? (
        <ErrorBanner message={error instanceof Error ? error.message : "Failed to load incidents."} onRetry={() => refetch()} />
      ) : !data || data.items.length === 0 ? (
        <EmptyState
          title="No incidents found"
          description="Ingest security events and run the detection engine to generate correlated incidents."
        />
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {data.items.map((inc) => (
            <Card
              key={inc.id}
              onClick={() => navigate(`/incidents/${inc.id}`)}
              className="cursor-pointer hover:border-emerald-500/40 hover:bg-soc-cardHover/60 transition"
            >
              <CardContent className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-emerald-400">{inc.incident_code}</span>
                    <SeverityBadge severity={inc.severity} />
                    <StatusBadge status={inc.status} />
                    {inc.detection_rule_id && (
                      <span className="text-[11px] font-mono text-sky-300 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded">
                        {inc.detection_rule_id}
                      </span>
                    )}
                    {inc.latest_report && (
                      <span className="inline-flex items-center gap-1 text-[10px] text-emerald-300">
                        <Sparkles className="w-3 h-3" /> Report Ready
                      </span>
                    )}
                  </div>
                  <h3 className="text-sm font-semibold text-white">{inc.title}</h3>
                  <div className="flex flex-wrap items-center gap-4 text-[11px] text-soc-muted font-mono">
                    <span>IP: {inc.source_ip || "n/a"}</span>
                    <span>{inc.event_count} events</span>
                    <span>MITRE: {inc.mitre_mappings?.map((m) => m.technique_id).join(", ") || "—"}</span>
                    <span>{formatRelative(inc.last_seen_at || inc.created_at)}</span>
                  </div>
                </div>

                <div className="flex items-center gap-5 shrink-0">
                  <div className="w-28">
                    <div className="flex items-center justify-between text-[11px] mb-1">
                      <span className="text-soc-subtle">Risk</span>
                      <span className={`font-mono font-bold ${riskColor(inc.risk_score)}`}>{inc.risk_score}</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-soc-surface overflow-hidden">
                      <div
                        className={`h-full rounded-full ${riskBarColor(inc.risk_score)}`}
                        style={{ width: `${Math.min(100, inc.risk_score)}%` }}
                      />
                    </div>
                  </div>
                  <Button variant="secondary" size="sm">
                    Investigate <ArrowRight className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
};
