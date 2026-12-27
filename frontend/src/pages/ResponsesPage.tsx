import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { CheckCircle2, ShieldAlert, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatDateTime } from "@/lib/utils";
import { Button, Card, CardContent, Input, Select } from "@/components/ui/primitives";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  SeverityBadge,
  StatusBadge,
  SuccessBanner,
} from "@/components/common";

export const ResponsesPage: React.FC = () => {
  const { canMutate } = useAuth();
  const qc = useQueryClient();
  const [statusFilter, setStatusFilter] = useState("");
  const [comments, setComments] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const { data: items = [], isLoading, error, refetch } = useQuery({
    queryKey: ["responses", statusFilter],
    queryFn: () => api.listResponses(statusFilter || undefined),
  });

  const decideMut = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approved" | "rejected" }) =>
      api.decideResponse(id, decision, comments[id] || ""),
    onSuccess: (updated) => {
      setFeedback({
        type: "ok",
        text: `Decision saved: '${updated.title}' is now ${updated.status.replace(/_/g, " ")}.`,
      });
      qc.invalidateQueries({ queryKey: ["responses"] });
      qc.invalidateQueries({ queryKey: ["audit"] });
      qc.invalidateQueries({ queryKey: ["analytics"] });
    },
    onError: (err) => setFeedback({ type: "err", text: err instanceof Error ? err.message : "Failed to save decision." }),
  });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Response Recommendations & Approval Queue"
        subtitle="Human-in-the-loop governance: AI never executes destructive containment actions autonomously"
        actions={
          <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Recommendations</option>
            <option value="pending_approval">Pending Approval</option>
            <option value="approved_simulated">Approved (Simulated)</option>
            <option value="rejected">Rejected</option>
          </Select>
        }
      />

      {feedback && (feedback.type === "ok" ? <SuccessBanner message={feedback.text} /> : <ErrorBanner message={feedback.text} />)}

      {isLoading ? (
        <LoadingState />
      ) : error ? (
        <ErrorBanner message={error instanceof Error ? error.message : "Failed to load recommendations."} onRetry={() => refetch()} />
      ) : items.length === 0 ? (
        <EmptyState
          title="No response recommendations in queue"
          description="Run a multi-agent investigation on any incident to generate containment proposals."
        />
      ) : (
        <div className="space-y-3">
          {items.map((rec) => (
            <Card key={rec.id}>
              <CardContent className="p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={rec.priority} />
                    <StatusBadge status={rec.status} />
                    {rec.incident_code && (
                      <Link
                        to={`/incidents/${rec.incident_id}`}
                        className="font-mono text-xs text-sky-300 hover:underline"
                      >
                        {rec.incident_code}
                      </Link>
                    )}
                    {rec.is_destructive && (
                      <span className="inline-flex items-center gap-1 text-[10px] text-orange-300 bg-orange-500/10 border border-orange-500/30 rounded px-2 py-0.5 uppercase font-mono">
                        <ShieldAlert className="w-3 h-3" /> Requires Human Sign-off
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] font-mono text-soc-subtle">
                    Target: {rec.target || "n/a"} • {formatDateTime(rec.created_at)}
                  </span>
                </div>

                <div>
                  <h3 className="text-sm font-semibold text-white">{rec.title}</h3>
                  <p className="text-xs text-soc-muted mt-1">{rec.description}</p>
                  <p className="text-[11px] text-sky-300 mt-1">Rationale: {rec.rationale}</p>
                </div>

                {rec.execution_result && (
                  <div className="rounded-lg bg-soc-surface border border-soc-border p-3 text-xs text-soc-muted">
                    {rec.execution_result}
                  </div>
                )}

                {rec.status === "pending_approval" && canMutate && (
                  <div className="flex flex-col sm:flex-row gap-2 pt-2 border-t border-soc-border">
                    <Input
                      placeholder="Optional analyst rationale or change ticket ID..."
                      value={comments[rec.id] || ""}
                      onChange={(e) => setComments((c) => ({ ...c, [rec.id]: e.target.value }))}
                    />
                    <Button
                      size="sm"
                      disabled={decideMut.isPending}
                      onClick={() => decideMut.mutate({ id: rec.id, decision: "approved" })}
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Approve (Simulated)
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      disabled={decideMut.isPending}
                      onClick={() => decideMut.mutate({ id: rec.id, decision: "rejected" })}
                    >
                      <XCircle className="w-3.5 h-3.5" /> Reject
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
};
