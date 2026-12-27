import React from "react";
import { AlertTriangle, CheckCircle2, Cpu, Database, Loader2, ShieldAlert, Sparkles } from "lucide-react";
import { Badge } from "@/components/ui/primitives";

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const s = (severity || "low").toLowerCase();
  const tone = s === "critical" ? "red" : s === "high" ? "orange" : s === "medium" ? "yellow" : "green";
  return <Badge tone={tone}>{s}</Badge>;
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const s = (status || "open").toLowerCase();
  const tone =
    s === "open" || s === "pending_approval"
      ? "yellow"
      : s === "investigating" || s === "running"
        ? "blue"
        : s === "contained" || s === "resolved" || s === "completed" || s === "approved_simulated" || s === "closed"
          ? "green"
          : s === "rejected" || s === "failed"
            ? "red"
            : "default";
  return <Badge tone={tone}>{s.replace(/_/g, " ")}</Badge>;
};

export const ModeBadge: React.FC<{ mode: string }> = ({ mode }) => {
  const m = (mode || "deterministic_fallback").toLowerCase();
  if (m === "llm" || m === "llm_ready") {
    return (
      <Badge tone="green">
        <Sparkles className="w-3 h-3" /> LLM Powered
      </Badge>
    );
  }
  if (m === "retrieval") {
    return (
      <Badge tone="blue">
        <Database className="w-3 h-3" /> RAG Retrieval
      </Badge>
    );
  }
  if (m === "deterministic") {
    return (
      <Badge tone="blue">
        <Cpu className="w-3 h-3" /> Deterministic
      </Badge>
    );
  }
  return (
    <Badge tone="yellow">
      <Cpu className="w-3 h-3" /> Deterministic Fallback
    </Badge>
  );
};

export const LoadingState: React.FC<{ label?: string }> = ({ label = "Loading security telemetry..." }) => (
  <div className="flex flex-col items-center justify-center py-16 text-soc-muted gap-3">
    <Loader2 className="w-6 h-6 animate-spin text-emerald-400" />
    <span className="text-sm">{label}</span>
  </div>
);

export const ErrorBanner: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div className="rounded-xl border border-red-500/40 bg-red-950/30 px-4 py-3 text-sm text-red-200 flex items-start justify-between gap-3">
    <div className="flex items-start gap-2.5">
      <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
      <span>{message}</span>
    </div>
    {onRetry && (
      <button onClick={onRetry} className="text-xs font-medium underline hover:text-white shrink-0">
        Retry
      </button>
    )}
  </div>
);

export const SuccessBanner: React.FC<{ message: string }> = ({ message }) => (
  <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/30 px-4 py-3 text-sm text-emerald-200 flex items-center gap-2.5">
    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
    <span>{message}</span>
  </div>
);

export const EmptyState: React.FC<{ title: string; description: string; action?: React.ReactNode }> = ({
  title,
  description,
  action,
}) => (
  <div className="flex flex-col items-center justify-center py-14 px-6 text-center rounded-xl border border-dashed border-soc-borderBright bg-soc-surface/40">
    <ShieldAlert className="w-9 h-9 text-soc-subtle mb-3" />
    <h4 className="text-sm font-semibold text-soc-text">{title}</h4>
    <p className="text-xs text-soc-muted mt-1 max-w-md">{description}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);

export const PageHeader: React.FC<{
  title: string;
  subtitle: string;
  actions?: React.ReactNode;
}> = ({ title, subtitle, actions }) => (
  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-6">
    <div>
      <h1 className="text-xl font-bold tracking-tight text-white">{title}</h1>
      <p className="text-xs text-soc-muted mt-0.5">{subtitle}</p>
    </div>
    {actions && <div className="flex items-center gap-2 flex-wrap">{actions}</div>}
  </div>
);
