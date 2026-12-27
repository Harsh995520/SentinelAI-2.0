import React from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Activity,
  AlertOctagon,
  BookOpen,
  Bot,
  CheckSquare,
  Flame,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { formatRelative } from "@/lib/utils";
import { Card, CardContent, CardHeader, CardTitle, Button } from "@/components/ui/primitives";
import { ErrorBanner, LoadingState, PageHeader } from "@/components/common";

export const DashboardPage: React.FC = () => {
  const navigate = useNavigate();
  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ["analytics", "overview"],
    queryFn: api.overview,
    refetchInterval: 30_000,
  });

  if (isLoading) return <LoadingState label="Loading SOC overview telemetry..." />;
  if (error || !data) {
    return (
      <ErrorBanner
        message={error instanceof Error ? error.message : "Failed to load dashboard metrics."}
        onRetry={() => refetch()}
      />
    );
  }

  const kpis = [
    {
      label: "Security Events",
      value: data.total_events.toLocaleString(),
      sub: "Ingested & normalized",
      icon: Activity,
      accent: "text-sky-400 bg-sky-500/10 border-sky-500/20",
      onClick: () => navigate("/events"),
    },
    {
      label: "Active Incidents",
      value: data.active_incidents.toLocaleString(),
      sub: `${data.resolved_incidents} contained/resolved`,
      icon: AlertOctagon,
      accent: "text-yellow-400 bg-yellow-500/10 border-yellow-500/20",
      onClick: () => navigate("/incidents"),
    },
    {
      label: "Critical Incidents",
      value: data.critical_incidents.toLocaleString(),
      sub: `Avg risk ${data.average_risk_score}/100`,
      icon: Flame,
      accent: "text-red-400 bg-red-500/10 border-red-500/20",
      onClick: () => navigate("/incidents?severity=critical"),
    },
    {
      label: "Pending Approvals",
      value: data.pending_approvals.toLocaleString(),
      sub: "Human-in-the-loop queue",
      icon: CheckSquare,
      accent: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
      onClick: () => navigate("/responses"),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Overview"
        subtitle="Real-time threat posture, detection trends, multi-agent activity, and approval queue"
        actions={
          <Button variant="secondary" size="sm" onClick={() => refetch()} disabled={isFetching}>
            <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        }
      />

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {kpis.map(({ label, value, sub, icon: Icon, accent, onClick }) => (
          <Card
            key={label}
            onClick={onClick}
            className="cursor-pointer hover:border-soc-borderBright hover:bg-soc-cardHover/80 transition"
          >
            <CardContent className="flex items-start justify-between">
              <div>
                <p className="text-xs font-medium text-soc-muted">{label}</p>
                <p className="text-2xl font-bold text-white mt-1.5 font-mono">{value}</p>
                <p className="text-[11px] text-soc-subtle mt-1">{sub}</p>
              </div>
              <div className={`p-2.5 rounded-xl border ${accent}`}>
                <Icon className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>7-Day Incident Trend by Severity</CardTitle>
            <span className="text-[11px] text-soc-subtle font-mono">UTC buckets</span>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.incident_trends}>
                <defs>
                  <linearGradient id="critGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="highGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2a44" />
                <XAxis dataKey="date" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{ background: "#0c1220", border: "1px solid #2a3b5e", borderRadius: 8, fontSize: 12 }}
                />
                <Area type="monotone" dataKey="critical" stroke="#ef4444" fill="url(#critGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="high" stroke="#f97316" fill="transparent" strokeWidth={2} />
                <Area type="monotone" dataKey="medium" stroke="#38bdf8" fill="url(#highGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="low" stroke="#10b981" fill="transparent" strokeWidth={1.5} />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Severity Distribution</CardTitle>
            <ShieldAlert className="w-4 h-4 text-soc-subtle" />
          </CardHeader>
          <CardContent className="h-64 flex flex-col">
            <div className="flex-1 min-h-0">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data.severity_distribution}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={52}
                    outerRadius={78}
                    paddingAngle={3}
                  >
                    {data.severity_distribution.map((entry) => (
                      <Cell key={entry.key} fill={entry.color} stroke="none" />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ background: "#0c1220", border: "1px solid #2a3b5e", borderRadius: 8, fontSize: 12 }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="grid grid-cols-2 gap-2 pt-2 text-[11px]">
              {data.severity_distribution.map((item) => (
                <div key={item.key} className="flex items-center justify-between px-2 py-1 rounded bg-soc-surface">
                  <span className="flex items-center gap-1.5 text-soc-muted">
                    <span className="w-2 h-2 rounded-full" style={{ backgroundColor: item.color }} />
                    {item.name}
                  </span>
                  <span className="font-mono font-semibold text-white">{item.value}</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Charts Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <CardHeader>
            <CardTitle>Risk Score Distribution</CardTitle>
            <span className="text-[11px] text-soc-subtle">0–100 scale</span>
          </CardHeader>
          <CardContent className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.risk_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2a44" />
                <XAxis dataKey="bucket" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{ background: "#0c1220", border: "1px solid #2a3b5e", borderRadius: 8, fontSize: 12 }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {data.risk_distribution.map((b, i) => (
                    <Cell
                      key={b.bucket}
                      fill={["#10b981", "#38bdf8", "#f97316", "#ef4444"][i] || "#38bdf8"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Bot className="w-4 h-4 text-emerald-400" />
              LangGraph Agent Execution Status
            </CardTitle>
            <button onClick={() => navigate("/agents")} className="text-[11px] text-emerald-400 hover:underline">
              Open monitor
            </button>
          </CardHeader>
          <CardContent className="space-y-2.5 max-h-56 overflow-y-auto">
            {data.agent_status_summary.map((agent) => (
              <div
                key={agent.agent_name}
                className="flex items-center justify-between gap-3 rounded-lg bg-soc-surface px-3 py-2 border border-soc-border text-xs"
              >
                <span className="font-medium text-soc-text truncate">{agent.agent_name}</span>
                <div className="flex items-center gap-3 shrink-0 font-mono text-[11px]">
                  <span className="text-soc-muted">{agent.runs} runs</span>
                  <span className="text-emerald-400">{agent.llm_runs} llm</span>
                  <span className="text-yellow-400">{agent.fallback_runs} fb</span>
                  <span className="text-sky-400">{agent.avg_duration_ms}ms</span>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Bottom Row: Top Rules & Recent Audit Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <CardHeader>
            <CardTitle>Top Triggered Detection Rules</CardTitle>
            <BookOpen className="w-4 h-4 text-soc-subtle" />
          </CardHeader>
          <CardContent className="space-y-2">
            {data.rule_hits.length === 0 ? (
              <p className="text-xs text-soc-muted">No rules triggered yet.</p>
            ) : (
              data.rule_hits.map((r) => (
                <div key={r.rule_id} className="flex items-center justify-between text-xs py-1.5 border-b border-soc-border/50 last:border-0">
                  <div className="min-w-0">
                    <span className="font-mono text-emerald-400 mr-2">{r.rule_id}</span>
                    <span className="text-soc-text truncate">{r.rule_name}</span>
                  </div>
                  <span className="font-mono font-semibold text-white bg-soc-surface px-2 py-0.5 rounded border border-soc-border">
                    {r.count}
                  </span>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Recent Security & Audit Activity</CardTitle>
            <button onClick={() => navigate("/audit")} className="text-[11px] text-emerald-400 hover:underline">
              View all
            </button>
          </CardHeader>
          <CardContent className="space-y-2 max-h-64 overflow-y-auto">
            {data.recent_activity.map((item) => (
              <div key={item.id} className="flex items-center justify-between gap-2 text-xs py-1.5 border-b border-soc-border/50 last:border-0">
                <div className="min-w-0">
                  <span className="font-mono text-sky-300">{item.action}</span>
                  <div className="text-[11px] text-soc-subtle truncate">by {item.actor_email}</div>
                </div>
                <span className="text-[11px] text-soc-subtle whitespace-nowrap">{formatRelative(item.created_at)}</span>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
};
