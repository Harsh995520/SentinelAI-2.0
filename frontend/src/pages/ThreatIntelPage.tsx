import React from "react";
import { useQuery } from "@tanstack/react-query";
import { Globe, Radio, ShieldAlert } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "@/lib/api";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/primitives";
import { ErrorBanner, LoadingState, PageHeader } from "@/components/common";

export const ThreatIntelPage: React.FC = () => {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["analytics", "overview"],
    queryFn: api.overview,
  });

  if (isLoading) return <LoadingState label="Aggregating threat intelligence telemetry..." />;
  if (error || !data) {
    return (
      <ErrorBanner
        message={error instanceof Error ? error.message : "Failed to load threat intelligence."}
        onRetry={() => refetch()}
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence"
        subtitle="Observed source IP behavior, authentication failure hotspots, and detection rule telemetry"
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-sky-400" />
              Most Active Source IP Addresses
            </CardTitle>
          </CardHeader>
          <CardContent className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.top_source_ips} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2a44" />
                <XAxis type="number" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis type="category" dataKey="source_ip" width={115} stroke="#94a3b8" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{ background: "#0c1220", border: "1px solid #2a3b5e", borderRadius: 8, fontSize: 12 }}
                />
                <Bar dataKey="count" name="Total Events" fill="#38bdf8" radius={[0, 4, 4, 0]} />
                <Bar dataKey="failed" name="Failed Auth" fill="#ef4444" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-orange-400" />
              Detection Rule Hit Frequency
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {data.rule_hits.map((r) => (
              <div key={r.rule_id} className="rounded-lg bg-soc-surface border border-soc-border p-3 flex items-center justify-between text-xs">
                <div>
                  <div className="font-mono text-emerald-400 font-semibold">{r.rule_id}</div>
                  <div className="text-soc-text mt-0.5">{r.rule_name}</div>
                </div>
                <span className="font-mono text-sm font-bold text-white bg-soc-card px-2.5 py-1 rounded border border-soc-borderBright">
                  {r.count}
                </span>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Radio className="w-4 h-4 text-emerald-400" />
            Source IP Indicator Table (Local Telemetry)
          </CardTitle>
        </CardHeader>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-soc-surface text-soc-subtle uppercase text-[10px] border-b border-soc-border">
              <tr>
                <th className="px-4 py-3">Source IP</th>
                <th className="px-4 py-3">Total Events</th>
                <th className="px-4 py-3">Failed Events</th>
                <th className="px-4 py-3">High / Critical</th>
                <th className="px-4 py-3">Scope</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border/60">
              {data.top_source_ips.map((ip) => {
                const isPrivate = ip.source_ip.startsWith("10.") || ip.source_ip.startsWith("192.168.") || ip.source_ip.startsWith("127.");
                return (
                  <tr key={ip.source_ip} className="hover:bg-soc-cardHover/50">
                    <td className="px-4 py-3 font-mono text-sky-300 font-medium">{ip.source_ip}</td>
                    <td className="px-4 py-3 font-mono text-white">{ip.count}</td>
                    <td className="px-4 py-3 font-mono text-red-400">{ip.failed}</td>
                    <td className="px-4 py-3 font-mono text-orange-400">{ip.high_sev}</td>
                    <td className="px-4 py-3 text-soc-muted">{isPrivate ? "Internal RFC1918" : "External / Public"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
};
