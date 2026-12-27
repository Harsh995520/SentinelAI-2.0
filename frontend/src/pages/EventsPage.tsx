import React, { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Plus, Play, Search, Upload, X } from "lucide-react";
import { api, type IngestResult } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatDateTime } from "@/lib/utils";
import { Button, Card, CardContent, Input, Select, Textarea } from "@/components/ui/primitives";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  SeverityBadge,
  SuccessBanner,
} from "@/components/common";

export const EventsPage: React.FC = () => {
  const { canMutate } = useAuth();
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);

  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(1);
  const [banner, setBanner] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [showIngest, setShowIngest] = useState(false);
  const [rawJson, setRawJson] = useState(
    JSON.stringify(
      {
        source: "api-test",
        event_type: "ssh_login",
        severity: "high",
        source_ip: "203.0.113.55",
        username: "admin",
        hostname: "prod-ssh-01",
        action: "login",
        status: "failed",
        message: "Failed password for admin via manual API ingestion",
      },
      null,
      2,
    ),
  );

  const params = new URLSearchParams({ page: String(page), page_size: "25" });
  if (search) params.set("search", search);
  if (severity) params.set("severity", severity);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["events", page, search, severity],
    queryFn: () => api.listEvents(params),
  });

  const handleIngestSummary = (res: IngestResult) => {
    setBanner({
      type: "ok",
      text: `Ingested ${res.ingested_count} event(s), skipped ${res.duplicate_count} duplicate(s), rejected ${res.rejected_count}. Detection created ${res.incidents_created} and updated ${res.incidents_updated} incident(s).`,
    });
    qc.invalidateQueries({ queryKey: ["events"] });
    qc.invalidateQueries({ queryKey: ["incidents"] });
    qc.invalidateQueries({ queryKey: ["analytics"] });
  };

  const uploadMut = useMutation({
    mutationFn: (file: File) => api.uploadEvents(file),
    onSuccess: handleIngestSummary,
    onError: (err) => setBanner({ type: "err", text: err instanceof Error ? err.message : "Upload failed." }),
  });

  const jsonMut = useMutation({
    mutationFn: async () => {
      const parsed = JSON.parse(rawJson);
      return api.ingestEvent(parsed);
    },
    onSuccess: (res) => {
      handleIngestSummary(res);
      setShowIngest(false);
    },
    onError: (err) => setBanner({ type: "err", text: err instanceof Error ? err.message : "Invalid JSON or API error." }),
  });

  const detectMut = useMutation({
    mutationFn: () => api.runDetection(),
    onSuccess: (res) => {
      setBanner({
        type: "ok",
        text: `Detection scan complete: ${res.incidents_created} incident(s) created, ${res.incidents_updated} updated.`,
      });
      qc.invalidateQueries({ queryKey: ["incidents"] });
      qc.invalidateQueries({ queryKey: ["events"] });
      qc.invalidateQueries({ queryKey: ["analytics"] });
    },
    onError: (err) => setBanner({ type: "err", text: err instanceof Error ? err.message : "Detection scan failed." }),
  });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Event Explorer"
        subtitle="Ingest CSV, JSON, or API telemetry and correlate threats deterministically"
        actions={
          canMutate && (
            <>
              <input
                ref={fileRef}
                type="file"
                accept=".csv,.json"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) uploadMut.mutate(f);
                  e.target.value = "";
                }}
              />
              <Button variant="secondary" size="sm" onClick={() => fileRef.current?.click()} disabled={uploadMut.isPending}>
                <Upload className="w-3.5 h-3.5" />
                {uploadMut.isPending ? "Uploading..." : "Upload CSV / JSON"}
              </Button>
              <Button variant="secondary" size="sm" onClick={() => setShowIngest((v) => !v)}>
                <Plus className="w-3.5 h-3.5" />
                Ingest JSON
              </Button>
              <Button size="sm" onClick={() => detectMut.mutate()} disabled={detectMut.isPending}>
                <Play className="w-3.5 h-3.5" />
                {detectMut.isPending ? "Scanning..." : "Run Detection"}
              </Button>
            </>
          )
        }
      />

      {banner && (banner.type === "ok" ? <SuccessBanner message={banner.text} /> : <ErrorBanner message={banner.text} />)}

      {showIngest && (
        <Card className="border-emerald-500/30">
          <CardContent className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-white">Ingest Single Event or Array (JSON)</span>
              <button onClick={() => setShowIngest(false)} className="text-soc-muted hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <Textarea
              rows={8}
              className="font-mono text-xs"
              value={rawJson}
              onChange={(e) => setRawJson(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <Button variant="ghost" size="sm" onClick={() => setShowIngest(false)}>
                Cancel
              </Button>
              <Button size="sm" onClick={() => jsonMut.mutate()} disabled={jsonMut.isPending}>
                {jsonMut.isPending ? "Ingesting..." : "Send to Pipeline"}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Filters */}
      <Card>
        <CardContent className="py-3.5 flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-soc-subtle absolute left-3 top-2.5" />
            <Input
              className="pl-9"
              placeholder="Search IP, user, host, command line, message..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </div>
          <Select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
          <span className="text-xs text-soc-subtle font-mono">{data ? `${data.total} total` : ""}</span>
        </CardContent>
      </Card>

      {isLoading ? (
        <LoadingState />
      ) : error ? (
        <ErrorBanner message={error instanceof Error ? error.message : "Failed to fetch events."} onRetry={() => refetch()} />
      ) : !data || data.items.length === 0 ? (
        <EmptyState
          title="No security events matched"
          description="Try clearing filters or upload a CSV/JSON log batch to populate telemetry."
        />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-soc-surface text-soc-subtle uppercase tracking-wider text-[10px] border-b border-soc-border">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Source IP</th>
                  <th className="px-4 py-3">User / Host</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Message</th>
                  <th className="px-4 py-3">Incident</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border/60">
                {data.items.map((ev) => (
                  <tr key={ev.id} className="hover:bg-soc-cardHover/50 transition">
                    <td className="px-4 py-3 font-mono text-[11px] text-soc-muted whitespace-nowrap">
                      {formatDateTime(ev.timestamp)}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="px-4 py-3 font-mono text-sky-300">{ev.event_type}</td>
                    <td className="px-4 py-3 font-mono text-soc-text">{ev.source_ip || "—"}</td>
                    <td className="px-4 py-3 text-soc-muted">
                      <div>{ev.username || "—"}</div>
                      <div className="text-[10px] text-soc-subtle font-mono">{ev.hostname || ""}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-soc-muted">{ev.status || "—"}</td>
                    <td className="px-4 py-3 max-w-xs truncate text-soc-text" title={ev.command_line || ev.message}>
                      {ev.message}
                    </td>
                    <td className="px-4 py-3">
                      {ev.incident_id ? (
                        <Link
                          to={`/incidents/${ev.incident_id}`}
                          className="text-emerald-400 hover:underline font-mono text-[11px]"
                        >
                          View
                        </Link>
                      ) : (
                        <span className="text-soc-subtle">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="px-4 py-3 border-t border-soc-border flex items-center justify-between text-xs text-soc-muted">
            <span>
              Page {page} of {Math.max(1, Math.ceil(data.total / data.page_size))}
            </span>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                Prev
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={page * data.page_size >= data.total}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
};
