import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/utils";
import { Badge, Button, Card, CardContent, Input } from "@/components/ui/primitives";
import { EmptyState, ErrorBanner, LoadingState, PageHeader } from "@/components/common";

export const AuditLogsPage: React.FC = () => {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);

  const params = new URLSearchParams({ page: String(page), page_size: "30" });
  if (search) params.set("search", search);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["audit", page, search],
    queryFn: () => api.listAuditLogs(params),
  });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Audit Logs"
        subtitle="Immutable record of authentication, ingestion, investigations, approvals, and configuration changes"
      />

      <Card>
        <CardContent className="py-3.5 flex items-center gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-soc-subtle absolute left-3 top-2.5" />
            <Input
              className="pl-9"
              placeholder="Search actor, action, resource..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </div>
          <span className="text-xs font-mono text-soc-subtle">{data ? `${data.total} entries` : ""}</span>
        </CardContent>
      </Card>

      {isLoading ? (
        <LoadingState />
      ) : error ? (
        <ErrorBanner message={error instanceof Error ? error.message : "Failed to load audit logs."} onRetry={() => refetch()} />
      ) : !data || data.items.length === 0 ? (
        <EmptyState title="No audit logs found" description="Try clearing the search query." />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-soc-surface text-soc-subtle uppercase text-[10px] border-b border-soc-border">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Resource</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border/60">
                {data.items.map((log) => (
                  <tr key={log.id} className="hover:bg-soc-cardHover/50">
                    <td className="px-4 py-3 font-mono text-[11px] text-soc-muted whitespace-nowrap">
                      {formatDateTime(log.created_at)}
                    </td>
                    <td className="px-4 py-3">
                      <div className="text-white">{log.actor_email}</div>
                      <div className="text-[10px] text-soc-subtle uppercase">{log.actor_role}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-sky-300">{log.action}</td>
                    <td className="px-4 py-3 font-mono text-soc-muted">{log.resource_type}</td>
                    <td className="px-4 py-3">
                      <Badge tone={log.status === "success" ? "green" : "red"}>{log.status}</Badge>
                    </td>
                    <td className="px-4 py-3 font-mono text-[10px] text-soc-subtle max-w-xs truncate">
                      {JSON.stringify(log.details)}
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
