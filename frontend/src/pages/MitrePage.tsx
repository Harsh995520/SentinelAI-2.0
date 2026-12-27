import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ExternalLink, Search, Target } from "lucide-react";
import { api } from "@/lib/api";
import { Badge, Card, CardContent, Input, Select } from "@/components/ui/primitives";
import { ErrorBanner, LoadingState, PageHeader } from "@/components/common";

export const MitrePage: React.FC = () => {
  const [tactic, setTactic] = useState("");
  const [search, setSearch] = useState("");

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["mitre", tactic, search],
    queryFn: () => api.listMitreTechniques(tactic || undefined, search || undefined),
  });

  if (isLoading) return <LoadingState label="Loading MITRE ATT&CK catalog..." />;
  if (error || !data) {
    return (
      <ErrorBanner
        message={error instanceof Error ? error.message : "Failed to load MITRE ATT&CK catalog."}
        onRetry={() => refetch()}
      />
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="MITRE ATT&CK Explorer"
        subtitle="Verified Enterprise ATT&CK reference catalog linked to active SentinelAI detections"
      />

      <Card>
        <CardContent className="py-3.5 flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-soc-subtle absolute left-3 top-2.5" />
            <Input
              className="pl-9"
              placeholder="Search technique ID (e.g. T1110), name, or description..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <Select value={tactic} onChange={(e) => setTactic(e.target.value)}>
            <option value="">All Tactics</option>
            {data.tactics.map((t) => (
              <option key={t.id} value={t.name}>
                {t.name}
              </option>
            ))}
          </Select>
          <span className="text-xs font-mono text-soc-subtle">{data.total} techniques</span>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {data.techniques.map((tech) => (
          <Card
            key={tech.technique_id}
            className={tech.incident_count > 0 ? "border-emerald-500/40" : ""}
          >
            <CardContent className="p-4 space-y-2.5 flex flex-col h-full">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <span className="font-mono text-xs font-bold text-sky-300">{tech.technique_id}</span>
                  <h3 className="text-sm font-semibold text-white mt-0.5">{tech.name}</h3>
                </div>
                <Badge tone={tech.incident_count > 0 ? "green" : "default"}>
                  {tech.incident_count} hit{tech.incident_count === 1 ? "" : "s"}
                </Badge>
              </div>

              <div className="flex items-center gap-2 text-[11px] text-soc-subtle">
                <Target className="w-3 h-3 text-emerald-400" />
                <span>{tech.tactic}</span>
                <span>•</span>
                <a
                  href={tech.url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-sky-400 hover:underline inline-flex items-center gap-1"
                >
                  ATT&CK <ExternalLink className="w-3 h-3" />
                </a>
              </div>

              <p className="text-xs text-soc-muted leading-relaxed flex-1">{tech.description}</p>

              <div className="text-[11px] text-soc-subtle bg-soc-surface rounded-lg p-2.5 border border-soc-border">
                <strong className="text-soc-text">Detection:</strong> {tech.detection_guidance}
              </div>

              {tech.observed_incidents.length > 0 && (
                <div className="pt-2 border-t border-soc-border space-y-1">
                  <div className="text-[10px] uppercase tracking-wider text-emerald-400 font-semibold">
                    Observed In
                  </div>
                  {tech.observed_incidents.map((inc) => (
                    <Link
                      key={inc.incident_id}
                      to={`/incidents/${inc.incident_id}`}
                      className="block text-[11px] font-mono text-sky-300 hover:underline truncate"
                    >
                      {inc.incident_code}: {inc.title}
                    </Link>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
};
