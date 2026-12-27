import React, { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookOpen, FileText, Search, Trash2, Upload } from "lucide-react";
import { api, type KnowledgeSearchResponse } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatDateTime } from "@/lib/utils";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Input, Select } from "@/components/ui/primitives";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  SuccessBanner,
} from "@/components/common";

export const KnowledgePage: React.FC = () => {
  const { canMutate } = useAuth();
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);

  const [query, setQuery] = useState("brute force login containment playbook");
  const [searchResult, setSearchResult] = useState<KnowledgeSearchResponse | null>(null);
  const [docTitle, setDocTitle] = useState("");
  const [category, setCategory] = useState("playbook");
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const { data: docs = [], isLoading, error, refetch } = useQuery({
    queryKey: ["knowledge", "documents"],
    queryFn: () => api.listDocuments(),
  });

  const searchMut = useMutation({
    mutationFn: () => api.searchKnowledge(query, 6),
    onSuccess: (res) => setSearchResult(res),
    onError: (err) => setFeedback({ type: "err", text: err instanceof Error ? err.message : "Search failed." }),
  });

  const uploadMut = useMutation({
    mutationFn: (file: File) => api.uploadDocument(file, docTitle || file.name.replace(/\.[^/.]+$/, ""), category),
    onSuccess: (doc) => {
      setDocTitle("");
      setFeedback({
        type: "ok",
        text: `Indexed '${doc.title}' into ${doc.chunk_count} searchable chunks using ${doc.embedding_backend}.`,
      });
      qc.invalidateQueries({ queryKey: ["knowledge"] });
      qc.invalidateQueries({ queryKey: ["analytics"] });
    },
    onError: (err) => setFeedback({ type: "err", text: err instanceof Error ? err.message : "Upload failed." }),
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => api.deleteDocument(id),
    onSuccess: () => {
      setFeedback({ type: "ok", text: "Document removed from knowledge base." });
      qc.invalidateQueries({ queryKey: ["knowledge"] });
    },
    onError: (err) => setFeedback({ type: "err", text: err instanceof Error ? err.message : "Delete failed." }),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Knowledge Base & RAG Search"
        subtitle="Upload TXT, Markdown, or PDF playbooks and run grounded semantic retrieval with source citations"
      />

      {feedback && (feedback.type === "ok" ? <SuccessBanner message={feedback.text} /> : <ErrorBanner message={feedback.text} />)}

      {/* Semantic Search */}
      <Card className="border-sky-500/30">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Search className="w-4 h-4 text-sky-400" />
            Semantic Knowledge Retrieval (RAG)
          </CardTitle>
          {searchResult && <Badge tone="blue">{searchResult.embedding_backend}</Badge>}
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (query.trim().length >= 2) searchMut.mutate();
            }}
            className="flex flex-col sm:flex-row gap-2"
          >
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Ask about playbooks, containment steps, PowerShell triage..."
            />
            <Button type="submit" disabled={searchMut.isPending || query.trim().length < 2}>
              <Search className="w-4 h-4" />
              {searchMut.isPending ? "Searching..." : "Search Playbooks"}
            </Button>
          </form>

          {searchResult && (
            <div className="space-y-3 pt-2">
              <div className="text-[11px] text-soc-subtle font-mono">
                Searched {searchResult.total_chunks_indexed} chunks • {searchResult.results.length} grounded match(es)
              </div>
              {searchResult.results.length === 0 ? (
                <p className="text-xs text-soc-muted">No passages matched that query.</p>
              ) : (
                searchResult.results.map((hit) => (
                  <div key={hit.chunk_id} className="rounded-lg bg-soc-surface border border-soc-border p-3.5 text-xs space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-emerald-300">{hit.document_title}</span>
                      <span className="font-mono text-[10px] text-sky-300 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded">
                        similarity {hit.score.toFixed(3)}
                      </span>
                    </div>
                    <div className="text-[10px] font-mono text-soc-subtle">
                      Source: {hit.filename} {hit.section_title ? `• Section: ${hit.section_title}` : ""}
                    </div>
                    <p className="text-soc-text leading-relaxed whitespace-pre-wrap">{hit.excerpt}</p>
                  </div>
                ))
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Upload */}
      {canMutate && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Upload className="w-4 h-4 text-emerald-400" />
              Ingest Security Document
            </CardTitle>
            <span className="text-[11px] text-soc-subtle">Accepted: .txt, .md, .pdf (max 10 MB)</span>
          </CardHeader>
          <CardContent className="flex flex-col md:flex-row gap-3">
            <Input
              placeholder="Document title (optional)"
              value={docTitle}
              onChange={(e) => setDocTitle(e.target.value)}
            />
            <Select value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="playbook">Playbook</option>
              <option value="policy">Policy</option>
              <option value="runbook">Runbook</option>
              <option value="threat_report">Threat Report</option>
            </Select>
            <input
              ref={fileRef}
              type="file"
              accept=".txt,.md,.markdown,.pdf"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) uploadMut.mutate(f);
                e.target.value = "";
              }}
            />
            <Button onClick={() => fileRef.current?.click()} disabled={uploadMut.isPending} className="shrink-0">
              <Upload className="w-4 h-4" />
              {uploadMut.isPending ? "Indexing..." : "Choose & Index File"}
            </Button>
          </CardContent>
        </Card>
      )}

      {/* Document List */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-emerald-400" />
            Indexed Knowledge Documents ({docs.length})
          </CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <LoadingState />
          ) : error ? (
            <ErrorBanner message={error instanceof Error ? error.message : "Failed to load documents."} onRetry={() => refetch()} />
          ) : docs.length === 0 ? (
            <EmptyState title="No documents indexed" description="Upload a TXT, MD, or PDF security playbook to enable RAG citations." />
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {docs.map((doc) => (
                <div key={doc.id} className="rounded-lg bg-soc-surface border border-soc-border p-3.5 flex items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <FileText className="w-4 h-4 text-sky-400 shrink-0" />
                      <span className="text-sm font-semibold text-white truncate">{doc.title}</span>
                    </div>
                    <div className="text-[11px] font-mono text-soc-subtle">
                      {doc.filename} • {doc.file_type.toUpperCase()} • {doc.chunk_count} chunks • {doc.embedding_backend}
                    </div>
                    <div className="text-[10px] text-soc-subtle">{formatDateTime(doc.created_at)}</div>
                  </div>
                  {canMutate && (
                    <button
                      onClick={() => deleteMut.mutate(doc.id)}
                      className="p-1.5 rounded text-soc-subtle hover:text-red-400 hover:bg-red-950/30 transition"
                      title="Delete document"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
