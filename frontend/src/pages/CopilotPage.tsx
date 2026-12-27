import React, { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Bot, Loader2, Send, Sparkles, Wrench } from "lucide-react";
import { api, type CopilotResponse } from "@/lib/api";
import { Badge, Button, Card, CardContent, Input } from "@/components/ui/primitives";
import { ErrorBanner, ModeBadge, PageHeader } from "@/components/common";

interface ChatMessage {
  role: "user" | "assistant";
  content: string;
  meta?: CopilotResponse;
}

const STARTER_PROMPTS = [
  "Summarize our current critical incidents and risk posture",
  "What does our brute force playbook recommend for containment?",
  "Explain MITRE T1110.003 and show matching incidents",
  "List recent failed login events and pending approvals",
];

export const CopilotPage: React.FC = () => {
  const [input, setInput] = useState("");
  const [preferLlm, setPreferLlm] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: "assistant",
      content:
        "I am the **SentinelAI 2.0 SOC Copilot** — a LangGraph tool-calling agent connected to live incidents, security events, the verified MITRE ATT&CK catalog, and your RAG playbooks. Ask a question or pick a quick prompt below.",
    },
  ]);

  const askMut = useMutation({
    mutationFn: (question: string) => api.askCopilot(question, preferLlm),
    onSuccess: (res) => {
      setError(null);
      setMessages((prev) => [...prev, { role: "assistant", content: res.answer, meta: res }]);
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Copilot query failed."),
  });

  const submitQuestion = (q: string) => {
    const cleaned = q.trim();
    if (cleaned.length < 2 || askMut.isPending) return;
    setMessages((prev) => [...prev, { role: "user", content: cleaned }]);
    setInput("");
    askMut.mutate(cleaned);
  };

  return (
    <div className="space-y-5 flex flex-col min-h-[calc(100vh-8rem)]">
      <PageHeader
        title="AI SOC Copilot Agent"
        subtitle="Interactive read-only LangGraph agent querying live incidents, events, RAG playbooks, and MITRE ATT&CK"
        actions={
          <label className="flex items-center gap-2 text-xs text-soc-muted bg-soc-card border border-soc-border rounded-lg px-3 py-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={preferLlm}
              onChange={(e) => setPreferLlm(e.target.checked)}
              className="accent-emerald-500"
            />
            Prefer live LLM
          </label>
        }
      />

      {error && <ErrorBanner message={error} />}

      <Card className="flex-1 flex flex-col overflow-hidden">
        <CardContent className="flex-1 overflow-y-auto space-y-4 max-h-[60vh]">
          {messages.map((m, idx) => (
            <div key={idx} className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}>
              <div
                className={`max-w-3xl rounded-2xl px-4 py-3 text-xs leading-relaxed space-y-2.5 ${
                  m.role === "user"
                    ? "bg-emerald-600/20 border border-emerald-500/40 text-emerald-50"
                    : "bg-soc-surface border border-soc-border text-soc-text"
                }`}
              >
                {m.role === "assistant" && (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-400">
                      <Bot className="w-3.5 h-3.5" /> SOC Copilot
                    </span>
                    {m.meta && <ModeBadge mode={m.meta.execution_mode} />}
                    {m.meta && (
                      <span className="font-mono text-[10px] text-soc-subtle">{m.meta.duration_ms}ms</span>
                    )}
                  </div>
                )}

                <div className="whitespace-pre-wrap">{m.content}</div>

                {m.meta?.fallback_reason && m.meta.execution_mode !== "llm" && (
                  <div className="text-[10px] text-yellow-300 bg-yellow-950/30 border border-yellow-500/25 rounded-lg px-2.5 py-1.5">
                    Fallback reason: {m.meta.fallback_reason}
                  </div>
                )}

                {m.meta && m.meta.tool_trace.length > 0 && (
                  <div className="pt-2 border-t border-soc-border/70 space-y-1.5">
                    <div className="text-[10px] uppercase tracking-wider text-soc-subtle flex items-center gap-1">
                      <Wrench className="w-3 h-3" /> Tools Executed
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {m.meta.tool_trace.map((t, ti) => (
                        <Badge key={ti} tone="blue" className="normal-case font-mono text-[10px]">
                          {t.tool} ({t.duration_ms}ms)
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}

                {m.meta && m.meta.citations.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {m.meta.citations.map((c, ci) => (
                      <span
                        key={ci}
                        className="text-[10px] font-mono bg-soc-card border border-soc-borderBright px-2 py-0.5 rounded text-sky-300"
                        title={c.detail}
                      >
                        [{c.type}] {c.label}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))}

          {askMut.isPending && (
            <div className="flex items-center gap-2 text-xs text-soc-muted pl-2">
              <Loader2 className="w-4 h-4 animate-spin text-emerald-400" />
              Routing question to SOC tools & synthesizing answer...
            </div>
          )}
        </CardContent>

        <div className="border-t border-soc-border p-4 space-y-3 bg-soc-surface/60">
          <div className="flex flex-wrap gap-2">
            {STARTER_PROMPTS.map((prompt) => (
              <button
                key={prompt}
                type="button"
                onClick={() => submitQuestion(prompt)}
                className="inline-flex items-center gap-1 text-[11px] rounded-full border border-soc-borderBright bg-soc-card hover:bg-soc-cardHover hover:border-emerald-500/40 px-3 py-1 text-soc-muted hover:text-white transition"
              >
                <Sparkles className="w-3 h-3 text-emerald-400" />
                {prompt}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              submitQuestion(input);
            }}
            className="flex gap-2"
          >
            <Input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about incidents, brute-force attacks, playbooks, MITRE IDs, or pending approvals..."
            />
            <Button type="submit" disabled={askMut.isPending || input.trim().length < 2}>
              <Send className="w-4 h-4" />
              Ask Agent
            </Button>
          </form>
        </div>
      </Card>
    </div>
  );
};
