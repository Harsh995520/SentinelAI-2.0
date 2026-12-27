import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { InvestigationPage } from "@/pages/InvestigationPage";
import { AuthProvider } from "@/lib/auth";

describe("InvestigationPage", () => {
  it("renders incident details, MITRE mapping, and fallback transparency banner", async () => {
    const mockIncident = {
      id: "inc-1",
      incident_code: "INC-2026-0001",
      title: "Encoded PowerShell on ws-fin-09",
      description: "Detected encoded command execution",
      severity: "critical",
      status: "investigating",
      risk_score: 88.5,
      risk_breakdown: { severity_base: 84 },
      confidence: 0.9,
      detection_rule_id: "RULE-SP-008",
      detection_rule_name: "Suspicious Process Execution",
      detection_explanation: "Matched encoded PowerShell regex.",
      source_ip: "10.20.4.19",
      affected_users: ["alice.morgan"],
      affected_hosts: ["ws-fin-09"],
      evidence: [],
      mitre_mappings: [
        {
          technique_id: "T1059.001",
          name: "PowerShell",
          tactic: "Execution",
          description: "PowerShell execution",
          url: "https://attack.mitre.org/techniques/T1059/001/",
          reason: "Encoded flag observed",
          confidence: "high",
        },
      ],
      latest_report: {
        generated_at: "2026-12-27T10:00:00Z",
        incident_code: "INC-2026-0001",
        title: "Encoded PowerShell on ws-fin-09",
        generation_mode: "deterministic_fallback",
        executive_summary: "Deterministic synthesis completed.",
        observed_evidence: ["powershell.exe -enc"],
        hypotheses: ["Possible payload staging"],
        missing_information: ["Parent process hash"],
        mitre_mappings: [],
        rag_references: [],
        risk_assessment: {},
        recommendations: [],
        limitations: ["No LLM configured"],
        fallback_reason: "LLM_API_KEY is not configured.",
      },
      event_count: 1,
      events: [],
      recommendation_count: 1,
      investigation_count: 1,
      created_at: "2026-12-27T10:00:00Z",
      updated_at: "2026-12-27T10:00:00Z",
    };

    const mockSessions = [
      {
        id: "sess-1",
        incident_id: "inc-1",
        status: "completed",
        execution_mode: "deterministic_fallback",
        llm_fallback_reason: "LLM_API_KEY is not configured.",
        summary: "Deterministic synthesis completed.",
        total_duration_ms: 42,
        started_at: "2026-12-27T10:00:00Z",
        agent_executions: [],
      },
    ];

    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url.includes("/investigations")) {
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => mockSessions };
        }
        if (url.includes("/responses")) {
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => [] };
        }
        if (url.includes("/incidents/inc-1")) {
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => mockIncident };
        }
        return { ok: false, status: 404, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ detail: "Not found" }) };
      }),
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <MemoryRouter initialEntries={["/incidents/inc-1"]}>
            <Routes>
              <Route path="/incidents/:id" element={<InvestigationPage />} />
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("Encoded PowerShell on ws-fin-09")).toBeInTheDocument();
    });
    expect(screen.getByText("T1059.001")).toBeInTheDocument();
    expect(screen.getByText(/Deterministic Fallback Active:/i)).toBeInTheDocument();
  });
});
