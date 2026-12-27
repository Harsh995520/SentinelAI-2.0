export interface User {
  id: string;
  email: string;
  full_name: string;
  role: "admin" | "analyst" | "viewer" | string;
  is_active: boolean;
  last_login_at?: string | null;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: User;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  source: string;
  event_type: string;
  severity: "low" | "medium" | "high" | "critical";
  source_ip?: string | null;
  dest_ip?: string | null;
  username?: string | null;
  hostname?: string | null;
  action?: string | null;
  status?: string | null;
  process_name?: string | null;
  command_line?: string | null;
  geo_country?: string | null;
  resource?: string | null;
  message: string;
  incident_id?: string | null;
  created_at: string;
}

export interface EventListResponse {
  items: SecurityEvent[];
  total: number;
  page: number;
  page_size: number;
}

export interface IngestResult {
  ingested_count: number;
  duplicate_count: number;
  rejected_count: number;
  errors: string[];
  incidents_created: number;
  incidents_updated: number;
  incident_ids: string[];
}

export interface MitreMapping {
  technique_id: string;
  name: string;
  tactic: string;
  tactic_id?: string;
  description: string;
  url: string;
  reason: string;
  confidence: string;
  verified_in_catalog?: boolean;
}

export interface Incident {
  id: string;
  incident_code: string;
  title: string;
  description: string;
  severity: "low" | "medium" | "high" | "critical";
  status: string;
  risk_score: number;
  risk_breakdown: Record<string, number>;
  confidence: number;
  detection_rule_id?: string | null;
  detection_rule_name?: string | null;
  detection_explanation: string;
  source_ip?: string | null;
  affected_users: string[];
  affected_hosts: string[];
  evidence: Array<Record<string, unknown>>;
  mitre_mappings: MitreMapping[];
  latest_report?: InvestigationReport | null;
  event_count: number;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends Incident {
  events: SecurityEvent[];
  recommendation_count: number;
  investigation_count: number;
}

export interface IncidentListResponse {
  items: Incident[];
  total: number;
  page: number;
  page_size: number;
}

export interface AgentExecution {
  id: string;
  session_id: string;
  incident_id: string;
  agent_name: string;
  step_order: number;
  status: string;
  execution_mode: "llm" | "deterministic_fallback" | "deterministic" | "retrieval" | string;
  input_summary: string;
  output_data: Record<string, unknown>;
  error_message?: string | null;
  duration_ms: number;
  started_at: string;
  completed_at?: string | null;
}

export interface InvestigationReport {
  generated_at: string;
  incident_code: string;
  title: string;
  generation_mode: "llm" | "deterministic_fallback" | string;
  llm_provider?: string | null;
  llm_model?: string | null;
  executive_summary: string;
  observed_evidence: string[];
  hypotheses: string[];
  missing_information: string[];
  mitre_mappings: MitreMapping[];
  rag_references: KnowledgeSearchHit[];
  risk_assessment: Record<string, unknown>;
  recommendations: Array<Record<string, unknown>>;
  limitations: string[];
  fallback_reason?: string | null;
}

export interface InvestigationSession {
  id: string;
  incident_id: string;
  triggered_by?: string | null;
  status: string;
  execution_mode: string;
  llm_provider?: string | null;
  llm_model?: string | null;
  llm_fallback_reason?: string | null;
  summary: string;
  final_report?: InvestigationReport | null;
  total_duration_ms: number;
  started_at: string;
  completed_at?: string | null;
  agent_executions: AgentExecution[];
}

export interface KnowledgeDocument {
  id: string;
  title: string;
  filename: string;
  file_type: string;
  category: string;
  content_hash: string;
  char_count: number;
  chunk_count: number;
  embedding_backend: string;
  created_at: string;
}

export interface KnowledgeSearchHit {
  chunk_id: string;
  document_id: string;
  document_title: string;
  filename: string;
  category: string;
  section_title?: string | null;
  excerpt: string;
  score: number;
  embedding_backend: string;
}

export interface KnowledgeSearchResponse {
  query: string;
  embedding_backend: string;
  total_chunks_indexed: number;
  results: KnowledgeSearchHit[];
}

export interface ApprovalRecord {
  id: string;
  recommendation_id: string;
  incident_id: string;
  decided_by_email: string;
  decision: string;
  comment: string;
  simulated_execution: boolean;
  created_at: string;
}

export interface ResponseRecommendation {
  id: string;
  incident_id: string;
  incident_code?: string | null;
  incident_title?: string | null;
  session_id?: string | null;
  action_type: string;
  title: string;
  description: string;
  rationale: string;
  priority: "low" | "medium" | "high" | "critical";
  target?: string | null;
  requires_approval: boolean;
  is_destructive: boolean;
  status: string;
  execution_result?: string | null;
  created_at: string;
  updated_at: string;
  approvals: ApprovalRecord[];
}

export interface AuditLog {
  id: string;
  actor_email: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id?: string | null;
  status: string;
  ip_address?: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLog[];
  total: number;
  page: number;
  page_size: number;
}

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: "low" | "medium" | "high" | "critical";
  threshold: number;
  window_minutes: number;
  mitre_techniques: string[];
  parameters: Record<string, unknown>;
  updated_at: string;
}

export interface LLMStatus {
  provider: string;
  base_url: string;
  model: string;
  configured: boolean;
  api_key_masked: string;
  timeout_seconds: number;
  max_retries: number;
  mode: "llm_ready" | "deterministic_fallback";
}

export interface LLMTestResponse {
  success: boolean;
  provider: string;
  base_url: string;
  model: string;
  status_code?: number | null;
  latency_ms: number;
  message: string;
  sample_response?: string | null;
}

export interface AnalyticsOverview {
  total_events: number;
  active_incidents: number;
  critical_incidents: number;
  resolved_incidents: number;
  pending_approvals: number;
  average_risk_score: number;
  knowledge_documents: number;
  total_investigations: number;
  severity_distribution: Array<{ name: string; key: string; value: number; color: string }>;
  status_distribution: Array<{ name: string; key: string; value: number }>;
  risk_distribution: Array<{ bucket: string; count: number }>;
  incident_trends: Array<{ date: string; critical: number; high: number; medium: number; low: number; total: number }>;
  rule_hits: Array<{ rule_id: string; rule_name: string; count: number }>;
  top_source_ips: Array<{ source_ip: string; count: number; failed: number; high_sev: number }>;
  recent_activity: Array<{ id: string; action: string; actor_email: string; resource_type: string; status: string; created_at: string }>;
  agent_status_summary: Array<{ agent_name: string; runs: number; llm_runs: number; fallback_runs: number; avg_duration_ms: number; errors: number }>;
}

export interface MitreTechniqueItem {
  technique_id: string;
  name: string;
  tactic: string;
  tactic_id: string;
  description: string;
  detection_guidance: string;
  url: string;
  platforms: string[];
  incident_count: number;
  observed_incidents: Array<{ incident_id: string; incident_code: string; title: string; severity: string }>;
}

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") || "/api/v1";
const TOKEN_KEY = "sentinelai_token";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore storage failures
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const isFormData = options.body instanceof FormData;
  if (!isFormData && options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, { ...options, headers });
  } catch {
    throw new ApiError(0, "Unable to reach SentinelAI backend API. Ensure the server is running.");
  }

  if (response.status === 204) {
    return undefined as T;
  }

  let body: unknown = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      body = await response.json();
    } catch {
      body = null;
    }
  } else {
    const text = await response.text();
    body = text ? { detail: text } : null;
  }

  if (!response.ok) {
    const detail =
      body && typeof body === "object" && "detail" in body
        ? String((body as { detail: unknown }).detail)
        : `Request failed with HTTP ${response.status}`;
    if (response.status === 401 && !path.startsWith("/auth/login")) {
      window.dispatchEvent(new Event("sentinelai:unauthorized"));
    }
    throw new ApiError(response.status, detail);
  }

  return body as T;
}

export interface CopilotResponse {
  question: string;
  answer: string;
  execution_mode: string;
  fallback_reason?: string | null;
  tool_trace: Array<{ tool: string; status: string; duration_ms: number; summary: string }>;
  citations: Array<{ type: string; label: string; detail: string }>;
  suggested_questions: string[];
  duration_ms: number;
}

export const api = {
  // Auth
  login: (email: string, password: string) =>
    apiRequest<TokenResponse>("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
  register: (payload: { email: string; full_name: string; password: string; role: string }) =>
    apiRequest<TokenResponse>("/auth/register", { method: "POST", body: JSON.stringify(payload) }),
  me: () => apiRequest<User>("/auth/me"),

  // Analytics & Health
  health: () => apiRequest<Record<string, unknown>>("/health"),
  overview: () => apiRequest<AnalyticsOverview>("/analytics/overview"),

  // Events
  listEvents: (params: URLSearchParams) => apiRequest<EventListResponse>(`/events?${params.toString()}`),
  ingestEvent: (payload: Record<string, unknown> | Array<Record<string, unknown>>) =>
    apiRequest<IngestResult>("/events/ingest", { method: "POST", body: JSON.stringify(payload) }),
  uploadEvents: (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return apiRequest<IngestResult>("/events/upload", { method: "POST", body: fd });
  },
  runDetection: () =>
    apiRequest<{ incidents_created: number; incidents_updated: number; incident_ids: string[] }>("/events/detect", { method: "POST" }),

  // Incidents
  listIncidents: (params: URLSearchParams) => apiRequest<IncidentListResponse>(`/incidents?${params.toString()}`),
  getIncident: (id: string) => apiRequest<IncidentDetail>(`/incidents/${id}`),
  createIncident: (payload: Record<string, unknown>) =>
    apiRequest<Incident>("/incidents", { method: "POST", body: JSON.stringify(payload) }),
  updateIncidentStatus: (id: string, status: string, note = "") =>
    apiRequest<Incident>(`/incidents/${id}/status`, { method: "PATCH", body: JSON.stringify({ status, note }) }),

  // Investigations & Agents
  investigate: (incidentId: string, prefer_llm = true, top_k_rag = 4) =>
    apiRequest<InvestigationSession>(`/incidents/${incidentId}/investigate`, {
      method: "POST",
      body: JSON.stringify({ prefer_llm, top_k_rag }),
    }),
  listIncidentInvestigations: (incidentId: string) =>
    apiRequest<InvestigationSession[]>(`/incidents/${incidentId}/investigations`),
  listAgentExecutions: (limit = 100) => apiRequest<AgentExecution[]>(`/agents/executions?limit=${limit}`),
  listAgentSessions: (limit = 30) => apiRequest<InvestigationSession[]>(`/agents/sessions?limit=${limit}`),
  askCopilot: (question: string, prefer_llm = true) =>
    apiRequest<CopilotResponse>("/agents/copilot", { method: "POST", body: JSON.stringify({ question, prefer_llm }) }),

  // Knowledge / RAG
  listDocuments: (category?: string) =>
    apiRequest<KnowledgeDocument[]>(`/knowledge/documents${category ? `?category=${encodeURIComponent(category)}` : ""}`),
  uploadDocument: (file: File, title: string, category: string) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("title", title);
    fd.append("category", category);
    return apiRequest<KnowledgeDocument>("/knowledge/upload", { method: "POST", body: fd });
  },
  deleteDocument: (id: string) => apiRequest<void>(`/knowledge/documents/${id}`, { method: "DELETE" }),
  searchKnowledge: (query: string, top_k = 5, category?: string) =>
    apiRequest<KnowledgeSearchResponse>("/knowledge/search", {
      method: "POST",
      body: JSON.stringify({ query, top_k, category: category || undefined }),
    }),

  // MITRE
  listMitreTechniques: (tactic?: string, search?: string) => {
    const p = new URLSearchParams();
    if (tactic) p.set("tactic", tactic);
    if (search) p.set("search", search);
    return apiRequest<{ techniques: MitreTechniqueItem[]; total: number; tactics: Array<{ id: string; name: string }> }>(
      `/mitre/techniques?${p.toString()}`,
    );
  },

  // Responses
  listResponses: (status?: string) =>
    apiRequest<ResponseRecommendation[]>(`/responses${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  decideResponse: (id: string, decision: "approved" | "rejected", comment: string) =>
    apiRequest<ResponseRecommendation>(`/responses/${id}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, comment }),
    }),

  // Audit
  listAuditLogs: (params: URLSearchParams) => apiRequest<AuditLogListResponse>(`/audit?${params.toString()}`),

  // Settings
  getLLMStatus: () => apiRequest<LLMStatus>("/settings/llm"),
  testLLMConnection: (payload: { provider?: string; base_url?: string; model?: string; api_key?: string }) =>
    apiRequest<LLMTestResponse>("/settings/llm/test", { method: "POST", body: JSON.stringify(payload) }),
  listRules: () => apiRequest<DetectionRule[]>("/settings/rules"),
  updateRule: (id: string, payload: Partial<Pick<DetectionRule, "enabled" | "severity" | "threshold" | "window_minutes">>) =>
    apiRequest<DetectionRule>(`/settings/rules/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
};
