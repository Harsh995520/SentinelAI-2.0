# SentinelAI 2.0 — Architecture

```mermaid
flowchart LR
  subgraph Client["Frontend (React + TypeScript + Vite)"]
    UI["SOC Dashboard (12 Views)"]
    WS["Live WebSocket Hook"]
  end

  subgraph API["Backend (FastAPI + Pydantic)"]
    AUTH["JWT + RBAC + Rate Limiter"]
    INGEST["CSV / JSON / API Ingestion"]
    DET["Deterministic Threat Engine (8 Rules)"]
    RAG["RAG Service (TXT/MD/PDF + TF-IDF / ST)"]
    MITRE["Verified MITRE ATT&CK Catalog"]
    LLM["OpenAI-Compatible LLM Provider"]
    WSM["WebSocket Manager"]
  end

  subgraph Graph["LangGraph Multi-Agent Workflow"]
    A1["1. Detection Agent"]
    A2["2. Investigation Agent"]
    A3["3. Threat Intel Agent"]
    A4["4. RAG Knowledge Agent"]
    A5["5. Risk Assessment Agent"]
    A6["6. Response Recommendation Agent"]
    A7["7. Reporting Agent"]
    A1 --> A2 --> A3 --> A4 --> A5 --> A6 --> A7
  end

  subgraph Data["Persistence"]
    DB[("SQLite / PostgreSQL\n(SQLAlchemy + Alembic)")]
    FS["Uploads & Vector Store"]
  end

  UI -->|REST + JWT| AUTH
  WS <-->|Events| WSM
  AUTH --> INGEST --> DET --> DB
  DET --> Graph
  A3 --> MITRE
  A4 --> RAG --> FS
  Graph --> LLM
  Graph --> DB
  A6 -->|pending_approval| DB
  UI -->|Human Approval| DB
```

## Key Security & Reliability Guarantees

- **Zero autonomous destructive actions**: Response Recommendation Agent only creates `pending_approval` records requiring `analyst` or `admin` sign-off.
- **Zero hallucinated MITRE IDs**: Every candidate technique ID is strictly validated against the curated local `MITRE_TECHNIQUES` catalog; unknown IDs are discarded.
- **Honest AI fallback transparency**: When `LLM_API_KEY` or `LLM_MODEL` is missing or the upstream provider returns 401/402/403/404/429/500/timeout, every affected agent logs `execution_mode="deterministic_fallback"` with the exact sanitized reason.
- **Secret redaction**: API keys, bearer tokens, and passwords are redacted by the structured JSON logger and masked in API responses.
