# SentinelAI 2.0 — Enterprise AI-Powered Security Operations Center

SentinelAI 2.0 is a full-stack, production-oriented AI-powered Security Operations Center (SOC) platform combining deterministic threat detection, a real 7-agent **LangGraph** investigation workflow, grounded **RAG** playbook retrieval, **MITRE ATT&CK** validation, human-in-the-loop response approvals, audit trails, and a modern dark-mode React dashboard.

## Core Capabilities

- **Event Ingestion**: CSV, JSON, and REST API ingestion with schema validation, deduplication, and automatic threat detection.
- **Deterministic Threat Detection Engine (8 Real Rules)**:
  - `RULE-BF-001` — Brute-Force Login Attempts
  - `RULE-PS-002` — Password Spraying
  - `RULE-FS-003` — Failed Login Followed by Successful Login
  - `RULE-IP-004` — Suspicious IP Activity
  - `RULE-PE-005` — Privilege Escalation Indicators
  - `RULE-UA-006` — Unusual Access Patterns (off-hours sensitive access & rapid geo switches)
  - `RULE-AF-007` — Repeated Authentication Failures (distributed targeting of one account)
  - `RULE-SP-008` — Suspicious Process Execution (encoded PowerShell, LSASS/credential dumping, reverse shells, LOLBins)
- **7-Agent LangGraph Workflow**:
  1. Detection Agent
  2. Investigation Agent (separates observed facts from hypotheses)
  3. Threat Intelligence Agent (catalog-validated MITRE ATT&CK — never invents IDs)
  4. RAG Knowledge Agent (grounded playbook citations)
  5. Risk Assessment Agent (transparent 0–100 score breakdown)
  6. Response Recommendation Agent (human approval mandatory — zero autonomous destructive actions)
  7. Reporting Agent (evidence-based executive report)
- **Grounded RAG Knowledge Base**: Upload `.txt`, `.md`, or `.pdf` documents, section-aware chunking, semantic retrieval with source citations. Lightweight `tfidf_local` cosine retrieval runs out of the box on 8 GB RAM laptops; optional `sentence-transformers` + `faiss-cpu` supported via `backend/requirements-optional.txt`.
- **LLM Provider Abstraction**: OpenAI-compatible hosted LLM integration defaulting to **OpenRouter**. Handles missing keys, timeouts, retries, and HTTP 401/402/403/404/429/500 cleanly without leaking secrets. Falls back explicitly to clearly labelled deterministic synthesis when unconfigured or unavailable.
- **Enterprise Security**: JWT auth, bcrypt password hashing, RBAC (`admin`, `analyst`, `viewer`), rate limiting, audit logging, input validation, and structured JSON logging with secret redaction.
- **Real-time Updates**: FastAPI WebSockets stream ingestion, detection, investigation, and approval events to the UI.

---

## Quick Start (Windows PowerShell)

### 1. Automated setup
```powershell
cd sentinelai-2.0
.\scripts\setup-windows.ps1
```

### 2. Configure environment (optional LLM key)
Copy `.env.example` to `.env` (done automatically by setup script). To enable live LLM reasoning with OpenRouter:
```env
LLM_PROVIDER=openrouter
LLM_API_KEY=your_openrouter_api_key_here
LLM_BASE_URL=https://openrouter.ai/api/v1
LLM_MODEL=openai/gpt-4o-mini
```
> Leave `LLM_API_KEY` empty to run safely in **Deterministic Fallback** mode — every feature remains functional and fallback status is transparently labelled in the UI.

### 3. Run backend & frontend (two terminals)
Terminal 1 (FastAPI on `http://127.0.0.1:8000`, Swagger docs at `/docs`):
```powershell
.\scripts\run-backend.ps1
```

Terminal 2 (React + Vite on `http://localhost:5173`):
```powershell
.\scripts\run-frontend.ps1
```

### Default Seeded Accounts (Development)
| Role | Email | Password |
| :--- | :--- | :--- |
| Admin | `admin@sentinelai.local` | `Admin@Sentinel2026!` |
| Analyst | `analyst@sentinelai.local` | `Analyst@Sentinel2026!` |
| Viewer | `viewer@sentinelai.local` | `Viewer@Sentinel2026!` |

> Change these credentials and `SECRET_KEY` before deploying to production!

---

## Running Automated Tests

**Backend (pytest — uses mocked LLM calls, no API key required):**
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

**Frontend (Vitest + React Testing Library):**
```powershell
cd frontend
npm test
npm run build
```

---

## Docker Deployment (PostgreSQL + Backend + Nginx Frontend)
```powershell
copy .env.example .env
docker compose up --build
```
- Frontend UI: `http://localhost:8080`
- Backend API: `http://localhost:8000/docs`

---

## API Overview (`/api/v1`)
- `POST /auth/login`, `POST /auth/register`, `GET /auth/me`
- `GET /events`, `POST /events/ingest`, `POST /events/upload`, `POST /events/detect`
- `GET /incidents`, `POST /incidents`, `GET /incidents/{id}`, `PATCH /incidents/{id}/status`
- `POST /incidents/{id}/investigate`, `GET /incidents/{id}/investigations`
- `GET /agents/executions`, `GET /agents/sessions`
- `GET /knowledge/documents`, `POST /knowledge/upload`, `DELETE /knowledge/documents/{id}`, `POST /knowledge/search`
- `GET /mitre/tactics`, `GET /mitre/techniques`, `GET /mitre/techniques/{id}`
- `GET /responses`, `POST /responses/{id}/decision`
- `GET /audit`
- `GET /analytics/overview`
- `GET /settings/llm`, `POST /settings/llm/test`, `GET /settings/rules`, `PATCH /settings/rules/{id}`
- `GET /health`
- `WS /ws`

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the full system architecture diagram.

## Sample Datasets
- `backend/data/sample_events.csv` — Brute force, failed-then-success, reverse shell, and privilege escalation
- `backend/data/sample_events.json` — Password spraying and certutil LOLBin download
- `backend/data/playbooks/*.md` — 5 enterprise SOC playbooks pre-indexed into RAG on first startup


## Deploy on Render

A Render Blueprint is included at the repository root as `render.yaml`. It provisions:
- A Python FastAPI API service.
- A static React frontend configured to call the API service.
- A PostgreSQL database.
- CORS configuration for the deployed frontend.
- A client-side route rewrite for React Router.

### Deployment steps

1. Sign in to [Render](https://dashboard.render.com/).
2. Choose **New → Blueprint**.
3. Connect this repository: `Harsh995520/SentinelAI-2.0`, branch `main`.
4. Review the resources from `render.yaml` and choose **Deploy Blueprint**.
5. During setup, enter unique strong values for `ADMIN_PASSWORD`, `ANALYST_PASSWORD`, and `VIEWER_PASSWORD`. The OpenRouter API key is optional; without one the application uses its labelled deterministic fallback mode.
6. After deployment, open the static site URL. The API docs are available at the backend service URL plus `/docs`; health is at `/api/v1/health`.

### Free-tier limitations

Render's free web services spin down after 15 minutes without traffic. Free Render Postgres databases expire 30 days after creation and are deleted after an additional 14-day grace period if not upgraded. Free web-service filesystems are ephemeral, so uploaded knowledge files and local vector-store files are not durable across restarts/redeploys. Use a paid database and persistent storage (or external object storage) for ongoing use. Do not use the free configuration for production or sensitive data.

Never commit `.env`, API keys, or real credentials. Add secrets in the Render Dashboard only.
