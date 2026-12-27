# SentinelAI 2.0 :- https://sentinelai-2-web.onrender.com?utm_source=chatgpt.com
### Agentic AI-powered Security Operations Center

SentinelAI 2.0 is a full-stack cybersecurity platform that combines deterministic threat detection with a multi-agent investigation workflow. It helps security analysts ingest event data, identify suspicious activity, investigate incidents, retrieve relevant playbooks, map findings to MITRE ATT&CK, and review recommended response actions.

The application includes a React dashboard, a FastAPI backend, a LangGraph-based agent workflow, a RAG knowledge base, and human approval controls for proposed responses.

> **Project status:** Portfolio and demonstration project. It is not a certified production security product. Validate findings with a security analyst and do not connect it to live response systems without a separate security review.

---

## What it does

- **Ingest security events** from CSV, JSON, and REST API requests.
- **Detect suspicious behavior** with explainable, configurable rules.
- **Correlate events into incidents** with severity and risk scoring.
- **Investigate incidents** through seven specialist LangGraph agents.
- **Retrieve security knowledge** from uploaded playbooks using RAG.
- **Map findings to MITRE ATT&CK** using a local technique catalog.
- **Recommend response actions** and require an analyst decision before approval.
- **Track activity** through agent execution traces, audit logs, and live dashboard updates.
- **Ask the SOC Copilot** questions about incidents, events, playbooks, MITRE techniques, and SOC metrics.

## Agentic AI workflow

The investigation workflow is orchestrated with LangGraph and shared state. Its seven specialist nodes are:

| Agent | Responsibility |
|---|---|
| Detection Agent | Reviews correlated telemetry and summarizes suspicious patterns. |
| Investigation Agent | Builds an event timeline and separates observed evidence from hypotheses. |
| Threat Intelligence Agent | Validates relevant MITRE ATT&CK technique mappings. |
| RAG Knowledge Agent | Retrieves supporting passages from the security knowledge base. |
| Risk Assessment Agent | Calculates a risk score and explains the assessment. |
| Response Recommendation Agent | Proposes response options for analyst review. |
| Reporting Agent | Produces an evidence-grounded investigation report. |

The investigation graph currently runs these specialist nodes in a defined sequence. The SOC Copilot separately routes analyst questions to relevant data tools and combines the retrieved results into a response. LLM use is optional: when a model is not configured or unavailable, the platform labels and records deterministic fallback behavior rather than presenting it as an AI-generated result.

## Detection coverage

The deterministic detection engine includes rules for:

- Brute-force login attempts
- Password spraying
- Failed login followed by successful login
- Suspicious IP activity
- Privilege escalation indicators
- Unusual access patterns
- Repeated authentication failures across accounts
- Suspicious process execution patterns

Detection is based on the telemetry fields and rule logic implemented in the repository. It should not be treated as a replacement for a commercial SIEM, EDR, or threat intelligence service.

## Key features

### Incident investigation
Review incident severity, risk score, evidence, affected entities, detection explanation, MITRE mappings, agent execution results, and the final report.

### RAG knowledge base
Upload TXT, Markdown, and PDF security documents. The backend chunks content, retrieves relevant passages, and returns source references with search results. The lightweight local retrieval option is suitable for development on modest hardware.

### SOC Copilot
Ask natural-language questions about the SOC workspace. The Copilot can select from implemented tools for incident search, event search, playbook retrieval, MITRE lookup, and overview analytics.

### Human-approved response
The response agent proposes actions; the platform records analyst decisions. It does not autonomously execute destructive containment or remediation actions.

### Security and traceability
The backend includes user authentication, role-based access controls, password hashing, request rate limiting, audit logging, and agent execution records. Review and rotate all credentials and secrets before any public deployment.

---

## Technology stack

| Layer | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite, Tailwind CSS, Recharts |
| Backend | Python, FastAPI, Pydantic, SQLAlchemy |
| Agent orchestration | LangGraph |
| AI integration | Configurable OpenAI-compatible hosted model API |
| Retrieval | RAG, local TF-IDF retrieval; optional vector embeddings |
| Database | SQLite for local development; PostgreSQL for hosted deployment |
| Realtime | WebSockets |
| Testing | Pytest, Vitest, React Testing Library |
| Hosting configuration | Render Blueprint |

---

## Live deployment

A Render Blueprint is included at the repository root in `render.yaml`. It describes the API service, frontend, PostgreSQL database, frontend API URL, and CORS origin.

### Deploy your own instance

1. Sign in to [Render](https://dashboard.render.com/).
2. Select **New → Blueprint**.
3. Connect this repository and select the `main` branch.
4. Review the resources defined in `render.yaml`.
5. Supply unique, strong values for the admin, analyst, and viewer passwords.
6. Add a valid model-provider API key only if you want live LLM reasoning. The app can run in clearly labelled deterministic fallback mode without one.
7. Deploy the Blueprint and wait for both the API and frontend services to finish building.
8. Open the frontend URL shown in the Render Dashboard. The API health endpoint is `/api/v1/health`, and interactive API docs are available at `/docs` on the API service.

**The deployment URL is assigned by the hosting provider.** Do not assume a deployment is live until the Render Dashboard reports both services as deployed and the health endpoint responds successfully.

### Hosting notes

Free hosting plans may sleep when idle, have limited resources, and impose database or filesystem retention limits. Local uploads and vector indexes may not persist on ephemeral filesystems. Check the hosting provider's current plan limits before using the application for anything beyond a demonstration. Do not upload real company logs, personal data, or sensitive security documents to a public demo.

---

## Run locally on Windows

### Requirements

- Python 3.11 or newer
- Node.js 20 or newer
- Git

### 1. Clone the repository

```powershell
git clone https://github.com/Harsh995520/SentinelAI-2.0.git
cd SentinelAI-2.0
```

### 2. Run the setup script

```powershell
.\scripts\setup-windows.ps1
```

### 3. Configure environment

The setup script creates a local `.env` from `.env.example`. Keep secrets in this local file only; never commit it.

To enable LLM-powered steps, configure the provider name, API key, base URL, and a model identifier that is enabled for your account:

```env
LLM_PROVIDER=your_provider
LLM_API_KEY=your_private_api_key
LLM_BASE_URL=https://your-provider.example/v1
LLM_MODEL=your-available-model
```

The application uses an OpenAI-compatible chat-completions interface. Provider URL and model identifiers must match the provider's current documentation. Leave the key empty to use the explicitly labelled deterministic fallback mode.

### 4. Start the backend

In PowerShell terminal 1:

```powershell
.\scripts\run-backend.ps1
```

The API is served at `http://127.0.0.1:8000` and its interactive documentation at `http://127.0.0.1:8000/docs`.

### 5. Start the frontend

In PowerShell terminal 2:

```powershell
.\scripts\run-frontend.ps1
```

Open `http://localhost:5173`.

---

## Demo data

The repository includes sample event files and security playbooks:

- `backend/data/sample_events.csv`
- `backend/data/sample_events.json`
- `backend/data/playbooks/`

Use the sample data to explore event ingestion, detection, incident investigation, and RAG retrieval. Demo user credentials should be set through environment variables and changed before exposing an instance publicly.

## Run tests

### Backend

```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

### Frontend

```powershell
cd frontend
npm test
npm run build
```

Automated tests should run without a real hosted-model API key; external model calls should be mocked in tests.

---

## API overview

The backend exposes versioned REST endpoints under `/api/v1`, including:

- Authentication and current-user endpoints
- Event ingestion, upload, detection, and search
- Incident listing, details, status, and investigation
- Agent execution and investigation session history
- Knowledge document upload, search, and management
- MITRE ATT&CK tactics and techniques
- Response recommendations and approval decisions
- Analytics, audit logs, and LLM configuration checks
- System health

WebSocket updates are available at `/ws`. See the interactive API documentation at `/docs` when the backend is running.

## Architecture

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the system architecture and component relationships.

## Repository

[Source code — Harsh995520/SentinelAI-2.0](https://github.com/Harsh995520/SentinelAI-2.0)

## Security notice

- Never commit `.env`, API keys, access tokens, or real credentials.
- Set unique strong passwords and a new secret key for every hosted environment.
- Restrict access before exposing a demo publicly.
- Use synthetic or sanitized logs only.
- Human approval is required for proposed response actions.
- This project is provided for learning, demonstration, and evaluation; review the implementation and hosting configuration before any operational use.
