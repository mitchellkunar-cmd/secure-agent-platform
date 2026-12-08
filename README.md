# Autonomous Fusion Platform

A platform for using AI on Oracle Fusion Cloud work without sending sensitive values to a public model provider. Every AI call, from a person or an agent, goes through a Secure AI Gateway. The gateway masks sensitive values, checks policy and writes an audit record. Agents for reporting, data loads, setup planning and testing sit behind it.

> **Status:** This is a reference implementation built in early 2026, not an actively developed product. Layers 1 to 3 are built and tested. Layer 4 is architecture only. "Autonomous" means the agents can draft a full artifact unattended. A person still reviews it before anything is applied to a Fusion environment.

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                     Admin Dashboard (Next.js 14, :3000)              │
│  Workspace · Explorer · Actions · FBDI · Setup · Tests · Audit ·     │
│  Policies · Knowledge Base · Settings                                │
└───────────────┬───────────────────────────────────┬──────────────────┘
                │                                   │
                ▼                                   ▼
┌──────────────────────────────┐   ┌──────────────────────────────────┐
│ Secure AI Gateway (Go, :8080)│   │ Agent Service (FastAPI, :8000)   │
│  Sanitizer   Policy (OPA)    │   │  OTBI · FBDI · Setup · Test      │
│  Token map   Audit logger    │   │  Chat · Query · Action           │
│  Auth/RBAC   OCI Vault       │   │  Knowledge base (JSON)           │
│  Proxy       (Redis tokens)  │   │  REST + WebSocket streaming      │
└───────────────┬──────────────┘   └───────────────┬──────────────────┘
                │                                   │
                ▼                                   ▼
        Anthropic Claude API           Oracle Fusion Cloud REST APIs
```

The gateway is the only path to the model. In the OCI deployment, egress is restricted at the network layer so agents can't go around it.

### How a request flows

1. The request reaches the load balancer, where a WAF filters malicious traffic.
2. Auth middleware checks the bearer token.
3. The sanitizer scans the body with regex patterns, a custom dictionary and Oracle-specific detectors.
4. Detected values are swapped for session-scoped tokens. The token map lives in Redis with persistence turned off.
5. The policy engine (OPA and Rego) checks the sanitized request against quotas, PII caps and blocked topics.
6. If policy allows it, the proxy forwards the sanitized request to the Claude API.
7. Tokens in the response are swapped back to the original values inside the network.
8. The audit logger records the user, source IP, sanitized prompt, response, policy outcome and token use.

## Layers

| Layer | Purpose | Status |
|---|---|---|
| Layer 1: Secure AI Gateway | Sanitization, policy, audit, vault | Built |
| Layer 2: Automated Implementors | OTBI, FBDI and Setup agents, plus chat, query and action endpoints | Built |
| Layer 3: Automated Testers | Read-only validation, regression and ESS job monitoring | Built |
| Agent Service | REST and WebSocket API for all agents | Built |
| Admin Dashboard | Operator UI across all layers | Built (build verified) |
| Layer 4: Autonomous Users | Agents that run Fusion tasks as end users (AP, AR, period close) | Architecture only |

## Layer 1: Secure AI Gateway

A Go reverse proxy between internal clients and the Claude API.

| Component | What it does |
|---|---|
| Proxy core | Routes each request through the pipeline and forwards it. Go `net/http`, one goroutine per request. |
| Sanitizer | Regex patterns, a custom dictionary and Oracle-specific detectors. |
| Token map | Session-scoped token-to-value map in Redis with TTL expiry and persistence off. A crash loses the map instead of leaking it. |
| Policy engine | OPA with Rego policies, hot-reloadable. |
| Audit logger | Structured audit records (user, IP, sanitized prompt, response, masking actions, rules triggered, token use). Logs go to stdout. The Terraform modules add Object Storage and OCI Logging. |
| Auth and RBAC | Bearer tokens. Five roles in the data model: Admin, Policy Manager, Developer, Auditor, Read-Only. SAML/OIDC is designed but not built. |
| Vault | OCI Vault client with Instance Principal auth (config-file fallback for local work) and a 5-minute in-memory cache. No hardcoded credentials. |

**Fusion-specific detection.** Besides SSNs, card numbers, emails and phone numbers, the sanitizer looks for:

- Oracle surrogate keys (15 to 17 digit object IDs). This pattern is deliberately broad and can mask other large numbers.
- Fast Formula syntax and HCM database items
- FBDI column names such as `LedgerId` and `AccountingDate`
- OIC integration endpoints
- Fusion REST paths (`/fscmRestApi/resources/`, `/hcmRestApi/resources/`)
- OTBI subject area identifiers
- BI Publisher report paths

**Policies** (in [`gateway/policies`](gateway/policies), each with its own Rego test):

| Policy | What it enforces |
|---|---|
| `daily_token_quota` | Daily token limits per user and team |
| `max_pii_per_request` | A cap on detected PII values in one request |
| `block_production_credentials` | Refuses prompts that look like they contain production credentials |
| `block_compensation_keywords` | Blocks compensation topics unless approved |
| `require_review_for_security` | Requires manual approval for prompts about security or role setup |
| `default` | Safe fallback rules |

## Layer 2: Automated Implementors

Each artifact-producing agent makes two model calls. A resolver uses a short knowledge-base summary to narrow the request to a module and template or task. A builder then generates the full artifact, grounded in the knowledge base. All model calls go through the gateway. The output is meant for a person to review before it's applied.

| Agent | What it produces | Knowledge base |
|---|---|---|
| OTBI | Analysis definitions (columns, filters, sorting, grouping) | 6 modules, 62 subject areas, 560 columns |
| FBDI | Import file definitions, including multi-sheet templates, column mapping from CSV or JSON, type coercion and cross-sheet checks | 4 modules, 19 templates |
| Setup | Ordered setup plans. Dependencies are resolved by topological sort with cycle detection, and parameters, FSM paths and REST payloads are validated | 13 modules, 116 tasks across ERP, HCM and SCM |

Each knowledge base is a curated subset, not full Oracle coverage. The updaters record unknown columns, templates and tasks with a file lock and an atomic write, so coverage grows with use.

The agent service also has these endpoints:

- **Chat:** answers Fusion questions and explains which agent to use, over the same gateway path.
- **Query:** turns a plain-English request into Fusion REST reads and returns a table, which can be exported to Excel.
- **Action:** proposes a single REST change for review. It runs only when the reviewed plan is posted back to a separate execute endpoint.

## Layer 3: Automated Testers

A read-only validation agent. Its REST client blocks POST, PUT and DELETE. Production deployments should also use a read-only API user, because some Fusion resources have side effects through other verbs.

| Capability | What it does |
|---|---|
| Test generator | Builds tests from FBDI imports, setup plans or configuration payloads |
| Test executor | Runs tests with GET requests, follows dependency chains and stops on upstream failures |
| ESS monitor | Polls scheduled job status and pulls row-level failures out of error reports |
| Comparison engine | Before-and-after snapshots with field-level deltas |
| Regression builder | Saves passing tests as reusable regression suites |
| Report generator | JSON, plain-text and rich-console reports |

## Admin Dashboard

Next.js 14 with the App Router and Tailwind. Typed API clients talk to the gateway and the agent service.

| Page | What it does |
|---|---|
| Home | Platform stats, service health, recent activity |
| Agent Workspace | Plain-English chat that picks the right agent and streams progress |
| Data Explorer | Runs query jobs, previews results and exports to Excel |
| Actions | Proposes a change, shows it for review, then executes it |
| FBDI Studio | Four-step wizard with column-by-column review |
| Setup Planner | Dependency tree and plan export |
| Test Center | Run, Results and Suites tabs |
| Audit Trail | Filtered audit log with CSV export |
| Policy Manager | Create, edit and delete Rego policies in the browser |
| Knowledge Base | Browse, search, import and export entries |
| Settings | Connections, API keys, system health |

## API

### Gateway (`:8080`)

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/messages` | Proxy to the Claude API (sanitize, forward, restore) |
| `GET` | `/health` | Health and version |
| `GET` | `/api/v1/stats/usage` | Usage statistics |
| `GET` | `/api/v1/audit/logs` | Audit log filtered by user, status and date |
| `GET` | `/api/v1/policies` | List policies |
| `POST` | `/api/v1/policies` | Create a policy |
| `PUT` | `/api/v1/policies/{id}` | Update a policy |
| `DELETE` | `/api/v1/policies/{id}` | Delete a policy |

### Agent Service (`:8000`)

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/agents/fbdi` | Start an FBDI job |
| `POST` | `/v1/agents/setup` | Start a Setup job |
| `POST` | `/v1/agents/test` | Start a Test job |
| `POST` | `/v1/agents/chat` | Start a chat job |
| `POST` | `/v1/agents/query` | Start a query job |
| `GET` | `/v1/agents/query/{id}/excel.xlsx` | Download query results |
| `POST` | `/v1/agents/action/propose` | Propose a change for review |
| `POST` | `/v1/agents/action/execute` | Run a reviewed change |
| `GET` | `/v1/agents/status/{id}` | Job status and result |
| `GET` | `/v1/agents/jobs` | Recent jobs |
| `WS` | `/v1/agents/stream/{id}` | Live progress |
| `GET` | `/health` | Health |

The OTBI agent runs from the command line (`python -m otbi_agent`).

## Deployment

There are three ways to run it:

- **Docker Compose** for a local machine: four services (redis, gateway, agent-service, dashboard).
- **Kubernetes manifests** in [`k8s/`](k8s) for any conforming cluster: namespace, configmap, ingress, gateway, agent service, dashboard and Redis.
- **Terraform on OCI** in [`infra/`](infra), with modules for network, compute, database, cache, storage, vault, IAM and OKE, plus dev, staging and prod environments.

The OCI target topology:

- The public subnet holds only the load balancer and WAF.
- All compute sits in a private subnet.
- A NAT gateway allows egress only to Anthropic's IP ranges.
- OCI Vault holds the API key and signing keys.
- OCI Cache with Redis holds the token map.
- Autonomous JSON Database holds configuration and policy state.
- Object Storage and OCI Logging hold the audit trail.
- IAM policies and dynamic groups give each service least-privilege access.

The Terraform path describes the production target. The current builds log audit records to stdout and keep configuration in-process.

[`scripts/`](scripts) has bootstrap, deploy, push-to-OCIR and OCI connectivity scripts.

## Security model

| Principle | How it's applied |
|---|---|
| Zero trust | Every request is authenticated and authorized |
| Fail secure | Token maps aren't persisted, so a crash loses them instead of leaking them |
| Defense in depth | WAF, auth, sanitization, policy and audit in sequence |
| Least privilege | OCI IAM policies plus five gateway roles |
| Reproducibility | Terraform infrastructure, Rego policies under version control, containerized builds |

Detection is best effort. A value the sanitizer doesn't recognize is passed through, so policy and quotas are a second line of defense, not a guarantee.

## Tests

| Component | Language | Tests |
|---|---|---|
| Gateway | Go | 155 |
| Agents, agent service and shared clients | Python | 318 |
| Dashboard | TypeScript | Build verified |

Most tests are unit and component tests, with a few end-to-end suites per agent.

```bash
cd gateway && go test ./...          # Go gateway
cd agents && pytest tests/           # Python agents and API
cd dashboard && npx next build       # dashboard build check
```

## Quick start

```bash
# Docker
docker compose build && docker compose up
# redis:6379  gateway:8080  agent-service:8000  dashboard:3000

# Or run each piece
cd gateway && go run cmd/gateway/main.go
cd agents && pip install -e ".[dev]" && uvicorn api.main:app --reload
cd dashboard && npm install && npm run dev
```

## Tech stack

| Component | Technology |
|---|---|
| Gateway | Go 1.22+, `net/http`, `slog` |
| Agents | Python 3.11+, Pydantic v2, httpx |
| Agent API | FastAPI, uvicorn, WebSocket |
| Dashboard | Next.js 14, React 18, Tailwind 3.4 |
| Policy | Open Policy Agent and Rego |
| Token store | Redis 7 (OCI Cache in production) |
| Secrets | OCI Vault with Instance Principal |
| Infrastructure | Terraform on OCI, Kubernetes, Docker Compose |

The proxy isn't tied to one provider. It targets the Claude API today and could be pointed at another provider by extending the upstream client.

## Environment variables

```bash
# Gateway
ANTHROPIC_API_KEY=           # read from OCI Vault in production
GATEWAY_PORT=8080
REDIS_URL=redis://localhost:6379

# Agent Service
AGENT_GATEWAY_URL=http://localhost:8080
AGENT_GATEWAY_API_KEY=
AGENT_PORT=8000

# Dashboard
NEXT_PUBLIC_GATEWAY_URL=http://localhost:8080
NEXT_PUBLIC_AGENT_URL=http://localhost:8000
NEXT_PUBLIC_AGENT_WS_URL=ws://localhost:8000
```

See [`.env.example`](.env.example) for the full list.

## Documentation

- [Architecture](docs/architecture.md)
- [API reference](docs/api.md)
- [Deployment guide](docs/deployment.md)
- [Demo runbook](docs/demo-runbook.md)
