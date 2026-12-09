# Secure Agent Platform

## Project Overview

This is a four-layer platform that enables enterprises to safely use AI-powered tools for Oracle Fusion Cloud development, testing, and operations. The architecture builds upward from a secure foundation:

- **Layer 1 — Secure AI Gateway**: Data security, sanitization, audit logging, policy enforcement. The foundation everything else depends on.
- **Layer 2 — Autonomous Implementors**: AI agents that build and configure Oracle Fusion (Fast Formulas, OTBI, BIP, OIC, FBDI, security roles, extensions).
- **Layer 3 — Autonomous Testers**: AI agents that validate configurations, run regression tests, and certify builds.
- **Layer 4 — Autonomous Users**: AI agents that operate within Fusion as end users (AP, AR, payroll, period close, etc.).

Every AI interaction across every layer routes through the Secure AI Gateway. Nothing bypasses it.

## Current Phase: Layer 1 — Secure AI Gateway MVP

We are building the Gateway first. It is both a standalone product (enabling human developers to use AI tools securely) and the foundation for the autonomous agent layers.

### Gateway Architecture

The Gateway is a reverse proxy that sits between developers/agents and the Anthropic Claude API:

```
Developer/Agent → Gateway Ingress (OCI VCN) → Auth → Pre-Processing (Sanitize, Mask, Policy) → Anthropic API → Post-Processing (Re-map, Filter, Log) → Developer/Agent
```

### Gateway Components

1. **Proxy Core** (`/gateway/`) — Go reverse proxy. Accepts requests, routes through processing pipeline, forwards to Anthropic API, returns responses. High performance, low latency.
2. **Sanitization Engine** (`/gateway/sanitizer/`) — Multi-strategy data masking:
   - Pattern-based: Regex detection of SSNs, credit cards, emails, phones, Oracle object IDs, API keys, DB connection strings
   - NER: ML-based detection of person names, org names, addresses (Phase 2)
   - Custom dictionary: Client-configurable lists of proprietary terms to mask
   - Oracle Fusion-specific: Detection of Fusion data objects, Fast Formula syntax, FBDI field names, OIC endpoints
3. **Token Mapper** (`/gateway/tokenmap/`) — Session-scoped, in-memory mapping between sanitized tokens and original values. Tokens generated per-session. Maps destroyed on session close or timeout. Never persisted to disk.
4. **Policy Engine** (`/gateway/policy/`) — OPA (Open Policy Agent) with Rego policies. Enforces:
   - Prompt filtering (block prompts referencing specific data domains)
   - Usage quotas (per-user, per-team token limits)
   - Content classification (Public/Internal/Confidential/Restricted)
   - Approval workflows for high-sensitivity prompts (Phase 2)
5. **Audit Logger** (`/gateway/audit/`) — Logs every interaction: timestamp, user, source IP, original prompt (encrypted), sanitized prompt, response, masking actions, policy rules triggered, token consumption.
6. **Admin Dashboard** (`/dashboard/`) — Next.js + React UI. Policy management, audit log viewer, usage dashboards, user management.
7. **Auth Module** (`/gateway/auth/`) — SAML 2.0 / OIDC integration with OCI IDCS, Entra ID, Okta. RBAC with roles: Admin, Policy Manager, Developer, Auditor, Read-Only.

### Infrastructure

All OCI-native. Terraform modules in `/infra/`:
- VCN with public subnet (LB only) and private subnet (all compute)
- OCI Load Balancer with WAF
- Compute instances (VM.Standard.E4.Flex)
- OCI Vault (KMS) for encryption keys and secrets
- OCI Object Storage for audit logs
- OCI Autonomous JSON Database (Serverless) for config/policies
- OCI Cache with Redis for session token store
- NAT Gateway for Anthropic API egress (restricted to Anthropic IP ranges)
- OCI IAM policies and security lists

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Gateway proxy | Go |
| Sanitization engine | Go (pattern-based), Python/gRPC (NER - Phase 2) |
| Policy engine | Open Policy Agent (OPA) + Rego |
| Token store | Redis (OCI Cache with Redis) |
| Config database | OCI Autonomous JSON Database |
| Audit storage | OCI Object Storage + OCI Logging |
| Admin dashboard | Next.js + React + Tailwind |
| Infrastructure | Terraform → OCI Resource Manager |
| Container orchestration | OCI Container Engine for Kubernetes (OKE) — Phase 2, VMs for MVP |
| CI/CD | GitHub Actions with OCI runners |
| Secrets | OCI Vault (KMS) |

## Project Structure

```
/
├── CLAUDE.md                    # This file
├── infra/                       # Terraform modules for OCI
│   ├── main.tf
│   ├── variables.tf
│   ├── outputs.tf
│   ├── modules/
│   │   ├── network/             # VCN, subnets, security lists, NAT, LB
│   │   ├── compute/             # Gateway VM instances
│   │   ├── database/            # Autonomous JSON DB
│   │   ├── cache/               # Redis cache
│   │   ├── storage/             # Object storage for audit logs
│   │   ├── vault/               # KMS keys and secrets
│   │   └── iam/                 # IAM policies, groups, dynamic groups
│   └── environments/
│       ├── dev/
│       ├── staging/
│       └── prod/
├── gateway/                     # Go gateway application
│   ├── cmd/
│   │   └── gateway/
│   │       └── main.go          # Entry point
│   ├── internal/
│   │   ├── proxy/               # Reverse proxy core
│   │   ├── sanitizer/           # Data sanitization engine
│   │   │   ├── patterns.go      # Regex-based detection
│   │   │   ├── dictionary.go    # Custom term masking
│   │   │   ├── oracle.go        # Oracle Fusion-specific detection
│   │   │   └── sanitizer.go     # Orchestrator
│   │   ├── tokenmap/            # Token mapping service
│   │   ├── policy/              # OPA policy evaluation
│   │   ├── audit/               # Audit logging
│   │   ├── auth/                # Authentication & RBAC
│   │   └── config/              # Configuration management
│   ├── policies/                # Rego policy files
│   ├── go.mod
│   └── go.sum
├── dashboard/                   # Admin dashboard (Next.js)
│   ├── src/
│   │   ├── app/
│   │   ├── components/
│   │   └── lib/
│   ├── package.json
│   └── next.config.js
├── agents/                      # Future: Agent framework (Python)
│   └── README.md
├── docs/                        # Documentation
│   ├── architecture.md
│   ├── api.md
│   └── deployment.md
├── scripts/                     # Utility scripts
│   ├── bootstrap.sh             # Initial setup
│   └── deploy.sh                # Deployment helper
├── docker/                      # Dockerfiles
│   ├── gateway.Dockerfile
│   └── dashboard.Dockerfile
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── deploy.yml
└── README.md
```

## Development Commands

```bash
# Gateway
cd gateway && go run cmd/gateway/main.go    # Run locally
cd gateway && go test ./...                  # Run tests
cd gateway && go build -o bin/gateway cmd/gateway/main.go  # Build

# Dashboard
cd dashboard && npm run dev                  # Dev server
cd dashboard && npm run build                # Production build

# Infrastructure
cd infra/environments/dev && terraform init && terraform plan  # Plan
cd infra/environments/dev && terraform apply                   # Deploy

# Docker
docker build -f docker/gateway.Dockerfile -t gateway .
docker build -f docker/dashboard.Dockerfile -t dashboard .
```

## Key Design Decisions

1. **Go for the gateway** — Performance-critical reverse proxy. Go's concurrency model (goroutines) handles thousands of simultaneous requests with minimal overhead. Net/http is production-grade out of the box.
2. **OPA for policies** — Industry standard for policy-as-code. Rego policies are version-controlled, testable, and hot-reloadable. No need to restart the gateway to update policies.
3. **In-memory token mapping** — Session-scoped, never persisted. This is a deliberate security choice. If the gateway process crashes, token maps are lost (fail-secure). Redis provides the in-memory store with automatic expiry.
4. **Terraform for IaC** — OCI has first-class Terraform provider. All infrastructure is reproducible and version-controlled.
5. **VMs for MVP, OKE for scale** — Start with simple VMs to reduce complexity. Move to Kubernetes when we need horizontal scaling and multi-node deployment.

## Coding Standards

- Go: Follow standard Go project layout. Use `internal/` for non-exported packages. Error handling with wrapped errors. Structured logging with `slog`.
- TypeScript/React: Functional components, hooks, Tailwind utility classes. No CSS modules.
- Terraform: One module per resource group. Use variables with descriptions. Tag everything.
- All code must have tests. Gateway code targets 80%+ coverage.
- No hardcoded secrets. Everything through OCI Vault or environment variables.

## Oracle Fusion Context

This platform targets Oracle Fusion Cloud Applications (ERP, HCM, SCM, EPM). Key Oracle-specific patterns the sanitization engine must detect:

- **Oracle Object IDs**: Patterns like `300000012345678` (15-17 digit numbers in Fusion REST API responses)
- **Fast Formula syntax**: `FORMULA_NAME`, `DEFAULT FOR`, `INPUTS ARE`, database items like `PER_ASG_ORG_NAME`
- **FBDI field references**: Template column headers like `LedgerId`, `AccountingDate`, `JournalSourceName`
- **OIC endpoints**: URLs matching `*.integration.ocp.oraclecloud.com`
- **Fusion REST API paths**: `/fscmRestApi/resources/`, `/hcmRestApi/resources/`
- **OTBI subject areas**: `oracle.apps.fscm.`, `oracle.apps.hcm.`
- **BIP report paths**: `/xmlpserver/`, data model references

## Environment Variables

```
ANTHROPIC_API_KEY=           # Anthropic API key (stored in OCI Vault)
OCI_TENANCY_OCID=            # OCI tenancy
OCI_COMPARTMENT_OCID=        # Target compartment
OCI_REGION=                  # OCI region (e.g., us-ashburn-1)
GATEWAY_PORT=8080            # Gateway listen port
REDIS_URL=                   # Redis connection string
ADB_CONNECTION_STRING=       # Autonomous DB connection
OBJECT_STORAGE_BUCKET=       # Audit log bucket name
OCI_VAULT_OCID=              # Vault for secrets
LOG_LEVEL=info               # Logging level
```

## MCP Servers Connected

These MCP servers should be connected to Claude Code for this project:
- GitHub MCP — repo management, PRs, issues
- Docker MCP — container builds and management
- Sequential Thinking — complex architectural decisions
- Context7 — real-time docs for OCI SDK, Terraform OCI provider, Go standard library
- PostgreSQL MCP — local dev database operations
