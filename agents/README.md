# Agents

The Python agents for Layers 2 and 3 of the Secure Agent Platform, and the FastAPI service that exposes them. See the [main README](../README.md) for the full architecture.

Every model call goes through the Secure AI Gateway (Layer 1). The agents never call a model provider directly. `common/gateway_client.py` posts Claude Messages API requests to the gateway's `/v1/messages` endpoint, retries on overload, and gets the response back with sensitive values already restored.

## What's here

| Package | What it does |
|---|---|
| `otbi_agent/` | Generates OTBI analysis definitions. A resolver picks the module and subject area, then a builder writes the full definition. |
| `fbdi_agent/` | Generates FBDI import files: template resolution, column mapping from CSV or JSON, multi-sheet handling and validation. |
| `setup_agent/` | Generates ordered setup plans. Dependencies are resolved by topological sort with cycle detection. |
| `test_agent/` | Read-only validation: test generation and execution, ESS job monitoring, before-and-after comparison, regression suites and reports. Its REST client blocks POST, PUT and DELETE. |
| `api/` | FastAPI service with REST and WebSocket endpoints for all agents, plus chat, query and action routes. |
| `common/` | Gateway client, Fusion REST client, Fusion resource catalog and shared schemas. |
| `knowledge_base/` | Curated JSON knowledge base: 62 OTBI subject areas with 560 columns, 19 FBDI templates, and 116 setup tasks across 13 modules. |
| `tests/` | 318 pytest tests. |

## Stack

- Python 3.11+
- FastAPI and uvicorn, with WebSocket streaming
- httpx for the gateway and Fusion REST clients
- Pydantic v2 and pydantic-settings
- OCI SDK for Vault secrets, using Instance Principal in production
- Plain JSON knowledge base with file-locked, atomic updates
- pytest, respx and ruff

There's no agent framework. Orchestration is plain Python: each agent is a two-step resolver-then-builder pipeline with deterministic validation around the model calls.

## Run it

```bash
pip install -e ".[dev]"
pytest                                  # 318 tests
uvicorn api.main:app --reload           # agent service on :8000
python -m otbi_agent "Open purchase orders by supplier"   # run an agent from the command line
```

Set `AGENT_GATEWAY_URL` and `AGENT_GATEWAY_API_KEY` to point the agents at a running gateway.
