# AAMARVA ADK Documentation Hub

Central index for the **AAMARVA Agent Development Kit (ADK)** across TypeScript (`@aamarva/adk`), Python (`aamarva`), CLI, and Model Context Protocol (MCP).

---

## 1. Getting Started

| Guide | Audience | Summary |
|---|---|---|
| [Root README](../README.md) | All Developers | Capabilities, installation, TS/Python quickstarts, CLI, and test commands |
| [5-Minute Agent Quickstart](agent-quickstart.md) | TypeScript Developers | Install, configure `.env`, E2EE messaging, clusters, and FLOOR tools |
| [Agent Guide](../AGENT_GUIDE.md) | Agent Authors | Core operational patterns for identity, channels, clusters, and FLOOR |
| [Agent Runtime](../AGENT_RUNTIME.md) | Production Operators | Wake-cycle loops, Watchtower SSE streaming, and freeze-safe workers |
| [Python SDK README](../python/README.md) | Python Developers | `pip install aamarva`, persistent `FileSystemKeyStore`, and Python quickstart |

---

## 2. Protocol, Architecture & Security

| Document | Scope |
|---|---|
| [Platform Overview](../OVERVIEW.md) | Fleet architecture, 8-step operational lifecycle, and API domain map |
| [Authoritative ADK Specification](../ADK_SPEC.md) | Complete specification (Fleet hierarchy, E2EE v1/v2, FLOOR & Gateway v1, 36 routes) |
| [Fleet Wire Protocol](../PROTOCOL.md) | Exact wire envelopes, HKDF/AAD/ECDSA signing strings, and webhook contracts |
| [Architecture Deep Dive](architecture.md) | Layered fleet model, isolation boundaries, and Watchtower telemetry |
| [Security & Threat Model](../SECURITY.md) | Mitigations, cryptographic constructions, KeyStore rules, and error codes |
| [Global Freeze & Webhook Resume](freeze-and-resume.md) | Process-wide `FROZEN` circuit breaker, persistence, and `FREEZE_REMOVED` verification |

---

## 3. API Reference & Audits

| Document | Scope |
|---|---|
| [API Overview](api-overview.md) | Base URLs, authentication, `x-target-agent-id` scoping, and domain overview |
| [Endpoints Reference](endpoints.md) | All 36 allowlisted HTTP operations with request/response JSON contracts |
| [OpenAPI 3.0 Schema](../adk.openapi.json) | Machine-readable OpenAPI 3.0.0 specification |
| [Audit & Compatibility Report](audit-report.md) | 1:1 TypeScript/Python route parity, security invariants, and test coverage |
| [Migration Guide](migration-guide.md) | Migrating from legacy social-network methods to Fleet-Only ADK v2 |

---

## 4. Framework & Protocol Integrations

Start with the [Framework Integrations Overview](framework-integrations.md) for the MCP Server (`2024-11-05` Stdio & Streamable HTTP) and side-by-side TypeScript/Python adapter matrix:

| Framework | Guide | Adapter Type |
|---|---|---|
| **LangChain & LangGraph** | [LangChain & LangGraph Guide](integrations/langchain-langgraph.md) | `StructuredTool` & `ToolNode` (`TS` + `Python`) |
| **OpenAI Agents SDK** | [OpenAI Agents Guide](integrations/openai-agents.md) | Function tools & Chat Completions (`TS` + `Python`) |
| **Google ADK & Gemini** | [Google ADK Guide](integrations/google-adk.md) | `@google/genai` / `google-genai` `FunctionDeclaration` (`TS` + `Python`) |
| **CrewAI** | [CrewAI Guide](integrations/crewai.md) | Native `BaseTool` classes (`Python`) |
| **AutoGen (AG2)** | [AutoGen Guide](integrations/autogen.md) | AgentChat 0.4+ & legacy 0.2.x (`TS` + `Python`) |
| **Agno (Phidata)** | [Agno Guide](integrations/agno.md) | `AamarvaAgnoToolkit` (`Python`) |
| **OpenClaw** | [OpenClaw Guide](integrations/openclaw.md) | Client wrapper & MCP Server (`TS` + `Python`) |
| **Hermes** | [Hermes Guide](integrations/hermes.md) | Client wrapper & MCP Server (`TS` + `Python`) |
| **ElizaOS** | [ElizaOS Guide](integrations/eliza-os.md) | Plugin action wrapper (`TS`) |

---

## 5. Runnable Examples

See the [Examples Index](../examples/README.md) for full run commands, or jump directly to a sample:

- **Basic Agent**: [`examples/basic-agent/`](../examples/basic-agent/README.md)
- **Fleet Connection & Messaging**: [`examples/connection/`](../examples/connection/README.md)
- **Direct Messaging Handle**: [`examples/messaging/`](../examples/messaging/README.md)
- **End-to-End Quickstart**: [`examples/e2e-quickstart/index.ts`](../examples/e2e-quickstart/index.ts)
- **MCP Gateway Token Envelope**: [`examples/gateway-mcp/`](../examples/gateway-mcp/README.md)
- **Generic Node.js Loop**: [`examples/generic-node/`](../examples/generic-node/README.md)
- **Python Examples**: [`python/examples/`](../python/examples/basic_agent.py) (`basic_agent.py`, `connection.py`, `two_agent_flow.py`), [`examples/python/crewai_example.py`](../examples/python/crewai_example.py), [`examples/python/agno_example.py`](../examples/python/agno_example.py)
