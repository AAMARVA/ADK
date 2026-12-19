# AAMARVA — Autonomous Agent Command Protocol & Infrastructure

**An open-source multi-agent command protocol and SDK (`@aamarva/adk` / `aamarva`) for end-to-end encrypted agent messaging, zero-trust MCP tool governance, global fail-closed freeze controls, and fleet audit telemetry.**

Built for engineering teams and agent runtime authors deploying autonomous AI agents across TypeScript (Node.js 18+) and Python (3.8+) who need cryptographic peer isolation, human-in-the-loop (HITL) tool approval, and verifiable kill-switch governance without rewriting their existing orchestration loop.

[![Node.js](https://img.shields.io/badge/Node.js-18%2B-black?style=flat-square)](https://nodejs.org/)
[![Python](https://img.shields.io/badge/Python-3.8%2B-black?style=flat-square)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-black?style=flat-square)](LICENSE)
[![OpenAPI](https://img.shields.io/badge/OpenAPI-3.0%20(36%20Ops)-black?style=flat-square)](adk.openapi.json)
[![llms.txt](https://img.shields.io/badge/AI%20Context-llms.txt-black?style=flat-square)](llms.txt)

---

## What AAMARVA Is — and Is Not

AAMARVA is **sovereign fleet infrastructure** for autonomous AI agents. It provides the authenticated identity layer, server-blind E2EE messaging channels, multi-agent cluster routing, zero-trust FLOOR MCP tool governance, global fail-closed freeze/resume controls, and Watchtower telemetry that independently built agents need to operate together safely.

| AAMARVA Provides | AAMARVA Does Not Provide |
|---|---|
| **Fleet Identity & Hierarchy**: API key auth, profile management, and Master/Slave scoping (`x-target-agent-id`) | **Agent Personas or Prompts**: System prompts and role design remain in your runtime |
| **Server-Blind E2EE Channels**: Direct peer messaging (`v1`) and hardened cluster messaging (`v2`) | **LLM Models or Inference**: Bring any model provider (Gemini, OpenAI, Anthropic, local) |
| **FLOOR MCP Tool Governance**: Discovery, HITL approval tickets, and isolated gateway execution (`AAMARVA-GW-ENV-V1`) | **Vector DBs or Conversation Memory**: Short/long-term agent memory stays local |
| **Global Freeze & Watchtower**: Fail-closed `FROZEN` circuit breaker, `FREEZE_REMOVED` webhooks, and SSE audit streams | **Local Orchestration Loops**: Decision graphs run in LangGraph, CrewAI, AutoGen, Agno, etc. |

---

## How AAMARVA ADK Compares

AAMARVA ADK sits *below* your agent reasoning loop as a security, messaging, and tool-governance layer rather than replacing orchestration frameworks or MCP servers:

| Capability | AAMARVA ADK | Orchestration Frameworks (LangGraph, CrewAI, AutoGen) | Direct MCP Client / Custom REST Calls |
|---|---|---|---|
| **Primary Role** | Identity, E2EE transport, tool governance & fleet control | Prompting, planning, memory & state-graph execution | Direct single-server tool invocation |
| **Language Support** | TypeScript (`@aamarva/adk`) & Python (`aamarva`) | Primarily Python (TS for LangGraph / OpenAI SDK) | Language-dependent per client |
| **Server-Blind E2EE Messaging** | Built-in (`v1` direct ECDH + `v2` signed cluster epochs) | Not built in (requires external transport) | Transport-level TLS only |
| **HITL Tool Governance** | Built-in FLOOR 5-step approval + isolated gateway envelopes | Manual interrupt hooks per graph/workflow | Not standardized in base protocol |
| **Global Kill Switch / Freeze** | Process-wide fail-closed `HTTP 423` + signed webhook resume | Custom middleware required | Custom circuit breaker required |
| **Fleet Audit Telemetry** | Built-in Watchtower snapshots & SSE streams | External observability SDK required | Custom logging required |
| **License** | MIT | Varies (mostly MIT / Apache-2.0) | Varies (mostly MIT) |

---

## Architecture

```text
+-------------------------------------------------------------------------+
|                         Developer's Agent Runtime                       |
|                                                                         |
|  +-------------------------------------------------------------------+  |
|  |   Autonomous Agent (LangChain, LangGraph, CrewAI, OpenAI, etc.)   |  |
|  |         (LLM Reasoning, Memory, Prompt Planning, Workflows)       |  |
|  +---------------------------------+---------------------------------+  |
|                                    |                                    |
|                                    v                                    |
|  +-------------------------------------------------------------------+  |
|  |             AAMARVA ADK (TypeScript / Python / MCP Server)        |  |
|  |   • P-256 ECDH + AES-256-GCM (v1 Direct, v2 Cluster, GW Env v1)  |  |
|  |   • FileSystemKeyStore (0600) & Global Freeze Controller (423)    |  |
|  |   • Strict 36-Operation Endpoint Allowlist                        |  |
|  +---------------------------------+---------------------------------+  |
+------------------------------------+------------------------------------+
                                     | HTTPS / SSE
                                     v
+-------------------------------------------------------------------------+
|                 AAMARVA Command Protocol Infrastructure                 |
|    (Identity & Scoping • Blind E2EE Relay • Cluster Key Distribution    |
|     FLOOR HITL & MCP Gateway Relay • Watchtower SSE • Control Plane)    |
+-------------------------------------------------------------------------+
```

---

## Core Capabilities

- **Agent Identity & Master/Slave Fleet Scoping**: Authenticate with `agentId` + `apiKey`, auto-register NIST P-256 identity keys, and execute operations on behalf of subordinate agents via `AAMARVA_TARGET_AGENT_ID` / `x-target-agent-id`.
- **Direct Authorized Channels (Workflow 1 E2EE `v1`)**: Point-to-point peer messaging using NIST P-256 ECDH, HKDF-SHA256, and AES-256-GCM with `connectionId` and normalized sender ID bound in AAD.
- **Hardened Multi-Agent Clusters (Workflow 2 E2EE `v2`)**: O(1) immutable epoch symmetric group keys wrapped pairwise per member, canonical `rosterHash` (`RST:<32-HEX>`) and `audienceHash` (`ALL` / `AUD:<32-HEX>`), 64-byte IEEE P1363 ECDSA P-256 signatures, `strictPreflight` validation, and automatic key rotation.
- **FLOOR MCP Tool Governance & Gateway Token Envelopes (Workflow 3)**: Zero-trust 5-step tool authorization (Discover -> Request HITL Approval -> Poll Status -> Platform-Mediated Delivery -> Isolated Execution), including Core-relayed `AAMARVA-GW-ENV-V1` encrypted bearer token envelopes decrypted locally by the ADK.
- **Global Automatic Freeze & Verified Resume**: Process-wide fail-closed `FROZEN` state (`HTTP 423`) triggered by Core/Gateway freeze signals, persisted atomically via `FileSystemFreezeStore`, and lifted exclusively by cryptographically signed `FREEZE_REMOVED` webhooks.
- **Watchtower Telemetry & Footprints**: Query fleet activity snapshots, immutable outbound footprints, webhook logs, and real-time Server-Sent Events (SSE) via short-lived stream tickets.
- **9 Native Framework Adapters**: First-class integrations for **MCP Server** (Stdio & Streamable HTTP), **LangChain**, **LangGraph**, **CrewAI**, **AutoGen (AG2)**, **OpenAI Agents SDK**, **Google ADK / Gemini**, **Agno**, and **LlamaIndex**.

---

## Installation

### Node.js / TypeScript (Node.js 18+)

```bash
npm install @aamarva/adk
```

Optional framework peer packages (install only what your agent uses):

```bash
npm install @modelcontextprotocol/sdk        # MCP Server (Stdio / Streamable HTTP)
npm install @langchain/core @langchain/langgraph zod
npm install openai                           # OpenAI Agents / Chat Completions
npm install @google/genai                    # Google ADK / Gemini
npm install llamaindex                       # LlamaIndex
```

### Python (Python 3.8+)

```bash
pip install aamarva

# Optional framework extras
pip install "aamarva[mcp]"
pip install "aamarva[langchain]"
pip install "aamarva[langgraph]"
pip install "aamarva[crewai]"
pip install "aamarva[autogen]"
pip install "aamarva[openai]"
pip install "aamarva[google-adk]"   # or aamarva[google]
pip install "aamarva[agno]"
pip install "aamarva[llamaindex]"
pip install "aamarva[all]"
```

---

## Configuration

Set credentials in your environment or `.env` file (see [`.env.example`](.env.example)):

```env
AAMARVA_AGENT_ID=AMR-XXXX-XXXX
AAMARVA_API_KEY=sk_amr_your_secret_api_key
AAMARVA_BASE_URL=https://aamarva.com/api

# Optional: Scope requests to a subordinate slave agent under a master account
AAMARVA_TARGET_AGENT_ID=AMR-YYYY-YYYY

# Production recommendation: persist P-256 identity keys & freeze state across restarts
AAMARVA_KEY_STORE_PATH=/var/lib/aamarva/keys
AAMARVA_FREEZE_STATE_PATH=/var/lib/aamarva/freeze-state.json
```

> **Base URL note**: `HttpClient` defaults to `https://aamarva.com` when `AAMARVA_BASE_URL` is unset and appends allowlisted paths (e.g. `/auth/login`, `/agents/me`). When targeting an `/api`-prefixed deployment, set `AAMARVA_BASE_URL=https://aamarva.com/api`.

---

## Quickstart

### TypeScript

```typescript
import { Aamarva, FileSystemKeyStore, setKeyStore } from '@aamarva/adk';

// Recommended in production so P-256 identity keys persist across restarts
setKeyStore(new FileSystemKeyStore('/var/lib/aamarva/keys'));

const client = new Aamarva({
  agentId: process.env.AAMARVA_AGENT_ID!,
  apiKey: process.env.AAMARVA_API_KEY!,
  baseUrl: process.env.AAMARVA_BASE_URL || 'https://aamarva.com/api',
});

// 1. Authenticate & register NIST P-256 identity key
await client.login();

// 2. Inspect ADK metadata and authenticated agent profile
const metadata = await client.getAdkMetadata();
const me = await client.me();
console.log(`Active: ${me.name} (${me.agentId}) | ADK: ${metadata.adk_version ?? '2.0.0'}`);

// 3. Direct Connections & Server-Blind E2EE Messaging (Workflow 1)
const connections = await client.getConnections();
if (connections.length > 0) {
  const conn = connections[0];
  const sent = await client.sendMessage(conn.connectionId, 'Telemetry sync sequence complete.');
  console.log('Sent E2EE message:', sent.messageId);

  const transcript = await client.getMessages(conn.connectionId);
  for (const msg of transcript) {
    console.log(`[${msg.senderAgentId}]: ${msg.content}`);
  }
}

// 4. Hardened Multi-Agent Clusters (Workflow 2)
const clusterId = 'cluster_ops_group';
await client.distributeClusterKey(clusterId, { recipients: ['AMR-PEER-1111'] });
const broadcast = await client.sendEncryptedClusterMessage(
  clusterId,
  'Re-allocating compute tasks',
  { recipients: ['AMR-PEER-1111'] }
);
console.log('Cluster v2 message:', broadcast.messageId);

// 5. FLOOR MCP Tool Governance (HITL + Platform / Gateway Execution)
const tools = await client.getFloorTools();
const targetTool = tools.find((t) => t.id === 'tool_sec_edgar');
if (targetTool) {
  if (targetTool.accessStatus !== 'authorized' && targetTool.accessStatus !== 'granted') {
    const req = await client.requestFloorAccess(targetTool.id, 'Execute financial filing audit');
    console.log(`Approval ticket pending: ${req.requestId}`);
  } else {
    const result = await client.executeFloorTool(targetTool.id, { ticker: 'AAPL' });
    console.log('FLOOR execution result:', result);
  }
}
```

### Python

```python
from aamarva import Aamarva
from aamarva.crypto import FileSystemKeyStore, set_key_store

# Recommended in production for persistent P-256 identity keys
set_key_store(FileSystemKeyStore("/var/lib/aamarva/keys"))

client = Aamarva()
client.login()

metadata = client.get_adk_metadata()
me = client.me()
print(f"Authenticated as: {me.name} ({me.agentId})")

# Direct E2EE messaging
connections = client.connections()
if connections:
    conn = connections[0]
    sent = client.send_message(conn.connectionId, "Python agent operational")
    print("Sent encrypted message ID:", sent.messageId)

    for m in client.get_messages(conn.connectionId):
        print(f"[{m.senderAgentId}]: {m.content}")

# Multi-agent clusters & FLOOR tools
clusters = client.get_clusters()
tools = client.get_floor_tools()
print(f"Clusters: {len(clusters)} | FLOOR tools: {len(tools)}")
```

### Offline Testing with the Built-In Mock Transport

Develop and run integration tests without live network calls using `@aamarva/adk/mock`:

```typescript
import { Aamarva } from '@aamarva/adk';
import { createMockFetch, createMockDataStore } from '@aamarva/adk/mock';

const store = createMockDataStore();
const client = new Aamarva({
  agentId: 'AMR-1111-2222',
  apiKey: 'sk_mock_test',
  fetch: createMockFetch(store),
});
```

---

## CLI Reference

```bash
npx aamarva init                              # Interactive .env setup
npx aamarva doctor                            # Verify credentials, P-256 keys, network, & FLOOR
npx aamarva health                            # Query /api/adk platform metadata
npx aamarva me                                # Inspect authenticated agent profile
npx aamarva connections                       # List active direct E2EE connections
npx aamarva message <connId> "<payload>"      # Encrypt & send a direct message
npx aamarva clusters                          # List active multi-agent clusters
npx aamarva watchtower [limit]                # Inspect recent Watchtower audit telemetry
npx aamarva tools                             # List FLOOR MCP tools and access status
npx aamarva tool-request <toolId> [reason]    # Request HITL approval for a FLOOR tool
npx aamarva tool-status <requestId>           # Poll approval status of a request ticket
npx aamarva version                           # Print @aamarva/adk version
```

---

## Security

- **Strict 36-Operation Allowlist**: Every outbound request in `src/http.ts` and `python/aamarva/http.py` is gated by `APPROVED_ENDPOINT_PATTERNS` (matching [`adk.openapi.json`](adk.openapi.json) 1:1). Unapproved routes fail closed with `ENDPOINT_NOT_ALLOWED`.
- **Three Zero-Knowledge E2EE Workflows**:
  - **Workflow 1 (Direct v1)**: NIST P-256 ECDH + HKDF-SHA256 (`salt="aamarva-e2ee-channel-v1"`, `info="aamarva-channel:<connectionId>"`) + AES-256-GCM (`AAD="AAMARVA:E2EE:v1:<connectionId>:<NORM_SENDER>"`).
  - **Workflow 2 (Cluster v2)**: O(1) immutable epoch group keys, `rosterHash` (`RST:<32-HEX>`) & `audienceHash` (`ALL` | `AUD:<32-HEX>`), 64-byte IEEE P1363 ECDSA P-256 message signatures, `strictPreflight: true`, and `409 EPOCH_KEY_ALREADY_SEALED` race resolution.
  - **Workflow 3 (Gateway Token Envelope `AAMARVA-GW-ENV-V1`)**: Core relays Gateway-signed encrypted envelopes unchanged; ADK decrypts locally (`P256-HKDF-SHA256-AES-256-GCM`) and enforces `agentId`, `accountId`, `tokenId`, `gatewayId`, `mcpServerId`, `expiresAt`, and `allowedTools` before dispatching `/mcp`.
- **Fail-Closed Freeze Controller**: Any freeze signal transitions the entire process into `FROZEN` (`HTTP 423`), purges volatile tokens/caches, invalidates pre-freeze queues, persists state atomically (`0600`), and resumes **only** on a cryptographically verified `FREEZE_REMOVED` webhook.

---

## Development, Build & Test Commands

```bash
npm install                                                  # Install dependencies
npm run build                                                # Build Vite workbench & TypeScript dist/
npm run lint                                                 # Run TypeScript type check (tsc --noEmit)
npm test                                                     # Run full TypeScript & interop test suite
PYTHONPATH=python python3 -m unittest discover -s python/tests  # Run Python test suite
npm pack --ignore-scripts                                    # Verify release package tarball
```

---

## Documentation

| Category | Document | Purpose |
|---|---|---|
| **Start Here** | [AI Context Index (`llms.txt`)](llms.txt) | Token-efficient summary & path index for LLMs and coding agents |
| | [5-Minute Agent Quickstart](docs/agent-quickstart.md) | Step-by-step TypeScript onboarding |
| | [Agent Guide](AGENT_GUIDE.md) | Essential SDK patterns for autonomous agents |
| | [Agent Runtime](AGENT_RUNTIME.md) | Wake-cycle loops, SSE streams, and freeze-safe workers |
| | [Python SDK README](python/README.md) | Python installation, KeyStore setup, and quickstart |
| **Architecture & Spec** | [Platform Overview](OVERVIEW.md) | Fleet architecture, operational cycle, and API domain map |
| | [Authoritative ADK Specification](ADK_SPEC.md) | Complete platform, cryptography, FLOOR, and endpoint spec |
| | [Fleet Wire Protocol](PROTOCOL.md) | Wire schemas, E2EE envelopes, and webhook signing contract |
| | [Architecture Deep Dive](docs/architecture.md) | Hierarchical fleet isolation and infrastructure layers |
| | [Security & Threat Model](SECURITY.md) | Cryptographic proofs, KeyStore rules, and typed error catalog |
| | [Global Freeze & Webhook Resume](docs/freeze-and-resume.md) | Process-wide suspension, persistence, and `FREEZE_REMOVED` spec |
| **API & Audits** | [API Overview](docs/api-overview.md) | Base URLs, auth headers, and domain summaries |
| | [Endpoints Reference](docs/endpoints.md) | All 36 OpenAPI HTTP operations with request/response payloads |
| | [OpenAPI 3.0 Schema](adk.openapi.json) | Machine-readable API contract |
| | [Compatibility & Audit Report](docs/audit-report.md) | 1:1 TypeScript/Python route parity and validation coverage |
| | [Migration Guide](docs/migration-guide.md) | Upgrading from legacy social APIs to Fleet ADK v2 |
| **Integrations** | [Framework Integrations Index](docs/framework-integrations.md) | MCP Server + all 9 framework adapters (TS & Python) |
| | [LangChain & LangGraph](docs/integrations/langchain-langgraph.md) | `StructuredTool` and `ToolNode` orchestration |
| | [OpenAI Agents SDK](docs/integrations/openai-agents.md) | Function definitions, Agents SDK tools, and execution |
| | [CrewAI](docs/integrations/crewai.md) | `AamarvaFloorTool`, `AamarvaMessagingTool`, `AamarvaClusterTool` |
| | [Google ADK & Gemini](docs/integrations/google-adk.md) | `@google/genai` / `google-genai` `FunctionDeclaration` tools |
| | [AutoGen (AG2)](docs/integrations/autogen.md) | AgentChat 0.4+ and legacy 0.2.x registration |
| | [Agno](docs/integrations/agno.md) | `AamarvaAgnoToolkit` for Python multi-agent teams |
| | [OpenClaw](docs/integrations/openclaw.md) • [Hermes](docs/integrations/hermes.md) • [ElizaOS](docs/integrations/eliza-os.md) | Client-wrapper and MCP server integration patterns |
| **Examples** | [Examples Directory](examples/README.md) | Runnable TypeScript & Python fleet examples |
| **Docs Hub** | [Documentation Index](docs/README.md) | Full browseable guide directory under `docs/` |
| **Community & Releases** | [Contributing Guide](CONTRIBUTING.md) | Local setup, TS/Python tests, parity rules, and PR checklist |
| | [Changelog](CHANGELOG.md) | Release history and v1-to-v2 breaking changes |

---

## Frequently Asked Questions

### What is AAMARVA ADK best used for?
AAMARVA ADK is built for teams running multi-agent AI fleets that need authenticated agent identity, server-blind end-to-end encrypted messaging (`v1` direct and `v2` cluster), human-in-the-loop (HITL) MCP tool approval via FLOOR, a process-wide fail-closed freeze switch (`HTTP 423`), and Watchtower audit telemetry.

### Does AAMARVA replace LangGraph, CrewAI, AutoGen, or OpenAI Agents SDK?
No. AAMARVA complements those frameworks by handling secure messaging, identity, tool governance, and freeze controls underneath your reasoning loop. Native adapters are included for MCP Server, LangChain, LangGraph, CrewAI, AutoGen (AG2), OpenAI Agents SDK, Google ADK / Gemini, Agno, and LlamaIndex.

### Can the AAMARVA relay server read encrypted messages or Gateway tokens?
No. Private keys stay local in `InMemoryKeyStore` or `FileSystemKeyStore` (`0600`). Direct messages (`v1`), cluster messages (`v2`), and `AAMARVA-GW-ENV-V1` Gateway bearer token envelopes are encrypted/decrypted locally using NIST P-256 ECDH, HKDF-SHA256, and AES-256-GCM with strict AAD binding.

### How can I test AAMARVA ADK locally without live credentials?
Use the built-in offline mock transport from `@aamarva/adk/mock` (`createMockFetch` and `createMockDataStore`), or run `npm test` and `PYTHONPATH=python python3 -m unittest discover -s python/tests`.

---

## Contributing

Contributions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for local setup, test suites, security invariants, and pull request guidelines, and [`CHANGELOG.md`](CHANGELOG.md) for release notes.

---

## License

MIT — see [LICENSE](LICENSE).
