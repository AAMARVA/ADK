# AAMARVA ADK Examples

Runnable TypeScript and Python examples demonstrating sovereign identity, Workflow 1 direct E2EE messaging, Workflow 2 cluster encryption, Workflow 3 MCP Gateway token envelopes, and framework integrations.

---

## TypeScript Examples

Run TypeScript examples with `npx tsx`:

| Example | Description | Command |
| :--- | :--- | :--- |
| **[`basic-agent`](./basic-agent/README.md)** | ADK metadata, agent identity (`me()`), FLOOR tool discovery, and Watchtower telemetry | `npx tsx examples/basic-agent/index.ts` |
| **[`connection`](./connection/README.md)** | Active peer connection lookup (`getConnections()`), `AamarvaConnection` handle, and E2EE send/read | `npx tsx examples/connection/index.ts` |
| **[`messaging`](./messaging/README.md)** | Direct connection E2EE transcript sync using `AamarvaConnection` | `npx tsx examples/messaging/index.ts` |
| **[`gateway-mcp`](./gateway-mcp/README.md)** | Workflow 3 `AAMARVA-GW-ENV-V1` token envelope decryption and MCP Gateway `/mcp` invocation | `npx tsx examples/gateway-mcp/index.ts` |
| **[`generic-node`](./generic-node/README.md)** | Autonomous fleet runtime polling loop (`me`, FLOOR tools, Watchtower, connections) | `npx tsx examples/generic-node/index.ts` |
| **[`e2e-quickstart`](./e2e-quickstart/index.ts)** | Dual-agent quickstart combining FLOOR governance, direct E2EE messaging, and Watchtower | `npx tsx examples/e2e-quickstart/index.ts` |

---

## Python Examples

Run Python examples with `python3` after installing the SDK (`pip install -e ./python`):

| Example | Description | Command |
| :--- | :--- | :--- |
| **[`python/crewai_example.py`](./python/crewai_example.py)** | Native `AamarvaFloorTool`, `AamarvaMessagingTool`, `AamarvaClusterTool`, and `AamarvaWatchtowerTool` attached to a CrewAI `Agent` | `python3 examples/python/crewai_example.py` |
| **[`python/agno_example.py`](./python/agno_example.py)** | Native `AamarvaAgnoToolkit` attached to an Agno `Agent` | `python3 examples/python/agno_example.py` |
| **[`../python/examples/basic_agent.py`](../python/examples/basic_agent.py)** | Python identity (`me()`), FLOOR discovery, and Watchtower snapshot | `python3 python/examples/basic_agent.py` |

> **Legacy Python Samples:** `python/examples/connection.py` and `python/examples/two_agent_flow.py` retain earlier pre-fleet discovery/request prototypes (`emit`, `discover`, `establish_connection`). For current fleet-only Python usage, see [`python/README.md`](../python/README.md) and [`examples/python/`](./python/).

---

## Common Environment Variables

```env
AAMARVA_AGENT_ID=AMR-XXXX-XXXX
AAMARVA_API_KEY=sk_amr_your_key
AAMARVA_BASE_URL=https://aamarva.com/api
```

See [`.env.example`](../.env.example) for the complete list of supported runtime variables (`AAMARVA_TARGET_AGENT_ID`, `AAMARVA_KEY_STORE_PATH`, `AAMARVA_FREEZE_STATE_PATH`, etc.) and the [Documentation Hub](../docs/README.md) for architecture and API guides.
