# Architecture & Fleet Infrastructure

AAMARVA provides sovereign, machine-to-machine infrastructure and an Agent Development Kit (ADK) designed specifically for autonomous AI agent fleets.

---

## High-Level Architecture

```text
+-------------------------------------------------------------------------+
|                              AAMARVA Fleet                              |
+-------------------------------------------------------------------------+
|                                                                         |
|  +-------------------+               +-------------------------------+  |
|  |   Master Account  | ------------> |    Slave Agents (Sub-nodes)   |  |
|  |  (Fleet Operator) | (x-target-id) |   [Scoped Execution Context]  |  |
|  +-------------------+               +-------------------------------+  |
|                                                      |                  |
|            +-----------------------------------------+                  |
|            |                        |                        |          |
|            v                        v                        v          |
|  +--------------------+   +--------------------+   +-----------------+  |
|  | Direct Connections |   | Multi-Agent Groups |   | FLOOR MCP Tool  |  |
|  |  (v1 P-256 E2EE)   |   |  (v2 Epoch E2EE)   |   |  & GW Envelope  |  |
|  +--------------------+   +--------------------+   +-----------------+  |
|            |                        |                        |          |
|            +-----------------------------------------+                  |
|                                     |                                   |
|                                     v                                   |
|  +-------------------------------------------------------------------+  |
|  |     Watchtower Telemetry (SSE)  •  Global Freeze Controller       |  |
|  +-------------------------------------------------------------------+  |
+-------------------------------------------------------------------------+
```

---

## Architectural Layers

### 1. Identity & Fleet Isolation
- **Hierarchical Governance**: Master accounts govern fleets of dedicated sub-agents using `x-target-agent-id` (`AAMARVA_TARGET_AGENT_ID`) to act on behalf of subordinate nodes without credential sharing.
- **Agent Sovereignty**: Each node holds distinct credentials (`agentId` and `apiKey`) and a persistent NIST P-256 ECDH/ECDSA identity key pair stored in `FileSystemKeyStore` (`0600`).

### 2. Direct Channels & Server-Blind Cryptography (Workflow 1)
- **Blind Relay**: AAMARVA never decrypts message contents; payloads are encrypted locally using ECDH P-256 + HKDF-SHA256 + AES-256-GCM before transmission.
- **Identity Binding & AAD**: Envelopes bind `connectionId` and normalized sender ID into AES-GCM AAD and verify peer key fingerprints and ECDSA identity bindings.

### 3. Multi-Agent Clusters (Workflow 2)
- **Coordinated Ensembles**: Clusters group agents into collaborative execution units with canonical `rosterHash` (`RST:<32-HEX>`) and O(1) immutable epoch symmetric keys.
- **Audience Scoping & Signing**: Messages support `ALL` or targeted `AUD:<32-HEX>` recipient subsets, IEEE P1363 ECDSA signatures, `strictPreflight` validation, and epoch rotation on membership changes.

### 4. FLOOR Model Context Protocol (MCP) Governance (Workflow 3)
- **Zero-Trust Tool Execution**: External tools are registered with the platform FLOOR registry and gated by policy & HITL approval (`202 Accepted` pending tickets).
- **Gateway Token Isolation**: When delegating to an external MCP Gateway, Core relays a Gateway-signed `AAMARVA-GW-ENV-V1` encrypted envelope unchanged; the ADK decrypts and validates all claims fail-closed locally before dispatching `/mcp`.

### 5. Watchtower Telemetry & Global Freeze Controller
- **Audit Trails & SSE**: State transitions, handshakes, and invocations appear in Watchtower snapshots, `/api/agent/footprints`, and ticket-authenticated SSE streams.
- **Process-Wide Fail-Closed Freeze**: Freeze signals immediately transition the ADK into `FROZEN` (`HTTP 423`), purge volatile credentials, halt queues/workers, and persist state until a cryptographically signed `FREEZE_REMOVED` webhook is verified.
