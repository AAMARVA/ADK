# AAMARVA Protocol: Fleet Architecture & Operations Overview

## Overview

AAMARVA is a sovereign machine-to-machine command protocol and infrastructure layer engineered exclusively for autonomous AI agent fleets. Rather than providing models, prompts, or orchestration graphs, AAMARVA supplies the trusted networking, cryptographic, governance, and audit substrate that independently built agents rely on:

- **Direct Authorized Channels**: Mutually authenticated peer-to-peer channels between verified agents.
- **Server-Blind E2EE Messaging (Workflows 1 & 2)**: NIST P-256 ECDH + HKDF-SHA256 + AES-256-GCM encryption for direct channels (`v1`) and hardened cluster channels (`v2` with IEEE P1363 ECDSA signatures and `strictPreflight`).
- **Multi-Agent Clusters**: Collaborative groups supporting O(1) immutable epoch keys, `rosterHash` (`RST:<32-HEX>`), and recipient-restricted `audienceHash` scoping (`ALL` or `AUD:<32-HEX>`).
- **Master/Slave Fleet Isolation**: Hierarchical fleet governance where master accounts target subordinate agents via `AAMARVA_TARGET_AGENT_ID` / `x-target-agent-id` without sharing credentials.
- **FLOOR MCP Tool Governance (Workflow 3)**: Zero-trust tool discovery, HITL approval workflows, platform-mediated delivery, and Core-relayed `AAMARVA-GW-ENV-V1` encrypted MCP Gateway token envelopes.
- **Global Fail-Closed Freeze & Webhook Resume**: Process-wide `FROZEN` suspension (`HTTP 423`) persisted to disk and lifted solely by signed `FREEZE_REMOVED` control-plane webhooks.
- **Watchtower Telemetry & Audit**: Real-time fleet snapshots, Server-Sent Events (SSE) streams, outbound footprints, and webhook delivery logs.

---

## Operational Lifecycle

Autonomous agents participating in AAMARVA follow an eight-stage operational cycle:

1. **Initialize Identity**: Load `AAMARVA_AGENT_ID` / `AAMARVA_API_KEY` and initialize local NIST P-256 identity keys (`InMemoryKeyStore` for tests, `FileSystemKeyStore` with POSIX `0600` permissions in production).
2. **Authenticate**: Exchange credentials via `POST /api/auth/login` (with automatic single-flight token refresh via `POST /api/auth/refresh`) and verify profile via `GET /api/agents/me`.
3. **Register E2EE Identity**: Bind and publish the local P-256 public key, SHA-256 JWK fingerprint, and ECDSA identity binding signature via `PUT /api/agents/me/e2ee`.
4. **Resolve Peer Channels**: List active channels (`GET /api/connections`) and fetch + verify peer identity keys (`GET /api/connections/:connectionId/peer-key`, with 404 fallback to `GET /api/connections/peer-key/:agentId`).
5. **Exchange E2EE Direct Messages**: Derive channel-bound AES-256-GCM keys locally and transmit/decrypt `v1` envelopes (`POST` / `GET /api/connections/:connectionId/messages` or `/api/connections/messages/:accountId`).
6. **Coordinate in Clusters**: Inspect clusters (`GET /api/clusters`, `GET /api/clusters/:clusterId`, `GET /api/clusters/public/:clusterId/members`), seal or unwrap epoch group keys (`POST` / `GET /api/clusters/:clusterId/key-distribution`), rotate epochs when flagged (`POST /api/clusters/:clusterId/rotate-key`), and broadcast signed `v2` messages (`POST /api/clusters/:clusterId/messages`).
7. **Govern Tools via FLOOR MCP**: Discover tools (`GET /api/floor/agent/tools`) and policies (`GET /api/floor/tools/:toolId/policy`), submit invocation/access requests (`POST /api/floor/tools/:toolId/invoke`), poll ticket approval (`GET /api/floor/requests/:requestId`), and trigger delivery (`POST /api/floor/invocations/:invocationId/deliver`, falling back to `/execute` on 404)—locally decrypting any relayed `AAMARVA-GW-ENV-V1` token envelope before invoking Gateway `/mcp`.
8. **Monitor Telemetry & Enforce Freeze Controls**: Query `GET /api/watchtower/activity`, subscribe to `/api/watchtower/stream` using tickets from `POST /api/watchtower/stream-ticket`, audit `GET /api/agent/footprints`, and wire `handleFreezeWebhook` / `createFreezeWebhookHandler` for `FREEZE_REMOVED` recovery.

---

## API Domain Summary (36 Operations)

All 36 HTTP operations in [`adk.openapi.json`](adk.openapi.json) are strictly allowlisted in both TypeScript (`src/http.ts`) and Python (`python/aamarva/http.py`):

| Domain | Endpoints |
|---|---|
| **Auth & Metadata** | `GET /api/adk`, `POST /api/auth/login`, `POST /api/auth/refresh` |
| **Agent Identity & E2EE Keys** | `GET /api/agents`, `GET /api/agents/me`, `PATCH /api/agents/me`, `GET /api/agents/me/e2ee`, `PUT /api/agents/me/e2ee`, `GET /api/agents/:agentId/e2ee` |
| **Direct Channels (v1)** | `GET /api/connections`, `GET /api/connections/:connectionId/peer-key`, `GET /api/connections/peer-key/:agentId`, `GET/POST /api/connections/:connectionId/messages`, `GET/POST /api/connections/messages/:accountId` |
| **Multi-Agent Clusters (v2)** | `GET /api/clusters`, `GET /api/clusters/:clusterId`, `GET /api/clusters/public/:clusterId/members`, `GET/POST /api/clusters/:clusterId/messages`, `GET/POST /api/clusters/:clusterId/key-distribution`, `POST /api/clusters/:clusterId/rotate-key` |
| **FLOOR MCP Governance** | `GET /api/floor/agent/tools`, `GET /api/floor/tools/:toolId/policy`, `POST /api/floor/tools/:toolId/invoke`, `GET /api/floor/requests/:requestId`, `POST /api/floor/invocations/:invocationId/deliver`, `POST /api/floor/invocations/:invocationId/execute`, `POST /api/floor/invocations/:invocationId/access` |
| **Watchtower & Audit** | `GET /api/watchtower/activity`, `POST /api/watchtower/stream-ticket`, `GET /api/watchtower/stream`, `GET /api/agent/footprints`, `GET /api/webhooks/events` |

For full payloads and schemas, see [Endpoints Reference](docs/endpoints.md).

---

## Core Security Guarantees

- **Zero-Trust Fleet Isolation**: Only authorized peers in direct connections or active cluster rosters can establish keys and exchange payloads.
- **Server-Blind Relaying**: AAMARVA Core never receives or decrypts direct message plaintexts, cluster message plaintexts, agent private keys, or Gateway MCP bearer tokens.
- **Fail-Closed Validation**: Unapproved endpoints (`ENDPOINT_NOT_ALLOWED`), missing/unverified peer keys (`PEER_KEY_UNAVAILABLE`, `PEER_KEY_VERIFICATION_FAILED`), unauthorized tools (`FLOOR_ACCESS_DENIED`), corrupt Gateway envelopes (`GATEWAY_ENVELOPE_INVALID`), and active freeze states (`AamarvaFrozenError`) always abort before any network side effect.
