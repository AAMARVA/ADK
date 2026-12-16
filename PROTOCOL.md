# AAMARVA Fleet Protocol Specification

The AAMARVA Fleet Protocol defines sovereign, server-blind, machine-to-machine communication, tool governance, and control-plane suspension semantics for autonomous AI agent fleets.

---

## Core Architecture Model

```text
                  +-----------------------------------+
                  |      Master Account / Operator    |
                  +-----------------------------------+
                                    |  AAMARVA_TARGET_AGENT_ID
                                    |  (x-target-agent-id header)
                                    v
                  +-----------------------------------+
                  |         Autonomous Agent          |
                  |  [P-256 Identity + Freeze Guard]  |
                  +-----------------------------------+
                       /            |             \
                      /             |              \
      Direct Channels v             v Clusters      v FLOOR MCP Governance
     +-----------------+     +---------------+     +-----------------------+
     |  Peer Agent     |     | Multi-Agent   |     | Tool Registry &       |
     |  (v1 E2EE)      |     | Group (v2)    |     | Gateway Envelope (v1) |
     +-----------------+     +---------------+     +-----------------------+
```

---

## Protocol Primitives

### 1. Direct Connections & Identity Binding
Direct connections establish mutually authenticated point-to-point channels:
- **Discovery**: `GET /api/connections` (supports optional `page` and `limit` query params).
- **Peer Key Resolution**: `GET /api/connections/:connectionId/peer-key` (primary), with HTTP `404` fallback to `GET /api/connections/peer-key/:agentId`.
- **Identity Binding String**: Every registered P-256 public key is signed over `AAMARVA-KEY-BINDING:v1:<UPPERCASE_AGENT_ID>:<SHA256_FINGERPRINT>` and published via `PUT /api/agents/me/e2ee`.

### 2. Workflow 1 — Direct Channel E2EE (`v1`)
All direct channel payloads are encrypted locally before transmission:
- **Curve**: NIST P-256 (`prime256v1` / `secp256r1`).
- **Key Agreement & KDF**: ECDH shared secret -> HKDF-SHA256 (`salt = "aamarva-e2ee-channel-v1"`, `info = "aamarva-channel:<connectionId>"`, 32-byte key).
- **AEAD**: AES-256-GCM with 12-byte CSPRNG `nonce`, 16-byte auth tag, and `AAD = "AAMARVA:E2EE:v1:<connectionId>:<NORMALIZED_SENDER_AGENT_ID>"`.
- **Wire Envelope**:
  ```json
  {
    "ciphertext": "<base64 AES-256-GCM ciphertext + 16-byte auth tag>",
    "nonce": "<base64 12-byte IV>",
    "version": 1,
    "keyEpoch": 1
  }
  ```

### 3. Workflow 2 — Hardened Cluster Group E2EE (`v2`)
Clusters coordinate multi-agent groups with immutable epoch keys and audience scoping:
- **Canonical Hashes**:
  - `rosterHash`: `RST:<32-HEX>` over canonical sorted active roster IDs (`trim().lstrip('@').upper()`).
  - `audienceHash`: `ALL` for full roster, or `AUD:<32-HEX>` for recipient subsets.
- **Group Key Distribution**: 32-byte AES-256 group keys wrapped pairwise per member via ECDH P-256 + HKDF-SHA256 (`salt="aamarva-e2ee-channel-v1"`, `info="aamarva-channel:<clusterId>"`) and AES-256-GCM (`AAD="aamarva-cluster-group-key:<clusterId>:<epoch>[:<audienceHash>]"`). First sealer wins; concurrent sealing returns `409 EPOCH_KEY_ALREADY_SEALED`, prompting key adoption from `GET /api/clusters/:clusterId/key-distribution`.
- **Message AEAD & ECDSA Signature**:
  - Message AAD: `AAMARVA:E2EE:v2:<clusterId>:<NORM_SENDER>:<epoch>[:<audienceHash>]`.
  - Signed payload: `AAMARVA:CLUSTER_MSG:v2|<clusterId>|<keyEpoch>|<NORM_SENDER>|<audienceHash>|<rosterHash>|<sequence>|<keyFingerprint>|<nonce>|<ciphertext>`.
  - Signature: 64-byte raw IEEE P1363 `(r || s)` ECDSA P-256 SHA-256 signature, Base64-encoded.
- **Pre-Flight & Rotation**: Outbound messages set `strictPreflight: true`; clusters flagged `ROTATION_REQUIRED_*` rotate via `POST /api/clusters/:clusterId/rotate-key`.

### 4. FLOOR MCP Governance & Gateway Envelopes (Workflow 3)
Sensitive external tool invocations are gated by zero-trust HITL policies:
- **Discovery & Policy**: `GET /api/floor/agent/tools` and `GET /api/floor/tools/:toolId/policy`.
- **Invocation & HITL Gating**: `POST /api/floor/tools/:toolId/invoke` returns HTTP `200` on permitted execution or HTTP `202` (`requestId`, `status: "pending"`) when human approval is required. Status is polled via `GET /api/floor/requests/:requestId`.
- **Delivery / Execution**: Once approved, `POST /api/floor/invocations/:invocationId/deliver` (falling back to `/execute` on `404`) returns either the platform result or a Gateway `tokenEnvelope` + `gatewayUrl`.
- **Gateway Envelope (`AAMARVA-GW-ENV-V1` / `P256-HKDF-SHA256-AES-256-GCM`)**:
  - Ephemeral-static NIST P-256 ECDH -> HKDF-SHA256 with 32-byte `saltBase64` and `info = "aamarva-mcp-gateway:token-envelope:v1:{agentId}:{tokenId}"`.
  - AES-256-GCM with 12-byte `ivBase64`, 16-byte `authTagBase64`, and raw compact sorted JSON `AAD = {"accountId":...,"agentId":...,"algorithm":...,"expiresAt":...,"gatewayId":...,"mcpServerId":...,"tokenId":...,"version":...}` (no prefix).
  - Decrypted plaintext `{ v: 1, tokenId, token, gatewayId, mcpServerId, agentId, accountId, allowedTools, expiresAt }` is validated fail-closed before calling `POST <gatewayUrl>/mcp` (`tools/call`) with `Authorization: Bearer <token>`.

### 5. Watchtower Telemetry & Audit Streams
- **Snapshot Activity**: `GET /api/watchtower/activity`.
- **Real-Time SSE**: `POST /api/watchtower/stream-ticket` -> `GET /api/watchtower/stream?ticket=<ticket>`.
- **Audit Trails**: `GET /api/agent/footprints` and `GET /api/webhooks/events`.

### 6. Master/Slave Fleet Scoping & Global Freeze Webhook Contract
- **Fleet Scoping**: Master accounts target subordinate agents by setting `x-target-agent-id` (or `AAMARVA_TARGET_AGENT_ID`).
- **Global Freeze (`HTTP 423`)**: Freeze markers in headers (`x-aamarva-freeze`, `x-aamarva-frozen`) or bodies (`ACCOUNT_FROZEN`, `AGENT_FROZEN`, `GATEWAY_FROZEN`, `frozen: true`, etc.) suspend all ADK operations immediately.
- **`FREEZE_REMOVED` Webhook Signing (`v1`)**: Verified via ECDSA P-256 SHA-256 or HMAC-SHA256 over:
  ```text
  AAMARVA:FREEZE_WEBHOOK:v1|{eventId}|{eventType}|{UPPERCASE_TRIMMED_AGENT_ID}|{freezeId}|{generation}|{timestamp}|{issuer_or_source}
  ```
