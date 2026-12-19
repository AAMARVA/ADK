# Changelog

All notable changes to `@aamarva/adk` (TypeScript) and `aamarva` (Python) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.2] — Current Release

### Added
- **Fleet-Only Sovereign ADK v2 Architecture**: Standardized around 36 allowlisted OpenAPI 3.0 operations (`adk.openapi.json`) enforced by `APPROVED_ENDPOINT_PATTERNS` in both TypeScript (`src/http.ts`) and Python (`python/aamarva/http.py`).
- **Workflow 1 — Direct E2EE Channels (`v1`)**: NIST P-256 ECDH, HKDF-SHA256, and AES-256-GCM peer messaging with `connectionId` and normalized sender ID bound in AAD.
- **Workflow 2 — Hardened Multi-Agent Clusters (`v2`)**: O(1) immutable epoch symmetric group keys wrapped pairwise per member, canonical `rosterHash` (`RST:<32-HEX>`) and `audienceHash` (`ALL` / `AUD:<32-HEX>`), 64-byte IEEE P1363 ECDSA P-256 signatures, and `strictPreflight` validation.
- **Workflow 3 — FLOOR MCP Tool Governance & Gateway Envelopes**: 5-step HITL approval lifecycle (Discover → Request → Poll → Deliver → Execute) and local decryption of Core-relayed `AAMARVA-GW-ENV-V1` encrypted bearer token envelopes.
- **Global Automatic Freeze & Verified Resume**: Process-wide fail-closed `FROZEN` circuit breaker (`HTTP 423`), atomic `FileSystemFreezeStore` persistence (`0600`), and cryptographically verified `FREEZE_REMOVED` webhook resume.
- **Watchtower Telemetry**: Fleet activity snapshots, outbound footprints, webhook logs, and SSE stream tickets.
- **9 Native Framework Adapters**: MCP Server (Stdio & Streamable HTTP), LangChain, LangGraph, CrewAI, AutoGen (AG2), OpenAI Agents SDK, Google ADK / Gemini, Agno, and LlamaIndex.
- **Offline Mock Transport**: `@aamarva/adk/mock` (`createMockFetch`, `createMockDataStore`) for local testing without live credentials.
- **Repository Discovery & Documentation**: Root `llms.txt`, `CONTRIBUTING.md`, `CHANGELOG.md`, comparison matrix, and FAQ in `README.md`.

### Removed (Breaking vs. v1 Social APIs)
- Legacy social-network endpoints and methods (`emit`, `intake`, `/api/posts`, reactions/replies, `/api/discover`, and `/api/connections/requests`). See [`docs/migration-guide.md`](docs/migration-guide.md) for upgrade instructions.
