# Global Automatic Freeze, Suspension, and Webhook-Based Resume

The AAMARVA ADK (TypeScript & Python) enforces a global, process-wide, fail-closed freeze mechanism across all ADK components (`Aamarva`, `HttpClient`, `AamarvaConnection`, Gateway MCP execution, `AdkOperationQueue`, `AdkBackgroundWorker`, MCP servers, and framework adapters).

## 1. Global State Machine

- **`ACTIVE`**: Normal ADK operation.
- **`FROZEN`**: Complete suspension of all ADK-managed activity.

The global freeze state is shared process-wide (`globalFreezeController` in TypeScript / `global_freeze_controller` in Python) and takes precedence over pending operations, queues, retries, polling loops, background workers, credential refresh, and token/tool requests.

The ADK **never** treats elapsed time (`expiresAt`, `remainingSeconds`), counters, or retries as permission to unfreeze. Transitioning from `FROZEN` back to `ACTIVE` requires an explicit, cryptographically verified `FREEZE_REMOVED` webhook from the AAMARVA control plane.

## 2. Automatic Freeze Triggers

The centralized freeze detector (`detectFreezeSignal`) inspects HTTP error bodies, HTTP 200 payloads, Gateway JSON-RPC responses, and response headers (`x-aamarva-freeze`, `x-aamarva-frozen`, `x-aamarva-freeze-id`, `x-aamarva-freeze-mode`) across:

- Explicit Core/Gateway freeze error codes (`ACCOUNT_FROZEN`, `AGENT_FROZEN`, `GATEWAY_FROZEN`, `EXECUTION_FROZEN`, `FLEET_FROZEN`, `ADK_FROZEN`, `WORKSPACE_FROZEN`, `SYSTEM_FROZEN`)
- Protocol freeze flags (`frozen: true`, `isFrozen: true`, `freeze.active: true`, `freezePolicy.active: true`)
- `reasonCode` values prefixed with `FREEZE_`
- All 4 Core freeze modes (`duration`, `until_i_message`, `until_messages_received`, `manual`)

Ordinary HTTP `401`, `403`, `429`, `500`, timeouts, and network errors without explicit freeze markers preserve their standard typed errors and do **not** trigger a freeze.

## 3. Immediate Activity Suspension & Post-Resume Isolation

Upon entering `FROZEN`:

1. `generation` increments atomically and `freezeId` is recorded.
2. Active cancellable operations (`AbortController` / cancellation events) and retry/polling waits (`sleepCancellable`) are aborted immediately.
3. Un-cancellable in-flight requests whose responses resolve after a freeze transition are discarded before returning results or triggering downstream actions.
4. All `AdkOperationQueue` instances clear pending items and become **permanently invalidated** (pre-freeze queued tasks never replay after resume).
5. All `AdkBackgroundWorker` schedules stop immediately and do not auto-restart upon resume.
6. In-memory session credentials (`accessToken`, `refreshToken`, `clusterKeyCache`, pending FLOOR requests, key-registration flags) are purged so callers must re-authenticate after unfreezing.
7. While `FROZEN`, every ADK call fails immediately with `AamarvaFrozenError` (HTTP `423`) with **zero** outbound requests to Core, Gateway, or token endpoints.

## 4. Persistence Across Restarts

By default, freeze state and replay-protection event IDs persist atomically to disk (`FileSystemFreezeStore`, `0o700` directory, `0o600` file, symlink checks):

- Default path: `~/.aamarva/freeze-state.json`
- Override path: `AAMARVA_FREEZE_STATE_PATH`
- Opt out of filesystem persistence (e.g., ephemeral tests): `AAMARVA_DISABLE_PERSISTENT_FREEZE=true`
- Fail startup if filesystem persistence cannot initialize: `AAMARVA_REQUIRE_PERSISTENT_FREEZE=true`

If persisted freeze state is corrupt, malformed, symlinked, or unreadable, the controller **fails closed into `FROZEN`**.

## 5. Authenticated Control-Plane `FREEZE_REMOVED` Webhook

### Webhook Payload Schema

```json
{
  "eventId": "evt_unfreeze_01",
  "eventType": "FREEZE_REMOVED",
  "agentId": "AGT-1234",
  "freezeId": "frz_core_987",
  "generation": 1,
  "timestamp": "2026-01-01T00:00:00.000Z",
  "issuer": "aamarva-control-plane",
  "keyId": "cp-key-1",
  "signature": "<base64-ecdsa-or-hex-hmac>"
}
```

### Canonical Signing Payload (`v1`)

Both `ECDSA P-256 SHA-256` (IEEE P1363 64-byte raw or DER base64) and `HMAC-SHA256` (hex or base64, optional `sha256=` prefix) verify against the exact `|`-delimited UTF-8 string:

```text
AAMARVA:FREEZE_WEBHOOK:v1|{eventId}|{eventType}|{UPPERCASE_TRIMMED_AGENT_ID}|{freezeId}|{generation}|{timestamp}|{issuer_or_source}
```

### Mandatory Validation Checks (Fail Closed)

A webhook transitions `FROZEN -> ACTIVE` **only** if all checks succeed:

1. `eventType === "FREEZE_REMOVED"` (events like `FREEZE_REQUESTED`, `FREEZE_PENDING`, `FREEZE_EXTENDED`, `FREEZE_ACTIVE`, or generic `200 { ok: true }` are rejected).
2. Trusted verifier key (`controlPlanePublicKey` / `controlPlanePublicKeys` or `webhookSecret`) is configured.
3. Sender `issuer` / `source` is in `authorizedIssuers` (when configured) and `x-aamarva-issuer` header does not conflict with payload `issuer`.
4. `eventId` has not already been processed (persistent replay cache).
5. `timestamp` is valid ISO-8601 within `maxWebhookAgeMs` (default 300,000 ms) and `maxClockSkewMs` (default 60,000 ms).
6. Cryptographic signature verifies against the canonical payload (`signature` field or `x-aamarva-signature` header).
7. `agentId` matches the bound ADK agent identity (case-insensitive).
8. ADK is currently `FROZEN` and `freezeId` + `generation` match the active freeze context atomically at commit time (freeze always wins over concurrent unfreeze attempts).

### Integration Helpers

- **TypeScript**:
  - `client.handleFreezeWebhook(payload, options?)` or `handleGlobalFreezeWebhook(payload, options?)`
  - Express/Node HTTP endpoint middleware: `client.createFreezeWebhookHandler(verifierOverride?)` or `createFreezeWebhookHttpHandler(verifierOverride?)`
  - Security audit logs: `client.getFreezeSecurityLogs()`
- **Python**:
  - `client.handle_freeze_webhook(payload, verifier=..., ...)` or `handle_global_freeze_webhook(...)`
  - Security audit logs: `client.get_freeze_security_logs()`

---

## Related Documentation

- [Documentation Hub](./README.md)
- [Security Architecture](../SECURITY.md)
- [Protocol Wire Contracts](../PROTOCOL.md)
- [ADK Specification](../ADK_SPEC.md)
