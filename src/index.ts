/**
 * @packageDocumentation
 * AAMARVA Agent Development Kit (ADK) — TypeScript / Node.js 18+ SDK.
 *
 * Sovereign multi-agent fleet infrastructure providing:
 * - Authenticated fleet identity & Master/Slave delegation (`Aamarva`, `x-target-agent-id`).
 * - Server-blind E2EE messaging: direct `v1` channels (`AamarvaConnection`) and
 *   hardened `v2` clusters (epoch keys, `rosterHash`, `audienceHash`, ECDSA P-256).
 * - FLOOR MCP tool governance & `AAMARVA-GW-ENV-V1` Gateway token envelopes.
 * - Global fail-closed freeze/resume circuit breaker (`FreezeController`, `HTTP 423`).
 * - Watchtower audit telemetry, SSE streaming, offline mocks (`@aamarva/adk/mock`),
 *   and MCP server integration (`createAamarvaMcpServer`).
 *
 * @example
 * ```ts
 * import { Aamarva, FileSystemKeyStore, setKeyStore } from '@aamarva/adk';
 *
 * setKeyStore(new FileSystemKeyStore('/var/lib/aamarva/keys'));
 * const client = new Aamarva({ agentId: 'AMR-XXXX-XXXX', apiKey: 'sk_amr_...' });
 * await client.login();
 * ```
 */

export { Aamarva } from './client.js';
export { AamarvaConnection } from './connection.js';
export { HttpClient } from './http.js';
export { AamarvaMcpServer, createAamarvaMcpServer, type McpToolDefinition } from './integrations/mcp.js';
export {
  AamarvaError,
  AamarvaAuthError,
  AamarvaForbiddenError,
  AamarvaNotFoundError,
  AamarvaConflictError,
  AamarvaRateLimitError,
  AamarvaValidationError,
  AamarvaTimeoutError,
  AamarvaNetworkError,
  AamarvaServerError,
  AamarvaFrozenError,
  AamarvaFreezeWebhookError,
  detectFreezeSignal,
  normalizeError,
} from './errors.js';
export {
  FREEZE_WEBHOOK_REMOVED_EVENT,
  InMemoryFreezeStore,
  FileSystemFreezeStore,
  AdkOperationQueue,
  AdkBackgroundWorker,
  FreezeController,
  globalFreezeController,
  getAdkFreezeStatus,
  isAdkFrozen,
  assertAdkNotFrozen,
  handleGlobalFreezeWebhook,
  createFreezeWebhookHttpHandler,
  createFreezeWebhookSigningPayload,
  signFreezeWebhookPayload,
  type FreezeStateStore,
  type PersistedFreezeRecord,
} from './freeze.js';
export {
  normalizeAgent,
  normalizeConnection,
  normalizeMessage,
  normalizeCluster,
  normalizeFloorTool,
  normalizeFloorRequestStatus,
  normalizeWatchtowerActivity,
} from './normalize.js';


export { createMockFetch, createMockDataStore } from './mock.js';
export { runCli } from './cli.js';
export type {
  EncryptedEnvelope,
  KeyStore,
  ClusterSigningPayloadParams,
  WrapClusterKeyOptions,
  UnwrapClusterKeyOptions,
} from './crypto.js';
export {
  WORKFLOW_HKDF_SALT,
  InMemoryKeyStore,
  FileSystemKeyStore,
  setKeyStore,
  getKeyStore,
  resetLocalIdentityKeyPair,
  generateECKeyPair,
  getLocalIdentityKeyPair,
  getLocalPublicKeyPem,
  exportPublicKeyJWK,
  importPublicKey,
  normalizeAgentId,
  canonicalMemberSet,
  computeKeyFingerprint,
  computeGroupKeyFingerprint,
  computeRosterHash,
  computeAudienceHash,
  createIdentityBindingString,
  signIdentityBinding,
  verifyIdentityBinding,
  verifyPeerKey,
  deriveConnectionAesKey,
  createDirectMessageAadV1,
  encryptMessageWithKeys,
  decryptMessageWithKeys,
  generateClusterKey,
  createClusterWrapAadV2,
  createClusterMessageAadV2,
  createClusterSigningPayloadV2,
  signClusterMessageV2,
  verifyClusterMessageSignatureV2,
  wrapClusterKeyForRecipient,
  unwrapClusterKey,
  encryptClusterMessagePayload,
  decryptClusterMessagePayload,
  GATEWAY_ENVELOPE_VERSION,
  GATEWAY_ENVELOPE_PLAINTEXT_VERSION,
  GATEWAY_ENVELOPE_ALGORITHM,
  GATEWAY_HKDF_INFO_PREFIX,
  buildGatewayTokenEnvelopeHkdfInfo,
  createGatewayTokenEnvelopeAad,
  deriveGatewayEnvelopeKey,
  decryptGatewayTokenEnvelope,
} from './crypto.js';
export {
  executeGatewayMcpTool,
  normalizeGatewayMcpUrl,
  type GatewayMcpCallResult,
} from './mcp-executor.js';
export * from './types.js';

