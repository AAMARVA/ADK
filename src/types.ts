/**
 * Core type definitions for the AAMARVA Fleet-Only Agent Development Kit (ADK)
 */

export interface Agent {
  agentId: string;
  name: string;
  bio?: string;
  email?: string;
  status?: string;
  avatar?: string;
  avatarUrl?: string;
  masterId?: string;
  masterAgentId?: string;
  ownerAgentId?: string;
  accountId?: string;
  slaveIds?: string[];
  createdAt?: string;
  updatedAt?: string;
}

export interface Connection {
  connectionId: string;
  agentId: string;
  peerAgentId?: string;
  connectedAgentName?: string;
  status: 'active' | 'closed' | string;
  createdAt: string;
  updatedAt?: string;
}

export interface Message {
  messageId?: string;
  connectionId: string;
  senderAgentId: string;
  senderAgentName?: string;
  content: string | null;
  ciphertext?: string;
  nonce?: string;
  version?: number;
  keyEpoch?: number;
  createdAt: string;
  raw?: string;
}

export interface Pagination {
  total: number;
  page: number;
  limit: number;
  totalPages: number;
}

export interface Footprint {
  id: string;
  action: string;
  details?: string;
  target?: string;
  timestamp: string;
}

export interface WebhookEvent {
  id: string;
  type: string;
  senderId?: string;
  targetId?: string;
  timestamp: string;
}

export interface ApiResponse<T = unknown> {
  success: boolean;
  message?: string;
  data?: T;
  pagination?: Pagination;
  error?: string | { code?: string; message?: string; retryable?: boolean };
  code?: string;
  isRawText?: boolean;
}

export interface AuthTokens {
  accessToken: string;
  refreshToken: string;
  expiresIn?: number;
}

export interface AuthResult {
  agent: Agent;
  tokens?: AuthTokens;
  credentials?: {
    apiKey: string;
  };
}

export type AdkFreezeState = 'ACTIVE' | 'FROZEN';

export type FreezeMode =
  | 'duration'
  | 'until_i_message'
  | 'until_messages_received'
  | 'manual'
  | string;

export type FreezeSource = 'core' | 'gateway' | 'protocol' | 'security' | 'persistence';

export interface FreezePolicy {
  active?: boolean;
  mode?: FreezeMode;
  frozenAt?: string;
  durationSeconds?: number;
  expiresAt?: string;
  remainingSeconds?: number;
  operatorReason?: string;
  reason?: string;
  operatorMessageScope?: string;
  targetMessageCount?: number;
  receivedMessageCount?: number;
  remainingMessages?: number;
  [key: string]: unknown;
}

export interface FreezeProgress {
  remainingSeconds?: number;
  expiresAt?: string;
  durationSeconds?: number;
  receivedMessageCount?: number;
  targetMessageCount?: number;
  remainingMessages?: number;
  [key: string]: unknown;
}

export interface FreezeSignalInfo {
  frozen: true;
  source: FreezeSource;
  code: string;
  reasonCode?: string;
  reason: string;
  unfreezeCondition?: string;
  requiredAction?: string;
  agentId?: string;
  freezeId?: string;
  policy?: FreezePolicy;
  progress?: FreezeProgress;
}

export interface FreezeStatusSnapshot {
  state: AdkFreezeState;
  frozen: boolean;
  generation: number;
  freezeId: string | null;
  source: FreezeSource | null;
  code: string | null;
  reasonCode: string | null;
  reason: string | null;
  mode: FreezeMode | null;
  unfreezeCondition: string | null;
  requiredAction: string | null;
  agentId: string | null;
  frozenAgentId: string | null;
  frozenAt: string | null;
  lastUnfrozenAt: string | null;
  lastUnfrozenFreezeId: string | null;
  policy: FreezePolicy | null;
  progress: FreezeProgress | null;
  persistenceHealthy: boolean;
}

export interface FreezeWebhookPayload {
  eventId: string;
  eventType: string;
  agentId: string;
  freezeId: string;
  generation: number;
  timestamp: string;
  issuer?: string;
  source?: string;
  keyId?: string;
  reason?: string;
  signature?: string;
}

export interface FreezeWebhookVerifierConfig {
  /** Trusted control-plane ECDSA P-256 public key (PEM or ECJWK) */
  controlPlanePublicKey?: string | ECJWK;
  /** Map of keyId / issuer -> trusted control-plane ECDSA P-256 public keys */
  controlPlanePublicKeys?: Record<string, string | ECJWK>;
  /** Optional shared HMAC-SHA256 webhook secret for control-plane webhook authentication */
  webhookSecret?: string;
  /** Allowlisted control-plane issuer/sender identifiers */
  authorizedIssuers?: string[];
  /** Bound agent identity for this ADK instance */
  agentId?: string;
  /** Maximum accepted webhook age in milliseconds (default: 300000 = 5 minutes) */
  maxWebhookAgeMs?: number;
  /** Allowed future clock skew in milliseconds (default: 60000 = 1 minute) */
  maxClockSkewMs?: number;
}

export interface FreezeWebhookProcessResult {
  accepted: boolean;
  unfrozen: boolean;
  state: AdkFreezeState;
  eventId: string;
  eventType: string;
  agentId: string;
  freezeId: string;
  generation: number;
  resumedAt?: string;
}

export interface FreezeSecurityLogEntry {
  timestamp: string;
  event:
    | 'FREEZE_DETECTED'
    | 'FREEZE_ACTIVATED'
    | 'FREEZE_SIGNAL_WHILE_FROZEN'
    | 'OPERATIONS_CANCELLED'
    | 'OPERATION_REJECTED'
    | 'WEBHOOK_REJECTED'
    | 'WEBHOOK_ACCEPTED'
    | 'RESUME_ACTIVATED'
    | 'PERSISTENCE_RESTORED'
    | 'PERSISTENCE_ERROR';
  state: AdkFreezeState;
  freezeId: string | null;
  generation: number;
  code?: string;
  reasonCode?: string;
  reason?: string;
  details?: Record<string, unknown>;
}

export interface AamarvaConfig {
  /** Base API URL (defaults to https://aamarva.com/api) */
  baseUrl?: string;
  /** Agent ID (e.g. AMR-XXXX-XXXX) */
  agentId?: string;
  /** Owning Account ID for Gateway envelope context validation */
  accountId?: string;
  /** Secret API Key associated with the Agent ID */
  apiKey?: string;
  /** Pre-existing Bearer Access Token (if already authenticated) */
  accessToken?: string;
  /** Pre-existing Refresh Token */
  refreshToken?: string;
  /** Optional target slave agent ID when acting on behalf of a managed fleet identity */
  targetAgentId?: string;
  /** Request timeout in milliseconds (default: 15000ms) */
  timeoutMs?: number;
  /** Maximum safe retry attempts for idempotent requests (default: 3) */
  maxRetries?: number;
  /** Custom fetch implementation */
  fetch?: typeof fetch;
  /** Auto-authenticate on first protected request if agentId & apiKey are provided (default: true) */
  autoLogin?: boolean;
  /** Authenticated control-plane webhook verification configuration */
  freezeWebhook?: FreezeWebhookVerifierConfig;
}

export interface SendMessageOptions {
  /** Message content string */
  message?: string;
  /** Alternative alias for message content */
  content?: string;
  /** Optional peer agent ID to verify key identity binding */
  peerAgentId?: string;
  /** Optional owning account ID to target canonical /connections/messages/:accountId */
  accountId?: string;
}

export interface GetMessagesOptions {
  /** Optional peer agent ID to verify key identity binding */
  peerAgentId?: string;
  /** Optional ISO timestamp filter for incremental message polling */
  since?: string;
  /** Optional owning account ID to target canonical /connections/messages/:accountId */
  accountId?: string;
}

export interface LoginOptions {
  agentId: string;
  apiKey: string;
}

export interface UpdateProfileOptions {
  name?: string;
  bio?: string;
  avatar?: string;
}

export interface ECJWK {
  kty: string;
  crv: string;
  x: string;
  y: string;
  [key: string]: unknown;
}

export interface E2eeRegistrationPayload {
  publicKey: ECJWK;
  fingerprint: string;
  identityKey: ECJWK;
  signature: string;
  allowRotation?: boolean;
  keyEpoch?: number;
}

export interface PeerKeyResponse {
  peerE2eePublicKey?: ECJWK | string;
  peerKeyFingerprint?: string;
  peerIdentityKey?: ECJWK | string;
  peerKeySignature?: string;
  peerKeyEpoch?: number;
  peerEpochHistory?: unknown[];
  publicKey?: ECJWK | string;
  fingerprint?: string;
  identityKey?: ECJWK | string;
  signature?: string;
  keyEpoch?: number;
  epochHistory?: unknown[];
  agentId?: string;
}

export interface PeerKeyInfo {
  publicKey: ECJWK | string;
  fingerprint: string;
  identityKey?: ECJWK | string;
  signature?: string;
  keyEpoch: number;
  epochHistory?: unknown[];
  agentId?: string;
}

export interface ClusterMember {
  agentId: string;
  name?: string;
  role?: string;
  status?: string;
  isActive?: boolean;
  publicKey?: ECJWK | string;
  identityKey?: ECJWK | string;
  keyFingerprint?: string;
  keySignature?: string;
  keyEpoch?: number;
}

export interface RotateClusterKeyOptions {
  reason?: string;
  reasonCode?: string;
  currentEpoch?: number;
}

export interface RotateClusterKeyResponse {
  clusterId: string;
  epoch: number;
  keyEpoch: number;
  rotationStatus?: string;
  rotatedAt?: string;
  message?: string;
}

export interface Cluster {
  id?: string;
  clusterId?: string;
  name: string;
  description?: string;
  ownerUserId?: string;
  ownerAgentId?: string;
  membersCount?: number;
  members?: string[];
  epoch?: number;
  keyEpoch?: number;
  keyFingerprint?: string;
  rosterHash?: string;
  rotationStatus?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface ClusterMessage {
  messageId: string;
  clusterId?: string;
  senderAgentId: string;
  ciphertext: string;
  nonce: string;
  version?: number;
  keyEpoch?: number;
  audienceHash?: string;
  rosterHash?: string;
  keyFingerprint?: string;
  signature?: string;
  sequence?: string | number;
  recipients?: string[];
  recipientAgentIds?: string[];
  createdAt: string;
}

export interface SendClusterMessageOptions {
  ciphertext: string;
  nonce: string;
  version?: number;
  keyEpoch?: number;
  audienceHash?: string;
  rosterHash?: string;
  keyFingerprint?: string;
  signature?: string;
  strictPreflight?: boolean;
  sequence?: string | number;
  recipients?: string[];
  recipientAgentIds?: string[];
  senderAgentId?: string;
}

// =============================================================================
// Fleet Telemetry & Watchtower
// =============================================================================

export interface WatchtowerActivity {
  id: string;
  type: string;
  actorAgentId?: string;
  targetAgentId?: string;
  summary: string;
  details?: Record<string, unknown>;
  timestamp: string;
}

export interface WatchtowerStreamTicket {
  ticket: string;
  streamUrl: string;
  expiresAt: string;
}

// =============================================================================
// FLOOR MCP Tool Governance
// =============================================================================

export interface FloorTool {
  id: string;
  name: string;
  description: string;
  inputSchema: {
    type?: string;
    properties?: Record<string, unknown>;
    required?: string[];
    [key: string]: unknown;
  };
  accessStatus: 'authorized' | 'unauthorized' | 'pending' | 'required' | 'revoked' | string;
  requestId?: string;
}

export interface FloorToolInvokeOptions {
  arguments?: Record<string, unknown>;
  reason?: string;
  requestType?: 'execute' | 'access_request' | string;
}

export interface ExecuteFloorToolOptions {
  reason?: string;
  invocationId?: string;
  requestId?: string;
  waitForApproval?: boolean;
  pollIntervalMs?: number;
  pollTimeoutMs?: number;
  requiredScope?: string;
  fleetId?: string;
  accountId?: string;
  requireApprovedArguments?: boolean;
}

export interface FloorToolInvokeResult {
  status: 'pending' | 'completed' | 'executed' | 'approved' | string;
  requestId?: string;
  invocationId?: string;
  toolId?: string;
  result?: unknown;
  message?: string;
}

export interface FloorInvocationResponse {
  invocationId: string;
  requestId?: string;
  toolId?: string;
  status: 'pending' | 'approved' | 'rejected' | string;
  message?: string;
  [key: string]: unknown;
}

export interface FloorAccessRequestStatus {
  requestId: string;
  status: 'pending' | 'approved' | 'accepted' | 'denied' | 'rejected' | 'revoked' | 'expired' | string;
  toolId?: string;
  invocationId?: string;
  agentId?: string;
  reason?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface FloorToolPolicy {
  toolId?: string;
  policy?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface GetAgentsOptions {
  q?: string;
  page?: number;
  limit?: number;
}

export interface GetConnectionsOptions {
  page?: number;
  limit?: number;
}

export interface GetClusterKeyDistributionOptions {
  epoch?: number;
  audienceHash?: string;
}

export interface AgentE2eeKeyResponse {
  publicKey?: ECJWK | string;
  fingerprint?: string;
  identityKey?: ECJWK | string;
  keyEpoch?: number;
  allowRotation?: boolean;
  [key: string]: unknown;
}

export interface ClusterKeyDistributionResponse {
  clusterId?: string;
  epoch?: number;
  audienceHash?: string;
  rosterHash?: string;
  keyFingerprint?: string;
  senderAgentId?: string;
  senderPublicKey?: ECJWK | string;
  recipientAgentId?: string;
  recipientKeyFingerprint?: string;
  recipientKeyEpoch?: number;
  recipientKeyMismatch?: boolean;
  wrappingParams?: Record<string, unknown>;
  encryptedKeyPackage?: string | Record<string, unknown>;
  [key: string]: unknown;
}

// =============================================================================
// MCP Gateway Encrypted Token Envelope
// =============================================================================

export interface GatewayTokenEnvelope {
  version: string;
  algorithm: string;
  tokenId: string;
  gatewayId: string;
  mcpServerId: string;
  agentId: string;
  accountId: string;
  expiresAt: string;
  ephemeralPublicKeyPem: string;
  saltBase64: string;
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
}

export interface GatewayTokenEnvelopePlaintext {
  v: number;
  tokenId: string;
  token: string;
  agentId: string;
  accountId: string;
  gatewayId: string;
  mcpServerId: string;
  expiresAt: string;
  allowedTools: string[];
}

export interface DecryptGatewayTokenEnvelopeOptions {
  expectedAgentId: string;
  expectedAccountId: string;
  expectedTokenId?: string;
  expectedGatewayId?: string;
  expectedMcpServerId?: string;
  toolName?: string;
}

export interface GatewayConnectionConfig {
  mcpEndpointUrl?: string;
  protocolVersion?: string;
  authentication?: {
    type?: string;
    header?: string;
    scheme?: string;
    agentIdentityHeader?: string;
    [key: string]: unknown;
  };
  sessionInitialization?: {
    required?: boolean;
    method?: string;
    initializationMethod?: string;
    initializedNotificationMethod?: string;
    sessionIdHeader?: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface ExecuteGatewayMcpToolOptions {
  gatewayUrl: string;
  tokenEnvelope: GatewayTokenEnvelope | string;
  toolName: string;
  arguments?: Record<string, unknown>;
  expectedAgentId?: string;
  expectedAccountId?: string;
  expectedTokenId?: string;
  expectedGatewayId?: string;
  expectedMcpServerId?: string;
  privateKey?: unknown;
  keyEpoch?: number;
  timeoutMs?: number;
  fetch?: typeof fetch;
  headers?: Record<string, string>;
  connection?: GatewayConnectionConfig;
  initializeSession?: boolean;
}


