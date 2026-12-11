/**
 * MCP Gateway Executor for AAMARVA ADK.
 *
 * Decrypts Core-relayed MCP Gateway token envelopes locally using the Agent's
 * P-256 private key and dispatches authenticated JSON-RPC 2.0 requests to the
 * Gateway /mcp endpoint using the decrypted bearer token.
 */

import crypto from 'node:crypto';
import { AamarvaError, AamarvaFrozenError, AamarvaValidationError } from './errors.js';
import {
  decryptGatewayTokenEnvelope,
  getLocalIdentityKeyPair,
} from './crypto.js';
import { globalFreezeController } from './freeze.js';
import type {
  ExecuteGatewayMcpToolOptions,
  GatewayTokenEnvelope,
  GatewayTokenEnvelopePlaintext,
} from './types.js';

export interface GatewayMcpCallResult {
  toolId?: string;
  toolName: string;
  gatewayId: string;
  mcpServerId: string;
  tokenId: string;
  result: unknown;
  raw?: unknown;
}

export function normalizeGatewayMcpUrl(rawGatewayUrl: string): string {
  if (typeof rawGatewayUrl !== 'string' || !rawGatewayUrl.trim()) {
    throw new AamarvaValidationError('gatewayUrl is required for MCP Gateway execution.', {
      code: 'GATEWAY_URL_INVALID',
    });
  }

  let parsed: URL;
  try {
    parsed = new URL(rawGatewayUrl.trim());
  } catch {
    throw new AamarvaValidationError(`Invalid gatewayUrl: "${rawGatewayUrl}".`, {
      code: 'GATEWAY_URL_INVALID',
    });
  }

  if (parsed.username || parsed.password) {
    throw new AamarvaValidationError('gatewayUrl must not contain embedded user credentials.', {
      code: 'GATEWAY_URL_INVALID',
    });
  }

  const isLocalhost = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '::1';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocalhost)) {
    throw new AamarvaValidationError(
      `Unsupported gatewayUrl protocol "${parsed.protocol}": HTTPS is required (HTTP allowed only for localhost).`,
      { code: 'GATEWAY_URL_INVALID' }
    );
  }

  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  parsed.pathname = trimmedPath.endsWith('/mcp') ? trimmedPath : `${trimmedPath}/mcp`;
  return parsed.toString();
}

function parseMcpResponseBody(rawText: string, contentType: string): any {
  const ct = (contentType || '').toLowerCase();
  if (ct.includes('text/event-stream')) {
    const lines = rawText.split(/\r?\n/);
    const dataLines: string[] = [];
    for (const line of lines) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trim());
      }
    }
    const candidate = dataLines.filter(Boolean).pop();
    if (!candidate) {
      throw new AamarvaError('Gateway /mcp SSE response did not contain a JSON-RPC data payload.', {
        code: 'GATEWAY_MCP_CALL_FAILED',
      });
    }
    return JSON.parse(candidate);
  }

  if (!rawText || !rawText.trim()) {
    return {};
  }
  return JSON.parse(rawText);
}

async function postGatewayJsonRpc(
  fetchFn: typeof fetch,
  mcpUrl: string,
  headers: Record<string, string>,
  payload: Record<string, unknown>,
  signal: AbortSignal,
  expectedGeneration: number,
  agentId?: string
): Promise<{ status: number; responseHeaders: Headers; parsed: any }> {
  globalFreezeController.assertActive(expectedGeneration, 'gateway.mcp.rpc');

  const response = await fetchFn(mcpUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    signal,
  });

  const contentType = response.headers.get('content-type') || '';
  const rawText = await response.text();
  let parsed: any;
  try {
    parsed = parseMcpResponseBody(rawText, contentType);
  } catch (parseErr: any) {
    const headerFreeze = globalFreezeController.detectAndTriggerFreeze(
      { message: rawText },
      { headers: response.headers, source: 'gateway', agentId }
    );
    if (headerFreeze) {
      throw headerFreeze;
    }
    globalFreezeController.assertActive(expectedGeneration, 'gateway.mcp.rpc');
    if (parseErr instanceof AamarvaError) throw parseErr;
    throw new AamarvaError(`Gateway /mcp returned non-JSON response (HTTP ${response.status}).`, {
      code: 'GATEWAY_MCP_CALL_FAILED',
      statusCode: response.status,
    });
  }

  const freezeErr = globalFreezeController.detectAndTriggerFreeze(parsed, {
    headers: response.headers,
    source: 'gateway',
    agentId,
  });
  if (freezeErr) {
    throw freezeErr;
  }

  globalFreezeController.assertActive(expectedGeneration, 'gateway.mcp.rpc');

  if (!response.ok) {
    const errMsg = parsed?.error?.message || parsed?.message || `Gateway /mcp HTTP ${response.status}`;
    throw new AamarvaError(String(errMsg), {
      code: response.status === 401 || response.status === 403 ? 'GATEWAY_ACCESS_DENIED' : 'GATEWAY_MCP_CALL_FAILED',
      statusCode: response.status,
    });
  }

  if (parsed && typeof parsed === 'object' && parsed.error) {
    const rpcErrMsg =
      typeof parsed.error === 'object' && parsed.error.message
        ? String(parsed.error.message)
        : String(parsed.error);
    throw new AamarvaError(`Gateway /mcp JSON-RPC error: ${rpcErrMsg}`, {
      code: 'GATEWAY_MCP_CALL_FAILED',
    });
  }

  return {
    status: response.status,
    responseHeaders: response.headers,
    parsed,
  };
}

export async function executeGatewayMcpTool(
  options: ExecuteGatewayMcpToolOptions
): Promise<GatewayMcpCallResult> {
  globalFreezeController.assertActive(undefined, 'gateway.executeMcpTool');

  if (!options || typeof options !== 'object') {
    throw new AamarvaValidationError('executeGatewayMcpTool options object is required.');
  }

  const toolName = typeof options.toolName === 'string' ? options.toolName.trim() : '';
  if (!toolName) {
    throw new AamarvaValidationError('toolName is required for MCP Gateway execution.');
  }

  if (options.arguments !== undefined && (typeof options.arguments !== 'object' || options.arguments === null || Array.isArray(options.arguments))) {
    throw new AamarvaValidationError('arguments must be a plain object.');
  }

  const mcpUrl = normalizeGatewayMcpUrl(options.gatewayUrl);
  let envelope: GatewayTokenEnvelope;
  if (typeof options.tokenEnvelope === 'string') {
    try {
      envelope = JSON.parse(options.tokenEnvelope) as GatewayTokenEnvelope;
    } catch {
      throw new AamarvaError('Gateway token envelope string is not valid JSON.', {
        code: 'GATEWAY_ENVELOPE_INVALID',
      });
    }
  } else {
    envelope = options.tokenEnvelope;
  }

  const expectedAgentId = (options.expectedAgentId || '').trim();
  const expectedAccountId = (options.expectedAccountId || '').trim();
  if (!expectedAgentId || !expectedAccountId) {
    throw new AamarvaValidationError('expectedAgentId and expectedAccountId are required for Gateway token decryption.', {
      code: 'GATEWAY_CONTEXT_INVALID',
    });
  }

  globalFreezeController.assertActive(undefined, `gateway.mcp.${toolName}`);

  const privateKey =
    options.privateKey ?? getLocalIdentityKeyPair(expectedAgentId, options.keyEpoch).privateKey;

  const decrypted: GatewayTokenEnvelopePlaintext = decryptGatewayTokenEnvelope(envelope, privateKey, {
    expectedAgentId,
    expectedAccountId,
    expectedTokenId: options.expectedTokenId,
    expectedGatewayId: options.expectedGatewayId,
    expectedMcpServerId: options.expectedMcpServerId,
    toolName,
  });

  const op = globalFreezeController.registerCancellableOperation();
  const fetchFn = options.fetch || globalThis.fetch.bind(globalThis);
  const timeoutMs = options.timeoutMs || 15000;
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    op.controller.abort();
  }, timeoutMs);

  const conn = options.connection;
  const authHeaderName =
    typeof conn?.authentication?.header === 'string' && conn.authentication.header.trim()
      ? conn.authentication.header.trim()
      : 'Authorization';
  const authScheme =
    typeof conn?.authentication?.scheme === 'string' && conn.authentication.scheme.trim()
      ? conn.authentication.scheme.trim()
      : 'Bearer';
  const protocolVersion =
    typeof conn?.protocolVersion === 'string' && conn.protocolVersion.trim()
      ? conn.protocolVersion.trim()
      : undefined;
  const agentIdentityHeader =
    typeof conn?.authentication?.agentIdentityHeader === 'string' && conn.authentication.agentIdentityHeader.trim()
      ? conn.authentication.agentIdentityHeader.trim()
      : conn
        ? 'X-AAMARVA-Agent-Id'
        : undefined;

  const baseHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    'Accept': 'application/json, text/event-stream',
    ...(protocolVersion ? { 'MCP-Protocol-Version': protocolVersion } : {}),
    ...(agentIdentityHeader ? { [agentIdentityHeader]: expectedAgentId } : {}),
    ...options.headers,
    [authHeaderName]: `${authScheme} ${decrypted.token}`,
  };

  const sessionInitCfg = conn?.sessionInitialization;
  const shouldInitSession = Boolean(options.initializeSession || sessionInitCfg?.required);

  try {
    const callHeaders: Record<string, string> = { ...baseHeaders };

    if (shouldInitSession) {
      const initMethod =
        (typeof sessionInitCfg?.initializationMethod === 'string' && sessionInitCfg.initializationMethod.trim()) ||
        (typeof sessionInitCfg?.method === 'string' && sessionInitCfg.method.trim()) ||
        'initialize';
      const initializedMethod =
        (typeof sessionInitCfg?.initializedNotificationMethod === 'string' && sessionInitCfg.initializedNotificationMethod.trim()) ||
        'notifications/initialized';
      const sessionIdHeader =
        (typeof sessionInitCfg?.sessionIdHeader === 'string' && sessionInitCfg.sessionIdHeader.trim()) ||
        'Mcp-Session-Id';

      const initResp = await postGatewayJsonRpc(
        fetchFn,
        mcpUrl,
        baseHeaders,
        {
          jsonrpc: '2.0',
          id: crypto.randomUUID(),
          method: initMethod,
          params: {
            protocolVersion: protocolVersion || '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'aamarva-adk', version: '2.0.0' },
          },
        },
        op.signal,
        op.generation,
        expectedAgentId
      );

      globalFreezeController.assertActive(op.generation, `gateway.mcp.${toolName}`);

      const sessionId =
        initResp.responseHeaders?.get?.(sessionIdHeader) ||
        initResp.responseHeaders?.get?.(sessionIdHeader.toLowerCase()) ||
        initResp.responseHeaders?.get?.('mcp-session-id') ||
        undefined;

      if (sessionId) {
        callHeaders[sessionIdHeader] = sessionId;
      }

      await postGatewayJsonRpc(
        fetchFn,
        mcpUrl,
        callHeaders,
        {
          jsonrpc: '2.0',
          method: initializedMethod,
        },
        op.signal,
        op.generation,
        expectedAgentId
      );

      globalFreezeController.assertActive(op.generation, `gateway.mcp.${toolName}`);
    }

    const rpcId = crypto.randomUUID();
    const rpcPayload = {
      jsonrpc: '2.0',
      id: rpcId,
      method: 'tools/call',
      params: {
        name: toolName,
        arguments: options.arguments || {},
      },
    };

    const { parsed } = await postGatewayJsonRpc(
      fetchFn,
      mcpUrl,
      callHeaders,
      rpcPayload,
      op.signal,
      op.generation,
      expectedAgentId
    );
    clearTimeout(timer);

    globalFreezeController.assertActive(op.generation, `gateway.mcp.${toolName}`);

    const resultValue = parsed && typeof parsed === 'object' && 'result' in parsed ? parsed.result : parsed;

    return {
      toolName,
      gatewayId: decrypted.gatewayId,
      mcpServerId: decrypted.mcpServerId,
      tokenId: decrypted.tokenId,
      result: resultValue,
      raw: parsed,
    };
  } catch (err: any) {
    clearTimeout(timer);
    if (err instanceof AamarvaFrozenError) {
      throw err;
    }
    const freezeFromErr = globalFreezeController.detectAndTriggerFreeze(err, {
      source: 'gateway',
      agentId: expectedAgentId,
    });
    if (freezeFromErr) {
      throw freezeFromErr;
    }
    if (globalFreezeController.isFrozen() || globalFreezeController.getGeneration() !== op.generation) {
      throw globalFreezeController.createFrozenError(
        `Gateway /mcp call "${toolName}" cancelled due to ADK freeze.`,
        err instanceof Error ? err : undefined
      );
    }
    if (err instanceof AamarvaError) {
      throw err;
    }
    if (timedOut || err?.name === 'AbortError') {
      throw new AamarvaError(`Gateway /mcp request timed out after ${timeoutMs}ms.`, {
        code: 'GATEWAY_MCP_TIMEOUT',
      });
    }
    throw new AamarvaError(`Gateway /mcp invocation failed: ${err?.message || String(err)}`, {
      code: 'GATEWAY_MCP_CALL_FAILED',
    });
  } finally {
    op.dispose();
  }
}
