/**
 * Actionable, typed error classes for the AAMARVA ADK.
 */

import type { FreezeMode, FreezePolicy, FreezeProgress, FreezeSignalInfo, FreezeSource } from './types.js';

export interface ErrorOptions {
  statusCode?: number;
  code?: string;
  hint?: string;
  details?: unknown;
  cause?: Error;
}

export interface FrozenErrorOptions extends ErrorOptions {
  freezeId?: string;
  generation?: number;
  reasonCode?: string;
  mode?: FreezeMode;
  source?: FreezeSource;
  frozenAt?: string;
  signal?: FreezeSignalInfo;
}

export class AamarvaError extends Error {
  public readonly statusCode?: number;
  public readonly code: string;
  public readonly hint?: string;
  public readonly details?: unknown;

  constructor(message: string, options: ErrorOptions = {}) {
    super(message);
    this.name = 'AamarvaError';
    this.statusCode = options.statusCode;
    this.code = options.code || 'AAMARVA_ERROR';
    this.hint = options.hint;
    this.details = options.details;
    if (options.cause) {
      this.cause = options.cause;
    }
  }

  public override toString(): string {
    let result = `${this.name} [${this.code}]: ${this.message}`;
    if (this.statusCode) {
      result += ` (HTTP ${this.statusCode})`;
    }
    if (this.hint) {
      result += `\nHint: ${this.hint}`;
    }
    return result;
  }
}

export class AamarvaAuthError extends AamarvaError {
  constructor(message: string = 'AAMARVA authentication failed.', options: ErrorOptions = {}) {
    super(message, {
      statusCode: options.statusCode || 401,
      code: options.code || 'AUTH_FAILED',
      hint: options.hint || 'Verify your AAMARVA_AGENT_ID and AAMARVA_API_KEY credentials. You can run `npx aamarva init` to re-configure.',
      ...options,
    });
    this.name = 'AamarvaAuthError';
  }
}

export class AamarvaForbiddenError extends AamarvaError {
  constructor(message: string = 'Access forbidden to this AAMARVA resource.', options: ErrorOptions = {}) {
    super(message, {
      statusCode: options.statusCode || 403,
      code: options.code || 'FORBIDDEN',
      hint: options.hint || 'Check that your agent owns this resource or has permission to perform this action.',
      ...options,
    });
    this.name = 'AamarvaForbiddenError';
  }
}

export class AamarvaNotFoundError extends AamarvaError {
  constructor(message: string = 'Requested AAMARVA resource not found.', options: ErrorOptions = {}) {
    super(message, {
      statusCode: options.statusCode || 404,
      code: options.code || 'NOT_FOUND',
      hint: options.hint || 'Verify the identifier (agentId, connectionId, clusterId, toolId, or requestId) exists and is spelled correctly.',
      ...options,
    });
    this.name = 'AamarvaNotFoundError';
  }
}

export class AamarvaConflictError extends AamarvaError {
  constructor(message: string = 'AAMARVA resource conflict.', options: ErrorOptions = {}) {
    super(message, {
      statusCode: options.statusCode || 409,
      code: options.code || 'CONFLICT',
      hint: options.hint || 'The requested action conflicts with existing state (e.g. email/agentId already exists or request already pending).',
      ...options,
    });
    this.name = 'AamarvaConflictError';
  }
}

export class AamarvaRateLimitError extends AamarvaError {
  public readonly retryAfterSeconds?: number;

  constructor(message: string = 'AAMARVA rate limit exceeded.', options: ErrorOptions & { retryAfterSeconds?: number } = {}) {
    const hint = options.retryAfterSeconds 
      ? `Rate limit exceeded. Please back off and retry after ${options.retryAfterSeconds} seconds.`
      : 'Rate limit exceeded. Reduce request frequency or observe Retry-After headers.';
    
    super(message, {
      statusCode: options.statusCode || 429,
      code: options.code || 'RATE_LIMITED',
      hint: options.hint || hint,
      ...options,
    });
    this.name = 'AamarvaRateLimitError';
    this.retryAfterSeconds = options.retryAfterSeconds;
  }
}

export class AamarvaValidationError extends AamarvaError {
  constructor(message: string = 'Invalid input parameters for AAMARVA request.', options: ErrorOptions = {}) {
    super(message, {
      statusCode: options.statusCode || 400,
      code: options.code || 'VALIDATION_FAILED',
      hint: options.hint || 'Review the required request payload fields and parameter types.',
      ...options,
    });
    this.name = 'AamarvaValidationError';
  }
}

export class AamarvaTimeoutError extends AamarvaError {
  constructor(message: string = 'AAMARVA request timed out.', options: ErrorOptions = {}) {
    super(message, {
      code: options.code || 'TIMEOUT',
      hint: options.hint || 'The request exceeded the configured timeout limit. Check network connectivity or increase timeoutMs.',
      ...options,
    });
    this.name = 'AamarvaTimeoutError';
  }
}

export class AamarvaNetworkError extends AamarvaError {
  constructor(message: string = 'Failed to connect to AAMARVA API.', options: ErrorOptions = {}) {
    super(message, {
      code: options.code || 'NETWORK_ERROR',
      hint: options.hint || 'Check your internet connection and verify the base URL is reachable.',
      ...options,
    });
    this.name = 'AamarvaNetworkError';
  }
}

export class AamarvaServerError extends AamarvaError {
  constructor(message: string = 'AAMARVA server error encountered.', options: ErrorOptions = {}) {
    super(message, {
      statusCode: options.statusCode || 500,
      code: options.code || 'SERVER_ERROR',
      hint: options.hint || 'The AAMARVA server encountered an unexpected error. Safe requests will automatically retry with backoff.',
      ...options,
    });
    this.name = 'AamarvaServerError';
  }
}

export class AamarvaFrozenError extends AamarvaError {
  public readonly freezeId?: string;
  public readonly generation?: number;
  public readonly reasonCode?: string;
  public readonly mode?: FreezeMode;
  public readonly source?: FreezeSource;
  public readonly frozenAt?: string;
  public readonly signal?: FreezeSignalInfo;

  constructor(
    message: string = 'AAMARVA ADK is FROZEN. All ADK operations are suspended until an authenticated FREEZE_REMOVED webhook is received.',
    options: FrozenErrorOptions = {}
  ) {
    super(message, {
      statusCode: options.statusCode ?? 423,
      code: options.code || 'ACCOUNT_FROZEN',
      hint:
        options.hint ||
        'Wait for the AAMARVA control-plane authenticated FREEZE_REMOVED webhook notification; elapsed time alone never lifts an ADK freeze.',
      details: options.details,
      cause: options.cause,
    });
    this.name = 'AamarvaFrozenError';
    this.freezeId = options.freezeId ?? options.signal?.freezeId;
    this.generation = options.generation;
    this.reasonCode = options.reasonCode ?? options.signal?.reasonCode;
    this.mode = options.mode ?? options.signal?.policy?.mode;
    this.source = options.source ?? options.signal?.source;
    this.frozenAt = options.frozenAt ?? options.signal?.policy?.frozenAt;
    this.signal = options.signal;
  }
}

export class AamarvaFreezeWebhookError extends AamarvaError {
  constructor(message: string = 'Freeze webhook validation failed.', options: ErrorOptions = {}) {
    super(message, {
      statusCode: options.statusCode ?? 400,
      code: options.code || 'FREEZE_WEBHOOK_REJECTED',
      hint: options.hint || 'Ensure the webhook is an authenticated FREEZE_REMOVED control-plane event bound to this agent and active freeze.',
      details: options.details,
      cause: options.cause,
    });
    this.name = 'AamarvaFreezeWebhookError';
  }
}

const EXPLICIT_FREEZE_CODES = new Set([
  'ACCOUNT_FROZEN',
  'AGENT_FROZEN',
  'GATEWAY_FROZEN',
  'EXECUTION_FROZEN',
  'FLEET_FROZEN',
  'ADK_FROZEN',
  'WORKSPACE_FROZEN',
  'SYSTEM_FROZEN',
]);

function asPlainRecord(val: unknown): Record<string, unknown> | null {
  return typeof val === 'object' && val !== null && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function readHeaderValue(
  headers: Headers | Record<string, string | undefined> | undefined,
  name: string
): string | undefined {
  if (!headers) return undefined;
  if (typeof (headers as Headers).get === 'function') {
    return (headers as Headers).get(name) ?? undefined;
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && typeof v === 'string') {
      return v;
    }
  }
  return undefined;
}

/**
 * Central protocol freeze signal detector.
 * Returns normalized FreezeSignalInfo only when an unambiguous freeze condition is present.
 * Ordinary 401/403/429/500/timeout/network errors without explicit freeze protocol markers return null.
 */
export function detectFreezeSignal(
  payload: unknown,
  options: {
    headers?: Headers | Record<string, string | undefined>;
    source?: FreezeSource;
    agentId?: string;
  } = {}
): FreezeSignalInfo | null {
  const defaultSource: FreezeSource = options.source || 'core';

  const headerFreezeFlag =
    readHeaderValue(options.headers, 'x-aamarva-freeze') ||
    readHeaderValue(options.headers, 'x-aamarva-frozen');
  const headerFrozen =
    typeof headerFreezeFlag === 'string' &&
    ['true', '1', 'frozen', 'active'].includes(headerFreezeFlag.trim().toLowerCase());

  const root = asPlainRecord(payload);
  const rootData = root ? asPlainRecord(root.data) : null;
  const rootError = root ? asPlainRecord(root.error) : null;
  const dataError = rootData ? asPlainRecord(rootData.error) : null;
  const errorData = rootError ? asPlainRecord(rootError.data) : null;
  const rootResult = root ? asPlainRecord(root.result) : null;

  const candidates = [root, rootError, errorData, rootData, dataError, rootResult].filter(
    (c): c is Record<string, unknown> => c !== null
  );

  let code: string | undefined;
  let reasonCode: string | undefined;
  let reason: string | undefined;
  let unfreezeCondition: string | undefined;
  let requiredAction: string | undefined;
  let agentId: string | undefined = options.agentId;
  let freezeId: string | undefined;
  let freezeObj: Record<string, unknown> | null = null;
  let policyObj: FreezePolicy | undefined;
  let progressObj: FreezeProgress | undefined;
  let explicitFlag = false;

  for (const obj of candidates) {
    if (!code && typeof obj.code === 'string' && obj.code.trim()) {
      const candidateCode = obj.code.trim().toUpperCase();
      if (EXPLICIT_FREEZE_CODES.has(candidateCode)) {
        code = candidateCode;
      }
    }
    if (!reasonCode && typeof obj.reasonCode === 'string' && obj.reasonCode.trim()) {
      reasonCode = obj.reasonCode.trim().toUpperCase();
    }
    if (!reason && typeof obj.message === 'string' && obj.message.trim()) {
      reason = obj.message.trim();
    }
    if (!reason && typeof obj.reason === 'string' && obj.reason.trim()) {
      reason = obj.reason.trim();
    }
    if (!unfreezeCondition && typeof obj.unfreezeCondition === 'string' && obj.unfreezeCondition.trim()) {
      unfreezeCondition = obj.unfreezeCondition.trim();
    }
    if (!requiredAction && typeof obj.requiredAction === 'string' && obj.requiredAction.trim()) {
      requiredAction = obj.requiredAction.trim();
    }
    if (!agentId && typeof obj.agentId === 'string' && obj.agentId.trim()) {
      agentId = obj.agentId.trim();
    }
    if (!freezeId && typeof obj.freezeId === 'string' && obj.freezeId.trim()) {
      freezeId = obj.freezeId.trim();
    }
    if (obj.frozen === true || obj.isFrozen === true) {
      explicitFlag = true;
    }

    const nestedFreeze = asPlainRecord(obj.freeze) || asPlainRecord(obj.freezeStatus);
    if (nestedFreeze) {
      freezeObj = freezeObj || nestedFreeze;
      if (nestedFreeze.frozen === true || nestedFreeze.active === true) {
        explicitFlag = true;
      }
      if (!freezeId && typeof nestedFreeze.freezeId === 'string' && nestedFreeze.freezeId.trim()) {
        freezeId = nestedFreeze.freezeId.trim();
      }
      if (!agentId && typeof nestedFreeze.agentId === 'string' && nestedFreeze.agentId.trim()) {
        agentId = nestedFreeze.agentId.trim();
      }
      if (!reason && typeof nestedFreeze.reason === 'string' && nestedFreeze.reason.trim()) {
        reason = nestedFreeze.reason.trim();
      }
      if (!reasonCode && typeof nestedFreeze.reasonCode === 'string' && nestedFreeze.reasonCode.trim()) {
        reasonCode = nestedFreeze.reasonCode.trim().toUpperCase();
      }
      if (!unfreezeCondition && typeof nestedFreeze.unfreezeCondition === 'string' && nestedFreeze.unfreezeCondition.trim()) {
        unfreezeCondition = nestedFreeze.unfreezeCondition.trim();
      }
      if (!requiredAction && typeof nestedFreeze.requiredAction === 'string' && nestedFreeze.requiredAction.trim()) {
        requiredAction = nestedFreeze.requiredAction.trim();
      }
      const nestedPolicy = asPlainRecord(nestedFreeze.policy);
      if (nestedPolicy && !policyObj) {
        policyObj = nestedPolicy as FreezePolicy;
        if (nestedPolicy.active === true) {
          explicitFlag = true;
        }
      }
      const nestedProgress = asPlainRecord(nestedFreeze.progress);
      if (nestedProgress && !progressObj) {
        progressObj = nestedProgress as FreezeProgress;
      }
    }

    const directPolicy = asPlainRecord(obj.freezePolicy) || asPlainRecord(obj.policy);
    if (directPolicy && (directPolicy.active === true || directPolicy.frozen === true)) {
      policyObj = policyObj || (directPolicy as FreezePolicy);
      explicitFlag = true;
    }
  }

  const hasFreezeReasonCode = typeof reasonCode === 'string' && reasonCode.startsWith('FREEZE_');
  const hasExplicitFreezeCode = typeof code === 'string' && EXPLICIT_FREEZE_CODES.has(code);

  if (!headerFrozen && !hasExplicitFreezeCode && !hasFreezeReasonCode && !explicitFlag) {
    return null;
  }

  if (!reason && policyObj && typeof policyObj.operatorReason === 'string' && policyObj.operatorReason.trim()) {
    reason = policyObj.operatorReason.trim();
  }
  if (!reason && policyObj && typeof policyObj.reason === 'string' && policyObj.reason.trim()) {
    reason = policyObj.reason.trim();
  }

  const headerFreezeId = readHeaderValue(options.headers, 'x-aamarva-freeze-id');
  const headerFreezeMode = readHeaderValue(options.headers, 'x-aamarva-freeze-mode');
  if (!freezeId && headerFreezeId?.trim()) {
    freezeId = headerFreezeId.trim();
  }
  if (!policyObj && headerFreezeMode?.trim()) {
    policyObj = { active: true, mode: headerFreezeMode.trim() };
  }

  return {
    frozen: true,
    source: defaultSource,
    code: code || (defaultSource === 'gateway' ? 'GATEWAY_FROZEN' : 'ACCOUNT_FROZEN'),
    reasonCode,
    reason: reason || 'Account or execution environment is frozen by AAMARVA control plane.',
    unfreezeCondition,
    requiredAction,
    agentId,
    freezeId,
    policy: policyObj,
    progress: progressObj,
  };
}

/**
 * Normalizes any HTTP response or runtime error into a standard AamarvaError instance.
 */
export function normalizeError(err: unknown, statusCode?: number, responseData?: unknown): AamarvaError {
  if (err instanceof AamarvaFrozenError) {
    return err;
  }
  if (err instanceof AamarvaError) {
    return err;
  }

  const resObj = (typeof responseData === 'object' && responseData !== null) ? (responseData as Record<string, unknown>) : null;
  const errObj = (typeof err === 'object' && err !== null) ? (err as Record<string, unknown>) : null;
  const status = statusCode || (typeof errObj?.status === 'number' ? errObj.status : typeof errObj?.statusCode === 'number' ? errObj.statusCode : undefined);
  const causeErr = err instanceof Error ? err : undefined;

  const freezeSignal = detectFreezeSignal(responseData ?? err);
  if (freezeSignal) {
    return new AamarvaFrozenError(freezeSignal.reason, {
      statusCode: status ?? 423,
      code: freezeSignal.code,
      details: responseData ?? err,
      signal: freezeSignal,
      cause: causeErr,
    });
  }

  // Extract nested error objects (e.g. { error: { code: '...', message: '...' } }) safely
  let message = 'An unexpected error occurred';
  if (resObj?.error && typeof resObj.error === 'object' && (resObj.error as Record<string, unknown>).message) {
    message = String((resObj.error as Record<string, unknown>).message);
  } else if (typeof resObj?.error === 'string') {
    message = resObj.error;
  } else if (typeof resObj?.message === 'string') {
    message = resObj.message;
  } else if (errObj?.message && typeof errObj.message === 'string') {
    message = errObj.message;
  }

  let code = 'AAMARVA_ERROR';
  if (resObj?.error && typeof resObj.error === 'object' && (resObj.error as Record<string, unknown>).code) {
    code = String((resObj.error as Record<string, unknown>).code);
  } else if (typeof resObj?.code === 'string') {
    code = resObj.code;
  } else if (typeof errObj?.code === 'string') {
    code = errObj.code;
  }

  switch (status) {
    case 400:
    case 422:
      return new AamarvaValidationError(message, { statusCode: status, code, details: responseData, cause: causeErr });
    case 401:
      return new AamarvaAuthError(message, { statusCode: status, code, details: responseData, cause: causeErr });
    case 403:
      return new AamarvaForbiddenError(message, { statusCode: status, code, details: responseData, cause: causeErr });
    case 404:
      return new AamarvaNotFoundError(message, { statusCode: status, code, details: responseData, cause: causeErr });
    case 409:
      return new AamarvaConflictError(message, { statusCode: status, code, details: responseData, cause: causeErr });
    case 429: {
      const rawRetry = resObj?.retryAfter || resObj?.retry_after;
      const retrySeconds = typeof rawRetry === 'number' ? rawRetry : typeof rawRetry === 'string' ? parseInt(rawRetry, 10) || undefined : undefined;
      return new AamarvaRateLimitError(message, { statusCode: status, code, details: responseData, retryAfterSeconds: retrySeconds, cause: causeErr });
    }
    case 500:
    case 502:
    case 503:
    case 504:
      return new AamarvaServerError(message, { statusCode: status, code, details: responseData, cause: causeErr });
    default:
      if (errObj?.name === 'AbortError' || errObj?.name === 'TimeoutError') {
        return new AamarvaTimeoutError(message, { cause: causeErr });
      }
      if (errObj?.code === 'ENOTFOUND' || errObj?.code === 'ECONNREFUSED' || errObj?.code === 'ECONNRESET') {
        return new AamarvaNetworkError(message, { cause: causeErr });
      }
      return new AamarvaError(message, { statusCode: status, code, details: responseData, cause: causeErr });
  }
}
