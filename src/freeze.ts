/**
 * Global Automatic Fail-Closed Freeze Controller, Persistent State Store,
 * Activity Suspension Primitives, and Authenticated Webhook Resume Handler.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  AamarvaError,
  AamarvaFreezeWebhookError,
  AamarvaFrozenError,
  detectFreezeSignal,
} from './errors.js';
import { importPublicKey, normalizeAgentId } from './crypto.js';
import type {
  AdkFreezeState,
  ECJWK,
  FreezeMode,
  FreezePolicy,
  FreezeProgress,
  FreezeSecurityLogEntry,
  FreezeSignalInfo,
  FreezeSource,
  FreezeStatusSnapshot,
  FreezeWebhookPayload,
  FreezeWebhookProcessResult,
  FreezeWebhookVerifierConfig,
} from './types.js';

export const FREEZE_WEBHOOK_REMOVED_EVENT = 'FREEZE_REMOVED';
const FREEZE_WEBHOOK_SIGNING_PREFIX = 'AAMARVA:FREEZE_WEBHOOK:v1';
const PERSISTED_FREEZE_SCHEMA_VERSION = 1;
const MAX_USED_EVENT_IDS = 500;
const MAX_SECURITY_LOG_ENTRIES = 500;
const DEFAULT_MAX_WEBHOOK_AGE_MS = 300_000;
const DEFAULT_MAX_CLOCK_SKEW_MS = 60_000;
const MAX_WEBHOOK_BODY_BYTES = 64 * 1024;

export interface PersistedFreezeRecord {
  version: number;
  state: AdkFreezeState;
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
  usedEventIds: string[];
  updatedAt: string;
}

export interface FreezeStateStore {
  load(): PersistedFreezeRecord | null;
  save(record: PersistedFreezeRecord): void;
}

const SENSITIVE_LOG_KEY_RE =
  /token|secret|password|apikey|api_key|authorization|privatekey|private_key|signature|cookie|jwt/i;

function sanitizeLogDetails(input: unknown, depth = 0): unknown {
  if (depth > 3) return '[REDACTED]';
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') {
    if (input.length > 512) return `${input.slice(0, 512)}...[truncated]`;
    return input;
  }
  if (typeof input === 'number' || typeof input === 'boolean') return input;
  if (Array.isArray(input)) {
    return input.slice(0, 20).map((item) => sanitizeLogDetails(item, depth + 1));
  }
  if (typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (SENSITIVE_LOG_KEY_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeLogDetails(v, depth + 1);
      }
    }
    return out;
  }
  return String(input);
}

const ALLOWED_FREEZE_SOURCES = new Set<string>(['core', 'gateway', 'protocol', 'security', 'persistence']);

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function validateOptionalString(val: unknown, fieldName: string, nonEmpty = false): string | null {
  if (val === undefined || val === null) {
    if (nonEmpty) {
      throw new AamarvaError(`Corrupt persisted freeze state: missing ${fieldName}.`, {
        code: 'FREEZE_STATE_CORRUPT',
      });
    }
    return null;
  }
  if (typeof val !== 'string') {
    throw new AamarvaError(`Corrupt persisted ${fieldName} field: expected string or null.`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  const trimmed = val.trim();
  if (nonEmpty && !trimmed) {
    throw new AamarvaError(`Corrupt persisted ${fieldName} field: cannot be empty.`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  return trimmed || null;
}

function validateOptionalNonEmptyString(val: unknown, fieldName: string): string | null {
  if (val === undefined || val === null) {
    return null;
  }
  if (typeof val !== 'string' || !val.trim()) {
    throw new AamarvaError(`Corrupt persisted ${fieldName} field: expected non-empty string or null.`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  return val.trim();
}

function validateIsoTimestamp(val: unknown, fieldName: string, required: boolean): string | null {
  if (val === undefined || val === null) {
    if (required) {
      throw new AamarvaError(`Corrupt persisted freeze state: missing ${fieldName}.`, {
        code: 'FREEZE_STATE_CORRUPT',
      });
    }
    return null;
  }
  if (typeof val !== 'string' || !val.trim()) {
    throw new AamarvaError(`Corrupt persisted ${fieldName} field: expected ISO timestamp string.`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  const trimmed = val.trim();
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) {
    throw new AamarvaError(`Corrupt persisted ${fieldName} field: invalid ISO timestamp.`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  return trimmed;
}

function validatePersistedFreezeRecord(raw: unknown): PersistedFreezeRecord {
  if (!isPlainRecord(raw)) {
    throw new AamarvaError('Corrupt persisted freeze state: expected JSON object.', {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  const obj = raw;
  if (obj.version !== PERSISTED_FREEZE_SCHEMA_VERSION) {
    throw new AamarvaError(`Unsupported persisted freeze state schema version: ${String(obj.version)}`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  if (obj.state !== 'ACTIVE' && obj.state !== 'FROZEN') {
    throw new AamarvaError(`Invalid persisted freeze state value: ${String(obj.state)}`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  if (typeof obj.generation !== 'number' || !Number.isInteger(obj.generation) || obj.generation < 0) {
    throw new AamarvaError(`Invalid persisted freeze generation: ${String(obj.generation)}`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }
  if (obj.state === 'FROZEN' && obj.generation < 1) {
    throw new AamarvaError('Corrupt persisted FROZEN state: generation must be >= 1.', {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }

  const freezeId = validateOptionalString(obj.freezeId, 'freezeId', obj.state === 'FROZEN');
  const rawSource = validateOptionalNonEmptyString(obj.source, 'source');
  if (rawSource !== null && !ALLOWED_FREEZE_SOURCES.has(rawSource)) {
    throw new AamarvaError(`Corrupt persisted freeze source: ${rawSource}`, {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }

  const code = validateOptionalString(obj.code, 'code');
  const reasonCode = validateOptionalString(obj.reasonCode, 'reasonCode');
  const reason = validateOptionalString(obj.reason, 'reason');
  const mode = validateOptionalNonEmptyString(obj.mode, 'mode');
  const unfreezeCondition = validateOptionalString(obj.unfreezeCondition, 'unfreezeCondition');
  const requiredAction = validateOptionalString(obj.requiredAction, 'requiredAction');
  const agentId = validateOptionalString(obj.agentId, 'agentId');
  const frozenAgentId =
    obj.frozenAgentId === undefined
      ? obj.state === 'FROZEN'
        ? agentId
        : null
      : validateOptionalString(obj.frozenAgentId, 'frozenAgentId');
  const frozenAt = validateIsoTimestamp(obj.frozenAt, 'frozenAt', obj.state === 'FROZEN');
  const lastUnfrozenAt = validateIsoTimestamp(obj.lastUnfrozenAt, 'lastUnfrozenAt', false);
  const lastUnfrozenFreezeId = validateOptionalString(obj.lastUnfrozenFreezeId, 'lastUnfrozenFreezeId');
  const updatedAt = validateIsoTimestamp(obj.updatedAt, 'updatedAt', true)!;

  let policy: FreezePolicy | null = null;
  if (obj.policy !== undefined && obj.policy !== null) {
    if (!isPlainRecord(obj.policy)) {
      throw new AamarvaError('Corrupt persisted freeze policy field: expected object.', {
        code: 'FREEZE_STATE_CORRUPT',
      });
    }
    if ('active' in obj.policy && obj.policy.active !== undefined && typeof obj.policy.active !== 'boolean') {
      throw new AamarvaError('Corrupt persisted freeze policy.active field.', {
        code: 'FREEZE_STATE_CORRUPT',
      });
    }
    if ('mode' in obj.policy && obj.policy.mode !== undefined && typeof obj.policy.mode !== 'string') {
      throw new AamarvaError('Corrupt persisted freeze policy.mode field.', {
        code: 'FREEZE_STATE_CORRUPT',
      });
    }
    policy = obj.policy as FreezePolicy;
  }

  let progress: FreezeProgress | null = null;
  if (obj.progress !== undefined && obj.progress !== null) {
    if (!isPlainRecord(obj.progress)) {
      throw new AamarvaError('Corrupt persisted freeze progress field: expected object.', {
        code: 'FREEZE_STATE_CORRUPT',
      });
    }
    progress = obj.progress as FreezeProgress;
  }

  if (
    !Array.isArray(obj.usedEventIds) ||
    obj.usedEventIds.some((id) => typeof id !== 'string' || !id.trim())
  ) {
    throw new AamarvaError('Corrupt persisted usedEventIds field.', {
      code: 'FREEZE_STATE_CORRUPT',
    });
  }

  return {
    version: PERSISTED_FREEZE_SCHEMA_VERSION,
    state: obj.state,
    generation: obj.generation,
    freezeId,
    source: rawSource as FreezeSource | null,
    code,
    reasonCode,
    reason,
    mode,
    unfreezeCondition,
    requiredAction,
    agentId,
    frozenAgentId,
    frozenAt,
    lastUnfrozenAt,
    lastUnfrozenFreezeId,
    policy,
    progress,
    usedEventIds: obj.usedEventIds.slice(-MAX_USED_EVENT_IDS),
    updatedAt,
  };
}

export class InMemoryFreezeStore implements FreezeStateStore {
  private record: PersistedFreezeRecord | null = null;

  public load(): PersistedFreezeRecord | null {
    return this.record ? structuredClone(this.record) : null;
  }

  public save(record: PersistedFreezeRecord): void {
    this.record = structuredClone(validatePersistedFreezeRecord(record));
  }
}

class FailClosedFreezeStore implements FreezeStateStore {
  private readonly err: Error;

  constructor(err: unknown) {
    this.err = err instanceof Error ? err : new Error(String(err));
  }

  public load(): PersistedFreezeRecord | null {
    throw this.err;
  }

  public save(): void {
    throw this.err;
  }
}

function sleepSyncMs(ms: number): void {
  try {
    const sab = new SharedArrayBuffer(4);
    const view = new Int32Array(sab);
    Atomics.wait(view, 0, 0, ms);
  } catch {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      // Fallback busy wait only if SharedArrayBuffer is unavailable
    }
  }
}

const NOFOLLOW_FLAG = fs.constants.O_NOFOLLOW ?? 0;

export class FileSystemFreezeStore implements FreezeStateStore {
  public readonly filePath: string;

  constructor(filePath?: string) {
    const raw =
      filePath?.trim() ||
      (typeof process !== 'undefined' && process.env?.AAMARVA_FREEZE_STATE_PATH?.trim()) ||
      path.join(os.homedir(), '.aamarva', 'freeze-state.json');
    if (raw.includes('\0')) {
      throw new AamarvaError('Invalid freeze state file path.', { code: 'FREEZE_STATE_INVALID_PATH' });
    }
    this.filePath = path.resolve(raw);
  }

  private validateOrCreateDirectoryChain(createMissing: boolean): boolean {
    const parsed = path.parse(this.filePath);
    const parentDir = path.dirname(this.filePath);
    const relDir = path.relative(parsed.root, parentDir);
    const dirSegments = relDir ? relDir.split(path.sep).filter(Boolean) : [];

    let current = parsed.root || path.sep;
    let rootStat: fs.Stats;
    try {
      rootStat = fs.lstatSync(current);
    } catch (err: any) {
      throw new AamarvaError(`Failed to inspect root freeze state directory "${current}": ${err?.message || String(err)}`, {
        code: 'FREEZE_STATE_INVALID_PATH',
        cause: err instanceof Error ? err : undefined,
      });
    }
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      throw new AamarvaError('Freeze state root path must be a non-symlink directory.', {
        code: 'FREEZE_STATE_INVALID_PATH',
      });
    }

    for (let i = 0; i < dirSegments.length; i++) {
      const seg = dirSegments[i];
      if (seg === '.' || seg === '..') {
        throw new AamarvaError('Invalid freeze state directory segment.', { code: 'FREEZE_STATE_INVALID_PATH' });
      }
      current = path.join(current, seg);
      const isFinalParent = i === dirSegments.length - 1;
      let existed = true;
      try {
        const st = fs.lstatSync(current);
        if (st.isSymbolicLink() || !st.isDirectory()) {
          throw new AamarvaError('Freeze state directory path must not contain symlinks or non-directories.', {
            code: 'FREEZE_STATE_INVALID_PATH',
          });
        }
      } catch (err: any) {
        if (err?.code === 'ENOENT') {
          existed = false;
        } else if (err instanceof AamarvaError) {
          throw err;
        } else {
          throw new AamarvaError(`Failed to inspect freeze state directory "${current}": ${err?.message || String(err)}`, {
            code: 'FREEZE_STATE_INVALID_PATH',
            cause: err instanceof Error ? err : undefined,
          });
        }
      }

      if (!existed) {
        if (!createMissing) {
          return false;
        }
        try {
          fs.mkdirSync(current, { mode: 0o700 });
        } catch (mkdirErr: any) {
          if (mkdirErr?.code !== 'EEXIST') {
            throw mkdirErr;
          }
        }
        const postStat = fs.lstatSync(current);
        if (postStat.isSymbolicLink() || !postStat.isDirectory()) {
          throw new AamarvaError('Freeze state directory creation produced a symlink or non-directory.', {
            code: 'FREEZE_STATE_INVALID_PATH',
          });
        }
      }

      if (createMissing && (!existed || isFinalParent)) {
        try {
          fs.chmodSync(current, 0o700);
        } catch {
          // Ignore chmod error on platforms without POSIX permission bits
        }
      }
    }

    return true;
  }

  private assertSafeTargetFile(): fs.Stats | null {
    let fileStat: fs.Stats;
    try {
      fileStat = fs.lstatSync(this.filePath);
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        return null;
      }
      throw new AamarvaError(`Failed to inspect freeze state file: ${err?.message || String(err)}`, {
        code: 'FREEZE_STATE_INVALID_PATH',
        cause: err instanceof Error ? err : undefined,
      });
    }
    if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
      throw new AamarvaError('Freeze state file must be a regular non-symlink file.', {
        code: 'FREEZE_STATE_INVALID_PATH',
      });
    }
    return fileStat;
  }

  private withSaveLock<T>(parentDir: string, fn: () => T): T {
    const lockPath = path.join(parentDir, `.${path.basename(this.filePath)}.lock`);
    const deadline = Date.now() + 5000;
    let lockAcquired = false;

    while (!lockAcquired) {
      try {
        const lstat = fs.lstatSync(lockPath);
        if (lstat.isSymbolicLink() || !lstat.isFile()) {
          throw new AamarvaError('Freeze state lock file must be a regular non-symlink file.', {
            code: 'FREEZE_STATE_INVALID_PATH',
          });
        }
      } catch (err: any) {
        if (err instanceof AamarvaError) throw err;
      }

      try {
        const lockFd = fs.openSync(
          lockPath,
          fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | NOFOLLOW_FLAG,
          0o600
        );
        try {
          fs.writeSync(lockFd, `${process.pid}:${Date.now()}\n`);
        } finally {
          fs.closeSync(lockFd);
        }
        lockAcquired = true;
      } catch (err: any) {
        if (err?.code === 'ELOOP') {
          throw new AamarvaError('Freeze state lock file must not be a symlink.', {
            code: 'FREEZE_STATE_INVALID_PATH',
            cause: err,
          });
        }
        if (err?.code !== 'EEXIST') {
          throw err;
        }
        if (Date.now() >= deadline) {
          // Break stale lock only if it is old and still a safe regular non-symlink file
          try {
            const st = fs.lstatSync(lockPath);
            if (!st.isSymbolicLink() && st.isFile() && Date.now() - st.mtimeMs > 4000) {
              fs.unlinkSync(lockPath);
              continue;
            }
          } catch {
            // Fall through to timeout error
          }
          throw new AamarvaError('Timed out acquiring freeze state persistence lock.', {
            code: 'FREEZE_STATE_PERSIST_FAILED',
          });
        }
        sleepSyncMs(10);
      }
    }

    try {
      return fn();
    } finally {
      try {
        const st = fs.lstatSync(lockPath);
        if (!st.isSymbolicLink() && st.isFile()) {
          fs.unlinkSync(lockPath);
        }
      } catch {
        // Ignore unlock error
      }
    }
  }

  public load(): PersistedFreezeRecord | null {
    const parentExists = this.validateOrCreateDirectoryChain(false);
    const lstat = this.assertSafeTargetFile();
    if (!parentExists || !lstat) {
      return null;
    }

    let fd: number;
    try {
      fd = fs.openSync(this.filePath, fs.constants.O_RDONLY | NOFOLLOW_FLAG);
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        return null;
      }
      if (err?.code === 'ELOOP') {
        throw new AamarvaError('Freeze state file must be a regular non-symlink file.', {
          code: 'FREEZE_STATE_INVALID_PATH',
          cause: err,
        });
      }
      throw err;
    }

    let rawText: string;
    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        throw new AamarvaError('Freeze state file must be a regular file.', {
          code: 'FREEZE_STATE_INVALID_PATH',
        });
      }
      rawText = fs.readFileSync(fd, 'utf8');
    } finally {
      fs.closeSync(fd);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch (err: any) {
      throw new AamarvaError(`Persisted freeze state JSON is malformed: ${err?.message || String(err)}`, {
        code: 'FREEZE_STATE_CORRUPT',
        cause: err instanceof Error ? err : undefined,
      });
    }
    return validatePersistedFreezeRecord(parsed);
  }

  public save(record: PersistedFreezeRecord): void {
    const validated = validatePersistedFreezeRecord(record);
    this.validateOrCreateDirectoryChain(true);
    this.assertSafeTargetFile();
    const parentDir = path.dirname(this.filePath);

    this.withSaveLock(parentDir, () => {
      this.validateOrCreateDirectoryChain(true);
      this.assertSafeTargetFile();

      const tmpPath = path.join(parentDir, `.freeze-state.${process.pid}.${crypto.randomUUID()}.tmp`);
      const serialized = JSON.stringify(validated, null, 2);
      try {
        const tmpFd = fs.openSync(
          tmpPath,
          fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | NOFOLLOW_FLAG,
          0o600
        );
        try {
          const buf = Buffer.from(serialized, 'utf8');
          let written = 0;
          while (written < buf.length) {
            written += fs.writeSync(tmpFd, buf, written, buf.length - written);
          }
          fs.fsyncSync(tmpFd);
          try {
            fs.fchmodSync(tmpFd, 0o600);
          } catch {
            // Ignore chmod error
          }
        } finally {
          fs.closeSync(tmpFd);
        }

        this.validateOrCreateDirectoryChain(false);
        this.assertSafeTargetFile();
        fs.renameSync(tmpPath, this.filePath);

        let verifyFd: number | undefined;
        try {
          verifyFd = fs.openSync(this.filePath, fs.constants.O_RDONLY | NOFOLLOW_FLAG);
          const verifyStat = fs.fstatSync(verifyFd);
          if (!verifyStat.isFile()) {
            throw new AamarvaError('Freeze state file replacement resulted in non-regular file.', {
              code: 'FREEZE_STATE_INVALID_PATH',
            });
          }
          try {
            fs.fchmodSync(verifyFd, 0o600);
          } catch {
            // Ignore chmod error
          }
        } finally {
          if (verifyFd !== undefined) {
            fs.closeSync(verifyFd);
          }
        }

        try {
          const dirFd = fs.openSync(parentDir, fs.constants.O_RDONLY | NOFOLLOW_FLAG);
          try {
            fs.fsyncSync(dirFd);
          } finally {
            fs.closeSync(dirFd);
          }
        } catch {
          // Ignore directory fsync on unsupported filesystems
        }
      } catch (err) {
        try {
          const tmpStat = fs.lstatSync(tmpPath);
          if (!tmpStat.isSymbolicLink() && tmpStat.isFile()) {
            fs.unlinkSync(tmpPath);
          }
        } catch {
          // Ignore cleanup failure
        }
        throw err;
      }
    });
  }
}

export function createDefaultFreezeStore(): FreezeStateStore {
  const disablePersist =
    typeof process !== 'undefined' && process.env?.AAMARVA_DISABLE_PERSISTENT_FREEZE === 'true';
  const requirePersist =
    typeof process !== 'undefined' && process.env?.AAMARVA_REQUIRE_PERSISTENT_FREEZE === 'true';

  if (disablePersist && !requirePersist) {
    return new InMemoryFreezeStore();
  }

  return new FileSystemFreezeStore();
}

export function createFreezeWebhookSigningPayload(
  payload: Pick<
    FreezeWebhookPayload,
    'eventId' | 'eventType' | 'agentId' | 'freezeId' | 'generation' | 'timestamp' | 'issuer' | 'source'
  >
): string {
  const issuer = String(payload.issuer ?? payload.source ?? '').trim();
  return [
    FREEZE_WEBHOOK_SIGNING_PREFIX,
    String(payload.eventId || '').trim(),
    String(payload.eventType || '').trim(),
    normalizeAgentId(payload.agentId),
    String(payload.freezeId || '').trim(),
    String(payload.generation),
    String(payload.timestamp || '').trim(),
    issuer,
  ].join('|');
}

export function signFreezeWebhookPayload(
  payload: Omit<FreezeWebhookPayload, 'signature'>,
  signer: { privateKey?: unknown; webhookSecret?: string }
): string {
  const canonical = createFreezeWebhookSigningPayload(payload);
  if (signer.privateKey) {
    const privKey =
      typeof signer.privateKey === 'string'
        ? crypto.createPrivateKey({ key: signer.privateKey, format: 'pem', type: 'pkcs8' })
        : ((signer.privateKey as any).privateKey || signer.privateKey);
    const sig = crypto.sign('SHA256', Buffer.from(canonical, 'utf8'), {
      key: privKey as crypto.KeyObject,
      dsaEncoding: 'ieee-p1363',
    });
    return sig.toString('base64');
  }
  if (typeof signer.webhookSecret === 'string' && signer.webhookSecret.length > 0) {
    return crypto.createHmac('sha256', signer.webhookSecret).update(canonical, 'utf8').digest('hex');
  }
  throw new AamarvaFreezeWebhookError('Either privateKey or webhookSecret is required to sign a freeze webhook.', {
    code: 'FREEZE_WEBHOOK_SIGN_FAILED',
  });
}

function verifyEcdsaSignature(
  publicKeyMaterial: ECJWK | string | crypto.KeyObject,
  signingPayload: string,
  signature: string
): boolean {
  try {
    const pubKey = importPublicKey(publicKeyMaterial);
    const cleanSig = signature.replace(/^sha256=/i, '').trim();
    const sigBuf = Buffer.from(cleanSig, 'base64');
    if (sigBuf.length === 0) return false;
    if (sigBuf.length === 64) {
      return crypto.verify(
        'SHA256',
        Buffer.from(signingPayload, 'utf8'),
        { key: pubKey, dsaEncoding: 'ieee-p1363' },
        sigBuf
      );
    }
    return crypto.verify('SHA256', Buffer.from(signingPayload, 'utf8'), pubKey, sigBuf);
  } catch {
    return false;
  }
}

function verifyHmacSignature(secret: string, signingPayload: string, signature: string): boolean {
  if (!secret || !signature) return false;
  const cleanSig = signature.replace(/^sha256=/i, '').trim();
  const expectedHex = crypto.createHmac('sha256', secret).update(signingPayload, 'utf8').digest('hex');
  const expectedB64 = crypto.createHmac('sha256', secret).update(signingPayload, 'utf8').digest('base64');

  const tryEqual = (candidate: string, expected: string): boolean => {
    const a = Buffer.from(candidate, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  };

  return tryEqual(cleanSig.toLowerCase(), expectedHex.toLowerCase()) || tryEqual(cleanSig, expectedB64);
}

/**
 * Queue managed by FreezeController; automatically cleared and permanently invalidated upon freeze.
 */
export class AdkOperationQueue {
  private controller: FreezeController;
  private invalidated = false;
  private pending: Array<{
    fn: (signal: AbortSignal, generation: number) => Promise<unknown>;
    resolve: (val: any) => void;
    reject: (err: unknown) => void;
  }> = [];
  private draining = false;

  constructor(controller: FreezeController) {
    this.controller = controller;
    this.controller._registerQueue(this);
  }

  public isInvalidated(): boolean {
    return this.invalidated;
  }

  public size(): number {
    return this.pending.length;
  }

  public enqueue<T>(fn: (signal: AbortSignal, generation: number) => Promise<T>): Promise<T> {
    if (this.invalidated) {
      return Promise.reject(
        new AamarvaFrozenError('Operation queue was permanently invalidated by a prior ADK freeze.', {
          code: 'QUEUE_INVALIDATED_BY_FREEZE',
        })
      );
    }
    try {
      this.controller.assertActive();
    } catch (err) {
      this.invalidateForFreeze(err);
      return Promise.reject(err);
    }

    return new Promise<T>((resolve, reject) => {
      if (this.invalidated || this.controller.isFrozen()) {
        const freezeErr = this.controller.createFrozenError('Queued ADK operation rejected due to active freeze.');
        this.invalidateForFreeze(freezeErr);
        reject(freezeErr);
        return;
      }
      this.pending.push({ fn, resolve, reject });
      void this.drain();
    });
  }

  private async drain(): Promise<void> {
    if (this.draining) return;
    this.draining = true;
    try {
      while (this.pending.length > 0) {
        if (this.invalidated || this.controller.isFrozen()) {
          this.invalidateForFreeze(this.controller.createFrozenError('Queued operations cleared by ADK freeze.'));
          return;
        }
        const item = this.pending.shift()!;
        let op: { signal: AbortSignal; generation: number; dispose: () => void };
        try {
          op = this.controller.registerCancellableOperation();
        } catch (err) {
          item.reject(err);
          this.invalidateForFreeze(err);
          return;
        }
        try {
          const result = await item.fn(op.signal, op.generation);
          this.controller.assertActive(op.generation);
          item.resolve(result);
        } catch (err) {
          item.reject(err);
          if (err instanceof AamarvaFrozenError || this.controller.isFrozen()) {
            this.invalidateForFreeze(err);
            return;
          }
        } finally {
          op.dispose();
        }
      }
    } finally {
      this.draining = false;
    }
  }

  public invalidateForFreeze(reason?: unknown): void {
    this.invalidated = true;
    const err =
      reason instanceof AamarvaFrozenError
        ? reason
        : this.controller.createFrozenError('Pending ADK queue invalidated because ADK transitioned to FROZEN.');
    const items = this.pending.splice(0, this.pending.length);
    for (const item of items) {
      item.reject(err);
    }
  }

  public dispose(): void {
    this.controller._unregisterQueue(this);
  }
}

/**
 * Background / scheduled worker managed by FreezeController; suspended immediately upon freeze
 * and never automatically restarted when frozen or when resumed.
 */
export class AdkBackgroundWorker {
  private controller: FreezeController;
  private intervalMs: number;
  private task: (signal: AbortSignal, generation: number) => Promise<void> | void;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private running = false;
  private suspended = false;
  private runCount = 0;

  constructor(
    controller: FreezeController,
    task: (signal: AbortSignal, generation: number) => Promise<void> | void,
    intervalMs: number
  ) {
    this.controller = controller;
    this.task = task;
    this.intervalMs = Math.max(5, intervalMs);
    this.controller._registerWorker(this);
  }

  public isRunning(): boolean {
    return this.running;
  }

  public isSuspended(): boolean {
    return this.suspended;
  }

  public getRunCount(): number {
    return this.runCount;
  }

  public start(): void {
    this.controller.assertActive();
    if (this.running) return;
    this.suspended = false;
    this.running = true;
    this.scheduleNext(0);
  }

  private scheduleNext(delayMs: number): void {
    if (!this.running || this.suspended || this.controller.isFrozen()) {
      this.suspendForFreeze();
      return;
    }
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.tick();
    }, delayMs);
    if (typeof (this.timer as any)?.unref === 'function') {
      (this.timer as any).unref();
    }
  }

  private async tick(): Promise<void> {
    if (!this.running || this.suspended || this.controller.isFrozen()) {
      this.suspendForFreeze();
      return;
    }
    let op: { signal: AbortSignal; generation: number; dispose: () => void };
    try {
      op = this.controller.registerCancellableOperation();
    } catch {
      this.suspendForFreeze();
      return;
    }

    try {
      this.runCount += 1;
      await this.task(op.signal, op.generation);
      this.controller.assertActive(op.generation);
    } catch {
      if (this.controller.isFrozen()) {
        this.suspendForFreeze();
        return;
      }
    } finally {
      op.dispose();
    }

    if (this.running && !this.suspended && !this.controller.isFrozen()) {
      this.scheduleNext(this.intervalMs);
    } else {
      this.suspendForFreeze();
    }
  }

  public suspendForFreeze(): void {
    this.suspended = true;
    this.running = false;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  public stop(): void {
    this.running = false;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.controller._unregisterWorker(this);
  }
}

export class FreezeController {
  private store: FreezeStateStore;
  private verifierConfig: FreezeWebhookVerifierConfig;

  private state: AdkFreezeState = 'ACTIVE';
  private generation = 0;
  private freezeId: string | null = null;
  private source: FreezeSource | null = null;
  private code: string | null = null;
  private reasonCode: string | null = null;
  private reason: string | null = null;
  private mode: FreezeMode | null = null;
  private unfreezeCondition: string | null = null;
  private requiredAction: string | null = null;
  private agentId: string | null = null;
  private frozenAgentId: string | null = null;
  private frozenAt: string | null = null;
  private lastUnfrozenAt: string | null = null;
  private lastUnfrozenFreezeId: string | null = null;
  private policy: FreezePolicy | null = null;
  private progress: FreezeProgress | null = null;
  private persistenceHealthy = true;

  private usedEventIds: string[] = [];
  private usedEventIdSet = new Set<string>();
  private securityLogs: FreezeSecurityLogEntry[] = [];

  private activeOperations = new Set<AbortController>();
  private activeTimers = new Set<{ timer: ReturnType<typeof setTimeout>; reject: (err: Error) => void }>();
  private queues = new Set<AdkOperationQueue>();
  private workers = new Set<AdkBackgroundWorker>();
  private listeners = new Set<(event: 'freeze' | 'resume', snapshot: FreezeStatusSnapshot) => void>();

  constructor(options: { store?: FreezeStateStore; verifierConfig?: FreezeWebhookVerifierConfig } = {}) {
    let storeInitError: unknown = null;
    if (options.store) {
      this.store = options.store;
    } else {
      try {
        this.store = createDefaultFreezeStore();
      } catch (err) {
        storeInitError = err;
        this.store = new FailClosedFreezeStore(err);
      }
    }
    this.verifierConfig = options.verifierConfig ? { ...options.verifierConfig } : {};
    if (storeInitError) {
      this.enterFailClosedPersistenceState(storeInitError, 'FREEZE_STATE_PERSIST_FAILED');
    } else {
      this.restoreFromStore();
    }
  }

  private appendSecurityLog(
    event: FreezeSecurityLogEntry['event'],
    extra: {
      code?: string;
      reasonCode?: string;
      reason?: string;
      details?: Record<string, unknown>;
    } = {}
  ): void {
    const entry: FreezeSecurityLogEntry = {
      timestamp: new Date().toISOString(),
      event,
      state: this.state,
      freezeId: this.freezeId,
      generation: this.generation,
      ...(extra.code ? { code: extra.code } : {}),
      ...(extra.reasonCode ? { reasonCode: extra.reasonCode } : {}),
      ...(extra.reason ? { reason: extra.reason } : {}),
      ...(extra.details ? { details: sanitizeLogDetails(extra.details) as Record<string, unknown> } : {}),
    };
    this.securityLogs.push(entry);
    if (this.securityLogs.length > MAX_SECURITY_LOG_ENTRIES) {
      this.securityLogs.splice(0, this.securityLogs.length - MAX_SECURITY_LOG_ENTRIES);
    }
  }

  private toPersistedRecord(): PersistedFreezeRecord {
    return {
      version: PERSISTED_FREEZE_SCHEMA_VERSION,
      state: this.state,
      generation: this.generation,
      freezeId: this.freezeId,
      source: this.source,
      code: this.code,
      reasonCode: this.reasonCode,
      reason: this.reason,
      mode: this.mode,
      unfreezeCondition: this.unfreezeCondition,
      requiredAction: this.requiredAction,
      agentId: this.agentId,
      frozenAgentId: this.frozenAgentId,
      frozenAt: this.frozenAt,
      lastUnfrozenAt: this.lastUnfrozenAt,
      lastUnfrozenFreezeId: this.lastUnfrozenFreezeId,
      policy: this.policy,
      progress: this.progress,
      usedEventIds: [...this.usedEventIds],
      updatedAt: new Date().toISOString(),
    };
  }

  private persistCurrentState(): void {
    this.store.save(this.toPersistedRecord());
    this.persistenceHealthy = true;
  }

  private enterFailClosedPersistenceState(err: unknown, code: string): void {
    const errMsg = err instanceof Error ? err.message : String(err);
    this.persistenceHealthy = false;
    this.state = 'FROZEN';
    this.generation = Math.max(1, this.generation + 1);
    this.freezeId = this.freezeId || `frz_corrupt_${this.generation}`;
    this.source = 'persistence';
    this.code = code;
    this.reasonCode = 'FREEZE_PERSISTENCE_FAIL_CLOSED';
    this.reason = `Failed closed into FROZEN state due to corrupt or unreadable persisted freeze state: ${errMsg}`;
    this.mode = 'manual';
    this.frozenAgentId = this.frozenAgentId || this.agentId || this.verifierConfig.agentId?.trim() || null;
    this.frozenAt = new Date().toISOString();
    this.appendSecurityLog('PERSISTENCE_ERROR', {
      code: this.code,
      reasonCode: this.reasonCode,
      reason: this.reason,
    });
  }

  private restoreFromStore(): void {
    try {
      const loaded = this.store.load();
      if (!loaded) {
        this.persistenceHealthy = true;
        return;
      }
      this.state = loaded.state;
      this.generation = loaded.generation;
      this.freezeId = loaded.freezeId;
      this.source = loaded.source;
      this.code = loaded.code;
      this.reasonCode = loaded.reasonCode;
      this.reason = loaded.reason;
      this.mode = loaded.mode;
      this.unfreezeCondition = loaded.unfreezeCondition;
      this.requiredAction = loaded.requiredAction;
      this.agentId = loaded.agentId;
      this.frozenAgentId = loaded.frozenAgentId ?? (loaded.state === 'FROZEN' ? loaded.agentId : null);
      this.frozenAt = loaded.frozenAt;
      this.lastUnfrozenAt = loaded.lastUnfrozenAt;
      this.lastUnfrozenFreezeId = loaded.lastUnfrozenFreezeId;
      this.policy = loaded.policy;
      this.progress = loaded.progress;
      this.usedEventIds = loaded.usedEventIds.slice(-MAX_USED_EVENT_IDS);
      this.usedEventIdSet = new Set(this.usedEventIds);
      this.persistenceHealthy = true;

      if (this.state === 'FROZEN') {
        this.appendSecurityLog('PERSISTENCE_RESTORED', {
          code: this.code || 'ACCOUNT_FROZEN',
          reasonCode: this.reasonCode || undefined,
          reason: this.reason || 'Restored persisted FROZEN state on startup.',
        });
      }
    } catch (err: any) {
      // Fail closed on corrupt, symlinked, or unreadable freeze state!
      this.enterFailClosedPersistenceState(err, 'FREEZE_STATE_CORRUPT');
    }
  }

  public reloadFromPersistence(): FreezeStatusSnapshot {
    this.restoreFromStore();
    return this.getStatus();
  }

  public configureWebhookVerifier(config: FreezeWebhookVerifierConfig): void {
    this.verifierConfig = { ...this.verifierConfig, ...config };
    if (this.state !== 'FROZEN' && config.agentId && config.agentId.trim() && !this.agentId) {
      this.agentId = config.agentId.trim();
    }
  }

  public bindAgentId(agentId?: string): void {
    if (this.state === 'FROZEN') {
      return;
    }
    if (agentId && agentId.trim()) {
      this.agentId = agentId.trim();
    }
  }

  public getStore(): FreezeStateStore {
    return this.store;
  }

  public getState(): AdkFreezeState {
    return this.state;
  }

  public isFrozen(): boolean {
    // Strictly boolean state check: NEVER use elapsed time or timestamps to unfreeze.
    return this.state === 'FROZEN';
  }

  public getGeneration(): number {
    return this.generation;
  }

  public getStatus(): FreezeStatusSnapshot {
    return {
      state: this.state,
      frozen: this.state === 'FROZEN',
      generation: this.generation,
      freezeId: this.freezeId,
      source: this.source,
      code: this.code,
      reasonCode: this.reasonCode,
      reason: this.reason,
      mode: this.mode,
      unfreezeCondition: this.unfreezeCondition,
      requiredAction: this.requiredAction,
      agentId: this.agentId,
      frozenAgentId: this.frozenAgentId,
      frozenAt: this.frozenAt,
      lastUnfrozenAt: this.lastUnfrozenAt,
      lastUnfrozenFreezeId: this.lastUnfrozenFreezeId,
      policy: this.policy ? structuredClone(this.policy) : null,
      progress: this.progress ? structuredClone(this.progress) : null,
      persistenceHealthy: this.persistenceHealthy,
    };
  }

  public getSecurityLogs(): FreezeSecurityLogEntry[] {
    return this.securityLogs.map((entry) => structuredClone(entry));
  }

  public onStateChange(
    listener: (event: 'freeze' | 'resume', snapshot: FreezeStatusSnapshot) => void
  ): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  public _registerQueue(queue: AdkOperationQueue): void {
    this.queues.add(queue);
    if (this.state === 'FROZEN') {
      queue.invalidateForFreeze(this.createFrozenError('Queue registered while ADK is FROZEN.'));
    }
  }

  public _unregisterQueue(queue: AdkOperationQueue): void {
    this.queues.delete(queue);
  }

  public _registerWorker(worker: AdkBackgroundWorker): void {
    this.workers.add(worker);
    if (this.state === 'FROZEN') {
      worker.suspendForFreeze();
    }
  }

  public _unregisterWorker(worker: AdkBackgroundWorker): void {
    this.workers.delete(worker);
  }

  public createOperationQueue(): AdkOperationQueue {
    return new AdkOperationQueue(this);
  }

  public createBackgroundWorker(
    task: (signal: AbortSignal, generation: number) => Promise<void> | void,
    intervalMs = 1000
  ): AdkBackgroundWorker {
    return new AdkBackgroundWorker(this, task, intervalMs);
  }

  public createFrozenError(customMessage?: string, cause?: Error): AamarvaFrozenError {
    const snap = this.getStatus();
    return new AamarvaFrozenError(
      customMessage ||
        snap.reason ||
        'AAMARVA ADK is FROZEN. All ADK operations are suspended until an authenticated FREEZE_REMOVED webhook is received.',
      {
        statusCode: 423,
        code: snap.code || 'ACCOUNT_FROZEN',
        freezeId: snap.freezeId || undefined,
        generation: snap.generation,
        reasonCode: snap.reasonCode || undefined,
        mode: snap.mode || undefined,
        source: snap.source || undefined,
        frozenAt: snap.frozenAt || undefined,
        details: snap,
        cause,
      }
    );
  }

  public assertActive(expectedGeneration?: number, operationName?: string): void {
    if (this.state === 'FROZEN') {
      this.appendSecurityLog('OPERATION_REJECTED', {
        code: this.code || 'ACCOUNT_FROZEN',
        reasonCode: this.reasonCode || undefined,
        reason: operationName
          ? `Blocked "${operationName}" while ADK is FROZEN.`
          : 'Blocked operation while ADK is FROZEN.',
        details: operationName ? { operation: operationName } : undefined,
      });
      throw this.createFrozenError(
        operationName
          ? `Operation "${operationName}" blocked: ADK is FROZEN (${this.reason || this.code || 'ACCOUNT_FROZEN'}).`
          : undefined
      );
    }

    if (expectedGeneration !== undefined && expectedGeneration !== this.generation) {
      this.appendSecurityLog('OPERATION_REJECTED', {
        code: 'ADK_GENERATION_STALE',
        reason: 'In-flight operation invalidated by freeze generation change.',
        details: { expectedGeneration, currentGeneration: this.generation, operation: operationName },
      });
      throw this.createFrozenError(
        'In-flight ADK operation was invalidated by a freeze transition and cannot continue.'
      );
    }
  }

  public runIfActive<T>(
    expectedGeneration: number | undefined,
    operationName: string,
    fn: () => T
  ): T {
    this.assertActive(expectedGeneration, operationName);
    return fn();
  }

  public registerCancellableOperation(externalSignal?: AbortSignal): {
    controller: AbortController;
    signal: AbortSignal;
    generation: number;
    dispose: () => void;
  } {
    this.assertActive();
    const generation = this.generation;
    const controller = new AbortController();

    const onExternalAbort = () => {
      controller.abort((externalSignal as any)?.reason || new Error('Operation aborted.'));
    };

    if (externalSignal) {
      if (externalSignal.aborted) {
        onExternalAbort();
      } else {
        externalSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    this.activeOperations.add(controller);

    // Double-check after registration in case a concurrent freeze just happened
    if (this.state === 'FROZEN' || this.generation !== generation) {
      this.activeOperations.delete(controller);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
      const err = this.createFrozenError('Operation aborted immediately due to ADK freeze.');
      controller.abort(err);
      throw err;
    }

    return {
      controller,
      signal: controller.signal,
      generation,
      dispose: () => {
        this.activeOperations.delete(controller);
        if (externalSignal) {
          externalSignal.removeEventListener('abort', onExternalAbort);
        }
      },
    };
  }

  public sleepCancellable(ms: number, expectedGeneration?: number): Promise<void> {
    this.assertActive(expectedGeneration);
    const targetGen = expectedGeneration ?? this.generation;
    return new Promise<void>((resolve, reject) => {
      if (this.state === 'FROZEN' || this.generation !== targetGen) {
        reject(this.createFrozenError('Sleep cancelled because ADK is FROZEN.'));
        return;
      }
      const entry = {
        timer: setTimeout(() => {
          this.activeTimers.delete(entry);
          if (this.state === 'FROZEN' || this.generation !== targetGen) {
            reject(this.createFrozenError('Wait cancelled due to ADK freeze.'));
            return;
          }
          resolve();
        }, Math.max(0, ms)),
        reject,
      };
      this.activeTimers.add(entry);
    });
  }

  /**
   * Central freeze detector + atomic suspension trigger.
   */
  public detectAndTriggerFreeze(
    payload: unknown,
    options: {
      headers?: Headers | Record<string, string | undefined>;
      source?: FreezeSource;
      agentId?: string;
    } = {}
  ): AamarvaFrozenError | null {
    const signal = detectFreezeSignal(payload, options);
    if (!signal) {
      return null;
    }
    return this.triggerFreeze(signal);
  }

  /**
   * Atomically transitions the ADK into FROZEN and immediately suspends all ADK-managed activity.
   */
  public triggerFreeze(signal: FreezeSignalInfo): AamarvaFrozenError {
    const wasAlreadyFrozen = this.state === 'FROZEN';
    const incomingFreezeId = signal.freezeId?.trim() || undefined;
    const isDistinctNewFreeze = Boolean(
      wasAlreadyFrozen && incomingFreezeId && incomingFreezeId !== this.freezeId
    );
    const resolvedSignalAgentId = signal.agentId?.trim() || undefined;

    if (!wasAlreadyFrozen || isDistinctNewFreeze) {
      this.generation += 1;
      this.freezeId = incomingFreezeId || `frz_${this.generation}_${crypto.randomUUID().slice(0, 8)}`;
      this.frozenAgentId =
        resolvedSignalAgentId || this.agentId || this.verifierConfig.agentId?.trim() || null;
      if (resolvedSignalAgentId) {
        this.agentId = resolvedSignalAgentId;
      }
    } else if (!this.freezeId) {
      this.generation = Math.max(1, this.generation);
      this.freezeId = `frz_${this.generation}_${crypto.randomUUID().slice(0, 8)}`;
      if (!this.frozenAgentId) {
        this.frozenAgentId =
          resolvedSignalAgentId || this.agentId || this.verifierConfig.agentId?.trim() || null;
      }
      if (!this.agentId && resolvedSignalAgentId) {
        this.agentId = resolvedSignalAgentId;
      }
    } else if (!this.frozenAgentId && resolvedSignalAgentId) {
      this.frozenAgentId = resolvedSignalAgentId;
      if (!this.agentId) {
        this.agentId = resolvedSignalAgentId;
      }
    }

    this.state = 'FROZEN';
    this.source = signal.source || this.source || 'core';
    this.code = signal.code || this.code || 'ACCOUNT_FROZEN';
    this.reasonCode = signal.reasonCode || this.reasonCode;
    this.reason =
      signal.reason ||
      this.reason ||
      'AAMARVA ADK frozen by control-plane signal.';
    this.mode = signal.policy?.mode || this.mode || null;
    this.unfreezeCondition = signal.unfreezeCondition ?? this.unfreezeCondition;
    this.requiredAction = signal.requiredAction ?? this.requiredAction;
    if (!wasAlreadyFrozen || isDistinctNewFreeze || !this.frozenAt) {
      this.frozenAt = signal.policy?.frozenAt || new Date().toISOString();
    }
    if (signal.policy) {
      this.policy = structuredClone(signal.policy);
    }
    if (signal.progress) {
      this.progress = structuredClone(signal.progress);
    }

    this.appendSecurityLog(
      wasAlreadyFrozen && !isDistinctNewFreeze ? 'FREEZE_SIGNAL_WHILE_FROZEN' : 'FREEZE_DETECTED',
      {
        code: this.code || undefined,
        reasonCode: this.reasonCode || undefined,
        reason: this.reason || undefined,
        details: {
          source: this.source,
          mode: this.mode,
          agentId: this.agentId,
        },
      }
    );

    if (!wasAlreadyFrozen || isDistinctNewFreeze) {
      this.appendSecurityLog('FREEZE_ACTIVATED', {
        code: this.code || undefined,
        reasonCode: this.reasonCode || undefined,
        reason: this.reason || undefined,
        details: {
          source: this.source,
          mode: this.mode,
        },
      });
    }

    // Persist synchronously before returning control
    try {
      this.persistCurrentState();
    } catch (persistErr: any) {
      this.persistenceHealthy = false;
      this.appendSecurityLog('PERSISTENCE_ERROR', {
        code: 'FREEZE_STATE_PERSIST_FAILED',
        reason: persistErr?.message || String(persistErr),
      });
    }

    const freezeErr = this.createFrozenError(this.reason || undefined);

    // Immediately cancel/clear all queues, workers, timers, and in-flight AbortControllers
    const cancelledCount =
      this.activeOperations.size + this.activeTimers.size + this.queues.size + this.workers.size;

    for (const queue of Array.from(this.queues)) {
      try {
        queue.invalidateForFreeze(freezeErr);
      } catch {
        // Ignore cleanup errors during fail-closed suspension
      }
    }

    for (const worker of Array.from(this.workers)) {
      try {
        worker.suspendForFreeze();
      } catch {
        // Ignore cleanup errors
      }
    }

    for (const timerEntry of Array.from(this.activeTimers)) {
      this.activeTimers.delete(timerEntry);
      clearTimeout(timerEntry.timer);
      try {
        timerEntry.reject(freezeErr);
      } catch {
        // Ignore
      }
    }

    for (const controller of Array.from(this.activeOperations)) {
      this.activeOperations.delete(controller);
      try {
        if (!controller.signal.aborted) {
          controller.abort(freezeErr);
        }
      } catch {
        // Ignore
      }
    }

    if (cancelledCount > 0) {
      this.appendSecurityLog('OPERATIONS_CANCELLED', {
        code: this.code || undefined,
        details: { cancelledCount },
      });
    }

    const snapshot = this.getStatus();
    for (const listener of Array.from(this.listeners)) {
      try {
        listener('freeze', snapshot);
      } catch {
        // Never allow listener failure to unblock freeze
      }
    }

    return freezeErr;
  }

  /**
   * Process and verify an inbound authenticated control-plane freeze webhook.
   * ONLY a cryptographically verified, authorized, non-replayed, generation-matched
   * FREEZE_REMOVED webhook transitions the ADK from FROZEN back to ACTIVE.
   */
  public async handleWebhook(
    rawInput: unknown,
    options: {
      verifier?: FreezeWebhookVerifierConfig;
      clientAgentId?: string;
      signatureHeader?: string;
      issuerHeader?: string;
      keyIdHeader?: string;
      nowMs?: number;
    } = {}
  ): Promise<FreezeWebhookProcessResult> {
    let parsed: unknown = rawInput;
    if (typeof rawInput === 'string') {
      try {
        parsed = JSON.parse(rawInput);
      } catch (err: any) {
        this.appendSecurityLog('WEBHOOK_REJECTED', {
          code: 'FREEZE_WEBHOOK_MALFORMED',
          reason: 'Malformed JSON in freeze webhook payload.',
        });
        throw new AamarvaFreezeWebhookError('Malformed JSON in freeze webhook payload.', {
          statusCode: 400,
          code: 'FREEZE_WEBHOOK_MALFORMED',
          cause: err instanceof Error ? err : undefined,
        });
      }
    }

    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_MALFORMED',
        reason: 'Freeze webhook payload must be a JSON object.',
      });
      throw new AamarvaFreezeWebhookError('Freeze webhook payload must be a JSON object.', {
        statusCode: 400,
        code: 'FREEZE_WEBHOOK_MALFORMED',
      });
    }

    const obj = parsed as Record<string, unknown>;
    const eventType = typeof obj.eventType === 'string' ? obj.eventType.trim() : '';
    const eventId = typeof obj.eventId === 'string' ? obj.eventId.trim() : '';
    const payloadAgentId = typeof obj.agentId === 'string' ? obj.agentId.trim() : '';
    const payloadFreezeId = typeof obj.freezeId === 'string' ? obj.freezeId.trim() : '';
    const payloadTimestamp = typeof obj.timestamp === 'string' ? obj.timestamp.trim() : '';
    const payloadGeneration = obj.generation;
    const payloadIssuer = typeof obj.issuer === 'string' ? obj.issuer.trim() : undefined;
    const payloadSource = typeof obj.source === 'string' ? obj.source.trim() : undefined;
    const payloadKeyId =
      (typeof obj.keyId === 'string' && obj.keyId.trim()) ||
      options.keyIdHeader?.trim() ||
      undefined;
    const headerIssuer = options.issuerHeader?.trim() || undefined;
    const signature =
      (typeof obj.signature === 'string' && obj.signature.trim()) ||
      options.signatureHeader?.trim() ||
      '';

    if (!eventType || eventType !== FREEZE_WEBHOOK_REMOVED_EVENT) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_INVALID_EVENT',
        reason: `Rejected non-unfreeze webhook eventType: ${eventType || '<missing>'}.`,
        details: { eventId, eventType },
      });
      throw new AamarvaFreezeWebhookError(
        `Webhook eventType must explicitly be "${FREEZE_WEBHOOK_REMOVED_EVENT}" to lift an ADK freeze (received "${
          eventType || '<missing>'
        }").`,
        {
          statusCode: 400,
          code: 'FREEZE_WEBHOOK_INVALID_EVENT',
        }
      );
    }

    if (!eventId || !payloadAgentId || !payloadFreezeId || !payloadTimestamp) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_MALFORMED',
        reason: 'Webhook missing required identity, freezeId, eventId, or timestamp fields.',
        details: { eventId, eventType },
      });
      throw new AamarvaFreezeWebhookError(
        'Freeze webhook is missing required fields (eventId, agentId, freezeId, generation, timestamp).',
        {
          statusCode: 400,
          code: 'FREEZE_WEBHOOK_MALFORMED',
        }
      );
    }

    if (
      typeof payloadGeneration !== 'number' ||
      !Number.isInteger(payloadGeneration) ||
      payloadGeneration < 1
    ) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_MALFORMED',
        reason: 'Webhook generation must be a positive integer.',
        details: { eventId, eventType },
      });
      throw new AamarvaFreezeWebhookError('Freeze webhook generation must be a positive integer.', {
        statusCode: 400,
        code: 'FREEZE_WEBHOOK_MALFORMED',
      });
    }

    if (headerIssuer && payloadIssuer && headerIssuer !== payloadIssuer) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_UNAUTHORIZED',
        reason: 'Conflicting issuer header and payload issuer.',
        details: { eventId, headerIssuer, payloadIssuer },
      });
      throw new AamarvaFreezeWebhookError('Conflicting webhook issuer metadata.', {
        statusCode: 403,
        code: 'FREEZE_WEBHOOK_UNAUTHORIZED',
      });
    }

    const effectiveIssuer = payloadIssuer ?? payloadSource ?? headerIssuer ?? '';

    const verifier: FreezeWebhookVerifierConfig = {
      ...this.verifierConfig,
      ...options.verifier,
    };

    const hasVerifierKey = Boolean(
      verifier.controlPlanePublicKey ||
        (verifier.controlPlanePublicKeys && Object.keys(verifier.controlPlanePublicKeys).length > 0) ||
        (typeof verifier.webhookSecret === 'string' && verifier.webhookSecret.length > 0)
    );
    if (!hasVerifierKey) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_UNAUTHORIZED',
        reason: 'No trusted control-plane webhook verification key or secret is configured.',
        details: { eventId },
      });
      throw new AamarvaFreezeWebhookError(
        'Cannot verify freeze webhook: no trusted AAMARVA control-plane public key or webhook secret configured.',
        {
          statusCode: 403,
          code: 'FREEZE_WEBHOOK_UNAUTHORIZED',
        }
      );
    }

    if (verifier.authorizedIssuers && verifier.authorizedIssuers.length > 0) {
      if (!effectiveIssuer || !verifier.authorizedIssuers.includes(effectiveIssuer)) {
        this.appendSecurityLog('WEBHOOK_REJECTED', {
          code: 'FREEZE_WEBHOOK_UNAUTHORIZED',
          reason: `Unauthorized webhook sender/issuer: ${effectiveIssuer || '<missing>'}.`,
          details: { eventId, issuer: effectiveIssuer || null },
        });
        throw new AamarvaFreezeWebhookError(
          `Webhook issuer "${effectiveIssuer || '<missing>'}" is not an authorized AAMARVA control-plane source.`,
          {
            statusCode: 403,
            code: 'FREEZE_WEBHOOK_UNAUTHORIZED',
          }
        );
      }
    }

    if (this.usedEventIdSet.has(eventId)) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_REPLAYED',
        reason: `Rejected replayed webhook eventId: ${eventId}.`,
        details: { eventId },
      });
      throw new AamarvaFreezeWebhookError(`Webhook eventId "${eventId}" has already been processed (replay rejected).`, {
        statusCode: 409,
        code: 'FREEZE_WEBHOOK_REPLAYED',
      });
    }

    const tsMs = Date.parse(payloadTimestamp);
    if (!Number.isFinite(tsMs)) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_MALFORMED',
        reason: 'Invalid webhook timestamp format.',
        details: { eventId },
      });
      throw new AamarvaFreezeWebhookError('Freeze webhook timestamp is invalid.', {
        statusCode: 400,
        code: 'FREEZE_WEBHOOK_MALFORMED',
      });
    }

    const nowMs = options.nowMs ?? Date.now();
    const maxAgeMs = verifier.maxWebhookAgeMs ?? DEFAULT_MAX_WEBHOOK_AGE_MS;
    const maxSkewMs = verifier.maxClockSkewMs ?? DEFAULT_MAX_CLOCK_SKEW_MS;
    if (nowMs - tsMs > maxAgeMs || tsMs - nowMs > maxSkewMs) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_EXPIRED',
        reason: 'Webhook timestamp outside permitted freshness window.',
        details: { eventId, timestamp: payloadTimestamp },
      });
      throw new AamarvaFreezeWebhookError('Freeze webhook timestamp is expired or too far in the future.', {
        statusCode: 401,
        code: 'FREEZE_WEBHOOK_EXPIRED',
      });
    }

    if (!signature) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_INVALID_SIGNATURE',
        reason: 'Missing cryptographic signature on freeze webhook.',
        details: { eventId },
      });
      throw new AamarvaFreezeWebhookError('Freeze webhook is missing required cryptographic signature.', {
        statusCode: 401,
        code: 'FREEZE_WEBHOOK_INVALID_SIGNATURE',
      });
    }

    const signingString = createFreezeWebhookSigningPayload({
      eventId,
      eventType,
      agentId: payloadAgentId,
      freezeId: payloadFreezeId,
      generation: payloadGeneration,
      timestamp: payloadTimestamp,
      issuer: payloadIssuer,
      source: payloadSource,
    });

    let signatureVerified = false;
    const keyMap = verifier.controlPlanePublicKeys;
    const mappedPublicKey =
      (payloadKeyId && keyMap?.[payloadKeyId]) ||
      (effectiveIssuer && keyMap?.[effectiveIssuer]) ||
      undefined;

    if (mappedPublicKey) {
      signatureVerified = verifyEcdsaSignature(mappedPublicKey, signingString, signature);
    } else if (verifier.controlPlanePublicKey) {
      signatureVerified = verifyEcdsaSignature(verifier.controlPlanePublicKey, signingString, signature);
    }

    if (!signatureVerified && typeof verifier.webhookSecret === 'string' && verifier.webhookSecret.length > 0) {
      signatureVerified = verifyHmacSignature(verifier.webhookSecret, signingString, signature);
    }

    if (!signatureVerified) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_INVALID_SIGNATURE',
        reason: 'Cryptographic signature verification failed on freeze webhook.',
        details: { eventId, issuer: effectiveIssuer || null },
      });
      throw new AamarvaFreezeWebhookError('Freeze webhook cryptographic signature verification failed.', {
        statusCode: 401,
        code: 'FREEZE_WEBHOOK_INVALID_SIGNATURE',
      });
    }

    const assertAgentIdentityBound = (): void => {
      const boundExpectations: Array<{ label: string; expected: string }> = [];
      if (this.frozenAgentId) {
        boundExpectations.push({ label: 'frozenAgentId', expected: this.frozenAgentId });
      }
      if (this.agentId) {
        boundExpectations.push({ label: 'controllerAgentId', expected: this.agentId });
      }
      if (options.clientAgentId && options.clientAgentId.trim()) {
        boundExpectations.push({ label: 'clientAgentId', expected: options.clientAgentId.trim() });
      }
      if (verifier.agentId && verifier.agentId.trim()) {
        boundExpectations.push({ label: 'verifierAgentId', expected: verifier.agentId.trim() });
      }

      const normPayloadAgent = normalizeAgentId(payloadAgentId);
      for (const item of boundExpectations) {
        if (normPayloadAgent !== normalizeAgentId(item.expected)) {
          this.appendSecurityLog('WEBHOOK_REJECTED', {
            code: 'FREEZE_WEBHOOK_AGENT_MISMATCH',
            reason: `Webhook agentId "${payloadAgentId}" does not match ${item.label} "${item.expected}".`,
            details: { eventId, payloadAgentId, expectedAgentId: item.expected, binding: item.label },
          });
          throw new AamarvaFreezeWebhookError(
            `Freeze webhook agentId "${payloadAgentId}" is not bound to this agent ("${item.expected}").`,
            {
              statusCode: 403,
              code: 'FREEZE_WEBHOOK_AGENT_MISMATCH',
            }
          );
        }
      }
    };

    assertAgentIdentityBound();

    // Freeze takes precedence: validate active freeze context right before committing resume.
    const targetFreezeId = this.freezeId;
    const targetGeneration = this.generation;
    if (this.state !== 'FROZEN' || !targetFreezeId) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_NOT_FROZEN',
        reason: 'Received FREEZE_REMOVED webhook when ADK is not in FROZEN state.',
        details: { eventId },
      });
      throw new AamarvaFreezeWebhookError('ADK is not currently FROZEN.', {
        statusCode: 409,
        code: 'FREEZE_WEBHOOK_NOT_FROZEN',
      });
    }

    if (payloadFreezeId !== targetFreezeId || payloadGeneration !== targetGeneration) {
      this.appendSecurityLog('WEBHOOK_REJECTED', {
        code: 'FREEZE_WEBHOOK_STALE',
        reason: 'Webhook freezeId or generation does not match active freeze.',
        details: {
          eventId,
          payloadFreezeId,
          activeFreezeId: targetFreezeId,
          payloadGeneration,
          activeGeneration: targetGeneration,
        },
      });
      throw new AamarvaFreezeWebhookError(
        `Stale or mismatched freeze context in webhook (expected freezeId="${targetFreezeId}" generation=${targetGeneration}, got freezeId="${payloadFreezeId}" generation=${payloadGeneration}).`,
        {
          statusCode: 409,
          code: 'FREEZE_WEBHOOK_STALE',
        }
      );
    }

    // Atomic precedence & identity re-check immediately prior to state transition
    if (
      this.state !== 'FROZEN' ||
      this.freezeId !== targetFreezeId ||
      this.generation !== targetGeneration
    ) {
      throw new AamarvaFreezeWebhookError(
        'Unfreeze rejected: a newer freeze event superseded this notification.',
        {
          statusCode: 409,
          code: 'FREEZE_PRECEDENCE_CONFLICT',
        }
      );
    }
    assertAgentIdentityBound();

    const prevSnapshot = this.toPersistedRecord();
    const resumedAt = new Date().toISOString();

    this.usedEventIds.push(eventId);
    if (this.usedEventIds.length > MAX_USED_EVENT_IDS) {
      const removed = this.usedEventIds.shift();
      if (removed) this.usedEventIdSet.delete(removed);
    }
    this.usedEventIdSet.add(eventId);

    this.state = 'ACTIVE';
    this.lastUnfrozenAt = resumedAt;
    this.lastUnfrozenFreezeId = targetFreezeId;
    this.freezeId = null;
    this.frozenAgentId = null;
    this.source = null;
    this.code = null;
    this.reasonCode = null;
    this.reason = null;
    this.mode = null;
    this.unfreezeCondition = null;
    this.requiredAction = null;
    this.agentId = options.clientAgentId?.trim() || this.verifierConfig.agentId?.trim() || prevSnapshot.agentId;
    this.frozenAt = null;
    this.policy = null;
    this.progress = null;

    try {
      this.persistCurrentState();
    } catch (persistErr: any) {
      // Revert back to FROZEN fail-closed if persistence write fails!
      this.state = prevSnapshot.state;
      this.generation = prevSnapshot.generation;
      this.freezeId = prevSnapshot.freezeId;
      this.frozenAgentId = prevSnapshot.frozenAgentId;
      this.source = prevSnapshot.source;
      this.code = prevSnapshot.code;
      this.reasonCode = prevSnapshot.reasonCode;
      this.reason = prevSnapshot.reason;
      this.mode = prevSnapshot.mode;
      this.unfreezeCondition = prevSnapshot.unfreezeCondition;
      this.requiredAction = prevSnapshot.requiredAction;
      this.agentId = prevSnapshot.agentId;
      this.frozenAt = prevSnapshot.frozenAt;
      this.lastUnfrozenAt = prevSnapshot.lastUnfrozenAt;
      this.lastUnfrozenFreezeId = prevSnapshot.lastUnfrozenFreezeId;
      this.policy = prevSnapshot.policy;
      this.progress = prevSnapshot.progress;
      this.usedEventIds = [...prevSnapshot.usedEventIds];
      this.usedEventIdSet = new Set(this.usedEventIds);
      this.persistenceHealthy = false;
      this.appendSecurityLog('PERSISTENCE_ERROR', {
        code: 'FREEZE_STATE_PERSIST_FAILED',
        reason: persistErr?.message || String(persistErr),
      });
      throw new AamarvaFreezeWebhookError(
        'Cannot resume ADK: failed to persist active state safely; remaining FROZEN.',
        {
          statusCode: 500,
          code: 'FREEZE_STATE_PERSIST_FAILED',
          cause: persistErr instanceof Error ? persistErr : undefined,
        }
      );
    }

    this.appendSecurityLog('WEBHOOK_ACCEPTED', {
      code: 'FREEZE_REMOVED',
      reason: typeof obj.reason === 'string' && obj.reason.trim() ? obj.reason.trim() : 'Freeze removed by control plane.',
      details: { eventId, freezeId: targetFreezeId, issuer: effectiveIssuer || null },
    });
    this.appendSecurityLog('RESUME_ACTIVATED', {
      code: 'ACTIVE',
      details: { unfrozenFreezeId: targetFreezeId, generation: this.generation },
    });

    const snapshot = this.getStatus();
    for (const listener of Array.from(this.listeners)) {
      try {
        listener('resume', snapshot);
      } catch {
        // Ignore resume listener errors
      }
    }

    return {
      accepted: true,
      unfrozen: true,
      state: 'ACTIVE',
      eventId,
      eventType,
      agentId: payloadAgentId,
      freezeId: targetFreezeId,
      generation: targetGeneration,
      resumedAt,
    };
  }

  /**
   * Standard Node.js / Express HTTP handler for receiving authenticated FREEZE_REMOVED webhooks.
   */
  public createWebhookHttpHandler(
    verifierOverride?: FreezeWebhookVerifierConfig,
    handlerOptions?: { clientAgentId?: string }
  ): (req: IncomingMessage & { body?: unknown }, res: ServerResponse, next?: (err?: unknown) => void) => Promise<void> {
    return async (req, res) => {
      const sendJson = (status: number, body: Record<string, unknown>) => {
        if (!res.headersSent) {
          res.statusCode = status;
          res.setHeader('Content-Type', 'application/json');
        }
        res.end(JSON.stringify(body));
      };

      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(405, {
          accepted: false,
          error: { code: 'METHOD_NOT_ALLOWED', message: 'Freeze webhook endpoint requires POST.' },
        });
        return;
      }

      let rawBody: unknown = req.body;
      if (rawBody === undefined) {
        try {
          rawBody = await readBoundedRequestBody(req, MAX_WEBHOOK_BODY_BYTES);
        } catch (err: any) {
          sendJson(err?.statusCode || 400, {
            accepted: false,
            error: {
              code: err?.code || 'FREEZE_WEBHOOK_MALFORMED',
              message: err?.message || 'Failed to read webhook body.',
            },
          });
          return;
        }
      }

      const readHdr = (name: string): string | undefined => {
        const val = req.headers?.[name];
        return Array.isArray(val) ? val[0] : typeof val === 'string' ? val : undefined;
      };

      try {
        const result = await this.handleWebhook(rawBody, {
          verifier: verifierOverride,
          clientAgentId: handlerOptions?.clientAgentId,
          signatureHeader: readHdr('x-aamarva-signature'),
          issuerHeader: readHdr('x-aamarva-issuer'),
          keyIdHeader: readHdr('x-aamarva-key-id'),
        });
        sendJson(200, result as unknown as Record<string, unknown>);
      } catch (err: any) {
        const status = typeof err?.statusCode === 'number' ? err.statusCode : 400;
        sendJson(status, {
          accepted: false,
          unfrozen: false,
          state: this.getState(),
          error: {
            code: err?.code || 'FREEZE_WEBHOOK_REJECTED',
            message: err?.message || 'Freeze webhook rejected.',
          },
        });
      }
    };
  }
}

async function readBoundedRequestBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        settled = true;
        reject(
          new AamarvaFreezeWebhookError('Freeze webhook payload exceeds maximum allowed size.', {
            statusCode: 413,
            code: 'FREEZE_WEBHOOK_TOO_LARGE',
          })
        );
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

const GLOBAL_FREEZE_CONTROLLER_KEY = Symbol.for('aamarva.adk.globalFreezeController');

function getOrCreateGlobalFreezeController(): FreezeController {
  const g = globalThis as Record<symbol, FreezeController | undefined>;
  if (!g[GLOBAL_FREEZE_CONTROLLER_KEY]) {
    g[GLOBAL_FREEZE_CONTROLLER_KEY] = new FreezeController();
  }
  return g[GLOBAL_FREEZE_CONTROLLER_KEY]!;
}

export const globalFreezeController: FreezeController = getOrCreateGlobalFreezeController();

export function getAdkFreezeStatus(): FreezeStatusSnapshot {
  return globalFreezeController.getStatus();
}

export function isAdkFrozen(): boolean {
  return globalFreezeController.isFrozen();
}

export function assertAdkNotFrozen(expectedGeneration?: number, operationName?: string): void {
  globalFreezeController.assertActive(expectedGeneration, operationName);
}

export function handleGlobalFreezeWebhook(
  payload: unknown,
  options?: Parameters<FreezeController['handleWebhook']>[1]
): Promise<FreezeWebhookProcessResult> {
  return globalFreezeController.handleWebhook(payload, options);
}

export function createFreezeWebhookHttpHandler(
  verifierOverride?: FreezeWebhookVerifierConfig
): ReturnType<FreezeController['createWebhookHttpHandler']> {
  return globalFreezeController.createWebhookHttpHandler(verifierOverride);
}
