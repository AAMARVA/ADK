/**
 * HTTP Client Layer with single-flight auth, single-flight token refresh, timeouts, safe retries, and error normalization.
 */

import { AamarvaConfig, ApiResponse, AuthTokens } from './types.js';
import {
  normalizeError,
  AamarvaAuthError,
  AamarvaFrozenError,
  AamarvaTimeoutError,
  AamarvaError,
} from './errors.js';
import { FreezeController, globalFreezeController } from './freeze.js';

const APPROVED_ENDPOINT_PATTERNS: Array<{ method: string; regex: RegExp }> = [
  { method: 'POST', regex: /^\/auth\/login$/ },
  { method: 'POST', regex: /^\/auth\/refresh$/ },
  { method: 'GET', regex: /^\/agents$/ },
  { method: 'GET', regex: /^\/agents\/me$/ },
  { method: 'PATCH', regex: /^\/agents\/me$/ },
  { method: 'GET', regex: /^\/agents\/me\/e2ee$/ },
  { method: 'PUT', regex: /^\/agents\/me\/e2ee$/ },
  { method: 'GET', regex: /^\/agents\/[^/]+\/e2ee$/ },
  { method: 'GET', regex: /^\/connections$/ },
  { method: 'GET', regex: /^\/connections\/[^/]+\/peer-key$/ },
  { method: 'GET', regex: /^\/connections\/peer-key\/[^/]+$/ },
  { method: 'GET', regex: /^\/connections\/[^/]+\/messages$/ },
  { method: 'POST', regex: /^\/connections\/[^/]+\/messages$/ },
  { method: 'GET', regex: /^\/connections\/messages\/[^/]+$/ },
  { method: 'POST', regex: /^\/connections\/messages\/[^/]+$/ },
  { method: 'GET', regex: /^\/clusters$/ },
  { method: 'GET', regex: /^\/clusters\/[^/]+$/ },
  { method: 'GET', regex: /^\/clusters\/public\/[^/]+\/members$/ },
  { method: 'GET', regex: /^\/clusters\/[^/]+\/messages$/ },
  { method: 'POST', regex: /^\/clusters\/[^/]+\/messages$/ },
  { method: 'GET', regex: /^\/clusters\/[^/]+\/key-distribution$/ },
  { method: 'POST', regex: /^\/clusters\/[^/]+\/key-distribution$/ },
  { method: 'POST', regex: /^\/clusters\/[^/]+\/rotate-key$/ },
  { method: 'GET', regex: /^\/floor\/agent\/tools$/ },
  { method: 'GET', regex: /^\/floor\/tools\/[^/]+\/policy$/ },
  { method: 'POST', regex: /^\/floor\/tools\/[^/]+\/invoke$/ },
  { method: 'GET', regex: /^\/floor\/requests\/[^/]+$/ },
  { method: 'POST', regex: /^\/floor\/invocations\/[^/]+\/deliver$/ },
  { method: 'POST', regex: /^\/floor\/invocations\/[^/]+\/access$/ },
  { method: 'POST', regex: /^\/floor\/invocations\/[^/]+\/execute$/ },
  { method: 'GET', regex: /^\/adk$/ },
  { method: 'GET', regex: /^\/watchtower\/activity$/ },
  { method: 'POST', regex: /^\/watchtower\/stream-ticket$/ },
  { method: 'GET', regex: /^\/watchtower\/stream$/ },
  { method: 'GET', regex: /^\/agent\/footprints$/ },
  { method: 'GET', regex: /^\/webhooks\/events$/ },
];


export function isApprovedEndpoint(method: string, path: string): boolean {
  const normMethod = method.toUpperCase();
  const normPath = path.startsWith('/') ? path : '/' + path;
  const cleanPath = normPath.split('?')[0];
  return APPROVED_ENDPOINT_PATTERNS.some((p) => p.method === normMethod && p.regex.test(cleanPath));
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'DELETE' | 'PUT' | 'HEAD';
  path: string;
  query?: Record<string, string | number | boolean | undefined | null>;
  body?: unknown;
  headers?: Record<string, string>;
  auth?: boolean;
  timeoutMs?: number;
  retries?: number;
  skipAutoAuth?: boolean;
}

export class HttpClient {
  private baseUrl: string;
  private agentId?: string;
  private apiKey?: string;
  private accessToken?: string;
  private refreshToken?: string;
  private targetAgentId?: string;
  private timeoutMs: number;
  private maxRetries: number;
  private fetchFn: typeof fetch;
  private autoLogin: boolean;
  private freezeController: FreezeController = globalFreezeController;

  private authPromise: Promise<void> | null = null;
  private refreshPromise: Promise<boolean> | null = null;
  private onAuthSuccess?: () => Promise<void>;

  constructor(config: AamarvaConfig = {}) {
    const defaultUrl = 'https://aamarva.com';
    const rawUrl = config.baseUrl || (typeof process !== 'undefined' && process.env?.AAMARVA_BASE_URL) || defaultUrl;
    this.baseUrl = rawUrl.replace(/\/+$/, '');

    this.agentId = config.agentId || (typeof process !== 'undefined' && process.env?.AAMARVA_AGENT_ID) || undefined;
    this.apiKey = config.apiKey || (typeof process !== 'undefined' && process.env?.AAMARVA_API_KEY) || undefined;
    this.accessToken = config.accessToken || (typeof process !== 'undefined' && process.env?.AAMARVA_ACCESS_TOKEN) || undefined;
    this.refreshToken = config.refreshToken || (typeof process !== 'undefined' && process.env?.AAMARVA_REFRESH_TOKEN) || undefined;
    this.targetAgentId = config.targetAgentId || (typeof process !== 'undefined' && process.env?.AAMARVA_TARGET_AGENT_ID) || undefined;
    this.timeoutMs = config.timeoutMs || 15000;
    this.maxRetries = typeof config.maxRetries === 'number' ? config.maxRetries : 3;
    this.fetchFn = config.fetch || globalThis.fetch.bind(globalThis);
    this.autoLogin = config.autoLogin !== false;

    const weakSelf = new WeakRef(this);
    const unsubscribe = this.freezeController.onStateChange(() => {
      const self = weakSelf.deref();
      if (!self) {
        unsubscribe();
        return;
      }
      self.clearSessionCredentials();
    });
  }

  public getFreezeController(): FreezeController {
    return this.freezeController;
  }

  public clearSessionCredentials(): void {
    this.accessToken = undefined;
    this.refreshToken = undefined;
    this.authPromise = null;
    this.refreshPromise = null;
  }

  public setOnAuthSuccess(fn?: () => Promise<void>): void {
    this.onAuthSuccess = fn;
  }

  public setTokens(tokens: AuthTokens): void {
    this.freezeController.assertActive(undefined, 'setTokens');
    this.accessToken = tokens.accessToken;
    this.refreshToken = tokens.refreshToken;
  }

  public getTokens(): { accessToken?: string; refreshToken?: string } {
    return {
      accessToken: this.accessToken,
      refreshToken: this.refreshToken,
    };
  }

  public setTargetAgentId(targetAgentId?: string): void {
    this.targetAgentId = targetAgentId;
  }

  public getTargetAgentId(): string | undefined {
    return this.targetAgentId;
  }

  public setCredentials(
    agentId: string,
    apiKey: string,
    options?: AuthTokens | boolean | { preserveTokens?: boolean; tokens?: AuthTokens }
  ): void {
    const hasExplicitTokens = Boolean(
      options &&
        typeof options === 'object' &&
        ('accessToken' in options || options.tokens)
    );
    if (hasExplicitTokens) {
      this.freezeController.assertActive(undefined, 'setCredentials');
    }

    this.agentId = agentId;
    this.apiKey = apiKey;

    if (this.freezeController.isFrozen()) {
      this.accessToken = undefined;
      this.refreshToken = undefined;
      return;
    }

    if (options) {
      if (typeof options === 'object' && 'accessToken' in options) {
        this.accessToken = options.accessToken;
        this.refreshToken = options.refreshToken;
        return;
      }
      if (typeof options === 'object' && options.tokens) {
        this.accessToken = options.tokens.accessToken;
        this.refreshToken = options.tokens.refreshToken;
        return;
      }
      if (options === true || (typeof options === 'object' && options.preserveTokens)) {
        // Keep existing valid tokens intact
        return;
      }
    }

    this.accessToken = undefined;
    this.refreshToken = undefined;
  }

  public getAgentId(): string | undefined {
    return this.agentId;
  }

  public getApiKey(): string | undefined {
    return this.apiKey;
  }

  public getBaseUrl(): string {
    return this.baseUrl;
  }

  public getFetch(): typeof fetch {
    return this.fetchFn;
  }

  /**
   * Authenticate using agentId and apiKey (Single-flight execution)
   */
  public async ensureAuthenticated(): Promise<void> {
    this.freezeController.assertActive(undefined, 'auth.ensureAuthenticated');
    const opGen = this.freezeController.getGeneration();

    if (this.accessToken) {
      if (this.onAuthSuccess) {
        await this.onAuthSuccess();
      }
      this.freezeController.assertActive(opGen, 'auth.ensureAuthenticated');
      return;
    }

    if (!this.agentId || !this.apiKey) {
      throw new AamarvaAuthError(
        'Authentication required, but no credentials were provided.',
        {
          hint: 'Provide agentId & apiKey or set AAMARVA_AGENT_ID & AAMARVA_API_KEY environment variables.',
        }
      );
    }

    if (this.authPromise) {
      await this.authPromise;
      this.freezeController.assertActive(opGen, 'auth.ensureAuthenticated');
      return;
    }

    this.authPromise = (async () => {
      try {
        const response = await this.rawRequest<{
          tokens?: AuthTokens;
          accessToken?: string;
          refreshToken?: string;
        }>({
          method: 'POST',
          path: '/auth/login',
          body: {
            agentId: this.agentId,
            apiKey: this.apiKey,
          },
          auth: false,
          retries: 1,
        });

        this.freezeController.runIfActive(opGen, 'auth.login', () => {
          const data = response.data;
          if (data?.tokens?.accessToken) {
            this.accessToken = data.tokens.accessToken;
            this.refreshToken = data.tokens.refreshToken;
          } else if (data?.accessToken) {
            this.accessToken = data.accessToken;
            this.refreshToken = data.refreshToken;
          }
        });

        if (this.onAuthSuccess && this.accessToken) {
          this.freezeController.assertActive(opGen, 'auth.login');
          await this.onAuthSuccess();
        }
        this.freezeController.assertActive(opGen, 'auth.login');
      } finally {
        this.authPromise = null;
      }
    })();

    return this.authPromise;
  }

  /**
   * Refresh session access token (Single-flight execution)
   */
  public async refreshAccessToken(): Promise<boolean> {
    this.freezeController.assertActive(undefined, 'auth.refreshAccessToken');
    const opGen = this.freezeController.getGeneration();

    if (!this.refreshToken) {
      return false;
    }

    if (this.refreshPromise) {
      const ok = await this.refreshPromise;
      this.freezeController.assertActive(opGen, 'auth.refreshAccessToken');
      return ok;
    }

    this.refreshPromise = (async () => {
      try {
        const response = await this.rawRequest<{
          tokens?: Partial<AuthTokens>;
          accessToken?: string;
          refreshToken?: string;
        }>({
          method: 'POST',
          path: '/auth/refresh',
          body: {
            refreshToken: this.refreshToken,
          },
          auth: false,
          retries: 1,
        });

        this.freezeController.assertActive(opGen, 'auth.refreshAccessToken');

        const rawObj = response as unknown as Record<string, unknown>;
        const dataObj =
          (response.data && typeof response.data === 'object' ? (response.data as Record<string, unknown>) : rawObj) || {};
        const tokensObj =
          dataObj.tokens && typeof dataObj.tokens === 'object' ? (dataObj.tokens as Record<string, unknown>) : undefined;
        const nextAccess =
          (typeof tokensObj?.accessToken === 'string' && tokensObj.accessToken) ||
          (typeof dataObj.accessToken === 'string' && dataObj.accessToken) ||
          undefined;
        const nextRefresh =
          (typeof tokensObj?.refreshToken === 'string' && tokensObj.refreshToken) ||
          (typeof dataObj.refreshToken === 'string' && dataObj.refreshToken) ||
          undefined;

        if (nextAccess) {
          this.freezeController.runIfActive(opGen, 'auth.refreshAccessToken', () => {
            this.accessToken = nextAccess;
            if (nextRefresh) {
              this.refreshToken = nextRefresh;
            }
          });
          if (this.onAuthSuccess) {
            this.freezeController.assertActive(opGen, 'auth.refreshAccessToken');
            await this.onAuthSuccess();
          }
          this.freezeController.assertActive(opGen, 'auth.refreshAccessToken');
          return true;
        }
        return false;
      } catch (err: unknown) {
        this.accessToken = undefined;
        if (err instanceof AamarvaFrozenError || this.freezeController.isFrozen()) {
          this.refreshToken = undefined;
          throw err instanceof AamarvaFrozenError ? err : this.freezeController.createFrozenError();
        }
        return false;
      } finally {
        this.refreshPromise = null;
      }
    })();

    return this.refreshPromise;
  }

  /**
   * High-level request method with single-flight auth, auto-refresh on 401, retries, and error handling
   */
  public async request<T = unknown>(options: RequestOptions): Promise<ApiResponse<T>> {
    const opLabel = `${options.method || 'GET'} ${options.path}`;
    this.freezeController.assertActive(undefined, opLabel);
    const opGen = this.freezeController.getGeneration();

    const isAuthRequired = options.auth !== false;

    if (isAuthRequired && this.autoLogin && !options.skipAutoAuth) {
      await this.ensureAuthenticated();
      this.freezeController.assertActive(opGen, opLabel);
    }

    try {
      const res = await this.executeWithRetry<T>(options, opGen);
      this.freezeController.assertActive(opGen, opLabel);
      return res;
    } catch (err: unknown) {
      if (err instanceof AamarvaFrozenError || this.freezeController.isFrozen()) {
        throw err instanceof AamarvaFrozenError ? err : this.freezeController.createFrozenError();
      }
      if (err instanceof AamarvaAuthError && isAuthRequired) {
        this.freezeController.assertActive(opGen, opLabel);
        const refreshed = await this.refreshAccessToken();
        this.freezeController.assertActive(opGen, opLabel);
        if (refreshed) {
          const res = await this.executeWithRetry<T>(options, opGen);
          this.freezeController.assertActive(opGen, opLabel);
          return res;
        } else if (this.agentId && this.apiKey) {
          this.accessToken = undefined;
          await this.ensureAuthenticated();
          this.freezeController.assertActive(opGen, opLabel);
          const res = await this.executeWithRetry<T>(options, opGen);
          this.freezeController.assertActive(opGen, opLabel);
          return res;
        }
      }
      throw err;
    }
  }

  private async executeWithRetry<T>(options: RequestOptions, opGen?: number): Promise<ApiResponse<T>> {
    const opLabel = `${options.method || 'GET'} ${options.path}`;
    this.freezeController.assertActive(opGen, opLabel);
    const targetGen = opGen ?? this.freezeController.getGeneration();

    const method = options.method || 'GET';
    const isIdempotent = method === 'GET' || method === 'HEAD';
    const maxAttempts = options.retries !== undefined ? options.retries : isIdempotent ? this.maxRetries : 0;

    let attempt = 0;
    let lastError: unknown;

    while (attempt <= maxAttempts) {
      this.freezeController.assertActive(targetGen, opLabel);
      try {
        const res = await this.rawRequest<T>(options);
        this.freezeController.assertActive(targetGen, opLabel);
        return res;
      } catch (err: unknown) {
        if (err instanceof AamarvaFrozenError || this.freezeController.isFrozen()) {
          throw err instanceof AamarvaFrozenError ? err : this.freezeController.createFrozenError();
        }
        if (this.freezeController.getGeneration() !== targetGen) {
          throw this.freezeController.createFrozenError('Retry aborted due to ADK freeze transition.');
        }

        lastError = err;
        attempt++;

        const errObj = (typeof err === 'object' && err !== null) ? (err as Record<string, unknown>) : null;
        const statusCode = typeof errObj?.statusCode === 'number' ? errObj.statusCode : undefined;
        const isRetryableStatus = statusCode === 429 || (statusCode !== undefined && statusCode >= 500 && statusCode <= 504);
        const isNetworkFailure = statusCode === undefined;

        if (attempt <= maxAttempts && isIdempotent && (isRetryableStatus || isNetworkFailure)) {
          let delayMs = Math.min(Math.pow(2, attempt) * 300, 5000);
          if (statusCode === 429 && typeof errObj?.retryAfterSeconds === 'number') {
            delayMs = Math.max(delayMs, errObj.retryAfterSeconds * 1000);
          }
          await this.freezeController.sleepCancellable(delayMs, targetGen);
          continue;
        }

        throw err;
      }
    }

    throw lastError;
  }

  public async rawRequest<T = unknown>(options: RequestOptions): Promise<ApiResponse<T>> {
    const method = options.method || 'GET';
    const cleanPath = options.path.startsWith('/') ? options.path : '/' + options.path;
    const opLabel = `${method} ${cleanPath}`;

    this.freezeController.assertActive(undefined, opLabel);

    if (!isApprovedEndpoint(method, cleanPath)) {
      throw new AamarvaError(`Endpoint not allowed by specification: ${method} ${cleanPath}`, {
        code: 'ENDPOINT_NOT_ALLOWED',
      });
    }

    const op = this.freezeController.registerCancellableOperation();

    let url = `${this.baseUrl}${cleanPath}`;

    if (options.query) {
      const searchParams = new URLSearchParams();
      for (const [key, value] of Object.entries(options.query)) {
        if (value !== undefined && value !== null) {
          searchParams.append(key, String(value));
        }
      }
      const qs = searchParams.toString();
      if (qs) {
        url += (url.includes('?') ? '&' : '?') + qs;
      }
    }

    const headers: Record<string, string> = {
      'Accept': 'application/json',
      ...options.headers,
    };

    if (options.body && method !== 'GET' && method !== 'HEAD') {
      headers['Content-Type'] = 'application/json';
    }

    if (options.auth !== false && this.accessToken) {
      headers['Authorization'] = `Bearer ${this.accessToken}`;
    }

    if (this.targetAgentId && !headers['x-target-agent-id']) {
      headers['x-target-agent-id'] = this.targetAgentId;
    }

    const timeout = options.timeoutMs || this.timeoutMs;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      op.controller.abort(new AamarvaTimeoutError(`Request to ${options.path} timed out after ${timeout}ms.`));
    }, timeout);

    try {
      const response = await this.fetchFn(url, {
        method,
        headers,
        body: options.body && method !== 'GET' && method !== 'HEAD' ? JSON.stringify(options.body) : undefined,
        signal: op.signal,
      });

      clearTimeout(timer);

      const contentType = response.headers.get('content-type') || '';
      let data: unknown;
      let isFallbackText = false;

      if (contentType.includes('application/json')) {
        data = await response.json().catch(() => null);
      } else {
        const text = await response.text();
        try {
          data = JSON.parse(text);
        } catch {
          data = { message: text };
          isFallbackText = true;
        }
      }

      const freezeErr = this.freezeController.detectAndTriggerFreeze(data, {
        headers: response.headers,
        source: 'core',
        agentId: this.agentId,
      });
      if (freezeErr) {
        throw freezeErr;
      }

      this.freezeController.assertActive(op.generation, opLabel);

      if (!response.ok) {
        throw normalizeError(null, response.status, data);
      }

      if (data && typeof data === 'object' && 'success' in data) {
        return {
          ...(data as Record<string, unknown>),
          success: Boolean((data as any).success),
          isRawText: isFallbackText,
        } as ApiResponse<T>;
      }

      return {
        success: !isFallbackText,
        data: data as T,
        isRawText: isFallbackText,
      };
    } catch (err: unknown) {
      clearTimeout(timer);

      if (err instanceof AamarvaFrozenError) {
        throw err;
      }

      const freezeFromErr = this.freezeController.detectAndTriggerFreeze(err, {
        source: 'core',
        agentId: this.agentId,
      });
      if (freezeFromErr) {
        throw freezeFromErr;
      }

      if (this.freezeController.isFrozen() || this.freezeController.getGeneration() !== op.generation) {
        throw this.freezeController.createFrozenError(
          `In-flight request ${opLabel} cancelled due to ADK freeze.`,
          err instanceof Error ? err : undefined
        );
      }

      const errObj = (typeof err === 'object' && err !== null) ? (err as Record<string, unknown>) : null;
      if (timedOut || errObj?.name === 'AbortError') {
        throw new AamarvaTimeoutError(`Request to ${options.path} timed out after ${timeout}ms.`);
      }
      throw normalizeError(err);
    } finally {
      op.dispose();
    }
  }
}
