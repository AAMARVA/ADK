import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aamarva-freeze-ts-'));
const globalStorePath = path.join(tmpDir, 'global-freeze-state.json');
process.env.AAMARVA_FREEZE_STATE_PATH = globalStorePath;

async function runTests() {
  const sdk = await import('../src/index.js');
  const {
    Aamarva,
    AamarvaError,
    AamarvaAuthError,
    AamarvaForbiddenError,
    AamarvaRateLimitError,
    AamarvaServerError,
    AamarvaTimeoutError,
    AamarvaNetworkError,
    AamarvaFrozenError,
    AamarvaFreezeWebhookError,
    FreezeController,
    FileSystemFreezeStore,
    InMemoryFreezeStore,
    globalFreezeController,
    signFreezeWebhookPayload,
    createFreezeWebhookHttpHandler,
    AamarvaMcpServer,
  } = sdk;
  const integrations = await import('../src/integrations/index.js');
  const {
    getOpenAITools,
    getLangChainTools,
    executeLangGraphAction,
    executeGoogleFunctionCall,
    getAutoGenTools,
    getLlamaIndexTools,
  } = integrations;

  const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const controlPlanePubPem = ecPair.publicKey.export({ type: 'spki', format: 'pem' }) as string;
  const controlPlanePrivPem = ecPair.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  const hmacSecret = 'whsec_test_aamarva_control_plane_secret_2026';

  let eventCounter = 0;
  function makeSignedUnfreezeWebhook(
    ctrl: InstanceType<typeof FreezeController>,
    overrides: Record<string, unknown> = {},
    signer: { privateKey?: unknown; webhookSecret?: string } = { privateKey: controlPlanePrivPem }
  ) {
    const snap = ctrl.getStatus();
    eventCounter += 1;
    const base: Record<string, unknown> = {
      eventId: `evt_unfreeze_${eventCounter}_${crypto.randomUUID().slice(0, 6)}`,
      eventType: 'FREEZE_REMOVED',
      agentId: snap.agentId || 'AGT-TEST-1',
      freezeId: snap.freezeId,
      generation: snap.generation,
      timestamp: new Date().toISOString(),
      issuer: 'aamarva-control-plane',
      keyId: 'cp-ecdsa-1',
      reason: 'Control-plane cleared freeze in test.',
      ...overrides,
    };
    const sig = signFreezeWebhookPayload(base as any, signer);
    return { ...base, signature: sig };
  }

  async function ensureUnfrozen(ctrl = globalFreezeController) {
    if (!ctrl.isFrozen()) return;
    const snap = ctrl.getStatus();
    const webhook = makeSignedUnfreezeWebhook(ctrl, {
      agentId: snap.agentId || 'AGT-TEST-1',
    });
    const res = await ctrl.handleWebhook(webhook, {
      verifier: {
        controlPlanePublicKey: controlPlanePubPem,
        webhookSecret: hmacSecret,
        authorizedIssuers: ['aamarva-control-plane'],
      },
    });
    assert.equal(res.unfrozen, true);
    assert.equal(ctrl.isFrozen(), false);
  }

  try {
    console.log('--------------------------------------------------');
    console.log('AAMARVA ADK GLOBAL FREEZE & RESUME TEST SUITE (TS)');
    console.log('--------------------------------------------------');

    // 1. Core freeze response triggers immediate process-wide FROZEN state & blocks all modules
    console.log('1. Testing Core freeze trigger & zero-activity process-wide suspension...');
    {
      let fetchCalls = 0;
      const mockFetch = async (url: string) => {
        fetchCalls += 1;
        if (url.endsWith('/auth/login')) {
          return new Response(
            JSON.stringify({ success: true, data: { tokens: { accessToken: 'tok-core-1', refreshToken: 'ref-core-1' } } }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.endsWith('/agents/me/e2ee')) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            error: {
              code: 'ACCOUNT_FROZEN',
              reasonCode: 'FREEZE_MANUAL',
              freezeId: 'frz_core_001',
              message: 'Agent execution frozen by control plane',
            },
          }),
          {
            status: 423,
            headers: {
              'Content-Type': 'application/json',
              'x-aamarva-freeze': 'true',
            },
          }
        );
      };

      const clientA = new Aamarva({
        agentId: 'AGT-TEST-1',
        apiKey: 'key-test-1',
        fetch: mockFetch as any,
        freezeWebhook: {
          controlPlanePublicKey: controlPlanePubPem,
          authorizedIssuers: ['aamarva-control-plane'],
        },
      });
      const clientB = new Aamarva({
        agentId: 'AGT-TEST-1',
        apiKey: 'key-test-1',
        fetch: mockFetch as any,
      });

      await assert.rejects(() => clientA.getFloorTools(), (err: any) => {
        assert.ok(err instanceof AamarvaFrozenError);
        assert.equal(err.code, 'ACCOUNT_FROZEN');
        assert.equal(err.freezeId, 'frz_core_001');
        return true;
      });

      assert.equal(globalFreezeController.isFrozen(), true);
      assert.equal(clientA.isFrozen(), true);
      assert.equal(clientB.isFrozen(), true);
      assert.equal((clientA.http as any).accessToken, undefined);
      assert.equal((clientA.http as any).refreshToken, undefined);

      const callsAtFreeze = fetchCalls;
      // Verify zero outbound calls across every ADK surface and framework adapter while FROZEN
      await assert.rejects(() => clientB.getFloorTools(), AamarvaFrozenError);
      await assert.rejects(() => clientB.login(), AamarvaFrozenError);
      await assert.rejects(() => clientB.refreshTokens(), AamarvaFrozenError);
      await assert.rejects(() => clientB.executeFloorTool('tool-x', {}), AamarvaFrozenError);
      await assert.rejects(() => clientB.sendMessage('conn-1', 'hello'), AamarvaFrozenError);
      assert.throws(() => clientB.decryptGatewayTokenEnvelope({} as any), AamarvaFrozenError);
      await assert.rejects(
        () =>
          clientB.executeGatewayMcpTool({
            gatewayUrl: 'https://gw.aamarva.test',
            tokenEnvelope: {},
            toolName: 't',
          }),
        AamarvaFrozenError
      );
      assert.throws(() => clientB.getWatchtowerStreamUrl('tkt'), AamarvaFrozenError);

      // Framework & MCP integrations
      const mcpServer = new AamarvaMcpServer(clientB);
      await assert.rejects(() => mcpServer.handleToolCall('aamarva_floor_list_tools', {}), AamarvaFrozenError);
      const openaiTools = getOpenAITools(clientB);
      await assert.rejects(() => openaiTools[0].execute({}), AamarvaFrozenError);
      const lcTools = await getLangChainTools(clientB);
      await assert.rejects(() => lcTools[0].invoke({}), AamarvaFrozenError);
      await assert.rejects(() => executeLangGraphAction(clientB, 'aamarva_floor_list_tools', {}), AamarvaFrozenError);
      await assert.rejects(() => executeGoogleFunctionCall(clientB, { name: 'aamarva_floor_list_tools', args: {} }), AamarvaFrozenError);
      const agTools = getAutoGenTools(clientB);
      await assert.rejects(() => agTools[0].execute({}), AamarvaFrozenError);
      const liTools = await getLlamaIndexTools(clientB);
      await assert.rejects(() => liTools[0].call({}), AamarvaFrozenError);

      assert.equal(fetchCalls, callsAtFreeze, 'Zero outbound network calls permitted while FROZEN');
      await ensureUnfrozen();
    }

    // 2. Gateway /mcp freeze triggers (HTTP 423, JSON-RPC 200 error, and x-aamarva-freeze header)
    console.log('2. Testing Gateway /mcp & header freeze triggers...');
    {
      const keyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const { encryptGatewayTokenEnvelopeForTest } = await (async () => {
        // Build valid Gateway encrypted token envelope using ADK crypto primitives
        const {
          GATEWAY_ENVELOPE_VERSION,
          GATEWAY_ENVELOPE_PLAINTEXT_VERSION,
          GATEWAY_ENVELOPE_ALGORITHM,
          buildGatewayTokenEnvelopeHkdfInfo,
          createGatewayTokenEnvelopeAad,
        } = await import('../src/crypto.js');
        return {
          encryptGatewayTokenEnvelopeForTest: () => {
            const eph = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
            const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: keyPair.publicKey });
            const salt = crypto.randomBytes(32);
            const info = buildGatewayTokenEnvelopeHkdfInfo('AGT-TEST-1', 'tok-1');
            const aesKey = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from(info, 'utf8'), 32));
            const iv = crypto.randomBytes(12);
            const expiresAt = new Date(Date.now() + 60_000).toISOString();
            const ephPem = eph.publicKey.export({ type: 'spki', format: 'pem' }) as string;
            const envMeta = {
              version: GATEWAY_ENVELOPE_VERSION,
              algorithm: GATEWAY_ENVELOPE_ALGORITHM,
              agentId: 'AGT-TEST-1',
              accountId: 'ACC-1',
              gatewayId: 'gw-1',
              mcpServerId: 'srv-1',
              tokenId: 'tok-1',
              expiresAt,
              ephemeralPublicKeyPem: ephPem,
              saltBase64: salt.toString('base64'),
              ivBase64: iv.toString('base64'),
            };
            const aad = createGatewayTokenEnvelopeAad(envMeta);
            const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
            cipher.setAAD(Buffer.from(aad, 'utf8'));
            const pt = JSON.stringify({
              v: GATEWAY_ENVELOPE_PLAINTEXT_VERSION,
              token: 'gw-bearer-secret',
              agentId: 'AGT-TEST-1',
              accountId: 'ACC-1',
              gatewayId: 'gw-1',
              mcpServerId: 'srv-1',
              tokenId: 'tok-1',
              expiresAt,
              allowedTools: ['search_docs'],
            });
            const enc = Buffer.concat([cipher.update(pt, 'utf8'), cipher.final()]);
            const tag = cipher.getAuthTag();
            return {
              ...envMeta,
              ciphertextBase64: enc.toString('base64'),
              authTagBase64: tag.toString('base64'),
            };
          },
        };
      })();

      const envelope = encryptGatewayTokenEnvelopeForTest();
      const clientGw = new Aamarva({
        agentId: 'AGT-TEST-1',
        accountId: 'ACC-1',
        apiKey: 'key-1',
        fetch: (async () =>
          new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: '1',
              error: {
                code: -32023,
                message: 'Gateway frozen for agent',
                data: { code: 'GATEWAY_FROZEN', frozen: true, freezeId: 'frz_gw_rpc_1' },
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          )) as any,
      });

      await assert.rejects(
        () =>
          clientGw.executeGatewayMcpTool({
            gatewayUrl: 'https://gw.aamarva.test',
            tokenEnvelope: envelope,
            toolName: 'search_docs',
            privateKey: keyPair.privateKey,
          }),
        (err: any) => err instanceof AamarvaFrozenError && err.source === 'gateway' && err.freezeId === 'frz_gw_rpc_1'
      );
      await ensureUnfrozen();

      // Header-only freeze signal on HTTP 200 response from Core
      const clientHdr = new Aamarva({
        agentId: 'AGT-TEST-1',
        apiKey: 'key-1',
        fetch: (async (url: string) => {
          if (url.endsWith('/auth/login')) {
            return new Response(
              JSON.stringify({ success: true, data: { tokens: { accessToken: 'tok-h', refreshToken: 'ref-h' } } }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            );
          }
          if (url.endsWith('/agents/me/e2ee')) {
            return new Response(JSON.stringify({ success: true }), { status: 200 });
          }
          return new Response(JSON.stringify({ data: [] }), {
            status: 200,
            headers: {
              'Content-Type': 'application/json',
              'x-aamarva-freeze': 'frozen',
              'x-aamarva-freeze-id': 'frz_hdr_1',
              'x-aamarva-freeze-mode': 'manual',
            },
          });
        }) as any,
      });

      await assert.rejects(
        () => clientHdr.getFloorTools(),
        (err: any) => err instanceof AamarvaFrozenError && err.freezeId === 'frz_hdr_1'
      );
      await ensureUnfrozen();
    }

    // 3. All 4 freeze modes & no timer-based auto-unfreeze
    console.log('3. Testing all 4 freeze modes & guaranteeing elapsed time never auto-unfreezes...');
    {
      const modes = [
        {
          mode: 'duration',
          reasonCode: 'FREEZE_DURATION',
          policy: {
            active: true,
            mode: 'duration',
            frozenAt: '2020-01-01T00:00:00.000Z',
            expiresAt: '2020-01-01T00:00:01.000Z',
            remainingSeconds: 0,
          },
        },
        {
          mode: 'until_i_message',
          reasonCode: 'FREEZE_UNTIL_I_MESSAGE',
          policy: { active: true, mode: 'until_i_message' },
        },
        {
          mode: 'until_messages_received',
          reasonCode: 'FREEZE_UNTIL_MESSAGES_RECEIVED',
          policy: { active: true, mode: 'until_messages_received', targetCount: 2 },
          progress: { currentCount: 2, targetCount: 2, remainingCount: 0 },
        },
        {
          mode: 'manual',
          reasonCode: 'FREEZE_MANUAL',
          policy: { active: true, mode: 'manual' },
        },
      ] as const;

      for (const m of modes) {
        const ctrl = new FreezeController({ store: new InMemoryFreezeStore() });
        const clientM = new Aamarva({
          agentId: 'AGT-MODE-1',
          apiKey: 'key-m',
          fetch: (async () =>
            new Response(
              JSON.stringify({
                error: {
                  code: 'ACCOUNT_FROZEN',
                  reasonCode: m.reasonCode,
                  message: `Frozen (${m.mode})`,
                },
                freeze: {
                  frozen: true,
                  freezeId: `frz_mode_${m.mode}`,
                  policy: m.policy,
                  ...('progress' in m ? { progress: m.progress } : {}),
                },
              }),
              { status: 423, headers: { 'Content-Type': 'application/json' } }
            )) as any,
          // Isolated controller test via global controller then restore
        });
        void ctrl;
        await assert.rejects(() => clientM.getAdkMetadata(), (err: any) => err instanceof AamarvaFrozenError);
        const snap = globalFreezeController.getStatus();
        assert.equal(snap.mode, m.mode);
        assert.equal(snap.reasonCode, m.reasonCode);
        await new Promise((r) => setTimeout(r, 40));
        assert.equal(globalFreezeController.isFrozen(), true, `Mode ${m.mode} must NEVER auto-unfreeze on elapsed time`);
        await assert.rejects(() => clientM.getAdkMetadata(), AamarvaFrozenError);
        await ensureUnfrozen();
      }
    }

    // 4. Retries stop immediately & backoff cancelled when freeze hits
    console.log('4. Testing retry stopping and backoff cancellation upon freeze...');
    {
      let attempt = 0;
      const clientRetry = new Aamarva({
        agentId: 'AGT-TEST-1',
        apiKey: 'key-1',
        maxRetries: 5,
        fetch: (async () => {
          attempt += 1;
          if (attempt === 1) {
            return new Response(JSON.stringify({ message: 'Transient 500' }), { status: 500 });
          }
          return new Response(
            JSON.stringify({ error: { code: 'ACCOUNT_FROZEN', freezeId: 'frz_retry_1', message: 'Frozen on retry' } }),
            { status: 423 }
          );
        }) as any,
      });
      await assert.rejects(() => clientRetry.getAdkMetadata(), AamarvaFrozenError);
      assert.equal(attempt, 2, 'Retries must stop the instant freeze response is observed');
      await assert.rejects(() => clientRetry.getAdkMetadata(), AamarvaFrozenError);
      assert.equal(attempt, 2, 'No retry or attempt allowed once FROZEN');
      await ensureUnfrozen();
    }

    // 5. Pending queues invalidated permanently & background workers suspended
    console.log('5. Testing permanent queue invalidation & background worker suspension...');
    {
      const queue = globalFreezeController.createOperationQueue();
      let secondTaskRan = false;
      let workerTicks = 0;
      const worker = globalFreezeController.createBackgroundWorker(() => {
        workerTicks += 1;
      }, 10);
      worker.start();
      await new Promise((r) => setTimeout(r, 30));
      assert.ok(workerTicks >= 1);

      let releaseFirst!: () => void;
      const firstGate = new Promise<void>((r) => {
        releaseFirst = r;
      });
      const firstPromise = queue.enqueue(async () => {
        await firstGate;
        return 'first-done';
      });
      const secondPromise = queue.enqueue(async () => {
        secondTaskRan = true;
        return 'second-done';
      });

      globalFreezeController.triggerFreeze({
        frozen: true,
        source: 'core',
        code: 'ACCOUNT_FROZEN',
        freezeId: 'frz_queue_1',
        reason: 'Queue test freeze',
      });

      releaseFirst();
      await assert.rejects(() => firstPromise, AamarvaFrozenError);
      await assert.rejects(() => secondPromise, AamarvaFrozenError);
      assert.equal(queue.isInvalidated(), true);
      assert.equal(queue.size(), 0);
      assert.equal(secondTaskRan, false);
      assert.equal(worker.isSuspended(), true);
      assert.equal(worker.isRunning(), false);

      const ticksAtFreeze = worker.getRunCount();
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(worker.getRunCount(), ticksAtFreeze, 'Worker must remain suspended while frozen');

      await ensureUnfrozen();

      await new Promise((r) => setTimeout(r, 30));
      assert.equal(worker.getRunCount(), ticksAtFreeze, 'Worker must NOT auto-resume after unfreeze');
      assert.equal(secondTaskRan, false, 'Pre-freeze queued tasks must NOT execute after resume');
      await assert.rejects(() => queue.enqueue(async () => 'after'), AamarvaFrozenError);
      queue.dispose();
      worker.stop();
    }

    // 6. Cancellable request abort & un-cancellable in-flight result suppression
    console.log('6. Testing in-flight abort signal & un-cancellable late response suppression...');
    {
      // 6a: Cancellable request aborts immediately when freeze hits
      let sawAbort = false;
      const clientAbort = new Aamarva({
        agentId: 'AGT-TEST-1',
        apiKey: 'key-1',
        fetch: ((_url: string, init: any) =>
          new Promise((_resolve, reject) => {
            init.signal.addEventListener('abort', () => {
              sawAbort = true;
              reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
            });
          })) as any,
      });

      const pendingCall = clientAbort.getAdkMetadata();
      await new Promise((r) => setTimeout(r, 15));
      globalFreezeController.triggerFreeze({
        frozen: true,
        source: 'core',
        code: 'ACCOUNT_FROZEN',
        freezeId: 'frz_abort_1',
        reason: 'Abort test freeze',
      });
      await assert.rejects(() => pendingCall, AamarvaFrozenError);
      assert.equal(sawAbort, true);
      await ensureUnfrozen();

      // 6b: Un-cancellable fetch ignores AbortSignal and resolves late with valid payload -> must suppress result!
      let downstreamTriggered = false;
      const clientUncancellable = new Aamarva({
        agentId: 'AGT-TEST-1',
        apiKey: 'key-1',
        fetch: (async () => {
          await new Promise((r) => setTimeout(r, 40));
          return new Response(
            JSON.stringify({ success: true, data: { tokens: { accessToken: 'stolen-late-tok', refreshToken: 'stolen-late-ref' } } }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }) as any,
      });

      const lateLogin = clientUncancellable.login().then(() => {
        downstreamTriggered = true;
      });
      await new Promise((r) => setTimeout(r, 10));
      globalFreezeController.triggerFreeze({
        frozen: true,
        source: 'core',
        code: 'ACCOUNT_FROZEN',
        freezeId: 'frz_uncancellable_1',
        reason: 'Uncancellable suppression freeze',
      });
      await assert.rejects(() => lateLogin, AamarvaFrozenError);
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(downstreamTriggered, false, 'Un-cancellable response must NOT trigger downstream follow-up');
      assert.equal((clientUncancellable.http as any).accessToken, undefined);
      await ensureUnfrozen();
    }

    // 7. Webhook rejection matrix, HTTP endpoint handler, and fresh-auth-after-resume
    console.log('7. Testing authenticated webhook rejection matrix, HTTP handler, and fresh-auth-after-resume...');
    {
      let loginCount = 0;
      const clientWh = new Aamarva({
        agentId: 'AGT-WH-1',
        apiKey: 'key-wh',
        freezeWebhook: {
          controlPlanePublicKey: controlPlanePubPem,
          webhookSecret: hmacSecret,
          authorizedIssuers: ['aamarva-control-plane'],
        },
        fetch: (async (url: string) => {
          if (url.endsWith('/auth/login')) {
            loginCount += 1;
            return new Response(
              JSON.stringify({ success: true, data: { tokens: { accessToken: `tok-${loginCount}`, refreshToken: `ref-${loginCount}` } } }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            );
          }
          if (url.endsWith('/agents/me/e2ee')) {
            return new Response(JSON.stringify({ success: true }), { status: 200 });
          }
          return new Response(JSON.stringify({ data: [] }), { status: 200 });
        }) as any,
      });

      await clientWh.login();
      assert.equal(loginCount, 1);

      globalFreezeController.triggerFreeze({
        frozen: true,
        source: 'core',
        code: 'ACCOUNT_FROZEN',
        freezeId: 'frz_wh_01',
        agentId: 'AGT-WH-1',
        reason: 'Webhook test freeze',
      });

      assert.equal((clientWh.http as any).accessToken, undefined);
      assert.equal(clientWh.isE2eeReady(), false);

      const handler = createFreezeWebhookHttpHandler();
      const server = http.createServer((req, res) => {
        void handler(req, res);
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const addr = server.address() as { port: number };
      const webhookUrl = `http://127.0.0.1:${addr.port}/webhook`;

      const postWebhook = async (body: unknown, headers: Record<string, string> = {}) => {
        const res = await fetch(webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...headers },
          body: typeof body === 'string' ? body : JSON.stringify(body),
        });
        return { status: res.status, json: await res.json() };
      };

      // Non-unfreeze event types & generic 200-style payloads
      for (const badType of ['FREEZE_REQUESTED', 'FREEZE_PENDING', 'FREEZE_EXTENDED', 'FREEZE_ACTIVE', 'UNKNOWN']) {
        const payload = makeSignedUnfreezeWebhook(globalFreezeController, { eventType: badType, agentId: 'AGT-WH-1' });
        const r = await postWebhook(payload);
        assert.equal(r.status, 400);
        assert.equal(globalFreezeController.isFrozen(), true);
      }
      assert.equal((await postWebhook({ ok: true })).status, 400);
      assert.equal((await postWebhook('{bad-json')).status, 400);

      // Missing signature
      const unsigned = makeSignedUnfreezeWebhook(globalFreezeController, { agentId: 'AGT-WH-1' });
      delete (unsigned as any).signature;
      assert.equal((await postWebhook(unsigned)).status, 401);

      // Tampered signature & tampered signed field
      const tampered = makeSignedUnfreezeWebhook(globalFreezeController, { agentId: 'AGT-WH-1' });
      tampered.freezeId = 'frz_tampered';
      assert.equal((await postWebhook(tampered)).status, 401);

      // Unauthorized issuer & conflicting header
      const badIssuer = makeSignedUnfreezeWebhook(globalFreezeController, { agentId: 'AGT-WH-1', issuer: 'rogue-source' });
      assert.equal((await postWebhook(badIssuer)).status, 403);
      const validForHdrConflict = makeSignedUnfreezeWebhook(globalFreezeController, { agentId: 'AGT-WH-1' });
      assert.equal((await postWebhook(validForHdrConflict, { 'x-aamarva-issuer': 'other-issuer' })).status, 403);

      // Wrong agentId
      const wrongAgent = makeSignedUnfreezeWebhook(globalFreezeController, { agentId: 'AGT-WRONG' });
      assert.equal((await postWebhook(wrongAgent)).status, 403);

      // Stale generation / wrong freezeId
      const staleGen = makeSignedUnfreezeWebhook(globalFreezeController, {
        agentId: 'AGT-WH-1',
        generation: Math.max(1, globalFreezeController.getGeneration() - 1) === globalFreezeController.getGeneration()
          ? globalFreezeController.getGeneration() + 99
          : 1,
      });
      assert.equal((await postWebhook(staleGen)).status, 409);

      const wrongFreezeId = makeSignedUnfreezeWebhook(globalFreezeController, {
        agentId: 'AGT-WH-1',
        freezeId: 'frz_other_999',
      });
      assert.equal((await postWebhook(wrongFreezeId)).status, 409);

      // Expired timestamp
      const expiredWh = makeSignedUnfreezeWebhook(globalFreezeController, {
        agentId: 'AGT-WH-1',
        timestamp: new Date(Date.now() - 10 * 60_000).toISOString(),
      });
      assert.equal((await postWebhook(expiredWh)).status, 401);

      // Unconfigured verifier fails closed
      const isolatedCtrl = new FreezeController({ store: new InMemoryFreezeStore() });
      isolatedCtrl.triggerFreeze({ frozen: true, source: 'core', code: 'ACCOUNT_FROZEN', freezeId: 'frz_iso_1', agentId: 'AGT-ISO' });
      const isoWh = makeSignedUnfreezeWebhook(isolatedCtrl, { agentId: 'AGT-ISO' });
      await assert.rejects(() => isolatedCtrl.handleWebhook(isoWh), AamarvaFreezeWebhookError);
      assert.equal(isolatedCtrl.isFrozen(), true);

      // Valid signed FREEZE_REMOVED accepted over HTTP handler!
      const validWh = makeSignedUnfreezeWebhook(globalFreezeController, { agentId: 'AGT-WH-1' });
      const okRes = await postWebhook(validWh);
      assert.equal(okRes.status, 200);
      assert.equal(okRes.json.unfrozen, true);
      assert.equal(globalFreezeController.isFrozen(), false);

      // Replay rejected!
      const replayRes = await postWebhook(validWh);
      assert.equal(replayRes.status, 409);

      server.close();

      // Fresh authentication required after resume
      assert.equal((clientWh.http as any).accessToken, undefined);
      await clientWh.getFloorTools();
      assert.equal(loginCount, 2, 'Client must re-authenticate cleanly after resume');
    }

    // 8. Concurrent freeze vs unfreeze precedence
    console.log('8. Testing concurrent freeze precedence over unfreeze...');
    {
      const ctrl = new FreezeController({
        store: new InMemoryFreezeStore(),
        verifierConfig: { webhookSecret: hmacSecret, authorizedIssuers: ['aamarva-control-plane'], agentId: 'AGT-RACE' },
      });
      ctrl.triggerFreeze({ frozen: true, source: 'core', code: 'ACCOUNT_FROZEN', freezeId: 'frz_race_1' });
      const whForFreeze1 = makeSignedUnfreezeWebhook(ctrl, { agentId: 'AGT-RACE' }, { webhookSecret: hmacSecret });

      // Newer freeze supersedes before unfreeze arrives
      ctrl.triggerFreeze({ frozen: true, source: 'gateway', code: 'GATEWAY_FROZEN', freezeId: 'frz_race_2' });
      await assert.rejects(() => ctrl.handleWebhook(whForFreeze1), (err: any) => err.code === 'FREEZE_WEBHOOK_STALE');
      assert.equal(ctrl.isFrozen(), true);
      assert.equal(ctrl.getStatus().freezeId, 'frz_race_2');
    }

    // 9. Restart persistence (real subprocesses) + corrupt/symlink fail-closed
    console.log('9. Testing persistence across process restarts & corrupt/symlink fail-closed...');
    {
      const subStatePath = path.join(tmpDir, 'restart-state.json');
      const whEventIdPath = path.join(tmpDir, 'last-event-id.txt');
      const sdkEntry = path.resolve(process.cwd(), 'src/index.ts');
      let subIdx = 0;
      const runSub = (code: string) => {
        subIdx += 1;
        const subFile = path.join(tmpDir, `sub_${subIdx}.ts`);
        fs.writeFileSync(subFile, code, 'utf8');
        return execFileSync('npx', ['tsx', subFile], {
          cwd: process.cwd(),
          env: {
            ...process.env,
            AAMARVA_FREEZE_STATE_PATH: subStatePath,
            AAMARVA_DISABLE_PERSISTENT_FREEZE: 'false',
          },
          encoding: 'utf8',
        });
      };

      // Process 1: trigger freeze & exit
      runSub(`
        import assert from 'node:assert/strict';
        import { globalFreezeController } from ${JSON.stringify(sdkEntry)};
        globalFreezeController.triggerFreeze({
          frozen: true,
          source: 'core',
          code: 'ACCOUNT_FROZEN',
          freezeId: 'frz_persist_1',
          agentId: 'AGT-PERSIST',
          reason: 'Persisted across restart',
        });
        assert.equal(globalFreezeController.isFrozen(), true);
      `);
      assert.ok(fs.existsSync(subStatePath));

      // Process 2: restart, verify FROZEN, block request, then unfreeze with valid HMAC webhook
      runSub(`
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import { Aamarva, AamarvaFrozenError, globalFreezeController, signFreezeWebhookPayload } from ${JSON.stringify(sdkEntry)};
        async function main() {
          assert.equal(globalFreezeController.isFrozen(), true);
          let called = false;
          const client = new Aamarva({
            agentId: 'AGT-PERSIST',
            apiKey: 'k',
            fetch: (async () => { called = true; return new Response('{}'); }) as any,
            freezeWebhook: { webhookSecret: ${JSON.stringify(hmacSecret)}, authorizedIssuers: ['aamarva-control-plane'] },
          });
          await assert.rejects(() => client.getAdkMetadata(), AamarvaFrozenError);
          assert.equal(called, false);
          const snap = globalFreezeController.getStatus();
          const eventId = 'evt_persist_unfreeze_1';
          fs.writeFileSync(${JSON.stringify(whEventIdPath)}, eventId);
          const payload = {
            eventId,
            eventType: 'FREEZE_REMOVED' as const,
            agentId: 'AGT-PERSIST',
            freezeId: snap.freezeId,
            generation: snap.generation,
            timestamp: new Date().toISOString(),
            issuer: 'aamarva-control-plane',
          };
          const sig = signFreezeWebhookPayload(payload, { webhookSecret: ${JSON.stringify(hmacSecret)} });
          const res = await client.handleFreezeWebhook({ ...payload, signature: sig });
          assert.equal(res.unfrozen, true);
        }
        main().catch((err) => { console.error(err); process.exit(1); });
      `);

      // Process 3: restart again, confirm ACTIVE and replay of evt_persist_unfreeze_1 is still blocked!
      runSub(`
        import assert from 'node:assert/strict';
        import { globalFreezeController, signFreezeWebhookPayload } from ${JSON.stringify(sdkEntry)};
        async function main() {
          assert.equal(globalFreezeController.isFrozen(), false);
          const payload = {
            eventId: 'evt_persist_unfreeze_1',
            eventType: 'FREEZE_REMOVED' as const,
            agentId: 'AGT-PERSIST',
            freezeId: 'frz_persist_1',
            generation: 1,
            timestamp: new Date().toISOString(),
            issuer: 'aamarva-control-plane',
          };
          const sig = signFreezeWebhookPayload(payload, { webhookSecret: ${JSON.stringify(hmacSecret)} });
          await assert.rejects(
            () => globalFreezeController.handleWebhook({ ...payload, signature: sig }, { verifier: { webhookSecret: ${JSON.stringify(hmacSecret)} } }),
            (e: any) => e.code === 'FREEZE_WEBHOOK_REPLAYED'
          );
        }
        main().catch((err) => { console.error(err); process.exit(1); });
      `);

      // Corrupt persistence file fails closed into FROZEN
      const corruptPath = path.join(tmpDir, 'corrupt-freeze.json');
      fs.writeFileSync(corruptPath, '{not-valid-json', 'utf8');
      const corruptCtrl = new FreezeController({ store: new FileSystemFreezeStore(corruptPath) });
      assert.equal(corruptCtrl.isFrozen(), true);
      assert.equal(corruptCtrl.getStatus().persistenceHealthy, false);
      assert.equal(corruptCtrl.getStatus().code, 'FREEZE_STATE_CORRUPT');

      // Symlink persistence file fails closed into FROZEN
      const symlinkPath = path.join(tmpDir, 'symlink-freeze.json');
      fs.symlinkSync(subStatePath, symlinkPath);
      const symCtrl = new FreezeController({ store: new FileSystemFreezeStore(symlinkPath) });
      assert.equal(symCtrl.isFrozen(), true);
      assert.equal(symCtrl.getStatus().persistenceHealthy, false);
    }

    // 10. Ordinary 401/403/429/500/timeout/network errors do NOT freeze
    console.log('10. Testing ordinary HTTP/network/timeout errors do NOT trigger freeze...');
    {
      const cases = [
        { status: 401, body: { error: { code: 'AUTH_FAILED', message: 'Invalid creds' } }, cls: AamarvaAuthError },
        { status: 403, body: { error: { code: 'FORBIDDEN', message: 'Denied' } }, cls: AamarvaForbiddenError },
        { status: 429, body: { error: { code: 'RATE_LIMITED', message: 'Slow down' } }, cls: AamarvaRateLimitError },
        { status: 500, body: { error: { code: 'SERVER_ERROR', message: 'Internal error' } }, cls: AamarvaServerError },
      ];
      for (const c of cases) {
        const clientOrd = new Aamarva({
          agentId: 'AGT-ORD',
          apiKey: 'k',
          maxRetries: 0,
          fetch: (async () =>
            new Response(JSON.stringify(c.body), {
              status: c.status,
              headers: { 'Content-Type': 'application/json' },
            })) as any,
        });
        await assert.rejects(() => clientOrd.getAdkMetadata(), (e: any) => e instanceof c.cls && !(e instanceof AamarvaFrozenError));
        assert.equal(globalFreezeController.isFrozen(), false);
      }

      const clientTimeout = new Aamarva({
        agentId: 'AGT-ORD',
        apiKey: 'k',
        maxRetries: 0,
        fetch: (async () => {
          throw Object.assign(new Error('Request aborted'), { name: 'AbortError' });
        }) as any,
      });
      await assert.rejects(() => clientTimeout.getAdkMetadata(), AamarvaTimeoutError);
      assert.equal(globalFreezeController.isFrozen(), false);

      const clientNet = new Aamarva({
        agentId: 'AGT-ORD',
        apiKey: 'k',
        maxRetries: 0,
        fetch: (async () => {
          throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
        }) as any,
      });
      await assert.rejects(() => clientNet.getAdkMetadata(), AamarvaNetworkError);
      assert.equal(globalFreezeController.isFrozen(), false);
    }

    // 11. Local security logs recorded and redacted
    console.log('11. Testing local security logs & secret redaction...');
    {
      const logs = globalFreezeController.getSecurityLogs();
      assert.ok(logs.length > 0);
      assert.ok(logs.some((l) => l.event === 'FREEZE_ACTIVATED'));
      assert.ok(logs.some((l) => l.event === 'WEBHOOK_ACCEPTED'));
      assert.ok(logs.some((l) => l.event === 'RESUME_ACTIVATED'));
      assert.ok(logs.some((l) => l.event === 'WEBHOOK_REJECTED'));
      const serializedLogs = JSON.stringify(logs);
      assert.equal(serializedLogs.includes(hmacSecret), false);
      assert.equal(serializedLogs.includes(controlPlanePrivPem), false);
      assert.equal(serializedLogs.includes('tok-core-1'), false);
    }

    // 12. Security regression: agent-bound webhook authorization & verifier override non-bypass
    console.log('12. Testing agent-bound webhook authorization & verifier override non-bypass...');
    {
      const restartAgentPath = path.join(tmpDir, 'agent-bound-state.json');
      const isoCtrl = new FreezeController({
        store: new FileSystemFreezeStore(restartAgentPath),
        verifierConfig: {
          webhookSecret: hmacSecret,
          authorizedIssuers: ['aamarva-control-plane'],
          agentId: 'AGT-A',
        },
      });
      isoCtrl.triggerFreeze({
        frozen: true,
        source: 'core',
        code: 'ACCOUNT_FROZEN',
        freezeId: 'frz_bound_a_1',
        agentId: 'AGT-A',
        reason: 'Agent A frozen',
      });
      assert.equal(isoCtrl.getStatus().frozenAgentId, 'AGT-A');

      // Attempt 1: Agent B submits a correctly signed FREEZE_REMOVED webhook
      const whForB = makeSignedUnfreezeWebhook(
        isoCtrl,
        { agentId: 'AGT-B' },
        { webhookSecret: hmacSecret }
      );
      await assert.rejects(
        () => isoCtrl.handleWebhook(whForB),
        (err: any) => err instanceof AamarvaFreezeWebhookError && err.code === 'FREEZE_WEBHOOK_AGENT_MISMATCH' && err.statusCode === 403
      );
      assert.equal(isoCtrl.isFrozen(), true);

      // Attempt 2: Agent B also supplies verifier override targeting Agent B -> MUST still be rejected!
      await assert.rejects(
        () =>
          isoCtrl.handleWebhook(whForB, {
            verifier: {
              webhookSecret: hmacSecret,
              authorizedIssuers: ['aamarva-control-plane'],
              agentId: 'AGT-B',
            },
            clientAgentId: 'AGT-B',
          }),
        (err: any) => err instanceof AamarvaFreezeWebhookError && err.code === 'FREEZE_WEBHOOK_AGENT_MISMATCH' && err.statusCode === 403
      );
      assert.equal(isoCtrl.isFrozen(), true);

      // Simulate restart from persistence: frozenAgentId must stay 'AGT-A' and Agent B must still be rejected
      const restartedCtrl = new FreezeController({
        store: new FileSystemFreezeStore(restartAgentPath),
        verifierConfig: {
          webhookSecret: hmacSecret,
          authorizedIssuers: ['aamarva-control-plane'],
          agentId: 'AGT-B',
        },
      });
      assert.equal(restartedCtrl.isFrozen(), true);
      assert.equal(restartedCtrl.getStatus().frozenAgentId, 'AGT-A');
      await assert.rejects(
        () => restartedCtrl.handleWebhook(whForB),
        (err: any) => err instanceof AamarvaFreezeWebhookError && err.code === 'FREEZE_WEBHOOK_AGENT_MISMATCH'
      );
      assert.equal(restartedCtrl.isFrozen(), true);

      // Client B configured with AGT-B cannot unfreeze even with a webhook signed for AGT-A
      const whForA = makeSignedUnfreezeWebhook(
        restartedCtrl,
        { agentId: 'AGT-A' },
        { webhookSecret: hmacSecret }
      );
      await assert.rejects(
        () =>
          restartedCtrl.handleWebhook(whForA, {
            clientAgentId: 'AGT-B',
          }),
        (err: any) => err instanceof AamarvaFreezeWebhookError && err.code === 'FREEZE_WEBHOOK_AGENT_MISMATCH'
      );
      assert.equal(restartedCtrl.isFrozen(), true);

      // Valid webhook for AGT-A (without AGT-B verifier conflict) unfreezes cleanly
      const whForAValid = makeSignedUnfreezeWebhook(
        restartedCtrl,
        { agentId: 'AGT-A' },
        { webhookSecret: hmacSecret }
      );
      const ok = await restartedCtrl.handleWebhook(whForAValid, {
        verifier: {
          webhookSecret: hmacSecret,
          authorizedIssuers: ['aamarva-control-plane'],
          agentId: 'AGT-A',
        },
        clientAgentId: 'AGT-A',
      });
      assert.equal(ok.unfrozen, true);
      assert.equal(restartedCtrl.isFrozen(), false);
    }

    // 13. Security regression: atomic credential & refresh token restoration race protection
    console.log('13. Testing atomic credential restoration race for login & token refresh...');
    {
      let authSuccessCalled = 0;
      let releaseRefresh!: (res: Response) => void;
      let refreshStarted!: () => void;
      const refreshStartedPromise = new Promise<void>((r) => {
        refreshStarted = r;
      });

      let mode: 'login' | 'refresh' = 'login';
      let releaseLogin!: (res: Response) => void;
      let loginStarted!: () => void;
      const loginStartedPromise = new Promise<void>((r) => {
        loginStarted = r;
      });

      const raceClient = new Aamarva({
        agentId: 'AGT-RACE-CRED',
        apiKey: 'key-race',
        fetch: ((url: string) => {
          if (url.endsWith('/auth/login')) {
            if (mode === 'login') {
              loginStarted();
              return new Promise<Response>((resolve) => {
                releaseLogin = resolve;
              });
            }
            return Promise.resolve(
              new Response(
                JSON.stringify({ success: true, data: { tokens: { accessToken: 'init-tok', refreshToken: 'init-ref' } } }),
                { status: 200, headers: { 'Content-Type': 'application/json' } }
              )
            );
          }
          if (url.endsWith('/auth/refresh')) {
            refreshStarted();
            return new Promise<Response>((resolve) => {
              releaseRefresh = resolve;
            });
          }
          return Promise.resolve(new Response(JSON.stringify({ success: true }), { status: 200 }));
        }) as any,
      });
      raceClient.http.onAuthSuccess = async () => {
        authSuccessCalled += 1;
      };

      // Case A: concurrent freeze during /auth/login
      const pendingLogin = raceClient.login();
      await loginStartedPromise;
      globalFreezeController.triggerFreeze({
        frozen: true,
        source: 'core',
        code: 'ACCOUNT_FROZEN',
        freezeId: 'frz_race_login_1',
        agentId: 'AGT-RACE-CRED',
      });
      releaseLogin(
        new Response(
          JSON.stringify({ success: true, data: { tokens: { accessToken: 'late-login-tok', refreshToken: 'late-login-ref' } } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
      await assert.rejects(() => pendingLogin, AamarvaFrozenError);
      assert.equal((raceClient.http as any).accessToken, undefined);
      assert.equal((raceClient.http as any).refreshToken, undefined);
      assert.equal(authSuccessCalled, 0);
      await ensureUnfrozen();

      // Case B: concurrent freeze during /auth/refresh
      mode = 'refresh';
      await raceClient.login();
      assert.equal((raceClient.http as any).accessToken, 'init-tok');
      assert.equal((raceClient.http as any).refreshToken, 'init-ref');
      const countBeforeRefresh = authSuccessCalled;

      const pendingRefresh = raceClient.refreshTokens();
      await refreshStartedPromise;
      globalFreezeController.triggerFreeze({
        frozen: true,
        source: 'gateway',
        code: 'GATEWAY_FROZEN',
        freezeId: 'frz_race_refresh_1',
        agentId: 'AGT-RACE-CRED',
      });
      releaseRefresh(
        new Response(
          JSON.stringify({ success: true, data: { tokens: { accessToken: 'late-refreshed-tok', refreshToken: 'late-refreshed-ref' } } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
      await assert.rejects(() => pendingRefresh, AamarvaFrozenError);
      assert.equal((raceClient.http as any).accessToken, undefined);
      assert.equal((raceClient.http as any).refreshToken, undefined);
      assert.equal(authSuccessCalled, countBeforeRefresh);
      await ensureUnfrozen();
    }

    // 14. Security regression: symlinked ancestor dir, schema corruption, parallel saves, & fail-closed default init
    console.log('14. Testing symlinked ancestor dir, strict schema validation, parallel saves, & fail-closed init...');
    {
      // Symlinked ancestor directory rejected
      const realBase = path.join(tmpDir, 'real-ancestor');
      fs.mkdirSync(path.join(realBase, 'nested'), { recursive: true });
      const symBase = path.join(tmpDir, 'sym-ancestor');
      fs.symlinkSync(realBase, symBase);
      const ancestorSymPath = path.join(symBase, 'nested', 'freeze.json');
      const ancestorStore = new FileSystemFreezeStore(ancestorSymPath);
      assert.throws(() => ancestorStore.save({
        version: 1,
        state: 'FROZEN',
        generation: 1,
        freezeId: 'frz_sym',
        source: 'core',
        code: 'ACCOUNT_FROZEN',
        reasonCode: null,
        reason: 'sym',
        mode: 'manual',
        unfreezeCondition: null,
        requiredAction: null,
        agentId: 'AGT-SYM',
        frozenAgentId: 'AGT-SYM',
        frozenAt: new Date().toISOString(),
        lastUnfrozenAt: null,
        lastUnfrozenFreezeId: null,
        policy: null,
        progress: null,
        usedEventIds: [],
        updatedAt: new Date().toISOString(),
      }), (err: any) => err.code === 'FREEZE_STATE_INVALID_PATH');

      const ancestorCtrl = new FreezeController({ store: ancestorStore });
      assert.equal(ancestorCtrl.isFrozen(), true);
      assert.equal(ancestorCtrl.getStatus().persistenceHealthy, false);

      // Corrupt schema fields rejected & fail-closed
      const badRecords = [
        { version: 1, state: 'FROZEN', generation: 1, freezeId: 'f1', source: 'bogus_source', frozenAt: new Date().toISOString(), usedEventIds: [], updatedAt: new Date().toISOString() },
        { version: 1, state: 'FROZEN', generation: 1, freezeId: 'f1', source: 'core', policy: 'not-an-object', frozenAt: new Date().toISOString(), usedEventIds: [], updatedAt: new Date().toISOString() },
        { version: 1, state: 'FROZEN', generation: 1, freezeId: 'f1', source: 'core', frozenAt: null, usedEventIds: [], updatedAt: new Date().toISOString() },
        { version: 1, state: 'FROZEN', generation: 1, freezeId: 'f1', source: 'core', frozenAgentId: 12345, frozenAt: new Date().toISOString(), usedEventIds: [], updatedAt: new Date().toISOString() },
        { version: 1, state: 'ACTIVE', generation: 1, usedEventIds: [], updatedAt: 'not-a-timestamp' },
      ];
      badRecords.forEach((rec, idx) => {
        const badPath = path.join(tmpDir, `bad-schema-${idx}.json`);
        fs.writeFileSync(badPath, JSON.stringify(rec), 'utf8');
        const ctrl = new FreezeController({ store: new FileSystemFreezeStore(badPath) });
        assert.equal(ctrl.isFrozen(), true, `Bad schema case ${idx} must fail closed into FROZEN`);
        assert.equal(ctrl.getStatus().persistenceHealthy, false);
        assert.equal(ctrl.getStatus().code, 'FREEZE_STATE_CORRUPT');
      });

      // Concurrent/parallel saves produce valid persisted JSON without corruption
      const concPath = path.join(tmpDir, 'concurrent-freeze.json');
      const concStore = new FileSystemFreezeStore(concPath);
      await Promise.all(
        Array.from({ length: 12 }, (_, idx) =>
          Promise.resolve().then(() => {
            concStore.save({
              version: 1,
              state: 'FROZEN',
              generation: idx + 1,
              freezeId: `frz_conc_${idx}`,
              source: 'core',
              code: 'ACCOUNT_FROZEN',
              reasonCode: null,
              reason: 'concurrent',
              mode: 'manual',
              unfreezeCondition: null,
              requiredAction: null,
              agentId: 'AGT-CONC',
              frozenAgentId: 'AGT-CONC',
              frozenAt: new Date().toISOString(),
              lastUnfrozenAt: null,
              lastUnfrozenFreezeId: null,
              policy: null,
              progress: null,
              usedEventIds: [],
              updatedAt: new Date().toISOString(),
            });
          })
        )
      );
      const loadedConc = concStore.load();
      assert.ok(loadedConc && loadedConc.state === 'FROZEN');

      // Default store failure MUST fail closed into FROZEN without AAMARVA_REQUIRE_PERSISTENT_FREEZE
      const sdkEntry = path.resolve(process.cwd(), 'src/index.ts');
      const subFailFile = path.join(tmpDir, 'sub_fail_closed.ts');
      fs.writeFileSync(
        subFailFile,
        `
        import assert from 'node:assert/strict';
        import { globalFreezeController } from ${JSON.stringify(sdkEntry)};
        const snap = globalFreezeController.getStatus();
        assert.equal(globalFreezeController.isFrozen(), true);
        assert.equal(snap.persistenceHealthy, false);
        assert.equal(snap.frozen, true);
        `,
        'utf8'
      );
      const envWithoutRequire = { ...process.env };
      delete envWithoutRequire.AAMARVA_REQUIRE_PERSISTENT_FREEZE;
      delete envWithoutRequire.AAMARVA_DISABLE_PERSISTENT_FREEZE;
      envWithoutRequire.AAMARVA_FREEZE_STATE_PATH = ancestorSymPath;
      execFileSync('npx', ['tsx', subFailFile], {
        cwd: process.cwd(),
        env: envWithoutRequire,
        encoding: 'utf8',
      });
    }

    console.log('--------------------------------------------------');
    console.log('✓ ALL GLOBAL FREEZE & RESUME TESTS PASSED (TS)!');
    console.log('--------------------------------------------------');
  } finally {
    await ensureUnfrozen();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('Freeze test suite failed:', err);
  process.exit(1);
});
