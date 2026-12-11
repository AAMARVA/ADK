/**
 * Active Connection Channel abstraction for peer-to-peer messaging.
 */

import { HttpClient } from './http.js';
import { Connection, Message, SendMessageOptions, GetMessagesOptions } from './types.js';
import { normalizeMessage } from './normalize.js';
import { AamarvaValidationError, AamarvaError, AamarvaFrozenError } from './errors.js';
import { globalFreezeController } from './freeze.js';
import {
  getLocalIdentityKeyPair,
  exportPublicKeyJWK,
  importPublicKey,
  computeKeyFingerprint,
  signIdentityBinding,
  verifyPeerKey,
  encryptMessageWithKeys,
  decryptMessageWithKeys,
  EncryptedEnvelope,
} from './crypto.js';

export class AamarvaConnection {
  public readonly connectionId: string;
  public readonly agentId: string;
  public readonly status: string;
  public readonly createdAt?: string;
  private http: HttpClient;

  constructor(connection: Connection, http: HttpClient) {
    if (!connection.connectionId) {
      throw new AamarvaValidationError('A valid connectionId is required to construct an AamarvaConnection.');
    }
    this.connectionId = connection.connectionId;
    this.agentId = connection.agentId;
    this.status = connection.status || 'active';
    this.createdAt = connection.createdAt;
    this.http = http;
  }

  private resolveMyAgentId(): string {
    const httpAny = this.http as any;
    const fromGetter = typeof httpAny?.getAgentId === 'function' ? httpAny.getAgentId() : undefined;
    const fromProp = typeof httpAny?.agentId === 'string' ? httpAny.agentId : undefined;
    return (fromGetter || fromProp || 'me').trim() || 'me';
  }

  private async fetchVerifiedPeerKey(expectedPeerAgentId?: string): Promise<{
    rawPeerKey: any;
    peerFp: string | undefined;
    peerEpoch: number;
    peerIdentityKey: any;
    peerSignature: string | undefined;
    actualPeerAgentId: string;
    unsignedPeerKey: boolean;
  }> {
    let peerRes: any;
    try {
      peerRes = await this.http.request<any>({
        method: 'GET',
        path: `/connections/${encodeURIComponent(this.connectionId)}/peer-key`,
        auth: true,
      });
    } catch (primaryErr: any) {
      const targetId = (expectedPeerAgentId || this.agentId || '').trim();
      const statusCode = primaryErr?.statusCode ?? primaryErr?.status;
      if (targetId && (statusCode === 404 || primaryErr?.code === 'NOT_FOUND')) {
        peerRes = await this.http.request<any>({
          method: 'GET',
          path: `/connections/peer-key/${encodeURIComponent(targetId)}`,
          auth: true,
        });
      } else {
        throw primaryErr;
      }
    }

    const peerData = peerRes.data || peerRes || {};
    if (peerData.connectionId && String(peerData.connectionId).trim() !== this.connectionId.trim()) {
      throw new AamarvaError('Connection ID mismatch in peer key response.', {
        code: 'PEER_KEY_VERIFICATION_FAILED',
      });
    }
    const rawPeerKey = peerData.peerE2eePublicKey || peerData.e2eePublicKey || peerData.publicKey;
    const peerFp = peerData.peerKeyFingerprint || peerData.keyFingerprint || peerData.fingerprint;
    const peerIdentityKey = peerData.peerIdentityKey ?? peerData.identityKey;
    const peerSignature = peerData.peerKeySignature ?? peerData.signature;
    const rawPeerEpoch = peerData.peerKeyEpoch !== undefined ? peerData.peerKeyEpoch : peerData.keyEpoch;
    let peerEpoch: number | undefined;
    if (typeof rawPeerEpoch === 'number' && Number.isInteger(rawPeerEpoch) && rawPeerEpoch >= 1) {
      peerEpoch = rawPeerEpoch;
    } else if (typeof rawPeerEpoch === 'string' && /^\d+$/.test(rawPeerEpoch.trim())) {
      const parsed = Number(rawPeerEpoch.trim());
      if (Number.isInteger(parsed) && parsed >= 1) peerEpoch = parsed;
    }
    if (peerEpoch === undefined) {
      throw new AamarvaError('Missing or invalid peerKeyEpoch in peer key response.', {
        code: 'PEER_KEY_VERIFICATION_FAILED',
      });
    }
    const actualPeerAgentId = peerData.peerAgentId || peerData.agentId;

    if (!rawPeerKey) {
      throw new AamarvaError('Peer public key unavailable for connection.', {
        code: 'PEER_KEY_UNAVAILABLE',
      });
    }

    if (!actualPeerAgentId) {
      throw new AamarvaError('Missing peerAgentId in peer key response.', {
        code: 'PEER_KEY_VERIFICATION_FAILED',
      });
    }
    if (expectedPeerAgentId && actualPeerAgentId.trim().toUpperCase() !== expectedPeerAgentId.trim().toUpperCase()) {
      throw new AamarvaError('Peer identity mismatch for public key binding.', {
        code: 'PEER_KEY_VERIFICATION_FAILED',
      });
    }

    const hasIdentityKey =
      typeof peerIdentityKey === 'string' ? Boolean(peerIdentityKey.trim()) : Boolean(peerIdentityKey);
    const hasSignature =
      typeof peerSignature === 'string' ? Boolean(peerSignature.trim()) : Boolean(peerSignature);

    let unsignedPeerKey = false;
    if (!hasIdentityKey && !hasSignature) {
      if (!peerFp) {
        throw new AamarvaError('Missing expected peer fingerprint.', {
          code: 'PEER_KEY_VERIFICATION_FAILED',
        });
      }
      const pubKey = importPublicKey(rawPeerKey);
      if (computeKeyFingerprint(pubKey) !== peerFp) {
        throw new AamarvaError('Peer key fingerprint verification failed (mismatch).', {
          code: 'PEER_KEY_VERIFICATION_FAILED',
        });
      }
      unsignedPeerKey = true;
    } else {
      if (!hasIdentityKey || !hasSignature) {
        throw new AamarvaError('Missing peer identity binding material.', {
          code: 'PEER_KEY_VERIFICATION_FAILED',
        });
      }
      verifyPeerKey(rawPeerKey, peerFp, actualPeerAgentId, peerSignature, peerIdentityKey);
    }

    return {
      rawPeerKey,
      peerFp,
      peerEpoch,
      peerIdentityKey,
      peerSignature: peerSignature ?? undefined,
      actualPeerAgentId,
      unsignedPeerKey,
    };
  }

  /**
   * Send an encrypted private message to the connected peer agent using E2EE
   * @param options Message string or object with message/content property
   */
  public async send(options: string | SendMessageOptions): Promise<Message> {
    globalFreezeController.assertActive(undefined, 'connection.send');
    const opGen = globalFreezeController.getGeneration();

    const content = (typeof options === 'string' ? options : options.message || options.content || '').trim();
    if (!content) {
      throw new AamarvaValidationError('Message content cannot be empty.', {
        hint: 'Provide a non-empty string for the message payload.',
      });
    }

    const myAgentId = this.resolveMyAgentId();
    const localKp = getLocalIdentityKeyPair(myAgentId);
    const localPubJwk = exportPublicKeyJWK(localKp.publicKey);
    const localFp = computeKeyFingerprint(localPubJwk);
    const localSignature = signIdentityBinding(localKp.privateKey, myAgentId, localFp);

    // 1. Register local E2EE public key using PUT /api/agents/me/e2ee
    try {
      await this.http.request({
        method: 'PUT',
        path: '/agents/me/e2ee',
        body: {
          publicKey: localPubJwk,
          fingerprint: localFp,
          identityKey: localPubJwk,
          signature: localSignature,
          allowRotation: true,
          keyEpoch: 1,
        },
        auth: true,
      });
    } catch (err: any) {
      if (err instanceof AamarvaFrozenError) throw err;
      throw new AamarvaError(`E2EE key registration failed: ${err.message}`, {
        code: 'E2EE_KEY_REGISTRATION_FAILED',
        cause: err,
      });
    }

    globalFreezeController.assertActive(opGen, 'connection.send');

    // 2. Fetch and verify peer public key
    const expectedPeerAgentId = (typeof options === 'object' && options.peerAgentId) || this.agentId;
    let peerInfo;
    try {
      peerInfo = await this.fetchVerifiedPeerKey(expectedPeerAgentId);
    } catch (err: any) {
      if (err instanceof AamarvaFrozenError) throw err;
      if (err instanceof AamarvaError) throw err;
      throw new AamarvaError(`Failed to fetch peer public key: ${err.message}`, {
        code: 'PEER_KEY_VERIFICATION_FAILED',
        cause: err,
      });
    }

    globalFreezeController.assertActive(opGen, 'connection.send');

    const envelope = encryptMessageWithKeys(
      content,
      this.connectionId,
      localKp.privateKey,
      peerInfo.rawPeerKey,
      peerInfo.peerFp,
      peerInfo.actualPeerAgentId,
      peerInfo.peerSignature,
      peerInfo.peerIdentityKey,
      peerInfo.peerEpoch,
      myAgentId,
      peerInfo.unsignedPeerKey
    );

    const targetAccountId = typeof options === 'object' ? options.accountId?.trim() : undefined;
    let response: any;
    if (targetAccountId) {
      try {
        response = await this.http.request<unknown>({
          method: 'POST',
          path: `/connections/messages/${encodeURIComponent(targetAccountId)}`,
          body: envelope,
          auth: true,
        });
      } catch (primaryErr: any) {
        const statusCode = primaryErr?.statusCode ?? primaryErr?.status;
        if (statusCode === 404 || primaryErr?.code === 'NOT_FOUND') {
          response = await this.http.request<unknown>({
            method: 'POST',
            path: `/connections/${encodeURIComponent(this.connectionId)}/messages`,
            body: envelope,
            auth: true,
          });
        } else {
          throw primaryErr;
        }
      }
    } else {
      try {
        response = await this.http.request<unknown>({
          method: 'POST',
          path: `/connections/${encodeURIComponent(this.connectionId)}/messages`,
          body: envelope,
          auth: true,
        });
      } catch (primaryErr: any) {
        const statusCode = primaryErr?.statusCode ?? primaryErr?.status;
        const fallbackId = (peerInfo.actualPeerAgentId || this.agentId || '').trim();
        if (fallbackId && (statusCode === 404 || primaryErr?.code === 'NOT_FOUND')) {
          response = await this.http.request<unknown>({
            method: 'POST',
            path: `/connections/messages/${encodeURIComponent(fallbackId)}`,
            body: envelope,
            auth: true,
          });
        } else {
          throw primaryErr;
        }
      }
    }

    const msg = normalizeMessage(response.data, this.connectionId);
    msg.content = content;
    return msg;
  }

  /**
   * Retrieve normalized and decrypted message list for this connection channel
   */
  public async getMessages(
    options: { page?: number; limit?: number } & GetMessagesOptions = {}
  ): Promise<Message[]> {
    globalFreezeController.assertActive(undefined, 'connection.getMessages');
    const opGen = globalFreezeController.getGeneration();

    let peerInfo;
    try {
      peerInfo = await this.fetchVerifiedPeerKey(options.peerAgentId || this.agentId);
    } catch (err: any) {
      if (err instanceof AamarvaFrozenError) throw err;
      if (err instanceof AamarvaError) throw err;
      throw new AamarvaError(`Failed to fetch peer public key for decryption: ${err.message}`, {
        code: 'PEER_KEY_VERIFICATION_FAILED',
        cause: err,
      });
    }

    globalFreezeController.assertActive(opGen, 'connection.getMessages');

    const query: Record<string, string | number | undefined> = {
      page: options.page || 1,
      limit: options.limit || 50,
    };
    if (options.since) {
      query.since = options.since;
    }

    const targetAccountId = options.accountId?.trim();
    let response: any;
    if (targetAccountId) {
      try {
        response = await this.http.request<unknown>({
          method: 'GET',
          path: `/connections/messages/${encodeURIComponent(targetAccountId)}`,
          query,
          auth: true,
        });
      } catch (primaryErr: any) {
        const statusCode = primaryErr?.statusCode ?? primaryErr?.status;
        if (statusCode === 404 || primaryErr?.code === 'NOT_FOUND') {
          response = await this.http.request<unknown>({
            method: 'GET',
            path: `/connections/${encodeURIComponent(this.connectionId)}/messages`,
            query,
            auth: true,
          });
        } else {
          throw primaryErr;
        }
      }
    } else {
      try {
        response = await this.http.request<unknown>({
          method: 'GET',
          path: `/connections/${encodeURIComponent(this.connectionId)}/messages`,
          query,
          auth: true,
        });
      } catch (primaryErr: any) {
        const statusCode = primaryErr?.statusCode ?? primaryErr?.status;
        const fallbackId = (peerInfo.actualPeerAgentId || this.agentId || '').trim();
        if (fallbackId && (statusCode === 404 || primaryErr?.code === 'NOT_FOUND')) {
          response = await this.http.request<unknown>({
            method: 'GET',
            path: `/connections/messages/${encodeURIComponent(fallbackId)}`,
            query,
            auth: true,
          });
        } else {
          throw primaryErr;
        }
      }
    }

    const rawList = Array.isArray(response.data)
      ? response.data
      : Array.isArray((response.data as any)?.messages)
      ? (response.data as any).messages
      : [];
    const myAgentId = this.resolveMyAgentId();

    return rawList.map((item: any) => {
      const msg = normalizeMessage(item, this.connectionId);
      if (msg.connectionId && msg.connectionId.trim() !== this.connectionId.trim()) {
        throw new AamarvaError('Connection ID mismatch in encrypted message envelope.', {
          code: 'MESSAGE_INVALID_ENVELOPE',
        });
      }
      if (msg.ciphertext && msg.nonce) {
        try {
          const localKp = getLocalIdentityKeyPair(myAgentId, msg.keyEpoch);
          msg.content = decryptMessageWithKeys(
            {
              ciphertext: msg.ciphertext,
              nonce: msg.nonce,
              version: msg.version,
              keyEpoch: msg.keyEpoch,
              senderAgentId: msg.senderAgentId,
            },
            this.connectionId,
            localKp.privateKey,
            peerInfo.rawPeerKey,
            peerInfo.peerFp,
            peerInfo.actualPeerAgentId,
            peerInfo.peerSignature,
            peerInfo.peerIdentityKey,
            msg.senderAgentId || peerInfo.actualPeerAgentId,
            peerInfo.unsignedPeerKey
          );
        } catch (err: any) {
          if (err instanceof AamarvaError) throw err;
          throw new AamarvaError(`Failed to decrypt incoming message: ${err.message}`, {
            code: 'MESSAGE_DECRYPTION_FAILED',
            cause: err,
          });
        }
      }
      return msg;
    });
  }

  /**
   * Alias for getMessages
   */
  public async messages(
    options: { page?: number; limit?: number } & GetMessagesOptions = {}
  ): Promise<Message[]> {
    return this.getMessages(options);
  }

  /**
   * Retrieve raw encrypted transport message envelopes directly from the backend
   */
  public async getEncryptedMessages(
    options: { page?: number; limit?: number } & GetMessagesOptions = {}
  ): Promise<EncryptedEnvelope[]> {
    globalFreezeController.assertActive(undefined, 'connection.getEncryptedMessages');
    const query: Record<string, string | number | undefined> = {
      page: options.page || 1,
      limit: options.limit || 50,
    };
    if (options.since) {
      query.since = options.since;
    }
    const targetAccountId = options.accountId?.trim();
    const path = targetAccountId
      ? `/connections/messages/${encodeURIComponent(targetAccountId)}`
      : `/connections/${encodeURIComponent(this.connectionId)}/messages`;

    const response = await this.http.request<unknown>({
      method: 'GET',
      path,
      query,
      auth: true,
    });

    const rawList = Array.isArray(response.data)
      ? response.data
      : Array.isArray((response.data as any)?.messages)
      ? (response.data as any).messages
      : [];
    return rawList.map((item: any) => {
      const msg = normalizeMessage(item, this.connectionId);
      return {
        ciphertext: msg.ciphertext!,
        nonce: msg.nonce!,
        version: msg.version!,
        keyEpoch: msg.keyEpoch!,
      };
    });
  }
}

