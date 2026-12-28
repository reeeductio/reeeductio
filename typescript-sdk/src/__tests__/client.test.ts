import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { Space, AdminClient } from '../client.js';
import {
  generateKeyPair,
  toSpaceId,
  toToolId,
  toUserId,
  encodeBase64,
  decodeBase64,
  deriveKey,
  encryptAesGcm,
  decryptAesGcm,
  dataAad,
} from '../crypto.js';
import {
  ChainError,
  ChainConflictError,
  StateHeadConflictError,
  SignatureError,
  UnauthorizedWriteError,
  ValidationError,
} from '../exceptions.js';
import { InMemoryMessageStore } from '../local_store.js';
import type { ChainHead } from '../local_store.js';
import { computeDataSignature } from '../kvdata.js';
import { verifyMessage } from '../messages.js';
import type { InvitationOptions, Message } from '../types.js';
import * as topicCache from '../topic_cache.js';
import { makeSignedMessage, StateChain } from './messageFixtures.js';

describe('Space', () => {
  let mockFetch = vi.fn();

  beforeEach(() => {
    mockFetch = vi.fn();
  });

  describe('constructor', () => {
    it('should create a Space with required config', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      expect(space.spaceId).toBe(spaceId);
      expect(space.getUserId()).toBe(toUserId(keyPair.publicKey));
    });

    it('should derive keys from symmetric root', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      // Verify keys are derived
      const expectedMessageKey = deriveKey(symmetricRoot, `message key | ${spaceId}`);
      const expectedDataKey = deriveKey(symmetricRoot, `data key | ${spaceId}`);
      const expectedStateKey = deriveKey(expectedMessageKey, 'topic key | state');

      expect(space.messageKey).toEqual(expectedMessageKey);
      expect(space.dataKey).toEqual(expectedDataKey);
      expect(space.stateKey).toEqual(expectedStateKey);
    });

    it('should reject invalid symmetricRoot length', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const badRoot = new Uint8Array(16); // Wrong length

      expect(() => new Space({
        spaceId,
        keyPair,
        symmetricRoot: badRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      })).toThrow(/32 bytes/);
    });
  });

  describe('authentication', () => {
    it('should authenticate with challenge-response', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const challengeBytes = new Uint8Array(32).fill(1);

      mockFetch
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encodeBase64(challengeBytes) }),
        })
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            token: 'mock-token',
            expires_at: Date.now() + 3600000,
          }),
        });

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      const token = await space.authenticate();

      expect(token).toBe('mock-token');
    });
  });

  describe('deriveTopicKey', () => {
    it('should derive a topic key', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      const topicKey = space.deriveTopicKey('chat');

      expect(topicKey).toBeInstanceOf(Uint8Array);
      expect(topicKey.length).toBe(32);
    });

    it('should derive different keys for different topics', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      const key1 = space.deriveTopicKey('chat');
      const key2 = space.deriveTopicKey('events');

      expect(key1).not.toEqual(key2);
    });
  });

  describe('binary frame direct validation', () => {
    const validHash = 'MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY';

    async function makeSpace() {
      const keyPair = await generateKeyPair();
      return new Space({
        spaceId: toSpaceId(keyPair.publicKey),
        keyPair,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });
    }

    it.each(['', 'a', 'chat.g', 'chat|bad'])('rejects invalid topic %j across direct calls', async (topicId) => {
      const space = await makeSpace();
      await expect(space.getMessages(topicId)).rejects.toThrow(ValidationError);
      await expect(space.getMessage(topicId, validHash)).rejects.toThrow(ValidationError);
      await expect(space.postMessage(topicId, 'text', new Uint8Array())).rejects.toThrow(ValidationError);
      await expect(space.postEncryptedMessage(topicId, 'text', new Uint8Array())).rejects.toThrow(ValidationError);
      expect(() => space.deriveTopicKey(topicId)).toThrow(ValidationError);
      expect(mockFetch).not.toHaveBeenCalled();
    });

    it('rejects invalid message types and state paths before network activity', async () => {
      const space = await makeSpace();
      for (const msgType of [`t|${validHash}`, '/leading', 'double//slash']) {
        await expect(space.postMessage('chat', msgType, new Uint8Array())).rejects.toThrow(ValidationError);
        await expect(space.postEncryptedMessage('chat', msgType, new Uint8Array())).rejects.toThrow(ValidationError);
      }
      await expect(space.setPlaintextState('/leading', new Uint8Array())).rejects.toThrow(ValidationError);
      await expect(space.setEncryptedState('double//slash', new Uint8Array())).rejects.toThrow(ValidationError);
      await expect(space.getPlaintextState('trailing/')).rejects.toThrow(ValidationError);
      expect(mockFetch).not.toHaveBeenCalled();
    });

    it('rejects malformed requested hashes and noncanonical decryption data', async () => {
      const space = await makeSpace();
      await expect(space.getMessage('chat', 'not-a-hash')).rejects.toThrow(ValidationError);
      const message = await makeSignedMessage(space.spaceId, 'chat', 'text', null, 'hello', space.keyPair);
      expect(() => space.decryptMessageData({ ...message, data: 'AB==' }, 'chat')).toThrow(ValidationError);
      expect(mockFetch).not.toHaveBeenCalled();
    });
  });

  describe('user-private encryption', () => {
    const userSymmetricKey = new Uint8Array(32).fill(7);

    it('should derive user keys from the user symmetric key', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        userSymmetricKey,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      const expectedMessageKey = deriveKey(userSymmetricKey, `user message key | ${spaceId}`);
      const expectedDataKey = deriveKey(userSymmetricKey, `user data key | ${spaceId}`);

      expect(space.userSymmetricKey).toEqual(userSymmetricKey);
      expect(space.userMessageKey).toEqual(expectedMessageKey);
      expect(space.userDataKey).toEqual(expectedDataKey);
      // User keys must differ from space keys
      expect(space.userDataKey).not.toEqual(space.dataKey);
      expect(space.userMessageKey).not.toEqual(space.messageKey);
    });

    it('should leave user keys null when no user key is provided', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      expect(space.userSymmetricKey).toBeNull();
      expect(space.userMessageKey).toBeNull();
      expect(space.userDataKey).toBeNull();
    });

    it('changeOpaquePassword requires a userSymmetricKey and sends no request without one', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      await expect(space.changeOpaquePassword('alice', 'new-password')).rejects.toThrow(
        /userSymmetricKey is required/
      );
      expect(mockFetch).not.toHaveBeenCalled();
    });

    it('should reject invalid userSymmetricKey length', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      expect(() => new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        userSymmetricKey: new Uint8Array(16),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      })).toThrow(/32 bytes/);
    });

    it('getEncryptedData should use a provided key over the data key', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);
      const customKey = new Uint8Array(32).fill(9);
      const plaintext = new Uint8Array([1, 2, 3, 4]);
      const encrypted = encryptAesGcm(plaintext, customKey, dataAad(spaceId, 'some/path', toUserId(keyPair.publicKey)));
      const signature = await computeDataSignature(spaceId, 'some/path', encrypted, 123, keyPair.privateKey);
      const entry = {
        data: encodeBase64(encrypted),
        signature: encodeBase64(signature),
        signed_by: toUserId(keyPair.publicKey),
        signed_at: 123,
      };

      mockFetch
        .mockResolvedValueOnce({ ok: true, json: async () => ({ challenge: encodeBase64(new Uint8Array(32).fill(1)) }) })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ token: 'mock-token', expires_at: Date.now() + 3600000 }) })
        .mockResolvedValueOnce({ ok: true, json: async () => entry })
        // State sync after the read: no state, so only the space admin may write
        .mockResolvedValueOnce({ ok: true, json: async () => ({ messages: [], has_more: false }) });

      const space = new Space({
        spaceId, keyPair, symmetricRoot, baseUrl: 'https://api.example.com', fetch: mockFetch,
      });

      const result = await space.getEncryptedData('some/path', customKey);
      expect(result).toEqual(plaintext);
    });

    it('setEncryptedData should encrypt with a provided key over the data key', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);
      const customKey = new Uint8Array(32).fill(9);
      const plaintext = new Uint8Array([5, 6, 7, 8]);

      let sentBody: string | undefined;
      mockFetch
        .mockResolvedValueOnce({ ok: true, json: async () => ({ challenge: encodeBase64(new Uint8Array(32).fill(1)) }) })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ token: 'mock-token', expires_at: Date.now() + 3600000 }) })
        // Verified state sync: empty chain
        .mockResolvedValueOnce({ ok: true, json: async () => ({ messages: [], has_more: false }) })
        .mockImplementationOnce(async (_url: string, init: { body: string }) => {
          sentBody = init.body;
          return { ok: true, json: async () => ({ path: 'some/path', signed_at: 123 }) };
        });

      const space = new Space({
        spaceId, keyPair, symmetricRoot, baseUrl: 'https://api.example.com', fetch: mockFetch,
      });

      await space.setEncryptedData('some/path', plaintext, customKey);

      expect(sentBody).toBeDefined();
      const body = JSON.parse(sentBody!);
      expect(body.state_head).toBeNull();
      const stored = decodeBase64(body.data);
      // Must decrypt with the custom key, not the space data key
      expect(decryptAesGcm(stored, customKey, dataAad(spaceId, 'some/path', toUserId(keyPair.publicKey)))).toEqual(plaintext);
    });

    it('user data round trips through the user namespace path', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);
      const plaintext = new Uint8Array([10, 20, 30]);

      const space = new Space({
        spaceId, keyPair, symmetricRoot, userSymmetricKey, baseUrl: 'https://api.example.com', fetch: mockFetch,
      });

      const userId = space.getUserId();
      let putUrl: string | undefined;
      let stored: Uint8Array | undefined;
      let storedEntry: unknown;

      mockFetch
        .mockResolvedValueOnce({ ok: true, json: async () => ({ challenge: encodeBase64(new Uint8Array(32).fill(1)) }) })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ token: 'mock-token', expires_at: Date.now() + 3600000 }) })
        // Verified state sync: empty chain
        .mockResolvedValueOnce({ ok: true, json: async () => ({ messages: [], has_more: false }) })
        .mockImplementationOnce(async (url: string, init: { body: string }) => {
          putUrl = url;
          storedEntry = JSON.parse(init.body);
          stored = decodeBase64((storedEntry as { data: string }).data);
          return { ok: true, json: async () => ({ path: `user/${userId}/notes`, signed_at: 123 }) };
        })
        .mockImplementationOnce(async () => ({ ok: true, json: async () => storedEntry }))
        // State sync after the read
        .mockResolvedValueOnce({ ok: true, json: async () => ({ messages: [], has_more: false }) });

      await space.setEncryptedUserData('notes', plaintext);
      expect(putUrl).toContain(`/data/user/${userId}/notes`);
      expect((storedEntry as { state_head: string | null }).state_head).toBeNull();
      // Stored ciphertext must decrypt with the user data key only
      expect(decryptAesGcm(stored!, space.userDataKey!, dataAad(spaceId, `user/${userId}/notes`, userId))).toEqual(plaintext);

      const result = await space.getEncryptedUserData('notes');
      expect(result).toEqual(plaintext);
    });

    it('user data methods throw when no user key was provided', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId, keyPair, symmetricRoot, baseUrl: 'https://api.example.com', fetch: mockFetch,
      });

      await expect(space.getEncryptedUserData('notes')).rejects.toThrow(/userSymmetricKey/);
      await expect(space.setEncryptedUserData('notes', new Uint8Array([1]))).rejects.toThrow(/userSymmetricKey/);
    });
  });

  describe('WebSocket URL', () => {
    it('should generate correct WebSocket URL', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      const wsUrl = space.getWebSocketUrl();

      expect(wsUrl).toBe(`wss://api.example.com/spaces/${spaceId}/stream`);
    });

    it('should convert http to ws protocol', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'http://localhost:8080',
        fetch: mockFetch,
      });

      const wsUrl = space.getWebSocketUrl();

      expect(wsUrl).toBe(`ws://localhost:8080/spaces/${spaceId}/stream`);
    });

    it('should generate connection URL with token', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const challengeBytes = new Uint8Array(32).fill(1);

      mockFetch
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encodeBase64(challengeBytes) }),
        })
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            token: 'mock-token',
            expires_at: Date.now() + 3600000,
          }),
        })
        // Connection creation re-baselines the default stream after this sync.
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ messages: [], has_more: false }),
        });

      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      const wsUrl = await space.getWebSocketConnectionUrl();

      expect(wsUrl).toContain('wss://api.example.com');
      expect(wsUrl).toContain('token=mock-token');
      expect(mockFetch.mock.calls[2][0]).toContain(`/spaces/${spaceId}/topics/state/messages`);
    });
  });

  describe('createTool limits', () => {
    it('writes useLimit and expiresAt into the tool definition', async () => {
      const keyPair = await generateKeyPair();
      const space = new Space({
        spaceId: toSpaceId(keyPair.publicKey),
        keyPair,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });
      const setStateSpy = vi.spyOn(space, 'setPlaintextState').mockResolvedValue({
        message_hash: 'hash',
        server_timestamp: 1,
      });

      const { tool } = await space.createTool('limited', { useLimit: 2, expiresAt: 1_800_000_000_000 });

      expect(tool).toMatchObject({ use_limit: 2, expires_at: 1_800_000_000_000 });
      expect(setStateSpy).toHaveBeenCalledTimes(1);
      expect(setStateSpy.mock.calls[0][0]).toBe(`auth/tools/${tool.tool_id}`);
      expect(JSON.parse(new TextDecoder().decode(setStateSpy.mock.calls[0][1]))).toEqual(tool);
    });

    it.each([
      ['negative useLimit', { useLimit: -1 }],
      ['fractional useLimit', { useLimit: 1.5 }],
      ['unsafe useLimit', { useLimit: 2 ** 53 }],
      ['NaN expiresAt', { expiresAt: Number.NaN }],
      ['positive-infinite expiresAt', { expiresAt: Number.POSITIVE_INFINITY }],
      ['negative-infinite expiresAt', { expiresAt: Number.NEGATIVE_INFINITY }],
      ['unsafe expiresAt', { expiresAt: 2 ** 53 }],
    ] as Array<[string, { useLimit?: number; expiresAt?: number }]>)(
      'rejects %s before writing',
      async (_label, options) => {
        const keyPair = await generateKeyPair();
        const space = new Space({
          spaceId: toSpaceId(keyPair.publicKey),
          keyPair,
          symmetricRoot: new Uint8Array(32).fill(42),
          baseUrl: 'https://api.example.com',
          fetch: mockFetch,
        });
        const setStateSpy = vi.spyOn(space, 'setPlaintextState').mockResolvedValue({
          message_hash: 'hash',
          server_timestamp: 1,
        });

        await expect(space.createTool('limited', options)).rejects.toThrow('must be');
        expect(setStateSpy).not.toHaveBeenCalled();
      }
    );
  });

  describe('createInvitation', () => {
    it('creates an invitation tool and grants the user capabilities', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId, keyPair, symmetricRoot, baseUrl: 'https://api.example.com', fetch: mockFetch,
      });

      const inviteKeyPair = await generateKeyPair();
      const toolId = toToolId(inviteKeyPair.publicKey);

      const createToolSpy = vi
        .spyOn(space, 'createTool')
        .mockResolvedValue({
          tool: { tool_id: toolId, description: 'Invite for Alice', enabled: true },
          keyPair: inviteKeyPair,
        });
      const grantSpy = vi
        .spyOn(space, 'grantCapabilityToTool')
        .mockResolvedValue({ message_hash: 'hash', server_timestamp: 1 } as never);

      const now = 1_700_000_000_000;
      const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(now);
      try {
        const result = await space.createInvitation('Invite for Alice');

        // Returns the keypair produced for the invitation tool
        expect(result).toBe(inviteKeyPair);

        // Creates a one-user invitation expiring exactly 24 hours later
        expect(createToolSpy).toHaveBeenCalledTimes(1);
        expect(createToolSpy).toHaveBeenCalledWith('Invite for Alice', {
          useLimit: 2,
          expiresAt: now + 24 * 60 * 60 * 1000,
        });
      } finally {
        nowSpy.mockRestore();
      }

      // Grants both capabilities with the exact ids and paths
      expect(grantSpy).toHaveBeenCalledTimes(2);
      expect(grantSpy).toHaveBeenNthCalledWith(1, toolId, 'can_create_user', {
        op: 'create',
        path: 'state/auth/users/{any}',
      });
      expect(grantSpy).toHaveBeenNthCalledWith(2, toolId, 'can_grant_user_role', {
        op: 'create',
        path: 'state/auth/users/{any}/roles/user',
      });
    });

    it('defaults the description to an empty string when omitted', async () => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const symmetricRoot = new Uint8Array(32).fill(42);

      const space = new Space({
        spaceId, keyPair, symmetricRoot, baseUrl: 'https://api.example.com', fetch: mockFetch,
      });

      const inviteKeyPair = await generateKeyPair();
      const toolId = toToolId(inviteKeyPair.publicKey);

      const createToolSpy = vi
        .spyOn(space, 'createTool')
        .mockResolvedValue({
          tool: { tool_id: toolId, description: '', enabled: true },
          keyPair: inviteKeyPair,
        });
      vi.spyOn(space, 'grantCapabilityToTool')
        .mockResolvedValue({ message_hash: 'hash', server_timestamp: 1 } as never);

      await space.createInvitation();

      expect(createToolSpy).toHaveBeenCalledWith('', {
        useLimit: 2,
        expiresAt: expect.any(Number),
      });
    });

    it('uses the requested user budget and absolute expiry', async () => {
      const keyPair = await generateKeyPair();
      const space = new Space({
        spaceId: toSpaceId(keyPair.publicKey),
        keyPair,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });
      const inviteKeyPair = await generateKeyPair();
      const createToolSpy = vi.spyOn(space, 'createTool').mockResolvedValue({
        tool: { tool_id: toToolId(inviteKeyPair.publicKey), description: '', enabled: true },
        keyPair: inviteKeyPair,
      });
      vi.spyOn(space, 'grantCapabilityToTool').mockResolvedValue({ message_hash: 'hash', server_timestamp: 1 } as never);

      await space.createInvitation('', { maxUsers: 3, expiresAt: 1_800_000_000_000 });

      expect(createToolSpy).toHaveBeenCalledWith('', { useLimit: 6, expiresAt: 1_800_000_000_000 });
    });

    it.each([
      ['negative maxUsers', { maxUsers: -1 }],
      ['fractional maxUsers', { maxUsers: 1.5 }],
      ['maxUsers whose doubled budget is unsafe', { maxUsers: Number.MAX_SAFE_INTEGER }],
      ['NaN expiresAt', { expiresAt: Number.NaN }],
      ['positive-infinite expiresAt', { expiresAt: Number.POSITIVE_INFINITY }],
      ['negative-infinite expiresAt', { expiresAt: Number.NEGATIVE_INFINITY }],
      ['unsafe expiresAt', { expiresAt: 2 ** 53 }],
    ] as Array<[string, InvitationOptions]>)('rejects %s before creating a tool', async (_label, options) => {
      const keyPair = await generateKeyPair();
      const space = new Space({
        spaceId: toSpaceId(keyPair.publicKey),
        keyPair,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });
      const createToolSpy = vi.spyOn(space, 'createTool');

      await expect(space.createInvitation('', options)).rejects.toThrow('must be');
      expect(createToolSpy).not.toHaveBeenCalled();
    });
  });

  describe('chain head lookup', () => {
    // The server's head message was written "now" by the server's clock, but
    // the client's clock is 5 seconds behind. The head lookup must still find it.
    const SERVER_NOW = 1_700_000_000_000;
    const CLIENT_NOW = SERVER_NOW - 5000;

    async function makeSpace() {
      const owner = await generateKeyPair();
      const writer = await generateKeyPair();
      const spaceId = toSpaceId(owner.publicKey);
      const space = new Space({
        spaceId,
        keyPair: writer,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });
      vi.spyOn(space.auth, 'getToken').mockResolvedValue('mock-token');

      // Every write first synchronizes and authorizes against this real signed
      // state chain. The writer's direct capabilities do not expire.
      const state = new StateChain(spaceId);
      await state.register(owner, writer, {
        topics: { op: 'write', path: 'topics/{...}', expires_at: null },
        state: { op: 'write', path: 'state/{...}', expires_at: null },
      });
      const previousStateHead = state.messages[state.messages.length - 1].message_hash;
      const stateHead = await makeSignedMessage(
        spaceId, 'state', 'profiles/server', previousStateHead, 'server', writer,
        { serverTimestamp: SERVER_NOW, stateHead: previousStateHead }
      );
      state.messages.push(stateHead);
      const topicHead = await makeSignedMessage(
        spaceId, 'chat', 'text', null, 'head', writer,
        { serverTimestamp: SERVER_NOW, stateHead: stateHead.message_hash }
      );

      const getMessagesSpy = vi
        .spyOn(space as unknown as { _fetchMessagesFromServer: Space['getMessages'] }, '_fetchMessagesFromServer')
        .mockImplementation(async (topicId, query) => {
          if (topicId === 'state' && query?.limit !== 1) {
            const from = query?.from ?? 0;
            const messages = state.messages.filter((msg) => msg.server_timestamp >= from);
            return { messages, has_more: false } as never;
          }
          // Emulate the server's reverse head query: only messages with
          // server_timestamp <= from are returned.
          const head = topicId === 'state' ? stateHead : topicHead;
          const from = query?.from ?? Infinity;
          const messages = head.server_timestamp <= from ? [head] : [];
          return { messages, has_more: false } as never;
        });

      const sentBodies: Array<Record<string, unknown>> = [];
      mockFetch.mockImplementation(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(init?.body as string) as Record<string, unknown>;
        sentBodies.push(body);
        return {
          ok: true,
          status: 201,
          json: async () => ({ message_hash: body.message_hash, server_timestamp: SERVER_NOW + 1 }),
        };
      });

      return { space, getMessagesSpy, sentBodies, stateHead, topicHead };
    }

    beforeEach(() => {
      vi.spyOn(Date, 'now').mockReturnValue(CLIENT_NOW);
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('postMessage finds the head even when the client clock is behind', async () => {
      const { space, getMessagesSpy, sentBodies, stateHead, topicHead } = await makeSpace();

      await space.postMessage('chat', 'text', new Uint8Array([1, 2, 3]));

      const query = getMessagesSpy.mock.calls.find(([topic, q]) => topic === 'chat' && q?.limit === 1)?.[1];
      expect(query).toEqual({ from: Number.MAX_SAFE_INTEGER, to: 0, limit: 1 });
      expect(query?.from).not.toBe(CLIENT_NOW);
      expect(sentBodies).toHaveLength(1);
      expect(sentBodies[0].prev_hash).toBe(topicHead.message_hash);
      expect(sentBodies[0].state_head).toBe(stateHead.message_hash);
    });

    it('setPlaintextState finds the head even when the client clock is behind', async () => {
      const { space, getMessagesSpy, sentBodies, stateHead } = await makeSpace();

      await space.setPlaintextState('profiles/alice', new Uint8Array([1, 2, 3]));

      const query = getMessagesSpy.mock.calls.find(([topic, q]) => topic === 'state' && q?.limit === 1)?.[1];
      expect(query).toEqual({ from: Number.MAX_SAFE_INTEGER, to: 0, limit: 1 });
      expect(query?.from).not.toBe(CLIENT_NOW);
      expect(sentBodies).toHaveLength(1);
      expect(sentBodies[0].prev_hash).toBe(stateHead.message_hash);
      expect(sentBodies[0].state_head).toBe(stateHead.message_hash);
    });
  });

  describe('append vs compare-and-swap', () => {
    type SentBody = {
      type: string;
      prev_hash: string | null;
      state_head: string | null;
      data: string;
      message_hash: string;
      signature: string;
    };

    // A fake server with real signed v2 messages and a verified state chain.
    // Before each of the next N writes, a racer advances both the destination
    // topic and state, so every retry must refresh both anchors and re-sign.
    async function makeServer(racers: number) {
      const owner = await generateKeyPair();
      const writer = await generateKeyPair();
      const spaceId = toSpaceId(owner.publicKey);
      const space = new Space({
        spaceId,
        keyPair: writer,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });
      vi.spyOn(space.auth, 'getToken').mockResolvedValue('mock-token');

      const state = new StateChain(spaceId);
      await state.register(owner, writer, {
        topics: { op: 'write', path: 'topics/{...}', expires_at: null },
        state: { op: 'write', path: 'state/{...}', expires_at: null },
      });
      const topics = new Map<string, Message[]>();
      let clock = 2000;
      const initialStateHead = state.messages[state.messages.length - 1].message_hash;
      for (const topicId of ['chat', 'ledger']) {
        const message = await makeSignedMessage(
          spaceId, topicId, 'text', null, `initial-${topicId}`, writer,
          { serverTimestamp: ++clock, stateHead: initialStateHead }
        );
        topics.set(topicId, [message]);
      }

      const server = {
        state,
        topics,
        n: 0,
        racersLeft: racers,
        head(topicId: string): Message | null {
          const messages = topicId === 'state' ? state.messages : (topics.get(topicId) ?? []);
          return messages[messages.length - 1] ?? null;
        },
      };
      const racingStateHeads: string[] = [];

      async function race(topicId: string) {
        server.n++;
        const previousState = server.head('state');
        const previousStateHash = previousState?.message_hash ?? null;
        const stateMessage = await makeSignedMessage(
          spaceId, 'state', `profiles/racer-${server.n}`, previousStateHash, `racer-${server.n}`, writer,
          { serverTimestamp: ++clock, stateHead: previousStateHash }
        );
        state.messages.push(stateMessage);
        racingStateHeads.push(stateMessage.message_hash);
        if (topicId === 'state') return;

        const previousTopicHash = server.head(topicId)?.message_hash ?? null;
        const topicMessage = await makeSignedMessage(
          spaceId, topicId, 'racer', previousTopicHash, `racer-${server.n}`, writer,
          { serverTimestamp: ++clock, stateHead: stateMessage.message_hash }
        );
        const messages = topics.get(topicId) ?? [];
        messages.push(topicMessage);
        topics.set(topicId, messages);
      }

      const getMessagesSpy = vi
        .spyOn(space as unknown as { _fetchMessagesFromServer: Space['getMessages'] }, '_fetchMessagesFromServer')
        .mockImplementation(async (topicId, query) => {
          const messages = topicId === 'state' ? state.messages : (topics.get(topicId) ?? []);
          const from = query?.from;
          const to = query?.to;
          let selected: Message[];
          if (from !== undefined && to !== undefined && from > to) {
            selected = messages
              .filter((msg) => msg.server_timestamp >= to && msg.server_timestamp <= from)
              .sort((a, b) => b.server_timestamp - a.server_timestamp);
          } else {
            selected = messages
              .filter((msg) => (from === undefined || msg.server_timestamp >= from) &&
                (to === undefined || msg.server_timestamp <= to))
              .sort((a, b) => a.server_timestamp - b.server_timestamp);
          }
          const limit = query?.limit ?? 100;
          return { messages: selected.slice(0, limit), has_more: selected.length > limit } as never;
        });

      const sentBodies: SentBody[] = [];
      const sentPrevHashes: Array<string | null> = [];
      mockFetch.mockImplementation(async (url: string, init?: RequestInit) => {
        const body = JSON.parse(init?.body as string) as SentBody;
        sentBodies.push(body);
        sentPrevHashes.push(body.prev_hash);
        const parts = new URL(url).pathname.split('/');
        const topicId = parts[parts.length - 2];
        if (server.racersLeft > 0) {
          server.racersLeft--;
          await race(topicId);
        }
        if (body.prev_hash !== (server.head(topicId)?.message_hash ?? null)) {
          return { ok: false, status: 409, json: async () => ({ error: 'Chain conflict' }) };
        }

        const accepted: Message = {
          message_hash: body.message_hash,
          topic_id: topicId,
          type: body.type,
          prev_hash: body.prev_hash,
          state_head: body.state_head,
          data: body.data,
          sender: space.getUserId(),
          signature: body.signature,
          server_timestamp: ++clock,
        };
        if (topicId === 'state') {
          state.messages.push(accepted);
        } else {
          const messages = topics.get(topicId) ?? [];
          messages.push(accepted);
          topics.set(topicId, messages);
        }
        return {
          ok: true,
          status: 201,
          json: async () => ({ message_hash: accepted.message_hash, server_timestamp: accepted.server_timestamp }),
        };
      });

      return { space, server, getMessagesSpy, sentBodies, sentPrevHashes, racingStateHeads };
    }

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('append (no prevHash) retries with fresh topic and state heads and re-signs', async () => {
      const {
        space, server, getMessagesSpy, sentBodies, sentPrevHashes, racingStateHeads,
      } = await makeServer(2);
      const initialTopicHead = server.head('chat')!.message_hash;
      const initialStateHead = server.head('state')!.message_hash;

      const result = await space.postMessage('chat', 'text', new Uint8Array([1]));

      // The accepted message is last; every earlier topic head was tried once.
      expect(sentPrevHashes).toEqual([
        initialTopicHead,
        ...server.topics.get('chat')!.slice(1, -1).map((msg) => msg.message_hash),
      ]);
      expect(sentBodies.map((body) => body.state_head)).toEqual([initialStateHead, ...racingStateHeads]);
      expect(new Set(sentBodies.map((body) => body.message_hash)).size).toBe(3);
      expect(new Set(sentBodies.map((body) => body.signature)).size).toBe(3);
      // Each attempt synchronizes state and makes a fresh destination head lookup.
      expect(getMessagesSpy.mock.calls.filter(([topic, query]) => topic === 'chat' && query?.limit === 1))
        .toHaveLength(3);
      expect(getMessagesSpy.mock.calls.filter(([topic, query]) => topic === 'state' && query?.limit === 1000))
        .toHaveLength(3);
      expect(server.head('chat')?.message_hash).toBe(result.message_hash);
    });

    it('state setters append with retry too', async () => {
      const {
        space, server, getMessagesSpy, sentBodies, sentPrevHashes, racingStateHeads,
      } = await makeServer(1);
      const initialStateHead = server.head('state')!.message_hash;

      const result = await space.setPlaintextState('profiles/alice', new Uint8Array([1]));

      expect(sentPrevHashes).toEqual([initialStateHead, racingStateHeads[0]]);
      expect(sentBodies.map((body) => body.state_head)).toEqual(sentPrevHashes);
      expect(new Set(sentBodies.map((body) => body.message_hash)).size).toBe(2);
      expect(new Set(sentBodies.map((body) => body.signature)).size).toBe(2);
      expect(getMessagesSpy.mock.calls.filter(([topic, query]) => topic === 'state' && query?.limit === 1))
        .toHaveLength(2);
      expect(server.head('state')?.message_hash).toBe(result.message_hash);
    });

    for (const offeredKind of ['unknown', 'forked', 'historical'] as const) {
      it(`ignores a validly signed ${offeredKind} server-selected state head during a message append`, async () => {
        const { space, server, getMessagesSpy, sentBodies } = await makeServer(0);
        const honestHead = server.head('state')!;
        let offered: Message;
        if (offeredKind === 'historical') {
          offered = server.state.messages[0];
        } else {
          const previous = offeredKind === 'unknown' ? honestHead : server.state.messages[0];
          offered = await makeSignedMessage(
            space.spaceId,
            'state',
            `profiles/${offeredKind}`,
            previous.message_hash,
            offeredKind,
            space.keyPair,
            { serverTimestamp: previous.server_timestamp + (offeredKind === 'unknown' ? 1000 : 1) }
          );
        }
        await expect(verifyMessage(space.spaceId, offered, { topicId: 'state' })).resolves.toBeUndefined();
        const original = getMessagesSpy.getMockImplementation()!;
        getMessagesSpy.mockImplementation(async (topicId, query) => {
          if (topicId === 'state' && query?.limit === 1) {
            return { messages: [offered], has_more: false } as never;
          }
          return original(topicId, query);
        });

        await space.postMessage('chat', 'text', new Uint8Array([1]));

        expect(sentBodies).toHaveLength(1);
        expect(sentBodies[0].state_head).toBe(honestHead.message_hash);
        expect(sentBodies[0].state_head).not.toBe(offered.message_hash);
        expect(getMessagesSpy.mock.calls.filter(([topic, query]) => topic === 'state' && query?.limit === 1))
          .toHaveLength(0);
      });
    }

    it('classifies an internal state-head append conflict and preserves retries', async () => {
      const { space, server, getMessagesSpy, sentBodies } = await makeServer(0);
      const honestHead = server.head('state')!;
      const offered = await makeSignedMessage(
        space.spaceId,
        'state',
        'profiles/offered',
        honestHead.message_hash,
        'offered',
        space.keyPair,
        { serverTimestamp: honestHead.server_timestamp + 1000 }
      );
      const original = getMessagesSpy.getMockImplementation()!;
      getMessagesSpy.mockImplementation(async (topicId, query) => {
        if (topicId === 'state' && query?.limit === 1) {
          return { messages: [offered], has_more: false } as never;
        }
        return original(topicId, query);
      });

      const error = await space.setPlaintextState('profiles/alice', new Uint8Array([1])).catch((e) => e);

      expect(error).toBeInstanceOf(StateHeadConflictError);
      expect(error).toBeInstanceOf(ChainConflictError);
      expect(sentBodies).toHaveLength(0);
      expect(getMessagesSpy.mock.calls.filter(([topic, query]) => topic === 'state' && query?.limit === 1))
        .toHaveLength(4);
    });

    it('keeps generic state-topic HTTP 409 conflicts distinguishable after retries', async () => {
      const { space, sentBodies } = await makeServer(100);

      const error = await space.setPlaintextState('profiles/alice', new Uint8Array([1])).catch((e) => e);

      expect(error).toBeInstanceOf(StateHeadConflictError);
      expect(error).toBeInstanceOf(ChainConflictError);
      expect(sentBodies).toHaveLength(4);
    });

    it('append gives up with ChainConflictError after the retry limit', async () => {
      const { space, getMessagesSpy, sentBodies, sentPrevHashes } = await makeServer(100);

      const err = await space.postMessage('chat', 'text', new Uint8Array([1])).catch((e) => e);

      expect(err).toBeInstanceOf(ChainConflictError);
      expect(err).toBeInstanceOf(ChainError);
      expect(err).not.toBeInstanceOf(StateHeadConflictError);
      expect(sentBodies).toHaveLength(4);
      expect(sentPrevHashes).toHaveLength(4);
      expect(getMessagesSpy.mock.calls.filter(([topic, query]) => topic === 'chat' && query?.limit === 1))
        .toHaveLength(4);
    });

    it('compare-and-swap (explicit prevHash) is tried once and not retried', async () => {
      const { space, server, getMessagesSpy, sentBodies, sentPrevHashes } = await makeServer(1);
      const initialTopicHead = server.head('ledger')!.message_hash;
      const initialStateHead = server.head('state')!.message_hash;

      const err = await space
        .postMessage('ledger', 'entry', new Uint8Array([1]), initialTopicHead)
        .catch((e) => e);

      expect(err).toBeInstanceOf(ChainConflictError);
      expect(sentBodies).toHaveLength(1);
      expect(sentPrevHashes).toEqual([initialTopicHead]);
      expect(sentBodies[0].state_head).toBe(initialStateHead);
      // Verified state synchronization is allowed, but no destination head lookup.
      expect(getMessagesSpy.mock.calls.filter(([topic]) => topic === 'state')).toHaveLength(1);
      expect(getMessagesSpy.mock.calls.some(([topic, query]) => topic === 'ledger' && query?.limit === 1)).toBe(false);
    });

    it('compare-and-swap succeeds when the topic has not moved', async () => {
      const { space, server, getMessagesSpy, sentBodies, sentPrevHashes } = await makeServer(0);
      const initialStateHead = server.head('state')!.message_hash;

      const result = await space.setPlaintextState('ledger/x', new Uint8Array([1]), initialStateHead);

      expect(sentBodies).toHaveLength(1);
      expect(sentPrevHashes).toEqual([initialStateHead]);
      expect(sentBodies[0].state_head).toBe(initialStateHead);
      expect(getMessagesSpy.mock.calls.filter(([topic]) => topic === 'state')).toHaveLength(1);
      expect(getMessagesSpy.mock.calls.some(([topic, query]) => topic === 'state' && query?.limit === 1)).toBe(false);
      expect(server.head('state')?.message_hash).toBe(result.message_hash);
    });

    it('compare-and-swap with null requires an empty topic', async () => {
      const { space, server, getMessagesSpy, sentBodies, sentPrevHashes } = await makeServer(0);
      expect(server.head('ledger')).not.toBeNull();

      const err = await space.postMessage('ledger', 'entry', new Uint8Array([1]), null).catch((e) => e);

      expect(err).toBeInstanceOf(ChainConflictError);
      expect(sentBodies).toHaveLength(1);
      expect(sentPrevHashes).toEqual([null]);
      expect(getMessagesSpy.mock.calls.some(([topic, query]) => topic === 'ledger' && query?.limit === 1)).toBe(false);
    });

    it('does not retry errors other than chain conflicts', async () => {
      const { space, getMessagesSpy, sentBodies, sentPrevHashes } = await makeServer(0);
      mockFetch.mockImplementation(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(init?.body as string) as SentBody;
        sentBodies.push(body);
        sentPrevHashes.push(body.prev_hash);
        return { ok: false, status: 403, json: async () => ({ error: 'No permission' }) };
      });

      await expect(space.postMessage('chat', 'text', new Uint8Array([1]))).rejects.toThrow('No permission');
      expect(sentBodies).toHaveLength(1);
      expect(sentPrevHashes).toHaveLength(1);
      expect(getMessagesSpy.mock.calls.filter(([topic, query]) => topic === 'chat' && query?.limit === 1))
        .toHaveLength(1);
    });
  });

  describe('M2 Space-lifetime heads and connection-local live streams', () => {
    type StreamRequest = { topicId: string; messageHash: string | null; search: string };

    function deferred() {
      let resolve!: () => void;
      const promise = new Promise<void>((r) => { resolve = r; });
      return { promise, resolve };
    }

    async function flushAsync(): Promise<void> {
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
    }

    async function caught(promise: Promise<unknown>): Promise<unknown> {
      try {
        await promise;
        return null;
      } catch (error) {
        return error;
      }
    }

    /** A real signed state chain and topic store behind the public fetch API. */
    async function makeHarness(options: { useStore?: boolean } = {}) {
      const owner = await generateKeyPair();
      const writer = await generateKeyPair();
      const spaceId = toSpaceId(owner.publicKey);
      const state = new StateChain(spaceId);
      await state.register(owner, writer, {
        topics: { op: 'write', path: 'topics/{...}', expires_at: null },
        state: { op: 'write', path: 'state/{...}', expires_at: null },
      });

      const topics = new Map<string, Message[]>();
      const store = new InMemoryMessageStore();
      const requests: StreamRequest[] = [];
      const hooks: {
        request?: (request: StreamRequest) => void | Promise<void>;
        put?: (messages: Message[]) => void | Promise<void>;
      } = {};
      const space = new Space({
        spaceId,
        keyPair: writer,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
        localStore: options.useStore === false ? undefined : store,
      });
      const spaceHeads = (space as unknown as { streamState: { heads: Map<string, ChainHead> } }).streamState.heads;
      vi.spyOn(space.auth, 'getToken').mockResolvedValue('mock-token');

      mockFetch.mockImplementation(async (urlString: string) => {
        const url = new URL(urlString);
        const parts = url.pathname.split('/');
        const topicIndex = parts.indexOf('topics');
        if (topicIndex < 0 || parts[topicIndex + 2] !== 'messages') {
          throw new Error(`Unexpected fake-server URL: ${urlString}`);
        }
        const topicId = decodeURIComponent(parts[topicIndex + 1]);
        const messageHash = parts[topicIndex + 3]
          ? decodeURIComponent(parts[topicIndex + 3])
          : null;
        const request = { topicId, messageHash, search: url.search };
        requests.push(request);
        await hooks.request?.(request);

        const messages = topicId === 'state' ? state.messages : (topics.get(topicId) ?? []);
        if (messageHash !== null) {
          const message = messages.find((msg) => msg.message_hash === messageHash);
          return message
            ? { ok: true, status: 200, json: async () => message }
            : { ok: false, status: 404, json: async () => ({ error: 'Not found' }) };
        }

        const params = url.searchParams;
        const from = params.has('from') ? Number(params.get('from')) : undefined;
        const to = params.has('to') ? Number(params.get('to')) : undefined;
        const limit = params.has('limit') ? Number(params.get('limit')) : 100;
        let selected: Message[];
        if (from !== undefined && to !== undefined && from > to) {
          selected = messages
            .filter((msg) => msg.server_timestamp >= to && msg.server_timestamp <= from)
            .sort((a, b) => b.server_timestamp - a.server_timestamp);
        } else {
          selected = messages
            .filter((msg) => (from === undefined || msg.server_timestamp >= from) &&
              (to === undefined || msg.server_timestamp <= to))
            .sort((a, b) => a.server_timestamp - b.server_timestamp);
        }
        const page = selected.slice(0, limit);
        return {
          ok: true,
          status: 200,
          json: async () => ({ messages: page, has_more: selected.length > limit }),
        };
      });

      // Observe the same transaction boundary as the real store, with an
      // optional deferred gate for the concurrency test.
      const putMessages = store.putMessages.bind(store);
      vi.spyOn(store, 'putMessages').mockImplementation(async (spaceIdArg, messages) => {
        await hooks.put?.(messages);
        return putMessages(spaceIdArg, messages);
      });

      function publish(...messages: Message[]): void {
        for (const message of messages) {
          if (message.topic_id === 'state') {
            if (!state.messages.some((msg) => msg.message_hash === message.message_hash)) {
              state.messages.push(message);
            }
          } else {
            const rows = topics.get(message.topic_id) ?? [];
            if (!rows.some((msg) => msg.message_hash === message.message_hash)) rows.push(message);
            topics.set(message.topic_id, rows);
          }
        }
      }

      function makeTopic(
        topicId: string,
        data: string,
        serverTimestamp: number,
        prevHash: string | null = null,
        stateHead: string | null = state.messages[state.messages.length - 1]?.message_hash ?? null
      ): Promise<Message> {
        return makeSignedMessage(spaceId, topicId, 'text', prevHash, data, writer, {
          serverTimestamp,
          stateHead,
        });
      }

      function makeState(path: string, data: string, serverTimestamp: number): Promise<Message> {
        const previous = state.messages[state.messages.length - 1];
        const previousHash = previous?.message_hash ?? null;
        return makeSignedMessage(spaceId, 'state', path, previousHash, data, writer, {
          serverTimestamp,
          stateHead: previousHash,
        });
      }

      return {
        space,
        spaceId,
        spaceHeads,
        state,
        store,
        requests,
        hooks,
        publish,
        makeTopic,
        makeState,
        stateHead: () => state.messages[state.messages.length - 1]?.message_hash ?? null,
      };
    }

    /** Build durable m1 and Space m2 anchors from an initially uncached m2. */
    async function makeDualAnchor() {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const m0 = await h.makeTopic('chat', 'm0', 1000);
      const m1 = await h.makeTopic('chat', 'm1', 2000, m0.message_hash);
      const m2 = await h.makeTopic('chat', 'm2', 3000, m1.message_hash);
      h.publish(m0, m1, m2);

      await stream.handleIncomingMessage(m2);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m2.message_hash });

      // Space-only historical reads are intentionally non-cacheable now.
      // Seed the older durable anchor directly to model a cache populated
      // before m2 was observed; the reconciliation assertions are unchanged.
      await h.store.putMessages(h.spaceId, [m0, m1]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: m1.message_hash });
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m2.message_hash });
      return { h, stream, m0, m1, m2 };
    }

    /** Build a verified Space head while leaving the durable topic head empty. */
    async function makeSpaceOnlyHead() {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const m0 = await h.makeTopic('chat', 'm0', 1000);
      const m1 = await h.makeTopic('chat', 'm1', 2000, m0.message_hash);
      const m2 = await h.makeTopic('chat', 'm2', 3000, m1.message_hash);
      h.publish(m0, m1, m2);
      await stream.handleIncomingMessage(m2);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m2.message_hash });
      return { h, stream, m0, m1, m2 };
    }

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('rejects an older fork on a Space-only read with no cache segment', async () => {
      const { h, m1, m2 } = await makeSpaceOnlyHead();
      const fork = await h.makeTopic('chat', 'fork', 2500, m1.message_hash);
      h.publish(fork);
      const spaceBefore = h.spaceHeads.get('chat');

      const result = await caught(h.space.getMessages('chat', { from: 2500, to: 2500 }, { useCache: false }));
      expect(result).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessage(h.spaceId, 'chat', fork.message_hash)).toBeNull();
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m2.message_hash });
    });

    it('rejects a Space-only fresh row when read.toCache is empty', async () => {
      const { h, m1 } = await makeSpaceOnlyHead();
      const fork = await h.makeTopic('chat', 'fork', 2500, m1.message_hash);
      h.publish(fork);
      const readSpy = vi.spyOn(topicCache, 'readCached').mockResolvedValue({
        messages: [fork],
        toCache: [],
        fresh: [fork],
      });
      const spaceBefore = h.spaceHeads.get('chat');

      const result = await caught(h.space.getMessages('chat'));
      expect(result).toBeInstanceOf(ChainError);
      expect(readSpy).toHaveBeenCalledOnce();
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessage(h.spaceId, 'chat', fork.message_hash)).toBeNull();
    });

    it('rejects a returned fresh row outside read.toCache with divergent heads', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const m0 = await h.makeTopic('chat', 'm0', 1000);
      const m1 = await h.makeTopic('chat', 'm1', 2000, m0.message_hash);
      const m2 = await h.makeTopic('chat', 'm2', 3000, m1.message_hash);
      const m3 = await h.makeTopic('chat', 'm3', 4000, m2.message_hash);
      h.publish(m0, m1, m2, m3);
      await stream.handleIncomingMessage(m3);
      // Seed only the older durable head, leaving Space at m3. The ranged read
      // below returns fork in read.messages but has an empty read.toCache.
      await h.store.putMessages(h.spaceId, [m2]);
      const fork = await h.makeTopic('chat', 'fork', 2500, m1.message_hash);
      h.publish(fork);
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');

      const result = await caught(h.space.getMessages('chat', { from: 2500, to: 2500 }));
      expect(result).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessage(h.spaceId, 'chat', fork.message_hash)).toBeNull();
    });

    it('returns valid older ancestors without caching under a Space-only head', async () => {
      const { h, m1, m2 } = await makeSpaceOnlyHead();
      const result = await h.space.getMessages('chat', { from: 2000, to: 2000 });
      expect(result.messages).toEqual([m1]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(await h.store.getMessage(h.spaceId, 'chat', m1.message_hash)).toBeNull();
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m2.message_hash });
    });

    it('accepts long valid pages and extensions with a Space-only head', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const messages: Message[] = [];
      let previous: string | null = null;
      for (let i = 0; i < 13; i++) {
        const msg = await h.makeTopic('chat', `m${i}`, 1000 + i, previous);
        messages.push(msg);
        previous = msg.message_hash;
      }
      h.publish(...messages);
      const head = messages[12];
      await stream.handleIncomingMessage(head);

      const page = await h.space.getMessages('chat', { from: 1000, to: 1012 });
      expect(page.messages).toEqual(messages);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: head.message_hash });

      const extension = await h.makeTopic('chat', 'extension', 2000, head.message_hash);
      h.publish(extension);
      const extended = await h.space.getMessages('chat', { from: 2000, to: 2000 });
      expect(extended.messages).toEqual([extension]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: extension.message_hash });
    });

    it('validates a getMessage fork even when extendsCache is false', async () => {
      const { h, m1, m2 } = await makeSpaceOnlyHead();
      const fork = await h.makeTopic('chat', 'fork', 2500, m1.message_hash);
      h.publish(fork);
      const spaceBefore = h.spaceHeads.get('chat');

      const result = await caught(h.space.getMessage('chat', fork.message_hash));
      expect(result).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m2.message_hash });
      expect(await h.store.getMessage(h.spaceId, 'chat', fork.message_hash)).toBeNull();
    });

    it('revalidates cached rows against honest heads for list and single reads', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const m0 = await h.makeTopic('chat', 'm0', 1000);
      const m1 = await h.makeTopic('chat', 'm1', 2000, m0.message_hash);
      const m2 = await h.makeTopic('chat', 'm2', 3000, m1.message_hash);
      const m3 = await h.makeTopic('chat', 'm3', 4000, m2.message_hash);
      h.publish(m0, m1, m2, m3);
      await stream.handleIncomingMessage(m3);
      const fork = await h.makeTopic('chat', 'fork', 2500, m1.message_hash);
      h.publish(fork);
      // Membership alone must not make this signed non-head fork valid. The
      // honest m3 remains both anchors because fork links to older m1.
      await h.store.putMessages(h.spaceId, [m0, m1, m2, m3, fork]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: m3.message_hash });
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m3.message_hash });
      expect(await h.store.getMessage(h.spaceId, 'chat', fork.message_hash)).not.toBeNull();

      const rows = () => h.store.getMessages(h.spaceId, 'chat', { limit: Number.MAX_SAFE_INTEGER });
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');
      const rowsBefore = await rows();
      const listResult = await caught(h.space.getMessages('chat', { from: 2500, to: 2500 }));
      const singleResult = await caught(h.space.getMessage('chat', fork.message_hash));
      expect(listResult).toBeInstanceOf(ChainError);
      expect(singleResult).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await rows()).toEqual(rowsBefore);

      // Honest cached ancestors remain readable through both APIs, without
      // changing either anchor or the already-seeded topic rows.
      expect((await h.space.getMessages('chat', { from: 2000, to: 2000 })).messages).toEqual([m1]);
      expect(await h.space.getMessage('chat', m1.message_hash)).toEqual(m1);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await rows()).toEqual(rowsBefore);
    });

    it('advances indirect getMessage descendants before rejecting a conflicting fork', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const head = await h.makeTopic('chat', 'head', 1000);
      const gap = await h.makeTopic('chat', 'gap', 2000, head.message_hash);
      const descendant = await h.makeTopic('chat', 'descendant', 3000, gap.message_hash);
      const conflict = await h.makeTopic('chat', 'conflict', 4000, head.message_hash);
      h.publish(head, gap, descendant, conflict);
      await stream.handleIncomingMessage(head);

      await h.space.getMessage('chat', descendant.message_hash);
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: descendant.message_hash });
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: head.message_hash });
      expect(await h.store.getMessage(h.spaceId, 'chat', descendant.message_hash)).toBeNull();

      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');
      const rowsBefore = await h.store.getMessages(h.spaceId, 'chat', { limit: Number.MAX_SAFE_INTEGER });
      const error = await caught(h.space.getMessage('chat', conflict.message_hash));
      expect(error).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessages(h.spaceId, 'chat', { limit: Number.MAX_SAFE_INTEGER })).toEqual(rowsBefore);
    });

    it.each([false, true])('advances Space-only list extensions (useCache: %s)', async (useCache) => {
      const { h, m1, m2 } = await makeSpaceOnlyHead();
      const extension = await h.makeTopic('chat', 'extension', 4000, m2.message_hash);
      const conflict = await h.makeTopic('chat', 'conflict', 5000, m1.message_hash);
      h.publish(extension, conflict);

      const result = await h.space.getMessages('chat', { from: 4000, to: 4000 }, { useCache });
      expect(result.messages).toEqual([extension]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: extension.message_hash });

      const rowsBefore = await h.store.getMessages(h.spaceId, 'chat', { limit: Number.MAX_SAFE_INTEGER });
      const error = await caught(h.space.getMessages('chat', { from: 5000, to: 5000 }, { useCache }));
      expect(error).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: extension.message_hash });
      expect(await h.store.getMessages(h.spaceId, 'chat', { limit: Number.MAX_SAFE_INTEGER })).toEqual(rowsBefore);
    });

    it.each([false, true])('anchors initial continuous midchain list reads (useCache: %s)', async (useCache) => {
      const h = await makeHarness();
      const m0 = await h.makeTopic('chat', 'm0', 1000);
      const m1 = await h.makeTopic('chat', 'm1', 2000, m0.message_hash);
      const m2 = await h.makeTopic('chat', 'm2', 3000, m1.message_hash);
      h.publish(m0, m1, m2);

      const result = await h.space.getMessages('chat', { from: 2000, to: 3000 }, { useCache });
      expect(result.messages).toEqual([m1, m2]);
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m2.message_hash });
      if (useCache) {
        expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: m2.message_hash });
      } else {
        expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
      }
    });

    it('anchors an initial midchain getMessage without requiring genesis', async () => {
      const h = await makeHarness();
      const m0 = await h.makeTopic('chat', 'm0', 1000);
      const m1 = await h.makeTopic('chat', 'm1', 2000, m0.message_hash);
      h.publish(m0, m1);

      expect(await h.space.getMessage('chat', m1.message_hash, { useCache: false })).toEqual(m1);
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m1.message_hash });
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
    });

    it('rejects unrelated initial rows instead of returning them as one history', async () => {
      const h = await makeHarness();
      const first = await h.makeTopic('chat', 'first', 1000);
      const second = await h.makeTopic('chat', 'second', 2000);
      h.publish(first, second);

      const result = await caught(h.space.getMessages('chat', undefined, { useCache: false, validateChain: false }));
      expect(result).toBeInstanceOf(ChainError);
      expect(h.spaceHeads.get('chat')).toBeUndefined();
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
    });

    it('rejects conflicting descendants in one batch instead of choosing a newer fork', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const head = await h.makeTopic('chat', 'head', 1000);
      const gap = await h.makeTopic('chat', 'gap', 2000, head.message_hash);
      const descendant = await h.makeTopic('chat', 'descendant', 3000, gap.message_hash);
      const conflict = await h.makeTopic('chat', 'conflict', 4000, head.message_hash);
      h.publish(head, gap, descendant, conflict);
      await stream.handleIncomingMessage(head);
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');
      const rowsBefore = await h.store.getMessages(h.spaceId, 'chat', { limit: Number.MAX_SAFE_INTEGER });

      const result = await caught(h.space.getMessages('chat', undefined, { useCache: false, validateChain: false }));
      expect(result).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessages(h.spaceId, 'chat', { limit: Number.MAX_SAFE_INTEGER })).toEqual(rowsBefore);
    });

    it('revalidates live store-only rows and preserves honest cached ancestors', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const m0 = await h.makeTopic('chat', 'm0', 1000);
      const m1 = await h.makeTopic('chat', 'm1', 2000, m0.message_hash);
      const m2 = await h.makeTopic('chat', 'm2', 3000, m1.message_hash);
      const m3 = await h.makeTopic('chat', 'm3', 4000, m2.message_hash);
      h.publish(m0, m1, m2, m3);
      await stream.handleIncomingMessage(m3);
      const fork = await h.makeTopic('chat', 'fork', 5000, m1.message_hash);
      h.publish(fork);
      await h.store.putMessages(h.spaceId, [m0, m1, m2, m3, fork]);
      const rows = () => h.store.getMessages(h.spaceId, 'chat', { limit: Number.MAX_SAFE_INTEGER });
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');
      const rowsBefore = await rows();

      // The fork is newer than the live mark, so rejection must come from
      // ancestry rather than the connection watermark.
      expect(await caught(stream.handleIncomingMessage(fork))).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await rows()).toEqual(rowsBefore);

      await stream.reset();
      await stream.handleIncomingMessage(m1);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await rows()).toEqual(rowsBefore);
    });

    it('reconciles durable and Space heads before accepting a live extension', async () => {
      const { h, m1, m2 } = await makeDualAnchor();
      const other = await h.space.createMessageStream();
      const fork = await h.makeTopic('chat', 'fork', 4000, m1.message_hash);
      h.publish(fork);
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');

      const forkError = await caught(other.handleIncomingMessage(fork));
      expect(forkError).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessage(h.spaceId, 'chat', fork.message_hash)).toBeNull();

      const extension = await h.makeTopic('chat', 'extension', 5000, m2.message_hash);
      h.publish(extension);
      await other.handleIncomingMessage(extension);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({
        message_hash: extension.message_hash,
        server_timestamp: 5000,
      });
      expect(h.spaceHeads.get('chat')).toMatchObject({
        message_hash: extension.message_hash,
        server_timestamp: 5000,
      });
    });

    it('rejects a historical fork against the newer Space head without moving either anchor', async () => {
      const { h, m1, m2 } = await makeDualAnchor();
      const fork = await h.makeTopic('chat', 'fork', 4000, m1.message_hash);
      h.publish(fork);
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');

      // This range passes readCached's older-durable-head planning, so the
      // queued historical reconciliation guard must reject the fork itself.
      const error = await caught(h.space.getMessages('chat', { from: 4000, to: 4000 }));
      expect(error).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessage(h.spaceId, 'chat', fork.message_hash)).toBeNull();

      // The single-message cache path uses the same guard before putMessages.
      expect(await caught(h.space.getMessage('chat', fork.message_hash))).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessage(h.spaceId, 'chat', fork.message_hash)).toBeNull();

      const extension = await h.makeTopic('chat', 'extension', 5000, m2.message_hash);
      h.publish(extension);
      await h.space.getMessages('chat', { from: 5000, to: 5000 });
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: extension.message_hash });
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: extension.message_hash });
    });

    it('reconciles reverse ancestry when the durable head is newer than the Space head', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const m0 = await h.makeTopic('chat', 'm0', 1000);
      const m1 = await h.makeTopic('chat', 'm1', 2000, m0.message_hash);
      const m2 = await h.makeTopic('chat', 'm2', 3000, m1.message_hash);
      h.publish(m0, m1, m2);
      await stream.handleIncomingMessage(m1);
      // Simulate a durable cache advanced by an older client/version while the
      // Space-lifetime memory anchor remains at m1.
      await h.store.putMessages(h.spaceId, [m0, m1, m2]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: m2.message_hash });
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: m1.message_hash });

      const fork = await h.makeTopic('chat', 'fork', 4000, m1.message_hash);
      h.publish(fork);
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');
      expect(await caught(stream.handleIncomingMessage(fork))).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);

      const extension = await h.makeTopic('chat', 'extension', 5000, m2.message_hash);
      h.publish(extension);
      await stream.handleIncomingMessage(extension);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: extension.message_hash });
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: extension.message_hash });
    });

    it('serializes a deferred historical read with a live stream without deadlocking', async () => {
      const { h, m2 } = await makeDualAnchor();
      const other = await h.space.createMessageStream();
      const extension = await h.makeTopic('chat', 'extension', 5000, m2.message_hash);
      h.publish(extension);
      const historicalRequested = deferred();
      const releaseHistorical = deferred();
      h.hooks.request = async (request) => {
        if (request.topicId === 'chat' && request.messageHash === null && request.search.includes('from=5000')) {
          historicalRequested.resolve();
          await releaseHistorical.promise;
        }
      };
      h.requests.length = 0;

      const historicalResult = caught(h.space.getMessages('chat', { from: 5000, to: 5000 }));
      await historicalRequested.promise;
      let liveSettled = false;
      const liveResult = caught(other.handleIncomingMessage(extension)).then((error) => {
        liveSettled = true;
        return error;
      });
      await flushAsync();
      expect(liveSettled).toBe(false);
      expect(h.requests).toHaveLength(1);

      releaseHistorical.resolve();
      expect(await historicalResult).toBeNull();
      expect(await liveResult).toBeNull();
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: extension.message_hash });
      expect(h.spaceHeads.get('chat')).toMatchObject({ message_hash: extension.message_hash });
    });

    it('fails closed on contradictory anchors and missing reconciliation heads', async () => {
      const { h, m0, m1, m2 } = await makeDualAnchor();
      const stream = await h.space.createMessageStream();
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');

      const equal = await h.makeTopic('chat', 'equal', 2000, m0.message_hash);
      h.spaceHeads.set('chat', { message_hash: equal.message_hash, server_timestamp: 2000 });
      expect(await caught(stream.handleIncomingMessage(m2))).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual({ message_hash: equal.message_hash, server_timestamp: 2000 });

      h.spaceHeads.set('chat', { message_hash: m1.message_hash, server_timestamp: 9999 });
      expect(await caught(stream.handleIncomingMessage(m2))).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual({ message_hash: m1.message_hash, server_timestamp: 9999 });

      const missing = await h.makeTopic('chat', 'missing', 4000, m1.message_hash);
      // Deliberately do not publish missing: reconciliation must not treat its
      // metadata as proof or cache anything while fetching the full head fails.
      h.spaceHeads.set('chat', { message_hash: missing.message_hash, server_timestamp: 4000 });
      expect(await caught(stream.handleIncomingMessage(m2))).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual({ message_hash: missing.message_hash, server_timestamp: 4000 });
    });

    it('fails closed when anchor reconciliation exceeds MAX_GAP', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const messages: Message[] = [];
      let previous: string | null = null;
      for (let i = 0; i < 13; i++) {
        const msg = await h.makeTopic('chat', `m${i}`, 1000 + i, previous);
        messages.push(msg);
        previous = msg.message_hash;
      }
      h.publish(...messages);
      const older = messages[0];
      const newer = messages[12];
      await h.store.putMessages(h.spaceId, [older]);
      h.spaceHeads.set('chat', { message_hash: newer.message_hash, server_timestamp: newer.server_timestamp });
      const incoming = await h.makeTopic('chat', 'incoming', 2000, newer.message_hash);
      h.publish(incoming);
      const durableBefore = await h.store.getHead(h.spaceId, 'chat');
      const spaceBefore = h.spaceHeads.get('chat');

      expect(await caught(stream.handleIncomingMessage(incoming))).toBeInstanceOf(ChainError);
      expect(await h.store.getHead(h.spaceId, 'chat')).toEqual(durableBefore);
      expect(h.spaceHeads.get('chat')).toEqual(spaceBefore);
      expect(await h.store.getMessage(h.spaceId, 'chat', incoming.message_hash)).toBeNull();
    });

    it('serializes the entire operation on the Space queue, but keeps stream watermarks independent', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      h.publish(root);
      await stream.handleIncomingMessage(root);

      const gap = await h.makeTopic('chat', 'gap', 4000, root.message_hash);
      const live = await h.makeTopic('chat', 'live', 7000, gap.message_hash);
      // If this overtakes the first call it is accepted; in invocation order
      // the first call raises the mark to 7000 and this must be rejected.
      const second = await h.makeTopic('second', 'second', 6500);
      h.publish(gap, live, second);

      const gapRequested = deferred();
      const releaseGap = deferred();
      const stateRequested = deferred();
      const releaseState = deferred();
      const cacheRequested = deferred();
      const releaseCache = deferred();
      let gateState = true;
      h.hooks.request = async (request) => {
        if (request.topicId === 'chat' && request.messageHash === gap.message_hash) {
          gapRequested.resolve();
          await releaseGap.promise;
        }
        if (request.topicId === 'state' && gateState) {
          gateState = false;
          stateRequested.resolve();
          await releaseState.promise;
        }
      };
      h.hooks.put = async (messages) => {
        if (messages.some((msg) => msg.message_hash === live.message_hash)) {
          cacheRequested.resolve();
          await releaseCache.promise;
        }
      };
      const requestNames = () => h.requests.map((r) => `${r.topicId}:${r.messageHash ?? 'list'}`);
      h.requests.length = 0;

      const first = stream.handleIncomingMessage(live);
      await gapRequested.promise;
      const secondResult = caught(stream.handleIncomingMessage(second));
      await flushAsync();
      expect(requestNames()).toEqual([`chat:${gap.message_hash}`]);
      expect(await h.store.getHead(h.spaceId, 'second')).toBeNull();

      // Hold the first call in verified state synchronization as well. The
      // second call must not slip in between gap filling and authorization.
      releaseGap.resolve();
      await stateRequested.promise;
      await flushAsync();
      expect(requestNames()).toEqual([`chat:${gap.message_hash}`, 'state:list']);

      // Hold the actual cache transaction. No second head or cache row may
      // appear before the first call commits and advances its watermark.
      releaseState.resolve();
      await cacheRequested.promise;
      await flushAsync();
      expect(requestNames()).toEqual([`chat:${gap.message_hash}`, 'state:list']);
      expect(await h.store.getHead(h.spaceId, 'second')).toBeNull();
      expect(await h.store.getMessages(h.spaceId, 'second')).toEqual([]);

      releaseCache.resolve();
      await first;
      const secondError = await secondResult;
      expect(secondError).toBeInstanceOf(ChainError);
      expect((secondError as Error).message).toMatch(/older than this connection's high-water mark 7000/);
      expect(requestNames()).toEqual([`chat:${gap.message_hash}`, 'state:list', 'state:list']);
      expect(await h.store.getMessages(h.spaceId, 'second')).toEqual([]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({
        message_hash: live.message_hash,
        server_timestamp: 7000,
      });

      // The same otherwise-valid 6500 message is old only on the first
      // connection. A new connection has its own mark and accepts it.
      const independent = await h.space.createMessageStream();
      await independent.handleIncomingMessage(second);
      expect(await h.store.getHead(h.spaceId, 'second')).toMatchObject({
        message_hash: second.message_hash,
        server_timestamp: 6500,
      });
    });

    it('shares no-store fork anchors across streams but keeps watermarks connection-local', async () => {
      const h = await makeHarness({ useStore: false });
      const first = await h.space.createMessageStream();
      const second = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      h.publish(root);
      await first.handleIncomingMessage(root);

      // The second connection must inherit the first connection's no-store
      // head, rather than starting a fresh observation epoch.
      const fork = await h.makeTopic('chat', 'fork', 5000);
      h.publish(fork);
      const forkError = await caught(second.handleIncomingMessage(fork));
      expect(forkError).toBeInstanceOf(ChainError);
      expect((forkError as Error).message).toMatch(/new chain|isn't later|fork|rolled back/);

      // Rejection did not replace the shared anchor, so its valid extension
      // remains acceptable on the other connection.
      const extension = await h.makeTopic('chat', 'extension', 1001, root.message_hash);
      h.publish(extension);
      await second.handleIncomingMessage(extension);

      // The first connection alone advances to 5000. Its rejected 4000
      // arrival must not change the second connection's independent mark or
      // prevent that connection from accepting the same new topic.
      const high = await h.makeTopic('first-high', 'high', 5000);
      const older = await h.makeTopic('older', 'older', 4000);
      h.publish(high, older);
      await first.handleIncomingMessage(high);
      const olderError = await caught(first.handleIncomingMessage(older));
      expect(olderError).toBeInstanceOf(ChainError);
      expect((olderError as Error).message).toMatch(/high-water mark 5000/);
      await second.handleIncomingMessage(older);
    });

    it('excludes REST state synchronization between live gap planning and commit', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      h.publish(root);
      await stream.handleIncomingMessage(root);

      const gap = await h.makeTopic('chat', 'gap', 4000, root.message_hash);
      const live = await h.makeTopic('chat', 'live', 7000, gap.message_hash);
      h.publish(gap, live);
      const gapRequested = deferred();
      const releaseGap = deferred();
      const cacheRequested = deferred();
      const releaseCache = deferred();
      h.hooks.request = async (request) => {
        if (request.topicId === 'chat' && request.messageHash === gap.message_hash) {
          gapRequested.resolve();
          await releaseGap.promise;
        }
      };
      h.hooks.put = async (messages) => {
        if (messages.some((msg) => msg.message_hash === live.message_hash)) {
          cacheRequested.resolve();
          await releaseCache.promise;
        }
      };

      h.requests.length = 0;
      const liveResult = caught(stream.handleIncomingMessage(live));
      await gapRequested.promise;
      const requestCount = h.requests.length;
      let restSettled = false;
      const restResult = caught(h.space.syncState()).then((error) => {
        restSettled = true;
        return error;
      });

      // The live operation owns withStateSync while its gap fetch is pending.
      await flushAsync();
      expect(restSettled).toBe(false);
      expect(h.requests.length).toBe(requestCount);

      // It must retain that lock through state preparation, authorization,
      // and the cache transaction. The live operation's own state request is
      // included in this new baseline; the REST operation must add nothing.
      releaseGap.resolve();
      await cacheRequested.promise;
      const commitRequestCount = h.requests.length;
      await flushAsync();
      expect(restSettled).toBe(false);
      expect(h.requests.length).toBe(commitRequestCount);

      releaseCache.resolve();
      expect(await liveResult).toBeNull();
      expect(await restResult).toBeNull();
      expect(restSettled).toBe(true);
      expect(h.requests.length).toBeGreaterThan(commitRequestCount);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({
        message_hash: live.message_hash,
        server_timestamp: 7000,
      });
    });

    it('serializes overlapping streams across a deferred gap and shared-head commit', async () => {
      const h = await makeHarness({ useStore: false });
      const first = await h.space.createMessageStream();
      const second = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      const gap = await h.makeTopic('chat', 'gap', 2000, root.message_hash);
      const live = await h.makeTopic('chat', 'live', 3000, gap.message_hash);
      // This links to the old root. It would be accepted if the second stream
      // planned concurrently with the first, but must fail after live commits.
      const fork = await h.makeTopic('chat', 'fork', 4000, root.message_hash);
      h.publish(root, gap, live, fork);
      await first.handleIncomingMessage(root);

      const gapRequested = deferred();
      const releaseGap = deferred();
      h.hooks.request = async (request) => {
        if (request.topicId === 'chat' && request.messageHash === gap.message_hash) {
          gapRequested.resolve();
          await releaseGap.promise;
        }
      };
      h.requests.length = 0;

      const firstResult = caught(first.handleIncomingMessage(live));
      await gapRequested.promise;
      let secondSettled = false;
      const secondResult = caught(second.handleIncomingMessage(fork)).then((error) => {
        secondSettled = true;
        return error;
      });
      await flushAsync();

      // No second-stream planning, authorization, or commit may slip into the
      // deferred gap. In particular, both streams must not plan from root.
      expect(secondSettled).toBe(false);
      expect(h.requests.map((r) => `${r.topicId}:${r.messageHash ?? 'list'}`))
        .toEqual([`chat:${gap.message_hash}`]);

      releaseGap.resolve();
      expect(await firstResult).toBeNull();
      const secondError = await secondResult;
      expect(secondError).toBeInstanceOf(ChainError);

      // The shared queue remains usable after rejection and the committed
      // live head is the anchor for the next valid extension.
      const next = await h.makeTopic('chat', 'next', 5000, live.message_hash);
      h.publish(next);
      await second.handleIncomingMessage(next);
    });

    it('rejects a verified older-than-mark message without moving cache, heads, or the mark', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const high = await h.makeTopic('chat', 'high', 5000);
      h.publish(high);
      await stream.handleIncomingMessage(high);

      const older = await h.makeTopic('older', 'older', 4000);
      h.publish(older);
      const olderError = await caught(stream.handleIncomingMessage(older));
      expect(olderError).toBeInstanceOf(ChainError);
      expect((olderError as Error).message).toMatch(/older than this connection's high-water mark 5000/);
      expect(await h.store.getMessages(h.spaceId, 'older')).toEqual([]);
      expect(await h.store.getHead(h.spaceId, 'older')).toBeNull();
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: high.message_hash });

      // This would pass if the rejected 4000 message had lowered the mark.
      // Its rejection proves that the mark is still 5000.
      const probe = await h.makeTopic('probe', 'probe', 4500);
      const probeError = await caught(stream.handleIncomingMessage(probe));
      expect(probeError).toBeInstanceOf(ChainError);
      expect((probeError as Error).message).toMatch(/high-water mark 5000/);
      expect(await h.store.getHead(h.spaceId, 'probe')).toBeNull();

      const next = await h.makeTopic('chat', 'next', 6000, high.message_hash);
      h.publish(next);
      await stream.handleIncomingMessage(next);
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([high, next]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: next.message_hash });
    });

    it('rejects a tampered duplicate when the durable head row is missing', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      h.publish(root);
      await stream.handleIncomingMessage(root);

      // Keep the Space-lifetime head, but remove both the durable row and
      // store head so streamStep must compare against the shared heads map.
      await h.store.deleteMessages(h.spaceId, 'chat');
      const tampered = { ...root, server_timestamp: 999999 };
      const tamperedError = await caught(stream.handleIncomingMessage(tampered));
      expect(tamperedError).toBeInstanceOf(ChainError);
      expect((tamperedError as Error).message).toMatch(/changed the timestamp/);
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();

      // Acceptance proves the tampered arrival advanced neither the shared
      // head (which would reject this link) nor the mark (which would reject
      // this otherwise-valid timestamp).
      const next = await h.makeTopic('chat', 'next', 1001, root.message_hash);
      h.publish(next);
      await stream.handleIncomingMessage(next);
      // Planning from a Space head is not durable-cacheable, so the store
      // remains empty; resolution of this link is the shared-head/mark assertion.
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();
    });

    it('lets an otherwise-older valid message prove a far-future unknown anchor changed nothing', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const unknownAnchor = await makeSignedMessage(
        h.spaceId, 'state', 'profiles/unknown', null, 'unknown', h.space.keyPair,
        { serverTimestamp: 9000, stateHead: null }
      );
      const invalid = await h.makeTopic('chat', 'invalid', 100000, null, unknownAnchor.message_hash);

      const invalidError = await caught(stream.handleIncomingMessage(invalid));
      expect(invalidError).toBeInstanceOf(ChainError);
      expect((invalidError as Error).message).toMatch(/isn't in the verified state chain/);
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();

      // Acceptance simultaneously rules out a cached row, a shared Space topic
      // head, and a far-future watermark left behind by the rejected message.
      const validOlder = await h.makeTopic('chat', 'valid-older', 2000);
      h.publish(validOlder);
      await stream.handleIncomingMessage(validOlder);
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([validOlder]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({
        message_hash: validOlder.message_hash,
        server_timestamp: 2000,
      });
    });

    it('rejects a far-future bad signature without advancing cache, heads, or the mark', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      h.publish(root);
      await stream.handleIncomingMessage(root);

      const bad = await makeSignedMessage(
        h.spaceId, 'chat', 'text', root.message_hash, 'bad', h.space.keyPair,
        {
          serverTimestamp: 100000,
          stateHead: h.stateHead(),
          signer: await generateKeyPair(),
        }
      );
      const badError = await caught(stream.handleIncomingMessage(bad));
      expect(badError).toBeInstanceOf(SignatureError);
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([root]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: root.message_hash });

      // This is newer than the accepted root but older than the rejected write.
      const valid = await h.makeTopic('other', 'valid', 2000);
      h.publish(valid);
      await stream.handleIncomingMessage(valid);
      expect(await h.store.getHead(h.spaceId, 'other')).toMatchObject({ message_hash: valid.message_hash });
    });

    it('rejects an old live STATE message without advancing verified state, cache, or the mark', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const high = await h.makeTopic('chat', 'high', 5000);
      h.publish(high);
      await stream.handleIncomingMessage(high);
      const previousStateHead = h.stateHead()!;
      const verifiedHead = () => (h.space as unknown as {
        stateReplay: { head: string | null } | null;
      }).stateReplay?.head ?? null;
      const headBefore = verifiedHead();

      // This is a valid next state-chain entry, but its live timestamp is below
      // the connection's existing 5000 mark. It must not be committed merely
      // because verified state synchronization can replay it into a staging copy.
      const oldState = await h.makeState('profiles/old', 'old', 4000);
      h.publish(oldState);
      const oldError = await caught(stream.handleIncomingMessage(oldState));

      expect(oldError).toBeInstanceOf(ChainError);
      expect((oldError as Error).message).toMatch(/older than this connection's high-water mark 5000/);
      expect(verifiedHead()).toBe(headBefore);
      expect(await h.store.getHead(h.spaceId, 'state')).toMatchObject({ message_hash: previousStateHead });
      expect(await h.store.getMessage(h.spaceId, 'state', oldState.message_hash)).toBeNull();

      // Remove the server-side offer so the probe isolates the connection mark.
      // A rejected 4000 arrival must not lower or otherwise replace the 5000 mark.
      h.state.messages.pop();
      const probe = await h.makeTopic('probe', 'probe', 4500, null, previousStateHead);
      h.publish(probe);
      const probeError = await caught(stream.handleIncomingMessage(probe));
      expect(probeError).toBeInstanceOf(ChainError);
      expect((probeError as Error).message).toMatch(/high-water mark 5000/);
      expect(await h.store.getHead(h.spaceId, 'probe')).toBeNull();
    });

    it('rejects an unauthorized far-future state message without committing staged state or the mark', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      h.publish(root);
      await stream.handleIncomingMessage(root);

      const previousStateHead = h.stateHead()!;
      const rogue = await generateKeyPair();
      const badState = await makeSignedMessage(
        h.spaceId, 'state', 'profiles/bad', previousStateHead, 'bad', rogue,
        { serverTimestamp: 100000, stateHead: previousStateHead }
      );
      h.publish(badState);
      const badError = await caught(stream.handleIncomingMessage(badState));
      expect(badError).toBeInstanceOf(UnauthorizedWriteError);
      expect(await h.store.getHead(h.spaceId, 'state')).toMatchObject({ message_hash: previousStateHead });
      expect(await h.store.getMessage(h.spaceId, 'state', badState.message_hash)).toBeNull();
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: root.message_hash });

      h.state.messages.pop();
      const valid = await h.makeTopic('other', 'valid', 2000);
      h.publish(valid);
      await stream.handleIncomingMessage(valid);
      expect(await h.store.getHead(h.spaceId, 'other')).toMatchObject({ message_hash: valid.message_hash });
    });

    it('includes accepted state messages in the connection-local live mark', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const oldAnchor = h.stateHead();
      const stateMessage = await h.makeState('profiles/alice', 'alice', 6000);
      h.publish(stateMessage);
      await stream.handleIncomingMessage(stateMessage);
      expect(await h.store.getHead(h.spaceId, 'state')).toMatchObject({
        message_hash: stateMessage.message_hash,
      });

      const older = await h.makeTopic('chat', 'older', 5500, null, oldAnchor);
      const olderError = await caught(stream.handleIncomingMessage(older));
      expect(olderError).toBeInstanceOf(ChainError);
      expect((olderError as Error).message).toMatch(/high-water mark 6000/);
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toBeNull();

      const newer = await h.makeTopic('chat', 'newer', 6500, null, stateMessage.message_hash);
      await stream.handleIncomingMessage(newer);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: newer.message_hash });
    });

    it('exempts REST history both from the current mark and from advancing it', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const high = await h.makeTopic('live', 'high', 5000);
      const historyOld = await h.makeTopic('history', 'old', 2000);
      const historyFuture = await h.makeTopic('history', 'future', 9000, historyOld.message_hash);
      h.publish(high, historyOld, historyFuture);
      await stream.handleIncomingMessage(high);

      // The 2000 row is older than the live mark, while the 9000 row must not
      // raise it. Both are ordinary verified REST history, not live arrivals.
      const history = await h.space.getMessages('history');
      expect(history.messages).toEqual([historyOld, historyFuture]);

      const afterHistory = await h.makeTopic('after-history', 'after', 8000);
      await stream.handleIncomingMessage(afterHistory);
      expect(await h.store.getHead(h.spaceId, 'after-history')).toMatchObject({
        message_hash: afterHistory.message_hash,
      });
    });

    it('exempts gap fills below the mark and advances only for the live arrival', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      const otherHigh = await h.makeTopic('other', 'high', 5000);
      const gap = await h.makeTopic('chat', 'gap', 4000, root.message_hash);
      const live = await h.makeTopic('chat', 'live', 7000, gap.message_hash);
      h.publish(root, otherHigh, gap, live);
      await stream.handleIncomingMessage(root);
      await stream.handleIncomingMessage(otherHigh);

      // The missing 4000 row is older than this connection's 5000 mark, but it
      // correctly extends the chat head at 1000 and precedes the 7000 arrival.
      await stream.handleIncomingMessage(live);
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([root, gap, live]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: live.message_hash });

      const probe = await h.makeTopic('probe', 'probe', 6500);
      const probeError = await caught(stream.handleIncomingMessage(probe));
      expect(probeError).toBeInstanceOf(ChainError);
      expect((probeError as Error).message).toMatch(/high-water mark 7000/);
      expect(await h.store.getHead(h.spaceId, 'probe')).toBeNull();
    });

    it.each([true, false])('re-baselines only the default mark on a second connection URL (useStore: %s)', async (useStore) => {
      const h = await makeHarness({ useStore });
      const firstUrl = await h.space.getWebSocketConnectionUrl();
      const high = await h.makeTopic('chat', 'high', 5000);
      h.publish(high);
      await h.space.handleIncomingMessage(high);

      const requestCount = h.requests.length;
      const secondUrl = await h.space.getWebSocketConnectionUrl();
      expect(firstUrl).toBe(secondUrl);
      expect(secondUrl).toBe(`wss://api.example.com/spaces/${h.spaceId}/stream?token=mock-token`);
      expect(h.requests.slice(requestCount).some((r) => r.topicId === 'state' && r.messageHash === null)).toBe(true);

      // The second URL creation synced state and reset only the default mark.
      const older = await h.makeTopic('older', 'older', 4000);
      h.publish(older);
      await h.space.handleIncomingMessage(older);
      if (useStore) {
        expect(await h.store.getHead(h.spaceId, 'older')).toMatchObject({ message_hash: older.message_hash });
      }

      // The pre-reset topic head survives in either store mode: a fork is
      // rejected, while a valid extension of that head is accepted.
      const fork = await h.makeTopic('chat', 'fork', 7000);
      h.publish(fork);
      const forkError = await caught(h.space.handleIncomingMessage(fork));
      expect(forkError).toBeInstanceOf(ChainError);
      const next = await h.makeTopic('chat', 'next', 6000, high.message_hash);
      h.publish(next);
      await h.space.handleIncomingMessage(next);
      if (useStore) {
        expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: next.message_hash });
      }
    });

    it.each([true, false])('leaves the default mark and heads intact when URL reset sync fails (useStore: %s)', async (useStore) => {
      const h = await makeHarness({ useStore });
      const high = await h.makeTopic('chat', 'high', 5000);
      h.publish(high);
      await h.space.handleIncomingMessage(high);

      const validState = await h.makeState('profiles/reset', 'valid', 6000);
      const corrupted = { ...validState, data: encodeBase64(new Uint8Array([0])) };
      h.state.messages.push(corrupted);
      const resetError = await caught(h.space.getWebSocketConnectionUrl());
      expect(resetError).toBeInstanceOf(ChainError);
      h.state.messages.pop();

      const older = await h.makeTopic('older', 'older', 4000);
      h.publish(older);
      const olderError = await caught(h.space.handleIncomingMessage(older));
      expect(olderError).toBeInstanceOf(ChainError);
      expect((olderError as Error).message).toMatch(/high-water mark 5000/);
      if (useStore) expect(await h.store.getHead(h.spaceId, 'older')).toBeNull();

      // Failed sync leaves the old topic head intact as well as the old mark.
      const fork = await h.makeTopic('chat', 'fork', 7000);
      h.publish(fork);
      const forkError = await caught(h.space.handleIncomingMessage(fork));
      expect(forkError).toBeInstanceOf(ChainError);

      // A later successful connection creation resets only the mark. The old
      // head still rejects forks and accepts its valid extensions.
      await h.space.getWebSocketConnectionUrl();
      await h.space.handleIncomingMessage(older);
      const next = await h.makeTopic('chat', 'next', 6000, high.message_hash);
      h.publish(next);
      await h.space.handleIncomingMessage(next);
      if (useStore) {
        expect(await h.store.getHead(h.spaceId, 'older')).toMatchObject({ message_hash: older.message_hash });
        expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: next.message_hash });
      }
    });

    it('serializes reset with other streams and resets only the target mark', async () => {
      const h = await makeHarness({ useStore: false });
      const first = await h.space.createMessageStream();
      const second = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      const secondHigh = await h.makeTopic('second-high', 'high', 5000);
      h.publish(root, secondHigh);
      await first.handleIncomingMessage(root);
      await second.handleIncomingMessage(secondHigh);

      const gap = await h.makeTopic('chat', 'gap', 2000, root.message_hash);
      const live = await h.makeTopic('chat', 'live', 3000, gap.message_hash);
      h.publish(gap, live);
      const gapRequested = deferred();
      const releaseGap = deferred();
      h.hooks.request = async (request) => {
        if (request.topicId === 'chat' && request.messageHash === gap.message_hash) {
          gapRequested.resolve();
          await releaseGap.promise;
        }
      };
      h.requests.length = 0;

      const firstResult = caught(first.handleIncomingMessage(live));
      await gapRequested.promise;
      let resetSettled = false;
      const resetResult = caught(second.reset()).then((error) => {
        resetSettled = true;
        return error;
      });
      await flushAsync();
      expect(resetSettled).toBe(false);
      expect(h.requests.map((r) => `${r.topicId}:${r.messageHash ?? 'list'}`))
        .toEqual([`chat:${gap.message_hash}`]);

      releaseGap.resolve();
      expect(await firstResult).toBeNull();
      expect(await resetResult).toBeNull();

      // First retains its 3000 mark; second's successful reset clears its old
      // 5000 mark, so the same 2500 arrival is accepted only by second.
      const probe = await h.makeTopic('probe', 'probe', 2500);
      h.publish(probe);
      const firstError = await caught(first.handleIncomingMessage(probe));
      expect(firstError).toBeInstanceOf(ChainError);
      expect((firstError as Error).message).toMatch(/high-water mark 3000/);
      await second.handleIncomingMessage(probe);

      // Reset did not clear the shared chat head: a fork behind live fails,
      // while an extension of live still succeeds on the reset connection.
      const fork = await h.makeTopic('chat', 'fork', 4000, root.message_hash);
      h.publish(fork);
      expect(await caught(second.handleIncomingMessage(fork))).toBeInstanceOf(ChainError);
      const next = await h.makeTopic('chat', 'next', 3500, live.message_hash);
      h.publish(next);
      await second.handleIncomingMessage(next);
    });

    it('reset syncs verified state, permits replay, and preserves topic fork anchors', async () => {
      const h = await makeHarness();
      const stream = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      const head = await h.makeTopic('chat', 'head', 5000, root.message_hash);
      h.publish(root, head);
      await stream.handleIncomingMessage(root);
      await stream.handleIncomingMessage(head);

      const stateMessage = await h.makeState('profiles/reset', 'synced', 6000);
      h.publish(stateMessage);
      const requestCount = h.requests.length;
      await stream.reset();
      expect(h.requests.slice(requestCount).some((r) => r.topicId === 'state' && r.messageHash === null)).toBe(true);
      expect(await h.store.getHead(h.spaceId, 'state')).toMatchObject({
        message_hash: stateMessage.message_hash,
      });

      // Replaying the already-cached 1000 row is exempt from the old 5000 mark.
      await stream.handleIncomingMessage(root);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: head.message_hash });

      // Reset preserves both shared Space and durable fork anchors: this links
      // behind the preserved 5000 head.
      const fork = await h.makeTopic('chat', 'fork', 7000, root.message_hash, stateMessage.message_hash);
      h.publish(fork);
      const forkError = await caught(stream.handleIncomingMessage(fork));
      expect(forkError).toBeInstanceOf(ChainError);
      expect(await h.store.getMessages(h.spaceId, 'chat')).toEqual([root, head]);
      expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: head.message_hash });
    });

    it('preserves Space-lifetime topic anchors across reset when there is no store', async () => {
      const h = await makeHarness({ useStore: false });
      const stream = await h.space.createMessageStream();
      const root = await h.makeTopic('chat', 'root', 1000);
      const head = await h.makeTopic('chat', 'head', 5000, root.message_hash);
      h.publish(root, head);
      await stream.handleIncomingMessage(root);
      await stream.handleIncomingMessage(head);
      await stream.reset();

      // A different topic can replay below the old mark after re-baselining.
      const replay = await h.makeTopic('replay', 'replay', 4000);
      await stream.handleIncomingMessage(replay);

      // Reset preserves the Space's fork anchor even without a durable store.
      const fork = await h.makeTopic('chat', 'fork', 7000, root.message_hash);
      h.publish(fork);
      const forkError = await caught(stream.handleIncomingMessage(fork));
      expect(forkError).toBeInstanceOf(ChainError);
      expect((forkError as Error).message).toMatch(/new chain|isn't later|fork|rolled back/);

      // A valid extension of the preserved pre-reset head still succeeds.
      const next = await h.makeTopic('chat', 'next', 6000, head.message_hash);
      h.publish(next);
      await stream.handleIncomingMessage(next);
    });

    it.each([true, false])('does not re-baseline mark or heads when reset sync fails (useStore: %s)', async (useStore) => {
      const h = await makeHarness({ useStore });
      const stream = await h.space.createMessageStream();
      const high = await h.makeTopic('chat', 'high', 5000);
      h.publish(high);
      await stream.handleIncomingMessage(high);
      const other = await h.space.createMessageStream();

      const validState = await h.makeState('profiles/reset', 'valid', 6000);
      const corrupted = { ...validState, data: encodeBase64(new Uint8Array([0])) };
      h.state.messages.push(corrupted);
      const resetError = await caught(stream.reset());
      expect(resetError).toBeInstanceOf(ChainError);
      h.state.messages.pop();

      // A failed reset leaves both the old mark and topic heads intact.
      const older = await h.makeTopic('older', 'older', 4000);
      const olderError = await caught(stream.handleIncomingMessage(older));
      expect(olderError).toBeInstanceOf(ChainError);
      expect((olderError as Error).message).toMatch(/high-water mark 5000/);
      if (useStore) expect(await h.store.getHead(h.spaceId, 'older')).toBeNull();
      const fork = await h.makeTopic('chat', 'fork', 7000);
      h.publish(fork);
      // The other connection has no old mark, so this rejection specifically
      // proves that failed sync preserved the Space-shared topic head.
      const forkError = await caught(other.handleIncomingMessage(fork));
      expect(forkError).toBeInstanceOf(ChainError);

      // Successful reset clears only the mark; the preserved head still
      // accepts a valid extension, and replay below the old mark is exempt.
      await stream.reset();
      await stream.handleIncomingMessage(older);
      const next = await h.makeTopic('chat', 'next', 6000, high.message_hash);
      h.publish(next);
      await stream.handleIncomingMessage(next);
      if (useStore) {
        expect(await h.store.getHead(h.spaceId, 'older')).toMatchObject({ message_hash: older.message_hash });
        expect(await h.store.getHead(h.spaceId, 'chat')).toMatchObject({ message_hash: next.message_hash });
      }
    });
  });
});

describe('AdminClient', () => {
  let mockFetch = vi.fn();

  beforeEach(() => {
    mockFetch = vi.fn();
  });

  describe('constructor', () => {
    it('should create an AdminClient', async () => {
      const keyPair = await generateKeyPair();

      const client = new AdminClient({
        keyPair,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      expect(client.baseUrl).toBe('https://api.example.com');
      expect(client.getUserId()).toBe(toUserId(keyPair.publicKey));
    });
  });

  describe('authentication', () => {
    it('should authenticate as admin', async () => {
      const keyPair = await generateKeyPair();
      const challengeBytes = new Uint8Array(32).fill(1);

      mockFetch
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encodeBase64(challengeBytes), space_id: toSpaceId(keyPair.publicKey) }),
        })
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            token: 'admin-token',
            expires_at: Date.now() + 3600000,
          }),
        });

      const client = new AdminClient({
        keyPair,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      const token = await client.authenticate();

      expect(token).toBe('admin-token');
    });
  });

  describe('getSpaceId', () => {
    it('should fetch the admin space ID', async () => {
      const keyPair = await generateKeyPair();
      const challengeBytes = new Uint8Array(32).fill(1);
      const adminSpaceId = 'S' + 'a'.repeat(43);

      mockFetch
        // Auth challenge
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encodeBase64(challengeBytes), space_id: toSpaceId(keyPair.publicKey) }),
        })
        // Auth verify
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            token: 'admin-token',
            expires_at: Date.now() + 3600000,
          }),
        })
        // Get admin space
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ space_id: adminSpaceId }),
        });

      const client = new AdminClient({
        keyPair,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      const spaceId = await client.getSpaceId();

      expect(spaceId).toBe(adminSpaceId);
    });
  });

  describe('deleteBlob', () => {
    it('should delete a blob via admin API', async () => {
      const keyPair = await generateKeyPair();
      const challengeBytes = new Uint8Array(32).fill(1);
      const blobId = 'B' + 'a'.repeat(43);

      mockFetch
        // Auth challenge
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encodeBase64(challengeBytes), space_id: toSpaceId(keyPair.publicKey) }),
        })
        // Auth verify
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            token: 'admin-token',
            expires_at: Date.now() + 3600000,
          }),
        })
        // Delete blob
        .mockResolvedValueOnce({
          ok: true,
          status: 204,
        });

      const client = new AdminClient({
        keyPair,
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });

      await client.deleteBlob(blobId);

      // Verify the delete was called with correct URL
      const lastCall = mockFetch.mock.calls[mockFetch.mock.calls.length - 1];
      expect(lastCall[0]).toBe(`https://api.example.com/admin/blobs/${blobId}`);
      expect(lastCall[1].method).toBe('DELETE');
    });
  });
});
