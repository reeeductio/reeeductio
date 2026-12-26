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
import { ChainError, ChainConflictError } from '../exceptions.js';
import { computeDataSignature } from '../kvdata.js';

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
        // State head lookup: no state yet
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
        // State head lookup: no state yet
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
    });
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

      const result = await space.createInvitation('Invite for Alice');

      // Returns the keypair produced for the invitation tool
      expect(result).toBe(inviteKeyPair);

      // Creates the tool with the given description
      expect(createToolSpy).toHaveBeenCalledTimes(1);
      expect(createToolSpy).toHaveBeenCalledWith('Invite for Alice');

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

      expect(createToolSpy).toHaveBeenCalledWith('');
    });
  });

  describe('chain head lookup', () => {
    // The server's head message was written "now" by the server's clock, but
    // the client's clock is 5 seconds behind. The head lookup must still find it.
    const SERVER_NOW = 1_700_000_000_000;
    const CLIENT_NOW = SERVER_NOW - 5000;

    async function makeSpace() {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const space = new Space({
        spaceId,
        keyPair,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });
      vi.spyOn(space.auth, 'getToken').mockResolvedValue('mock-token');

      // Emulate the server's reverse query: only messages with
      // server_timestamp <= from are returned.
      const head = { message_hash: 'server-head-hash', server_timestamp: SERVER_NOW };
      const getMessagesSpy = vi
        .spyOn(space as unknown as { _fetchMessagesFromServer: Space['getMessages'] }, '_fetchMessagesFromServer')
        .mockImplementation(async (_topicId, query) => {
          const from = query?.from ?? Infinity;
          const messages = head.server_timestamp <= from ? [head] : [];
          return { messages, has_more: false } as never;
        });

      // Capture the prev_hash the client sends on write
      const sentBodies: Array<Record<string, unknown>> = [];
      mockFetch.mockImplementation(async (_url: string, init?: RequestInit) => {
        sentBodies.push(JSON.parse(init?.body as string));
        return {
          ok: true,
          status: 201,
          json: async () => ({ message_hash: 'new-hash', server_timestamp: SERVER_NOW + 1 }),
        };
      });

      return { space, getMessagesSpy, sentBodies };
    }

    beforeEach(() => {
      vi.spyOn(Date, 'now').mockReturnValue(CLIENT_NOW);
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('postMessage finds the head even when the client clock is behind', async () => {
      const { space, getMessagesSpy, sentBodies } = await makeSpace();

      await space.postMessage('chat', 'text', new Uint8Array([1, 2, 3]));

      const query = getMessagesSpy.mock.calls[0][1];
      expect(query?.from).toBeGreaterThan(SERVER_NOW);
      expect(query?.from).not.toBe(CLIENT_NOW);
      expect(query?.to).toBe(0);
      expect(query?.limit).toBe(1);
      expect(sentBodies).toHaveLength(1);
      expect(sentBodies[0].prev_hash).toBe('server-head-hash');
    });

    it('setPlaintextState finds the head even when the client clock is behind', async () => {
      const { space, getMessagesSpy, sentBodies } = await makeSpace();

      await space.setPlaintextState('profiles/alice', new Uint8Array([1, 2, 3]));

      expect(getMessagesSpy.mock.calls[0][0]).toBe('state');
      const query = getMessagesSpy.mock.calls[0][1];
      expect(query?.from).toBeGreaterThan(SERVER_NOW);
      expect(query?.to).toBe(0);
      expect(sentBodies).toHaveLength(1);
      expect(sentBodies[0].prev_hash).toBe('server-head-hash');
    });
  });

  describe('append vs compare-and-swap', () => {
    // A fake server that enforces the hash chain: a write is accepted only if
    // its prev_hash equals the current head. `racers` simulates other writers
    // that get in first: before each of the next N writes reaches the server,
    // another writer appends a message.
    async function makeServer(racers: number) {
      const keyPair = await generateKeyPair();
      const space = new Space({
        spaceId: toSpaceId(keyPair.publicKey),
        keyPair,
        symmetricRoot: new Uint8Array(32).fill(42),
        baseUrl: 'https://api.example.com',
        fetch: mockFetch,
      });
      vi.spyOn(space.auth, 'getToken').mockResolvedValue('mock-token');

      const server = { head: 'h0' as string | null, n: 0, racersLeft: racers };
      const getMessagesSpy = vi
        .spyOn(space as unknown as { _fetchMessagesFromServer: Space['getMessages'] }, '_fetchMessagesFromServer')
        .mockImplementation(async () => {
          const messages = server.head ? [{ message_hash: server.head, server_timestamp: 1 }] : [];
          return { messages, has_more: false } as never;
        });

      const sentPrevHashes: Array<string | null> = [];
      mockFetch.mockImplementation(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(init?.body as string);
        sentPrevHashes.push(body.prev_hash);
        if (server.racersLeft > 0) {
          server.racersLeft--;
          server.head = `other-${++server.n}`;
        }
        if (body.prev_hash !== server.head) {
          return { ok: false, status: 409, json: async () => ({ error: 'Chain conflict' }) };
        }
        server.head = body.message_hash;
        return {
          ok: true,
          status: 201,
          json: async () => ({ message_hash: body.message_hash, server_timestamp: 2 }),
        };
      });

      return { space, server, getMessagesSpy, sentPrevHashes };
    }

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('append (no prevHash) retries with a fresh head after a conflict', async () => {
      const { space, server, getMessagesSpy, sentPrevHashes } = await makeServer(2);

      const result = await space.postMessage('chat', 'text', new Uint8Array([1]));

      expect(sentPrevHashes).toEqual(['h0', 'other-1', 'other-2']);
      // One fresh head lookup per attempt, straight from the server (never the cache)
      expect(getMessagesSpy).toHaveBeenCalledTimes(3);
      expect(server.head).toBe(result.message_hash);
    });

    it('state setters append with retry too', async () => {
      const { space, server, sentPrevHashes } = await makeServer(1);

      const result = await space.setPlaintextState('profiles/alice', new Uint8Array([1]));

      expect(sentPrevHashes).toEqual(['h0', 'other-1']);
      expect(server.head).toBe(result.message_hash);
    });

    it('append gives up with ChainConflictError after the retry limit', async () => {
      const { space, sentPrevHashes } = await makeServer(100);

      const err = await space.postMessage('chat', 'text', new Uint8Array([1])).catch((e) => e);

      expect(err).toBeInstanceOf(ChainConflictError);
      expect(err).toBeInstanceOf(ChainError);
      expect(sentPrevHashes).toHaveLength(4);
    });

    it('compare-and-swap (explicit prevHash) is tried once and not retried', async () => {
      const { space, getMessagesSpy, sentPrevHashes } = await makeServer(1);

      const err = await space
        .postMessage('ledger', 'entry', new Uint8Array([1]), 'h0')
        .catch((e) => e);

      expect(err).toBeInstanceOf(ChainConflictError);
      expect(sentPrevHashes).toEqual(['h0']);
      expect(getMessagesSpy).not.toHaveBeenCalled();
    });

    it('compare-and-swap succeeds when the topic has not moved', async () => {
      const { space, server, sentPrevHashes } = await makeServer(0);

      const result = await space.setPlaintextState('ledger/x', new Uint8Array([1]), 'h0');

      expect(sentPrevHashes).toEqual(['h0']);
      expect(server.head).toBe(result.message_hash);
    });

    it('compare-and-swap with null requires an empty topic', async () => {
      const { space, sentPrevHashes } = await makeServer(0);

      const err = await space.postMessage('ledger', 'entry', new Uint8Array([1]), null).catch((e) => e);

      expect(err).toBeInstanceOf(ChainConflictError);
      expect(sentPrevHashes).toEqual([null]);
    });

    it('does not retry errors other than chain conflicts', async () => {
      const { space, sentPrevHashes } = await makeServer(0);
      mockFetch.mockImplementation(async (_url: string, init?: RequestInit) => {
        sentPrevHashes.push(JSON.parse(init?.body as string).prev_hash);
        return { ok: false, status: 403, json: async () => ({ error: 'No permission' }) };
      });

      await expect(space.postMessage('chat', 'text', new Uint8Array([1]))).rejects.toThrow('No permission');
      expect(sentPrevHashes).toHaveLength(1);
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
