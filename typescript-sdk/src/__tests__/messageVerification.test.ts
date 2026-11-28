/**
 * Client-side verification of messages and state.
 *
 * Every message the client receives must be the one it asked for (topic, type,
 * hash), must have a hash that matches its content, and must be signed by its
 * sender. These tests serve hand-built messages from an in-memory fake server
 * that can return wrong, altered or forged messages.
 *
 * Not covered here: a message signed by a keypair the server made up has a
 * valid hash and signature, so these checks accept it. Catching that needs
 * client-side authorization (see docs-internal/CLIENT_VERIFICATION_PLAN.md).
 */
import { describe, it, expect } from 'vitest';
import { Space } from '../client.js';
import { generateKeyPair, toSpaceId, toUserId, encodeBase64, stringToBytes } from '../crypto.js';
import { ChainError, SignatureError } from '../exceptions.js';
import { InMemoryMessageStore } from '../local_store.js';
import type { KeyPair, Message } from '../types.js';
import { makeSignedMessage, makeChain } from './messageFixtures.js';

const BASE_URL = 'https://fake-backend';

/** Serves whatever the test puts in `routes`, keyed by URL path after /spaces/{id}/. */
class FakeServer {
  routes = new Map<string, Message | Message[]>();

  fetch = (async (input: string | URL | Request): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input.toString());
    const route = url.pathname.replace(/^\/spaces\/[^/]+\//, '');
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

    if (route === 'auth/challenge') {
      return json(200, { challenge: encodeBase64(new Uint8Array(32).fill(1)), expires_at: Date.now() + 60_000 });
    }
    if (route === 'auth/verify') {
      return json(200, { token: 'mock-token', expires_at: Date.now() + 3_600_000 });
    }
    const body = this.routes.get(route);
    if (body === undefined) return json(404, { error: 'not found' });
    return json(200, Array.isArray(body) ? { messages: body, has_more: false } : body);
  }) as typeof fetch;
}

async function setup(withStore = false) {
  const server = new FakeServer();
  const owner = await generateKeyPair();
  const spaceId = toSpaceId(owner.publicKey);
  const localStore = withStore ? new InMemoryMessageStore() : undefined;
  const space = new Space({
    spaceId,
    keyPair: owner,
    symmetricRoot: new Uint8Array(32).fill(1),
    baseUrl: BASE_URL,
    fetch: server.fetch,
    localStore,
  });
  return { server, owner, spaceId, space, localStore };
}

/** A message claiming to be from `owner` but signed by someone else, so its hash is still valid. */
async function badSig(spaceId: string, topicId: string, type: string, owner: KeyPair) {
  return makeSignedMessage(spaceId, topicId, type, null, 'hi', owner, { signer: await generateKeyPair() });
}

const forged = (msg: Message, changes: Partial<Record<keyof Message, unknown>>) =>
  ({ ...msg, ...changes }) as Message;

describe('message verification', () => {
  describe('honest server', () => {
    it('accepts valid messages and state', async () => {
      const { server, owner, spaceId, space } = await setup();
      const msgs = await makeChain(spaceId, 'chat', owner, 3);
      server.routes.set('topics/chat/messages', msgs);
      server.routes.set(`topics/chat/messages/${msgs[1].message_hash}`, msgs[1]);
      const stateMsg = await makeSignedMessage(spaceId, 'state', 'profiles/alice', null, 'hello', owner);
      server.routes.set('state/profiles/alice', stateMsg);
      server.routes.set('state', [stateMsg]);

      const got = await space.getMessages('chat', undefined, { useCache: false });
      expect(got.messages.map((m) => m.message_hash)).toEqual(msgs.map((m) => m.message_hash));
      expect((await space.getMessage('chat', msgs[1].message_hash, { useCache: false })).message_hash)
        .toBe(msgs[1].message_hash);
      expect(await space.getPlaintextState('profiles/alice')).toEqual(stringToBytes('hello'));
      expect((await space.getStateHistory()).messages).toHaveLength(1);
    });

    it('verifies a state delete (empty data) instead of skipping it', async () => {
      const { server, owner, spaceId, space } = await setup();
      const del = await makeSignedMessage(spaceId, 'state', 'auth/users/U_x', null, '', owner);
      expect(del.data).toBe('');
      server.routes.set('state/auth/users/U_x', del);
      expect(await space.getPlaintextState('auth/users/U_x')).toEqual(new Uint8Array());

      // ...and a tampered delete is caught, which the old `!msg.data` skip missed
      const other = toUserId((await generateKeyPair()).publicKey);
      server.routes.set('state/auth/users/U_x', forged(del, { sender: other }));
      await expect(space.getPlaintextState('auth/users/U_x')).rejects.toThrow(ChainError);
    });
  });

  describe('wrong signature', () => {
    it('getMessages rejects it, even with chain validation off', async () => {
      const { server, owner, spaceId, space } = await setup();
      server.routes.set('topics/chat/messages', [await badSig(spaceId, 'chat', 'chat.text', owner)]);
      await expect(space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(SignatureError);
      await expect(space.getMessages('chat', undefined, { useCache: false, validateChain: false }))
        .rejects.toThrow(SignatureError);
    });

    it('getMessage rejects it', async () => {
      const { server, owner, spaceId, space } = await setup();
      const m = await badSig(spaceId, 'chat', 'chat.text', owner);
      server.routes.set(`topics/chat/messages/${m.message_hash}`, m);
      await expect(space.getMessage('chat', m.message_hash, { useCache: false })).rejects.toThrow(SignatureError);
    });

    it('getState and getStateHistory reject it', async () => {
      const { server, owner, spaceId, space } = await setup();
      const m = await badSig(spaceId, 'state', 'profiles/alice', owner);
      server.routes.set('state/profiles/alice', m);
      server.routes.set('state', [m]);
      await expect(space.getPlaintextState('profiles/alice')).rejects.toThrow(SignatureError);
      await expect(space.getStateHistory()).rejects.toThrow(SignatureError);
    });

    it.each(['', 'not base64!!', encodeBase64(new Uint8Array(64))])(
      'rejects malformed signature %j',
      async (signature) => {
        const { server, owner, spaceId, space } = await setup();
        const m = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', owner);
        server.routes.set('topics/chat/messages', [forged(m, { signature })]);
        await expect(space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(SignatureError);
      }
    );
  });

  describe('wrong or altered message', () => {
    it('rejects missing data instead of skipping the hash check', async () => {
      const { server, owner, spaceId, space } = await setup();
      const m = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', owner);
      server.routes.set('topics/chat/messages', [forged(m, { data: null })]);
      await expect(space.getMessages('chat', undefined, { useCache: false, validateChain: false }))
        .rejects.toThrow(ChainError);
    });

    it.each([
      ['data', encodeBase64(stringToBytes('forged'))],
      ['type', 'chat.other'],
      ['prev_hash', null],
    ] as const)('rejects altered %s', async (field, value) => {
      const { server, owner, spaceId, space } = await setup();
      const [m0, m1] = await makeChain(spaceId, 'chat', owner, 2);
      server.routes.set('topics/chat/messages', [m0, forged(m1, { [field]: value })]);
      await expect(space.getMessages('chat', undefined, { useCache: false, validateChain: false }))
        .rejects.toThrow(ChainError);
    });

    it("rejects another topic's chain", async () => {
      const { server, owner, spaceId, space } = await setup();
      server.routes.set('topics/chat/messages', await makeChain(spaceId, 'secret', owner, 2));
      await expect(space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(ChainError);
    });

    it('getMessage rejects a different message than the one asked for', async () => {
      const { server, owner, spaceId, space } = await setup();
      const [m0, m1] = await makeChain(spaceId, 'chat', owner, 2);
      server.routes.set(`topics/chat/messages/${m0.message_hash}`, m1);
      await expect(space.getMessage('chat', m0.message_hash, { useCache: false })).rejects.toThrow(ChainError);
    });

    it("getState rejects another path's value", async () => {
      const { server, owner, spaceId, space } = await setup();
      server.routes.set('state/profiles/bob', await makeSignedMessage(spaceId, 'state', 'profiles/alice', null, 'a', owner));
      await expect(space.getPlaintextState('profiles/bob')).rejects.toThrow(ChainError);
    });

    it('getState rejects a message from another topic', async () => {
      const { server, owner, spaceId, space } = await setup();
      server.routes.set('state/profiles/alice', await makeSignedMessage(spaceId, 'chat', 'profiles/alice', null, 'a', owner));
      await expect(space.getPlaintextState('profiles/alice')).rejects.toThrow(ChainError);
    });

    it('getStateHistory rejects non-state messages', async () => {
      const { server, owner, spaceId, space } = await setup();
      server.routes.set('state', await makeChain(spaceId, 'chat', owner, 1));
      await expect(space.getStateHistory()).rejects.toThrow(ChainError);
    });

    it('rejects a message from another space', async () => {
      const { server, owner, space } = await setup();
      const otherSpace = toSpaceId((await generateKeyPair()).publicKey);
      server.routes.set('topics/chat/messages', await makeChain(otherSpace, 'chat', owner, 1));
      await expect(space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(ChainError);
    });
  });

  describe('cache, gap fill and streaming', () => {
    it('getMessage does not cache an unverified message', async () => {
      const { server, owner, spaceId, space, localStore } = await setup(true);
      const m = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', owner);
      const bad = forged(m, { data: encodeBase64(stringToBytes('forged')) });
      server.routes.set(`topics/chat/messages/${m.message_hash}`, bad);

      await expect(space.getMessage('chat', m.message_hash)).rejects.toThrow(ChainError);
      expect(await localStore!.getMessage(spaceId, 'chat', m.message_hash)).toBeNull();
    });

    it('gap fill propagates a forged message instead of swallowing it', async () => {
      const { server, owner, spaceId, space, localStore } = await setup(true);
      const [m0, m1, m2] = await makeChain(spaceId, 'chat', owner, 3);
      await localStore!.putMessage(spaceId, m0);
      server.routes.set('topics/chat/messages', [m2]);
      server.routes.set(`topics/chat/messages/${m1.message_hash}`, forged(m1, { data: encodeBase64(stringToBytes('x')) }));

      await expect(space.getMessages('chat')).rejects.toThrow(ChainError);
    });

    it('gap fill works with an honest server', async () => {
      const { server, owner, spaceId, space, localStore } = await setup(true);
      const [m0, m1, m2] = await makeChain(spaceId, 'chat', owner, 3);
      await localStore!.putMessage(spaceId, m0);
      server.routes.set('topics/chat/messages', [m2]);
      server.routes.set(`topics/chat/messages/${m1.message_hash}`, m1);

      const got = await space.getMessages('chat');
      expect(got.messages.map((m) => m.message_hash)).toEqual([m0, m1, m2].map((m) => m.message_hash));
    });

    it('handleIncomingMessage rejects a bad signature, with or without a local store', async () => {
      for (const withStore of [false, true]) {
        const { owner, spaceId, space } = await setup(withStore);
        await expect(space.handleIncomingMessage(await badSig(spaceId, 'chat', 'chat.text', owner)))
          .rejects.toThrow(SignatureError);
      }
    });

    it('handleIncomingMessage gap fill rejects a forged gap message', async () => {
      const { server, owner, spaceId, space, localStore } = await setup(true);
      const [m0, m1, m2] = await makeChain(spaceId, 'chat', owner, 3);
      await localStore!.putMessage(spaceId, m0);
      server.routes.set(`topics/chat/messages/${m1.message_hash}`, await badSig(spaceId, 'chat', 'chat.text', owner));

      await expect(space.handleIncomingMessage(m2)).rejects.toThrow(ChainError);
      expect(await localStore!.getMessage(spaceId, 'chat', m2.message_hash)).toBeNull();
    });
  });
});
