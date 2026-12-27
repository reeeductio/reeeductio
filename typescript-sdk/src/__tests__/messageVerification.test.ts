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
import { ChainError, SignatureError, NotFoundError, UnauthorizedWriteError, ValidationError } from '../exceptions.js';
import { InMemoryMessageStore } from '../local_store.js';
import { StateReplay, authorizeMessage } from '../replay.js';
import type { KeyPair, Message } from '../types.js';
import { makeSignedMessage, makeChain, selectMessages, StateChain } from './messageFixtures.js';

const BASE_URL = 'https://fake-backend';

/** Serves whatever the test puts in `routes`, keyed by URL path after /spaces/{id}/. */
class FakeServer {
  routes = new Map<string, Message | Message[] | StateChain>();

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
    let body = this.routes.get(route);
    if (body === undefined) return json(404, { error: 'not found' });
    if (body instanceof StateChain) body = body.messages;
    if (Array.isArray(body)) {
      return json(200, { messages: selectMessages(body, url.searchParams), has_more: false });
    }
    return json(200, body);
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
      const state = new StateChain(spaceId);
      await state.add('profiles/alice', 'hello', owner);
      server.routes.set('topics/state/messages', state);
      server.routes.set('state', state.messages);

      const got = await space.getMessages('chat', undefined, { useCache: false });
      expect(got.messages.map((m) => m.message_hash)).toEqual(msgs.map((m) => m.message_hash));
      expect((await space.getMessage('chat', msgs[1].message_hash, { useCache: false })).message_hash)
        .toBe(msgs[1].message_hash);
      expect(await space.getPlaintextState('profiles/alice')).toEqual(stringToBytes('hello'));
      expect((await space.getStateHistory()).messages).toHaveLength(1);
    });

    it('verifies a state delete (empty data) instead of skipping it', async () => {
      const { server, owner, spaceId, space } = await setup();
      const state = new StateChain(spaceId);
      await state.setJson('profiles/x', { v: 1 }, owner);
      const del = await state.add('profiles/x', '', owner);
      expect(del.data).toBe('');
      server.routes.set('topics/state/messages', state);
      await expect(space.getPlaintextState('profiles/x')).rejects.toThrow(NotFoundError);

      // ...and a tampered delete is caught, which the old `!msg.data` skip missed
      const other = toUserId((await generateKeyPair()).publicKey);
      const tampered = new StateChain(spaceId);
      await tampered.setJson('profiles/x', { v: 1 }, owner);
      tampered.messages.push(forged(del, { sender: other }));
      const server2 = new FakeServer();
      server2.routes.set('topics/state/messages', tampered);
      const space2 = new Space({
        spaceId, keyPair: owner, symmetricRoot: new Uint8Array(32).fill(1), baseUrl: BASE_URL, fetch: server2.fetch,
      });
      await expect(space2.getPlaintextState('profiles/x')).rejects.toThrow(ChainError);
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
      server.routes.set('topics/state/messages', [m]);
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
      // Caught by the field type check (H2) before the hash is computed
      await expect(space.getMessages('chat', undefined, { useCache: false, validateChain: false }))
        .rejects.toThrow(ValidationError);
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

    it('rejects an altered state_head even when it is a canonical message ID', async () => {
      const { server, owner, spaceId, space } = await setup();
      const m = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', owner);
      const other = await makeSignedMessage(spaceId, 'state', 'profiles/other', null, 'x', owner);
      server.routes.set('topics/chat/messages', [forged(m, { state_head: other.message_hash })]);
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

    it('getState rejects a state write from a non-member', async () => {
      const { server, spaceId, space } = await setup();
      const state = new StateChain(spaceId);
      await state.setJson('profiles/alice', 'a', await generateKeyPair()); // never added to the space
      server.routes.set('topics/state/messages', state);
      await expect(space.getPlaintextState('profiles/alice')).rejects.toThrow(UnauthorizedWriteError);
    });

    it('getState rejects a message from another topic in the state chain', async () => {
      const { server, owner, spaceId, space } = await setup();
      server.routes.set('topics/state/messages', [await makeSignedMessage(spaceId, 'chat', 'profiles/alice', null, 'a', owner)]);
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

describe('M2 signed state anchors', () => {
  const CHAT_WRITE = { op: 'write', path: 'topics/chat/{...}' };
  const UNKNOWN_ANCHOR = 'MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY';

  async function historicalWorld() {
    const world = await setup(true);
    const alice = await generateKeyPair();
    const state = new StateChain(world.spaceId);
    await state.register(world.owner, alice, { chat: CHAT_WRITE });
    const authorizedHead = state.messages[state.messages.length - 1].message_hash;
    await state.add(`auth/users/${toUserId(alice.publicKey)}`, '', world.owner);
    world.server.routes.set('topics/state/messages', state);
    const messages: Message[] = [];
    let prev: string | null = null;
    for (let i = 0; i < 3; i++) {
      const msg = await makeSignedMessage(world.spaceId, 'chat', 'chat.text', prev, `m${i}`, alice, {
        serverTimestamp: 1000 + i,
        stateHead: authorizedHead,
      });
      messages.push(msg);
      prev = msg.message_hash;
      world.server.routes.set(`topics/chat/messages/${msg.message_hash}`, msg);
    }
    world.server.routes.set('topics/chat/messages', messages);
    return { ...world, alice, authorizedHead, messages };
  }

  it('accepts a valid historical anchor for list, single, and gap-fill reads', async () => {
    const { server, spaceId, space, localStore, authorizedHead, messages } = await historicalWorld();
    expect((await space.getMessages('chat', undefined, { useCache: false })).messages).toEqual(messages);
    expect(await space.getMessage('chat', messages[1].message_hash, { useCache: false })).toEqual(messages[1]);

    await localStore!.putMessage(spaceId, messages[0]);
    server.routes.set('topics/chat/messages', [messages[2]]);
    expect((await space.getMessages('chat')).messages).toEqual(messages);
    expect((await localStore!.getMessage(spaceId, 'chat', messages[1].message_hash))!.state_head).toBe(authorizedHead);
    expect((await localStore!.getHead(spaceId, 'chat'))!.message_hash).toBe(messages[2].message_hash);
  });

  it('accepts a valid historical anchor on the live stream', async () => {
    const { space, messages } = await historicalWorld();
    for (const msg of messages) await space.handleIncomingMessage(msg);
    expect((await space.getMessages('chat')).messages).toEqual(messages);
  });

  it('rejects an unknown anchor without advancing cache or topic head', async () => {
    const { server, owner, spaceId, space, localStore } = await setup(true);
    server.routes.set('topics/state/messages', new StateChain(spaceId));
    const unknown = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', owner, {
      stateHead: UNKNOWN_ANCHOR,
    });
    server.routes.set('topics/chat/messages', [unknown]);
    server.routes.set(`topics/chat/messages/${unknown.message_hash}`, unknown);

    await expect(space.getMessages('chat')).rejects.toThrow(/isn't in the verified state chain/);
    await expect(space.getMessage('chat', unknown.message_hash, { useCache: false }))
      .rejects.toThrow(/isn't in the verified state chain/);
    expect(await localStore!.countMessages(spaceId)).toBe(0);
    expect(await localStore!.getHead(spaceId, 'chat')).toBeNull();
  });
});

/** Field values of the wrong type, each paired with the field (audit H2). */
const BAD_FIELDS: [string, Partial<Record<keyof Message, unknown>>][] = [
  ['data as an array', { data: [] }],
  ['data as a number', { data: 0 }],
  ['data as an object', { data: {} }],
  ['a numeric topic_id', { topic_id: 1 }],
  ['a one-character topic_id', { topic_id: 'a' }],
  ['a topic_id with a pipe', { topic_id: 'chat|bad' }],
  ['a topic_id with a dot', { topic_id: 'chat.g' }],
  ['a non-string type', { type: ['chat.text'] }],
  ['an empty type', { type: '' }],
  ['a leading-slash type', { type: '/chat' }],
  ['a trailing-slash type', { type: 'chat/' }],
  ['an empty interior type segment', { type: 'chat//text' }],
  ['a type with a pipe', { type: 't|MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY' }],
  ['a type with whitespace', { type: 'chat text' }],
  ['a wildcard type', { type: '{any}' }],
  ['a non-ASCII type', { type: 'é' }],
  ['noncanonical base64 data', { data: 'AB==' }],
  ['bad-padding base64 data', { data: 'AAA==' }],
  ['URL-safe base64 data', { data: 'AA-_' }],
  ['base64 data with a pipe', { data: 'AA=|' }],
  ['base64 data with whitespace', { data: 'AA==\n' }],
  ['a non-string sender', { sender: null }],
  ['a non-string signature', { signature: 7 }],
  ['a non-string message_hash', { message_hash: {} }],
  ['a float timestamp', { server_timestamp: 1000.5 }],
  ['a string timestamp', { server_timestamp: '1000' }],
  ['a boolean timestamp', { server_timestamp: true }],
  ['an unsafe negative timestamp', { server_timestamp: -(2 ** 60) }],
  ['a missing timestamp', { server_timestamp: undefined }],
  ['a non-string prev_hash', { prev_hash: 0 }],
  ['a missing prev_hash', { prev_hash: undefined }],
  ['an empty prev_hash', { prev_hash: '' }],
  ['a malformed prev_hash', { prev_hash: 'not-a-message-id' }],
  ['a wrong-ID-type prev_hash', { prev_hash: 'UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4' }],
  ['a non-canonical prev_hash', { prev_hash: 'MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY=' }],
  ['a non-string state_head', { state_head: 0 }],
  ['a missing state_head', { state_head: undefined }],
  ['an empty state_head', { state_head: '' }],
  ['a malformed state_head', { state_head: 'not-a-message-id' }],
  ['a wrong-ID-type state_head', { state_head: 'UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4' }],
  ['a non-canonical state_head', { state_head: 'MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY=' }],
];

/** Same message with `changes` applied; undefined values remove the field, as JSON would. */
const retyped = (msg: Message, changes: Partial<Record<keyof Message, unknown>>) =>
  JSON.parse(JSON.stringify({ ...msg, ...changes })) as Message;

describe('direct authorization field validation', () => {
  it('rejects every malformed field class before authorization for fresh, cached, and legacy rows', async () => {
    const { owner, spaceId } = await setup();
    const replay = new StateReplay(spaceId);
    const outsider = await generateKeyPair();
    const fresh = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', outsider);

    // The valid control reaches authorization and fails there. Every malformed
    // variant must instead fail in validateMessageFields, before that result.
    expect(() => authorizeMessage(replay, fresh)).toThrow(UnauthorizedWriteError);
    for (const [label, changes] of BAD_FIELDS) {
      expect(() => authorizeMessage(replay, retyped(fresh, changes)), `fresh: ${label}`).toThrow(ValidationError);
    }
    for (const value of [null, [], 'message', 7]) {
      expect(() => authorizeMessage(replay, value as unknown as Message)).toThrow(ValidationError);
    }

    // A cached row can have the same hash as a verified state entry. Validation
    // still precedes the verified-entry lookup and complete-entry comparison.
    const state = new StateChain(spaceId);
    const verified = await state.setJson('profiles/cached', 1, owner);
    await replay.apply(verified);
    for (const [label, changes] of BAD_FIELDS) {
      expect(() => authorizeMessage(replay, retyped(verified, changes)), `cached: ${label}`).toThrow(ValidationError);
    }

    // Legacy persistence rows may omit anchors altogether; they must not be
    // interpreted as null anchors or reach authorization as trusted state.
    const legacy = { ...verified } as Record<string, unknown>;
    delete legacy.prev_hash;
    delete legacy.state_head;
    expect(() => authorizeMessage(replay, legacy as unknown as Message)).toThrow(ValidationError);
  });
});

describe('field types (audit H2)', () => {
  it.each(BAD_FIELDS)('getMessages rejects %s', async (_label, changes) => {
    const { server, owner, spaceId, space } = await setup();
    const m = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', owner);
    server.routes.set('topics/chat/messages', [retyped(m, changes)]);
    await expect(space.getMessages('chat', undefined, { useCache: false, validateChain: false }))
      .rejects.toThrow(/from the server has/);
  });

  it.each(BAD_FIELDS)('getMessage rejects %s', async (_label, changes) => {
    const { server, owner, spaceId, space } = await setup();
    const m = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', owner);
    server.routes.set(`topics/chat/messages/${m.message_hash}`, retyped(m, changes));
    await expect(space.getMessage('chat', m.message_hash, { useCache: false })).rejects.toThrow(ValidationError);
  });

  it.each(BAD_FIELDS)('handleIncomingMessage rejects %s, with or without a local store', async (_label, changes) => {
    for (const withStore of [false, true]) {
      const { owner, spaceId, space, localStore } = await setup(withStore);
      const m = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', owner);
      await expect(space.handleIncomingMessage(retyped(m, changes))).rejects.toThrow(/from the server has/);
      if (localStore) expect(await localStore.getMessage(spaceId, 'chat', m.message_hash)).toBeNull();
    }
  });

  it.each(BAD_FIELDS)('the state replay rejects %s', async (_label, changes) => {
    const { owner, spaceId } = await setup();
    const state = new StateChain(spaceId);
    await state.setJson('profiles/a', 1, owner);
    await state.setJson('profiles/b', 1, owner);
    const replay = new StateReplay(spaceId);
    await replay.apply(state.messages[0]);
    await expect(replay.apply(retyped(state.messages[1], changes))).rejects.toThrow(ValidationError);
  });

  it('state sync through the client rejects a retyped state message', async () => {
    const { server, owner, spaceId, space } = await setup();
    const state = new StateChain(spaceId);
    await state.setJson('profiles/a', 1, owner);
    await state.setJson('profiles/b', 1, owner);
    state.messages[1] = retyped(state.messages[1], { data: 5 });
    server.routes.set('topics/state/messages', state);
    await expect(space.getPlaintextState('profiles/a')).rejects.toThrow(ValidationError);
  });

  it.each(BAD_FIELDS)('gap fill rejects %s', async (_label, changes) => {
    const { server, owner, spaceId, space, localStore } = await setup(true);
    const [m0, m1, m2] = await makeChain(spaceId, 'chat', owner, 3);
    await localStore!.putMessage(spaceId, m0);
    server.routes.set(`topics/chat/messages/${m1.message_hash}`, retyped(m1, changes));
    await expect(space.handleIncomingMessage(m2)).rejects.toThrow(ValidationError);
    server.routes.set('topics/chat/messages', [m2]);
    await expect(space.getMessages('chat')).rejects.toThrow(ValidationError);
    expect(await localStore!.getMessage(spaceId, 'chat', m2.message_hash)).toBeNull();
  });

  it('a list response without a messages array is rejected', async () => {
    const { server, space } = await setup();
    server.routes.set('topics/chat/messages', { messages: 'abc' } as unknown as Message);
    await expect(space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(ValidationError);
  });

  it('a real delete re-sent with data: [] is rejected, not replayed as a write', async () => {
    const { server, owner, spaceId, space } = await setup();
    const state = new StateChain(spaceId);
    await state.setJson('profiles/x', 1, owner);
    const del = await state.add('profiles/x', '', owner);
    state.messages[1] = retyped(del, { data: [] });
    server.routes.set('topics/state/messages', state);
    await expect(space.getPlaintextState('profiles/x')).rejects.toThrow(ValidationError);
  });
});
