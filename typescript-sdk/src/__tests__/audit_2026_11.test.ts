/**
 * Regression tests for the November 2026 security audit (docs-internal/AUDIT_2026_11.md).
 *
 * Each test asserts the *secure* behaviour and is declared with `it.fails`
 * because the bug is still present. When a fix lands, its test starts passing,
 * `it.fails` turns that into a failure, and it should be changed to `it` so
 * the test guards the fix from then on.
 */
import { describe, it, expect } from 'vitest';
import { Space } from '../client.js';
import { InMemoryMessageStore } from '../local_store.js';
import { StateReplay } from '../replay.js';
import { checkPermission, isTrusted } from '../authz.js';
import { generateKeyPair, toSpaceId, toUserId, encodeBase64 } from '../crypto.js';
import type { KeyPair, Message } from '../types.js';
import { StateChain, selectMessages, makeSignedMessage } from './messageFixtures.js';

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const routeOf = (url: URL) => url.pathname.replace(/^\/spaces\/[^/]+\//, '');

async function replayAll(spaceId: string, messages: Message[]) {
  const replay = new StateReplay(spaceId);
  for (const m of messages) await replay.apply(m);
  return replay;
}

describe('C1: the login challenge must not work as a signing oracle', () => {
  it.fails('a login cannot be turned into a forged data entry', async () => {
    const owner = await generateKeyPair();
    const spaceId = toSpaceId(owner.publicKey);
    const state = new StateChain(spaceId);
    const alice = await generateKeyPair();
    const a = toUserId(alice.publicKey);
    await state.register(owner, alice, { d: { op: 'write', path: 'data/{...}' } });
    const head = state.messages[state.messages.length - 1].message_hash;
    const evil = encodeBase64(new TextEncoder().encode('pay mallory'));
    const signedAt = 1234;
    const sigInput = `${spaceId}|profiles/alice|${evil}|${signedAt}|${head}`;
    const data = new Map<string, unknown>();

    const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input.toString());
      const route = routeOf(url);
      if (route === 'auth/challenge') return json(200, { challenge: sigInput, expires_at: Date.now() + 60000 });
      if (route === 'auth/verify') {
        const body = JSON.parse(String(init?.body));
        if (body.public_key === a) {
          data.set('profiles/alice', { data: evil, signature: body.signature, signed_by: a, signed_at: signedAt, state_head: head });
        }
        return json(200, { token: 't', expires_at: Date.now() + 3600000 });
      }
      const topic = route.match(/^topics\/([^/]+)\/messages$/);
      if (topic) return json(200, { messages: topic[1] === 'state' ? selectMessages(state.messages, url.searchParams) : [], has_more: false });
      if (route.startsWith('data/')) {
        const entry = data.get(route.slice(5));
        return entry ? json(200, entry) : json(404, {});
      }
      return json(404, {});
    }) as typeof fetch;

    const mk = (kp: KeyPair) => new Space({ spaceId, keyPair: kp, symmetricRoot: new Uint8Array(32), baseUrl: 'https://x', fetch: fetchFn });
    await mk(alice).authenticate().catch(() => undefined);
    await expect(mk(owner).getPlaintextData('profiles/alice')).rejects.toThrow();
  });
});

describe('H1: the rights prefix must not admit rights-like paths', () => {
  it.fails('a user manager cannot grant itself rights via auth/users/{self}/rights*', async () => {
    const owner = await generateKeyPair();
    const spaceId = toSpaceId(owner.publicKey);
    const s = new StateChain(spaceId);
    const alice = await generateKeyPair();
    const a = toUserId(alice.publicKey);
    await s.register(owner, alice, { users: { op: 'write', path: 'state/auth/users/{...}' } });
    await s.setJson(`auth/users/${a}/rights`, { op: 'write', path: '{...}' }, alice);
    await s.setJson(`auth/users/${a}/rightsX`, { op: 'write', path: 'data/{...}' }, alice);
    await s.setJson('profiles/anything', 1, alice);

    let replay: StateReplay | undefined;
    try {
      replay = await replayAll(spaceId, s.messages);
    } catch {
      return; // rejected during replay: secure
    }
    expect(checkPermission(replay.view(), spaceId, a, 'create', 'topics/secret/messages/', Date.now())).toBe(false);
  });
});

describe('H2 / M2: server message fields must be type-checked', () => {
  it.fails('data: [] cannot undo a member removal', async () => {
    const owner = await generateKeyPair();
    const spaceId = toSpaceId(owner.publicKey);
    const s = new StateChain(spaceId);
    const alice = await generateKeyPair();
    const a = toUserId(alice.publicKey);
    await s.register(owner, alice, { p: { op: 'write', path: 'state/profiles/{...}' } });
    await s.add('auth/users/' + a, '', owner); // owner removes alice
    const tampered = JSON.parse(JSON.stringify(s.messages));
    tampered[tampered.length - 1].data = []; // hash and signature unchanged
    await s.setJson('profiles/after', 1, alice); // alice keeps writing
    tampered.push(JSON.parse(JSON.stringify(s.messages[s.messages.length - 1])));

    let replay: StateReplay | undefined;
    try {
      replay = await replayAll(spaceId, tampered);
    } catch {
      return; // rejected during replay: secure
    }
    expect(isTrusted(replay.view(), spaceId, a)).toBe(false);
  });

  it.fails('a non-numeric server_timestamp is rejected', async () => {
    const owner = await generateKeyPair();
    const spaceId = toSpaceId(owner.publicKey);
    const s = new StateChain(spaceId);
    await s.setJson('profiles/a', 1, owner);
    await s.setJson('profiles/b', 1, owner);
    const t = JSON.parse(JSON.stringify(s.messages));
    t[0].server_timestamp = 'x';
    t[1].server_timestamp = 5;
    await expect(replayAll(spaceId, t)).rejects.toThrow();
  });
});

async function topicWorld() {
  const owner = await generateKeyPair();
  const spaceId = toSpaceId(owner.publicKey);
  const state = new StateChain(spaceId);
  const alice = await generateKeyPair();
  await state.register(owner, alice, { chat: { op: 'write', path: 'topics/chat/{...}' } });
  const srv = { chat: [] as Message[] };
  const fetchFn = (async (input: RequestInfo | URL) => {
    const url = new URL(input.toString());
    const route = routeOf(url);
    if (route === 'auth/challenge') return json(200, { challenge: 'x', expires_at: Date.now() + 60000 });
    if (route === 'auth/verify') return json(200, { token: 't', expires_at: Date.now() + 3600000 });
    const topic = route.match(/^topics\/([^/]+)\/messages$/);
    if (topic) return json(200, { messages: selectMessages(topic[1] === 'state' ? state.messages : srv.chat, url.searchParams), has_more: false });
    return json(404, {});
  }) as typeof fetch;
  const store = new InMemoryMessageStore();
  const space = new Space({ spaceId, keyPair: owner, symmetricRoot: new Uint8Array(32), baseUrl: 'https://x', fetch: fetchFn, localStore: store });
  return { owner, alice, spaceId, state, srv, space, store };
}

describe('M1 / M2: topic fork and rollback detection', () => {
  it.fails('getMessages rejects a new chain from genesis after caching another', async () => {
    const w = await topicWorld();
    const a1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'A1', w.alice, { serverTimestamp: 5000 });
    const a2 = await makeSignedMessage(w.spaceId, 'chat', 't', a1.message_hash, 'A2', w.alice, { serverTimestamp: 5001 });
    w.srv.chat = [a1, a2];
    await w.space.getMessages('chat');
    const b1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'B1', w.alice, { serverTimestamp: 6000 });
    w.srv.chat = [b1];
    await expect(w.space.getMessages('chat')).rejects.toThrow();
  });

  it.fails('a streamed genesis message is not stored after caching a chain', async () => {
    const w = await topicWorld();
    const a1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'A1', w.alice, { serverTimestamp: 5000 });
    w.srv.chat = [a1];
    await w.space.getMessages('chat');
    const b1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'B1', w.alice, { serverTimestamp: 6000 });
    try {
      await w.space.handleIncomingMessage(b1);
    } catch {
      // rejecting is fine
    }
    expect(await w.store.getMessage(w.spaceId, 'chat', b1.message_hash)).toBeNull();
  });

  it.fails("a removed member's message backdated before the removal is rejected", async () => {
    const w = await topicWorld();
    const a1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'A1', w.alice, { serverTimestamp: 5000 });
    w.srv.chat = [a1];
    await w.space.getMessages('chat');
    const removal = await w.state.add('auth/users/' + toUserId(w.alice.publicKey), '', w.owner);
    // The ex-member and the server append a message stamped before the removal (and before a1).
    const a2 = await makeSignedMessage(w.spaceId, 'chat', 't', a1.message_hash, 'after removal', w.alice, { serverTimestamp: 101 });
    w.srv.chat = [a2];
    expect(removal.server_timestamp).toBeGreaterThan(101);

    let hashes: string[] = [];
    try {
      const r = await w.space.getMessages('chat', undefined, { useCache: false });
      hashes = r.messages.map((m) => m.message_hash);
    } catch {
      return; // rejected: secure
    }
    expect(hashes).not.toContain(a2.message_hash);
  });
});
