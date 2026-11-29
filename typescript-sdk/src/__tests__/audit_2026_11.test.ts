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
import { computeBlobId, downloadBlob, checkPresignedUrl } from '../blobs.js';
import { BlobError } from '../exceptions.js';
import { generateKeyPair, toSpaceId, toUserId, toToolId, encodeBase64, encryptAesGcm } from '../crypto.js';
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
  it('a login cannot be turned into a forged data entry', async () => {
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
  it('a user manager cannot grant itself rights via auth/users/{self}/rights*', async () => {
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

const GOD = { op: 'write', path: '{...}' };

/** Paths near {base}/rights/{cap} that must never be read as grants. */
const lookalikes = (base: string) => [`${base}/rights`, `${base}/rightsX`, `${base}/rights/a/b`, `${base}/rights/a/b/c`];

async function h1World() {
  const owner = await generateKeyPair();
  const spaceId = toSpaceId(owner.publicKey);
  const s = new StateChain(spaceId);
  const alice = await generateKeyPair();
  const a = toUserId(alice.publicKey);
  await s.register(owner, alice);
  return { owner, spaceId, s, alice, a };
}

describe('H1: only capabilities one segment below rights/ are loaded', () => {
  for (const real of [false, true]) {
    it(`user rights (${real ? 'real path' : 'lookalikes'})`, async () => {
      const w = await h1World();
      for (const path of lookalikes(`auth/users/${w.a}`)) await w.s.setJson(path, GOD, w.owner);
      if (real) await w.s.setJson(`auth/users/${w.a}/rights/god`, GOD, w.owner);
      await w.s.setJson('profiles/x', 1, w.alice);
      const result = replayAll(w.spaceId, w.s.messages);
      if (real) await expect(result).resolves.toBeInstanceOf(StateReplay);
      else await expect(result).rejects.toThrow(/permission/);
    });

    it(`tool rights (${real ? 'real path' : 'lookalikes'})`, async () => {
      const w = await h1World();
      const tool = await generateKeyPair();
      const t = toToolId(tool.publicKey);
      await w.s.setJson(`auth/tools/${t}`, { tool_id: t }, w.owner);
      for (const path of lookalikes(`auth/tools/${t}`)) await w.s.setJson(path, GOD, w.owner);
      if (real) await w.s.setJson(`auth/tools/${t}/rights/god`, GOD, w.owner);
      await w.s.setJson('profiles/x', 1, tool, { asTool: true });
      const result = replayAll(w.spaceId, w.s.messages);
      if (real) await expect(result).resolves.toBeInstanceOf(StateReplay);
      else await expect(result).rejects.toThrow(/permission/);
    });
  }

  for (const kase of ['role-rights', 'deep-grant', 'grant-lookalike', 'real'] as const) {
    it(`role rights and role grants (${kase})`, async () => {
      const w = await h1World();
      if (kase === 'role-rights') {
        for (const path of lookalikes('auth/roles/r')) await w.s.setJson(path, GOD, w.owner);
        await w.s.setJson(`auth/users/${w.a}/roles/r`, { user_id: w.a, role_id: 'r' }, w.owner);
      } else {
        await w.s.setJson('auth/roles/r/rights/god', GOD, w.owner);
        const grantPath = {
          'deep-grant': `auth/users/${w.a}/roles/r/x`,
          'grant-lookalike': `auth/users/${w.a}/rolesX`,
          real: `auth/users/${w.a}/roles/r`,
        }[kase];
        await w.s.setJson(grantPath, { user_id: w.a, role_id: 'r' }, w.owner);
      }
      await w.s.setJson('profiles/x', 1, w.alice);
      const result = replayAll(w.spaceId, w.s.messages);
      if (kase === 'real') await expect(result).resolves.toBeInstanceOf(StateReplay);
      else await expect(result).rejects.toThrow(/permission/);
    });
  }

  const malformed: [string, unknown][] = [
    ['an array', ['write', '{...}']],
    ['an unknown op', { op: 'admin', path: '{...}' }],
    ['no path', { op: 'write' }],
    ['a numeric path', { op: 'write', path: 5 }],
    ['an invalid path', { op: 'write', path: 'nowhere/{...}' }],
    ['a string must_be_owner', { op: 'write', path: '{...}', must_be_owner: 'no' }],
  ];
  for (const [label, cap] of malformed) {
    it(`a capability with ${label} is rejected on write`, async () => {
      const w = await h1World();
      await w.s.setJson(`auth/users/${w.a}/rights/bad`, cap, w.owner);
      await expect(replayAll(w.spaceId, w.s.messages)).rejects.toThrow(/invalid capability grant/);
    });
  }

  const expiries: [string, unknown, boolean][] = [
    ['a string', 'never', false],
    ['a boolean', true, false],
    ['null', null, true],
    ['a future time', 10 ** 15, true],
  ];
  for (const [label, expiresAt, ok] of expiries) {
    it(`a role grant whose expires_at is ${label} ${ok ? 'applies' : 'is ignored'}`, async () => {
      const w = await h1World();
      await w.s.setJson('auth/roles/r/rights/god', GOD, w.owner);
      await w.s.setJson(`auth/users/${w.a}/roles/r`, { user_id: w.a, role_id: 'r', expires_at: expiresAt }, w.owner);
      await w.s.setJson('profiles/x', 1, w.alice);
      const result = replayAll(w.spaceId, w.s.messages);
      if (ok) await expect(result).resolves.toBeInstanceOf(StateReplay);
      else await expect(result).rejects.toThrow(/permission/);
    });
  }
});

describe('H2 / M2: server message fields must be type-checked', () => {
  it('data: [] cannot undo a member removal', async () => {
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

  it('a non-numeric server_timestamp is rejected', async () => {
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

describe('H3: blob downloads and uploads are checked against the hash', () => {
  const REAL = new TextEncoder().encode('the real document');
  const REAL_ID = computeBlobId(REAL);
  const EVIL = new TextEncoder().encode('attacker content');
  const bytes = (b: Uint8Array) =>
    new Response(b as BodyInit, { status: 200, headers: { 'Content-Type': 'application/octet-stream' } });

  type Mode = 'direct' | 'presigned' | 'redirect';

  /** Serves `body` for every blob, directly, through a presigned URL, or through a 307 redirect. */
  function blobFetch(mode: Mode, body: Uint8Array, s3Base = 'https://s3.example', uploadReply?: Record<string, unknown>) {
    const s3Puts: string[] = [];
    const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input.toString());
      const route = routeOf(url);
      if (route === 'auth/challenge') return json(200, { challenge: encodeBase64(new Uint8Array(32).fill(1)), expires_at: Date.now() + 60000 });
      if (route === 'auth/verify') return json(200, { token: 't', expires_at: Date.now() + 3600000 });
      if (url.origin !== 'https://x') {
        if (init?.method === 'PUT') {
          s3Puts.push(url.toString());
          return new Response(null, { status: 200 });
        }
        return bytes(body);
      }
      const blob = route.match(/^blobs\/([^/]+)$/);
      if (!blob) return json(404, {});
      if (init?.method === 'PUT') return json(200, uploadReply ?? { blob_id: blob[1], size: (init.body as Uint8Array).length });
      if (mode === 'presigned') return json(200, { blob_id: blob[1], download_url: `${s3Base}/${blob[1]}` });
      if (mode === 'redirect') return new Response(null, { status: 307, headers: { Location: `${s3Base}/${blob[1]}` } });
      return bytes(body);
    }) as typeof fetch;
    return { fetchFn, s3Puts };
  }

  async function blobSpace(fetchFn: typeof fetch) {
    const owner = await generateKeyPair();
    return new Space({ spaceId: toSpaceId(owner.publicKey), keyPair: owner, symmetricRoot: new Uint8Array(32), baseUrl: 'https://x', fetch: fetchFn });
  }

  for (const mode of ['direct', 'presigned', 'redirect'] as const) {
    it(`a download is checked against the requested ID (${mode})`, async () => {
      const good = await blobSpace(blobFetch(mode, REAL).fetchFn);
      expect(await good.downloadPlaintextBlob(REAL_ID)).toEqual(REAL);
      const evil = await blobSpace(blobFetch(mode, EVIL).fetchFn);
      await expect(evil.downloadPlaintextBlob(REAL_ID)).rejects.toThrow(BlobError);
      await expect(evil.downloadPlaintextBlob(REAL_ID)).rejects.toThrow(/hashes to/);
    });

    it(`an encrypted download is checked before decrypting (${mode})`, async () => {
      const key = new Uint8Array(32).fill(7);
      const ciphertext = encryptAesGcm(new TextEncoder().encode('secret'), key);
      const other = encryptAesGcm(new TextEncoder().encode('other'), key);
      const space = await blobSpace(blobFetch(mode, other).fetchFn);
      await expect(space.downloadAndDecryptBlob(computeBlobId(ciphertext), key)).rejects.toThrow(/hashes to/);
    });
  }

  it('the low-level downloadBlob checks content too', async () => {
    const { fetchFn } = blobFetch('direct', EVIL);
    await expect(downloadBlob(fetchFn, 'https://x', 't', 'S', REAL_ID)).rejects.toThrow(BlobError);
  });

  for (const url of ['http://s3.example', 'ftp://s3.example', 'http://localhost.evil.example']) {
    for (const mode of ['presigned', 'redirect'] as const) {
      it(`a ${mode} download from ${url} is refused`, async () => {
        const space = await blobSpace(blobFetch(mode, REAL, url).fetchFn);
        await expect(space.downloadPlaintextBlob(REAL_ID)).rejects.toThrow(/https/);
      });
    }
  }

  it('http is allowed for localhost presigned URLs (e2e MinIO)', async () => {
    for (const base of ['http://localhost:9000', 'http://127.0.0.1:9000']) {
      const space = await blobSpace(blobFetch('presigned', REAL, base).fetchFn);
      expect(await space.downloadPlaintextBlob(REAL_ID)).toEqual(REAL);
    }
    expect(checkPresignedUrl('https://s3.example/b')).toBe('https://s3.example/b');
    expect(() => checkPresignedUrl(5)).toThrow(BlobError);
    expect(() => checkPresignedUrl('not a url')).toThrow(BlobError);
  });

  const badReplies: [string, Record<string, unknown>][] = [
    ['a different blob ID', { blob_id: computeBlobId(EVIL), size: REAL.length }],
    ['a different size', { blob_id: REAL_ID, size: 1 }],
    ['a different blob ID with a presigned URL', { blob_id: computeBlobId(EVIL), upload_url: 'https://s3.example/up' }],
  ];
  for (const [label, reply] of badReplies) {
    it(`an upload is rejected when the server reports ${label}`, async () => {
      const space = await blobSpace(blobFetch('direct', REAL, undefined, reply).fetchFn);
      await expect(space.uploadPlaintextBlob(REAL)).rejects.toThrow(/Server reported/);
      await expect(space.encryptAndUploadBlob(REAL)).rejects.toThrow(BlobError);
    });
  }

  it('an upload returns the local blob ID and size', async () => {
    const direct = await blobSpace(blobFetch('direct', REAL).fetchFn);
    expect(await direct.uploadPlaintextBlob(REAL)).toEqual({ blob_id: REAL_ID, size: REAL.length });
    const presigned = blobFetch('direct', REAL, undefined, { blob_id: REAL_ID, upload_url: 'https://s3.example/up' });
    expect(await (await blobSpace(presigned.fetchFn)).uploadPlaintextBlob(REAL)).toEqual({ blob_id: REAL_ID, size: REAL.length });
    expect(presigned.s3Puts).toEqual(['https://s3.example/up']);
  });

  it('a presigned upload URL must be https', async () => {
    const evil = blobFetch('direct', REAL, undefined, { blob_id: REAL_ID, upload_url: 'http://s3.example/up' });
    await expect((await blobSpace(evil.fetchFn)).uploadPlaintextBlob(REAL)).rejects.toThrow(/https/);
    expect(evil.s3Puts).toEqual([]);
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
