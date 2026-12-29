/**
 * Regression tests for the November 2026 security audit (docs-internal/AUDIT_2026_11.md).
 *
 * Each test asserts the *secure* behaviour and guards the corresponding fix
 * from regression.
 */
import { describe, it, expect } from 'vitest';
import { Space } from '../client.js';
import { InMemoryMessageStore } from '../local_store.js';
import { StateReplay } from '../replay.js';
import { checkPermission, isActiveMember } from '../authz.js';
import { computeBlobId, downloadBlob, checkPresignedUrl } from '../blobs.js';
import { BlobError, ChainError, UnauthorizedWriteError } from '../exceptions.js';
import { generateKeyPair, toSpaceId, toUserId, toToolId, encodeBase64, encryptAesGcm } from '../crypto.js';
import type { KeyPair, Message } from '../types.js';
import { StateChain, selectMessages, makeSignedMessage } from './messageFixtures.js';

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const routeOf = (url: URL) => url.pathname.replace(/^\/spaces\/[^/]+\//, '');
const headOf = (state: StateChain): string | null => state.messages[state.messages.length - 1]?.message_hash ?? null;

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
      await w.s.setJson(`auth/tools/${t}`, { enabled: true, tool_id: t }, w.owner);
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
    expect(isActiveMember(replay.view(), spaceId, a)).toBe(false);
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
  const UPLOAD_ID = 'A'.repeat(43);
  const bytes = (b: Uint8Array) =>
    new Response(b as BodyInit, { status: 200, headers: { 'Content-Type': 'application/octet-stream' } });

  type Mode = 'direct' | 'presigned' | 'redirect';
  type CompletionReply = (blobId: string, size: number) => Record<string, unknown>;

  const presignedUpload = (blobId: string, uploadUrl = 'https://s3.example/up', overrides: Record<string, unknown> = {}) => ({
    blob_id: blobId,
    upload_url: uploadUrl,
    upload_id: UPLOAD_ID,
    upload_fields: { key: 'staging/objects/upload', success_action_status: '201' },
    ...overrides,
  });

  /** Serves downloads and direct or presigned-POST uploads with completion. */
  function blobFetch(
    mode: Mode,
    body: Uint8Array,
    s3Base = 'https://s3.example',
    uploadReply?: Record<string, unknown>,
    completionReply?: CompletionReply
  ) {
    const s3Posts: string[] = [];
    const initiationBodies: unknown[] = [];
    let uploadedSize: number | undefined;
    const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input.toString());
      const route = routeOf(url);
      if (route === 'auth/challenge') return json(200, { challenge: encodeBase64(new Uint8Array(32).fill(1)), expires_at: Date.now() + 60000 });
      if (route === 'auth/verify') return json(200, { token: 't', expires_at: Date.now() + 3600000 });
      if (url.origin !== 'https://x') {
        if (init?.method === 'POST') {
          s3Posts.push(url.toString());
          const file = init.body instanceof FormData ? init.body.get('file') : null;
          if (!(file instanceof Blob)) return json(400, { error: 'missing file part' });
          uploadedSize = file.size;
          return new Response(null, { status: 201 });
        }
        if (init?.method === 'PUT') return json(405, { error: 'legacy presigned PUT is forbidden' });
        return bytes(body);
      }
      const completion = route.match(/^blobs\/([^/]+)\/uploads\/([^/]+)\/complete$/);
      if (completion && init?.method === 'POST') {
        if (uploadedSize === undefined) return json(409, { error: 'upload was not staged' });
        return json(200, completionReply?.(completion[1], uploadedSize) ?? {
          blob_id: completion[1],
          size: uploadedSize,
        });
      }
      const initiation = route.match(/^blobs\/([^/]+)\/uploads$/);
      if (initiation && init?.method === 'POST') {
        initiationBodies.push(init.body);
        const presigned = uploadReply && ['upload_url', 'upload_id', 'upload_fields'].some((key) => key in uploadReply);
        if (uploadReply && presigned) return json(201, uploadReply);
        return json(409, { code: 'DIRECT_UPLOAD_REQUIRED' });
      }
      const blob = route.match(/^blobs\/([^/]+)$/);
      if (!blob) return json(404, {});
      if (init?.method === 'PUT') {
        return json(201, uploadReply ?? {
          blob_id: blob[1],
          size: (init.body as Uint8Array).length,
        });
      }
      if (mode === 'presigned') return json(200, { blob_id: blob[1], download_url: `${s3Base}/${blob[1]}` });
      if (mode === 'redirect') return new Response(null, { status: 307, headers: { Location: `${s3Base}/${blob[1]}` } });
      return bytes(body);
    }) as typeof fetch;
    return { fetchFn, s3Posts, initiationBodies };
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
    ['a different blob ID with a presigned URL', presignedUpload(computeBlobId(EVIL))],
  ];
  for (const [label, reply] of badReplies) {
    it(`an upload is rejected when the server reports ${label}`, async () => {
      const space = await blobSpace(blobFetch('direct', REAL, undefined, reply).fetchFn);
      await expect(space.uploadPlaintextBlob(REAL)).rejects.toThrow(/Server reported/);
      await expect(space.encryptAndUploadBlob(REAL)).rejects.toThrow(BlobError);
    });
  }

  it('an upload returns the local blob ID and size after completion', async () => {
    const direct = await blobSpace(blobFetch('direct', REAL).fetchFn);
    expect(await direct.uploadPlaintextBlob(REAL)).toEqual({ blob_id: REAL_ID, size: REAL.length });
    const presigned = blobFetch('direct', REAL, undefined, presignedUpload(REAL_ID));
    expect(await (await blobSpace(presigned.fetchFn)).uploadPlaintextBlob(REAL)).toEqual({
      blob_id: REAL_ID,
      size: REAL.length,
    });
    expect(presigned.s3Posts).toEqual(['https://s3.example/up']);
    expect(presigned.initiationBodies).toEqual([undefined]);
  });

  const badCompletions: [string, CompletionReply][] = [
    ['a different ID', (_id, size) => ({ blob_id: computeBlobId(EVIL), size })],
    ['a different size', (id, size) => ({ blob_id: id, size: size + 1 })],
  ];
  for (const [label, reply] of badCompletions) {
    it(`a presigned upload is rejected when completion reports ${label}`, async () => {
      const server = blobFetch('direct', REAL, undefined, presignedUpload(REAL_ID), reply);
      const space = await blobSpace(server.fetchFn);
      await expect(space.uploadPlaintextBlob(REAL)).rejects.toThrow(/Server reported/);
    });
  }

  it('unsafe presigned form fields are rejected before S3', async () => {
    for (const uploadFields of [
      { FiLe: 'attacker-controlled' },
      { SUCCESS_ACTION_REDIRECT: 'https://evil.example' },
      { SUCCESS_ACTION_STATUS: '200' },
    ]) {
      const server = blobFetch('direct', REAL, undefined, presignedUpload(REAL_ID, undefined, {
        upload_fields: uploadFields,
      }));
      const space = await blobSpace(server.fetchFn);
      await expect(space.uploadPlaintextBlob(REAL)).rejects.toThrow(BlobError);
      expect(server.s3Posts).toEqual([]);
    }
  });

  it('a presigned upload URL must be https', async () => {
    const evil = blobFetch('direct', REAL, undefined, presignedUpload(REAL_ID, 'http://s3.example/up'));
    await expect((await blobSpace(evil.fetchFn)).uploadPlaintextBlob(REAL)).rejects.toThrow(/https/);
    expect(evil.s3Posts).toEqual([]);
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
    if (route === 'auth/challenge') return json(200, { challenge: encodeBase64(new Uint8Array(32).fill(1)), expires_at: Date.now() + 60000 });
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
  it('getMessages rejects a new chain from genesis after caching another', async () => {
    const w = await topicWorld();
    const stateHead = headOf(w.state);
    const a1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'A1', w.alice, { serverTimestamp: 5000, stateHead });
    const a2 = await makeSignedMessage(w.spaceId, 'chat', 't', a1.message_hash, 'A2', w.alice, { serverTimestamp: 5001, stateHead });
    w.srv.chat = [a1, a2];
    await w.space.getMessages('chat');
    const b1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'B1', w.alice, { serverTimestamp: 6000, stateHead });
    w.srv.chat = [b1];
    await expect(w.space.getMessages('chat')).rejects.toThrow();
  });

  it('a streamed genesis message is not stored after caching a chain', async () => {
    const w = await topicWorld();
    const stateHead = headOf(w.state);
    const a1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'A1', w.alice, { serverTimestamp: 5000, stateHead });
    w.srv.chat = [a1];
    await w.space.getMessages('chat');
    const b1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'B1', w.alice, { serverTimestamp: 6000, stateHead });
    try {
      await w.space.handleIncomingMessage(b1);
    } catch {
      // rejecting is fine
    }
    expect(await w.store.getMessage(w.spaceId, 'chat', b1.message_hash)).toBeNull();
  });

  it('backdating cannot replace a post-removal signed anchor', async () => {
    const w = await topicWorld();
    const historicalHead = headOf(w.state);
    const a1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'A1', w.alice, {
      serverTimestamp: 5000,
      stateHead: historicalHead,
    });
    w.srv.chat = [a1];
    await w.space.getMessages('chat');
    const removal = await w.state.add('auth/users/' + toUserId(w.alice.publicKey), '', w.owner);

    // The signature authorizes Alice at the post-removal head. An older server
    // timestamp must not move that signed anchor back to a time before removal.
    const a2 = await makeSignedMessage(w.spaceId, 'chat', 't', a1.message_hash, 'after removal', w.alice, {
      serverTimestamp: 101,
      stateHead: removal.message_hash,
    });
    w.srv.chat = [a2];
    expect(a2.state_head).toBe(removal.message_hash);
    expect(a2.server_timestamp).toBeLessThan(removal.server_timestamp);

    await expect(
      w.space.getMessages('chat', { from: 101, to: 101 }, { useCache: false })
    ).rejects.toThrow(UnauthorizedWriteError);
    expect(await w.store.getMessage(w.spaceId, 'chat', a2.message_hash)).toBeNull();
  });

  it('rejects a retimestamped anchored head and preserves the honest anchor', async () => {
    const w = await topicWorld();
    const historicalHead = headOf(w.state);
    // topicWorld grants a direct, non-expiring chat capability at this head.
    const a1 = await makeSignedMessage(w.spaceId, 'chat', 't', null, 'A1', w.alice, {
      serverTimestamp: 5000,
      stateHead: historicalHead,
    });
    const a2 = await makeSignedMessage(w.spaceId, 'chat', 't', a1.message_hash, 'A2', w.alice, {
      serverTimestamp: 5001,
      stateHead: historicalHead,
    });
    await w.state.add('auth/users/' + toUserId(w.alice.publicKey), '', w.owner);

    w.srv.chat = [a1, a2];
    const original = await w.space.getMessages('chat', { from: 5000, to: 5001 }, { useCache: false });
    expect(original.messages).toEqual([a1, a2]);

    // The first read established a2 as the Space anchor. Although the
    // transport timestamp is unsigned, changing it now rewrites anchored chain
    // metadata and must fail closed. Signed historical authorization is
    // unchanged and remains covered by the historical-anchor tests.
    const retimestamped = { ...a2, server_timestamp: 6000 };
    w.srv.chat = [a1, retimestamped];
    await expect(w.space.getMessages('chat', { from: 5000, to: 6000 }, { useCache: false }))
      .rejects.toThrow(ChainError);

    w.srv.chat = [a1, a2];
    const honest = await w.space.getMessages('chat', { from: 5000, to: 5001 }, { useCache: false });
    expect(honest.messages).toEqual([a1, a2]);
  });
});

// --- H4 / M1: cache integrity ----------------------------------------------

/** A fake server with a state chain, topics, messages by hash, and an optional override. */
class CacheServer {
  topics = new Map<string, Message[]>();
  byHash = new Map<string, Message>();
  override: ((route: string, url: URL) => Response | undefined) | null = null;

  constructor(readonly state: StateChain) {}

  fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(input.toString());
    const route = routeOf(url);
    const overridden = this.override?.(route, url);
    if (overridden) return overridden;
    if (route === 'auth/challenge') return json(200, { challenge: encodeBase64(new Uint8Array(32).fill(1)), expires_at: Date.now() + 60000 });
    if (route === 'auth/verify') return json(200, { token: 't', expires_at: Date.now() + 3600000 });
    const one = route.match(/^topics\/([^/]+)\/messages\/(.+)$/);
    if (one) {
      const msg = this.byHash.get(one[2]);
      return msg ? json(200, msg) : json(404, {});
    }
    const list = route.match(/^topics\/([^/]+)\/messages$/);
    if (list) {
      const msgs = list[1] === 'state' ? this.state.messages : this.topics.get(list[1]);
      if (!msgs) return json(404, {});
      return json(200, { messages: selectMessages(msgs, url.searchParams), has_more: false });
    }
    return json(404, {});
  }) as typeof fetch;

  serveByHash(...msgs: Message[]) {
    for (const m of msgs) this.byHash.set(m.message_hash, m);
  }
}

async function cacheWorld() {
  const owner = await generateKeyPair();
  const spaceId = toSpaceId(owner.publicKey);
  const state = new StateChain(spaceId);
  await state.setJson('profiles/a', 1, owner);
  const server = new CacheServer(state);
  const store = new InMemoryMessageStore();
  const mk = (localStore: InMemoryMessageStore | undefined = store) =>
    new Space({ spaceId, keyPair: owner, symmetricRoot: new Uint8Array(32), baseUrl: 'https://x', fetch: server.fetch, localStore });
  return { owner, spaceId, state, server, store, mk, space: mk() };
}

async function chainOf(
  spaceId: string,
  keyPair: KeyPair,
  count: number,
  stateHead: string | null,
  startTs = 1000,
  type = 'chat.text',
  topic = 'chat'
) {
  const msgs: Message[] = [];
  let prev: string | null = null;
  for (let i = 0; i < count; i++) {
    const m = await makeSignedMessage(spaceId, topic, type, prev, `m${i}-${type}`, keyPair, {
      serverTimestamp: startTs + i,
      stateHead: topic === 'state' ? prev : stateHead,
    });
    msgs.push(m);
    prev = m.message_hash;
  }
  return msgs;
}

const hashes = (msgs: Message[]) => msgs.map((m) => m.message_hash);

describe('H4: state fork detection survives cache tampering', () => {
  it('a state fork is detected after the server re-serves genesis with a future timestamp', async () => {
    const w = await cacheWorld();
    await w.state.setJson('profiles/b', 1, w.owner);
    await w.state.setJson('profiles/c', 1, w.owner);
    await w.space.syncState();

    const genesisFuture = { ...w.state.messages[0], server_timestamp: 10_000 };
    w.server.override = (route, url) =>
      route === 'topics/state/messages' && url.searchParams.get('limit') === '100'
        ? json(200, { messages: [genesisFuture], has_more: false })
        : undefined;
    await w.space.getMessages('state', { from: 5000 }).catch(() => undefined);
    w.server.override = null;

    const honest = w.state.messages;
    const fork = new StateChain(w.spaceId);
    fork.messages = [honest[0]];
    await fork.setJson('profiles/evil', 1, w.owner);
    w.state.messages = fork.messages;
    await expect(w.mk().syncState()).rejects.toThrow(ChainError);
  });

  it('the state head anchor survives a restart, and a rollback with nothing new is caught', async () => {
    const w = await cacheWorld();
    await w.state.setJson('profiles/b', 1, w.owner);
    const replay = await w.space.syncState();
    expect(await w.store.getHead(w.spaceId, 'state')).toEqual({ message_hash: replay.head, server_timestamp: replay.headTimestamp });
    expect((await w.mk().syncState()).head).toBe(replay.head); // honest restart

    w.state.messages = w.state.messages.slice(0, -1);
    await expect(w.mk().syncState()).rejects.toThrow(/seen earlier|already verified/);
  });

  it('a rollback is caught in a warm replay', async () => {
    const w = await cacheWorld();
    const space = w.mk(undefined);
    await w.state.setJson('profiles/b', 1, w.owner);
    await space.syncState();
    await space.syncState(); // nothing new is fine
    w.state.messages.pop();
    await expect(space.syncState()).rejects.toThrow(/already verified/);
  });

  it('the cached state chain is rebuilt by prev_hash, whatever the timestamps say', async () => {
    const w = await cacheWorld();
    await w.state.setJson('profiles/b', 1, w.owner);
    await w.state.setJson('profiles/c', 1, w.owner);
    await w.space.syncState();
    const genesis = w.state.messages[0];

    class Tampered extends InMemoryMessageStore {
      async getMessages(spaceId: string, topicId: string, query?: Parameters<InMemoryMessageStore['getMessages']>[2]) {
        const rows = await super.getMessages(spaceId, topicId, query);
        return rows.map((m) => (m.message_hash === genesis.message_hash ? { ...m, server_timestamp: 10_000 } : m)).reverse();
      }
    }
    const tampered = new Tampered();
    await tampered.putMessages(w.spaceId, w.state.messages);
    const { cachedChain } = await import('../topic_cache.js');
    expect(hashes(await cachedChain(tampered, w.spaceId, 'state'))).toEqual(hashes(w.state.messages));

    const fork = new StateChain(w.spaceId);
    fork.messages = [genesis];
    await fork.setJson('profiles/evil', 1, w.owner);
    w.state.messages = fork.messages;
    await expect(w.mk(tampered).syncState()).rejects.toThrow(ChainError);
  });

  it('state reads come from the verified replay and never cache server answers', async () => {
    const w = await cacheWorld();
    await w.state.setJson('profiles/b', 1, w.owner);
    await w.space.syncState();
    // Deliberately unknown state genesis: state_head equals prev_hash, but this
    // message is not an entry in the verified StateChain.
    const stray = await makeSignedMessage(w.spaceId, 'state', 'profiles/x', null, '1', w.owner, {
      serverTimestamp: 50_000,
      stateHead: null,
    });
    w.server.override = (route, url) => {
      if (route === 'topics/state/messages' && url.searchParams.get('limit') === '100') return json(200, { messages: [stray], has_more: false });
      if (route === `topics/state/messages/${stray.message_hash}`) return json(200, stray);
      return undefined;
    };
    expect(hashes((await w.space.getMessages('state')).messages)).toEqual(hashes(w.state.messages));
    expect(hashes((await w.space.getMessages('state', { from: 101, to: 101 })).messages)).toEqual([w.state.messages[1].message_hash]);
    expect(hashes((await w.space.getMessages('state', { from: 200, to: 0, limit: 1 })).messages)).toEqual([w.state.messages[1].message_hash]);
    expect(await w.space.getMessage('state', w.state.messages[0].message_hash)).toEqual(w.state.messages[0]);
    await expect(w.space.getMessage('state', stray.message_hash)).rejects.toThrow(ChainError);
    expect(await w.store.getMessage(w.spaceId, 'state', stray.message_hash)).toBeNull();
    expect((await w.store.getHead(w.spaceId, 'state'))!.message_hash).toBe(w.state.messages[1].message_hash);
  });

  it('a pruned store keeps its anchor', async () => {
    const w = await cacheWorld();
    await w.state.setJson('profiles/b', 1, w.owner);
    await w.state.setJson('profiles/c', 1, w.owner);
    await w.space.syncState();
    const seen = [...w.state.messages];
    await w.store.deleteMessages(w.spaceId, 'state', seen[1].server_timestamp);
    w.state.messages = seen.slice(0, 2);
    await w.state.add('profiles/other', '1', w.owner);
    await expect(w.mk().syncState()).rejects.toThrow(/seen earlier/);
  });
});

describe('M1: topic forks and cache poisoning', () => {
  it('a fork that drops the cached head, a branch, and a rollback are all rejected', async () => {
    const w = await cacheWorld();
    const honest = await chainOf(w.spaceId, w.owner, 3, headOf(w.state));
    w.server.topics.set('chat', honest);
    await w.space.getMessages('chat');

    const forked = await chainOf(w.spaceId, w.owner, 2, headOf(w.state), 2000, 'chat.other');
    w.server.topics.set('chat', forked);
    await expect(w.space.getMessages('chat')).rejects.toThrow(ChainError);
    const branch = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', honest[0].message_hash, 'branch', w.owner, {
      serverTimestamp: 3000,
      stateHead: headOf(w.state),
    });
    w.server.topics.set('chat', [...honest, branch]);
    await expect(w.space.getMessages('chat')).rejects.toThrow(ChainError);
    w.server.topics.set('chat', honest.slice(0, 2));
    await expect(w.space.getMessages('chat')).rejects.toThrow(/no longer has/);
    for (const m of [...forked, branch]) expect(await w.store.getMessage(w.spaceId, 'chat', m.message_hash)).toBeNull();
    expect((await w.store.getHead(w.spaceId, 'chat'))!.message_hash).toBe(honest[2].message_hash);
  });

  it('a gap fill that ends at a new genesis is rejected', async () => {
    const w = await cacheWorld();
    const [m0] = await chainOf(w.spaceId, w.owner, 1, headOf(w.state));
    w.server.topics.set('chat', [m0]);
    await w.space.getMessages('chat');
    const [g0, g1] = await chainOf(w.spaceId, w.owner, 2, headOf(w.state), 2000, 'chat.g');
    w.server.serveByHash(g0);
    w.server.topics.set('chat', [g1]);
    await expect(w.space.getMessages('chat', { from: 2001 })).rejects.toThrow(/new chain/);
    expect(await w.store.getMessage(w.spaceId, 'chat', g1.message_hash)).toBeNull();
  });

  it('the chain is checked when nothing is cached, with or without the store', async () => {
    const w = await cacheWorld();
    const a = await chainOf(w.spaceId, w.owner, 2, headOf(w.state), 1000);
    const b = await chainOf(w.spaceId, w.owner, 2, headOf(w.state), 2000, 'other');
    w.server.topics.set('chat', [...a, ...b]);
    await expect(w.space.getMessages('chat')).rejects.toThrow(ChainError);
    expect(await w.store.getHead(w.spaceId, 'chat')).toBeNull();
    await expect(w.space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(ChainError);
  });

  for (const path of ['list', 'gap', 'getMessage', 'stream', 'belowTail'] as const) {
    it(`an unauthorized message is never cached (${path})`, async () => {
      const w = await cacheWorld();
      const evil = await generateKeyPair();
      if (path === 'belowTail') {
        const stateHead = headOf(w.state);
        const older = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', null, 'old', evil, { serverTimestamp: 500, stateHead });
        const start = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', older.message_hash, 's', w.owner, {
          serverTimestamp: 1000,
          stateHead,
        });
        w.server.topics.set('chat', [older, start]);
        await w.space.getMessages('chat', { from: 1000 });
        await expect(w.space.getMessages('chat', { from: 0, to: 600 })).rejects.toThrow(UnauthorizedWriteError);
        expect(await w.store.getMessage(w.spaceId, 'chat', older.message_hash)).toBeNull();
        return;
      }
      const honest = await chainOf(w.spaceId, w.owner, 2, headOf(w.state));
      w.server.topics.set('chat', honest);
      await w.space.getMessages('chat');
      const stateHead = headOf(w.state);
      const bad = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', honest[1].message_hash, 'bad', evil, {
        serverTimestamp: 2000,
        stateHead,
      });
      const after = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', bad.message_hash, 'after', w.owner, {
        serverTimestamp: 2001,
        stateHead,
      });
      if (path === 'list') {
        w.server.topics.set('chat', [...honest, bad, after]);
        await expect(w.space.getMessages('chat')).rejects.toThrow(UnauthorizedWriteError);
      } else if (path === 'gap') {
        w.server.topics.set('chat', [after]);
        w.server.serveByHash(bad);
        await expect(w.space.getMessages('chat', { from: 2001 })).rejects.toThrow(UnauthorizedWriteError);
      } else if (path === 'getMessage') {
        w.server.serveByHash(bad);
        await expect(w.space.getMessage('chat', bad.message_hash)).rejects.toThrow(UnauthorizedWriteError);
      } else {
        w.server.serveByHash(bad);
        await expect(w.space.handleIncomingMessage(after)).rejects.toThrow(UnauthorizedWriteError);
        await expect(w.space.handleIncomingMessage(bad)).rejects.toThrow(UnauthorizedWriteError);
      }
      for (const m of [bad, after]) expect(await w.store.getMessage(w.spaceId, 'chat', m.message_hash)).toBeNull();
      expect((await w.store.getHead(w.spaceId, 'chat'))!.message_hash).toBe(honest[1].message_hash);
    });
  }

  it('a poisoned state message from getMessages("state") no longer breaks syncState', async () => {
    const w = await cacheWorld();
    await w.space.syncState();
    const evil = await generateKeyPair();
    // Deliberately unknown and unauthorized state genesis; its null anchor
    // intentionally equals prev_hash rather than being a malformed state link.
    const poison = await makeSignedMessage(w.spaceId, 'state', 'profiles/x', null, '1', evil, {
      serverTimestamp: 9_999_999,
      stateHead: null,
    });
    w.server.override = (route, url) =>
      route === 'topics/state/messages' && url.searchParams.get('limit') === '100'
        ? json(200, { messages: [poison], has_more: false })
        : undefined;
    await w.space.getMessages('state');
    w.server.override = null;
    expect(await w.store.getMessage(w.spaceId, 'state', poison.message_hash)).toBeNull();
    await w.mk().syncState();
  });

  for (const where of ['uncached', 'cached', 'gap', 'stream'] as const) {
    it(`decreasing timestamps are rejected (${where})`, async () => {
      const w = await cacheWorld();
      const stateHead = headOf(w.state);
      const m0 = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', null, '0', w.owner, { serverTimestamp: 1000, stateHead });
      if (where === 'uncached') {
        const m1 = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', m0.message_hash, '1', w.owner, { serverTimestamp: 900, stateHead });
        w.server.topics.set('chat', [m0, m1]);
        await expect(w.space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(ChainError);
        await expect(w.space.getMessages('chat')).rejects.toThrow(ChainError);
        return;
      }
      w.server.topics.set('chat', [m0]);
      await w.space.getMessages('chat');
      if (where === 'cached') {
        const m1 = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', m0.message_hash, '1', w.owner, { serverTimestamp: 999, stateHead });
        w.server.override = (route) => (route === 'topics/chat/messages' ? json(200, { messages: [m0, m1], has_more: false }) : undefined);
        await expect(w.space.getMessages('chat')).rejects.toThrow(ChainError);
      } else {
        const m1 = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', m0.message_hash, '1', w.owner, { serverTimestamp: 3000, stateHead });
        const m2 = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', m1.message_hash, '2', w.owner, { serverTimestamp: 2000, stateHead });
        w.server.serveByHash(m1);
        if (where === 'gap') {
          w.server.topics.set('chat', [m2]);
          await expect(w.space.getMessages('chat', { from: 2000 })).rejects.toThrow(/isn't later/);
        } else {
          const early = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', m0.message_hash, 'e', w.owner, { serverTimestamp: 999, stateHead });
          await expect(w.space.handleIncomingMessage(early)).rejects.toThrow(/isn't later/);
          await expect(w.space.handleIncomingMessage(m2)).rejects.toThrow(/isn't later/);
        }
      }
      expect((await w.store.getHead(w.spaceId, 'chat'))!.message_hash).toBe(m0.message_hash);
    });
  }

  it('messages outside the requested range are rejected', async () => {
    const w = await cacheWorld();
    const msgs = await chainOf(w.spaceId, w.owner, 3, headOf(w.state));
    w.server.override = (route) => (route === 'topics/chat/messages' ? json(200, { messages: msgs, has_more: false }) : undefined);
    await expect(w.space.getMessages('chat', { from: 1001 }, { useCache: false })).rejects.toThrow(/outside/);
  });

  it('honest reads, gap fills and restarts still work', async () => {
    const w = await cacheWorld();
    const msgs = await chainOf(w.spaceId, w.owner, 6, headOf(w.state));
    w.server.topics.set('chat', msgs.slice(0, 3));
    expect(hashes((await w.space.getMessages('chat')).messages)).toEqual(hashes(msgs.slice(0, 3)));
    expect(hashes((await w.space.getMessages('chat')).messages)).toEqual(hashes(msgs.slice(0, 3)));
    w.server.topics.set('chat', msgs.slice(0, 4));
    expect(hashes((await w.space.getMessages('chat')).messages)).toEqual(hashes(msgs.slice(0, 4)));
    w.server.topics.delete('chat');
    expect(hashes((await w.space.getMessages('chat', { from: 1001, to: 1002 })).messages)).toEqual(hashes(msgs.slice(1, 3)));

    // A restarted client (same store): the list skips one, which is filled by hash
    w.server.topics.set('chat', [msgs[5]]);
    w.server.serveByHash(msgs[4]);
    expect(hashes((await w.mk().getMessages('chat', { from: 1005 })).messages)).toEqual([msgs[5].message_hash]);
    expect((await w.store.getHead(w.spaceId, 'chat'))!.message_hash).toBe(msgs[5].message_hash);
    expect(await w.store.getMessage(w.spaceId, 'chat', msgs[4].message_hash)).not.toBeNull();
  });

  it('older history is cached only when it links to the oldest cached message', async () => {
    const w = await cacheWorld();
    const msgs = await chainOf(w.spaceId, w.owner, 6, headOf(w.state));
    w.server.topics.set('chat', msgs);
    await w.space.getMessages('chat', { from: 1003 });
    expect(hashes((await w.space.getMessages('chat', { from: 1000, to: 1001 })).messages)).toEqual(hashes(msgs.slice(0, 2)));
    expect(await w.store.getMessage(w.spaceId, 'chat', msgs[0].message_hash)).toBeNull();
    expect(hashes((await w.space.getMessages('chat', { from: 1002, to: 1002 })).messages)).toEqual([msgs[2].message_hash]);
    expect(await w.store.getMessage(w.spaceId, 'chat', msgs[2].message_hash)).not.toBeNull();
    expect((await w.store.getHead(w.spaceId, 'chat'))!.message_hash).toBe(msgs[5].message_hash);
  });

  it('getMessage proven reads anchor Space without inventing a durable head', async () => {
    const w = await cacheWorld();
    const [m0, m1, m2] = await chainOf(w.spaceId, w.owner, 3, headOf(w.state));
    w.server.serveByHash(m0, m1, m2);
    await w.space.getMessage('chat', m1.message_hash); // initial midchain row anchors Space only
    expect(await w.store.getMessage(w.spaceId, 'chat', m1.message_hash)).toBeNull();
    await w.space.getMessage('chat', m0.message_hash); // older ancestor: no backward move or durable write
    await w.space.getMessage('chat', m2.message_hash); // proven descendant: Space advances, cacheability is independent
    await w.space.getMessage('chat', m1.message_hash); // older replay: no backward move
    expect(await w.store.getHead(w.spaceId, 'chat')).toBeNull();
    expect(await w.store.getMessage(w.spaceId, 'chat', m0.message_hash)).toBeNull();
    expect(await w.store.getMessage(w.spaceId, 'chat', m1.message_hash)).toBeNull();
    expect(await w.store.getMessage(w.spaceId, 'chat', m2.message_hash)).toBeNull();
  });

  it('handleIncomingMessage rejects a genesis mid-chain without a local store too', async () => {
    const w = await cacheWorld();
    const space = w.mk(undefined);
    const [m0, m1] = await chainOf(w.spaceId, w.owner, 2, headOf(w.state));
    const fork = await makeSignedMessage(w.spaceId, 'chat', 'chat.text', null, 'fork', w.owner, {
      serverTimestamp: 5000,
      stateHead: headOf(w.state),
    });
    await space.handleIncomingMessage(m0);
    await space.handleIncomingMessage(m1);
    await space.handleIncomingMessage(m1); // a repeat is fine
    await expect(space.handleIncomingMessage(fork)).rejects.toThrow(/new chain/);
  });

  it('handleIncomingMessage fills gaps and caches honest messages, but never state', async () => {
    const w = await cacheWorld();
    const [m0, m1, m2, m3] = await chainOf(w.spaceId, w.owner, 4, headOf(w.state));
    w.server.topics.set('chat', [m0]);
    await w.space.getMessages('chat');
    w.server.serveByHash(m1);

    // Keep accepted live arrivals increasing across topics: this state entry is
    // timestamped 101, before the chat messages at 1002 and 1003.
    const s = await w.state.setJson('profiles/b', 1, w.owner);
    await w.space.handleIncomingMessage(s);
    await w.space.handleIncomingMessage(m2);
    await w.space.handleIncomingMessage(m2);
    await w.space.handleIncomingMessage(m3);
    expect((await w.store.getHead(w.spaceId, 'chat'))!.message_hash).toBe(m3.message_hash);
    expect(await w.store.getMessage(w.spaceId, 'chat', m1.message_hash)).not.toBeNull();

    // Deliberately unknown state genesis: state_head equals prev_hash, but the
    // message is not in the verified chain and must not be cached.
    const notInChain = await makeSignedMessage(w.spaceId, 'state', 'profiles/c', null, '1', w.owner, {
      serverTimestamp: 77_777,
      stateHead: null,
    });
    await expect(w.space.handleIncomingMessage(notInChain)).rejects.toThrow(ChainError);
    expect(await w.store.getMessage(w.spaceId, 'state', notInChain.message_hash)).toBeNull();
  });
});

describe('M9: removal disables; only "enabled": true is active', () => {
  const PROFILE = { op: 'write', path: 'state/profiles/{self}' };

  async function m9World() {
    const owner = await generateKeyPair();
    const spaceId = toSpaceId(owner.publicKey);
    const s = new StateChain(spaceId);
    return { owner, spaceId, s };
  }

  async function invitation(s: StateChain, owner: KeyPair): Promise<KeyPair> {
    const inv = await generateKeyPair();
    const t = toToolId(inv.publicKey);
    await s.setJson(`auth/tools/${t}`, { tool_id: t, enabled: true }, owner);
    await s.setJson(`auth/tools/${t}/rights/add`, { op: 'create', path: 'state/auth/users/{any}' }, owner);
    await s.setJson(`auth/tools/${t}/rights/role`, { op: 'create', path: 'state/auth/users/{any}/roles/user' }, owner);
    return inv;
  }

  const records: Array<[string, Record<string, unknown>]> = [
    ['false', { enabled: false }],
    ['missing', {}],
    ['string', { enabled: 'true' }],
    ['one', { enabled: 1 }],
    ['null', { enabled: null }],
  ];
  for (const [label, record] of records) {
    it(`a user whose enabled is ${label} cannot write`, async () => {
      const { owner, spaceId, s } = await m9World();
      const alice = await generateKeyPair();
      const a = toUserId(alice.publicKey);
      await s.register(owner, alice, { p: PROFILE });
      await s.setJson(`profiles/${a}`, 1, alice);
      await s.setJson(`auth/users/${a}`, { user_id: a, ...record }, owner);
      const replay = await replayAll(spaceId, s.messages);
      expect(isActiveMember(replay.view(), spaceId, a)).toBe(false);
      await s.setJson(`profiles/${a}`, 2, alice);
      await expect(replayAll(spaceId, s.messages)).rejects.toThrow(/active member/);
    });
  }

  it('an invitation cannot re-enable a disabled user', async () => {
    const { owner, spaceId, s } = await m9World();
    const inv = await invitation(s, owner);
    const b = toUserId((await generateKeyPair()).publicKey);
    await s.setJson(`auth/users/${b}`, { user_id: b, enabled: true }, inv, { asTool: true });
    await s.setJson(`auth/users/${b}`, { user_id: b, enabled: false }, owner);
    await replayAll(spaceId, s.messages);
    await s.setJson(`auth/users/${b}`, { user_id: b, enabled: true }, inv, { asTool: true });
    await expect(replayAll(spaceId, s.messages)).rejects.toThrow(/no modify permission/);
  });

  it('a deleted user can be re-created with create rights (accepted risk)', async () => {
    const { owner, spaceId, s } = await m9World();
    const inv = await invitation(s, owner);
    const b = toUserId((await generateKeyPair()).publicKey);
    await s.setJson(`auth/users/${b}`, { user_id: b, enabled: true }, inv, { asTool: true });
    await s.add(`auth/users/${b}`, '', owner);
    await s.setJson(`auth/users/${b}`, { user_id: b, enabled: true }, inv, { asTool: true });
    const replay = await replayAll(spaceId, s.messages);
    expect(isActiveMember(replay.view(), spaceId, b)).toBe(true);
  });

  /** A Space whose state writes and syncState are recorded instead of sent. */
  async function recordingSpace(entries: Record<string, unknown>) {
    const owner = await generateKeyPair();
    const space = new Space({
      spaceId: toSpaceId(owner.publicKey), keyPair: owner, symmetricRoot: new Uint8Array(32), baseUrl: 'https://x',
      fetch: (async () => json(500, {})) as typeof fetch,
    });
    const log: unknown[][] = [];
    const msgs = new Map<string, Message>(Object.entries(entries).map(([path, v]) => [path, {
      message_hash: path, topic_id: 'state', type: path, prev_hash: null, state_head: null, sender: 'U', signature: '', server_timestamp: 1,
      data: encodeBase64(new TextEncoder().encode(JSON.stringify(v))),
    }]));
    const view = {
      get: (p: string) => msgs.get(p) ?? null,
      list: (prefix: string) => [...msgs.keys()].filter((p) => p.startsWith(prefix)).sort().map((p) => msgs.get(p)!),
    };
    space.setPlaintextState = (async (path: string, data: Uint8Array) => {
      const text = new TextDecoder().decode(data);
      log.push(['set', path, text === '' ? '' : JSON.parse(text)]);
      return { message_hash: 'h', server_timestamp: 1 };
    }) as typeof space.setPlaintextState;
    space.syncState = (async () => {
      log.push(['sync']);
      return { view: () => view };
    }) as unknown as typeof space.syncState;
    return { space, log };
  }

  it('createUser, createTool and createInvitation write enabled: true', async () => {
    const { space, log } = await recordingSpace({});
    await space.createUser(toUserId((await generateKeyPair()).publicKey), 'd');
    await space.createTool('t');
    await space.createInvitation();
    const registrations = log.filter((e) => e[0] === 'set' && (e[1] as string).split('/').length === 3);
    expect(registrations.map((e) => (e[1] as string).split('/')[1])).toEqual(['users', 'tools', 'tools']);
    expect(registrations.every((e) => (e[2] as { enabled: unknown }).enabled === true)).toBe(true);
  });

  for (const purge of [false, true]) {
    it(`removeUser disables first${purge ? ', then purges rights and roles' : ''}`, async () => {
      const a = toUserId((await generateKeyPair()).publicKey);
      const { space, log } = await recordingSpace({
        [`auth/users/${a}`]: { user_id: a, enabled: true },
        [`auth/users/${a}/rights/chat`]: { op: 'write', path: 'topics/chat/{...}' },
        [`auth/users/${a}/roles/user`]: { user_id: a, role_id: 'user' },
        'auth/users/Uother/rights/chat': { op: 'write', path: 'topics/chat/{...}' },
      });
      await space.removeUser(a, { purge });
      const expected: unknown[][] = [['set', `auth/users/${a}`, { user_id: a, enabled: false }]];
      if (purge) {
        expected.push(['sync'], ['set', `auth/users/${a}/rights/chat`, ''], ['set', `auth/users/${a}/roles/user`, '']);
      }
      expect(log).toEqual(expected);
    });

    it(`removeTool disables first${purge ? ', then purges rights' : ''}`, async () => {
      const t = toToolId((await generateKeyPair()).publicKey);
      const { space, log } = await recordingSpace({
        [`auth/tools/${t}/rights/add`]: { op: 'create', path: 'state/auth/users/{any}' },
      });
      await space.removeTool(t, { purge });
      const expected: unknown[][] = [['set', `auth/tools/${t}`, { tool_id: t, enabled: false }]];
      if (purge) expected.push(['sync'], ['set', `auth/tools/${t}/rights/add`, '']);
      expect(log).toEqual(expected);
    });
  }
});
