/**
 * Client-side verification of key-value data entries.
 *
 * The server stores data entries but must not be trusted to return the right
 * one. Every entry is signed over space_id|path|data|signed_at, and the client
 * verifies that signature against the space and path it asked for. These tests
 * run against an in-memory fake of the /data endpoints that can be told to
 * misbehave: serve one path's entry for another, serve another space's entry,
 * or alter fields.
 */
import { describe, it, expect } from 'vitest';
import { Space } from '../client.js';
import { generateKeyPair, toSpaceId, encodeBase64 } from '../crypto.js';
import { SignatureError, ValidationError, UnauthorizedWriteError } from '../exceptions.js';
import { verifyDataEntry, computeDataSignature } from '../kvdata.js';
import type { DataEntry, KeyPair } from '../types.js';
import { makeSignedMessage, selectMessages, StateChain } from './messageFixtures.js';

const BASE_URL = 'https://fake-backend';

type Key = string; // `${spaceId}|${path}`

class FakeDataServer {
  entries = new Map<Key, Record<string, unknown>>();
  /** requested key -> key actually served */
  redirects = new Map<Key, Key>();
  /** requested key -> field overrides applied to the served entry */
  tamper = new Map<Key, Record<string, unknown>>();
  /** State chain served at topics/state/messages, if any */
  state: StateChain | null = null;

  fetch = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input.toString());
    const parts = url.pathname.replace(/^\//, '').split('/');
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

    if (parts[2] === 'auth' && parts[3] === 'challenge') {
      return json(200, { challenge: encodeBase64(new Uint8Array(32).fill(1)), expires_at: Date.now() + 60_000 });
    }
    if (parts[2] === 'auth' && parts[3] === 'verify') {
      return json(200, { token: 'mock-token', expires_at: Date.now() + 3_600_000 });
    }
    if (parts[2] === 'topics' && (init?.method ?? 'GET') === 'GET') {
      return json(200, { messages: selectMessages(this.state?.messages ?? [], url.searchParams), has_more: false });
    }
    if (parts[0] !== 'spaces' || parts[2] !== 'data') {
      throw new Error(`unexpected request ${url.pathname}`);
    }

    const key = `${parts[1]}|${parts.slice(3).join('/')}`;
    if (init?.method === 'PUT') {
      const body = JSON.parse(init.body as string);
      this.entries.set(key, body);
      return json(200, { path: parts.slice(3).join('/'), signed_at: body.signed_at });
    }
    const served = this.redirects.get(key) ?? key;
    const entry = this.entries.get(served);
    if (!entry) return json(404, { error: 'not found' });
    return json(200, { ...entry, ...(this.tamper.get(key) ?? {}) });
  }) as typeof fetch;

  redirect(spaceId: string, from: string, to: string, toSpace = spaceId) {
    this.redirects.set(`${spaceId}|${from}`, `${toSpace}|${to}`);
  }
}

function makeSpace(
  server: FakeDataServer,
  keyPair: KeyPair,
  spaceId: string,
  userSymmetricKey?: Uint8Array
): Space {
  return new Space({
    spaceId,
    keyPair,
    symmetricRoot: new Uint8Array(32).fill(1),
    userSymmetricKey,
    baseUrl: BASE_URL,
    fetch: server.fetch,
  });
}

const DATA_WRITE = { op: 'write', path: 'data/{...}' };

/** The admin (owner) adds each keypair to the space, with data write rights. */
async function addMembers(server: FakeDataServer, owner: KeyPair, ...members: KeyPair[]) {
  if (!server.state) server.state = new StateChain(toSpaceId(owner.publicKey));
  for (const m of members) await server.state.register(owner, m, { data: DATA_WRITE });
}

async function setup() {
  const server = new FakeDataServer();
  const owner = await generateKeyPair();
  const spaceId = toSpaceId(owner.publicKey);
  return { server, owner, spaceId, space: makeSpace(server, owner, spaceId) };
}

describe('data entry verification', () => {
  describe('honest server', () => {
    it('round-trips plaintext and encrypted data', async () => {
      const { space } = await setup();
      await space.setPlaintextData('profiles/alice', new Uint8Array([1, 2]));
      await space.setEncryptedData('accounts/checking', new Uint8Array([3, 4]));

      expect(await space.getPlaintextData('profiles/alice')).toEqual(new Uint8Array([1, 2]));
      expect(await space.getEncryptedData('accounts/checking')).toEqual(new Uint8Array([3, 4]));
    });

    it('accepts a matching expectedSigner', async () => {
      const { space } = await setup();
      await space.setPlaintextData('profiles/alice', new Uint8Array([1]));
      expect(await space.getPlaintextData('profiles/alice', space.getUserId())).toEqual(new Uint8Array([1]));
    });
  });

  describe('malicious server', () => {
    it('rejects swapped encrypted entries that would otherwise decrypt cleanly', async () => {
      const { server, space, spaceId } = await setup();
      await space.setEncryptedData('accounts/a', new Uint8Array([0xa]));
      await space.setEncryptedData('accounts/b', new Uint8Array([0xb]));
      server.redirect(spaceId, 'accounts/a', 'accounts/b');
      server.redirect(spaceId, 'accounts/b', 'accounts/a');

      await expect(space.getEncryptedData('accounts/a')).rejects.toThrow(SignatureError);
      await expect(space.getEncryptedData('accounts/b')).rejects.toThrow(SignatureError);
    });

    it('rejects swapped plaintext entries', async () => {
      const { server, space, spaceId } = await setup();
      await space.setPlaintextData('profiles/alice', new Uint8Array([1]));
      await space.setPlaintextData('profiles/bob', new Uint8Array([2]));
      server.redirect(spaceId, 'profiles/alice', 'profiles/bob');

      await expect(space.getPlaintextData('profiles/alice')).rejects.toThrow(SignatureError);
    });

    it("rejects another space's entry at the same path", async () => {
      const { server, owner, space, spaceId } = await setup();
      const otherSpaceId = toSpaceId((await generateKeyPair()).publicKey);
      const other = makeSpace(server, owner, otherSpaceId);
      await other.setPlaintextData('settings', new Uint8Array([9]));
      server.redirect(spaceId, 'settings', 'settings', otherSpaceId);

      await expect(space.getPlaintextData('settings')).rejects.toThrow(SignatureError);
    });

    it.each([
      ['data', encodeBase64(new Uint8Array([6, 6, 6]))],
      ['signed_at', 12345],
      ['signature', encodeBase64(new Uint8Array(64))],
      ['signature', 'not base64!!'],
      ['signed_by', 'not-a-typed-id'],
      ['state_head', 'M' + 'A'.repeat(43)],
    ])('rejects an entry with tampered %s', async (field, value) => {
      const { server, space, spaceId } = await setup();
      await space.setPlaintextData('profiles/alice', new Uint8Array([1]));
      server.tamper.set(`${spaceId}|profiles/alice`, { [field]: value });

      await expect(space.getPlaintextData('profiles/alice')).rejects.toThrow(SignatureError);
    });

    it('rejects a value re-signed by a key that is not a member', async () => {
      const { server, space, spaceId } = await setup();
      await space.setPlaintextData('profiles/alice', new Uint8Array([1]));
      const madeUp = makeSpace(server, await generateKeyPair(), spaceId);
      await madeUp.setPlaintextData('profiles/alice', new Uint8Array([6]));
      await expect(space.getPlaintextData('profiles/alice')).rejects.toThrow(UnauthorizedWriteError);
    });

    it('catches a member re-signing a value only when the signer is pinned', async () => {
      const { server, owner, space, spaceId } = await setup();
      await space.setPlaintextData('profiles/alice', new Uint8Array([1]));
      const malloryKp = await generateKeyPair();
      await addMembers(server, owner, malloryKp);
      const mallory = makeSpace(server, malloryKp, spaceId);
      await mallory.setPlaintextData('profiles/alice', new Uint8Array([6]));

      // Signature is valid for this path, so only expectedSigner catches it
      expect(await space.getPlaintextData('profiles/alice')).toEqual(new Uint8Array([6]));
      await expect(space.getPlaintextData('profiles/alice', space.getUserId())).rejects.toThrow(SignatureError);
    });
  });

  describe('user-private data', () => {
    const userKey = new Uint8Array(32).fill(2);

    it('must be signed by this user', async () => {
      const { server, owner, spaceId } = await setup();
      const aliceKp = await generateKeyPair();
      const malloryKp = await generateKeyPair();
      await addMembers(server, owner, aliceKp, malloryKp);
      const alice = makeSpace(server, aliceKp, spaceId, userKey);
      await alice.setEncryptedUserData('notes', new Uint8Array([1]));
      expect(await alice.getEncryptedUserData('notes')).toEqual(new Uint8Array([1]));

      // Another member, allowed to write there, writes into alice's namespace
      const mallory = makeSpace(server, malloryKp, spaceId);
      await mallory.setPlaintextData(`user/${alice.getUserId()}/notes`, new Uint8Array([6]));

      await expect(alice.getEncryptedUserData('notes')).rejects.toThrow(SignatureError);
    });

    it('rejects entries swapped within the namespace', async () => {
      const { server, owner, spaceId } = await setup();
      const aliceKp = await generateKeyPair();
      await addMembers(server, owner, aliceKp);
      const alice = makeSpace(server, aliceKp, spaceId, userKey);
      await alice.setEncryptedUserData('notes', new Uint8Array([1]));
      await alice.setEncryptedUserData('password-hint', new Uint8Array([2]));
      const me = alice.getUserId();
      server.redirect(spaceId, `user/${me}/notes`, `user/${me}/password-hint`);

      await expect(alice.getEncryptedUserData('notes')).rejects.toThrow(SignatureError);
    });
  });

  describe('verifyDataEntry', () => {
    it('matches the signature format of computeDataSignature', async () => {
      const kp = await generateKeyPair();
      const spaceId = toSpaceId(kp.publicKey);
      const data = new Uint8Array([1, 2, 3]);
      const signedAt = 1_700_000_000_000;
      const sig = await computeDataSignature(spaceId, 'a/b', data, signedAt, kp.privateKey);
      const entry = {
        data: encodeBase64(data),
        signature: encodeBase64(sig),
        signed_by: makeSpace(new FakeDataServer(), kp, spaceId).getUserId(),
        signed_at: signedAt,
      };

      await expect(verifyDataEntry(spaceId, 'a/b', entry)).resolves.toBeUndefined();
      await expect(verifyDataEntry(spaceId, 'a/c', entry)).rejects.toThrow(SignatureError);
    });

    const badEntries: [string, Record<string, unknown>][] = [
      ['data as an array', { data: [] }],
      ['data as a number', { data: 1 }],
      ['a non-string signature', { signature: {} }],
      ['a non-string signed_by', { signed_by: 5 }],
      ['a float signed_at', { signed_at: 1.5 }],
      ['a string signed_at', { signed_at: '1700000000000' }],
      ['an unsafe signed_at', { signed_at: 2 ** 60 }],
      ['a non-string state_head', { state_head: 0 }],
    ];
    it.each(badEntries)('rejects an entry with %s (audit H2)', async (_label, changes) => {
      const kp = await generateKeyPair();
      const spaceId = toSpaceId(kp.publicKey);
      const data = new Uint8Array([1]);
      const signedAt = 1_700_000_000_000;
      const sig = await computeDataSignature(spaceId, 'a/b', data, signedAt, kp.privateKey);
      const entry = {
        data: encodeBase64(data),
        signature: encodeBase64(sig),
        signed_by: makeSpace(new FakeDataServer(), kp, spaceId).getUserId(),
        signed_at: signedAt,
        state_head: null,
        ...changes,
      } as unknown as DataEntry;
      await expect(verifyDataEntry(spaceId, 'a/b', entry)).rejects.toThrow(/from the server has/);
    });

    it('getPlaintextData rejects a retyped entry (audit H2)', async () => {
      const { server, space, spaceId, owner } = await setup();
      await addMembers(server, owner);
      await space.setPlaintextData('profiles/alice', new Uint8Array([1]));
      server.tamper.set(`${spaceId}|profiles/alice`, { signed_at: String(Date.now()) });
      await expect(space.getPlaintextData('profiles/alice')).rejects.toThrow(/from the server has/);
    });

    it('SignatureError is a ValidationError', () => {
      expect(new SignatureError('x')).toBeInstanceOf(ValidationError);
    });
  });

  describe('anchoring writes to the state head', () => {
    it('signs the current state head and retries with a fresh one after a 409', async () => {
      const owner = await generateKeyPair();
      const spaceId = toSpaceId(owner.publicKey);
      const m0 = await makeSignedMessage(spaceId, 'state', 'profiles/a', null, 'a', owner, { serverTimestamp: 1 });
      const m1 = await makeSignedMessage(spaceId, 'state', 'profiles/b', m0.message_hash, 'b', owner, { serverTimestamp: 2 });
      const heads = [m0, m1];
      const puts: (string | null)[] = [];
      const json = (status: number, body: unknown) =>
        new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

      const fetchFn = (async (input: string | URL | Request, init?: RequestInit) => {
        const route = new URL(input.toString()).pathname.replace(/^\/spaces\/[^/]+\//, '');
        if (route === 'auth/challenge') return json(200, { challenge: encodeBase64(new Uint8Array(32)), expires_at: Date.now() + 60_000 });
        if (route === 'auth/verify') return json(200, { token: 't', expires_at: Date.now() + 3_600_000 });
        if (route.startsWith('topics/state/messages')) return json(200, { messages: [heads.shift()], has_more: false });
        const body = JSON.parse(init!.body as string);
        puts.push(body.state_head);
        if (puts.length === 1) return json(409, { detail: 'State head conflict' });
        return json(200, { path: 'notes/a', signed_at: body.signed_at });
      }) as typeof fetch;

      const space = new Space({
        spaceId, keyPair: owner, symmetricRoot: new Uint8Array(32).fill(1), baseUrl: BASE_URL, fetch: fetchFn,
      });
      await space.setPlaintextData('notes/a', new Uint8Array([1]));
      expect(puts).toEqual([m0.message_hash, m1.message_hash]);
    });
  });
});
