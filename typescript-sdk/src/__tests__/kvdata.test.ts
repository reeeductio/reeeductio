/**
 * Client-side verification of key-value data entries.
 *
 * The server stores data entries but must not be trusted to return the right
 * one. Every entry is signed over space_id|path|data|signed_at|state_head, and
 * the client verifies that signature against the space and path it asked for. These tests
 * run against an in-memory fake of the /data endpoints that can be told to
 * misbehave: serve one path's entry for another, serve another space's entry,
 * or alter fields.
 */
import { afterEach, describe, it, expect, vi } from 'vitest';
import { Space } from '../client.js';
import { generateKeyPair, toSpaceId, toUserId, encodeBase64 } from '../crypto.js';
import {
  AuthorizationError,
  ChainConflictError,
  StateHeadConflictError,
  SignatureError,
  ValidationError,
  UnauthorizedWriteError,
} from '../exceptions.js';
import { verifyDataEntry, computeDataSignature, setData } from '../kvdata.js';
import { verifyMessage } from '../messages.js';
import type { DataEntry, KeyPair, Message } from '../types.js';
import { makeSignedMessage, selectMessages, StateChain } from './messageFixtures.js';

const BASE_URL = 'https://fake-backend';

afterEach(() => {
  vi.restoreAllMocks();
});

type Key = string; // `${spaceId}|${path}`

type DataPut = Record<string, unknown> & {
  data: string;
  signature: string;
  signed_by: string;
  signed_at: number;
  state_head: string | null;
};

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

class FakeDataServer {
  entries = new Map<Key, Record<string, unknown>>();
  /** requested key -> key actually served */
  redirects = new Map<Key, Key>();
  /** requested key -> field overrides applied to the served entry */
  tamper = new Map<Key, Record<string, unknown>>();
  /** State chain served at topics/state/messages, if any */
  state: StateChain | null = null;
  /** Every request, including requests which must not happen during validation. */
  requests: { url: string; method: string }[] = [];
  /** Signed PUT bodies, including bodies which receive an error response. */
  puts: DataPut[] = [];
  /** Optional status for each PUT; an omitted status means success. */
  putStatuses: number[] = [];
  /** Error detail used for 409 PUT responses. */
  putConflictError = 'State head conflict';
  /** Runs after recording a PUT and before choosing its response. */
  onPut: ((body: DataPut, attempt: number) => void | Promise<void>) | null = null;
  /** State list queries, used to prove that every retry really re-synchronizes. */
  stateRequests: { from: string | null; to: string | null; limit: string | null }[] = [];
  /** A validly signed but dishonest answer to the removed reverse-head query. */
  reverseHead: Message | null = null;
  reverseHeadRequests = 0;

  fetch = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input.toString());
    const method = init?.method ?? 'GET';
    const parts = url.pathname.replace(/^\//, '').split('/');
    this.requests.push({ url: url.toString(), method });

    if (parts[2] === 'auth' && parts[3] === 'challenge') {
      return jsonResponse(200, { challenge: encodeBase64(new Uint8Array(32).fill(1)), expires_at: Date.now() + 60_000 });
    }
    if (parts[2] === 'auth' && parts[3] === 'verify') {
      return jsonResponse(200, { token: 'mock-token', expires_at: Date.now() + 3_600_000 });
    }
    if (parts[2] === 'topics' && method === 'GET') {
      if (parts[3] === 'state') {
        const from = url.searchParams.get('from');
        const to = url.searchParams.get('to');
        this.stateRequests.push({ from, to, limit: url.searchParams.get('limit') });
        // This is the old fetchStateHead query. A malicious server can answer
        // it with any correctly signed message, without extending the honest chain.
        if (this.reverseHead !== null && from !== null && to !== null && Number(from) > Number(to)) {
          this.reverseHeadRequests++;
          return jsonResponse(200, { messages: [this.reverseHead], has_more: false });
        }
      }
      return jsonResponse(200, { messages: selectMessages(this.state?.messages ?? [], url.searchParams), has_more: false });
    }
    if (parts[0] !== 'spaces' || parts[2] !== 'data') {
      throw new Error(`unexpected request ${url.pathname}`);
    }

    const key = `${parts[1]}|${parts.slice(3).join('/')}`;
    if (method === 'PUT') {
      const body = JSON.parse(init!.body as string) as DataPut;
      this.puts.push(body);
      await this.onPut?.(body, this.puts.length);
      const status = this.putStatuses[this.puts.length - 1] ?? 200;
      if (status !== 200) {
        return jsonResponse(status, { error: status === 409 ? this.putConflictError : 'Write rejected' });
      }
      this.entries.set(key, body);
      return jsonResponse(200, { path: parts.slice(3).join('/'), signed_at: body.signed_at });
    }
    const served = this.redirects.get(key) ?? key;
    const entry = this.entries.get(served);
    if (!entry) return jsonResponse(404, { error: 'not found' });
    return jsonResponse(200, { ...entry, ...(this.tamper.get(key) ?? {}) });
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

function headOf(state: StateChain): string | null {
  return state.messages[state.messages.length - 1]?.message_hash ?? null;
}

/** A member with a real signed registration and non-expiring data-write right. */
async function setupDataWriter() {
  const { server, owner, spaceId } = await setup();
  const writer = await generateKeyPair();
  await addMembers(server, owner, writer);
  const space = makeSpace(server, writer, spaceId);
  return { server, owner, writer, spaceId, space, state: server.state! };
}

function lowLevelSetData(
  server: FakeDataServer,
  spaceId: string,
  signer: KeyPair,
  stateHead?: string | null,
  headProvider?: () => Promise<string | null>
) {
  return setData(
    server.fetch,
    BASE_URL,
    't',
    spaceId,
    'notes/a',
    new Uint8Array([1]),
    toUserId(signer.publicKey),
    signer.privateKey,
    stateHead,
    headProvider
  );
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

  describe('data-head write API', () => {
    describe('setData validation and explicit CAS anchors', () => {
      it('rejects an omitted head specification before any fetch', async () => {
        const { server, owner, spaceId } = await setup();

        await expect(lowLevelSetData(server, spaceId, owner)).rejects.toThrow(ValidationError);
        expect(server.requests).toHaveLength(0);
        expect(server.puts).toHaveLength(0);
      });

      it('rejects both an explicit head and a provider before any fetch or provider call', async () => {
        const { server, owner, spaceId } = await setup();
        const provider = vi.fn(async () => null);

        await expect(lowLevelSetData(server, spaceId, owner, null, provider)).rejects.toThrow(ValidationError);
        expect(provider).not.toHaveBeenCalled();
        expect(server.requests).toHaveLength(0);
        expect(server.puts).toHaveLength(0);
      });

      it('rejects malformed, wrongly typed, and non-canonical explicit anchors before I/O', async () => {
        const { server, owner, spaceId } = await setup();
        const state = new StateChain(spaceId);
        const message = await state.add('profiles/a', 'a', owner);
        const badAnchors = [
          'not-a-message-id',
          toUserId(owner.publicKey),
          `${message.message_hash}=`,
        ];

        for (const anchor of badAnchors) {
          await expect(lowLevelSetData(server, spaceId, owner, anchor)).rejects.toThrow(ValidationError);
        }
        expect(server.requests).toHaveLength(0);
        expect(server.puts).toHaveLength(0);
      });

      for (const anchorKind of ['hash', 'null'] as const) {
        it(`accepts an explicit ${anchorKind} CAS anchor with one signing and one PUT`, async () => {
          const { server, owner, spaceId } = await setup();
          const state = new StateChain(spaceId);
          const message = await state.add('profiles/a', 'a', owner);
          server.state = state;
          const anchor = anchorKind === 'hash' ? message.message_hash : null;
          const signedAt = 1_700_000_000_000;
          const now = vi.spyOn(Date, 'now').mockReturnValue(signedAt);

          await expect(lowLevelSetData(server, spaceId, owner, anchor)).resolves.toEqual({
            path: 'notes/a',
            signed_at: signedAt,
          });

          expect(now).toHaveBeenCalledTimes(1);
          expect(server.puts).toHaveLength(1);
          expect(server.puts[0].state_head).toBe(anchor);
          const expectedSignature = encodeBase64(await computeDataSignature(
            spaceId,
            'notes/a',
            new Uint8Array([1]),
            signedAt,
            owner.privateKey,
            anchor
          ));
          expect(server.puts[0].signature).toBe(expectedSignature);
          await expect(verifyDataEntry(spaceId, 'notes/a', server.puts[0])).resolves.toBeUndefined();
        });

        it(`does not retry an explicit ${anchorKind} CAS anchor after a 409`, async () => {
          const { server, owner, spaceId } = await setup();
          const state = new StateChain(spaceId);
          const message = await state.add('profiles/a', 'a', owner);
          server.state = state;
          const anchor = anchorKind === 'hash' ? message.message_hash : null;
          const now = vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
          server.putConflictError = 'State head conflict: stale anchor';
          server.putStatuses = [409];

          const error = await lowLevelSetData(server, spaceId, owner, anchor).catch((e) => e);

          expect(error.constructor).toBe(StateHeadConflictError);
          expect(error).toBeInstanceOf(ChainConflictError);
          expect(now).toHaveBeenCalledTimes(1);
          expect(server.puts).toHaveLength(1);
          expect(server.requests.filter((request) => request.method === 'PUT')).toHaveLength(1);
          expect(server.puts[0].state_head).toBe(anchor);
        });
      }
    });

    describe('verified head provider', () => {
      it('calls the provider afresh and stops after four conflict attempts', async () => {
        const { server, owner, spaceId } = await setup();
        const state = new StateChain(spaceId);
        await state.add('profiles/a', 'a', owner);
        server.state = state;
        const provider = vi.fn(async () => headOf(state));
        server.putConflictError = 'State head conflict: stale anchor';
        server.putStatuses = [409, 409, 409, 409];
        const firstSignedAt = 1_700_000_000_000;
        let signedAt = firstSignedAt;
        vi.spyOn(Date, 'now').mockImplementation(() => signedAt++);

        const error = await lowLevelSetData(server, spaceId, owner, undefined, provider).catch((e) => e);

        expect(error.constructor).toBe(StateHeadConflictError);
        expect(error).toBeInstanceOf(ChainConflictError);
        expect(provider).toHaveBeenCalledTimes(4);
        expect(server.puts).toHaveLength(4);
        expect(server.puts.map((body) => body.signed_at)).toEqual([
          firstSignedAt,
          firstSignedAt + 1,
          firstSignedAt + 2,
          firstSignedAt + 3,
        ]);
        expect(new Set(server.puts.map((body) => body.signature)).size).toBe(4);
      });

      it.each([
        ['generic', 'Chain conflict'],
        ['unknown', 'Unknown data conflict'],
        ['path', 'Data path conflict'],
        ['replay', 'Data replay conflict'],
        ['operation', 'Data operation conflict'],
        ['misleading path', 'Data path conflict: State head conflict was not the cause'],
        ['misleading operation', 'Data operation conflict: state_head is unchanged'],
        ['similar prefix', 'State head conflictish'],
      ])('keeps %s data 409 as base ChainConflictError without retrying explicit CAS', async (_label, detail) => {
        const { server, owner, spaceId } = await setup();
        server.putConflictError = detail;
        server.putStatuses = [409];

        const error = await lowLevelSetData(server, spaceId, owner, null).catch((e) => e);

        expect(error.constructor).toBe(ChainConflictError);
        expect(error).toBeInstanceOf(ChainConflictError);
        expect(server.puts).toHaveLength(1);
      });

      it('preserves automatic retries for generic base data conflicts', async () => {
        const { server, owner, spaceId } = await setup();
        server.putConflictError = 'Chain conflict';
        server.putStatuses = [409];
        const provider = vi.fn(async () => null);

        const result = await lowLevelSetData(server, spaceId, owner, undefined, provider);

        expect(result.path).toBe('notes/a');
        expect(provider).toHaveBeenCalledTimes(2);
        expect(server.puts).toHaveLength(2);
      });

      it('does not retry a non-conflict error', async () => {
        const { server, owner, spaceId } = await setup();
        const provider = vi.fn(async () => null);
        server.putStatuses = [403];

        const error = await lowLevelSetData(server, spaceId, owner, undefined, provider).catch((e) => e);

        expect(error).toBeInstanceOf(AuthorizationError);
        expect(provider).toHaveBeenCalledTimes(1);
        expect(server.puts).toHaveLength(1);
      });

      it('rejects a malformed provider result before signing or I/O', async () => {
        const { server, owner, spaceId } = await setup();
        const provider = vi.fn(async () => 'not-a-message-id');
        const now = vi.spyOn(Date, 'now');

        await expect(lowLevelSetData(server, spaceId, owner, undefined, provider)).rejects.toThrow(ValidationError);
        expect(provider).toHaveBeenCalledTimes(1);
        expect(now).not.toHaveBeenCalled();
        expect(server.requests).toHaveLength(0);
        expect(server.puts).toHaveLength(0);
      });
    });

    it('re-synchronizes a real StateChain and re-signs with the current head after a 409', async () => {
      const { server, owner, space, spaceId, state } = await setupDataWriter();
      const initialHead = headOf(state)!;
      const initialTimestamp = state.messages[state.messages.length - 1].server_timestamp;
      await space.authenticate();
      const baseTime = Date.now();
      let now = baseTime + 1000;
      vi.spyOn(Date, 'now').mockImplementation(() => now);
      const syncSpy = vi.spyOn(space, 'syncState');
      server.putStatuses = [409];
      server.onPut = async (_body, attempt) => {
        if (attempt === 1) {
          // A racing honest writer advances the real chain before the conflict.
          await state.setJson('profiles/racing-writer', { value: 1 }, owner);
          now += 1000;
        }
      };

      await space.setPlaintextData('notes/a', new Uint8Array([1]));

      const currentHead = headOf(state)!;
      expect(currentHead).not.toBe(initialHead);
      expect(server.puts.map((body) => body.state_head)).toEqual([initialHead, currentHead]);
      expect(server.puts.map((body) => body.signed_at)).toEqual([baseTime + 1000, baseTime + 2000]);
      expect(new Set(server.puts.map((body) => body.signature)).size).toBe(2);
      // The high-level provider calls syncState again after the conflict.
      expect(syncSpy).toHaveBeenCalledTimes(2);
      expect(server.stateRequests).toHaveLength(2);
      expect(server.stateRequests[0].from).toBe('0');
      expect(server.stateRequests[1].from).toBe(String(initialTimestamp));
      for (const body of server.puts) {
        await expect(verifyDataEntry(spaceId, 'notes/a', body)).resolves.toBeUndefined();
      }
    });

    for (const offeredKind of ['unknown', 'forked', 'historical'] as const) {
      it(`ignores a validly signed ${offeredKind} reverse-head answer during an automatic write`, async () => {
        const { server, owner, space, spaceId, state } = await setupDataWriter();
        const honestHead = headOf(state)!;
        let offered: Message;
        if (offeredKind === 'historical') {
          offered = state.messages[0];
        } else if (offeredKind === 'unknown') {
          const previous = state.messages[state.messages.length - 1];
          offered = await makeSignedMessage(
            spaceId,
            'state',
            'profiles/unknown',
            previous.message_hash,
            'unknown',
            owner,
            { serverTimestamp: previous.server_timestamp + 1000 }
          );
        } else {
          const branchBase = state.messages[0];
          offered = await makeSignedMessage(
            spaceId,
            'state',
            'profiles/fork',
            branchBase.message_hash,
            'fork',
            owner,
            { serverTimestamp: branchBase.server_timestamp + 1 }
          );
        }
        // The old endpoint verified only this message's signature/hash, not
        // membership in the synchronised chain. Keep that attack realistic.
        await expect(verifyMessage(spaceId, offered, { topicId: 'state' })).resolves.toBeUndefined();
        server.reverseHead = offered;

        await space.setPlaintextData('notes/a', new Uint8Array([1]));

        expect(server.reverseHeadRequests).toBe(0);
        expect(server.puts).toHaveLength(1);
        expect(server.puts[0].state_head).toBe(honestHead);
        expect(server.puts[0].state_head).not.toBe(offered.message_hash);
        await expect(verifyDataEntry(spaceId, 'notes/a', server.puts[0])).resolves.toBeUndefined();
      });
    }
  });
});
