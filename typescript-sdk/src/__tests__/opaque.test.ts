/**
 * Unit tests for OPAQUE credential wrapping, registration, password change,
 * and enableOpaque.
 *
 * Uses an in-process fake server built on @serenity-kit/opaque's server API,
 * mirroring the backend's ownership rule: re-registering a username is only
 * allowed when the existing record's signed_by equals the caller.
 */
import { describe, it, expect, vi } from 'vitest';
import * as opaque from '@serenity-kit/opaque';
import { Space } from '../client.js';
import {
  generateKeyPair,
  toSpaceId,
  toUserId,
  encodeBase64,
  decodeBase64,
  bytesToString,
  concatBytes,
  deriveKey,
  encryptAesGcm,
} from '../crypto.js';
import { computeDataSignature } from '../kvdata.js';
import {
  performOpaqueLogin,
  performOpaqueRegistration,
  wrapCredentials,
  unwrapCredentials,
  OPAQUE_USER_ROLE_ID, OPAQUE_USER_CAP_ID, OPAQUE_USER_MODIFY_CAP_ID } from '../opaque.js';
import { OpaqueError, ValidationError } from '../exceptions.js';
import { StateReplay } from '../replay.js';
import type { KeyPair } from '../types.js';
import { StateChain } from './messageFixtures.js';

const BASE_URL = 'https://api.example.com';

function toUrlSafe(b64: string): string {
  return b64.replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function toStandard(b64: string): string {
  let s = b64.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4 !== 0) s += '=';
  return s;
}

interface StoredRecord {
  data: string;
  signature: string;
  signed_by: string;
  signed_at: number;
  state_head: string | null;
}

/**
 * Fake backend for the OPAQUE endpoints and the /data PUT for opaque records.
 * The bearer token is the caller's user ID.
 */
function createFakeServer(spaceId: string, options: { dataPutConflicts?: number } = {}) {
  const serverSetup = opaque.server.createSetup();
  const records = new Map<string, StoredRecord>();
  const loginStates = new Map<string, string>();
  const putBodies: Array<{ path: string; body: StoredRecord }> = [];
  const putAttempts: Array<{ path: string; body: StoredRecord }> = [];

  const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });

  const ownerConflict = (username: string, caller: string) => {
    const existing = records.get(username);
    return existing !== undefined && existing.signed_by !== caller;
  };

  const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const path = url.slice(`${BASE_URL}/spaces/${spaceId}/`.length);
    const auth = (init?.headers as Record<string, string> | undefined)?.Authorization;
    const caller = auth?.replace(/^Bearer /, '') ?? '';
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    if (path === 'opaque/register/init') {
      if (ownerConflict(body.username, caller)) {
        return json(409, { error: 'Username already registered' });
      }
      const { registrationResponse } = opaque.server.createRegistrationResponse({
        serverSetup,
        userIdentifier: body.username,
        registrationRequest: toUrlSafe(body.registration_request),
      });
      return json(200, { registration_response: toStandard(registrationResponse) });
    }

    if (path === 'opaque/register/finish') {
      if (ownerConflict(body.username, caller)) {
        return json(409, { error: 'Username already registered' });
      }
      // Real server returns the password file; the registration record serves here.
      return json(200, { password_file: body.registration_record });
    }

    if (path.startsWith('data/opaque/users/')) {
      const username = path.slice('data/opaque/users/'.length);
      // Data-layer ownership check (must_be_owner on modify)
      if (body.signed_by !== caller || ownerConflict(username, caller)) {
        return json(403, { error: 'Forbidden' });
      }
      const attempt = { path: path.slice('data/'.length), body: body as StoredRecord };
      putAttempts.push(attempt);
      if (putAttempts.length <= (options.dataPutConflicts ?? 0)) {
        return json(409, { error: 'State head conflict' });
      }
      putBodies.push(attempt);
      records.set(username, body);
      return json(200, { path, signed_at: body.signed_at });
    }

    if (path === 'opaque/login/init') {
      const stored = records.get(body.username);
      const record = stored ? JSON.parse(bytesToString(decodeBase64(stored.data))) : null;
      const { serverLoginState, loginResponse } = opaque.server.startLogin({
        serverSetup,
        userIdentifier: body.username,
        registrationRecord: record ? toUrlSafe(record.password_file) : null,
        startLoginRequest: toUrlSafe(body.credential_request),
      });
      loginStates.set(body.username, serverLoginState);
      return json(200, { credential_response: toStandard(loginResponse) });
    }

    if (path === 'opaque/login/finish') {
      const state = loginStates.get(body.username);
      const stored = records.get(body.username);
      if (!state || !stored) return json(401, { error: 'Login failed' });
      opaque.server.finishLogin({
        serverLoginState: state,
        finishLoginRequest: toUrlSafe(body.credential_finalization),
      });
      const record = JSON.parse(bytesToString(decodeBase64(stored.data)));
      return json(200, {
        encrypted_credentials: record.encrypted_credentials,
        public_key: record.public_key,
      });
    }

    return json(404, { error: `Unhandled path ${path}` });
  });

  return { fetchFn, records, putBodies, putAttempts, serverSetup };
}

function makeSpace(
  spaceId: string,
  keyPair: KeyPair,
  symmetricRoot: Uint8Array,
  fetchFn: typeof fetch,
  userSymmetricKey?: Uint8Array
): Space {
  const space = new Space({
    spaceId, keyPair, symmetricRoot, userSymmetricKey, baseUrl: BASE_URL, fetch: fetchFn,
  });
  // Bearer token = caller's user ID, so the fake server can identify the caller
  vi.spyOn(space.auth, 'getToken').mockResolvedValue(space.getUserId());
  return space;
}

function registrationOptions(
  server: ReturnType<typeof createFakeServer>,
  keyPair: KeyPair,
  spaceId: string
) {
  const signerId = toUserId(keyPair.publicKey);
  return {
    fetchFn: server.fetchFn,
    baseUrl: BASE_URL,
    token: signerId,
    spaceId,
    username: 'alice',
    password: 'pw',
    keyPair,
    symmetricRoot: new Uint8Array(32).fill(4),
    userSymmetricKey: new Uint8Array(32).fill(5),
    signingPrivateKey: keyPair.privateKey,
    signerId,
  };
}

// ============================================================
// Cross-SDK test vectors
// ============================================================
// Fixed inputs shared with python-sdk/tests/test_opaque_credentials.py. The
// blobs below were produced once by each SDK's wrap function (AES-GCM uses a
// random IV, so they are not reproducible, only decryptable). Both SDKs must
// unwrap all three.
const VECTOR_EXPORT_KEY = Uint8Array.from({ length: 64 }, (_, i) => i);
const VECTOR_PRIVATE_KEY = new Uint8Array(32).fill(0x11);
const VECTOR_SYMMETRIC_ROOT = new Uint8Array(32).fill(0x22);
const VECTOR_USER_SYMMETRIC_KEY = new Uint8Array(32).fill(0x33);
/** Wrapped by Python `wrap_credentials` (96-byte plaintext) */
const PYTHON_WRAPPED =
  'Y+6u9BjLxIB5jx0pnAiMjzJHPnlj/iv2x7njIhM2npEhi+DkzpAHFokwR9ZerGCNwrVx5htGBpPZRbNwTLHc/y27M2yUzgEgSGjUmcsTU98i/LPndKenpb7sIBZ/SFIXmhuRX7DsJAGNgAAjMljc0jNe6kVKeunpTI36bw==';
/** Wrapped by TypeScript `wrapCredentials` (96-byte plaintext) */
const TS_WRAPPED =
  'bbjV0uc/8ufXv1/0v//Lsf++nwVzisfkb3GyPuCFxs7BlGH6n17JzlbdmG7ZHgmxx9uCXkwo+8ciGKVunYMpMyqTEoGXUKFFlJClyVSQYHYEeQrTgrdZYlSzuYZkLzpT/3L59vOZibb/dzGhHnYrJH96ZmNktS8wLj8pnw==';
/** Legacy format from older TypeScript SDKs: privateKey || symmetricRoot (64 bytes) */
const LEGACY_TS_WRAPPED =
  'ZAwRtXoWA+s+Ts0XzvsZqHIST+OJir7Vd/23dqmMQ6fRSnDn+Yyk0oKVbYy74a9uNi/B7GJvNpTv5CENTOMBAKsA+S8m+N+xPtn798FH7zjsSau8FG7KvuGvrow=';

describe('credential wrapping', () => {
  it('round-trips privateKey, symmetricRoot and userSymmetricKey (96 bytes)', () => {
    const blob = wrapCredentials(
      VECTOR_EXPORT_KEY, VECTOR_PRIVATE_KEY, VECTOR_SYMMETRIC_ROOT, VECTOR_USER_SYMMETRIC_KEY
    );
    // IV (12) + 96-byte plaintext + tag (16)
    expect(blob.length).toBe(12 + 96 + 16);
    expect(unwrapCredentials(VECTOR_EXPORT_KEY, blob)).toEqual({
      privateKey: VECTOR_PRIVATE_KEY,
      symmetricRoot: VECTOR_SYMMETRIC_ROOT,
      userSymmetricKey: VECTOR_USER_SYMMETRIC_KEY,
    });
  });

  it('unwraps a blob wrapped by the Python SDK', () => {
    expect(unwrapCredentials(VECTOR_EXPORT_KEY, decodeBase64(PYTHON_WRAPPED))).toEqual({
      privateKey: VECTOR_PRIVATE_KEY,
      symmetricRoot: VECTOR_SYMMETRIC_ROOT,
      userSymmetricKey: VECTOR_USER_SYMMETRIC_KEY,
    });
  });

  it('unwraps the TypeScript vector shared with the Python tests', () => {
    expect(unwrapCredentials(VECTOR_EXPORT_KEY, decodeBase64(TS_WRAPPED))).toEqual({
      privateKey: VECTOR_PRIVATE_KEY,
      symmetricRoot: VECTOR_SYMMETRIC_ROOT,
      userSymmetricKey: VECTOR_USER_SYMMETRIC_KEY,
    });
  });

  it('unwraps a legacy 64-byte blob with a null userSymmetricKey', () => {
    expect(unwrapCredentials(VECTOR_EXPORT_KEY, decodeBase64(LEGACY_TS_WRAPPED))).toEqual({
      privateKey: VECTOR_PRIVATE_KEY,
      symmetricRoot: VECTOR_SYMMETRIC_ROOT,
      userSymmetricKey: null,
    });
  });

  it('rejects plaintexts of any other length', () => {
    const wrapKey = deriveKey(VECTOR_EXPORT_KEY, 'reeeductio-credential-wrap');
    const blob = encryptAesGcm(new Uint8Array(32), wrapKey);
    expect(() => unwrapCredentials(VECTOR_EXPORT_KEY, blob)).toThrow(OpaqueError);
    const long = encryptAesGcm(concatBytes(new Uint8Array(96), new Uint8Array(1)), wrapKey);
    expect(() => unwrapCredentials(VECTOR_EXPORT_KEY, long)).toThrow(/96 bytes/);
  });

  it('rejects a wrong export key', () => {
    const wrongKey = new Uint8Array(64).fill(0xff);
    expect(() => unwrapCredentials(wrongKey, decodeBase64(PYTHON_WRAPPED))).toThrow();
  });

  it('requires a 32-byte userSymmetricKey when wrapping', () => {
    expect(() =>
      wrapCredentials(VECTOR_EXPORT_KEY, VECTOR_PRIVATE_KEY, VECTOR_SYMMETRIC_ROOT, new Uint8Array(16))
    ).toThrow(/User symmetric key must be 32 bytes/);
  });
});

describe('OPAQUE registration and login', () => {
  it("stores the Space's userSymmetricKey and recovers it at login", async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const symmetricRoot = new Uint8Array(32).fill(4);
    const userSymmetricKey = new Uint8Array(32).fill(5);
    const server = createFakeServer(spaceId);
    const space = makeSpace(spaceId, keyPair, symmetricRoot, server.fetchFn, userSymmetricKey);

    await space.opaqueRegister('alice', 'pw');

    // This fake serves 404 for the state topic, which is a verified empty chain.
    expect(server.records.get('alice')?.state_head).toBeNull();
    const recovered = await performOpaqueLogin({
      fetchFn: server.fetchFn, baseUrl: BASE_URL, spaceId, username: 'alice', password: 'pw',
    });
    expect(recovered.privateKey).toEqual(keyPair.privateKey);
    expect(recovered.symmetricRoot).toEqual(symmetricRoot);
    expect(recovered.userSymmetricKey).toEqual(userSymmetricKey);
  });

  it('generates and stores a random userSymmetricKey when the Space has none', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const server = createFakeServer(spaceId);
    const space = makeSpace(spaceId, keyPair, new Uint8Array(32).fill(4), server.fetchFn);
    expect(space.userSymmetricKey).toBeNull();

    await space.opaqueRegister('alice', 'pw');
    await space.opaqueRegister('bob', 'pw');

    const login = (username: string) => performOpaqueLogin({
      fetchFn: server.fetchFn, baseUrl: BASE_URL, spaceId, username, password: 'pw',
    });
    const alice = await login('alice');
    const bob = await login('bob');
    expect(alice.userSymmetricKey).toBeInstanceOf(Uint8Array);
    expect(alice.userSymmetricKey).toHaveLength(32);
    expect(alice.userSymmetricKey).not.toEqual(new Uint8Array(32));
    // Each registration without a key gets a fresh one
    expect(bob.userSymmetricKey).not.toEqual(alice.userSymmetricKey);
  });

  it('fromOpaqueLogin returns a Space with userSymmetricKey and user keys', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const symmetricRoot = new Uint8Array(32).fill(4);
    const userSymmetricKey = new Uint8Array(32).fill(6);
    const server = createFakeServer(spaceId);
    const original = makeSpace(spaceId, keyPair, symmetricRoot, server.fetchFn, userSymmetricKey);
    await original.opaqueRegister('alice', 'pw');

    const space = await Space.fromOpaqueLogin({
      baseUrl: BASE_URL, spaceId, username: 'alice', password: 'pw', fetch: server.fetchFn,
    });

    expect(space.userSymmetricKey).toEqual(userSymmetricKey);
    expect(space.userDataKey).toEqual(original.userDataKey);
    expect(space.userMessageKey).toEqual(original.userMessageKey);
    expect(space.userDataKey).not.toBeNull();
  });

  it('fromOpaqueLogin handles a legacy 64-byte record with a null userSymmetricKey', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const symmetricRoot = new Uint8Array(32).fill(4);
    const server = createFakeServer(spaceId);
    const space = makeSpace(spaceId, keyPair, symmetricRoot, server.fetchFn);
    await space.opaqueRegister('alice', 'pw');

    // Rewrite the stored blob in the legacy format the old TS SDK produced,
    // using the export key from an in-process OPAQUE login against the record.
    const stored = server.records.get('alice')!;
    const record = JSON.parse(bytesToString(decodeBase64(stored.data)));
    const clientLogin = opaque.client.startLogin({ password: 'pw' });
    const { loginResponse } = opaque.server.startLogin({
      serverSetup: server.serverSetup,
      userIdentifier: 'alice',
      registrationRecord: toUrlSafe(record.password_file),
      startLoginRequest: clientLogin.startLoginRequest,
    });
    const loginResult = opaque.client.finishLogin({
      password: 'pw', loginResponse, clientLoginState: clientLogin.clientLoginState,
    });
    const exportKey = decodeBase64(toStandard(loginResult!.exportKey));
    const legacyBlob = encryptAesGcm(
      concatBytes(keyPair.privateKey, symmetricRoot),
      deriveKey(exportKey, 'reeeductio-credential-wrap')
    );
    record.encrypted_credentials = encodeBase64(legacyBlob);
    stored.data = encodeBase64(new TextEncoder().encode(JSON.stringify(record)));

    const loggedIn = await Space.fromOpaqueLogin({
      baseUrl: BASE_URL, spaceId, username: 'alice', password: 'pw', fetch: server.fetchFn,
    });
    expect(loggedIn.keyPair.privateKey).toEqual(keyPair.privateKey);
    expect(loggedIn.symmetricRoot).toEqual(symmetricRoot);
    expect(loggedIn.userSymmetricKey).toBeNull();
    expect(loggedIn.userDataKey).toBeNull();
  });
});

describe('OPAQUE verified data heads', () => {
  it('rejects standalone registration with no head specification before any fetch', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const server = createFakeServer(spaceId);

    await expect(
      performOpaqueRegistration(registrationOptions(server, keyPair, spaceId))
    ).rejects.toBeInstanceOf(ValidationError);

    expect(server.fetchFn).not.toHaveBeenCalled();
    expect(server.putAttempts).toHaveLength(0);
  });

  it('rejects both an explicit anchor and a provider before fetch or provider invocation', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const server = createFakeServer(spaceId);
    const headProvider = vi.fn(async () => null);

    await expect(performOpaqueRegistration({
      ...registrationOptions(server, keyPair, spaceId),
      stateHead: null,
      headProvider,
    })).rejects.toBeInstanceOf(ValidationError);

    expect(server.fetchFn).not.toHaveBeenCalled();
    expect(headProvider).not.toHaveBeenCalled();
    expect(server.putAttempts).toHaveLength(0);
  });

  it('stores the non-null head of a real verified StateChain/StateReplay provider', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const server = createFakeServer(spaceId);
    const state = new StateChain(spaceId);
    await state.setJson('profiles/alice', { name: 'Alice' }, keyPair);
    const replay = new StateReplay(spaceId);
    const headProvider = vi.fn(async () => {
      for (const message of state.messages.slice(replay.messages.length)) {
        await replay.apply(message);
      }
      return replay.head;
    });

    await performOpaqueRegistration({
      ...registrationOptions(server, keyPair, spaceId),
      headProvider,
    });

    const expectedHead = state.messages[0].message_hash;
    expect(replay.head).toBe(expectedHead);
    expect(headProvider).toHaveBeenCalledTimes(1);
    const stored = server.records.get('alice')!;
    expect(stored.state_head).not.toBeNull();
    expect(stored.state_head).toBe(expectedHead);
    const expectedSig = await computeDataSignature(
      spaceId,
      'opaque/users/alice',
      decodeBase64(stored.data),
      stored.signed_at,
      keyPair.privateKey,
      expectedHead
    );
    expect(stored.signature).toBe(encodeBase64(expectedSig));
  });

  it('recomputes the timestamp, signature, and verified head after a data PUT conflict', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const server = createFakeServer(spaceId, { dataPutConflicts: 1 });
    const state = new StateChain(spaceId);
    await state.setJson('profiles/alice', { name: 'Alice' }, keyPair);
    await state.setJson('profiles/bob', { name: 'Bob' }, keyPair);
    const replay = new StateReplay(spaceId);

    let now = 0;
    const dateNow = vi.spyOn(Date, 'now').mockImplementation(() => now);
    let providerCalls = 0;
    const headProvider = vi.fn(async () => {
      providerCalls += 1;
      now = providerCalls * 1000;
      // Each attempt verifies the next message, modeling a state sync that
      // observes the chain move on after the first PUT conflicts.
      while (replay.messages.length < providerCalls) {
        await replay.apply(state.messages[replay.messages.length]);
      }
      return replay.head;
    });

    try {
      await performOpaqueRegistration({
        ...registrationOptions(server, keyPair, spaceId),
        headProvider,
      });

      expect(headProvider).toHaveBeenCalledTimes(2);
      expect(server.putAttempts).toHaveLength(2);
      expect(server.putBodies).toHaveLength(1);
      expect(replay.head).toBe(state.messages[1].message_hash);

      for (const [index, attempt] of server.putAttempts.entries()) {
        const expectedHead = state.messages[index].message_hash;
        expect(attempt.path).toBe('opaque/users/alice');
        expect(attempt.body.state_head).toBe(expectedHead);
        expect(attempt.body.signed_at).toBe((index + 1) * 1000);
        const expectedSig = await computeDataSignature(
          spaceId,
          attempt.path,
          decodeBase64(attempt.body.data),
          attempt.body.signed_at,
          keyPair.privateKey,
          expectedHead
        );
        expect(attempt.body.signature).toBe(encodeBase64(expectedSig));
      }
      expect(server.putAttempts[0].body.signature).not.toBe(server.putAttempts[1].body.signature);
      expect(server.records.get('alice')).toEqual(server.putAttempts[1].body);
      expect(server.records.get('alice')?.state_head).toBe(state.messages[1].message_hash);
    } finally {
      dateNow.mockRestore();
    }
  });
});

describe('OPAQUE password change', () => {
  it('signs the OPAQUE record with the registering user own key', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const server = createFakeServer(spaceId);
    const space = makeSpace(spaceId, keyPair, new Uint8Array(32).fill(3), server.fetchFn);

    const username = 'alice';
    await space.opaqueRegister(username, 'pw-1');

    expect(server.putBodies).toHaveLength(1);
    const { path, body } = server.putBodies[0];
    expect(path).toBe(`opaque/users/${username}`);
    expect(body.signed_by).toBe(toUserId(keyPair.publicKey));
    expect(body.state_head).toBeNull();

    // Ed25519 signatures are deterministic, so the signature must equal one
    // computed with the user's own private key over the same inputs, including
    // the verified (here empty) state-head anchor.
    const data = decodeBase64(body.data);
    const expectedSig = await computeDataSignature(
      spaceId, path, data, body.signed_at, keyPair.privateKey, body.state_head
    );
    expect(body.signature).toBe(encodeBase64(expectedSig));

    // The stored record wraps the user's own public key
    const record = JSON.parse(bytesToString(data));
    expect(record.public_key).toBe(toUserId(keyPair.publicKey));
  });

  it('changes the password: new password recovers same keys, old password fails', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const symmetricRoot = new Uint8Array(32).fill(7);
    const userSymmetricKey = new Uint8Array(32).fill(8);
    const server = createFakeServer(spaceId);
    const space = makeSpace(spaceId, keyPair, symmetricRoot, server.fetchFn, userSymmetricKey);

    const username = 'alice';
    await space.opaqueRegister(username, 'old-password');
    const result = await space.changeOpaquePassword(username, 'new-password');

    expect(result.username).toBe(username);
    expect(result.publicKey).toBe(toUserId(keyPair.publicKey));
    expect(server.putBodies).toHaveLength(2);
    expect(server.putBodies[1].body.signed_by).toBe(toUserId(keyPair.publicKey));
    expect(server.putBodies.map(({ body }) => body.state_head)).toEqual([null, null]);

    const recovered = await performOpaqueLogin({
      fetchFn: server.fetchFn, baseUrl: BASE_URL, spaceId, username, password: 'new-password',
    });
    expect(recovered.privateKey).toEqual(keyPair.privateKey);
    expect(recovered.symmetricRoot).toEqual(symmetricRoot);
    expect(recovered.userSymmetricKey).toEqual(userSymmetricKey);
    expect(recovered.publicKey).toBe(toUserId(keyPair.publicKey));

    await expect(
      performOpaqueLogin({
        fetchFn: server.fetchFn, baseUrl: BASE_URL, spaceId, username, password: 'old-password',
      })
    ).rejects.toThrow();
  });

  it('rejects a password change for a username registered by another user', async () => {
    const ownerKeyPair = await generateKeyPair();
    const spaceId = toSpaceId(ownerKeyPair.publicKey);
    const server = createFakeServer(spaceId);
    const owner = makeSpace(spaceId, ownerKeyPair, new Uint8Array(32).fill(1), server.fetchFn);
    const attacker = makeSpace(
      spaceId, await generateKeyPair(), new Uint8Array(32).fill(2), server.fetchFn, new Uint8Array(32).fill(3)
    );

    await owner.opaqueRegister('alice', 'owner-password');

    const attempt = attacker.changeOpaquePassword('alice', 'attacker-password');
    await expect(attempt).rejects.toBeInstanceOf(OpaqueError);
    await expect(
      attacker.changeOpaquePassword('alice', 'attacker-password')
    ).rejects.toThrow(/already registered by another user/);

    // Owner's record is untouched and the owner can still log in
    expect(server.putBodies).toHaveLength(1);
    const recovered = await performOpaqueLogin({
      fetchFn: server.fetchFn, baseUrl: BASE_URL, spaceId, username: 'alice', password: 'owner-password',
    });
    expect(recovered.privateKey).toEqual(ownerKeyPair.privateKey);
  });

  it('re-wraps the same userSymmetricKey recovered at login', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const server = createFakeServer(spaceId);
    // Registered without a user key, so one is generated and stored
    const original = makeSpace(spaceId, keyPair, new Uint8Array(32).fill(7), server.fetchFn);
    await original.opaqueRegister('alice', 'old-password');

    const space = await Space.fromOpaqueLogin({
      baseUrl: BASE_URL, spaceId, username: 'alice', password: 'old-password', fetch: server.fetchFn,
    });
    vi.spyOn(space.auth, 'getToken').mockResolvedValue(space.getUserId());
    const generatedKey = space.userSymmetricKey;
    expect(generatedKey).not.toBeNull();

    await space.changeOpaquePassword('alice', 'new-password');

    const recovered = await performOpaqueLogin({
      fetchFn: server.fetchFn, baseUrl: BASE_URL, spaceId, username: 'alice', password: 'new-password',
    });
    expect(recovered.userSymmetricKey).toEqual(generatedKey);
  });

  it('refuses to change the password when the Space has no userSymmetricKey', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const server = createFakeServer(spaceId);
    const space = makeSpace(spaceId, keyPair, new Uint8Array(32).fill(7), server.fetchFn);
    await space.opaqueRegister('alice', 'old-password');

    await expect(space.changeOpaquePassword('alice', 'new-password')).rejects.toThrow(
      /userSymmetricKey is required/
    );
    // The stored record was not overwritten
    expect(server.putBodies).toHaveLength(1);
  });
});

describe('enableOpaque', () => {
  async function setup(existing: Set<string>) {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const space = new Space({
      spaceId, keyPair, symmetricRoot: new Uint8Array(32).fill(9), baseUrl: BASE_URL, fetch: vi.fn(),
    });
    vi.spyOn(space, 'getPlaintextData').mockResolvedValue(new Uint8Array([1]));
    vi.spyOn(space, 'getPlaintextState').mockImplementation(async (path: string) => {
      if (existing.has(path)) return new Uint8Array([1]);
      throw new Error('not found');
    });
    const createRole = vi.spyOn(space, 'createRole')
      .mockResolvedValue({ message_hash: 'h', server_timestamp: 1 } as never);
    const grant = vi.spyOn(space, 'grantCapabilityToRole')
      .mockResolvedValue({ message_hash: 'h', server_timestamp: 1 } as never);
    return { space, createRole, grant };
  }

  const rolePath = `auth/roles/${OPAQUE_USER_ROLE_ID}`;
  const createCapPath = `${rolePath}/rights/${OPAQUE_USER_CAP_ID}`;
  const modifyCapPath = `${rolePath}/rights/${OPAQUE_USER_MODIFY_CAP_ID}`;

  it('grants both create and modify capabilities to the opaque-user role', async () => {
    const { space, grant } = await setup(new Set());

    const result = await space.enableOpaque();

    expect(result).toEqual({
      serverSetupCreated: false,
      roleCreated: true,
      capabilityCreated: true,
      modifyCapabilityCreated: true,
    });
    expect(OPAQUE_USER_MODIFY_CAP_ID).toBe('cap_modify_opaque_user');
    expect(grant).toHaveBeenCalledTimes(2);
    expect(grant).toHaveBeenNthCalledWith(1, OPAQUE_USER_ROLE_ID, 'cap_create_opaque_user', {
      op: 'create',
      path: 'data/opaque/users/{any}',
    });
    expect(grant).toHaveBeenNthCalledWith(2, OPAQUE_USER_ROLE_ID, 'cap_modify_opaque_user', {
      op: 'modify',
      path: 'data/opaque/users/{any}',
      must_be_owner: true,
    });
  });

  it('adds only the modify capability to a space set up before it existed', async () => {
    const { space, createRole, grant } = await setup(new Set([rolePath, createCapPath]));

    const result = await space.enableOpaque();

    expect(result.roleCreated).toBe(false);
    expect(result.capabilityCreated).toBe(false);
    expect(result.modifyCapabilityCreated).toBe(true);
    expect(createRole).not.toHaveBeenCalled();
    expect(grant).toHaveBeenCalledTimes(1);
    expect(grant).toHaveBeenCalledWith(OPAQUE_USER_ROLE_ID, OPAQUE_USER_MODIFY_CAP_ID, {
      op: 'modify',
      path: 'data/opaque/users/{any}',
      must_be_owner: true,
    });
  });

  it('is idempotent when everything exists', async () => {
    const { space, grant } = await setup(new Set([rolePath, createCapPath, modifyCapPath]));

    const result = await space.enableOpaque();

    expect(result.modifyCapabilityCreated).toBe(false);
    expect(result.capabilityCreated).toBe(false);
    expect(grant).not.toHaveBeenCalled();
  });
});
