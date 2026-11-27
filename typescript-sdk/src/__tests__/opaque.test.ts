/**
 * Unit tests for OPAQUE registration, password change, and enableOpaque.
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
} from '../crypto.js';
import { computeDataSignature } from '../kvdata.js';
import { performOpaqueLogin, OPAQUE_USER_ROLE_ID, OPAQUE_USER_CAP_ID, OPAQUE_USER_MODIFY_CAP_ID } from '../opaque.js';
import { OpaqueError } from '../exceptions.js';
import type { KeyPair } from '../types.js';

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
}

/**
 * Fake backend for the OPAQUE endpoints and the /data PUT for opaque records.
 * The bearer token is the caller's user ID.
 */
function createFakeServer(spaceId: string) {
  const serverSetup = opaque.server.createSetup();
  const records = new Map<string, StoredRecord>();
  const loginStates = new Map<string, string>();
  const putBodies: Array<{ path: string; body: StoredRecord }> = [];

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
      putBodies.push({ path: path.slice('data/'.length), body });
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

  return { fetchFn, records, putBodies };
}

function makeSpace(
  spaceId: string,
  keyPair: KeyPair,
  symmetricRoot: Uint8Array,
  fetchFn: typeof fetch
): Space {
  const space = new Space({ spaceId, keyPair, symmetricRoot, baseUrl: BASE_URL, fetch: fetchFn });
  // Bearer token = caller's user ID, so the fake server can identify the caller
  vi.spyOn(space.auth, 'getToken').mockResolvedValue(space.getUserId());
  return space;
}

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

    // Ed25519 signatures are deterministic, so the signature must equal one
    // computed with the user's own private key over the same inputs.
    const data = decodeBase64(body.data);
    const expectedSig = await computeDataSignature(
      spaceId, path, data, body.signed_at, keyPair.privateKey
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
    const server = createFakeServer(spaceId);
    const space = makeSpace(spaceId, keyPair, symmetricRoot, server.fetchFn);

    const username = 'alice';
    await space.opaqueRegister(username, 'old-password');
    const result = await space.changeOpaquePassword(username, 'new-password');

    expect(result.username).toBe(username);
    expect(result.publicKey).toBe(toUserId(keyPair.publicKey));
    expect(server.putBodies).toHaveLength(2);
    expect(server.putBodies[1].body.signed_by).toBe(toUserId(keyPair.publicKey));

    const recovered = await performOpaqueLogin({
      fetchFn: server.fetchFn, baseUrl: BASE_URL, spaceId, username, password: 'new-password',
    });
    expect(recovered.privateKey).toEqual(keyPair.privateKey);
    expect(recovered.symmetricRoot).toEqual(symmetricRoot);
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
    const attacker = makeSpace(spaceId, await generateKeyPair(), new Uint8Array(32).fill(2), server.fetchFn);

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
