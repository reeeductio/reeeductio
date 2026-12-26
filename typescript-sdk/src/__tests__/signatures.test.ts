/**
 * Domain-separated signatures (docs-internal/SIGNATURES.md, AUDIT_2026_11 C1).
 *
 * The vectors below are shared byte-for-byte with backend/tests/test_signatures.py
 * and python-sdk/tests/test_signatures.py. Ed25519 is deterministic, so all
 * three implementations must produce exactly these signatures.
 * Regenerate with:  cd backend && .venv/bin/python tests/test_signatures.py
 */
import { describe, it, expect } from 'vitest';
import * as ed from '@noble/ed25519';
import {
  ALL_LABELS,
  authSigningInput,
  dataSigningInput,
  isCanonicalChallenge,
  messageSigningInput,
  sign,
  spaceRegistrationSigningInput,
  verify,
} from '../signatures.js';
import { AuthSession, AdminAuthSession, signChallenge } from '../auth.js';
import {
  bytesToString,
  decodeBase64,
  decodeUrlSafeBase64,
  encodeBase64,
  signData,
  stringToBytes,
  toSpaceId,
  toUserId,
} from '../crypto.js';
import { computeDataSignature, verifyDataEntry } from '../kvdata.js';
import { computeMessageHash, verifyMessage } from '../messages.js';
import { AuthenticationError, SignatureError } from '../exceptions.js';
import type { DataEntry, Message } from '../types.js';

// --- Cross-codebase test vectors (keep identical in all three suites) -------

const VECTOR_SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
const VECTOR_PUBLIC_KEY_HEX = '03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8';
const VECTOR_SPACE_ID = 'SAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4';
const VECTOR_USER_ID = 'UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4';
const VECTOR_CHALLENGE = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8='; // base64(bytes 32..63)
// computeMessageHash(space, "state", "auth/users/" + user, null, VECTOR_MESSAGE_DATA, user)
const VECTOR_MESSAGE_DATA = 'eyJyb2xlIjoiYWRtaW4ifQ==';
const VECTOR_MESSAGE_HASH = 'MNe4FJD5dTrx-mqKQlF9QxleqxlmdNI3KyZNAbtXg1WN';
const VECTOR_DATA_PATH = 'profiles/alice';
const VECTOR_DATA_B64 = 'aGVsbG8=';
const VECTOR_TIMESTAMP = 1700000000000;

const EXPECTED: Record<string, string> = {
  auth: 'bSvgpGR2ogH1GacOd4Htz7amUNGdEm2ZBPHnpl3+ScGCA1J3GFChqs1N1tjHun49LaYP+KGsgrGRy3IFWDmoAg==',
  message: 'CFrSVDLPtvK4a88u/BhitMaesfxgvC9SAczM5VlkPlzOSjJLrwhfPb9YWwzOsRzxbqbgfCdMMECVtePgL3MMBQ==',
  data: 'GvtbSbF0nQbZ4tz73zShmTyaJvrNo8P9/Grt1reEluVi8GWMsQAqXKuqDBLhtgnsFqvuVNRM+5aZDj3LdRnXBQ==',
  data_null_head: 'SseK+jioSwQGI/zVx2yRrNwWMwDumVnPRsAyWfO3/Pl69kVsRX2/JOWOo8E2zsNOGMjVXb0X5ekmXvQYcFN9DQ==',
  space_registration: '0b0ujlYJp+hqI2mpAq6w+Dqo/8VebmFzsHiQmhhRaZZ5lsU3mF+xNBunsaWsrkbtdu7zNeDCDIcgaBewgqTiDQ==',
};

function vectorInputs(): Record<string, Uint8Array> {
  return {
    auth: authSigningInput(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_CHALLENGE),
    message: messageSigningInput(VECTOR_MESSAGE_HASH),
    data: dataSigningInput(VECTOR_SPACE_ID, VECTOR_DATA_PATH, VECTOR_DATA_B64, VECTOR_TIMESTAMP, VECTOR_MESSAGE_HASH),
    data_null_head: dataSigningInput(VECTOR_SPACE_ID, VECTOR_DATA_PATH, VECTOR_DATA_B64, VECTOR_TIMESTAMP, null),
    space_registration: spaceRegistrationSigningInput(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_TIMESTAMP),
  };
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

async function vectorKeyPair() {
  return { privateKey: VECTOR_SEED, publicKey: await ed.getPublicKeyAsync(VECTOR_SEED) };
}

describe('cross-codebase signature vectors', () => {
  it('derives the vector identities', async () => {
    const { publicKey } = await vectorKeyPair();
    expect(hex(publicKey)).toBe(VECTOR_PUBLIC_KEY_HEX);
    expect(toSpaceId(publicKey)).toBe(VECTOR_SPACE_ID);
    expect(toUserId(publicKey)).toBe(VECTOR_USER_ID);
    expect(Array.from(decodeBase64(VECTOR_CHALLENGE))).toEqual(Array.from({ length: 32 }, (_, i) => i + 32));
    expect(
      computeMessageHash(VECTOR_SPACE_ID, 'state', `auth/users/${VECTOR_USER_ID}`, null, VECTOR_MESSAGE_DATA, VECTOR_USER_ID)
    ).toBe(VECTOR_MESSAGE_HASH);
  });

  it('builds exactly the specified signing inputs', () => {
    const inputs = vectorInputs();
    expect(bytesToString(inputs.auth)).toBe(
      `reeeductio auth v1|${VECTOR_SPACE_ID}|${VECTOR_USER_ID}|${VECTOR_CHALLENGE}`
    );
    expect(hex(inputs.message)).toBe(
      '7265656564756374696f206d6573736167652076317c' +
        '30d7b81490f9753af1fa6a8a42517d43195eab196674d2372b264d01bb5783558d'
    );
    expect(bytesToString(inputs.data)).toBe(
      `reeeductio data v1|${VECTOR_SPACE_ID}|profiles/alice|aGVsbG8=|1700000000000|${VECTOR_MESSAGE_HASH}`
    );
    expect(bytesToString(inputs.data_null_head)).toBe(
      `reeeductio data v1|${VECTOR_SPACE_ID}|profiles/alice|aGVsbG8=|1700000000000|null`
    );
    expect(bytesToString(inputs.space_registration)).toBe(
      `reeeductio space-registration v1|${VECTOR_SPACE_ID}|${VECTOR_USER_ID}|1700000000000`
    );
  });

  for (const kind of Object.keys(EXPECTED).sort()) {
    it(`produces the ${kind} vector signature`, async () => {
      const { publicKey } = await vectorKeyPair();
      const input = vectorInputs()[kind];
      const sig = await sign(input, VECTOR_SEED);
      expect(encodeBase64(sig)).toBe(EXPECTED[kind]);
      expect(await verify(input, sig, publicKey)).toBe(true);
    });
  }

  it('matches through the SDK entry points', async () => {
    expect(encodeBase64(await signChallenge(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_CHALLENGE, VECTOR_SEED))).toBe(
      EXPECTED.auth
    );
    const dataSig = await computeDataSignature(
      VECTOR_SPACE_ID, VECTOR_DATA_PATH, stringToBytes('hello'), VECTOR_TIMESTAMP, VECTOR_SEED, VECTOR_MESSAGE_HASH
    );
    expect(encodeBase64(dataSig)).toBe(EXPECTED.data);
  });
});

describe('signature labels', () => {
  it('are well formed and prefix-free', () => {
    expect(new Set(ALL_LABELS).size).toBe(ALL_LABELS.length);
    for (const l of ALL_LABELS) {
      expect(l.startsWith('reeeductio ') && l.endsWith(' v1|')).toBe(true);
    }
    for (const a of ALL_LABELS) {
      for (const b of ALL_LABELS) {
        if (a !== b) expect(b.startsWith(a)).toBe(false);
      }
    }
  });

  it('unlabelled input cannot be signed or verified', async () => {
    await expect(sign(stringToBytes('hello'), VECTOR_SEED)).rejects.toThrow();
    const { publicKey } = await vectorKeyPair();
    await expect(verify(stringToBytes('hello'), new Uint8Array(64), publicKey)).rejects.toThrow();
  });
});

describe('verification rejects old formats and other kinds', () => {
  const message = (signature: string): Message => ({
    message_hash: VECTOR_MESSAGE_HASH,
    topic_id: 'state',
    type: `auth/users/${VECTOR_USER_ID}`,
    prev_hash: null,
    data: VECTOR_MESSAGE_DATA,
    sender: VECTOR_USER_ID,
    signature,
    server_timestamp: 1,
  });
  const entry = (signature: string): DataEntry => ({
    data: VECTOR_DATA_B64,
    signature,
    signed_by: VECTOR_USER_ID,
    signed_at: VECTOR_TIMESTAMP,
    state_head: VECTOR_MESSAGE_HASH,
  });

  it('messages', async () => {
    await verifyMessage(VECTOR_SPACE_ID, message(EXPECTED.message));
    const old = encodeBase64(await signData(decodeUrlSafeBase64(VECTOR_MESSAGE_HASH), VECTOR_SEED));
    for (const sig of [old, EXPECTED.auth, EXPECTED.data, EXPECTED.space_registration]) {
      await expect(verifyMessage(VECTOR_SPACE_ID, message(sig))).rejects.toThrow(SignatureError);
    }
  });

  it('data entries', async () => {
    await verifyDataEntry(VECTOR_SPACE_ID, VECTOR_DATA_PATH, entry(EXPECTED.data));
    const oldInput = `${VECTOR_SPACE_ID}|${VECTOR_DATA_PATH}|${VECTOR_DATA_B64}|${VECTOR_TIMESTAMP}|${VECTOR_MESSAGE_HASH}`;
    const old = encodeBase64(await signData(stringToBytes(oldInput), VECTOR_SEED));
    for (const sig of [old, EXPECTED.auth, EXPECTED.message, EXPECTED.space_registration]) {
      await expect(verifyDataEntry(VECTOR_SPACE_ID, VECTOR_DATA_PATH, entry(sig))).rejects.toThrow(SignatureError);
    }
  });

  it('auth signatures do not verify as other kinds, and vice versa', async () => {
    const { publicKey } = await vectorKeyPair();
    const inputs = vectorInputs();
    for (const kind of ['message', 'data', 'data_null_head', 'space_registration']) {
      expect(await verify(inputs[kind], decodeBase64(EXPECTED.auth), publicKey)).toBe(false);
      expect(await verify(inputs.auth, decodeBase64(EXPECTED[kind]), publicKey)).toBe(false);
    }
  });
});

const MALFORMED_CHALLENGES = [
  '',
  'not base64!',
  encodeBase64(new Uint8Array(31)),
  encodeBase64(new Uint8Array(33)),
  encodeBase64(new Uint8Array(32).fill(0xff)).replace(/\+/g, '-').replace(/\//g, '_'), // URL-safe
  encodeBase64(new Uint8Array(32)).replace(/=+$/, ''), // no padding
  encodeBase64(new Uint8Array(32)) + '\n',
  VECTOR_CHALLENGE.slice(0, -2) + '9=', // non-canonical trailing bits
  `${VECTOR_SPACE_ID}|profiles/alice|aGVsbG8=|1|null`, // a data-entry input
  'reeeductio data v1|' + VECTOR_SPACE_ID,
];

describe('challenge format check', () => {
  it('accepts only canonical base64 of 32 bytes', () => {
    expect(isCanonicalChallenge(VECTOR_CHALLENGE)).toBe(true);
    expect(isCanonicalChallenge(null)).toBe(false);
    expect(isCanonicalChallenge(123)).toBe(false);
    expect(isCanonicalChallenge(['x'])).toBe(false);
    for (const c of MALFORMED_CHALLENGES) expect(isCanonicalChallenge(c)).toBe(false);
  });

  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });

  function server(challenge: unknown, calls: string[], spaceId: unknown = VECTOR_SPACE_ID, sent: Record<string, unknown> = {}) {
    return (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      calls.push(url);
      if (url.endsWith('/auth/challenge')) return json({ challenge, expires_at: Date.now() + 60_000, space_id: spaceId });
      Object.assign(sent, JSON.parse(String(init?.body)));
      return json({ token: 't', expires_at: Date.now() + 3_600_000 });
    }) as typeof fetch;
  }

  const sessions = {
    AuthSession: async (f: typeof fetch) => new AuthSession('https://evil', VECTOR_SPACE_ID, await vectorKeyPair(), f),
    AdminAuthSession: async (f: typeof fetch) => new AdminAuthSession('https://evil', await vectorKeyPair(), f),
  };

  for (const [name, make] of Object.entries(sessions)) {
    for (const challenge of MALFORMED_CHALLENGES) {
      it(`${name} refuses ${JSON.stringify(challenge).slice(0, 40)} without signing`, async () => {
        const calls: string[] = [];
        const session = await make(server(challenge, calls));
        await expect(session.authenticate()).rejects.toThrow(AuthenticationError);
        expect(calls.some((u) => u.endsWith('/auth/verify'))).toBe(false);
      });
    }

    it(`${name} signs a canonical challenge with the auth label`, async () => {
      const sent: Record<string, unknown> = {};
      const session = await make(server(VECTOR_CHALLENGE, [], VECTOR_SPACE_ID, sent));
      await session.authenticate();
      expect(sent.signature).toBe(EXPECTED.auth);
    });
  }

  for (const spaceId of [null, 42, '', 'not-a-space', VECTOR_USER_ID]) {
    it(`AdminAuthSession refuses a challenge with space_id ${JSON.stringify(spaceId)}`, async () => {
      const calls: string[] = [];
      const session = await sessions.AdminAuthSession(server(VECTOR_CHALLENGE, calls, spaceId));
      await expect(session.authenticate()).rejects.toThrow(/space_id/);
      expect(calls.some((u) => u.endsWith('/auth/verify'))).toBe(false);
    });
  }
});
