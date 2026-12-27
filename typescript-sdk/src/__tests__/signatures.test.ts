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
  MESSAGE_LABEL,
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
  concatBytes,
  decodeBase64,
  decodeUrlSafeBase64,
  encodeBase64,
  signData,
  stringToBytes,
  toSpaceId,
  toUserId,
} from '../crypto.js';
import { computeDataSignature, verifyDataEntry } from '../kvdata.js';
import { computeMessageHash, postMessage, verifyMessage } from '../messages.js';
import { AuthenticationError, ChainError, SignatureError } from '../exceptions.js';
import type { DataEntry, Message } from '../types.js';

// --- Cross-codebase test vectors (keep identical in all three suites) -------

const VECTOR_SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
const VECTOR_PUBLIC_KEY_HEX = '03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8';
const VECTOR_SPACE_ID = 'SAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4';
const VECTOR_USER_ID = 'UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4';
const VECTOR_CHALLENGE = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8='; // base64(bytes 32..63)
const VECTOR_MESSAGE_DATA = 'eyJyb2xlIjoiYWRtaW4ifQ==';
// The v1 hash and signature remain as rejection vectors and as the opaque
// state head in the unchanged v1 data vectors below.
const VECTOR_MESSAGE_HASH_V1 = 'MNe4FJD5dTrx-mqKQlF9QxleqxlmdNI3KyZNAbtXg1WN';
const VECTOR_MESSAGE_SIGNATURE_V1 = 'CFrSVDLPtvK4a88u/BhitMaesfxgvC9SAczM5VlkPlzOSjJLrwhfPb9YWwzOsRzxbqbgfCdMMECVtePgL3MMBQ==';
const MESSAGE_VECTORS = {
  null_state: {
    topicId: 'state',
    type: `auth/users/${VECTOR_USER_ID}`,
    prevHash: null,
    stateHead: null,
    hash: 'MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY',
    signature: 'PnCEmIIYmXyigvkoRni+9rhHHiTWlDZM22mt2OaY9SaEwuNo1zCAEHwoBsoCjkXoLTDt867GBkrZbuz2n3mpBw==',
    signingInputHex: '7265656564756374696f206d6573736167652076327c30daf50140c4b194172e0dbeccbd6b2d44e6012931a3d8d22d07cf854b5ef33518',
  },
  nonnull_state: {
    topicId: 'chat',
    type: 'chat.text',
    prevHash: null,
    stateHead: 'MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY',
    hash: 'MEjp92pzwPSZ_sS4dhG109sUTMnt6OfjHotO94M_3ZL3',
    signature: 'ixS9LhNGK5oUCPoYV0vgz4B4vkGQEzos0Ifjg0g5vWqskvsoF2z3yJQbWN6cHJzRVajUIC95BSYsfNPmXTLmAA==',
    signingInputHex: '7265656564756374696f206d6573736167652076327c3048e9f76a73c0f499fec4b87611b5d3db144cc9ede8e7e31e8b4ef7833fdd92f7',
  },
} as const;
const VECTOR_DATA_PATH = 'profiles/alice';
const VECTOR_DATA_B64 = 'aGVsbG8=';
const VECTOR_TIMESTAMP = 1700000000000;

const EXPECTED: Record<string, string> = {
  auth: 'bSvgpGR2ogH1GacOd4Htz7amUNGdEm2ZBPHnpl3+ScGCA1J3GFChqs1N1tjHun49LaYP+KGsgrGRy3IFWDmoAg==',
  message: MESSAGE_VECTORS.null_state.signature,
  message_nonnull: MESSAGE_VECTORS.nonnull_state.signature,
  data: 'GvtbSbF0nQbZ4tz73zShmTyaJvrNo8P9/Grt1reEluVi8GWMsQAqXKuqDBLhtgnsFqvuVNRM+5aZDj3LdRnXBQ==',
  data_null_head: 'SseK+jioSwQGI/zVx2yRrNwWMwDumVnPRsAyWfO3/Pl69kVsRX2/JOWOo8E2zsNOGMjVXb0X5ekmXvQYcFN9DQ==',
  space_registration: '0b0ujlYJp+hqI2mpAq6w+Dqo/8VebmFzsHiQmhhRaZZ5lsU3mF+xNBunsaWsrkbtdu7zNeDCDIcgaBewgqTiDQ==',
};

function vectorInputs(): Record<string, Uint8Array> {
  return {
    auth: authSigningInput(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_CHALLENGE),
    message: messageSigningInput(MESSAGE_VECTORS.null_state.hash),
    message_nonnull: messageSigningInput(MESSAGE_VECTORS.nonnull_state.hash),
    data: dataSigningInput(VECTOR_SPACE_ID, VECTOR_DATA_PATH, VECTOR_DATA_B64, VECTOR_TIMESTAMP, VECTOR_MESSAGE_HASH_V1),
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
  });

  for (const [name, vector] of Object.entries(MESSAGE_VECTORS)) {
    it(`computes the exact ${name} message v2 hash vector`, () => {
      expect(
        computeMessageHash(
          VECTOR_SPACE_ID,
          vector.topicId,
          vector.type,
          vector.prevHash,
          VECTOR_MESSAGE_DATA,
          VECTOR_USER_ID,
          vector.stateHead
        )
      ).toBe(vector.hash);
    });
  }

  it('builds exactly the specified signing inputs', () => {
    const inputs = vectorInputs();
    expect(bytesToString(inputs.auth)).toBe(
      `reeeductio auth v1|${VECTOR_SPACE_ID}|${VECTOR_USER_ID}|${VECTOR_CHALLENGE}`
    );
    expect(hex(inputs.message)).toBe(MESSAGE_VECTORS.null_state.signingInputHex);
    expect(hex(inputs.message_nonnull)).toBe(MESSAGE_VECTORS.nonnull_state.signingInputHex);
    expect(bytesToString(inputs.data)).toBe(
      `reeeductio data v1|${VECTOR_SPACE_ID}|profiles/alice|aGVsbG8=|1700000000000|${VECTOR_MESSAGE_HASH_V1}`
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

  it('matches the auth and data vectors through the SDK entry points', async () => {
    expect(encodeBase64(await signChallenge(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_CHALLENGE, VECTOR_SEED))).toBe(
      EXPECTED.auth
    );
    const dataSig = await computeDataSignature(
      VECTOR_SPACE_ID, VECTOR_DATA_PATH, stringToBytes('hello'), VECTOR_TIMESTAMP, VECTOR_SEED, VECTOR_MESSAGE_HASH_V1
    );
    expect(encodeBase64(dataSig)).toBe(EXPECTED.data);
  });

  for (const [name, vector] of Object.entries(MESSAGE_VECTORS)) {
    it(`posts and verifies the exact ${name} message v2 vector through the SDK entry points`, async () => {
      let sent: Record<string, unknown> = {};
      const fetchFn = (async (_input: RequestInfo | URL, init?: RequestInit) => {
        sent = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return new Response(JSON.stringify({ message_hash: sent.message_hash, server_timestamp: 1 }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch;

      const posted = await postMessage(
        fetchFn,
        'https://api.example.com',
        'token',
        VECTOR_SPACE_ID,
        vector.topicId,
        vector.type,
        decodeBase64(VECTOR_MESSAGE_DATA),
        vector.prevHash,
        VECTOR_USER_ID,
        VECTOR_SEED,
        vector.stateHead
      );

      expect(sent).toMatchObject({
        type: vector.type,
        prev_hash: vector.prevHash,
        state_head: vector.stateHead,
        data: VECTOR_MESSAGE_DATA,
        message_hash: vector.hash,
        signature: vector.signature,
      });
      expect(posted.message_hash).toBe(vector.hash);
      expect(posted.signature).toBe(vector.signature);
      await expect(verifyMessage(VECTOR_SPACE_ID, posted)).resolves.toBeUndefined();
    });
  }
});

describe('signature labels', () => {
  it('are well formed, allow message v2, and are prefix-free', () => {
    expect(new Set(ALL_LABELS).size).toBe(ALL_LABELS.length);
    expect(MESSAGE_LABEL).toBe('reeeductio message v2|');
    for (const l of ALL_LABELS) {
      expect(/^reeeductio [a-z-]+ v[12]\|$/.test(l)).toBe(true);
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
  type MessageVector = {
    topicId: string;
    type: string;
    prevHash: string | null;
    stateHead: string | null;
    hash: string;
  };
  const message = (signature: string, vector: MessageVector = MESSAGE_VECTORS.null_state): Message => ({
    message_hash: vector.hash,
    topic_id: vector.topicId,
    type: vector.type,
    prev_hash: vector.prevHash,
    state_head: vector.stateHead,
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
    state_head: VECTOR_MESSAGE_HASH_V1,
  });

  it('messages', async () => {
    for (const vector of Object.values(MESSAGE_VECTORS)) {
      await verifyMessage(VECTOR_SPACE_ID, message(vector.signature, vector));
    }
    for (const sig of [
      EXPECTED.auth,
      EXPECTED.data,
      EXPECTED.space_registration,
      EXPECTED.message_nonnull,
    ]) {
      await expect(verifyMessage(VECTOR_SPACE_ID, message(sig))).rejects.toThrow(SignatureError);
    }
  });

  describe('superseded pipe-v2 message vector rejection', () => {
    const SUPERSEDED_PIPE_V2_NULL_HASH = 'MIKOyHgVLCG4tpYK9KDr1gKvRkGHM2yCu_HA4WAYGyRQ';
    const SUPERSEDED_PIPE_V2_MESSAGE_VECTORS = {
      null_state: {
        topicId: 'state',
        type: `auth/users/${VECTOR_USER_ID}`,
        prevHash: null,
        stateHead: null,
        hash: SUPERSEDED_PIPE_V2_NULL_HASH,
        signature: '8RtKxIs09eHT82rD6LV1GzYROxzgaX3VI08LZ+Sd3icYEBbxItCTgFg0SkaMbD96IpFzK+EdNqjrwD8dkP2rBw==',
      },
      nonnull_state: {
        topicId: 'chat',
        type: 'chat.text',
        prevHash: null,
        stateHead: SUPERSEDED_PIPE_V2_NULL_HASH,
        hash: 'MN4Yr87ln5cqFIA4pE4cJ5q9RNzBXGkEQdK54S-R9Ai4',
        signature: 'Lk0Ew3ERO9K79k82aw4DUJn59cMKqFxbsSbTFEE5JrS0m3yiwcN5u9PkD7B8jhRn7dGILIpPfqCO/DFtATpDAw==',
      },
    };

    for (const [name, vector] of Object.entries(SUPERSEDED_PIPE_V2_MESSAGE_VECTORS)) {
      it(`does not compute the superseded pipe-v2 ${name} hash`, () => {
        expect(
          computeMessageHash(
            VECTOR_SPACE_ID,
            vector.topicId,
            vector.type,
            vector.prevHash,
            VECTOR_MESSAGE_DATA,
            VECTOR_USER_ID,
            vector.stateHead
          )
        ).not.toBe(vector.hash);
      });

      it(`rejects the superseded pipe-v2 ${name} hash/signature pair`, async () => {
        await expect(
          verifyMessage(VECTOR_SPACE_ID, message(vector.signature, vector))
        ).rejects.toThrow(ChainError);
      });
    }
  });

  it('rejects the legacy v1 message input and signature without fallback', async () => {
    const input = concatBytes(
      stringToBytes('reeeductio message v1|'),
      decodeUrlSafeBase64(VECTOR_MESSAGE_HASH_V1)
    );
    expect(hex(input)).toBe(
      '7265656564756374696f206d6573736167652076317c' +
        '30d7b81490f9753af1fa6a8a42517d43195eab196674d2372b264d01bb5783558d'
    );
    const { publicKey } = await vectorKeyPair();
    const signature = decodeBase64(VECTOR_MESSAGE_SIGNATURE_V1);
    expect(await ed.verifyAsync(signature, input, publicKey)).toBe(true);
    await expect(sign(input, VECTOR_SEED)).rejects.toThrow(/signature label/);
    await expect(verify(input, signature, publicKey)).rejects.toThrow(/signature label/);
  });

  const typedV2Hash = decodeUrlSafeBase64(MESSAGE_VECTORS.null_state.hash);
  const rejectedMessageInputs = {
    v1: concatBytes(stringToBytes('reeeductio message v1|'), typedV2Hash),
    unlabelled: typedV2Hash,
    'unknown-label': concatBytes(stringToBytes('reeeductio message v3|'), typedV2Hash),
  };
  for (const [name, input] of Object.entries(rejectedMessageInputs)) {
    it(`rejects ${name} message inputs and signatures without fallback`, async () => {
      const { publicKey } = await vectorKeyPair();
      const signature = await signData(input, VECTOR_SEED);
      expect(await ed.verifyAsync(signature, input, publicKey)).toBe(true);
      await expect(sign(input, VECTOR_SEED)).rejects.toThrow(/signature label/);
      await expect(verify(input, signature, publicKey)).rejects.toThrow(/signature label/);
      await expect(
        verifyMessage(VECTOR_SPACE_ID, message(encodeBase64(signature)))
      ).rejects.toThrow(SignatureError);
    });
  }

  it('data entries', async () => {
    await verifyDataEntry(VECTOR_SPACE_ID, VECTOR_DATA_PATH, entry(EXPECTED.data));
    const oldInput = `${VECTOR_SPACE_ID}|${VECTOR_DATA_PATH}|${VECTOR_DATA_B64}|${VECTOR_TIMESTAMP}|${VECTOR_MESSAGE_HASH_V1}`;
    const old = encodeBase64(await signData(stringToBytes(oldInput), VECTOR_SEED));
    for (const sig of [
      old,
      EXPECTED.auth,
      EXPECTED.message,
      EXPECTED.message_nonnull,
      EXPECTED.space_registration,
    ]) {
      await expect(verifyDataEntry(VECTOR_SPACE_ID, VECTOR_DATA_PATH, entry(sig))).rejects.toThrow(SignatureError);
    }
  });

  it('auth signatures do not verify as other kinds, and vice versa', async () => {
    const { publicKey } = await vectorKeyPair();
    const inputs = vectorInputs();
    for (const kind of ['message', 'message_nonnull', 'data', 'data_null_head', 'space_registration']) {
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
