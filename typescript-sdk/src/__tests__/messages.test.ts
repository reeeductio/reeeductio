import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  computeMessageHash,
  encodeMessageFrame,
  validateFrameLength,
  validateTopicId,
  validateMessageType,
  validateMessageData,
  postMessage,
  getMessages,
  getMessage,
  validateMessageChain,
  validateMessageChainWithAnchor,
  verifyMessage,
} from '../messages.js';
import {
  generateKeyPair,
  toUserId,
  toSpaceId,
  stringToBytes,
  encodeBase64,
  computeHash,
  concatBytes,
} from '../crypto.js';
import { ChainError, ValidationError } from '../exceptions.js';
import { checkChain } from '../topic_cache.js';
import type { Message } from '../types.js';
import { makeChain, makeSignedMessage } from './messageFixtures.js';

const VECTOR_SPACE_ID = 'SAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4';
const VECTOR_USER_ID = 'UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4';
const VECTOR_DATA = 'eyJyb2xlIjoiYWRtaW4ifQ==';
const VECTOR_NULL_HASH = 'MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY';
const VECTOR_NON_NULL_HASH = 'MEjp92pzwPSZ_sS4dhG109sUTMnt6OfjHotO94M_3ZL3';

function testU32(value: number): Uint8Array {
  return Uint8Array.of(
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff
  );
}

function testField(value: string | null): Uint8Array {
  if (value === null) return testU32(0xffffffff);
  const encoded = stringToBytes(value);
  return concatBytes(testU32(encoded.length), encoded);
}

/** Test-only unchecked encoder used to demonstrate why re-splitting is invalid. */
function encodeUncheckedFrameForTest(fields: (string | null)[]): Uint8Array {
  return concatBytes(
    stringToBytes('reeeductio message v2|'),
    testU32(fields.length),
    ...fields.map(testField)
  );
}

function decodeFrameForTest(frame: Uint8Array): { fields: (string | null)[]; lengths: (number | null)[] } {
  const prefix = stringToBytes('reeeductio message v2|');
  expect(Array.from(frame.slice(0, prefix.length))).toEqual(Array.from(prefix));
  let offset = prefix.length;
  const readU32 = (): number => {
    const value = new DataView(frame.buffer, frame.byteOffset + offset, 4).getUint32(0, false);
    offset += 4;
    return value;
  };
  expect(readU32()).toBe(7);
  const fields: (string | null)[] = [];
  const lengths: (number | null)[] = [];
  for (let i = 0; i < 7; i++) {
    const length = readU32();
    if (length === 0xffffffff) {
      fields.push(null);
      lengths.push(null);
      continue;
    }
    const bytes = frame.slice(offset, offset + length);
    offset += length;
    fields.push(new TextDecoder().decode(bytes));
    lengths.push(length);
  }
  expect(offset).toBe(frame.length);
  return { fields, lengths };
}

describe('computeMessageHash v2', () => {
  it('matches the shared null-anchor vector exactly', () => {
    expect(
      computeMessageHash(
        VECTOR_SPACE_ID,
        'state',
        `auth/users/${VECTOR_USER_ID}`,
        null,
        VECTOR_DATA,
        VECTOR_USER_ID,
        null
      )
    ).toBe(VECTOR_NULL_HASH);
  });

  it('matches the shared non-null-anchor vector exactly', () => {
    expect(
      computeMessageHash(
        VECTOR_SPACE_ID,
        'chat',
        'chat.text',
        null,
        VECTOR_DATA,
        VECTOR_USER_ID,
        VECTOR_NULL_HASH
      )
    ).toBe(VECTOR_NON_NULL_HASH);
  });

  it('produces consistent typed message IDs', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const senderId = toUserId(keyPair.publicKey);
    const data = encodeBase64(stringToBytes('Hello, World!'));
    const first = computeMessageHash(spaceId, 'test-topic', 'text', null, data, senderId, null);
    const second = computeMessageHash(spaceId, 'test-topic', 'text', null, data, senderId, null);
    expect(first).toBe(second);
    expect(first).toHaveLength(44);
    expect(first[0]).toBe('M');
  });

  it('produces different hashes for different topics and spaces', async () => {
    const keyPair1 = await generateKeyPair();
    const keyPair2 = await generateKeyPair();
    const spaceId1 = toSpaceId(keyPair1.publicKey);
    const spaceId2 = toSpaceId(keyPair2.publicKey);
    const senderId = toUserId(keyPair1.publicKey);
    const data = encodeBase64(stringToBytes('Hello'));
    const topic1 = computeMessageHash(spaceId1, 'topic1', 'text', null, data, senderId, null);
    const topic2 = computeMessageHash(spaceId1, 'topic2', 'text', null, data, senderId, null);
    const otherSpace = computeMessageHash(spaceId2, 'topic1', 'text', null, data, senderId, null);
    expect(topic1).not.toBe(topic2);
    expect(topic1).not.toBe(otherSpace);
  });

  it('changes the hash when either anchor changes', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const senderId = toUserId(keyPair.publicKey);
    const data = encodeBase64(stringToBytes('Hello'));
    const first = computeMessageHash(spaceId, 'chat', 'text', null, data, senderId, null);
    expect(computeMessageHash(spaceId, 'chat', 'text', null, data, senderId, first)).not.toBe(first);
    expect(computeMessageHash(spaceId, 'chat', 'text', first, data, senderId, null)).not.toBe(first);
  });

  it.each([
    ['missing', undefined],
    ['empty', ''],
    ['malformed', 'not-a-message-id'],
    ['wrong type', 42],
    ['wrong ID type', VECTOR_USER_ID],
    ['non-canonical', VECTOR_NULL_HASH + '='],
  ])('rejects a %s state anchor without coercing it', async (_label, value) => {
    await expect(async () =>
      computeMessageHash(VECTOR_SPACE_ID, 'chat', 'chat.text', null, VECTOR_DATA, VECTOR_USER_ID, value as never)
    ).rejects.toThrow(ValidationError);
  });

  it.each([
    ['missing', undefined],
    ['empty', ''],
    ['malformed', 'not-a-message-id'],
    ['wrong type', 42],
    ['wrong ID type', VECTOR_SPACE_ID],
  ])('rejects a %s previous anchor', async (_label, value) => {
    await expect(async () =>
      computeMessageHash(VECTOR_SPACE_ID, 'chat', 'chat.text', value as never, VECTOR_DATA, VECTOR_USER_ID, null)
    ).rejects.toThrow(ValidationError);
  });
});

describe('binary message frame', () => {
  const hash = (topicId = 'chat', msgType = 'chat.text', data = VECTOR_DATA) =>
    computeMessageHash(VECTOR_SPACE_ID, topicId, msgType, null, data, VECTOR_USER_ID, null);

  it('accepts 0xfffffffe and rejects the 0xffffffff null-sentinel length without a large allocation', () => {
    expect(() => validateFrameLength(0xfffffffe)).not.toThrow();
    expect(() => validateFrameLength(0xffffffff)).toThrow(ValidationError);
    expect(() => validateFrameLength(0x100000000)).toThrow(ValidationError);

    // The sentinel itself remains valid for nullable anchors; only real field
    // lengths are capped by frameField's call to validateFrameLength.
    expect(() => encodeMessageFrame('space', 'chat', 'text', null, '', 'user', null)).not.toThrow();
  });

  const lineTerminators = ['\n', '\r', '\u2028', '\u2029'] as const;

  it.each(lineTerminators)('rejects a topic ending in line terminator %j', (terminator) => {
    const topicId = `chat${terminator}`;
    expect(() => validateTopicId(topicId)).toThrow(ValidationError);
    expect(() => hash(topicId)).toThrow(ValidationError);
  });

  it.each(lineTerminators)('rejects a type ending in line terminator %j', (terminator) => {
    const msgType = `chat.text${terminator}`;
    expect(() => validateMessageType(msgType)).toThrow(ValidationError);
    expect(() => hash('chat', msgType)).toThrow(ValidationError);
  });

  it.each([null, 7, new Uint8Array([1, 2]), { id: 'user' }])(
    'rejects non-string spaceId and sender values %j instead of stringifying them',
    (value) => {
      expect(() => encodeMessageFrame(value as never, 'chat', 'text', null, '', 'user', null))
        .toThrow(ValidationError);
      expect(() => encodeMessageFrame('space', 'chat', 'text', null, '', value as never, null))
        .toThrow(ValidationError);
      expect(() => computeMessageHash(value as never, 'chat', 'text', null, '', 'user', null))
        .toThrow(ValidationError);
      expect(() => computeMessageHash('space', 'chat', 'text', null, '', value as never, null))
        .toThrow(ValidationError);
    }
  );

  it('preserves valid string behavior including pipes in space and sender', () => {
    const frame = encodeMessageFrame('space|id', 'chat', 'text', null, '', 'user|id', null);
    const decoded = decodeFrameForTest(frame);
    expect(decoded.fields[0]).toBe('space|id');
    expect(decoded.fields[5]).toBe('user|id');
  });

  it('encodes field order, null sentinels, empty data, and UTF-8 byte lengths', () => {
    const emptyFrame = encodeMessageFrame('é', 'chat', 'chat.text', null, '', 'ü', null);
    const empty = decodeFrameForTest(emptyFrame);
    expect(empty.fields).toEqual(['é', 'chat', 'chat.text', null, '', 'ü', null]);
    expect(empty.lengths[0]).toBe(2); // é is two UTF-8 bytes, not one character
    expect(empty.lengths[3]).toBeNull();
    expect(empty.lengths[4]).toBe(0);
    expect(empty.lengths[5]).toBe(2); // ü is also two bytes
    expect(empty.lengths[6]).toBeNull();

    const stringNullFrame = encodeMessageFrame('é', 'chat', 'chat.text', null, 'null', 'ü', null);
    expect(decodeFrameForTest(stringNullFrame).fields[4]).toBe('null');
    expect(Array.from(computeHash(stringNullFrame))).not.toEqual(Array.from(computeHash(emptyFrame)));
    expect(() => encodeMessageFrame('é', 'chat', 'chat.text', null, null as never, 'ü', null))
      .toThrow(ValidationError);
  });

  it('rejects the reviewer pipe collision and keeps embedded pipe bytes unambiguous', () => {
    expect(() => hash('chat', `t|${VECTOR_NULL_HASH}`)).toThrow(ValidationError);

    // space_id and sender retain their existing behavior, so a pipe is valid
    // there and must be treated as bytes rather than as a field delimiter.
    const original = encodeMessageFrame('alpha|beta', 'chat', 'text', null, '', 'user', null);
    const decoded = decodeFrameForTest(original);
    expect(decoded.fields[0]).toBe('alpha|beta');
    expect(decoded.lengths[0]).toBe(stringToBytes('alpha|beta').length);

    const attemptedReSplit = decoded.fields.map((value) => value ?? 'null').join('|').split('|');
    expect(attemptedReSplit.length).toBeGreaterThan(7);
    const reSplitFrame = encodeUncheckedFrameForTest(attemptedReSplit);
    expect(Array.from(reSplitFrame)).not.toEqual(Array.from(original));
    expect(Array.from(computeHash(reSplitFrame))).not.toEqual(Array.from(computeHash(original)));
  });

  it('proves the normative A/B pipe collision is injective in binary framing', () => {
    const H = 'MNe4FJD5dTrx-mqKQlF9QxleqxlmdNI3KyZNAbtXg1WN';
    const D = 'ZGF0YQ==';
    const A = [VECTOR_SPACE_ID, 'chat', `t|${H}`, null, D, VECTOR_USER_ID, null] as const;
    const B = [VECTOR_SPACE_ID, 'chat', 't', H, `null|${D}`, VECTOR_USER_ID, null] as const;
    const pipeEncode = (fields: readonly (string | null)[]) => fields.map((value) => value ?? 'null').join('|');

    // The superseded pipe representation cannot distinguish these tuples.
    expect(pipeEncode(A)).toBe(pipeEncode(B));
    expect(pipeEncode(A)).toBe(`${VECTOR_SPACE_ID}|chat|t|${H}|null|${D}|${VECTOR_USER_ID}|null`);

    // The unchecked test encoder lets us inspect the pair while the production
    // validators independently reject A's type and B's data.
    const frameA = encodeUncheckedFrameForTest([...A]);
    const frameB = encodeUncheckedFrameForTest([...B]);
    expect(decodeFrameForTest(frameA).fields).toEqual(A);
    expect(decodeFrameForTest(frameB).fields).toEqual(B);
    expect(Array.from(frameA)).not.toEqual(Array.from(frameB));
    expect(Array.from(computeHash(frameA))).not.toEqual(Array.from(computeHash(frameB)));

    expect(() => validateMessageType(A[2])).toThrow(ValidationError);
    expect(() => validateMessageData(B[4])).toThrow(ValidationError);
    expect(() => computeMessageHash(...A)).toThrow(ValidationError);
    expect(() => computeMessageHash(...B)).toThrow(ValidationError);
  });

  it.each(['', 'a', 'Achat', '-chat', 'chat-', 'chat.g', 'chat|bad', 'chat bad', 'a'.repeat(65), 42, null])(
    'rejects invalid topic %j in the binary encoder',
    (topicId) => {
      expect(() => validateTopicId(topicId)).toThrow(ValidationError);
      expect(() => hash(topicId as never)).toThrow(ValidationError);
    }
  );

  it.each([
    '',
    '/leading',
    'trailing/',
    'double//slash',
    'white space',
    'wild*card',
    '{any}',
    'é',
    `t|${VECTOR_NULL_HASH}`,
    42,
    null,
  ])('rejects invalid type %j in the binary encoder', (msgType) => {
    expect(() => validateMessageType(msgType)).toThrow(ValidationError);
    expect(() => hash('chat', msgType as never)).toThrow(ValidationError);
  });

  it.each([
    'not base64!',
    'AAAA=',
    'AA=A',
    'AB==',
    'AA==\n',
    'AA-_',
    'AA=|',
    'A',
    'AA=',
    'AAA==',
    '====',
    42,
    null,
  ])('rejects malformed or noncanonical data %j', (data) => {
    expect(() => validateMessageData(data)).toThrow(ValidationError);
    expect(() => hash('chat', 'chat.text', data as never)).toThrow(ValidationError);
  });

  it('accepts boundary topics, canonical type segments, empty data, and canonical base64', () => {
    for (const topicId of ['aa', 'a_b-c9', 'a'.repeat(64)]) {
      expect(() => validateTopicId(topicId)).not.toThrow();
    }
    expect(() => validateMessageType('auth/users/ABC_def-1.2')).not.toThrow();
    for (const data of ['', 'null', 'AA==', 'AAA=', 'AAAA', VECTOR_DATA]) {
      expect(() => validateMessageData(data)).not.toThrow();
      expect(hash('chat', 'chat.text', data)).toMatch(/^M/);
    }
  });
});

describe('postMessage v2', () => {
  let mockFetch = vi.fn();

  beforeEach(() => {
    mockFetch = vi.fn();
  });

  it('posts and returns the explicit state_head with a v2 signature', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const senderId = toUserId(keyPair.publicKey);
    mockFetch.mockImplementation(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body));
      return {
        ok: true,
        status: 201,
        json: async () => ({ message_hash: body.message_hash, server_timestamp: 1234 }),
      };
    });

    const result = await postMessage(
      mockFetch,
      'https://api.example.com',
      'mock-token',
      spaceId,
      'chat',
      'text',
      stringToBytes('Hello!'),
      null,
      senderId,
      keyPair.privateKey,
      null
    );

    expect(mockFetch).toHaveBeenCalledWith(
      `https://api.example.com/spaces/${spaceId}/topics/chat/messages`,
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          'Authorization': 'Bearer mock-token',
          'Content-Type': 'application/json',
        }),
      })
    );
    const body = JSON.parse(mockFetch.mock.calls[0][1].body);
    expect(body).toMatchObject({ type: 'text', prev_hash: null, state_head: null });
    expect(body.message_hash).toBe(result.message_hash);
    expect(result.state_head).toBeNull();
    await expect(verifyMessage(spaceId, result)).resolves.toBeUndefined();
  });

  it('includes a non-null prev_hash and state_head in the payload', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const senderId = toUserId(keyPair.publicKey);
    const previous = await makeSignedMessage(spaceId, 'chat', 'text', null, 'previous', keyPair);
    const anchor = await makeSignedMessage(spaceId, 'state', 'profiles/a', null, 'a', keyPair);
    mockFetch.mockImplementation(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body));
      return { ok: true, status: 201, json: async () => ({ message_hash: body.message_hash, server_timestamp: 2 }) };
    });
    await postMessage(
      mockFetch, 'https://api.example.com', 'mock-token', spaceId, 'chat', 'text',
      stringToBytes('Hello!'), previous.message_hash, senderId, keyPair.privateKey, anchor.message_hash
    );
    const body = JSON.parse(mockFetch.mock.calls[0][1].body);
    expect(body.prev_hash).toBe(previous.message_hash);
    expect(body.state_head).toBe(anchor.message_hash);
  });

  it('uses prev_hash as the state anchor for a state write', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const senderId = toUserId(keyPair.publicKey);
    mockFetch.mockImplementation(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body));
      return { ok: true, status: 201, json: async () => ({ message_hash: body.message_hash, server_timestamp: 1 }) };
    });
    const result = await postMessage(
      mockFetch, 'https://api.example.com', 'mock-token', spaceId, 'state', 'profiles/a',
      stringToBytes('a'), null, senderId, keyPair.privateKey, null
    );
    expect(result.prev_hash).toBe(result.state_head);
  });

  it.each([
    ['a', 'text'],
    ['chat|bad', 'text'],
    ['chat', `t|${VECTOR_NULL_HASH}`],
    ['chat', '/leading'],
  ])('rejects invalid posting topic/type %j / %j before sending', async (topicId, msgType) => {
    const keyPair = await generateKeyPair();
    await expect(postMessage(
      mockFetch,
      'https://api.example.com',
      'mock-token',
      toSpaceId(keyPair.publicKey),
      topicId,
      msgType,
      stringToBytes('a'),
      null,
      toUserId(keyPair.publicKey),
      keyPair.privateKey,
      null
    )).rejects.toThrow(ValidationError);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('rejects a mismatched state anchor before sending', async () => {
    const keyPair = await generateKeyPair();
    await expect(postMessage(
      mockFetch, 'https://api.example.com', 'mock-token', toSpaceId(keyPair.publicKey), 'state', 'profiles/a',
      stringToBytes('a'), null, toUserId(keyPair.publicKey), keyPair.privateKey, VECTOR_NULL_HASH
    )).rejects.toThrow(ChainError);
    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe('message reads', () => {
  let mockFetch = vi.fn();

  beforeEach(() => {
    mockFetch = vi.fn();
  });

  it('fetches a list and preserves state_head', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const message = await makeSignedMessage(spaceId, 'chat', 'text', null, 'Hello', keyPair);
    expect(message.sender).toBe(toUserId(keyPair.publicKey));
    mockFetch.mockResolvedValueOnce({ ok: true, json: async () => ({ messages: [message], has_more: false }) });
    const result = await getMessages(mockFetch, 'https://api.example.com', 'mock-token', spaceId, 'chat');
    expect(result.messages).toEqual([message]);
    expect(result.messages).toHaveLength(1);
    expect(result.has_more).toBe(false);
    expect(result.messages[0].state_head).toBeNull();
    expect(mockFetch).toHaveBeenCalledWith(
      `https://api.example.com/spaces/${spaceId}/topics/chat/messages`,
      expect.objectContaining({ method: 'GET', headers: { 'Authorization': 'Bearer mock-token' } })
    );
  });

  it('includes list query parameters', async () => {
    mockFetch.mockResolvedValueOnce({ ok: true, json: async () => ({ messages: [], has_more: false }) });
    await getMessages(mockFetch, 'https://api.example.com', 'mock-token', VECTOR_SPACE_ID, 'chat', {
      from: 10,
      to: 20,
      limit: 50,
    });
    expect(mockFetch).toHaveBeenCalledWith(expect.stringContaining('from=10'), expect.any(Object));
    expect(mockFetch).toHaveBeenCalledWith(expect.stringContaining('to=20'), expect.any(Object));
    expect(mockFetch).toHaveBeenCalledWith(expect.stringContaining('limit=50'), expect.any(Object));
  });

  it('fetches one message by hash', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const message = await makeSignedMessage(spaceId, 'chat', 'text', null, 'Hello', keyPair);
    expect(message.sender).toBe(toUserId(keyPair.publicKey));
    mockFetch.mockResolvedValueOnce({ ok: true, json: async () => message });
    const result = await getMessage(
      mockFetch, 'https://api.example.com', 'mock-token', spaceId, 'chat', message.message_hash
    );
    expect(result).toEqual(message);
    expect(mockFetch).toHaveBeenCalledWith(
      `https://api.example.com/spaces/${spaceId}/topics/chat/messages/${message.message_hash}`,
      expect.objectContaining({ method: 'GET' })
    );
  });
  it.each(['', 'a', 'chat.g', 'chat|bad'])('rejects invalid topic %j before an empty-list or single-item request', async (topicId) => {
    await expect(getMessages(mockFetch, 'https://api.example.com', 'mock-token', VECTOR_SPACE_ID, topicId))
      .rejects.toThrow(ValidationError);
    await expect(getMessage(mockFetch, 'https://api.example.com', 'mock-token', VECTOR_SPACE_ID, topicId, VECTOR_NULL_HASH))
      .rejects.toThrow(ValidationError);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('rejects a malformed requested message hash before fetching', async () => {
    await expect(getMessage(mockFetch, 'https://api.example.com', 'mock-token', VECTOR_SPACE_ID, 'chat', 'not-a-hash'))
      .rejects.toThrow(ValidationError);
    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe('direct chain validators enforce the state invariant', () => {
  it('accepts a coherent regular chain', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const messages = await makeChain(spaceId, 'chat', keyPair, 3);
    expect(validateMessageChain(spaceId, messages)).toBe(true);
    expect(validateMessageChainWithAnchor(spaceId, messages, null)).toBe(true);
  });

  it('rejects an incorrect message hash', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const [message] = await makeChain(spaceId, 'chat', keyPair, 1);
    const wrong = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'different content', keyPair);
    expect(validateMessageChain(spaceId, [{ ...message, message_hash: wrong.message_hash }])).toBe(false);
  });

  it('rejects a broken previous-hash link', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const messages = await makeChain(spaceId, 'chat', keyPair, 2);
    messages[1] = { ...messages[1], prev_hash: null };
    expect(validateMessageChain(spaceId, messages)).toBe(false);
  });

  it('rejects a correctly hashed and signed state message with a mismatched anchor', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const mismatched = await makeSignedMessage(spaceId, 'state', 'profiles/a', null, 'a', keyPair, {
      stateHead: VECTOR_NULL_HASH,
    });
    expect(mismatched.state_head).not.toBe(mismatched.prev_hash);
    expect(validateMessageChain(spaceId, [mismatched])).toBe(false);
    expect(validateMessageChainWithAnchor(spaceId, [mismatched], null)).toBe(false);
    expect(() => checkChain([mismatched], 'state')).toThrow(/state_head == prev_hash/);
    await expect(verifyMessage(spaceId, mismatched)).rejects.toThrow(/state_head == prev_hash/);
  });

  it.each(['', 'not-a-message-id', VECTOR_USER_ID, VECTOR_NULL_HASH + '=', 0, [], {}])(
    'returns false for malformed direct-validator anchor %j',
    async (value) => {
      const keyPair = await generateKeyPair();
      const spaceId = toSpaceId(keyPair.publicKey);
      const [first, second] = await makeChain(spaceId, 'chat', keyPair, 2);
      expect(validateMessageChain(spaceId, [first, second])).toBe(true);
      expect(validateMessageChainWithAnchor(spaceId, [second], first.message_hash)).toBe(true);
      expect(validateMessageChainWithAnchor(spaceId, [], first.message_hash)).toBe(true);

      for (const field of ['prev_hash', 'state_head'] as const) {
        const malformed = { ...second, [field]: value } as Message;
        expect(validateMessageChain(spaceId, [first, malformed])).toBe(false);
        expect(validateMessageChainWithAnchor(spaceId, [malformed], first.message_hash)).toBe(false);
      }
      expect(validateMessageChainWithAnchor(spaceId, [], value as never)).toBe(false);
    }
  );

  it.each([
    ['topic_id', 'a'],
    ['topic_id', 'chat|bad'],
    ['type', `t|${VECTOR_NULL_HASH}`],
    ['type', '/leading'],
    ['type', 'double//slash'],
    ['data', 'AB=='],
    ['data', 'AA==\n'],
    ['data', 'AA-_'],
  ] as const)('rejects invalid %s in every direct chain validator', async (field, value) => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const [first, second] = await makeChain(spaceId, 'chat', keyPair, 2);
    const malformed = { ...second, [field]: value } as Message;
    expect(validateMessageChain(spaceId, [first, malformed])).toBe(false);
    expect(validateMessageChainWithAnchor(spaceId, [malformed], first.message_hash)).toBe(false);
    expect(() => checkChain([first, malformed], 'chat')).toThrow(ValidationError);
  });

  it('accepts a single-message chain', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const messages = await makeChain(spaceId, 'chat', keyPair, 1);
    expect(validateMessageChain(spaceId, messages)).toBe(true);
  });

  it('accepts an empty chain', async () => {
    const keyPair = await generateKeyPair();
    expect(validateMessageChain(toSpaceId(keyPair.publicKey), [])).toBe(true);
  });
});
