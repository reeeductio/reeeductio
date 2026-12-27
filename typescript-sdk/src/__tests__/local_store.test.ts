import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { InMemoryMessageStore } from '../local_store.js';
import { IndexedDBMessageStore } from '../local_store_idb.js';
import type { MessageStore } from '../local_store.js';
import type { Message } from '../types.js';

// Helper to create test messages
function createMessage(overrides: Partial<Message> = {}): Message {
  return {
    message_hash: 'M' + Math.random().toString(36).substring(2, 45).padEnd(43, 'x'),
    topic_id: 'test-topic',
    type: 'text',
    prev_hash: null,
    state_head: null,
    data: 'SGVsbG8gV29ybGQh', // "Hello World!" base64
    sender: 'U' + 'a'.repeat(43),
    signature: 'sig' + Math.random().toString(36).substring(2),
    server_timestamp: Date.now(),
    ...overrides,
  };
}

// Create a chain of messages with proper prev_hash links
function createMessageChain(count: number, topicId = 'test-topic'): Message[] {
  const messages: Message[] = [];
  let prevHash: string | null = null;
  const baseTimestamp = Date.now() - count * 1000;

  for (let i = 0; i < count; i++) {
    const msg = createMessage({
      topic_id: topicId,
      prev_hash: prevHash,
      server_timestamp: baseTimestamp + i * 1000,
    });
    prevHash = msg.message_hash;
    messages.push(msg);
  }

  return messages;
}

const CANONICAL_STATE_HEAD = 'MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY';

async function expectStateHeadRoundTrips(
  store: MessageStore,
  spaceId: string,
  messages: Message[]
): Promise<void> {
  for (const msg of messages) {
    const retrieved = await store.getMessage(spaceId, msg.topic_id, msg.message_hash);
    expect(retrieved).toHaveProperty('state_head', msg.state_head);

    const listed = await store.getMessages(spaceId, msg.topic_id);
    expect(listed).toHaveLength(1);
    expect(listed[0]).toHaveProperty('state_head', msg.state_head);

    const latest = await store.getLatestMessage(spaceId, msg.topic_id);
    expect(latest).toHaveProperty('state_head', msg.state_head);
  }
}

// Test suite that runs against any MessageStore implementation
function testMessageStore(name: string, createStore: () => Promise<MessageStore>, cleanup?: () => Promise<void>) {
  describe(name, () => {
    let store: MessageStore;
    const spaceId = 'S' + 'a'.repeat(43);

    beforeEach(async () => {
      store = await createStore();
    });

    afterEach(async () => {
      await store.clear();
      if (cleanup) {
        await cleanup();
      }
    });

    describe('putMessage / getMessage', () => {
      it('should store and retrieve a single message', async () => {
        const msg = createMessage();

        await store.putMessage(spaceId, msg);
        const retrieved = await store.getMessage(spaceId, msg.topic_id, msg.message_hash);

        expect(retrieved).not.toBeNull();
        expect(retrieved!.message_hash).toBe(msg.message_hash);
        expect(retrieved!.data).toBe(msg.data);
        expect(retrieved!.sender).toBe(msg.sender);
      });

      it('round-trips explicit null and non-null canonical state_head values', async () => {
        const messages = [
          createMessage({ topic_id: 'null-state-head', state_head: null, server_timestamp: 1_000 }),
          createMessage({
            topic_id: 'anchored-state-head',
            state_head: CANONICAL_STATE_HEAD,
            server_timestamp: 2_000,
          }),
        ];

        for (const msg of messages) {
          await store.putMessage(spaceId, msg);
        }

        await expectStateHeadRoundTrips(store, spaceId, messages);
      });

      it('should return null for non-existent message', async () => {
        const result = await store.getMessage(spaceId, 'topic', 'M' + 'x'.repeat(43));
        expect(result).toBeNull();
      });

      it('never overwrites a stored message (audit H4)', async () => {
        const msg = createMessage();
        await store.putMessage(spaceId, msg);

        await store.putMessage(spaceId, { ...msg, data: 'bmV3IGRhdGE=', server_timestamp: msg.server_timestamp + 10_000 });

        const retrieved = await store.getMessage(spaceId, msg.topic_id, msg.message_hash);
        expect(retrieved!.data).toBe(msg.data);
        expect(retrieved!.server_timestamp).toBe(msg.server_timestamp);
      });
    });

    describe('getHead (audit H4)', () => {
      it('follows the chain, not the timestamps', async () => {
        const [m0, m1, m2] = createMessageChain(3);
        expect(await store.getHead(spaceId, 'test-topic')).toBeNull();
        await store.putMessages(spaceId, [m0, m1]);
        expect(await store.getHead(spaceId, 'test-topic')).toEqual({
          message_hash: m1.message_hash,
          server_timestamp: m1.server_timestamp,
        });
        // Newest by timestamp, but doesn't link to the head
        await store.putMessage(spaceId, createMessage({ server_timestamp: m2.server_timestamp + 99_999 }));
        // Links to the head, but isn't later
        await store.putMessage(spaceId, { ...m2, server_timestamp: m1.server_timestamp });
        expect((await store.getHead(spaceId, 'test-topic'))!.message_hash).toBe(m1.message_hash);
        // A rewritten copy of the head doesn't move it either
        await store.putMessage(spaceId, { ...m1, server_timestamp: m1.server_timestamp + 5 });
        expect((await store.getHead(spaceId, 'test-topic'))!.server_timestamp).toBe(m1.server_timestamp);
      });

      it('is kept when older messages are deleted, and dropped with everything', async () => {
        const msgs = createMessageChain(3);
        await store.putMessages(spaceId, msgs);
        await store.deleteMessages(spaceId, 'test-topic', msgs[2].server_timestamp + 1);
        expect(await store.countMessages(spaceId)).toBe(0);
        expect((await store.getHead(spaceId, 'test-topic'))!.message_hash).toBe(msgs[2].message_hash);
        await store.deleteMessages(spaceId, 'test-topic');
        expect(await store.getHead(spaceId, 'test-topic')).toBeNull();

        await store.putMessages(spaceId, createMessageChain(1, 'other'));
        await store.deleteMessages(spaceId);
        expect(await store.getHead(spaceId, 'other')).toBeNull();

        await store.putMessages(spaceId, createMessageChain(1, 'other'));
        await store.clear();
        expect(await store.getHead(spaceId, 'other')).toBeNull();
      });

      it('is per space and topic', async () => {
        const [a] = createMessageChain(1, 'a');
        await store.putMessage(spaceId, a);
        expect(await store.getHead(spaceId, 'b')).toBeNull();
        expect(await store.getHead('S' + 'b'.repeat(43), 'a')).toBeNull();
      });
    });

    describe('putMessages', () => {
      it('should store multiple messages at once', async () => {
        const messages = createMessageChain(5);

        await store.putMessages(spaceId, messages);

        for (const msg of messages) {
          const retrieved = await store.getMessage(spaceId, msg.topic_id, msg.message_hash);
          expect(retrieved).not.toBeNull();
          expect(retrieved!.message_hash).toBe(msg.message_hash);
        }
      });

      it('should handle empty array', async () => {
        await store.putMessages(spaceId, []);
        const count = await store.countMessages(spaceId);
        expect(count).toBe(0);
      });
    });

    describe('getMessages', () => {
      it('should retrieve messages by topic', async () => {
        const topic1Messages = createMessageChain(3, 'topic1');
        const topic2Messages = createMessageChain(2, 'topic2');

        await store.putMessages(spaceId, [...topic1Messages, ...topic2Messages]);

        const result = await store.getMessages(spaceId, 'topic1');
        expect(result).toHaveLength(3);
        expect(result.every(m => m.topic_id === 'topic1')).toBe(true);
      });

      it('should filter by timestamp range', async () => {
        const baseTime = 1000000;
        const messages = [
          createMessage({ server_timestamp: baseTime }),
          createMessage({ server_timestamp: baseTime + 1000 }),
          createMessage({ server_timestamp: baseTime + 2000 }),
          createMessage({ server_timestamp: baseTime + 3000 }),
          createMessage({ server_timestamp: baseTime + 4000 }),
        ];

        await store.putMessages(spaceId, messages);

        const result = await store.getMessages(spaceId, 'test-topic', {
          fromTimestamp: baseTime + 1000,
          toTimestamp: baseTime + 3000,
        });

        expect(result).toHaveLength(3);
        expect(result.every(m =>
          m.server_timestamp >= baseTime + 1000 &&
          m.server_timestamp <= baseTime + 3000
        )).toBe(true);
      });

      it('should respect limit parameter', async () => {
        const messages = createMessageChain(10);
        await store.putMessages(spaceId, messages);

        const result = await store.getMessages(spaceId, 'test-topic', { limit: 5 });
        expect(result).toHaveLength(5);
      });

      it('should return messages in ascending order by default', async () => {
        const messages = createMessageChain(5);
        // Shuffle before storing
        const shuffled = [...messages].sort(() => Math.random() - 0.5);
        await store.putMessages(spaceId, shuffled);

        const result = await store.getMessages(spaceId, 'test-topic');

        for (let i = 1; i < result.length; i++) {
          expect(result[i].server_timestamp).toBeGreaterThanOrEqual(result[i - 1].server_timestamp);
        }
      });

      it('should return messages in descending order when from > to', async () => {
        const baseTime = 1000000;
        const messages = [
          createMessage({ server_timestamp: baseTime }),
          createMessage({ server_timestamp: baseTime + 1000 }),
          createMessage({ server_timestamp: baseTime + 2000 }),
        ];
        await store.putMessages(spaceId, messages);

        const result = await store.getMessages(spaceId, 'test-topic', {
          fromTimestamp: baseTime + 2000,
          toTimestamp: baseTime,
        });

        expect(result).toHaveLength(3);
        for (let i = 1; i < result.length; i++) {
          expect(result[i].server_timestamp).toBeLessThanOrEqual(result[i - 1].server_timestamp);
        }
      });

      it('should filter by type when specified', async () => {
        const messages = [
          createMessage({ type: 'text' }),
          createMessage({ type: 'image' }),
          createMessage({ type: 'text' }),
        ];
        await store.putMessages(spaceId, messages);

        const result = await store.getMessages(spaceId, 'test-topic', { type: 'text' });
        expect(result).toHaveLength(2);
        expect(result.every(m => m.type === 'text')).toBe(true);
      });

      it('should return empty array for non-existent topic', async () => {
        const result = await store.getMessages(spaceId, 'non-existent-topic');
        expect(result).toHaveLength(0);
      });
    });

    describe('getLatestMessage', () => {
      it('should return the most recent message', async () => {
        const messages = createMessageChain(5);
        await store.putMessages(spaceId, messages);

        const latest = await store.getLatestMessage(spaceId, 'test-topic');

        expect(latest).not.toBeNull();
        expect(latest!.message_hash).toBe(messages[messages.length - 1].message_hash);
      });

      it('should return null for empty topic', async () => {
        const result = await store.getLatestMessage(spaceId, 'empty-topic');
        expect(result).toBeNull();
      });

      it('should filter by type', async () => {
        const baseTime = 1000000;
        const messages = [
          createMessage({ type: 'text', server_timestamp: baseTime }),
          createMessage({ type: 'image', server_timestamp: baseTime + 1000 }),
          createMessage({ type: 'text', server_timestamp: baseTime + 2000 }),
        ];
        await store.putMessages(spaceId, messages);

        const latest = await store.getLatestMessage(spaceId, 'test-topic', 'image');
        expect(latest).not.toBeNull();
        expect(latest!.type).toBe('image');
        expect(latest!.server_timestamp).toBe(baseTime + 1000);
      });
    });

    describe('getLatestTimestamp', () => {
      it('should return the timestamp of the most recent message', async () => {
        const messages = createMessageChain(3);
        await store.putMessages(spaceId, messages);

        const timestamp = await store.getLatestTimestamp(spaceId, 'test-topic');
        expect(timestamp).toBe(messages[messages.length - 1].server_timestamp);
      });

      it('should return null for empty topic', async () => {
        const result = await store.getLatestTimestamp(spaceId, 'empty-topic');
        expect(result).toBeNull();
      });
    });

    describe('deleteMessages', () => {
      it('should delete all messages in a space', async () => {
        const messages = createMessageChain(5);
        await store.putMessages(spaceId, messages);

        const deleted = await store.deleteMessages(spaceId);
        expect(deleted).toBe(5);

        const count = await store.countMessages(spaceId);
        expect(count).toBe(0);
      });

      it('should delete messages by topic', async () => {
        const topic1Messages = createMessageChain(3, 'topic1');
        const topic2Messages = createMessageChain(2, 'topic2');
        await store.putMessages(spaceId, [...topic1Messages, ...topic2Messages]);

        const deleted = await store.deleteMessages(spaceId, 'topic1');
        expect(deleted).toBe(3);

        const remaining = await store.getMessages(spaceId, 'topic2');
        expect(remaining).toHaveLength(2);
      });

      it('should delete messages before timestamp', async () => {
        const baseTime = 1000000;
        const messages = [
          createMessage({ server_timestamp: baseTime }),
          createMessage({ server_timestamp: baseTime + 1000 }),
          createMessage({ server_timestamp: baseTime + 2000 }),
        ];
        await store.putMessages(spaceId, messages);

        const deleted = await store.deleteMessages(spaceId, undefined, baseTime + 1500);
        expect(deleted).toBe(2);

        const remaining = await store.getMessages(spaceId, 'test-topic');
        expect(remaining).toHaveLength(1);
        expect(remaining[0].server_timestamp).toBe(baseTime + 2000);
      });

      it('should not affect other spaces', async () => {
        const space2 = 'S' + 'b'.repeat(43);
        const space1Messages = createMessageChain(2);
        const space2Messages = createMessageChain(3);

        await store.putMessages(spaceId, space1Messages);
        await store.putMessages(space2, space2Messages);

        await store.deleteMessages(spaceId);

        expect(await store.countMessages(spaceId)).toBe(0);
        expect(await store.countMessages(space2)).toBe(3);
      });
    });

    describe('clear', () => {
      it('should delete all messages', async () => {
        const space2 = 'S' + 'b'.repeat(43);
        await store.putMessages(spaceId, createMessageChain(5));
        await store.putMessages(space2, createMessageChain(3));

        await store.clear();

        expect(await store.countMessages()).toBe(0);
      });
    });

    describe('countMessages', () => {
      it('should count all messages', async () => {
        await store.putMessages(spaceId, createMessageChain(5));

        const count = await store.countMessages();
        expect(count).toBe(5);
      });

      it('should count messages by space', async () => {
        const space2 = 'S' + 'b'.repeat(43);
        await store.putMessages(spaceId, createMessageChain(5));
        await store.putMessages(space2, createMessageChain(3));

        expect(await store.countMessages(spaceId)).toBe(5);
        expect(await store.countMessages(space2)).toBe(3);
        expect(await store.countMessages()).toBe(8);
      });
    });

    describe('space isolation', () => {
      it('should isolate messages between spaces', async () => {
        const space2 = 'S' + 'b'.repeat(43);
        const space1Messages = createMessageChain(2);
        const space2Messages = createMessageChain(3);

        await store.putMessages(spaceId, space1Messages);
        await store.putMessages(space2, space2Messages);

        const space1Result = await store.getMessages(spaceId, 'test-topic');
        const space2Result = await store.getMessages(space2, 'test-topic');

        expect(space1Result).toHaveLength(2);
        expect(space2Result).toHaveLength(3);
      });

      it('should not find message from different space', async () => {
        const space2 = 'S' + 'b'.repeat(43);
        const msg = createMessage();
        await store.putMessage(spaceId, msg);

        const result = await store.getMessage(space2, msg.topic_id, msg.message_hash);
        expect(result).toBeNull();
      });
    });
  });
}

// Run tests for InMemoryMessageStore
testMessageStore(
  'InMemoryMessageStore',
  async () => new InMemoryMessageStore()
);

// Run tests for IndexedDBMessageStore
let idbStore: IndexedDBMessageStore | null = null;

testMessageStore(
  'IndexedDBMessageStore',
  async () => {
    idbStore = new IndexedDBMessageStore('test-reeeductio-messages');
    await idbStore.open();
    return idbStore;
  },
  async () => {
    if (idbStore) {
      await idbStore.deleteDatabase();
      idbStore = null;
    }
  }
);

// Additional IndexedDB-specific tests
describe('IndexedDBMessageStore specific', () => {
  let store: IndexedDBMessageStore;
  const spaceId = 'S' + 'a'.repeat(43);

  beforeEach(async () => {
    store = new IndexedDBMessageStore('test-idb-specific');
    await store.open();
  });

  afterEach(async () => {
    await store.deleteDatabase();
  });

  it('should auto-open on first operation', async () => {
    const autoOpenStore = new IndexedDBMessageStore('test-auto-open');
    // Don't call open() explicitly

    const msg = createMessage();
    await autoOpenStore.putMessage(spaceId, msg);

    const retrieved = await autoOpenStore.getMessage(spaceId, msg.topic_id, msg.message_hash);
    expect(retrieved).not.toBeNull();

    await autoOpenStore.deleteDatabase();
  });

  it('should handle close and reopen', async () => {
    const msg = createMessage();
    await store.putMessage(spaceId, msg);

    store.close();

    // Reopen by calling open() again
    await store.open();

    const retrieved = await store.getMessage(spaceId, msg.topic_id, msg.message_hash);
    expect(retrieved).not.toBeNull();
    expect(retrieved!.message_hash).toBe(msg.message_hash);
  });

  it('preserves explicit null and non-null state_head values across close and reopen', async () => {
    const messages = [
      createMessage({ topic_id: 'persistent-null-state-head', state_head: null, server_timestamp: 1_000 }),
      createMessage({
        topic_id: 'persistent-anchored-state-head',
        state_head: CANONICAL_STATE_HEAD,
        server_timestamp: 2_000,
      }),
    ];
    await store.putMessages(spaceId, messages);

    store.close();
    await store.open();

    await expectStateHeadRoundTrips(store, spaceId, messages);
  });

  it('should persist data across store instances', async () => {
    const dbName = 'test-persistence';
    const store1 = new IndexedDBMessageStore(dbName);
    await store1.open();

    const msg = createMessage();
    await store1.putMessage(spaceId, msg);
    store1.close();

    // Create new instance with same db name
    const store2 = new IndexedDBMessageStore(dbName);
    await store2.open();

    const retrieved = await store2.getMessage(spaceId, msg.topic_id, msg.message_hash);
    expect(retrieved).not.toBeNull();
    expect(retrieved!.message_hash).toBe(msg.message_hash);

    await store2.deleteDatabase();
  });

  it('keeps the head across store instances (a restart)', async () => {
    const dbName = 'test-head-persistence';
    const store1 = new IndexedDBMessageStore(dbName);
    const msgs = createMessageChain(2);
    await store1.putMessages(spaceId, msgs);
    store1.close();

    const store2 = new IndexedDBMessageStore(dbName);
    expect((await store2.getHead(spaceId, 'test-topic'))!.message_hash).toBe(msgs[1].message_hash);
    await store2.deleteDatabase();
  });

  it('discards messages cached by schema version 1 (audit H4)', async () => {
    const dbName = 'test-v1-upgrade';
    await new Promise<void>((resolve, reject) => {
      const request = indexedDB.open(dbName, 1);
      request.onupgradeneeded = () => {
        const v1 = request.result.createObjectStore('messages', { keyPath: '_key' });
        v1.createIndex('space_topic_time', ['_spaceId', 'topic_id', 'server_timestamp']);
        v1.createIndex('space_topic_type', ['_spaceId', 'topic_id', 'type']);
        v1.createIndex('space', '_spaceId');
        const msg = createMessage();
        v1.put({ ...msg, _key: `${spaceId}|${msg.topic_id}|${msg.message_hash}`, _spaceId: spaceId });
      };
      request.onsuccess = () => {
        request.result.close();
        resolve();
      };
      request.onerror = () => reject(request.error);
    });

    const upgraded = new IndexedDBMessageStore(dbName);
    expect(await upgraded.countMessages()).toBe(0);
    await upgraded.putMessages(spaceId, createMessageChain(1));
    expect(await upgraded.countMessages()).toBe(1);
    await upgraded.deleteDatabase();
  });

  it('discards schema version 2 messages without state_head and legacy heads on upgrade', async () => {
    const dbName = 'test-v2-upgrade';
    const legacy = createMessage({ topic_id: 'legacy-topic' });
    const legacyRow: Record<string, unknown> = {
      ...legacy,
      _key: `${spaceId}|${legacy.topic_id}|${legacy.message_hash}`,
      _spaceId: spaceId,
    };
    delete legacyRow.state_head;

    await new Promise<void>((resolve, reject) => {
      const request = indexedDB.open(dbName, 2);
      request.onupgradeneeded = () => {
        const v2 = request.result;
        const messages = v2.createObjectStore('messages', { keyPath: '_key' });
        messages.createIndex('space_topic_time', ['_spaceId', 'topic_id', 'server_timestamp']);
        messages.createIndex('space_topic_type', ['_spaceId', 'topic_id', 'type']);
        messages.createIndex('space', '_spaceId');
        messages.put(legacyRow);

        const heads = v2.createObjectStore('heads', { keyPath: '_key' });
        heads.put({
          _key: `${spaceId}|${legacy.topic_id}`,
          message_hash: legacy.message_hash,
          server_timestamp: legacy.server_timestamp,
        });
      };
      request.onsuccess = () => {
        request.result.close();
        resolve();
      };
      request.onerror = () => reject(request.error);
    });

    const upgraded = new IndexedDBMessageStore(dbName);
    await upgraded.open();

    expect(await upgraded.countMessages()).toBe(0);
    expect(await upgraded.getMessage(spaceId, legacy.topic_id, legacy.message_hash)).toBeNull();
    expect(await upgraded.getMessages(spaceId, legacy.topic_id)).toEqual([]);
    expect(await upgraded.getLatestMessage(spaceId, legacy.topic_id)).toBeNull();
    expect(await upgraded.getHead(spaceId, legacy.topic_id)).toBeNull();

    await upgraded.deleteDatabase();
  });

  it('should delete database completely', async () => {
    const msg = createMessage();
    await store.putMessage(spaceId, msg);

    await store.deleteDatabase();

    // Create new store with same name - should be empty
    const newStore = new IndexedDBMessageStore('test-idb-specific');
    await newStore.open();

    const count = await newStore.countMessages();
    expect(count).toBe(0);

    await newStore.deleteDatabase();
  });
});
