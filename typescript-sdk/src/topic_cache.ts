/**
 * Fork and rollback checks for topics, and what may go into the local store.
 *
 * A client with a local store has already seen the head of each cached topic
 * (see `MessageStore.getHead`). Anything the server sends later must extend
 * that head: new messages link to it, directly or through gap fills fetched
 * by hash. A message that starts a new chain (`prev_hash` null), links
 * somewhere else, or isn't later than the one it links to, proves the server
 * forked or rewrote the topic, and throws ChainError. The same rules apply to
 * streamed messages. Timestamps must strictly increase along every chain.
 *
 * Only messages that extend the cached chain are written to the store, and
 * only after the caller has authorized them, so each topic's cached messages
 * stay one contiguous, verified piece of its chain. The state topic is never
 * cached here: only `syncState` writes it.
 *
 * Mirrors python-sdk/reeeductio/topic_cache.py.
 */

import { ChainError } from './exceptions.js';
import type { ChainHead, MessageStore } from './local_store.js';
import type { Message, MessageQuery } from './types.js';

/** How many messages a gap fill fetches by hash before giving up */
export const MAX_GAP = 10;

/** Fetches a topic's messages from the server (verified, not yet authorized). */
export interface TopicFetcher {
  list(query: MessageQuery): Promise<Message[]>;
  /** One message by hash, or null if the server has none */
  get(messageHash: string): Promise<Message | null>;
}

/** Result of a cached read: what to return, and what may be cached once authorized. */
export interface TopicRead {
  messages: Message[];
  toCache: Message[];
}

/** Messages to deliver for one streamed message (missed ones first), and whether to cache them. */
export interface StreamStep {
  messages: Message[];
  cacheable: boolean;
}

export function isReverse(from: number | undefined, to: number | undefined): boolean {
  return from !== undefined && to !== undefined && from > to;
}

function inRange(msg: Message, lo: number | undefined, hi: number | undefined): boolean {
  return (lo === undefined || msg.server_timestamp >= lo) && (hi === undefined || msg.server_timestamp <= hi);
}

function byTimestamp(a: Message, b: Message): number {
  return a.server_timestamp - b.server_timestamp;
}

function query(from: number | undefined, to: number | undefined, limit: number): MessageQuery {
  const q: MessageQuery = { limit };
  if (from !== undefined) q.from = from;
  if (to !== undefined) q.to = to;
  return q;
}

/**
 * Order messages by timestamp, and require them to form one chain: each links
 * to the one before it with a strictly later timestamp, and every message falls
 * in the requested range.
 *
 * @returns The messages, oldest first
 * @throws ChainError if they don't
 */
export function checkChain(msgs: Message[], topicId: string, from?: number, to?: number): Message[] {
  const [lo, hi] = isReverse(from, to) ? [to, from] : [from, to];
  const ordered = [...msgs].sort(byTimestamp);
  for (const msg of ordered) {
    if (!inRange(msg, lo, hi)) {
      throw new ChainError(`Message ${msg.message_hash} in topic '${topicId}' is outside the requested time range`);
    }
  }
  for (let i = 1; i < ordered.length; i++) {
    const prev = ordered[i - 1];
    const msg = ordered[i];
    if (msg.server_timestamp <= prev.server_timestamp) {
      throw new ChainError(`Messages in topic '${topicId}' share a timestamp (${msg.server_timestamp})`);
    }
    if (msg.prev_hash !== prev.message_hash) {
      throw new ChainError(
        `Chain validation failed: message ${msg.message_hash} in topic '${topicId}' ` +
          `links to ${msg.prev_hash}, not to ${prev.message_hash}`
      );
    }
  }
  return ordered;
}

/**
 * Connect a new message to the cached head, filling any gap by hash. Walks
 * back from `first` until a message links to the head. Every message on the
 * way must be later than the head and earlier than the one after it.
 *
 * @returns The gap-filling messages (not including `first`), oldest first
 * @throws ChainError if the walk reaches the start of a chain, a message the
 *   server doesn't have, or a timestamp at or before the head, or takes more
 *   than MAX_GAP fetches
 */
export async function linkToHead(
  head: ChainHead,
  first: Message,
  topicId: string,
  fetcher: TopicFetcher
): Promise<Message[]> {
  const gap: Message[] = [];
  let current = first;
  for (;;) {
    if (current.server_timestamp <= head.server_timestamp) {
      throw new ChainError(
        `Message ${current.message_hash} in topic '${topicId}' isn't later than ${head.message_hash}, ` +
          'which this client has already seen: the topic has forked or been rewritten'
      );
    }
    const prev = current.prev_hash;
    if (prev === head.message_hash) return gap;
    if (prev === null) {
      throw new ChainError(
        `Message ${current.message_hash} starts a new chain in topic '${topicId}', but this client ` +
          `has already seen ${head.message_hash} there: the topic has forked`
      );
    }
    if (gap.length >= MAX_GAP) {
      throw new ChainError(
        `New messages in topic '${topicId}' don't link to ${head.message_hash}, seen earlier, within ${MAX_GAP} messages`
      );
    }
    const msg = await fetcher.get(prev);
    if (msg === null) {
      throw new ChainError(
        `New messages in topic '${topicId}' don't link to the cached chain: ` +
          `the server has no message ${prev} to fill the gap`
      );
    }
    if (msg.server_timestamp >= current.server_timestamp) {
      throw new ChainError(
        `Message ${current.message_hash} in topic '${topicId}' isn't later than the message it links to`
      );
    }
    gap.unshift(msg);
    current = msg;
  }
}

/** The oldest cached message of a topic (cached messages are one contiguous chain). */
export async function oldestCached(store: MessageStore, spaceId: string, topicId: string): Promise<Message | null> {
  const rows = await store.getMessages(spaceId, topicId, { limit: 1 });
  return rows[0] ?? null;
}

/**
 * The cached chain from its first message to the stored head, following
 * prev_hash; timestamps play no part. Empty if the cache doesn't reach back to
 * the start of the chain.
 */
export async function cachedChain(store: MessageStore, spaceId: string, topicId: string): Promise<Message[]> {
  const head = await store.getHead(spaceId, topicId);
  if (head === null) return [];
  const rows = await store.getMessages(spaceId, topicId, { limit: Number.MAX_SAFE_INTEGER });
  const byHash = new Map(rows.map((m) => [m.message_hash, m]));
  const chain: Message[] = [];
  let current: string | null = head.message_hash;
  while (current !== null) {
    const msg = byHash.get(current);
    if (msg === undefined) return [];
    chain.push(msg);
    current = msg.prev_hash;
  }
  return chain.reverse();
}

/**
 * Whether one verified message may be cached on its own: it links to the
 * cached head, or is the message just before the oldest cached one, or starts
 * the chain of a topic with nothing cached.
 */
export async function extendsCache(store: MessageStore, spaceId: string, msg: Message): Promise<boolean> {
  const head = await store.getHead(spaceId, msg.topic_id);
  if (head === null) return msg.prev_hash === null;
  if (msg.prev_hash === head.message_hash && msg.server_timestamp > head.server_timestamp) return true;
  const tail = await oldestCached(store, spaceId, msg.topic_id);
  return tail !== null && tail.prev_hash === msg.message_hash && msg.server_timestamp < tail.server_timestamp;
}

/**
 * Read a (non-state) topic through the local store, for a forward range.
 *
 * - Nothing cached: fetch the range; it must form one chain.
 * - The range ends at or before the cached head: answer from the cache. If
 *   nothing there is cached, the server's messages must be older than the
 *   oldest cached one, and are cached only if they link to it.
 * - Otherwise fetch from the head's timestamp. The server must send the head
 *   back (or link to it through a gap), and new messages must extend it. If
 *   the range starts after the head, the fetch starts there and the gap back
 *   to the head is filled by hash.
 */
export async function readCached(
  store: MessageStore,
  spaceId: string,
  topicId: string,
  from: number | undefined,
  to: number | undefined,
  limit: number,
  fetcher: TopicFetcher
): Promise<TopicRead> {
  const head = await store.getHead(spaceId, topicId);
  if (head === null) {
    const ordered = checkChain(await fetcher.list(query(from, to, limit)), topicId, from, to);
    return { messages: ordered, toCache: ordered };
  }

  const cached = await store.getMessages(spaceId, topicId, { fromTimestamp: from, toTimestamp: to, limit });

  if (to !== undefined && to <= head.server_timestamp) {
    if (cached.length > 0) return { messages: cached, toCache: [] };
    const tail = await oldestCached(store, spaceId, topicId);
    if (tail !== null && from !== undefined && from >= tail.server_timestamp) {
      // The cache holds every message between its oldest and the head
      return { messages: [], toCache: [] };
    }
    const ordered = checkChain(await fetcher.list(query(from, to, limit)), topicId, from, to);
    const bound = tail !== null ? tail.server_timestamp : head.server_timestamp;
    for (const msg of ordered) {
      if (msg.server_timestamp >= bound && msg.message_hash !== head.message_hash) {
        throw new ChainError(
          `Message ${msg.message_hash} in topic '${topicId}' falls in the part of the chain this client ` +
            "has cached, but isn't in it: the topic has forked"
        );
      }
    }
    const linked = tail !== null && ordered.length > 0 && ordered[ordered.length - 1].message_hash === tail.prev_hash;
    return { messages: ordered, toCache: linked ? ordered : [] };
  }

  const echo = from === undefined || from <= head.server_timestamp;
  const serverFrom = echo ? head.server_timestamp : from;
  let fresh = checkChain(await fetcher.list(query(serverFrom, to, limit)), topicId, serverFrom, to);
  if (echo) {
    if (fresh.length === 0) {
      throw new ChainError(
        `The server no longer has message ${head.message_hash}, seen earlier in topic '${topicId}': ` +
          'the topic has forked or been rolled back'
      );
    }
    if (fresh[0].message_hash === head.message_hash) {
      if (fresh[0].server_timestamp !== head.server_timestamp) {
        throw new ChainError(`The server changed the timestamp of message ${head.message_hash}`);
      }
      fresh = fresh.slice(1);
    }
  }
  if (fresh.length > 0) {
    fresh = [...(await linkToHead(head, fresh[0], topicId, fetcher)), ...fresh];
  }

  const seen = new Set<string>();
  const merged: Message[] = [];
  for (const msg of [...cached, ...fresh]) {
    if (!seen.has(msg.message_hash) && inRange(msg, from, to)) {
      seen.add(msg.message_hash);
      merged.push(msg);
    }
  }
  merged.sort(byTimestamp);
  return { messages: merged.slice(0, limit), toCache: fresh };
}

/**
 * Check one streamed (non-state) message. It must extend its topic's head:
 * the cached head if there is one, otherwise the last message the stream
 * delivered for the topic (`sessionHeads`). A gap is filled by hash, and the
 * missed messages come first. A message already seen changes nothing. With no
 * head at all the message is the first one seen, and is cached only if it
 * starts its topic's chain.
 */
export async function streamStep(
  store: MessageStore | null,
  spaceId: string,
  sessionHeads: Map<string, ChainHead>,
  msg: Message,
  fetcher: TopicFetcher
): Promise<StreamStep> {
  const topicId = msg.topic_id;
  const storeHead = store ? await store.getHead(spaceId, topicId) : null;
  const head = storeHead ?? sessionHeads.get(topicId) ?? null;
  if (head === null) return { messages: [msg], cacheable: msg.prev_hash === null };

  let seen = store ? await store.getMessage(spaceId, topicId, msg.message_hash) : null;
  if (seen === null && msg.message_hash === head.message_hash) seen = msg;
  if (seen !== null) {
    if (seen.server_timestamp !== msg.server_timestamp) {
      throw new ChainError(`The server changed the timestamp of message ${msg.message_hash}`);
    }
    return { messages: [msg], cacheable: false };
  }

  const gap = await linkToHead(head, msg, topicId, fetcher);
  return { messages: [...gap, msg], cacheable: storeHead !== null };
}
