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
import { validateMessageFields, validateStateMessageAnchor, validateTopicId, verifyMessage } from './messages.js';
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
  /** Every row fetched from the server for this read, including gap fills. */
  fresh?: Message[];
}

/** Messages to deliver for one streamed message (missed ones first), and whether to cache them. */
export interface StreamStep {
  /** Outgoing rows and rows eligible for the optional durable cache write. */
  messages: Message[];
  /** Outgoing rows plus proof-only rows that must be authorized. */
  authorize: Message[];
  cacheable: boolean;
  /** Head to install after a successful commit; null for a replay/no-op. */
  head: ChainHead | null;
}

/** The durable and Space heads, reconciled to one proven effective head. */
export interface ReconciledTopicHeads {
  storeHead: ChainHead | null;
  spaceHead: ChainHead | null;
  head: ChainHead | null;
  /** Continuous messages from the older head (exclusive) through the effective head. */
  prefix: Message[];
}

/** Fresh rows and every proof row that must be authorized before use. */
export interface FreshRowValidation {
  reconciled: ReconciledTopicHeads;
  authorize: Message[];
  /** Newest validated Space head to install, or null when no forward advance is proven. */
  head: ChainHead | null;
}

/** A validated historical cache write and the Space head it may advance. */
export interface HistoricalCachePlan {
  toCache: Message[];
  /** Includes fetched reconciliation rows as well as rows being cached. */
  authorize: Message[];
  /** Null when the Space head must remain unchanged. */
  head: ChainHead | null;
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
  validateTopicId(topicId);
  const [lo, hi] = isReverse(from, to) ? [to, from] : [from, to];
  const ordered = [...msgs].sort(byTimestamp);
  for (const msg of ordered) {
    validateMessageFields(msg);
    validateStateMessageAnchor(msg);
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
  validateTopicId(topicId);
  validateMessageFields(first);
  validateStateMessageAnchor(first);
  if (first.topic_id !== topicId) {
    throw new ChainError(`Message ${first.message_hash} is in topic '${first.topic_id}', expected '${topicId}'`);
  }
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
    validateMessageFields(msg);
    validateStateMessageAnchor(msg);
    if (msg.message_hash !== prev || msg.topic_id !== topicId) {
      throw new ChainError(`Gap fetch returned message ${msg.message_hash}, expected ${prev} in topic '${topicId}'`);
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
    return { messages: ordered, toCache: ordered, fresh: ordered };
  }

  const cached = await store.getMessages(spaceId, topicId, { fromTimestamp: from, toTimestamp: to, limit });

  if (to !== undefined && to <= head.server_timestamp) {
    if (cached.length > 0) return { messages: cached, toCache: [], fresh: [] };
    const tail = await oldestCached(store, spaceId, topicId);
    if (tail !== null && from !== undefined && from >= tail.server_timestamp) {
      // The cache holds every message between its oldest and the head
      return { messages: [], toCache: [], fresh: [] };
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
    return { messages: ordered, toCache: linked ? ordered : [], fresh: ordered };
  }

  const echo = from === undefined || from <= head.server_timestamp;
  const serverFrom = echo ? head.server_timestamp : from;
  let fresh = checkChain(await fetcher.list(query(serverFrom, to, limit)), topicId, serverFrom, to);
  const freshRows = [...fresh];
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
    const gap = await linkToHead(head, fresh[0], topicId, fetcher);
    fresh = [...gap, ...fresh];
    freshRows.push(...gap);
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
  return { messages: merged.slice(0, limit), toCache: fresh, fresh: uniqueMessages(freshRows) };
}

/** Return the immutable head metadata for a full message. */
function messageHead(msg: Message): ChainHead {
  return { message_hash: msg.message_hash, server_timestamp: msg.server_timestamp };
}

/** Fetch through verified durable rows first, then through the verified server fetcher. */
function storeBackedFetcher(
  store: MessageStore | null,
  spaceId: string,
  topicId: string,
  fetcher: TopicFetcher
): TopicFetcher {
  return {
    list: (q) => fetcher.list(q),
    get: async (messageHash) => {
      const msg = store
        ? await store.getMessage(spaceId, topicId, messageHash) ?? await fetcher.get(messageHash)
        : await fetcher.get(messageHash);
      if (msg === null) return null;
      validateMessageFields(msg);
      validateStateMessageAnchor(msg);
      if (msg.message_hash !== messageHash || msg.topic_id !== topicId) {
        throw new ChainError(`Fetched message ${msg.message_hash}, expected ${messageHash} in topic '${topicId}'`);
      }
      return msg;
    },
  };
}

/** Fetch and validate the full message behind a head, including its unsigned timestamp. */
async function fullHeadMessage(
  topicId: string,
  head: ChainHead,
  fetcher: TopicFetcher
): Promise<Message> {
  const msg = await fetcher.get(head.message_hash);
  if (msg === null) {
    throw new ChainError(`The server has no message ${head.message_hash} needed to reconcile topic '${topicId}'`);
  }
  if (msg.message_hash !== head.message_hash || msg.server_timestamp !== head.server_timestamp) {
    throw new ChainError(`The server changed the timestamp or identity of head ${head.message_hash}`);
  }
  return msg;
}

/**
 * Reconcile durable and Space-lifetime heads without trusting timestamp order
 * as evidence. Timestamps select the walk direction; prev_hash links prove it.
 */
export async function reconcileTopicHeads(
  store: MessageStore | null,
  spaceId: string,
  topicId: string,
  spaceHeads: Map<string, ChainHead>,
  fetcher: TopicFetcher
): Promise<ReconciledTopicHeads> {
  validateTopicId(topicId);
  const storeHead = store ? await store.getHead(spaceId, topicId) : null;
  const spaceHead = spaceHeads.get(topicId) ?? null;
  const backed = storeBackedFetcher(store, spaceId, topicId, fetcher);
  if (storeHead === null && spaceHead === null) {
    return { storeHead, spaceHead, head: null, prefix: [] };
  }
  if (storeHead === null || spaceHead === null) {
    return { storeHead, spaceHead, head: storeHead ?? spaceHead, prefix: [] };
  }
  if (storeHead.message_hash === spaceHead.message_hash) {
    if (storeHead.server_timestamp !== spaceHead.server_timestamp) {
      throw new ChainError(`The server changed the timestamp of message ${storeHead.message_hash}`);
    }
    return { storeHead, spaceHead, head: storeHead, prefix: [] };
  }
  if (storeHead.server_timestamp === spaceHead.server_timestamp) {
    throw new ChainError(`Different topic heads in '${topicId}' have the same timestamp`);
  }

  const older = storeHead.server_timestamp < spaceHead.server_timestamp ? storeHead : spaceHead;
  const newer = older === storeHead ? spaceHead : storeHead;
  const newerMsg = await fullHeadMessage(topicId, newer, backed);
  const gap = await linkToHead(older, newerMsg, topicId, backed);
  return { storeHead, spaceHead, head: messageHead(newerMsg), prefix: [...gap, newerMsg] };
}

/** Return a continuous segment from head (exclusive) through msg (inclusive). */
async function pathFromHead(
  head: ChainHead,
  msg: Message,
  topicId: string,
  fetcher: TopicFetcher
): Promise<Message[]> {
  return [...await linkToHead(head, msg, topicId, fetcher), msg];
}

/** Deduplicate authorization inputs without hiding timestamp disagreement. */
function uniqueMessages(messages: Message[]): Message[] {
  const byHash = new Map<string, Message>();
  for (const msg of messages) {
    const previous = byHash.get(msg.message_hash);
    if (previous) {
      if (previous.server_timestamp !== msg.server_timestamp) {
        throw new ChainError(`The server changed the timestamp of message ${msg.message_hash}`);
      }
      continue;
    }
    byHash.set(msg.message_hash, msg);
  }
  return [...byHash.values()];
}

/** Require one continuous segment and return its newest row as a new anchor. */
function continuousSegmentHead(rows: Message[], topicId: string): ChainHead | null {
  const ordered = [...uniqueMessages(rows)].sort(byTimestamp);
  if (ordered.length === 0) return null;
  for (let i = 1; i < ordered.length; i++) {
    if (ordered[i].prev_hash !== ordered[i - 1].message_hash ||
        ordered[i].server_timestamp <= ordered[i - 1].server_timestamp) {
      throw new ChainError(`Rows in topic '${topicId}' do not form one continuous verified segment`);
    }
  }
  const segment = checkChain(ordered, topicId);
  return messageHead(segment[segment.length - 1]);
}

/** Compute a forward Space-head advance from rows whose ancestry was proven. */
function validatedHead(reconciled: ReconciledTopicHeads, rows: Message[], topicId: string): ChainHead | null {
  const effective = reconciled.head;
  const space = reconciled.spaceHead;
  if (effective === null) return continuousSegmentHead(rows, topicId);
  if (rows.length === 0) return null;

  // Reconciliation can prove that the durable head is newer than the Space
  // head. Otherwise only a validated descendant of the effective head advances.
  let candidate: ChainHead | null =
    space === null || effective.message_hash !== space.message_hash ? effective : null;
  for (const row of uniqueMessages(rows)) {
    if (row.server_timestamp <= effective.server_timestamp) continue;
    if (candidate === null || row.server_timestamp > candidate.server_timestamp) {
      candidate = messageHead(row);
    } else if (row.server_timestamp === candidate.server_timestamp && row.message_hash !== candidate.message_hash) {
      throw new ChainError(`Different validated heads in topic '${topicId}' have the same timestamp`);
    }
  }
  if (candidate === null) return null;
  if (space !== null) {
    if (candidate.server_timestamp < space.server_timestamp) {
      throw new ChainError(`Refusing to move topic '${topicId}' backward from ${space.message_hash}`);
    }
    if (candidate.server_timestamp === space.server_timestamp) {
      if (candidate.message_hash !== space.message_hash) {
        throw new ChainError(`Different validated heads in topic '${topicId}' have the same timestamp`);
      }
      return null;
    }
  }
  return candidate;
}

/**
 * Prove every fresh row is on the reconciled head's chain before it is used.
 * Timestamps choose only the walk direction; prev_hash links are the proof.
 * All rows fetched for proof are returned for authorization by the caller.
 */
export async function validateFreshRows(
  store: MessageStore | null,
  spaceId: string,
  topicId: string,
  spaceHeads: Map<string, ChainHead>,
  rows: Message[],
  fetcher: TopicFetcher
): Promise<FreshRowValidation> {
  validateTopicId(topicId);
  const verifyingFetcher: TopicFetcher = {
    list: async (q) => {
      const messages = await fetcher.list(q);
      for (const msg of messages) await verifyMessage(spaceId, msg, { topicId });
      return messages;
    },
    get: async (messageHash) => {
      const msg = await fetcher.get(messageHash);
      if (msg !== null) await verifyMessage(spaceId, msg, { topicId, messageHash });
      return msg;
    },
  };
  const reconciled = await reconcileTopicHeads(store, spaceId, topicId, spaceHeads, verifyingFetcher);
  const uniqueRows = uniqueMessages(rows);
  const authorize: Message[] = [...uniqueRows, ...reconciled.prefix];
  const effective = reconciled.head;
  if (effective === null) {
    for (const row of uniqueRows) await verifyMessage(spaceId, row, { topicId, messageHash: row.message_hash });
    return { reconciled, authorize: uniqueMessages(authorize), head: validatedHead(reconciled, uniqueRows, topicId) };
  }

  const backed = storeBackedFetcher(store, spaceId, topicId, verifyingFetcher);
  const effectiveMsg = reconciled.prefix.length > 0
    ? reconciled.prefix[reconciled.prefix.length - 1]
    : await fullHeadMessage(topicId, effective, backed);
  authorize.push(effectiveMsg);
  if (effectiveMsg.message_hash !== effective.message_hash || effectiveMsg.server_timestamp !== effective.server_timestamp) {
    throw new ChainError(`The server changed the timestamp or identity of head ${effective.message_hash}`);
  }

  const ordered = [...uniqueRows].sort(byTimestamp);
  const timestampOwners = new Map<number, string>();
  for (const row of ordered) {
    await verifyMessage(spaceId, row, { topicId, messageHash: row.message_hash });
    validateMessageFields(row);
    validateStateMessageAnchor(row);
    if (row.topic_id !== topicId) {
      throw new ChainError(`Message ${row.message_hash} is in topic '${row.topic_id}', expected '${topicId}'`);
    }
    if (row.message_hash === effective.message_hash && row.server_timestamp !== effective.server_timestamp) {
      throw new ChainError(`The server changed the timestamp of message ${row.message_hash}`);
    }
    if (row.server_timestamp === effective.server_timestamp && row.message_hash !== effective.message_hash) {
      throw new ChainError(`Different messages in topic '${topicId}' have the same timestamp`);
    }
    const owner = timestampOwners.get(row.server_timestamp);
    if (owner !== undefined && owner !== row.message_hash) {
      throw new ChainError(`Different messages in topic '${topicId}' have the same timestamp`);
    }
    timestampOwners.set(row.server_timestamp, row.message_hash);
  }

  // A continuous supplied segment proves all of its rows through its endpoint;
  // this avoids redundant walks for long, valid pages. Disjoint segments are
  // proved independently and every fetched walk remains bounded by MAX_GAP.
  const groups: Message[][] = [];
  let group: Message[] = [];
  for (const row of ordered) {
    const previous = group[group.length - 1];
    if (previous && (row.prev_hash !== previous.message_hash || row.server_timestamp <= previous.server_timestamp)) {
      groups.push(group);
      group = [];
    }
    group.push(row);
  }
  if (group.length > 0) groups.push(group);

  for (const supplied of groups) {
    const segment = checkChain(supplied, topicId);
    if (segment.some((row) => row.message_hash === effective.message_hash)) {
      authorize.push(...segment);
      continue;
    }
    const last = segment[segment.length - 1];
    const proof = last.server_timestamp < effective.server_timestamp
      ? await pathFromHead(messageHead(last), effectiveMsg, topicId, backed)
      : await pathFromHead(effective, last, topicId, backed);
    authorize.push(...segment, ...proof);
  }
  const head = validatedHead(reconciled, uniqueRows, topicId);
  if (head !== null && head.message_hash !== effective.message_hash) {
    const candidate = uniqueRows.find((row) => row.message_hash === head.message_hash);
    if (!candidate) throw new ChainError(`Validated head ${head.message_hash} has no full message`);
    const candidateGroup = groups.find((supplied) => supplied.some((row) => row.message_hash === head.message_hash));
    const continuous = new Set((candidateGroup ?? []).map((row) => row.message_hash));
    for (const row of uniqueRows) {
      if (row.server_timestamp <= effective.server_timestamp || continuous.has(row.message_hash)) continue;
      if (row.message_hash === head.message_hash) continue;
      if (row.server_timestamp >= head.server_timestamp) {
        throw new ChainError(`Returned rows in topic '${topicId}' do not share one validated head`);
      }
      // Independent rows are allowed only when verified links connect them to
      // the selected head. This rejects conflicting descendants in one batch.
      const proof = await pathFromHead(messageHead(row), candidate, topicId, backed);
      authorize.push(...proof);
    }
  }
  return { reconciled, authorize: uniqueMessages(authorize), head };
}

/** Revalidate an older backfill against the oldest durable row, newest first. */
async function validateBackfill(
  store: MessageStore,
  spaceId: string,
  topicId: string,
  messages: Message[]
): Promise<void> {
  let tail = await oldestCached(store, spaceId, topicId);
  for (const msg of [...messages].reverse()) {
    const existing = await store.getMessage(spaceId, topicId, msg.message_hash);
    if (existing && existing.server_timestamp !== msg.server_timestamp) {
      throw new ChainError(`The server changed the timestamp of message ${msg.message_hash}`);
    }
    if (tail === null) {
      if (existing) continue;
      throw new ChainError(`Message ${msg.message_hash} has no durable anchor for historical caching`);
    }
    if (msg.message_hash === tail.message_hash) continue;
    if (tail.prev_hash === msg.message_hash && msg.server_timestamp < tail.server_timestamp) {
      tail = msg;
      continue;
    }
    // Already durable rows need no new write. New rows must be the immediate
    // predecessor of the current tail, not an arbitrary mid-chain segment.
    if (!existing) {
      throw new ChainError(`Historical message ${msg.message_hash} doesn't extend the durable chain`);
    }
  }
}

/**
 * Validate a historical read's complete cache segment against both anchors.
 * When a durable write is permitted, the returned segment is continuous from
 * the durable head; Space-only plans remain non-cacheable. Fetched proof rows
 * are included for authorization before any mutation.
 */
export async function planHistoricalCache(
  store: MessageStore,
  spaceId: string,
  topicId: string,
  spaceHeads: Map<string, ChainHead>,
  segment: Message[],
  fetcher: TopicFetcher
): Promise<HistoricalCachePlan> {
  const ordered = checkChain(segment, topicId);
  const reconciled = await reconcileTopicHeads(store, spaceId, topicId, spaceHeads, fetcher);
  if (ordered.length === 0) return { toCache: [], authorize: [], head: null };

  const backed = storeBackedFetcher(store, spaceId, topicId, fetcher);
  const durable = reconciled.storeHead;
  const space = reconciled.spaceHead;
  const effective = reconciled.head;
  const prefix = reconciled.prefix;
  const last = ordered[ordered.length - 1];

  if (effective === null) {
    // With no Space anchor there is no newer fork anchor to reconcile. Keep
    // the existing historical-read behavior; dual-anchor cases below always
    // require a proven continuous path before a durable write.
    return { toCache: ordered, authorize: uniqueMessages(ordered), head: messageHead(last) };
  }

  const effectiveMsg = prefix.length > 0
    ? prefix[prefix.length - 1]
    : await fullHeadMessage(topicId, effective, backed);
  if (effectiveMsg.message_hash !== effective.message_hash || effectiveMsg.server_timestamp !== effective.server_timestamp) {
    throw new ChainError(`The server changed the timestamp or identity of head ${effective.message_hash}`);
  }

  if (last.message_hash === effective.message_hash) {
    if (last.server_timestamp !== effective.server_timestamp) {
      throw new ChainError(`The server changed the timestamp of message ${last.message_hash}`);
    }
    if (durable === null) {
      // The effective head is Space-only. Return validated history without
      // creating a durable head from a historical segment.
      return {
        toCache: [],
        authorize: uniqueMessages([...ordered, effectiveMsg, ...prefix]),
        head: null,
      };
    }
    if (durable.message_hash !== effective.message_hash) {
      return {
        toCache: prefix,
        authorize: uniqueMessages([...ordered, ...prefix]),
        head: effective,
      };
    }
    return {
      toCache: [],
      authorize: uniqueMessages([...ordered, ...prefix]),
      head: space !== null && space.message_hash !== effective.message_hash ? effective : null,
    };
  }

  if (last.server_timestamp === effective.server_timestamp) {
    throw new ChainError(`Different messages in topic '${topicId}' have the same timestamp`);
  }

  if (last.server_timestamp < effective.server_timestamp) {
    // The complete ordered segment is older than the effective head. Proving
    // its last link to that head proves every earlier link in the segment.
    const proof = await pathFromHead(messageHead(last), effectiveMsg, topicId, backed);
    if (durable === null) {
      return { toCache: [], authorize: uniqueMessages([...ordered, ...proof]), head: null };
    }
    if (last.server_timestamp > durable.server_timestamp) {
      const forward = await pathFromHead(durable, last, topicId, backed);
      return {
        toCache: forward,
        authorize: uniqueMessages([...ordered, ...proof, ...forward]),
        head: null,
      };
    }
    await validateBackfill(store, spaceId, topicId, ordered);
    return { toCache: ordered, authorize: uniqueMessages([...ordered, ...proof]), head: null };
  }

  // The candidate ends above the effective head. Build the complete forward
  // path, then prepend the durable-to-effective reconciliation when needed.
  const forward = await pathFromHead(effective, last, topicId, backed);
  if (durable === null) {
    // A validated extension may advance the Space anchor, but there is no
    // durable anchor from which a cache write could safely start.
    return {
      toCache: [],
      authorize: uniqueMessages([effectiveMsg, ...ordered, ...forward, ...prefix]),
      head: messageHead(last),
    };
  }
  if (durable.message_hash !== effective.message_hash) {
    const toCache = [...prefix, ...forward];
    return { toCache, authorize: uniqueMessages([...ordered, ...toCache]), head: messageHead(last) };
  }
  return {
    toCache: forward,
    authorize: uniqueMessages([...ordered, ...prefix, ...forward]),
    head: messageHead(last),
  };
}

/**
 * Check one streamed (non-state) message against reconciled Space and durable
 * heads. Reconciliation rows precede the normal gap and incoming message so
 * authorization and caching cover one continuous validated segment.
 */
export async function streamStep(
  store: MessageStore | null,
  spaceId: string,
  spaceHeads: Map<string, ChainHead>,
  msg: Message,
  fetcher: TopicFetcher
): Promise<StreamStep> {
  const topicId = msg.topic_id;
  validateTopicId(topicId);
  validateMessageFields(msg);
  validateStateMessageAnchor(msg);
  const reconciled = await reconcileTopicHeads(store, spaceId, topicId, spaceHeads, fetcher);
  const { storeHead, spaceHead, head, prefix } = reconciled;

  const seen = store ? await store.getMessage(spaceId, topicId, msg.message_hash) : null;
  if (seen !== null) {
    validateMessageFields(seen);
    validateStateMessageAnchor(seen);
    if (seen.server_timestamp !== msg.server_timestamp || seen.topic_id !== topicId) {
      throw new ChainError(`The server changed the timestamp or topic of message ${msg.message_hash}`);
    }
  }
  const matchingAnchor = [storeHead, spaceHead].find((anchor) => anchor?.message_hash === msg.message_hash);
  if (matchingAnchor && matchingAnchor.server_timestamp !== msg.server_timestamp) {
    throw new ChainError(`The server changed the timestamp of message ${msg.message_hash}`);
  }
  if (matchingAnchor) {
    // Only an anchor-identical replay is a no-op. Its reconciliation proof is
    // authorized even though no proof-only row is yielded or cached.
    return {
      messages: [msg],
      authorize: uniqueMessages([msg, ...prefix]),
      cacheable: false,
      // Outgoing/cache replay is a no-op, but a proven newer durable head may
      // still reconcile the Space anchor forward.
      head: validatedHead(reconciled, [msg], topicId),
    };
  }

  if (seen !== null) {
    // Store membership is not ancestry proof. Validate the row and every proof
    // row before any outgoing delivery, cache write, or head advancement.
    const validation = await validateFreshRows(store, spaceId, topicId, spaceHeads, [msg], fetcher);
    const effective = validation.reconciled.head;
    if (effective === null || msg.server_timestamp < effective.server_timestamp) {
      // A proven ancestor/replay never moves the Space head backward. If the
      // durable head is newer, validation.head may reconcile Space forward.
      return {
        messages: [msg],
        authorize: validation.authorize,
        cacheable: false,
        head: validation.head,
      };
    }
    const gap = await linkToHead(effective, msg, topicId, fetcher);
    const messages = checkChain([...validation.reconciled.prefix, ...gap, msg], topicId);
    return {
      messages,
      authorize: uniqueMessages([...validation.authorize, ...messages]),
      cacheable: validation.reconciled.storeHead !== null,
      head: validation.head,
    };
  }

  if (head === null) {
    return {
      messages: [msg],
      authorize: [msg],
      cacheable: msg.prev_hash === null,
      head: messageHead(msg),
    };
  }
  const gap = await linkToHead(head, msg, topicId, fetcher);
  // The two walks are anchored independently; check and canonicalize their
  // joined segment before the caller authorizes or commits any part of it.
  const messages = checkChain([...prefix, ...gap, msg], topicId);
  return {
    messages,
    authorize: uniqueMessages(messages),
    cacheable: storeHead !== null,
    head: messageHead(msg),
  };
}
