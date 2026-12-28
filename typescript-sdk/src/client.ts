/**
 * High-level Space client for reeeductio.
 *
 * Provides convenient methods for interacting with spaces, handling
 * authentication, messages, state, blobs, and data.
 */

import { AuthSession, AdminAuthSession } from './auth.js';
import {
  deriveKey,
  encryptAesGcm,
  decryptAesGcm,
  messageAad,
  dataAad,
  decodeBase64,
  toUserId,
  toToolId,
  generateKeyPair,
  stringToBytes,
} from './crypto.js';
import {
  postMessage,
  getMessages,
  getMessage,
  verifyMessage,
  validateTopicId,
  validateMessageType,
  validateMessageFields,
  validateMessageHash,
} from './messages.js';
import type { ChainHead, MessageStore } from './local_store.js';
import * as topicCache from './topic_cache.js';
import {
  ChainError,
  ChainConflictError,
  StateHeadConflictError,
  ValidationError,
  NotFoundError,
} from './exceptions.js';
import { StateReplay, authorizeMessage, authorizeDataEntry } from './replay.js';
import { setState, getStateHistory } from './state.js';
import { getData, setData } from './kvdata.js';
import { uploadBlob, downloadBlob, deleteBlob, encryptAndUploadBlob, downloadAndDecryptBlob } from './blobs.js';
import {
  performOpaqueRegistration,
  loginWithOpaque,
  createOpaqueSetup,
  OPAQUE_SERVER_SETUP_PATH,
  OPAQUE_USER_ROLE_ID,
  OPAQUE_USER_CAP_ID,
  OPAQUE_USER_MODIFY_CAP_ID,
} from './opaque.js';
import type {
  KeyPair,
  Message,
  MessageCreated,
  MessageQuery,
  MessagesResponse,
  DataSetResponse,
  BlobCreated,
  ApiError,
  Tool,
  ToolCreated,
  InvitationOptions,
  Capability,
  OpaqueRegistrationResult,
  EnableOpaqueResult,
} from './types.js';
import type { EncryptedBlobCreated } from './blobs.js';
import { createApiError } from './exceptions.js';

/**
 * Query for the current chain head: the newest message, in reverse order.
 *
 * The upper bound must not come from the client's clock. If the client is
 * even slightly behind the server, a message the server just wrote would be
 * "in the future" and get missed, and the next write would send a stale
 * prev_hash and fail with 409.
 */
const CHAIN_HEAD_QUERY: MessageQuery = { from: Number.MAX_SAFE_INTEGER, to: 0, limit: 1 };

/**
 * How many times an append (a write with no caller-supplied prev_hash) is
 * attempted before a chain conflict is given back to the caller.
 */
const MAX_APPEND_ATTEMPTS = 4;

const DEFAULT_INVITATION_TTL_MS = 24 * 60 * 60 * 1000;

function validToolLimit(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function validToolExpiry(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER;
}

function invitationLimits(maxUsers: number, expiresAt: number | undefined): { useLimit: number; expiresAt: number } {
  if (!validToolLimit(maxUsers) || maxUsers > Math.floor(Number.MAX_SAFE_INTEGER / 2)) {
    throw new ValidationError('maxUsers must be a non-negative safe integer');
  }
  const expiry = expiresAt ?? Date.now() + DEFAULT_INVITATION_TTL_MS;
  if (!validToolExpiry(expiry)) {
    throw new ValidationError('expiresAt must be a finite timestamp in milliseconds');
  }
  return { useLimit: 2 * maxUsers, expiresAt: expiry };
}

/** Short randomised pause between append attempts, so racing writers spread out. */
function appendBackoff(attempt: number): Promise<void> {
  const ms = 10 * 2 ** attempt + Math.random() * 20;
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** One logical WebSocket connection's view over a Space's live streams. */
export interface MessageStream {
  handleIncomingMessage(message: Message): Promise<void>;
  /** Sync verified state, then reset only this connection's highWaterMark. */
  reset(): Promise<void>;
}

/** Connection-local state; topic heads deliberately do not live here. */
interface StreamSession {
  highWaterMark: number | null;
}

/** Space-lifetime fork anchors and the one queue shared by every stream. */
interface SpaceStreamState {
  heads: Map<string, ChainHead>;
  queue: Promise<void>;
}

interface PreparedStateSync {
  replay: StateReplay;
  toCache: Message[];
}

/**
 * High-level client for interacting with a reeeductio space.
 *
 * Handles authentication, state management, messaging, blob storage, and key-value data.
 */
export class Space {
  /** Typed space identifier */
  readonly spaceId: string;
  /** Ed25519 key pair for authentication and signing */
  readonly keyPair: KeyPair;
  /** 256-bit root key for HKDF derivation */
  readonly symmetricRoot: Uint8Array;
  /** Base URL of the reeeductio server */
  readonly baseUrl: string;
  /** Authentication session manager */
  readonly auth: AuthSession;

  /** Derived key for message encryption (32 bytes) */
  readonly messageKey: Uint8Array;
  /** Derived key for data encryption (32 bytes) */
  readonly dataKey: Uint8Array;
  /** Derived key for state encryption (32 bytes) */
  readonly stateKey: Uint8Array;

  /** Optional 256-bit user-private key for encrypting data confidential against
   * other space members. Null when no userSymmetricKey was provided. */
  readonly userSymmetricKey: Uint8Array | null;
  /** Derived key for user-private message encryption (32 bytes), or null */
  readonly userMessageKey: Uint8Array | null;
  /** Derived key for user-private data encryption (32 bytes), or null */
  readonly userDataKey: Uint8Array | null;

  private fetchFn: typeof fetch;
  private localStore: MessageStore | null;
  /** Verified state, replayed from the start of the state chain (see syncState) */
  private stateReplay: StateReplay | null = null;
  /** Serializes state preparation and commit across REST and live streams. */
  private stateSync: Promise<unknown> | null = null;
  /**
   * Space-lifetime topic fork anchors and the single serialization domain for
   * live streams and historical topic-cache writes. Every MessageStream is a
   * connection view over this state.
   *
   * Intentional throughput tradeoff: the queue is held across network gap and
   * state fetches as well as authorization and commit. Thus unrelated topics
   * and connections in one Space can wait for one another, but head selection,
   * verification, and anchor advancement remain atomic. Do not narrow this to
   * a CPU-only lock to improve benchmarks. Independent Space instances have
   * independent queues and remain concurrent (subject to the store's one-writer
   * precondition when they share a mutable store).
   */
  private streamState: SpaceStreamState = { heads: new Map(), queue: Promise.resolve() };
  /** Backwards-compatible default connection view over the Space stream state. */
  private defaultMessageStream: MessageStream;

  constructor(options: {
    spaceId: string;
    keyPair: KeyPair;
    symmetricRoot: Uint8Array;
    baseUrl?: string;
    fetch?: typeof fetch;
    /** Optional local message store for caching. When provided,
     * messages are cached locally and retrieved from cache when available. */
    localStore?: MessageStore;
    /** Optional 256-bit (32-byte) user-private key for encrypting data that is
     * confidential against other space members. When provided, used to derive
     * userMessageKey and userDataKey for user-private encryption. */
    userSymmetricKey?: Uint8Array;
  }) {
    const { spaceId, keyPair, symmetricRoot, baseUrl = 'http://localhost:8000', userSymmetricKey } = options;

    if (symmetricRoot.length !== 32) {
      throw new Error(`symmetricRoot must be exactly 32 bytes, got ${symmetricRoot.length}`);
    }
    if (userSymmetricKey !== undefined && userSymmetricKey.length !== 32) {
      throw new Error(`userSymmetricKey must be exactly 32 bytes, got ${userSymmetricKey.length}`);
    }

    this.spaceId = spaceId;
    this.keyPair = keyPair;
    this.symmetricRoot = symmetricRoot;
    this.baseUrl = baseUrl.replace(/\/$/, ''); // Remove trailing slash
    this.fetchFn = options.fetch ?? fetch;
    this.localStore = options.localStore ?? null;

    // Derive encryption keys from symmetricRoot using HKDF
    // Include spaceId in info for domain separation
    this.messageKey = deriveKey(symmetricRoot, `message key | ${spaceId}`);
    this.dataKey = deriveKey(symmetricRoot, `data key | ${spaceId}`);
    // State key is a topic key for the "state" topic
    this.stateKey = deriveKey(this.messageKey, 'topic key | state');

    // Derive user-private encryption keys if a userSymmetricKey was provided.
    // These are confidential against other space members (including admins) because
    // userSymmetricKey is not shared with the space.
    this.userSymmetricKey = userSymmetricKey ?? null;
    if (userSymmetricKey !== undefined) {
      this.userMessageKey = deriveKey(userSymmetricKey, `user message key | ${spaceId}`);
      this.userDataKey = deriveKey(userSymmetricKey, `user data key | ${spaceId}`);
    } else {
      this.userMessageKey = null;
      this.userDataKey = null;
    }

    // Create authentication session and the backwards-compatible default
    // connection view. Its heads and queue come from the Space, not the view.
    this.auth = new AuthSession(this.baseUrl, spaceId, keyPair, this.fetchFn);
    this.defaultMessageStream = this.makeMessageStream();
  }

  /**
   * Get the user ID for this space's key pair.
   */
  getUserId(): string {
    return toUserId(this.keyPair.publicKey);
  }

  /**
   * Derive a topic key for encrypting messages in a specific topic.
   *
   * @param topicId - Topic identifier
   * @returns 32-byte topic key
   */
  deriveTopicKey(topicId: string): Uint8Array {
    validateTopicId(topicId);
    return deriveKey(this.messageKey, `topic key | ${topicId}`);
  }

  /**
   * Perform authentication.
   *
   * @returns JWT bearer token
   */
  async authenticate(): Promise<string> {
    const result = await this.auth.authenticate();
    return result.token;
  }

  // ============================================================
  // State Management
  // ============================================================

  /**
   * Get current plaintext state value at path.
   *
   * @param path - State path (e.g., "auth/users/U_abc123")
   * @returns State data
   */
  async getPlaintextState(path: string): Promise<Uint8Array> {
    const message = await this.verifiedState(path);
    return decodeBase64(message.data);
  }

  /**
   * Bring the verified state up to date with the server.
   *
   * The first call replays the state chain from its start (or from the local
   * store, if there is one), checking every state change against the state
   * just before it. Later calls fetch and check only new messages. A server
   * whose chain no longer extends what this client has already seen is
   * caught here (fork or rollback).
   *
   * Fork anchor: the local store's head for the state topic, the newest state
   * message this client has verified. The cached chain is rebuilt from it by
   * following prev_hash, never by timestamp. Each fetch starts at the verified
   * head's timestamp, and the server must send the head back first, so a chain
   * that dropped or replaced it is caught even when nothing new has been
   * added. Only the verified state-sync preparation/commit path writes the
   * state topic to the local store, after the whole sync has been checked.
   * Live state arrivals use that same staged commit only after authorization
   * and the connection watermark check pass.
   *
   * @returns The verified state replay
   * @throws ChainError if the chain forks, rolls back or fails hash checks
   * @throws SignatureError if a state message's signature is invalid
   * @throws UnauthorizedWriteError if a state change wasn't allowed
   */
  async syncState(): Promise<StateReplay> {
    return this.withStateSync(() => this._syncState());
  }

  /** Serialize the whole prepare/check/commit operation, not just network fetches. */
  private async withStateSync<T>(operation: () => Promise<T>): Promise<T> {
    while (this.stateSync) {
      await this.stateSync.catch(() => undefined);
    }
    const pending = operation();
    this.stateSync = pending;
    try {
      return await pending;
    } finally {
      if (this.stateSync === pending) this.stateSync = null;
    }
  }

  /**
   * Serialize every live and historical topic-cache operation on the Space queue.
   * Operations taking both locks must call this before withStateSync/syncState.
   */
  private async withStreamSync<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.streamState.queue.then(operation);
    this.streamState.queue = result.then(() => undefined, () => undefined);
    return result;
  }

  private async _syncState(): Promise<StateReplay> {
    const prepared = await this._prepareStateSync();
    return this._commitStateSync(prepared);
  }

  /** Verify into an isolated replay without mutating the current replay or cache. */
  private async _prepareStateSync(): Promise<PreparedStateSync> {
    const PAGE = 1000;
    const store = this.localStore;
    // The newest state message this client has verified, before anything new is added
    const anchor = store ? await store.getHead(this.spaceId, 'state') : null;
    const current = this.stateReplay;
    const replay = current ? current.clone() : new StateReplay(this.spaceId);
    if (current === null && store) {
      // Empty if the cache doesn't reach back to the start; then the server replays it all
      for (const msg of await topicCache.cachedChain(store, this.spaceId, 'state')) {
        await replay.apply(msg);
      }
    }
    for (;;) {
      const headTs = replay.headTimestamp;
      const response = await this._fetchMessagesFromServer('state', { from: headTs ?? 0, limit: PAGE });
      for (const msg of this.newStateMessages(replay, response.messages)) {
        await replay.apply(msg);
      }
      if (response.messages.length < PAGE) break;
    }
    this.checkCachedStateHead(replay, anchor);
    const start = anchor ? replay.positionOf(anchor.message_hash) + 1 : 0;
    return { replay, toCache: replay.messages.slice(start) };
  }

  /**
   * Commit only after every verification and live-watermark check has passed.
   * The caller must uphold the MessageStore precondition of one active writer;
   * this Space's queue/state lock does not serialize independent Space instances.
   */
  private async _commitStateSync(prepared: PreparedStateSync, additional: Message[] = []): Promise<StateReplay> {
    const toCache = additional.length > 0 ? [...prepared.toCache, ...additional] : prepared.toCache;
    if (this.localStore && toCache.length > 0) {
      // One store transaction covers state and topic messages for live accepts.
      await this.localStore.putMessages(this.spaceId, toCache);
    }
    this.stateReplay = prepared.replay;
    return prepared.replay;
  }

  /**
   * A page fetched from the verified head's timestamp, minus the head itself.
   * The server must send the head back first: if it doesn't, the head isn't
   * in its chain any more.
   */
  private newStateMessages(replay: StateReplay, page: Message[]): Message[] {
    const batch = [...page].sort((a, b) => a.server_timestamp - b.server_timestamp);
    if (replay.head === null) return batch;
    if (batch.length === 0 || batch[0].message_hash !== replay.head) {
      throw new ChainError(
        `State message ${replay.head}, already verified, isn't in the server's state chain: ` +
          'the chain has forked or been rolled back'
      );
    }
    if (batch[0].server_timestamp !== replay.headTimestamp) {
      throw new ChainError(`The server changed the timestamp of state message ${replay.head}`);
    }
    return batch.slice(1);
  }

  /**
   * The newest state message this client had verified must be in the verified
   * chain. Catches a server that dropped or rewrote the end of the chain, even
   * when the local store has gaps and the replay had to start from the server.
   */
  private checkCachedStateHead(replay: StateReplay, cached: ChainHead | null): void {
    if (cached && !replay.contains(cached.message_hash)) {
      throw new ChainError(
        `State message ${cached.message_hash}, seen earlier, isn't in the server's state chain: ` +
          'the chain has forked or been rolled back'
      );
    }
  }

  private async verifiedState(path: string): Promise<Message> {
    validateMessageType(path);
    const msg = (await this.syncState()).get(path);
    if (msg === null) {
      throw new NotFoundError(`No state found at path: ${path}`);
    }
    return msg;
  }

  /**
   * Get encrypted state value at path and decrypt it.
   *
   * @param path - State path
   * @returns Decrypted plaintext data
   */
  async getEncryptedState(path: string): Promise<Uint8Array> {
    const message = await this.verifiedState(path);

    // Base64 decode to get encrypted bytes
    const encryptedBytes = decodeBase64(message.data);

    // Decrypt using state key
    const plaintextBytes = decryptAesGcm(
      encryptedBytes,
      this.stateKey,
      messageAad(this.spaceId, 'state', path, message.sender)
    );

    return plaintextBytes;
  }

  /**
   * Set plaintext state value at path.
   *
   * @param path - State path
   * @param data - Plaintext data to store
   * @param prevHash - Expected previous message hash for compare-and-swap (`null`
   *   means the topic must be empty). Omit to append after whatever is newest,
   *   retrying on conflict.
   * @returns MessageCreated with message_hash and server_timestamp
   */
  async setPlaintextState(
    path: string,
    data: Uint8Array,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    validateMessageType(path);
    return this._setState(path, data, prevHash);
  }

  /**
   * Set encrypted state value at path.
   *
   * @param path - State path
   * @param data - Plaintext data to encrypt and store
   * @param prevHash - Expected previous message hash for compare-and-swap (`null`
   *   means the topic must be empty). Omit to append after whatever is newest,
   *   retrying on conflict.
   * @returns MessageCreated with message_hash and server_timestamp
   */
  async setEncryptedState(
    path: string,
    data: Uint8Array,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    validateMessageType(path);
    // Encrypt using state key
    const encryptedBytes = encryptAesGcm(data, this.stateKey, messageAad(this.spaceId, 'state', path, this.getUserId()));

    // Pass encrypted bytes directly - postMessage handles base64 encoding
    return this._setState(path, encryptedBytes, prevHash);
  }

  /**
   * Internal: set state value at path.
   */
  private async _setState(
    path: string,
    data: Uint8Array,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    validateMessageType(path);
    return this._writeToChain('state', prevHash, async (prev) => {
      const token = await this.auth.getToken();
      return setState(
        this.fetchFn,
        this.baseUrl,
        token,
        this.spaceId,
        path,
        data,
        prev,
        this.getUserId(),
        this.keyPair.privateKey
      );
    });
  }

  /**
   * Internal: run a write against a topic's hash chain.
   *
   * - `prevHash` given (a hash, or `null` for "the topic must be empty"):
   *   compare-and-swap. The write is tried once with exactly that prev_hash.
   *   If the topic has moved on, the server's 409 is thrown as a
   *   ChainConflictError and the caller decides what to do.
   * - `prevHash` undefined: append. The chain head is fetched from the
   *   server (never the local cache, which can lag behind) and the write is
   *   retried with a fresh head if another writer gets in first.
   */
  private async _writeToChain<T>(
    topicId: string,
    prevHash: string | null | undefined,
    write: (prevHash: string | null, stateHead: string | null) => Promise<T>
  ): Promise<T> {
    if (prevHash !== undefined) {
      // Explicit compare-and-swap is always one attempt. It still signs the
      // current verified state view (or its own previous head for state).
      return this.withStateSync(async () => {
        const prepared = await this._prepareStateSync();
        const value = await write(prevHash, topicId === 'state' ? prevHash : prepared.replay.head);
        await this._commitStateSync(prepared);
        return value;
      });
    }

    for (let attempt = 1; ; attempt++) {
      try {
        // Hold the state lock across head selection, signing, and commit so a
        // local operation cannot change the replay between those steps.
        return await this.withStateSync(async () => {
          const prepared = await this._prepareStateSync();
          const replay = prepared.replay;
          const msgs = await this._fetchMessagesFromServer(topicId, CHAIN_HEAD_QUERY);
          const headMessage = msgs.messages.length > 0 ? msgs.messages[0] : null;
          const head = headMessage?.message_hash ?? null;
          if (topicId === 'state' && head !== replay.head) {
            throw new StateHeadConflictError('The state head changed while preparing an append');
          }
          const value = await write(head, topicId === 'state' ? head : replay.head);
          await this._commitStateSync(prepared);
          return value;
        });
      } catch (e) {
        // Every conflict starts over with newly verified topic and state heads;
        // the callback therefore recomputes the hash and signature each time.
        if (!(e instanceof ChainConflictError) || attempt >= MAX_APPEND_ATTEMPTS) {
          throw e;
        }
        await appendBackoff(attempt);
      }
    }
  }

  /**
   * Get all state change messages (event log).
   *
   * @param query - Optional query parameters
   * @returns Messages response
   */
  async getStateHistory(query?: MessageQuery): Promise<MessagesResponse> {
    const token = await this.auth.getToken();
    const response = await getStateHistory(this.fetchFn, this.baseUrl, token, this.spaceId, query);
    await this.authorizeMessages(response.messages);
    return response;
  }

  // ============================================================
  // Message Management
  // ============================================================

  /**
   * Get messages from a topic, verified and authorized.
   *
   * Each message's hash and signature are checked, and its sender must have
   * been allowed to post to the topic at its signed state_head, according to
   * the verified state (see syncState). Messages must form one chain, with
   * strictly increasing timestamps, inside the requested range.
   *
   * With a local store, new messages must extend the reconciled durable and
   * Space-lifetime heads (see `readCached` and `planHistoricalCache` in
   * topic_cache.ts): a server that forks or rolls back a topic this client has
   * verified is caught with a ChainError. Planning, authorization, and caching
   * share the Space queue. Every fresh server row is chain-proven before it
   * is returned or cached; messages are cached only after authorization and
   * complete-segment validation. Reverse ranges (from > to) and
   * `validateChain: false` bypass the cache, not fresh-row validation.
   *
   * The state topic is served from the verified state replay, never from the
   * server's answer or the cache.
   *
   * @param topicId - Topic identifier
   * @param query - Optional query parameters
   * @param options - Caching and validation options
   * @returns Messages response
   */
  async getMessages(
    topicId: string,
    query?: MessageQuery,
    options?: {
      /** Whether to use local cache (default true) */
      useCache?: boolean;
      /**
       * Whether to check that messages link into a chain (default true).
       * Each message's hash and signature are verified either way.
       */
      validateChain?: boolean;
    }
  ): Promise<MessagesResponse> {
    validateTopicId(topicId);
    const useCache = options?.useCache ?? true;
    const validateChain = options?.validateChain ?? true;
    const from = query?.from;
    const to = query?.to;
    const limit = query?.limit ?? 100;

    if (topicId === 'state') {
      const all = (await this.syncState()).messagesInRange(from, to, Number.MAX_SAFE_INTEGER);
      return { messages: all.slice(0, limit), has_more: all.length > limit };
    }

    const store = this.localStore;
    if (!useCache || !store || !validateChain || topicCache.isReverse(from, to)) {
      return this.withStreamSync(async () => {
        const response = await this._fetchMessagesFromServer(topicId, query);
        const msgs = validateChain ? topicCache.checkChain(response.messages, topicId, from, to) : response.messages;
        if (msgs.length === 0) return { messages: msgs, has_more: response.has_more };
        const fetcher = this.topicFetcher(topicId);
        return this.withStateSync(async () => {
          const prepared = await this._prepareStateSync();
          for (const msg of msgs) authorizeMessage(prepared.replay, msg);
          const validation = await this.validateAndAuthorizeFreshRows(prepared, msgs, msgs, store, topicId, fetcher);
          this.checkSpaceHeadAdvance(topicId, validation.head);
          await this._commitStateSync(prepared);
          this.advanceSpaceHead(topicId, validation.head);
          return { messages: msgs, has_more: response.has_more };
        });
      });
    }

    return this.withStreamSync(async () => {
      let hasMore = false;
      const fetcher = this.topicFetcher(topicId, (more) => {
        hasMore = hasMore || more;
      });
      const read = await topicCache.readCached(store, this.spaceId, topicId, from, to, limit, fetcher);
      // Older/custom read planners may not provide fresh metadata; validating
      // all returned rows is the fail-closed compatibility fallback.
      const fresh = read.fresh ?? [...read.messages, ...read.toCache];
      const offered = [...read.messages, ...read.toCache, ...fresh];
      if (offered.length === 0) {
        return { messages: read.messages, has_more: hasMore || read.messages.length >= limit };
      }
      return this.withStateSync(async () => {
        const prepared = await this._prepareStateSync();
        // Preserve the existing authorization error ordering for server rows,
        // but keep the replay staged until reconciliation has succeeded.
        for (const msg of offered) authorizeMessage(prepared.replay, msg);
        // Plan the optional durable write without mutating anything, then
        // validate returned, cache, and proof evidence together. Cache
        // membership is not ancestry proof, and cacheability does not control
        // whether a proven descendant advances the Space anchor.
        const plan = await topicCache.planHistoricalCache(
          store,
          this.spaceId,
          topicId,
          this.streamState.heads,
          read.toCache,
          fetcher
        );
        const evidence = [...offered, ...plan.authorize, ...plan.toCache];
        const validation = await this.validateAndAuthorizeFreshRows(
          prepared,
          offered,
          evidence,
          store,
          topicId,
          fetcher
        );
        this.checkSpaceHeadAdvance(topicId, validation.head);
        // One commit covers verified state and the complete validated topic
        // segment. Within this Space and the one-active-writer store boundary,
        // a failed plan or authorization mutates neither head map.
        await this._commitStateSync(prepared, plan.toCache);
        this.advanceSpaceHead(topicId, validation.head);
        return { messages: read.messages, has_more: hasMore || read.messages.length >= limit };
      });
    });
  }

  /** Filter already-authorized rows without hiding timestamp disagreement. */
  private additionalAuthorizationMessages(offered: Message[], planned: Message[]): Message[] {
    const offeredTimestamps = new Map<string, number>();
    for (const msg of offered) {
      const previous = offeredTimestamps.get(msg.message_hash);
      if (previous !== undefined && previous !== msg.server_timestamp) {
        throw new ChainError(`The server changed the timestamp of message ${msg.message_hash}`);
      }
      offeredTimestamps.set(msg.message_hash, msg.server_timestamp);
    }
    return planned.filter((msg) => {
      const previous = offeredTimestamps.get(msg.message_hash);
      if (previous !== undefined && previous !== msg.server_timestamp) {
        throw new ChainError(`The server changed the timestamp of message ${msg.message_hash}`);
      }
      return previous === undefined;
    });
  }

  /** Validate offered rows and authorize every proof row in the staged replay. */
  private async validateAndAuthorizeFreshRows(
    prepared: PreparedStateSync,
    offered: Message[],
    rows: Message[],
    store: MessageStore | null,
    topicId: string,
    fetcher: topicCache.TopicFetcher
  ): Promise<topicCache.FreshRowValidation> {
    const validation = await topicCache.validateFreshRows(
      store,
      this.spaceId,
      topicId,
      this.streamState.heads,
      rows,
      fetcher
    );
    const additional = this.additionalAuthorizationMessages(offered, validation.authorize);
    for (const msg of additional) authorizeMessage(prepared.replay, msg);
    return validation;
  }

  /** Authorize against a staged replay, committing only if every message passes. */
  private async authorizeMessages(msgs: Message[]): Promise<void> {
    if (msgs.length === 0) return;
    await this.withStateSync(async () => {
      const prepared = await this._prepareStateSync();
      for (const msg of msgs) authorizeMessage(prepared.replay, msg);
      await this._commitStateSync(prepared);
    });
  }

  /** Find a proof row through verified list pages when by-hash lookup is unavailable. */
  private async findMessageInLists(topicId: string, messageHash: string): Promise<Message | null> {
    let from: number | undefined;
    try {
      for (;;) {
        const response = await this._fetchMessagesFromServer(topicId, { from, limit: 1000 });
        const found = response.messages.find((msg) => msg.message_hash === messageHash);
        if (found) return found;
        if (!response.has_more || response.messages.length === 0) return null;
        const last = response.messages[response.messages.length - 1];
        if (last.server_timestamp >= Number.MAX_SAFE_INTEGER) return null;
        if (from !== undefined && last.server_timestamp < from) return null;
        from = last.server_timestamp + 1;
      }
    } catch (e) {
      if (e instanceof ChainError || e instanceof ValidationError) throw e;
      return null;
    }
  }

  /** Fetches one topic's messages for topic_cache: verified, not yet authorized. */
  private topicFetcher(topicId: string, onPage?: (hasMore: boolean) => void): topicCache.TopicFetcher {
    return {
      list: async (q) => {
        const response = await this._fetchMessagesFromServer(topicId, q);
        onPage?.(response.has_more);
        return response.messages;
      },
      get: async (messageHash) => {
        try {
          const token = await this.auth.getToken();
          return await getMessage(this.fetchFn, this.baseUrl, token, this.spaceId, topicId, messageHash);
        } catch (e) {
          // A message that fails verification is an error, not a missing message
          // (ValidationError covers SignatureError and the field type checks)
          if (e instanceof ChainError || e instanceof ValidationError) throw e;
          if (!(e instanceof NotFoundError)) return null;
        }
        return this.findMessageInLists(topicId, messageHash);
      },
    };
  }

  /**
   * Get a specific message by hash.
   *
   * A state message comes from the verified state replay. Every other fresh
   * server row is hash/signature and ancestry checked before it is returned;
   * it is cached only if its complete segment extends the reconciled durable
   * and Space-lifetime heads.
   *
   * @param topicId - Topic identifier
   * @param messageHash - Typed message identifier
   * @param options - Caching options
   * @returns Message
   */
  async getMessage(
    topicId: string,
    messageHash: string,
    options?: { useCache?: boolean }
  ): Promise<Message> {
    validateTopicId(topicId);
    validateMessageHash(messageHash);
    if (topicId === 'state') {
      const verified = (await this.syncState()).getMessage(messageHash);
      if (verified) return verified;
    }
    const store = (options?.useCache ?? true) && topicId !== 'state' ? this.localStore : null;

    return this.withStreamSync(async () => {
      // Check local cache first. Membership is not ancestry proof, so cached
      // rows are reverified and validated before they can be returned.
      if (store) {
        const cached = await store.getMessage(this.spaceId, topicId, messageHash);
        if (cached) {
          return this.withStateSync(async () => {
            const prepared = await this._prepareStateSync();
            authorizeMessage(prepared.replay, cached);
            const validation = await this.validateAndAuthorizeFreshRows(
              prepared,
              [cached],
              [cached],
              store,
              topicId,
              this.topicFetcher(topicId)
            );
            this.checkSpaceHeadAdvance(topicId, validation.head);
            await this._commitStateSync(prepared);
            this.advanceSpaceHead(topicId, validation.head);
            return cached;
          });
        }
      }

      // Fetch from server (verified), preserving the existing authorization
      // error ordering before any cache planning or mutation.
      const token = await this.auth.getToken();
      const message = await getMessage(this.fetchFn, this.baseUrl, token, this.spaceId, topicId, messageHash);
      return this.withStateSync(async () => {
        const prepared = await this._prepareStateSync();
        authorizeMessage(prepared.replay, message);
        const fetcher = this.topicFetcher(topicId);
        const plan = store && (await topicCache.extendsCache(store, this.spaceId, message))
          ? await topicCache.planHistoricalCache(
              store,
              this.spaceId,
              topicId,
              this.streamState.heads,
              [message],
              fetcher
            )
          : null;
        const evidence = [message, ...(plan?.authorize ?? []), ...(plan?.toCache ?? [])];
        const validation = await this.validateAndAuthorizeFreshRows(
          prepared,
          [message],
          evidence,
          store,
          topicId,
          fetcher
        );
        // Cacheability controls only the optional durable write. Every proven
        // forward descendant installs its validated Space head before return.
        this.checkSpaceHeadAdvance(topicId, validation.head);
        await this._commitStateSync(prepared, plan?.toCache ?? []);
        this.advanceSpaceHead(topicId, validation.head);
        return message;
      });
    });
  }

  /**
   * Fetch messages directly from server without caching.
   */
  private async _fetchMessagesFromServer(
    topicId: string,
    query?: MessageQuery
  ): Promise<MessagesResponse> {
    validateTopicId(topicId);
    const token = await this.auth.getToken();
    return getMessages(this.fetchFn, this.baseUrl, token, this.spaceId, topicId, query);
  }

  /**
   * Post a message to a topic.
   *
   * @param topicId - Topic identifier
   * @param msgType - Message type/category
   * @param data - Message data (raw bytes)
   * @param prevHash - Expected previous message hash for compare-and-swap (`null`
   *   means the topic must be empty). Omit to append after whatever is newest,
   *   retrying on conflict.
   * @returns MessageCreated with message_hash and server_timestamp
   */
  async postMessage(
    topicId: string,
    msgType: string,
    data: Uint8Array,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    validateTopicId(topicId);
    validateMessageType(msgType);
    const message = await this._writeToChain(topicId, prevHash, async (prev, stateHead) => {
      const token = await this.auth.getToken();
      return postMessage(
        this.fetchFn,
        this.baseUrl,
        token,
        this.spaceId,
        topicId,
        msgType,
        data,
        prev,
        this.getUserId(),
        this.keyPair.privateKey,
        stateHead
      );
    });

    // Not cached here: the next getMessages picks it up, checked like any other
    // message (appends fetch the head from the server, never the cache)
    return message;
  }

  /**
   * Post an encrypted message to a topic.
   *
   * @param topicId - Topic identifier
   * @param msgType - Message type/category
   * @param plaintext - Plaintext message data
   * @param prevHash - Expected previous message hash for compare-and-swap (`null`
   *   means the topic must be empty). Omit to append after whatever is newest,
   *   retrying on conflict.
   * @returns MessageCreated
   */
  async postEncryptedMessage(
    topicId: string,
    msgType: string,
    plaintext: Uint8Array,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    validateTopicId(topicId);
    validateMessageType(msgType);
    const topicKey = this.deriveTopicKey(topicId);
    const encrypted = encryptAesGcm(plaintext, topicKey, messageAad(this.spaceId, topicId, msgType, this.getUserId()));
    return this.postMessage(topicId, msgType, encrypted, prevHash);
  }

  /**
   * Decrypt the data payload of an encrypted message.
   *
   * Derives the topic key and decrypts the message's base64-encoded data field.
   *
   * @param msg - Message with encrypted data payload
   * @param topicId - Topic identifier used to derive the decryption key
   * @returns Decrypted plaintext bytes
   */
  decryptMessageData(msg: Message, topicId: string): Uint8Array {
    validateTopicId(topicId);
    validateMessageFields(msg);
    const topicKey = this.deriveTopicKey(topicId);
    const encryptedBytes = decodeBase64(msg.data);
    return decryptAesGcm(encryptedBytes, topicKey, messageAad(this.spaceId, topicId, msg.type, msg.sender));
  }

  // ============================================================
  // Blob Management
  // ============================================================

  /**
   * Upload plaintext blob.
   *
   * @param data - Plaintext blob data
   * @returns BlobCreated with blob_id and size
   */
  async uploadPlaintextBlob(data: Uint8Array): Promise<BlobCreated> {
    const token = await this.auth.getToken();
    return uploadBlob(this.fetchFn, this.baseUrl, token, this.spaceId, data);
  }

  /**
   * Encrypt and upload a blob using a random per-blob DEK.
   *
   * @param data - Plaintext blob data to encrypt and upload
   * @param associatedData - Optional additional authenticated data (AAD)
   * @returns EncryptedBlobCreated with blob_id, size, and the generated DEK
   */
  async encryptAndUploadBlob(data: Uint8Array, associatedData?: Uint8Array): Promise<EncryptedBlobCreated> {
    const token = await this.auth.getToken();
    return encryptAndUploadBlob(this.fetchFn, this.baseUrl, token, this.spaceId, data, associatedData);
  }

  /**
   * Download plaintext blob.
   *
   * @param blobId - Typed blob identifier
   * @returns Plaintext blob data
   */
  async downloadPlaintextBlob(blobId: string): Promise<Uint8Array> {
    const token = await this.auth.getToken();
    return downloadBlob(this.fetchFn, this.baseUrl, token, this.spaceId, blobId);
  }

  /**
   * Download and decrypt an encrypted blob using the provided DEK.
   *
   * @param blobId - Typed blob identifier
   * @param key - 32-byte AES-256 data encryption key (DEK)
   * @param associatedData - Optional additional authenticated data (AAD)
   * @returns Decrypted plaintext blob data
   */
  async downloadAndDecryptBlob(blobId: string, key: Uint8Array, associatedData?: Uint8Array): Promise<Uint8Array> {
    const token = await this.auth.getToken();
    return downloadAndDecryptBlob(this.fetchFn, this.baseUrl, token, this.spaceId, blobId, key, associatedData);
  }

  /**
   * Delete blob.
   *
   * @param blobId - Typed blob identifier
   */
  async deleteBlob(blobId: string): Promise<void> {
    const token = await this.auth.getToken();
    return deleteBlob(this.fetchFn, this.baseUrl, token, this.spaceId, blobId);
  }

  // ============================================================
  // Key-Value Data Management
  // ============================================================

  /**
   * Get plaintext data value at path.
   *
   * The entry's signature is verified against this space and path.
   *
   * @param path - Data path
   * @param expectedSigner - If given, require the entry to be signed by this typed ID
   * @returns Plaintext data bytes
   * @throws SignatureError if the signature does not verify, or the signer is not expectedSigner
   */
  async getPlaintextData(path: string, expectedSigner?: string): Promise<Uint8Array> {
    const token = await this.auth.getToken();
    const entry = await getData(this.fetchFn, this.baseUrl, token, this.spaceId, path, expectedSigner);
    authorizeDataEntry(await this.syncState(), path, entry.signed_by, entry.signed_at, entry.state_head);
    return decodeBase64(entry.data);
  }

  /**
   * Get encrypted data value at path and decrypt it.
   *
   * The entry's signature is verified against this space and path before
   * decrypting, so the server cannot substitute another path's ciphertext.
   *
   * @param path - Data path
   * @param key - Decryption key. Defaults to this.dataKey if not provided.
   * @param expectedSigner - If given, require the entry to be signed by this typed ID
   * @returns Decrypted plaintext data bytes
   * @throws SignatureError if the signature does not verify, or the signer is not expectedSigner
   */
  async getEncryptedData(path: string, key?: Uint8Array, expectedSigner?: string): Promise<Uint8Array> {
    const token = await this.auth.getToken();
    const entry = await getData(this.fetchFn, this.baseUrl, token, this.spaceId, path, expectedSigner);
    authorizeDataEntry(await this.syncState(), path, entry.signed_by, entry.signed_at, entry.state_head);
    const encryptedBytes = decodeBase64(entry.data);
    return decryptAesGcm(encryptedBytes, key ?? this.dataKey, dataAad(this.spaceId, path, entry.signed_by));
  }

  /**
   * Set plaintext data value at path.
   *
   * @param path - Data path
   * @param data - Plaintext data bytes to store
   * @returns DataSetResponse with path and timestamp
   */
  async setPlaintextData(path: string, data: Uint8Array): Promise<DataSetResponse> {
    return this._setData(path, data);
  }

  /**
   * Set encrypted data value at path.
   *
   * @param path - Data path
   * @param data - Plaintext data bytes to encrypt and store
   * @param key - Encryption key. Defaults to this.dataKey if not provided.
   * @returns DataSetResponse with path and timestamp
   */
  async setEncryptedData(path: string, data: Uint8Array, key?: Uint8Array): Promise<DataSetResponse> {
    const encryptedBytes = encryptAesGcm(data, key ?? this.dataKey, dataAad(this.spaceId, path, this.getUserId()));
    return this._setData(path, encryptedBytes);
  }

  /**
   * Internal: write a data entry using a freshly verified StateReplay head.
   * The provider is called again after each conflict, never the old server
   * reverse-head endpoint.
   */
  private async _setData(path: string, data: Uint8Array): Promise<DataSetResponse> {
    const token = await this.auth.getToken();
    return setData(
      this.fetchFn,
      this.baseUrl,
      token,
      this.spaceId,
      path,
      data,
      this.getUserId(),
      this.keyPair.privateKey,
      undefined,
      async () => (await this.syncState()).head
    );
  }

  /**
   * Get user-private encrypted data at a path relative to this user's namespace.
   *
   * Reads from `user/{userId}/{path}` and decrypts with this.userDataKey, which
   * is confidential against other space members and the server.
   *
   * @param path - Relative data path (e.g., "notes", "settings/theme")
   * @returns Decrypted plaintext data bytes
   * @throws Error if no userSymmetricKey was provided to the Space constructor
   * @throws SignatureError if the entry was not signed by this user for this path
   */
  async getEncryptedUserData(path: string): Promise<Uint8Array> {
    if (this.userDataKey === null) {
      throw new Error('userSymmetricKey is required for user-private encryption');
    }
    const userId = this.getUserId();
    return this.getEncryptedData(`user/${userId}/${path}`, this.userDataKey, userId);
  }

  /**
   * Store user-private encrypted data at a path relative to this user's namespace.
   *
   * Encrypts with this.userDataKey (confidential against other space members and
   * the server) and stores at `user/{userId}/{path}`.
   *
   * @param path - Relative data path (e.g., "notes", "settings/theme")
   * @param data - Plaintext data bytes to encrypt and store
   * @returns DataSetResponse with path and timestamp
   * @throws Error if no userSymmetricKey was provided to the Space constructor
   */
  async setEncryptedUserData(path: string, data: Uint8Array): Promise<DataSetResponse> {
    if (this.userDataKey === null) {
      throw new Error('userSymmetricKey is required for user-private encryption');
    }
    return this.setEncryptedData(`user/${this.getUserId()}/${path}`, data, this.userDataKey);
  }

  // ============================================================
  // WebSocket Streaming
  // ============================================================

  /**
   * Get the WebSocket URL for this space.
   */
  getWebSocketUrl(): string {
    const wsUrl = this.baseUrl.replace('http://', 'ws://').replace('https://', 'wss://');
    return `${wsUrl}/spaces/${this.spaceId}/stream`;
  }

  /**
   * Connect to the space's WebSocket stream.
   *
   * Note: This returns the connection options. In browser environments,
   * use the native WebSocket API. In Node.js, use a WebSocket library.
   *
   * @returns WebSocket URL with token
   */
  async getWebSocketConnectionUrl(): Promise<string> {
    // Finish token acquisition before taking the Space stream queue. Stream
    // operations take queue -> withStateSync and may request auth themselves;
    // keeping auth outside that order avoids an authentication/reset deadlock.
    const token = await this.auth.getToken();
    await this.resetMessageStream();
    return `${this.getWebSocketUrl()}?token=${token}`;
  }

  /**
   * Process an incoming WebSocket message and store it in the local cache.
   *
   * Call this from your WebSocket `onmessage` handler after parsing the
   * message JSON, for every message received from the stream: it is where
   * streamed messages are verified, whether or not a local store is set.
   *
   * The message's hash and signature are verified, and its sender is checked
   * against the verified state at its signed `state_head`. Its `prev_hash`
   * must extend the topic's verified chain: the cached head if the topic is
   * in the local store, otherwise the last message any stream on this Space
   * accepted for the topic. Those no-store heads persist for the Space
   * lifetime and are shared by every connection. If `prev_hash` doesn't match,
   * the missing messages are fetched from the server to fill the gap (and
   * cached with it). A message that starts a new chain, links elsewhere or
   * isn't later than the one it links to is rejected.
   *
   * State messages additionally require `state_head == prev_hash` and must be
   * in the verified state chain. They are committed (and cached when a store
   * is configured) only through the verified `syncState` preparation/commit
   * path after replay, authorization, and the live-watermark check all pass;
   * they are never written as ordinary topic-cache messages. The high-water
   * mark remains connection-local.
   *
   * @param message - Parsed Message object from the WebSocket stream
   *
   * @throws ChainError if the message hash doesn't verify, or it doesn't
   *   extend its topic's chain
   * @throws SignatureError if the message's signature is invalid
   * @throws UnauthorizedWriteError if the sender wasn't allowed to post it
   */
  async handleIncomingMessage(message: Message): Promise<void> {
    return this.defaultMessageStream.handleIncomingMessage(message);
  }

  /** Reset only the default connection's mark after reconnecting and a verified sync. */
  async resetMessageStream(): Promise<void> {
    return this.defaultMessageStream.reset();
  }

  /**
   * Create another connection view over the Space's persistent topic heads.
   * Only the new view's mark is re-baselined; existing marks and shared heads
   * are left untouched. Independent logical streams require separate Spaces.
   */
  async createMessageStream(): Promise<MessageStream> {
    const stream = this.makeMessageStream();
    await stream.reset();
    return stream;
  }

  /** Build a connection view whose operations use the Space-wide stream queue. */
  private makeMessageStream(): MessageStream {
    const session: StreamSession = { highWaterMark: null };
    return {
      handleIncomingMessage: (message) => this.withStreamSync(() => this.acceptIncomingMessage(message, session)),
      reset: () => this.withStreamSync(async () => {
        // The Space queue makes sync + mark reset atomic with respect to every
        // other stream and historical cache write. Do not hold withStateSync
        // here: syncState acquires it after the queue.
        await this.syncState();
        // Shared topic heads are Space-lifetime fork anchors. Only this
        // connection's mark changes, and only after a successful verified sync.
        session.highWaterMark = null;
      }),
    };
  }

  /** Fully verify and accept one live arrival within the Space-wide queue. */
  private async acceptIncomingMessage(message: Message, session: StreamSession): Promise<void> {
    // The caller holds the Space queue across planning, gap fetches,
    // authorization, commits, and head updates. withStateSync also excludes
    // REST state preparation/commit. Live and cached historical operations
    // take queue -> state; uncached REST/state operations take state only.
    await this.withStateSync(async () => {
      await verifyMessage(this.spaceId, message);

      if (message.topic_id === 'state') {
        const prepared = await this._prepareStateSync();
        // State replay is staged: an older-than-mark or otherwise rejected
        // live state message cannot advance the verified head or local cache.
        authorizeMessage(prepared.replay, message);
        this.checkLiveWatermark(session, message);
        await this._commitStateSync(prepared);
        this.advanceLiveWatermark(session, message);
        return;
      }

      const step = await topicCache.streamStep(
        this.localStore,
        this.spaceId,
        this.streamState.heads,
        message,
        this.topicFetcher(message.topic_id)
      );
      const prepared = await this._prepareStateSync();
      // Authorize outgoing rows and proof-only rows, but apply the watermark
      // only to the newly arriving live message, never to history or gap fills.
      for (const msg of step.authorize) authorizeMessage(prepared.replay, msg);
      this.checkLiveWatermark(session, message);

      // Within this Space and under the single-active-writer store precondition,
      // no cache or topic head moves before every check, including the mark
      // and the explicit reconciled head returned by streamStep. Independent
      // Space instances sharing a mutable store are not serialized or supported.
      this.checkSpaceHeadAdvance(message.topic_id, step.head);
      // State and topic rows share one store transaction on acceptance.
      await this._commitStateSync(prepared, step.cacheable ? step.messages : []);
      this.advanceSpaceHead(message.topic_id, step.head);
      this.advanceLiveWatermark(session, message);
    });
  }

  /**
   * Validate a planned Space-head advance before any cache/head mutation.
   * This is a per-Space check, not a lock against independent Space writers.
   */
  private checkSpaceHeadAdvance(topicId: string, head: ChainHead | null): void {
    if (head === null) return;
    const seen = this.streamState.heads.get(topicId);
    if (seen === undefined) return;
    if (seen.message_hash === head.message_hash && seen.server_timestamp !== head.server_timestamp) {
      throw new ChainError(`The server changed the timestamp of message ${head.message_hash}`);
    }
    if (seen.server_timestamp === head.server_timestamp && seen.message_hash !== head.message_hash) {
      throw new ChainError(`Different topic heads in '${topicId}' have the same timestamp`);
    }
    if (seen.server_timestamp > head.server_timestamp) {
      throw new ChainError(`Refusing to move topic '${topicId}' back from ${seen.message_hash} to ${head.message_hash}`);
    }
  }

  /**
   * Install only a head whose ancestry and advance were validated pre-commit.
   * Requires the MessageStore's one-active-writer precondition; per-Space
   * queues do not make concurrent independent shared-store writers safe.
   */
  private advanceSpaceHead(topicId: string, head: ChainHead | null): void {
    if (head !== null) this.streamState.heads.set(topicId, { ...head });
  }

  private checkLiveWatermark(session: StreamSession, message: Message): void {
    if (session.highWaterMark !== null && message.server_timestamp < session.highWaterMark) {
      throw new ChainError(
        `Live message ${message.message_hash} has server_timestamp ${message.server_timestamp}, ` +
          `older than this connection's high-water mark ${session.highWaterMark}`
      );
    }
  }

  private advanceLiveWatermark(session: StreamSession, message: Message): void {
    if (session.highWaterMark === null || message.server_timestamp > session.highWaterMark) {
      session.highWaterMark = message.server_timestamp;
    }
  }

  // ============================================================
  // Tool Management
  // ============================================================

  /**
   * Create a new tool in this space.
   *
   * Tools are limited-use keypairs with no ambient authority, apart from
   * reading state (as every active member may). They can only perform
   * other actions explicitly granted via capabilities.
   *
   * @param description - Human-readable description of the tool's purpose
   * @param options - Optional settings for the tool
   * @param options.useLimit - Server-wide maximum number of successful writes; client replay checks only STATE-visible usage
   * @param options.expiresAt - Optional absolute expiry in milliseconds for writes (an honest-server defense)
   * @param options.capabilities - Capabilities to grant to the tool (keyed by capability ID)
   * @param options.prevHash - Previous state message hash (optional, fetched if not provided)
   * @returns ToolCreated with tool definition and keypair for authentication
   *
   * @example
   * ```typescript
   * // Create a tool with capabilities in one call
   * const { tool, keyPair } = await space.createTool('Security camera in lobby', {
   *   capabilities: {
   *     post_images: { op: 'create', path: 'topics/camera-feed' },
   *   },
   * });
   *
   * // The tool can now authenticate and use its granted capabilities
   * ```
   */
  async createTool(
    description: string,
    options?: {
      useLimit?: number;
      expiresAt?: number;
      capabilities?: Record<string, Capability>;
      prevHash?: string | null;
    }
  ): Promise<ToolCreated> {
    if (options?.useLimit !== undefined && !validToolLimit(options.useLimit)) {
      throw new ValidationError('useLimit must be a non-negative safe integer');
    }
    if (options?.expiresAt !== undefined && !validToolExpiry(options.expiresAt)) {
      throw new ValidationError('expiresAt must be a finite timestamp in milliseconds');
    }

    // Generate a new keypair for the tool
    const keyPair = await generateKeyPair();

    // Create the tool ID from the public key
    const toolId = toToolId(keyPair.publicKey);

    // Create the tool definition
    const tool: Tool = {
      tool_id: toolId,
      description,
      enabled: true,
    };

    if (options?.useLimit !== undefined) {
      tool.use_limit = options.useLimit;
    }
    if (options?.expiresAt !== undefined) {
      tool.expires_at = options.expiresAt;
    }

    // Store the tool definition at auth/tools/{tool_id}
    const toolString = JSON.stringify(tool);
    const toolData = stringToBytes(toolString);
    await this.setPlaintextState(`auth/tools/${toolId}`, toolData, options?.prevHash);

    // Grant capabilities to the tool
    if (options?.capabilities) {
      for (const [capabilityId, capability] of Object.entries(options.capabilities)) {
        await this.grantCapabilityToTool(toolId, capabilityId, capability);
      }
    }

    return { tool, keyPair };
  }

  /**
   * Grant a capability to a tool.
   *
   * Capabilities define what operations a tool can perform. Tools have NO
   * inherited authority from roles - they can only use explicitly granted capabilities.
   *
   * @param toolId - The tool's typed identifier (starts with 'T')
   * @param capabilityId - Unique identifier for this capability (e.g., 'read_messages', 'post_images')
   * @param capability - The capability to grant
   * @param prevHash - Previous state message hash (optional, fetched if not provided)
   * @returns MessageCreated with message_hash and server_timestamp
   *
   * @example
   * ```typescript
   * // Grant read access to all state
   * await space.grantCapabilityToTool(toolId, 'read_all', {
   *   op: 'read',
   *   path: 'state/{...}',
   * });
   *
   * // Grant write access to a specific path
   * await space.grantCapabilityToTool(toolId, 'write_sensor_data', {
   *   op: 'write',
   *   path: 'state/sensors/{self}/{...}',
   * });
   * ```
   */
  async grantCapabilityToTool(
    toolId: string,
    capabilityId: string,
    capability: Capability,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    const capString = JSON.stringify(capability);
    const capData = stringToBytes(capString);
    return this.setPlaintextState(
      `auth/tools/${toolId}/rights/${capabilityId}`,
      capData,
      prevHash
    );
  }

  /**
   * Create an expiring invitation tool for adding users to the space.
   *
   * The tool receives capabilities to create users and assign the "user" role.
   * Its useLimit is 2 * maxUsers: one write per user entry and one per role
   * grant. This is a total-write budget, not an exact user count or a
   * person-level ban mechanism. The server counts every write; client replay
   * checks only the STATE-visible lower bound. The default expiry is 24 hours
   * from creation and remains an honest-server defense.
   *
   * @param description - Optional human-readable description of the invitation
   * @param options - Optional user budget and absolute expiry in milliseconds
   * @returns The KeyPair for the invitation tool
   *
   * @example
   * ```typescript
   * const keyPair = await space.createInvitation('Invite for Alice');
   * // Send keyPair to the recipient so they can join the space
   * ```
   */
  async createInvitation(description?: string, options?: InvitationOptions): Promise<KeyPair> {
    const { useLimit, expiresAt } = invitationLimits(options?.maxUsers ?? 1, options?.expiresAt);
    const { tool, keyPair } = await this.createTool(description ?? '', { useLimit, expiresAt });
    const toolId = tool.tool_id;

    await this.grantCapabilityToTool(toolId, 'can_create_user', {
      op: 'create',
      path: 'state/auth/users/{any}',
    });
    await this.grantCapabilityToTool(toolId, 'can_grant_user_role', {
      op: 'create',
      path: 'state/auth/users/{any}/roles/user',
    });

    return keyPair;
  }

  /**
   * Grant a capability to a user.
   *
   * Capabilities define what operations a user can perform. Users can also
   * inherit capabilities from roles they are assigned to.
   *
   * @param userId - The user's typed identifier (starts with 'U')
   * @param capabilityId - Unique identifier for this capability (e.g., 'read_messages', 'post_chat')
   * @param capability - The capability to grant
   * @param prevHash - Previous state message hash (optional, fetched if not provided)
   * @returns MessageCreated with message_hash and server_timestamp
   *
   * @example
   * ```typescript
   * // Grant read access to all profiles
   * await space.grantCapabilityToUser(userId, 'read_profiles', {
   *   op: 'read',
   *   path: 'state/profiles/{...}',
   * });
   *
   * // Grant write access only to user's own profile
   * await space.grantCapabilityToUser(userId, 'write_own_profile', {
   *   op: 'write',
   *   path: 'state/profiles/{self}',
   * });
   *
   * // Grant create access with ownership restriction
   * await space.grantCapabilityToUser(userId, 'create_posts', {
   *   op: 'create',
   *   path: 'state/posts/{...}',
   *   must_be_owner: true,
   * });
   * ```
   */
  async grantCapabilityToUser(
    userId: string,
    capabilityId: string,
    capability: Capability,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    const capString = JSON.stringify(capability);
    const capData = stringToBytes(capString);
    return this.setPlaintextState(
      `auth/users/${userId}/rights/${capabilityId}`,
      capData,
      prevHash
    );
  }

  // ============================================================
  // Authorization Utilities
  // ============================================================

  /**
   * Create a role in the space.
   *
   * Roles are stored at auth/roles/{roleName} and can have capabilities
   * granted to them via grantCapabilityToRole().
   *
   * @param roleName - Name of the role to create
   * @param description - Optional description of the role
   * @param prevHash - Previous state message hash (optional, fetched if not provided)
   * @returns MessageCreated with message_hash and server_timestamp
   *
   * @example
   * ```typescript
   * // Create a moderator role
   * await space.createRole('moderator', 'Can moderate content');
   *
   * // Grant capabilities to the role
   * await space.grantCapabilityToRole('moderator', 'delete_posts', {
   *   op: 'delete',
   *   path: 'state/posts/{...}',
   * });
   * ```
   */
  async createRole(
    roleName: string,
    description?: string,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    const roleData: { role_id: string; description?: string } = {
      role_id: roleName,
    };
    if (description) {
      roleData.description = description;
    }

    const roleString = JSON.stringify(roleData);
    const data = stringToBytes(roleString);
    return this.setPlaintextState(`auth/roles/${roleName}`, data, prevHash);
  }

  /**
   * Create a user entry in the space, enabled.
   *
   * Users are stored at auth/users/{userId} with `"enabled": true`, and can
   * have capabilities granted to them via grantCapabilityToUser() or roles
   * assigned via assignRoleToUser(). Calling this for a user who was disabled
   * (see removeUser) re-enables them; that is a modify, so it needs modify
   * rights on the entry.
   *
   * @param userId - Typed user identifier (U_...)
   * @param description - Optional description of the user
   * @param prevHash - Previous state message hash (optional, fetched if not provided)
   * @returns MessageCreated with message_hash and server_timestamp
   *
   * @example
   * ```typescript
   * // Create a user entry
   * await space.createUser('U_abc123...', 'Alice - project lead');
   *
   * // Assign a role to the user
   * await space.assignRoleToUser('U_abc123...', 'admin');
   * ```
   */
  async createUser(
    userId: string,
    description?: string,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    const userData: { user_id: string; enabled: true; description?: string } = {
      user_id: userId,
      enabled: true,
    };
    if (description) {
      userData.description = description;
    }

    const userString = JSON.stringify(userData);
    const data = stringToBytes(userString);
    return this.setPlaintextState(`auth/users/${userId}`, data, prevHash);
  }

  /**
   * Remove a user from the space by disabling them.
   *
   * Writes `{"user_id": ..., "enabled": false}` at auth/users/{userId} instead
   * of deleting the entry (AUDIT_2026_11 M9). A disabled user can't log in,
   * write, or use their rights, and because the entry still exists, bringing
   * them back is a modify: an invitation tool (which can only create users)
   * can't re-admit them. To re-enable a user, call createUser() again, which
   * needs modify rights on auth/users/{userId}.
   *
   * Without `purge`, the user's rights and role grants stay in place (inert
   * while they're disabled) and come back if they're re-enabled.
   *
   * @param userId - Typed user identifier (U_...)
   * @param options.purge - Also delete the user's auth/users/{userId}/rights/...
   *   and .../roles/... entries. The user is disabled first, so they are never
   *   active with their rights in place.
   * @returns MessageCreated for the write that disabled the user
   */
  async removeUser(userId: string, options?: { purge?: boolean }): Promise<MessageCreated> {
    return this.removeMember('users', userId, options?.purge ?? false);
  }

  /**
   * Remove a tool from the space by disabling it.
   *
   * Like removeUser(): writes `{"tool_id": ..., "enabled": false}` at
   * auth/tools/{toolId} instead of deleting it (AUDIT_2026_11 M9), so the tool
   * can't act and can't be re-created with create rights alone.
   *
   * @param toolId - Typed tool identifier (T_...)
   * @param options.purge - Also delete the tool's auth/tools/{toolId}/rights/...
   *   entries, after disabling it.
   * @returns MessageCreated for the write that disabled the tool
   */
  async removeTool(toolId: string, options?: { purge?: boolean }): Promise<MessageCreated> {
    return this.removeMember('tools', toolId, options?.purge ?? false);
  }

  /** Disable auth/{kind}/{memberId}, then (if purge) delete its rights and role grants. */
  private async removeMember(kind: 'users' | 'tools', memberId: string, purge: boolean): Promise<MessageCreated> {
    const key = kind === 'users' ? 'user_id' : 'tool_id';
    const disabled = await this.setPlaintextState(
      `auth/${kind}/${memberId}`,
      stringToBytes(JSON.stringify({ [key]: memberId, enabled: false }))
    );
    if (purge) {
      const view = (await this.syncState()).view();
      for (const prefix of [`auth/${kind}/${memberId}/rights/`, `auth/${kind}/${memberId}/roles/`]) {
        for (const entry of view.list(prefix)) {
          await this.setPlaintextState(entry.type, new Uint8Array(0));
        }
      }
    }
    return disabled;
  }

  /**
   * Grant a capability to a role.
   *
   * Capabilities are stored at auth/roles/{roleName}/rights/{capabilityId}.
   * All users with this role will inherit the capability.
   *
   * @param roleName - Name of the role to grant the capability to
   * @param capabilityId - Unique identifier for this capability
   * @param capability - The capability to grant
   * @param prevHash - Previous state message hash (optional, fetched if not provided)
   * @returns MessageCreated with message_hash and server_timestamp
   *
   * @example
   * ```typescript
   * // Grant read access to all profiles for the 'member' role
   * await space.grantCapabilityToRole('member', 'read_profiles', {
   *   op: 'read',
   *   path: 'state/profiles/{...}',
   * });
   *
   * // Grant write access to a specific path pattern
   * await space.grantCapabilityToRole('admin', 'manage_users', {
   *   op: 'write',
   *   path: 'state/auth/users/{...}',
   * });
   * ```
   */
  async grantCapabilityToRole(
    roleName: string,
    capabilityId: string,
    capability: Capability,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    const capString = JSON.stringify(capability);
    const capData = stringToBytes(capString);
    return this.setPlaintextState(
      `auth/roles/${roleName}/rights/${capabilityId}`,
      capData,
      prevHash
    );
  }

  /**
   * Assign a role to a user.
   *
   * Role assignments are stored at auth/users/{userId}/roles/{roleName}.
   * The user will inherit all capabilities granted to the role.
   *
   * @param userId - Typed user identifier (U_...)
   * @param roleName - Name of the role to assign
   * @param prevHash - Previous state message hash (optional, fetched if not provided)
   * @returns MessageCreated with message_hash and server_timestamp
   *
   * @example
   * ```typescript
   * // Assign the 'admin' role to a user
   * await space.assignRoleToUser('U_abc123...', 'admin');
   *
   * // Assign multiple roles
   * await space.assignRoleToUser('U_abc123...', 'moderator');
   * await space.assignRoleToUser('U_abc123...', 'member');
   * ```
   */
  async assignRoleToUser(
    userId: string,
    roleName: string,
    prevHash?: string | null
  ): Promise<MessageCreated> {
    // Role grants must include both user_id and role_id matching the path
    const roleAssignment = { user_id: userId, role_id: roleName };
    const data = stringToBytes(JSON.stringify(roleAssignment));
    return this.setPlaintextState(
      `auth/users/${userId}/roles/${roleName}`,
      data,
      prevHash
    );
  }

  // ============================================================
  // OPAQUE Password-Based Key Recovery
  // ============================================================

  /**
   * Register OPAQUE credentials for password-based login.
   *
   * This enables password-based key recovery for the current user or a tool account.
   * After registration, users can log in with `Space.fromOpaqueLogin()` using their
   * username and password to recover their keypair, symmetric root and user symmetric key.
   *
   * **Important**: The caller must already be authenticated to the space. This method
   * registers the current space's keypair, symmetric root and `userSymmetricKey` under
   * the given username. If this Space has no `userSymmetricKey`, a fresh random one is
   * generated and stored (it is not attached to this Space instance; it is returned by
   * the next `Space.fromOpaqueLogin()`).
   * The stored record is signed by the current user, which makes them its owner: only
   * they can later overwrite it (see {@link changeOpaquePassword}). Registering a
   * username already owned by another user throws an OpaqueError.
   *
   * @param username - Username for OPAQUE login (unique within the space)
   * @param password - Password for OPAQUE login
   * @returns Registration result with username and public key
   *
   * @example
   * ```typescript
   * // Register OPAQUE credentials for the current user
   * const result = await space.opaqueRegister('alice', 'my-secure-password');
   * console.log(`Registered ${result.username} with public key ${result.publicKey}`);
   *
   * // Later, log in with OPAQUE
   * const newSpace = await Space.fromOpaqueLogin({
   *   baseUrl: 'https://api.example.com',
   *   spaceId: 'C...',
   *   username: 'alice',
   *   password: 'my-secure-password',
   * });
   * ```
   */
  async opaqueRegister(username: string, password: string): Promise<OpaqueRegistrationResult> {
    const token = await this.auth.getToken();

    return performOpaqueRegistration({
      fetchFn: this.fetchFn,
      baseUrl: this.baseUrl,
      token,
      spaceId: this.spaceId,
      username,
      password,
      keyPair: this.keyPair,
      symmetricRoot: this.symmetricRoot,
      // Use the existing user key if present; otherwise performOpaqueRegistration
      // generates a fresh random one so a user key is always stored and
      // recovered at the next OPAQUE login (same as the Python SDK).
      userSymmetricKey: this.userSymmetricKey,
      signingPrivateKey: this.keyPair.privateKey,
      signerId: this.getUserId(),
      headProvider: async () => (await this.syncState()).head,
    });
  }

  /**
   * Change the OPAQUE password for a username registered by the current user.
   *
   * Re-runs OPAQUE registration for `username` with the new password, wrapping the
   * current user's keypair, symmetric root and `userSymmetricKey`, and overwrites the record at
   * `opaque/users/{username}`. The record is signed by the current user, so this
   * only succeeds if the existing record was also signed by the current user
   * (i.e. it was registered with {@link opaqueRegister} by this same account).
   * The old password stops working once this completes.
   *
   * Requires the space to have OPAQUE enabled with the modify capability
   * (`cap_modify_opaque_user`, granted by {@link enableOpaque}), or the caller
   * must otherwise be allowed to modify `data/opaque/users/{username}`.
   *
   * @param username - Existing OPAQUE username owned by the current user
   * @param newPassword - The new password
   * @returns Registration result with username and public key
   * @throws OpaqueError if the username is registered by another user
   * @throws Error if this Space has no `userSymmetricKey` (it is needed so the new
   *   record holds the same user key as the old one)
   *
   * @example
   * ```typescript
   * const space = await Space.fromOpaqueLogin({ baseUrl, spaceId, username: 'alice', password: 'old-password' });
   * await space.changeOpaquePassword('alice', 'new-password');
   * ```
   */
  async changeOpaquePassword(
    username: string,
    newPassword: string
  ): Promise<OpaqueRegistrationResult> {
    // Without the existing user key, re-registering would store a fresh random
    // one and silently replace the user's private key material (same check as
    // the Python SDK).
    if (this.userSymmetricKey === null) {
      throw new Error(
        'userSymmetricKey is required to change an OPAQUE password; ' +
          "without it the user's private key material would be replaced"
      );
    }
    // Same protocol as registration: the server permits re-registering a
    // username whose existing record is signed by the caller.
    return this.opaqueRegister(username, newPassword);
  }

  /**
   * Enable OPAQUE for this space.
   *
   * Sets up the OPAQUE server configuration and creates the opaque-user role
   * with the necessary permissions. This must be called by an admin before
   * users can register OPAQUE credentials.
   *
   * This method:
   * 1. Creates OPAQUE server setup if it doesn't exist (stored in data)
   * 2. Creates opaque-user role if it doesn't exist (stored in state)
   * 3. Adds CREATE capability for opaque/users/{any} if missing
   * 4. Adds MODIFY capability (must_be_owner) for opaque/users/{any} if missing,
   *    so users can change their own OPAQUE password
   *
   * @returns Object indicating what was created
   *
   * @example
   * ```typescript
   * // As space admin, enable OPAQUE
   * const result = await space.enableOpaque();
   * if (result.serverSetupCreated) {
   *   console.log('OPAQUE server setup created');
   * }
   * ```
   */
  async enableOpaque(): Promise<EnableOpaqueResult> {
    const result: EnableOpaqueResult = {
      serverSetupCreated: false,
      roleCreated: false,
      capabilityCreated: false,
      modifyCapabilityCreated: false,
    };

    // Step 1: Check/create OPAQUE server setup (stored in data store)
    // The server setup is generated by the backend using opaque_snake to ensure
    // compatibility between TypeScript client and Python server.
    try {
      await this.getPlaintextData(OPAQUE_SERVER_SETUP_PATH);
      // Server setup exists
    } catch (error) {
      // Server setup doesn't exist, request one from the backend
      const token = await this.auth.getToken();
      const serverSetupB64 = await createOpaqueSetup(
        this.fetchFn,
        this.baseUrl,
        token,
        this.spaceId
      );
      // Store the backend-generated setup bytes
      await this.setPlaintextData(
        OPAQUE_SERVER_SETUP_PATH,
        decodeBase64(serverSetupB64)
      );
      result.serverSetupCreated = true;
    }

    // Step 2: Check/create opaque-user role (stored in state)
    try {
      await this.getPlaintextState(`auth/roles/${OPAQUE_USER_ROLE_ID}`);
      // Role exists
    } catch (error) {
      // Role doesn't exist, create it
      await this.createRole(
        OPAQUE_USER_ROLE_ID,
        'Role for users who can register OPAQUE credentials'
      );
      result.roleCreated = true;
    }

    // Step 3: Check/create CREATE capability for opaque/users/{any}
    const capPath = `auth/roles/${OPAQUE_USER_ROLE_ID}/rights/${OPAQUE_USER_CAP_ID}`;
    try {
      await this.getPlaintextState(capPath);
      // Capability exists
    } catch (error) {
      // Capability doesn't exist, create it
      await this.grantCapabilityToRole(
        OPAQUE_USER_ROLE_ID,
        OPAQUE_USER_CAP_ID,
        {
          op: 'create',
          path: 'data/opaque/users/{any}',
        }
      );
      result.capabilityCreated = true;
    }

    // Step 4: Check/create MODIFY capability for opaque/users/{any}.
    // Overwriting an existing record (password change) is a "modify" operation;
    // must_be_owner restricts it to records the caller signed.
    const modifyCapPath = `auth/roles/${OPAQUE_USER_ROLE_ID}/rights/${OPAQUE_USER_MODIFY_CAP_ID}`;
    try {
      await this.getPlaintextState(modifyCapPath);
      // Capability exists
    } catch (error) {
      await this.grantCapabilityToRole(
        OPAQUE_USER_ROLE_ID,
        OPAQUE_USER_MODIFY_CAP_ID,
        {
          op: 'modify',
          path: 'data/opaque/users/{any}',
          must_be_owner: true,
        }
      );
      result.modifyCapabilityCreated = true;
    }

    return result;
  }

  /**
   * Create a Space client by logging in with OPAQUE.
   *
   * This performs the OPAQUE login protocol to recover the user's Ed25519 keypair,
   * symmetric root and user symmetric key from their password, then creates and
   * authenticates a Space client. The Space's `userSymmetricKey` is null only for
   * legacy records written by older TypeScript SDK versions.
   *
   * @param options - Login options
   * @returns Authenticated Space client
   *
   * @example
   * ```typescript
   * const space = await Space.fromOpaqueLogin({
   *   baseUrl: 'https://api.example.com',
   *   spaceId: 'C...',
   *   username: 'alice',
   *   password: 'my-secure-password',
   * });
   *
   * // The space is ready to use
   * await space.postMessage('chat', 'text', new TextEncoder().encode('Hello!'));
   * ```
   */
  static async fromOpaqueLogin(options: {
    baseUrl: string;
    spaceId: string;
    username: string;
    password: string;
    fetch?: typeof fetch;
  }): Promise<Space> {
    const { credentials, keyPair } = await loginWithOpaque({
      baseUrl: options.baseUrl,
      spaceId: options.spaceId,
      username: options.username,
      password: options.password,
      fetch: options.fetch,
    });

    return new Space({
      spaceId: options.spaceId,
      keyPair,
      symmetricRoot: credentials.symmetricRoot,
      baseUrl: options.baseUrl,
      fetch: options.fetch,
      userSymmetricKey: credentials.userSymmetricKey ?? undefined,
    });
  }
}

/**
 * Admin client for authenticating to the admin space.
 *
 * Provides a simple way to authenticate against the admin space
 * without knowing its ID in advance.
 */
export class AdminClient {
  /** Ed25519 key pair for authentication and signing */
  readonly keyPair: KeyPair;
  /** Base URL of the reeeductio server */
  readonly baseUrl: string;
  /** Authentication session manager */
  readonly auth: AdminAuthSession;

  private fetchFn: typeof fetch;

  constructor(options: {
    keyPair: KeyPair;
    baseUrl?: string;
    fetch?: typeof fetch;
  }) {
    const { keyPair, baseUrl = 'http://localhost:8000' } = options;

    this.keyPair = keyPair;
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.fetchFn = options.fetch ?? fetch;

    this.auth = new AdminAuthSession(this.baseUrl, keyPair, this.fetchFn);
  }

  /**
   * Get the user ID for this client's key pair.
   */
  getUserId(): string {
    return toUserId(this.keyPair.publicKey);
  }

  /**
   * Perform admin authentication.
   *
   * @returns JWT bearer token
   */
  async authenticate(): Promise<string> {
    const result = await this.auth.authenticate();
    return result.token;
  }

  /**
   * Get the admin space ID.
   *
   * @returns The admin space ID (44-char base64)
   */
  async getSpaceId(): Promise<string> {
    return this.auth.getAdminSpaceId();
  }

  /**
   * Delete a blob directly from the server's blob storage.
   *
   * This is an admin operation that bypasses normal space-scoped blob deletion.
   *
   * @param blobId - Typed blob identifier
   */
  async deleteBlob(blobId: string): Promise<void> {
    const token = await this.auth.getToken();
    const url = `${this.baseUrl}/admin/blobs/${blobId}`;

    const response = await this.fetchFn(url, {
      method: 'DELETE',
      headers: {
        'Authorization': `Bearer ${token}`,
      },
    });

    if (!response.ok) {
      let error: ApiError | undefined;
      try {
        error = (await response.json()) as ApiError;
      } catch {
        // Ignore JSON parse errors
      }
      throw createApiError(response.status, error);
    }
  }
}
