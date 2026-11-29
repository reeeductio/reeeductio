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
  validateMessageChainWithAnchor,
} from './messages.js';
import type { MessageStore } from './local_store.js';
import { ChainError, ChainConflictError, ValidationError, NotFoundError } from './exceptions.js';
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

/** Short randomised pause between append attempts, so racing writers spread out. */
function appendBackoff(attempt: number): Promise<void> {
  const ms = 10 * 2 ** attempt + Math.random() * 20;
  return new Promise((resolve) => setTimeout(resolve, ms));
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
  /** Serializes syncState calls so concurrent reads share one replay */
  private stateSync: Promise<StateReplay> | null = null;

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

    // Create authentication session
    this.auth = new AuthSession(this.baseUrl, spaceId, keyPair, this.fetchFn);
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
   * @returns The verified state replay
   * @throws ChainError if the chain forks, rolls back or fails hash checks
   * @throws SignatureError if a state message's signature is invalid
   * @throws UnauthorizedWriteError if a state change wasn't allowed
   */
  async syncState(): Promise<StateReplay> {
    // One sync at a time: a second caller waits for the first, then syncs again
    while (this.stateSync) {
      await this.stateSync.catch(() => undefined);
    }
    this.stateSync = this._syncState();
    try {
      return await this.stateSync;
    } finally {
      this.stateSync = null;
    }
  }

  private async _syncState(): Promise<StateReplay> {
    const PAGE = 1000;
    // The newest state message this client has stored, before anything new is added
    const cachedHead = this.localStore ? await this.localStore.getLatestMessage(this.spaceId, 'state') : null;
    let replay = this.stateReplay;
    if (replay === null) {
      replay = new StateReplay(this.spaceId);
      if (this.localStore) {
        const cached = await this.localStore.getMessages(this.spaceId, 'state', {
          fromTimestamp: 0,
          limit: Number.MAX_SAFE_INTEGER,
        });
        cached.sort((a, b) => a.server_timestamp - b.server_timestamp);
        for (const msg of cached) {
          if (msg.prev_hash !== replay.head) break; // A gap in the cache; fetch the rest from the server
          await replay.apply(msg);
        }
      }
      this.stateReplay = replay;
    }
    for (;;) {
      const headTs = replay.headTimestamp;
      const response = await this._fetchMessagesFromServer('state', {
        from: headTs !== null ? headTs + 1 : 0,
        limit: PAGE,
      });
      const batch = [...response.messages].sort((a, b) => a.server_timestamp - b.server_timestamp);
      for (const msg of batch) {
        await replay.apply(msg);
      }
      if (batch.length > 0 && this.localStore) {
        await this.localStore.putMessages(this.spaceId, batch);
      }
      if (batch.length < PAGE) {
        this.checkCachedStateHead(replay, cachedHead);
        return replay;
      }
    }
  }

  /**
   * The newest state message this client had stored must be in the verified
   * chain. Catches a server that dropped or rewrote the end of the chain, even
   * when the local store has gaps and the replay had to start from the server.
   */
  private checkCachedStateHead(replay: StateReplay, cached: Message | null): void {
    if (cached && !replay.contains(cached.message_hash)) {
      throw new ChainError(
        `State message ${cached.message_hash}, seen earlier, isn't in the server's state chain: ` +
          'the chain has forked or been rolled back'
      );
    }
  }

  private async verifiedState(path: string): Promise<Message> {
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
    write: (prevHash: string | null) => Promise<T>
  ): Promise<T> {
    if (prevHash !== undefined) {
      return write(prevHash);
    }

    for (let attempt = 1; ; attempt++) {
      const msgs = await this._fetchMessagesFromServer(topicId, CHAIN_HEAD_QUERY);
      const head = msgs.messages.length > 0 ? msgs.messages[0].message_hash : null;
      try {
        return await write(head);
      } catch (e) {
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
    if (response.messages.length > 0) {
      const replay = await this.syncState();
      for (const msg of response.messages) authorizeMessage(replay, msg);
    }
    return response;
  }

  // ============================================================
  // Message Management
  // ============================================================

  /**
   * Get messages from a topic.
   *
   * When a localStore is configured and useCache is true, this method:
   * 1. Checks if cached data might be stale (to > latest cached)
   * 2. Fetches newer messages from server if needed
   * 3. Validates message hashes and chain integrity
   * 4. Fetches gap-filling messages if there's a gap between cached and new
   * 5. Merges server results with cached data
   * 6. Caches any new messages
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
    const response = await this._getMessagesUnauthorized(topicId, query, options);
    if (response.messages.length > 0) {
      const replay = await this.syncState();
      for (const msg of response.messages) authorizeMessage(replay, msg);
    }
    return response;
  }

  /** getMessages without checking senders against verified state. */
  private async _getMessagesUnauthorized(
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
    const useCache = options?.useCache ?? true;
    const validateChain = options?.validateChain ?? true;

    if (!useCache || !this.localStore) {
      const serverMessages = await this._fetchMessagesFromServer(topicId, query);
      if (validateChain && serverMessages.messages.length > 0) {
        this._validateAndVerifyMessages(serverMessages.messages);
      }
      return serverMessages;
    }

    // Get cached messages and latest cached timestamp
    const fromTimestamp = query?.from;
    const toTimestamp = query?.to;
    const limit = query?.limit ?? 100;

    const cached = await this.localStore.getMessages(this.spaceId, topicId, {
      fromTimestamp,
      toTimestamp,
      limit,
    });
    const latestCachedTs = await this.localStore.getLatestTimestamp(this.spaceId, topicId);

    // Determine if we need to fetch from server
    const needServerFetch =
      toTimestamp === undefined ||
      latestCachedTs === null ||
      toTimestamp > latestCachedTs;

    if (!needServerFetch && cached.length > 0) {
      return { messages: cached, has_more: cached.length >= limit };
    }

    // Fetch from server - either everything or just newer messages
    let serverFrom = fromTimestamp;
    if (latestCachedTs !== null && cached.length > 0) {
      serverFrom = latestCachedTs + 1;
    }

    const serverQuery: MessageQuery = { limit };
    if (serverFrom !== undefined) serverQuery.from = serverFrom;
    if (toTimestamp !== undefined) serverQuery.to = toTimestamp;

    const serverResponse = await this._fetchMessagesFromServer(topicId, serverQuery);
    const serverMessages = serverResponse.messages;

    if (serverMessages.length === 0) {
      return { messages: cached, has_more: cached.length >= limit };
    }

    // Each message's hash and signature were verified when fetched

    // Check for gap between cached and new messages
    if (validateChain && cached.length > 0) {
      serverMessages.sort((a, b) => a.server_timestamp - b.server_timestamp);
      const oldestNew = serverMessages[0];
      const latestCached = cached.reduce((a, b) =>
        a.server_timestamp > b.server_timestamp ? a : b
      );

      if (oldestNew.prev_hash !== null && oldestNew.prev_hash !== latestCached.message_hash) {
        // Gap detected - fetch missing messages
        const gapMessages = await this._fetchGapMessages(
          topicId,
          latestCached.message_hash,
          oldestNew.prev_hash
        );
        if (gapMessages.length > 0) {
          serverMessages.unshift(...gapMessages);
        }
      }
    }

    // Validate chain integrity if we have both cached and new messages
    if (validateChain && cached.length > 0 && serverMessages.length > 0) {
      const latestCached = cached.reduce((a, b) =>
        a.server_timestamp > b.server_timestamp ? a : b
      );
      if (!validateMessageChainWithAnchor(this.spaceId, serverMessages, latestCached.message_hash)) {
        // Check if chain starts from beginning (prev_hash is null)
        serverMessages.sort((a, b) => a.server_timestamp - b.server_timestamp);
        if (serverMessages[0].prev_hash !== null) {
          throw new ChainError("Chain validation failed: new messages don't link to cached chain");
        }
      }
    }

    // Cache new messages (they've been validated)
    await this.localStore.putMessages(this.spaceId, serverMessages);

    // Merge cached and server messages, deduplicate by hash
    const seenHashes = new Set<string>();
    const merged: Message[] = [];
    for (const msg of [...cached, ...serverMessages]) {
      if (!seenHashes.has(msg.message_hash)) {
        seenHashes.add(msg.message_hash);
        merged.push(msg);
      }
    }
    merged.sort((a, b) => a.server_timestamp - b.server_timestamp);

    return {
      messages: merged.slice(0, limit),
      has_more: merged.length > limit || serverResponse.has_more,
    };
  }

  /**
   * Get a specific message by hash.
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
    const useCache = options?.useCache ?? true;

    // Check local cache first
    if (useCache && this.localStore) {
      const cached = await this.localStore.getMessage(this.spaceId, topicId, messageHash);
      if (cached) {
        authorizeMessage(await this.syncState(), cached);
        return cached;
      }
    }

    // Fetch from server
    const token = await this.auth.getToken();
    const message = await getMessage(this.fetchFn, this.baseUrl, token, this.spaceId, topicId, messageHash);
    authorizeMessage(await this.syncState(), message);

    // Cache the message
    if (useCache && this.localStore) {
      await this.localStore.putMessage(this.spaceId, message);
    }

    return message;
  }

  /**
   * Fetch messages directly from server without caching.
   */
  private async _fetchMessagesFromServer(
    topicId: string,
    query?: MessageQuery
  ): Promise<MessagesResponse> {
    const token = await this.auth.getToken();
    return getMessages(this.fetchFn, this.baseUrl, token, this.spaceId, topicId, query);
  }

  /**
   * Validate the chain for messages fetched without the cache.
   * Each message's hash and signature were already verified when fetched.
   */
  private _validateAndVerifyMessages(messages: Message[]): void {

    // Validate chain links back to start or is internally consistent
    messages.sort((a, b) => a.server_timestamp - b.server_timestamp);
    if (messages.length > 0) {
      const anchor = messages[0].prev_hash;
      if (!validateMessageChainWithAnchor(this.spaceId, messages, anchor)) {
        throw new ChainError("Chain validation failed: messages don't form valid chain");
      }
    }
  }

  /**
   * Fetch messages to fill gap between cached head and new messages.
   */
  private async _fetchGapMessages(
    topicId: string,
    cachedHeadHash: string,
    targetPrevHash: string,
    maxIterations = 10
  ): Promise<Message[]> {
    const gapMessages: Message[] = [];
    let currentHash: string | null = targetPrevHash;

    for (let i = 0; i < maxIterations; i++) {
      if (currentHash === null || currentHash === cachedHeadHash) {
        break;
      }

      try {
        const msg = await this.getMessage(topicId, currentHash, { useCache: false });
        gapMessages.unshift(msg); // Prepend to maintain order
        currentHash = msg.prev_hash;
      } catch (e) {
        // A message that fails verification is an error, not a missing message
        // (ValidationError covers SignatureError and the field type checks)
        if (e instanceof ChainError || e instanceof ValidationError) throw e;
        break;
      }
    }

    return gapMessages;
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
    const message = await this._writeToChain(topicId, prevHash, async (prev) => {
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
        this.keyPair.privateKey
      );
    });

    // Cache the posted message locally so subsequent prev_hash lookups are fresh
    if (this.localStore) {
      await this.localStore.putMessage(this.spaceId, message);
    }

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
   * Internal: write a data entry. setData anchors it to the current state
   * head, retrying with a fresh head if state moves on before the write lands.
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
      this.keyPair.privateKey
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
    const token = await this.auth.getToken();
    return `${this.getWebSocketUrl()}?token=${token}`;
  }

  /**
   * Process an incoming WebSocket message and store it in the local cache.
   *
   * Call this from your WebSocket `onmessage` handler after parsing the
   * message JSON. This keeps the local store in sync so that operations
   * like `postMessage` (which looks up the latest `prev_hash`) use
   * up-to-date chain state.
   *
   * If the message's `prev_hash` doesn't match the latest cached message,
   * missing messages are fetched from the server to fill the gap before
   * storing the new message.
   *
   * @param message - Parsed Message object from the WebSocket stream
   * Call this for every message received from the stream: it is where
   * streamed messages are verified, whether or not a local store is set.
   *
   * @throws ChainError if the message hash doesn't verify or the chain
   *   cannot be connected after gap filling
   * @throws SignatureError if the message's signature is invalid
   */
  async handleIncomingMessage(message: Message): Promise<void> {
    // Verify the message's hash and signature, then its sender's permission
    await verifyMessage(this.spaceId, message);
    authorizeMessage(await this.syncState(), message);

    if (!this.localStore) {
      return;
    }

    // Check if we already have this message
    const existing = await this.localStore.getMessage(
      this.spaceId, message.topic_id, message.message_hash
    );
    if (existing) {
      return;
    }

    // Check chain continuity: does the new message link to our latest?
    const latestCached = await this.localStore.getLatestMessage(
      this.spaceId, message.topic_id
    );

    if (latestCached && message.prev_hash !== null &&
        message.prev_hash !== latestCached.message_hash) {
      // Gap detected — fetch missing messages from the server
      const gapMessages = await this._fetchGapMessages(
        message.topic_id,
        latestCached.message_hash,
        message.prev_hash
      );

      if (gapMessages.length > 0) {
        // Verify the gap connects to our cached chain
        const earliestGap = gapMessages[0];
        if (earliestGap.prev_hash !== latestCached.message_hash) {
          throw new ChainError(
            `Chain gap could not be filled: earliest fetched message's prev_hash ` +
            `(${earliestGap.prev_hash}) does not match cached head (${latestCached.message_hash})`
          );
        }

        await this.localStore.putMessages(this.spaceId, gapMessages);
      } else {
        // No gap messages found but prev_hash doesn't match — broken chain
        throw new ChainError(
          `Chain discontinuity: message prev_hash (${message.prev_hash}) ` +
          `does not match cached head (${latestCached.message_hash}) and no gap messages found`
        );
      }
    }

    await this.localStore.putMessage(this.spaceId, message);
  }

  // ============================================================
  // Tool Management
  // ============================================================

  /**
   * Create a new tool in this space.
   *
   * Tools are limited-use keypairs with NO ambient authority. They can only
   * perform actions explicitly granted via capabilities.
   *
   * @param description - Human-readable description of the tool's purpose
   * @param options - Optional settings for the tool
   * @param options.useLimit - Maximum number of write operations the tool can perform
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
   *     read_config: { op: 'read', path: 'state/config/cameras/{self}' },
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
      capabilities?: Record<string, Capability>;
      prevHash?: string | null;
    }
  ): Promise<ToolCreated> {
    // Generate a new keypair for the tool
    const keyPair = await generateKeyPair();

    // Create the tool ID from the public key
    const toolId = toToolId(keyPair.publicKey);

    // Create the tool definition
    const tool: Tool = {
      tool_id: toolId,
      description,
    };

    if (options?.useLimit !== undefined) {
      tool.use_limit = options.useLimit;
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
   * Create an invitation tool that can add a new user to the space.
   *
   * Creates a tool entry with a fresh keypair and grants it the capabilities
   * to create a user and assign them the "user" role. The recipient uses the
   * returned keypair to authenticate and add themselves to the space.
   *
   * @param description - Optional human-readable description of the invitation
   * @returns The KeyPair for the invitation tool
   *
   * @example
   * ```typescript
   * const keyPair = await space.createInvitation('Invite for Alice');
   * // Send keyPair to the recipient so they can join the space
   * ```
   */
  async createInvitation(description?: string): Promise<KeyPair> {
    const { tool, keyPair } = await this.createTool(description ?? '');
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
   * Create a user entry in the space.
   *
   * Users are stored at auth/users/{userId} and can have capabilities
   * granted to them via grantCapabilityToUser() or roles assigned via
   * assignRoleToUser().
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
    const userData: { user_id: string; description?: string } = {
      user_id: userId,
    };
    if (description) {
      userData.description = description;
    }

    const userString = JSON.stringify(userData);
    const data = stringToBytes(userString);
    return this.setPlaintextState(`auth/users/${userId}`, data, prevHash);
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
