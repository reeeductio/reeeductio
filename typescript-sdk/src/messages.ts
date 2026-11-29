/**
 * Message handling helpers for reeeductio.
 *
 * Provides utilities for message hash computation, signing, and API operations.
 */

import {
  computeHash,
  toMessageId,
  decodeBase64,
  encodeBase64,
  extractPublicKey,
  stringToBytes,
} from './crypto.js';
import { messageSigningInput, sign, verify } from './signatures.js';
import { debugLog, warnLog, errorLog } from './debug.js';
import type {
  Message,
  MessageCreated,
  MessageQuery,
  MessagesResponse,
  ApiError,
} from './types.js';
import { createApiError, ChainError, SignatureError, ValidationError } from './exceptions.js';

/**
 * Compute message hash for chain validation.
 *
 * Hash is computed over: space_id|topic_id|prev_hash|data|sender
 * where data is the base64-encoded message content.
 *
 * @param spaceId - Typed space identifier
 * @param topicId - Topic identifier
 * @param prevHash - Typed hash of previous message (null for first message)
 * @param dataBase64 - Base64-encoded message content
 * @param sender - Typed sender identifier
 * @returns Typed message hash (44-char base64 starting with 'M')
 */
export function computeMessageHash(
  spaceId: string,
  topicId: string,
  msgType: string,
  prevHash: string | null,
  dataBase64: string,
  sender: string
): string {
  // Hash is over: space_id|topic_id|prev_hash|data|sender
  // prev_hash is "null" when null, otherwise the actual hash
  const prevHashStr = prevHash ?? 'null';
  const hashInput = stringToBytes(`${spaceId}|${topicId}|${msgType}|${prevHashStr}|${dataBase64}|${sender}`);

  const hashBytes = computeHash(hashInput);
  return toMessageId(hashBytes);
}

/**
 * Post a message to a topic.
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * @param topicId - Topic identifier
 * @param msgType - Message type/category
 * @param data - Encrypted message data
 * @param prevHash - Hash of previous message (null for first)
 * @param senderPublicKeyTyped - Typed sender public key
 * @param senderPrivateKey - Sender's private key for signing
 * @returns Message creation result
 */
export async function postMessage(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  topicId: string,
  msgType: string,
  data: Uint8Array,
  prevHash: string | null,
  senderPublicKeyTyped: string,
  senderPrivateKey: Uint8Array
): Promise<Message> {
  // Base64 encode the data first (needed for hash and request body)
  const dataBase64 = encodeBase64(data);

  // Compute message hash over: space_id|topic_id|prev_hash|data|sender
  const messageHash = computeMessageHash(
    spaceId,
    topicId,
    msgType,
    prevHash,
    dataBase64,
    senderPublicKeyTyped
  );

  // Sign "reeeductio message v1|" + the typed message hash bytes
  const signature = await sign(messageSigningInput(messageHash), senderPrivateKey);
  const signatureBase64 = encodeBase64(signature);

  // Create request body
  const body = {
    type: msgType,
    prev_hash: prevHash,
    data: dataBase64,
    message_hash: messageHash,
    signature: signatureBase64,
  };

  // Post message
  const url = `${baseUrl}/spaces/${spaceId}/topics/${topicId}/messages`;
  debugLog('messages', 'POST message', {
    url,
    spaceId,
    topicId,
    msgType,
    prevHash,
    dataBytes: data.length,
    messageHash,
  });
  const response = await fetchFn(url, {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const error = await parseError(response);
  errorLog('messages', 'POST message failed', { status: response.status, error, messageHash });
    throw createApiError(response.status, error);
  }

  const created = (await response.json()) as MessageCreated;
  debugLog('messages', 'POST message ok', {
    status: response.status,
    messageHash: created.message_hash,
    serverTimestamp: created.server_timestamp,
  });

  // Return full Message for local caching
  return {
    message_hash: created.message_hash,
    topic_id: topicId,
    type: msgType,
    prev_hash: prevHash,
    data: dataBase64,
    sender: senderPublicKeyTyped,
    signature: signatureBase64,
    server_timestamp: created.server_timestamp,
  };
}

/**
 * Get messages from a topic.
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * @param topicId - Topic identifier
 * @param query - Optional query parameters
 * @returns Messages response with messages array and has_more flag. Each
 *   message is checked with verifyMessage.
 * @throws ValidationError if a message's fields have the wrong types
 * @throws ChainError if a message's hash or topic is wrong
 * @throws SignatureError if a message's signature is invalid
 *
 * Ordering:
 * - If query.from and query.to are both provided and from > to, results are
 *   returned in reverse-chronological order (newest first).
 * - Otherwise, results are returned in chronological order (oldest first).
 */
export async function getMessages(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  topicId: string,
  query?: MessageQuery
): Promise<MessagesResponse> {
  const params = new URLSearchParams();
  if (query?.from !== undefined) {
    params.set('from', query.from.toString());
  }
  if (query?.to !== undefined) {
    params.set('to', query.to.toString());
  }
  if (query?.limit !== undefined) {
    params.set('limit', query.limit.toString());
  }

  const queryString = params.toString();
  const url = `${baseUrl}/spaces/${spaceId}/topics/${topicId}/messages${queryString ? `?${queryString}` : ''}`;

  debugLog('messages', 'GET messages', { url, spaceId, topicId, query });
  const response = await fetchFn(url, {
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${token}`,
    },
  });

  if (!response.ok) {
    if (response.status === 404) {
  debugLog('messages', 'GET messages not found', { status: response.status, spaceId, topicId });
      return { messages: [], has_more: false };
    }
    const error = await parseError(response);
    errorLog('messages', 'GET messages failed', { status: response.status, error, spaceId, topicId });
    throw createApiError(response.status, error);
  }

  const result: unknown = await response.json();
  validateMessagesResponse(result);
  for (const msg of result.messages) {
    await verifyMessage(spaceId, msg, { topicId });
  }
  debugLog('messages', 'GET messages ok', {
    status: response.status,
    count: result.messages.length,
    hasMore: result.has_more,
    spaceId,
    topicId,
  });
  return result;
}

/**
 * Get a specific message by hash.
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * @param topicId - Topic identifier
 * @param messageHash - Typed message identifier
 * @returns The message, checked with verifyMessage
 * @throws ChainError if it isn't the message asked for, or its hash is wrong
 * @throws SignatureError if its signature is invalid
 */
export async function getMessage(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  topicId: string,
  messageHash: string
): Promise<Message> {
  const url = `${baseUrl}/spaces/${spaceId}/topics/${topicId}/messages/${messageHash}`;

  debugLog('messages', 'GET message', { url, spaceId, topicId, messageHash });
  const response = await fetchFn(url, {
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${token}`,
    },
  });

  if (!response.ok) {
    const error = await parseError(response);
  errorLog('messages', 'GET message failed', { status: response.status, error, messageHash });
    throw createApiError(response.status, error);
  }

  const message = (await response.json()) as Message;
  await verifyMessage(spaceId, message, { topicId, messageHash });
  debugLog('messages', 'GET message ok', { status: response.status, messageHash });
  return message;
}

const MESSAGE_STRING_FIELDS = ['message_hash', 'topic_id', 'type', 'sender', 'signature', 'data'] as const;

function messageFieldProblem(msg: unknown): string | null {
  if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) return 'is not an object';
  const m = msg as Record<string, unknown>;
  for (const field of MESSAGE_STRING_FIELDS) {
    if (typeof m[field] !== 'string') return `has a non-string ${field}`;
  }
  if (m.prev_hash !== null && typeof m.prev_hash !== 'string') return 'has a prev_hash that is neither a string nor null';
  if (!Number.isSafeInteger(m.server_timestamp)) return 'has a server_timestamp that is not a safe integer';
  return null;
}

/**
 * Check that a message from the server has the field types the protocol uses.
 *
 * The hash input is built with string interpolation, so a value of the wrong
 * type can keep a valid hash while meaning something else: `data: []`
 * hashes like `""` (a delete) but is truthy. Timestamps must be safe integers
 * so ordering and expiry comparisons mean what they say.
 *
 * @throws ValidationError if any field has the wrong type
 */
export function validateMessageFields(msg: unknown): asserts msg is Message {
  const problem = messageFieldProblem(msg);
  if (problem !== null) {
    const hash = typeof msg === 'object' && msg !== null ? (msg as Record<string, unknown>).message_hash : undefined;
    throw new ValidationError(`Message ${typeof hash === 'string' ? hash : '(unknown)'} from the server ${problem}`);
  }
}

/** Check that a list response from the server holds an array of messages. */
export function validateMessagesResponse(result: unknown): asserts result is MessagesResponse {
  if (typeof result !== 'object' || result === null || !Array.isArray((result as Record<string, unknown>).messages)) {
    throw new ValidationError('Message list from the server has no messages array');
  }
}

/**
 * Verify that a message's hash matches its content.
 *
 * @param spaceId - Typed space identifier
 * @param msg - Message to verify
 * @returns True if hash is valid, False otherwise (including when data is
 *   missing or any field has the wrong type; see validateMessageFields).
 *   Empty data (a state delete) is hashed like any other value.
 */
export function verifyMessageHash(spaceId: string, msg: Message): boolean {
  if (messageFieldProblem(msg) !== null) {
    return false;
  }

  const expectedHash = computeMessageHash(
    spaceId,
    msg.topic_id,
    msg.type,
    msg.prev_hash,
    msg.data,
    msg.sender
  );

  return msg.message_hash === expectedHash;
}

/**
 * Verify a message received from the server.
 *
 * Checks that the message is the one that was asked for (topic, type and hash,
 * when given), that its hash matches its content, and that it was signed by
 * its sender. Every field must have its protocol type first (see
 * validateMessageFields), so a missing data field is a failure. Empty data (a
 * state delete) is hashed like any other value.
 *
 * This proves only that the sender's key signed the message, not that the
 * sender is a member allowed to send it.
 *
 * @param spaceId - Typed space identifier the message was requested from
 * @param msg - Message returned by the server
 * @param expected - What was asked for: topic, type (the path, for state), hash
 * @throws ValidationError if a field has the wrong type
 * @throws ChainError if the message doesn't match the request or its hash is wrong
 * @throws SignatureError if the signature is missing, malformed or invalid
 */
export async function verifyMessage(
  spaceId: string,
  msg: Message,
  expected: { topicId?: string; type?: string; messageHash?: string } = {}
): Promise<void> {
  validateMessageFields(msg);
  if (expected.topicId !== undefined && msg.topic_id !== expected.topicId) {
    throw new ChainError(`Message ${msg.message_hash} is in topic '${msg.topic_id}', expected '${expected.topicId}'`);
  }
  if (expected.type !== undefined && msg.type !== expected.type) {
    throw new ChainError(`Message ${msg.message_hash} has type '${msg.type}', expected '${expected.type}'`);
  }
  if (expected.messageHash !== undefined && msg.message_hash !== expected.messageHash) {
    throw new ChainError(`Server returned message ${msg.message_hash} when asked for ${expected.messageHash}`);
  }
  if (!verifyMessageHash(spaceId, msg)) {
    throw new ChainError(`Message hash verification failed for ${msg.message_hash}`);
  }
  let publicKey: Uint8Array;
  let signature: Uint8Array;
  let signedBytes: Uint8Array;
  try {
    publicKey = extractPublicKey(msg.sender);
    signature = decodeBase64(msg.signature);
    signedBytes = messageSigningInput(msg.message_hash);
  } catch (e) {
    throw new SignatureError(`Message ${msg.message_hash} has a malformed sender or signature: ${e}`);
  }
  if (!(await verify(signedBytes, signature, publicKey))) {
    throw new SignatureError(`Message ${msg.message_hash} failed signature verification`);
  }
}

/**
 * Validate that a list of messages forms a valid chain.
 *
 * @param spaceId - Typed space identifier
 * @param messages - List of Message objects in chronological order
 * @returns True if chain is valid, False otherwise
 */
export function validateMessageChain(spaceId: string, messages: Message[]): boolean {
  let prevHash: string | null = null;

  for (const msg of messages) {
    // Check that prev_hash matches
    if (msg.prev_hash !== prevHash) {
      warnLog('messages', 'Message chain mismatch', {
        expectedPrevHash: prevHash,
        actualPrevHash: msg.prev_hash,
        messageHash: msg.message_hash,
      });
      return false;
    }

    if (!verifyMessageHash(spaceId, msg)) {
      warnLog('messages', 'Message hash mismatch', { messageHash: msg.message_hash });
      return false;
    }

    prevHash = msg.message_hash;
  }

  return true;
}

/**
 * Validate that a list of messages forms a valid chain starting from an anchor.
 *
 * @param spaceId - Typed space identifier
 * @param messages - List of Message objects in chronological order
 * @param anchorHash - Expected prev_hash of the first message (null for topic start)
 * @returns True if chain is valid, False otherwise
 */
export function validateMessageChainWithAnchor(
  spaceId: string,
  messages: Message[],
  anchorHash: string | null
): boolean {
  if (messages.length === 0) {
    return true;
  }

  // First message must link to anchor
  if (messages[0].prev_hash !== anchorHash) {
    return false;
  }

  // Validate the chain starting from the anchor
  let prevHash: string | null = anchorHash;

  for (const msg of messages) {
    // Check that prev_hash matches
    if (msg.prev_hash !== prevHash) {
      return false;
    }

    if (!verifyMessageHash(spaceId, msg)) {
      return false;
    }

    prevHash = msg.message_hash;
  }

  return true;
}

/**
 * Parse error response from API.
 */
async function parseError(response: Response): Promise<ApiError | undefined> {
  try {
    return (await response.json()) as ApiError;
  } catch {
    return undefined;
  }
}
