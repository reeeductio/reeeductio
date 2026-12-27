/**
 * Simple key-value data store helpers for reeeductio.
 *
 * Provides utilities for reading and writing signed data entries.
 */

import { dataSigningInput, isCanonicalNullableMessageId, sign, verify } from './signatures.js';
import { createApiError, NotFoundError, SignatureError, ChainConflictError, ValidationError } from './exceptions.js';
import {
  extractPublicKey,
  encodeBase64,
  decodeBase64,
} from './crypto.js';
import { debugLog, errorLog } from './debug.js';
import type {
  DataEntry,
  DataSetResponse,
  ApiError,
} from './types.js';

/** Attempts at a data write whose state head moves on before it lands */
const MAX_STATE_HEAD_ATTEMPTS = 4;

function headBackoff(attempt: number): Promise<void> {
  const ms = 10 * 2 ** attempt + Math.random() * 20;
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export type HeadProvider = () => Promise<string | null>;

function validateDataHeadAnchor(stateHead: unknown): asserts stateHead is string | null {
  if (!isCanonicalNullableMessageId(stateHead)) {
    throw new ValidationError('state_head must be null or a canonical typed message identifier');
  }
}

/** Validate that exactly one explicit anchor or verified-head provider was supplied. */
export function validateHeadSpecification(
  stateHead: string | null | undefined,
  headProvider: HeadProvider | undefined
): void {
  if (stateHead !== undefined && headProvider !== undefined) {
    throw new ValidationError('Provide either stateHead or headProvider, not both');
  }
  if (stateHead === undefined && headProvider === undefined) {
    throw new ValidationError('An explicit stateHead or a verified headProvider is required');
  }
  if (headProvider !== undefined && typeof headProvider !== 'function') {
    throw new ValidationError('headProvider must be a function returning a verified state head');
  }
  if (stateHead !== undefined) validateDataHeadAnchor(stateHead);
}

/**
 * Compute signature for data entry.
 *
 * Signature is over: "reeeductio data v1|" + space_id|path|base64(data)|signed_at|state_head,
 * with state_head "null" if the state chain was empty.
 *
 * @param spaceId - Typed space identifier
 * @param path - Data path
 * @param data - Data bytes
 * @param signedAt - Unix timestamp in milliseconds
 * @param privateKey - Signer's Ed25519 private key
 * @param stateHead - State chain head the entry is anchored to
 * @returns 64-byte signature
 *
 * The caller selects this anchor. Signing it proves neither currency, chain
 * membership, nor authorization.
 */
export async function computeDataSignature(
  spaceId: string,
  path: string,
  data: Uint8Array,
  signedAt: number,
  privateKey: Uint8Array,
  stateHead: string | null = null
): Promise<Uint8Array> {
  // The server verifies against the base64-encoded data string from the JSON body,
  // so we must sign over the same base64 representation.
  const dataB64 = encodeBase64(data);
  return sign(dataSigningInput(spaceId, path, dataB64, signedAt, stateHead), privateKey);
}

/**
 * Check that a data entry from the server has the field types the protocol uses:
 * data, signature and signed_by strings, signed_at a safe integer, and
 * state_head a string, null or absent.
 *
 * @throws ValidationError if any field has the wrong type
 */
export function validateDataEntryFields(entry: unknown, path: string): asserts entry is DataEntry {
  let problem: string | null = null;
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
    problem = 'is not an object';
  } else {
    const e = entry as Record<string, unknown>;
    for (const field of ['data', 'signature', 'signed_by'] as const) {
      if (problem === null && typeof e[field] !== 'string') problem = `has a non-string ${field}`;
    }
    if (problem === null && !Number.isSafeInteger(e.signed_at)) problem = 'has a signed_at that is not a safe integer';
    // A missing state_head signs as null (see dataSigningInput), so it's allowed
    if (problem === null && e.state_head !== null && e.state_head !== undefined && typeof e.state_head !== 'string') {
      problem = 'has a state_head that is neither a string nor null';
    }
  }
  if (problem !== null) throw new ValidationError(`Data entry at ${path} from the server ${problem}`);
}

/**
 * Verify that a data entry was signed for this space and path.
 *
 * This is only a signature/expected-signer check, not state-chain
 * authorization. High-level callers must synchronize verified state and call
 * authorizeDataEntry; valid historical anchors remain replayable.
 *
 * The signature is checked against the space and path the caller asked for,
 * not anything the server reports, so the server cannot serve one path's
 * value in place of another's.
 *
 * @param spaceId - Typed space identifier the entry was requested from
 * @param path - Data path the entry was requested from
 * @param entry - Entry returned by the server
 * @param expectedSigner - If given, the entry must be signed by this typed ID
 * @throws ValidationError if a field has the wrong type
 * @throws SignatureError if the signature is invalid or the signer is unexpected
 */
export async function verifyDataEntry(
  spaceId: string,
  path: string,
  entry: DataEntry,
  expectedSigner?: string
): Promise<void> {
  validateDataEntryFields(entry, path);
  if (expectedSigner !== undefined && entry.signed_by !== expectedSigner) {
    throw new SignatureError(
      `Data at ${path} was signed by ${entry.signed_by}, expected ${expectedSigner}`
    );
  }
  let publicKey: Uint8Array;
  let signature: Uint8Array;
  try {
    publicKey = extractPublicKey(entry.signed_by);
    signature = decodeBase64(entry.signature);
  } catch (e) {
    throw new SignatureError(`Data at ${path} has a malformed signer or signature: ${e}`);
  }
  // Sign input uses the base64 data string exactly as stored (see computeDataSignature)
  const sigInput = dataSigningInput(spaceId, path, entry.data, entry.signed_at, entry.state_head);
  if (!(await verify(sigInput, signature, publicKey))) {
    throw new SignatureError(`Data at ${path} failed signature verification`);
  }
}

/**
 * Get data value at path. This low-level helper performs signature and
 * expected-signer checks only, not state-chain authorization.
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * @param path - Data path (e.g., "profiles/alice", "settings/theme")
 * @param expectedSigner - If given, require the entry to be signed by this typed ID
 * @returns DataEntry with the stored data, its signature verified
 * @throws NotFoundError if no data exists at this path
 * @throws SignatureError if the entry's signature does not verify for this space and path
 */
export async function getData(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  path: string,
  expectedSigner?: string
): Promise<DataEntry> {
  const url = `${baseUrl}/spaces/${spaceId}/data/${path}`;

  debugLog('data', 'GET data', { url, spaceId, path });
  const response = await fetchFn(url, {
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${token}`,
    },
  });

  if (!response.ok) {
    if (response.status === 404) {
      debugLog('data', 'GET data not found', { status: response.status, spaceId, path });
      throw new NotFoundError(`No data found at path: ${path}`);
    }
    const error = await parseError(response);
    errorLog('data', 'GET data failed', { status: response.status, error, spaceId, path });
    throw createApiError(response.status, error);
  }

  const entry: unknown = await response.json();
  validateDataEntryFields(entry, path);
  await verifyDataEntry(spaceId, path, entry, expectedSigner);
  debugLog('data', 'GET data ok', { status: response.status, spaceId, path });
  return entry;
}

/**
 * Set data with exactly one explicit stateHead or a verified headProvider.
 *
 * A provider must return the head of a freshly synchronized, fully verified
 * StateReplay. It is called afresh for every attempt; signed_at and the
 * signature are recomputed each time. Only ChainConflictError is retried, up
 * to four attempts. An explicit hash or null makes exactly one signing
 * operation and one PUT, with no retry. Omission or supplying both is a
 * ValidationError before any data-write HTTP request.
 *
 * Explicit anchors are caller-responsible: signing one does not prove its
 * currency, chain membership, or the writer's authorization.
 */
export async function setData(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  path: string,
  data: Uint8Array,
  signedBy: string,
  privateKey: Uint8Array,
  stateHead?: string | null,
  headProvider?: HeadProvider
): Promise<DataSetResponse> {
  validateHeadSpecification(stateHead, headProvider);
  if (stateHead !== undefined) {
    return putData(fetchFn, baseUrl, token, spaceId, path, data, signedBy, privateKey, stateHead);
  }
  for (let attempt = 1; ; attempt++) {
    try {
      const head = await headProvider!();
      return await putData(fetchFn, baseUrl, token, spaceId, path, data, signedBy, privateKey, head);
    } catch (e) {
      if (!(e instanceof ChainConflictError) || attempt >= MAX_STATE_HEAD_ATTEMPTS) throw e;
      await headBackoff(attempt);
    }
  }
}

/** Send one data write anchored to stateHead. */
async function putData(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  path: string,
  data: Uint8Array,
  signedBy: string,
  privateKey: Uint8Array,
  stateHead: string | null
): Promise<DataSetResponse> {
  // Provider results and explicit anchors are both checked before signing/I/O.
  validateDataHeadAnchor(stateHead);
  // Current timestamp in milliseconds
  const signedAt = Date.now();

  // Compute signature
  const signature = await computeDataSignature(
    spaceId,
    path,
    data,
    signedAt,
    privateKey,
    stateHead
  );

  // Create request body
  const body = {
    data: encodeBase64(data),
    signature: encodeBase64(signature),
    signed_by: signedBy,
    signed_at: signedAt,
    state_head: stateHead,
  };

  const url = `${baseUrl}/spaces/${spaceId}/data/${path}`;
  debugLog('data', 'PUT data', { url, spaceId, path, dataBytes: data.length, signedAt });
  const response = await fetchFn(url, {
    method: 'PUT',
    headers: {
      'Authorization': `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const error = await parseError(response);
    errorLog('data', 'PUT data failed', { status: response.status, error, spaceId, path });
    throw createApiError(response.status, error);
  }

  const result = (await response.json()) as DataSetResponse;
  debugLog('data', 'PUT data ok', { status: response.status, spaceId, path, signedAt: result.signed_at });
  return result;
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
