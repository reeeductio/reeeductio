/**
 * Blob storage helpers for reeeductio.
 *
 * Provides utilities for uploading, downloading, and managing encrypted blobs.
 */

import {
  computeHash,
  toBlobId,
  encodeUrlSafeBase64,
  decodeUrlSafeBase64,
  encryptAesGcm,
  decryptAesGcm,
} from './crypto.js';
import { randomBytes } from '@noble/ciphers/utils.js';
import { debugLog, errorLog } from './debug.js';
import type { BlobCreated, ApiError } from './types.js';
import { createApiError, BlobError } from './exceptions.js';

/**
 * Compute blob identifier from content.
 *
 * The blob_id is a content-addressed identifier based on SHA256 hash.
 *
 * @param data - Raw blob data
 * @returns 44-char base64 blob identifier with 'B' prefix
 */
export function computeBlobId(data: Uint8Array): string {
  const hashBytes = computeHash(data);
  return toBlobId(hashBytes);
}

/** Hosts a presigned URL may use over plain http (local development and the e2e MinIO). */
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Check that a presigned (or redirect) upload or download URL from the server
 * is safe to use: https, or http only for localhost / 127.0.0.1.
 *
 * @returns the URL, unchanged
 * @throws BlobError if it isn't a string, is malformed, or uses another scheme
 */
export function checkPresignedUrl(url: unknown): string {
  if (typeof url !== 'string') throw new BlobError('Presigned blob URL from the server is not a string');
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new BlobError('Presigned blob URL from the server is malformed');
  }
  if (parsed.protocol === 'https:' && parsed.hostname !== '') return url;
  if (parsed.protocol === 'http:' && LOCAL_HOSTS.has(parsed.hostname)) return url;
  throw new BlobError(
    `Presigned blob URL must use https (http only for localhost), got ${parsed.protocol}//${parsed.hostname}`
  );
}

/**
 * Check that downloaded bytes are the blob that was asked for: the typed blob
 * ID computed from them must equal the requested ID exactly.
 *
 * @returns data, unchanged
 * @throws BlobError if the content doesn't match blobId
 */
export function verifyBlobContent(blobId: string, data: Uint8Array): Uint8Array {
  const actual = computeBlobId(data);
  if (actual !== blobId) {
    throw new BlobError(`Downloaded content for blob ${blobId} hashes to ${actual}`);
  }
  return data;
}

/** Validate the canonical, unpadded base64url encoding of a 32-byte upload ID. */
function checkUploadId(uploadId: unknown): string {
  if (typeof uploadId !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(uploadId)) {
    throw new BlobError('Presigned upload ID must be exactly 43 canonical base64url characters');
  }
  const decoded = decodeUrlSafeBase64(uploadId);
  if (decoded.length !== 32 || encodeUrlSafeBase64(decoded).replace(/=+$/, '') !== uploadId) {
    throw new BlobError('Presigned upload ID must be exactly 43 canonical base64url characters');
  }
  return uploadId;
}

/** Construct an S3 POST form without allowing server fields to replace SDK-controlled parts. */
function createUploadForm(uploadFields: unknown, data: Uint8Array): FormData {
  if (typeof uploadFields !== 'object' || uploadFields === null || Array.isArray(uploadFields)) {
    throw new BlobError('Presigned upload fields from the server must be an object');
  }

  const form = new FormData();
  for (const [name, value] of Object.entries(uploadFields)) {
    if (typeof value !== 'string') {
      throw new BlobError(`Presigned upload field ${name} must have a string value`);
    }
    const normalizedName = name.toLowerCase();
    if (normalizedName === 'file' || normalizedName === 'success_action_redirect') {
      throw new BlobError(`Presigned upload field ${name} is not allowed`);
    }
    if (normalizedName === 'success_action_status') {
      if (value !== '201') {
        throw new BlobError("Presigned success_action_status must be '201'");
      }
      // Set the one SDK-controlled status field below, after all server fields.
      continue;
    }
    form.append(name, value);
  }
  form.append('success_action_status', '201');
  // S3 requires the file part last. Use a Blob so browsers set its part type,
  // while leaving the multipart Content-Type and boundary to fetch.
  form.append('file', new Blob([data as BlobPart], { type: 'application/octet-stream' }), 'blob');
  return form;
}

async function parseJsonResponse(response: Response, context: string): Promise<unknown> {
  try {
    return await response.json();
  } catch (error) {
    throw new BlobError(`${context}: malformed JSON response`);
  }
}

/** Preserve FastAPI detail and keep blob conflicts out of chain-error taxonomy. */
function createBlobApiError(statusCode: number, apiError?: ApiError): Error {
  const record = apiError as unknown as Record<string, unknown> | null | undefined;
  let message = typeof record?.error === 'string' ? record.error : undefined;
  if (message === undefined && typeof record?.detail === 'string') {
    message = record.detail;
  } else if (message === undefined && record?.detail !== undefined) {
    message = JSON.stringify(record.detail);
  }
  message ??= `HTTP ${statusCode}`;
  if (statusCode === 409) return new BlobError(message);
  return createApiError(statusCode, { ...(record ?? {}), error: message } as ApiError);
}

/**
 * Upload plaintext blob to the space.
 *
 * The blob_id is computed from the content hash, and that local ID (and the
 * local size) is what's returned. The server's reported ID is never used.
 * Presigned uploads use S3 POST followed by an authenticated completion call.
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * @param data - Encrypted blob data
 * @returns BlobCreated with blob_id and size
 * @throws BlobError if an upload response is invalid, a presigned URL isn't
 *   https, S3 doesn't return 201, or the server reports a different ID or size
 */
export async function uploadBlob(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  data: Uint8Array
): Promise<BlobCreated> {
  const blobId = computeBlobId(data);
  const url = `${baseUrl}/spaces/${spaceId}/blobs/${blobId}`;

  debugLog('blobs', 'Initiate blob upload', { url, spaceId, blobId, dataBytes: data.length });
  let directUpload = false;
  let response = await fetchFn(`${url}/uploads`, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${token}` },
    redirect: 'manual',
  });

  // Initiation is metadata-only. Fall back to a direct PUT only for the
  // backend's explicit direct-store response, never for an attempt conflict.
  if (response.status === 409) {
    const error = await parseError(response);
    if ((error as { code?: unknown } | null | undefined)?.code === 'DIRECT_UPLOAD_REQUIRED') {
      directUpload = true;
      response = await fetchFn(url, {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${token}`,
          'Content-Type': 'application/octet-stream',
        },
        body: data as BodyInit,
        redirect: 'manual',
      });
    } else {
      throw createBlobApiError(response.status, error);
    }
  }

  if (!response.ok) {
    const error = await parseError(response);
    errorLog('blobs', 'Blob upload failed', { status: response.status, error, blobId });
    throw createBlobApiError(response.status, error);
  }

  const result: unknown = await parseJsonResponse(response, 'Blob upload initiation');
  if (typeof result !== 'object' || result === null || Array.isArray(result)) {
    throw new BlobError('Unexpected response from the server to a blob upload');
  }
  const reply = result as {
    blob_id?: unknown;
    size?: unknown;
    upload_url?: unknown;
    upload_id?: unknown;
    upload_fields?: unknown;
  };

  if (!directUpload) {
    if (reply.blob_id !== blobId) {
      throw new BlobError(`Server reported blob ${String(reply.blob_id)} for upload of ${blobId}`);
    }
    const uploadUrl = checkPresignedUrl(reply.upload_url);
    const uploadId = checkUploadId(reply.upload_id);
    const form = createUploadForm(reply.upload_fields, data);

    debugLog('blobs', 'Uploading blob with presigned POST', { blobId, uploadId });
    // Do not send backend authorization or manually set multipart headers to S3.
    const s3Response = await fetchFn(uploadUrl, {
      method: 'POST',
      body: form,
    });
    if (s3Response.status !== 201) {
      errorLog('blobs', 'Blob upload to S3 (POST) failed', { blobId, status: s3Response.status });
      throw new BlobError(`Failed to upload blob to S3: expected 201, got ${s3Response.status}`);
    }

    // Construct the completion path locally so a server-supplied URL never
    // receives the backend bearer token.
    const completionUrl = `${url}/uploads/${uploadId}/complete`;
    debugLog('blobs', 'Completing presigned blob upload', { blobId, uploadId });
    const completionResponse = await fetchFn(completionUrl, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${token}` },
      redirect: 'manual',
    });
    if (!completionResponse.ok) {
      const error = await parseError(completionResponse);
      errorLog('blobs', 'Blob upload completion failed', {
        status: completionResponse.status,
        error,
        blobId,
        uploadId,
      });
      throw createBlobApiError(completionResponse.status, error);
    }

    const completionResult: unknown = await parseJsonResponse(completionResponse, 'Blob upload completion');
    if (typeof completionResult !== 'object' || completionResult === null || Array.isArray(completionResult)) {
      throw new BlobError('Unexpected response from the server to a blob upload completion');
    }
    const completed = completionResult as { blob_id?: unknown; size?: unknown };
    if (completed.blob_id !== blobId || completed.size !== data.length) {
      throw new BlobError(
        `Server reported blob ${String(completed.blob_id)} (${String(completed.size)} bytes) for upload of ${blobId} (${data.length} bytes)`
      );
    }

    debugLog('blobs', 'Presigned blob upload complete', { blobId, size: data.length });
    return { blob_id: blobId, size: data.length };
  }

  // Direct upload completed (server stored the blob). Return the local ID and
  // size, after checking the server agrees.
  const reportedId = reply.blob_id ?? blobId;
  const reportedSize = reply.size ?? data.length;
  if (reportedId !== blobId || reportedSize !== data.length) {
    throw new BlobError(
      `Server reported blob ${String(reportedId)} (${String(reportedSize)} bytes) for upload of ${blobId} (${data.length} bytes)`
    );
  }
  debugLog('blobs', 'PUT blob ok', { status: response.status, blobId, size: data.length });
  return { blob_id: blobId, size: data.length };
}

/**
 * Result of encrypting and uploading a blob.
 */
export interface EncryptedBlobCreated extends BlobCreated {
  /** 32-byte AES-256 data encryption key (DEK) used to encrypt the blob */
  key: Uint8Array;
}

/**
 * Encrypt and upload a blob to the space.
 *
 * Generates a random AES-256 data encryption key (DEK), encrypts the data
 * using AES-GCM-256, and uploads the encrypted blob.
 * The blob_id is computed from the encrypted content hash.
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * @param data - Plaintext blob data to encrypt
 * @param associatedData - Optional additional authenticated data (AAD)
 * @returns EncryptedBlobCreated with blob_id, size, and the generated DEK
 */
export async function encryptAndUploadBlob(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  data: Uint8Array,
  associatedData?: Uint8Array
): Promise<EncryptedBlobCreated> {
  // Generate random 32-byte DEK
  const key = randomBytes(32);

  debugLog('blobs', 'Encrypting blob', { plaintextBytes: data.length });
  const encrypted = encryptAesGcm(data, key, associatedData);
  debugLog('blobs', 'Blob encrypted', { encryptedBytes: encrypted.length });

  const result = await uploadBlob(fetchFn, baseUrl, token, spaceId, encrypted);
  return { ...result, key };
}

/**
 * Download plaintext blob from the space.
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * Whether the server returns the bytes, a redirect or a presigned URL, the
 * bytes are checked against blobId before they're returned.
 *
 * @param blobId - Typed blob identifier
 * @returns Blob data
 * @throws BlobError if a presigned URL isn't https, or the content doesn't match blobId
 */
export async function downloadBlob(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  blobId: string
): Promise<Uint8Array> {
  const url = `${baseUrl}/spaces/${spaceId}/blobs/${blobId}`;

  debugLog('blobs', 'GET blob', { url, spaceId, blobId });
  const response = await fetchFn(url, {
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${token}`,
    },
    redirect: 'manual',
  });

  // Handle 307 redirect to S3 presigned URL
  if (response.status === 307) {
    const location = response.headers.get('Location');
    if (!location) {
      throw new BlobError('307 redirect missing Location header');
    }
    const s3Url = checkPresignedUrl(location);
    debugLog('blobs', 'Redirecting blob download to S3', { blobId, s3Url });
    const s3Response = await fetchFn(s3Url, {
      method: 'GET',
    });

    if (!s3Response.ok) {
      errorLog('blobs', 'Blob download from S3 (redirect) failed', { blobId, status: s3Response.status });
      throw new BlobError(`Failed to download blob from S3: ${s3Response.status}`);
    }

    debugLog('blobs', 'Blob download from S3 (redirect) ok', { blobId });
    return verifyBlobContent(blobId, new Uint8Array(await s3Response.arrayBuffer()));
  }

  if (!response.ok) {
    const error = await parseError(response);
    errorLog('blobs', 'GET blob failed', { status: response.status, error, blobId });
    throw createBlobApiError(response.status, error);
  }

  // Check if response is JSON with a download URL
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    const result: unknown = await parseJsonResponse(response, 'Blob download');
    const downloadUrl =
      typeof result === 'object' && result !== null ? (result as { download_url?: unknown }).download_url : undefined;
    if (downloadUrl !== undefined) {
      const s3Url = checkPresignedUrl(downloadUrl);
      debugLog('blobs', 'Downloading blob from presigned URL', { blobId });
      // Download from S3 directly (no auth header for presigned URL)
      const s3Response = await fetchFn(s3Url, {
        method: 'GET',
      });

      if (!s3Response.ok) {
        errorLog('blobs', 'Blob download from presigned URL failed', { blobId, status: s3Response.status });
        throw new BlobError(`Failed to download blob from S3: ${s3Response.status}`);
      }

      debugLog('blobs', 'Blob download from presigned URL ok', { blobId });
      return verifyBlobContent(blobId, new Uint8Array(await s3Response.arrayBuffer()));
    }
  }

  // Direct download (server returned the blob content)
  debugLog('blobs', 'GET blob ok', { status: response.status, blobId });
  return verifyBlobContent(blobId, new Uint8Array(await response.arrayBuffer()));
}

/**
 * Download and decrypt a blob from the space.
 *
 * Downloads the encrypted blob and decrypts it using AES-GCM-256 with
 * the provided data encryption key (DEK).
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * @param blobId - Typed blob identifier
 * @param key - 32-byte AES-256 data encryption key (DEK)
 * @param associatedData - Optional additional authenticated data (AAD)
 * @returns Decrypted plaintext blob data
 */
export async function downloadAndDecryptBlob(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  blobId: string,
  key: Uint8Array,
  associatedData?: Uint8Array
): Promise<Uint8Array> {
  const encrypted = await downloadBlob(fetchFn, baseUrl, token, spaceId, blobId);

  debugLog('blobs', 'Decrypting blob', { blobId, encryptedBytes: encrypted.length });
  const plaintext = decryptAesGcm(encrypted, key, associatedData);
  debugLog('blobs', 'Blob decrypted', { blobId, plaintextBytes: plaintext.length });

  return plaintext;
}

/**
 * Delete blob from the space.
 *
 * Needs delete on blobs/{blobId} (for example the owner-only
 * {"op": "delete", "path": "blobs/{any}", "must_be_owner": true}); the space admin holds every right.
 *
 * @param fetchFn - Fetch function
 * @param baseUrl - API base URL
 * @param token - JWT bearer token
 * @param spaceId - Typed space identifier
 * @param blobId - Typed blob identifier
 */
export async function deleteBlob(
  fetchFn: typeof fetch,
  baseUrl: string,
  token: string,
  spaceId: string,
  blobId: string
): Promise<void> {
  const url = `${baseUrl}/spaces/${spaceId}/blobs/${blobId}`;

  debugLog('blobs', 'DELETE blob', { url, spaceId, blobId });
  const response = await fetchFn(url, {
    method: 'DELETE',
    headers: {
      'Authorization': `Bearer ${token}`,
    },
  });

  if (!response.ok) {
    const error = await parseError(response);
    errorLog('blobs', 'DELETE blob failed', { status: response.status, error, blobId });
    throw createBlobApiError(response.status, error);
  }

  debugLog('blobs', 'DELETE blob ok', { status: response.status, blobId });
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
