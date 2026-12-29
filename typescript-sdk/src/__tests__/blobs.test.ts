import { describe, it, expect, vi, beforeEach } from 'vitest';
import { computeBlobId, uploadBlob, downloadBlob, deleteBlob } from '../blobs.js';
import { generateKeyPair, toSpaceId, stringToBytes } from '../crypto.js';
import { BlobError, ChainConflictError } from '../exceptions.js';

const UPLOAD_ID = 'A'.repeat(43);
const jsonResponse = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const presignedReply = (blobId: string, overrides: Record<string, unknown> = {}) => ({
  blob_id: blobId,
  upload_url: 'https://s3.example.com/staging-upload',
  upload_id: UPLOAD_ID,
  upload_fields: {
    'key': 'staging/objects/upload',
    'Content-Type': 'application/octet-stream',
    'success_action_status': '201',
  },
  ...overrides,
});

describe('computeBlobId', () => {
  it('should compute a content-addressed blob ID', () => {
    const data = stringToBytes('test blob content');
    const blobId = computeBlobId(data);

    expect(blobId.length).toBe(44);
    expect(blobId[0]).toBe('B');
  });

  it('should produce consistent IDs for same content', () => {
    const data = stringToBytes('test blob content');
    const blobId1 = computeBlobId(data);
    const blobId2 = computeBlobId(data);

    expect(blobId1).toBe(blobId2);
  });

  it('should produce different IDs for different content', () => {
    const blobId1 = computeBlobId(stringToBytes('content1'));
    const blobId2 = computeBlobId(stringToBytes('content2'));

    expect(blobId1).not.toBe(blobId2);
  });
});

describe('uploadBlob', () => {
  let mockFetch = vi.fn();

  beforeEach(() => {
    mockFetch = vi.fn();
  });

  async function setup() {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const data = stringToBytes('test blob data');
    const blobId = computeBlobId(data);
    const upload = () => uploadBlob(mockFetch, 'https://api.example.com', 'mock-token', spaceId, data);
    return { spaceId, data, blobId, upload };
  }

  it('uses metadata-only initiation and falls back to direct PUT only when required', async () => {
    const { spaceId, data, blobId, upload } = await setup();
    mockFetch
      .mockResolvedValueOnce(jsonResponse(409, { code: 'DIRECT_UPLOAD_REQUIRED' }))
      .mockResolvedValueOnce(jsonResponse(201, { blob_id: blobId, size: data.length }));

    await expect(upload()).resolves.toEqual({ blob_id: blobId, size: data.length });
    expect(mockFetch).toHaveBeenNthCalledWith(
      1,
      `https://api.example.com/spaces/${spaceId}/blobs/${blobId}/uploads`,
      expect.objectContaining({ method: 'POST' })
    );
    expect(mockFetch.mock.calls[0][1].body).toBeUndefined();
    expect(mockFetch).toHaveBeenNthCalledWith(
      2,
      `https://api.example.com/spaces/${spaceId}/blobs/${blobId}`,
      expect.objectContaining({
        method: 'PUT',
        headers: expect.objectContaining({
          'Authorization': 'Bearer mock-token',
          'Content-Type': 'application/octet-stream',
        }),
        body: data,
        redirect: 'manual',
      })
    );
  });

  it('rejects legacy upload redirects without following them', async () => {
    const { upload } = await setup();
    mockFetch.mockResolvedValueOnce(new Response(null, {
      status: 307,
      headers: { Location: 'https://s3.example.com/legacy-presigned-put' },
    }));

    await expect(upload()).rejects.toThrow('HTTP 307');
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it('does not treat an initial 409 attempt conflict as a successful upload', async () => {
    const { upload } = await setup();
    mockFetch.mockResolvedValueOnce(jsonResponse(409, { error: 'attempt conflict' }));

    await expect(upload()).rejects.toThrow('attempt conflict');
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['non-JSON', new Response('not-json', { status: 409 })],
    ['JSON null', jsonResponse(409, null)],
  ])('returns an API error for a %s 409 initiation response', async (_label, response) => {
    const { upload } = await setup();
    mockFetch.mockResolvedValueOnce(response);

    await expect(upload()).rejects.toThrow('HTTP 409');
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['empty', {}],
    ['matching ID and size only', { blob_id: 'placeholder', size: 0 }],
  ])('rejects a %s initiation response without an attempt', async (_label, reply) => {
    const { blobId, data, upload } = await setup();
    const body = _label === 'empty' ? reply : { blob_id: blobId, size: data.length };
    mockFetch.mockResolvedValueOnce(jsonResponse(201, body));

    await expect(upload()).rejects.toThrow(BlobError);
    expect(mockFetch).toHaveBeenCalledTimes(1); // no PUT, S3 POST, or completion
  });

  it('raises BlobError with FastAPI detail for a blob 409', async () => {
    const { upload } = await setup();
    mockFetch.mockResolvedValueOnce(jsonResponse(409, { detail: 'metadata conflict' }));

    const error = await upload().catch((caught) => caught);
    expect(error).toBeInstanceOf(BlobError);
    expect(error).not.toBeInstanceOf(ChainConflictError);
    expect(error.message).toContain('metadata conflict');
  });

  it('translates malformed initiation JSON to BlobError', async () => {
    const { upload } = await setup();
    mockFetch.mockResolvedValueOnce(new Response('not-json', { status: 201 }));
    await expect(upload()).rejects.toThrow(/malformed JSON/);
  });

  it('translates malformed completion JSON to BlobError', async () => {
    const { blobId, upload } = await setup();
    mockFetch
      .mockResolvedValueOnce(jsonResponse(201, presignedReply(blobId)))
      .mockResolvedValueOnce(new Response(null, { status: 201 }))
      .mockResolvedValueOnce(new Response('not-json', { status: 200 }));
    await expect(upload()).rejects.toThrow(/malformed JSON/);
  });

  it('uploads with FormData POST and completes with backend authentication', async () => {
    const { spaceId, data, blobId, upload } = await setup();
    mockFetch
      .mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId)))
      .mockResolvedValueOnce(new Response(null, { status: 201 }))
      .mockResolvedValueOnce(jsonResponse(200, { blob_id: blobId, size: data.length }));

    await expect(upload()).resolves.toEqual({ blob_id: blobId, size: data.length });
    expect(mockFetch).toHaveBeenCalledTimes(3);
    expect(mockFetch).toHaveBeenNthCalledWith(
      1,
      `https://api.example.com/spaces/${spaceId}/blobs/${blobId}/uploads`,
      expect.objectContaining({ method: 'POST' })
    );
    expect(mockFetch.mock.calls[0][1].body).toBeUndefined();

    const s3Init = mockFetch.mock.calls[1][1] as RequestInit;
    expect(mockFetch.mock.calls[1][0]).toBe('https://s3.example.com/staging-upload');
    expect(s3Init.method).toBe('POST');
    expect(s3Init.headers).toBeUndefined();
    expect(s3Init.body).toBeInstanceOf(FormData);

    const form = s3Init.body as FormData;
    const entries = Array.from((form as unknown as {
      entries(): IterableIterator<[string, FormDataEntryValue]>;
    }).entries());
    expect(entries.map(([name]) => name)).toEqual([
      'key',
      'Content-Type',
      'success_action_status',
      'file',
    ]);
    expect(form.getAll('success_action_status')).toEqual(['201']);
    const file = entries[entries.length - 1][1] as Blob;
    expect(file).toBeInstanceOf(Blob);
    expect(new Uint8Array(await file.arrayBuffer())).toEqual(data);

    expect(mockFetch).toHaveBeenNthCalledWith(
      3,
      `https://api.example.com/spaces/${spaceId}/blobs/${blobId}/uploads/${UPLOAD_ID}/complete`,
      {
        method: 'POST',
        headers: { 'Authorization': 'Bearer mock-token' },
        redirect: 'manual',
      }
    );
  });

  it.each([
    ['missing', undefined],
    ['short', 'A'.repeat(42)],
    ['long', 'A'.repeat(44)],
    ['padded', `${'A'.repeat(43)}=`],
    ['not base64url', `${'A'.repeat(42)}+`],
    ['non-canonical', `${'A'.repeat(42)}B`],
    ['wrong type', 7],
  ])('rejects a %s upload ID before contacting S3', async (_label, uploadId) => {
    const { blobId, upload } = await setup();
    mockFetch.mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId, { upload_id: uploadId })));

    await expect(upload()).rejects.toThrow(/upload ID/);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['blob ID', 'blob_id'],
    ['upload URL', 'upload_url'],
    ['upload ID', 'upload_id'],
    ['upload fields', 'upload_fields'],
  ])('requires a presigned %s', async (_label, field) => {
    const { blobId, upload } = await setup();
    mockFetch.mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId, { [field]: undefined })));

    await expect(upload()).rejects.toThrow();
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['null', null],
    ['an array', []],
    ['a string', 'key=value'],
    ['a non-string value', { key: 5 }],
  ])('rejects upload fields containing %s', async (_label, fields) => {
    const { blobId, upload } = await setup();
    mockFetch.mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId, { upload_fields: fields })));

    await expect(upload()).rejects.toThrow(/upload field/);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it.each(['file', 'FILE', 'File', 'success_action_redirect', 'SUCCESS_ACTION_REDIRECT'])(
    'rejects the case-insensitive server field %s',
    async (field) => {
      const { blobId, upload } = await setup();
      mockFetch.mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId, {
        upload_fields: { [field]: 'attacker-controlled' },
      })));

      await expect(upload()).rejects.toThrow(/not allowed/);
      expect(mockFetch).toHaveBeenCalledTimes(1);
    }
  );

  it.each([
    ['success_action_status', '200'],
    ['SUCCESS_ACTION_STATUS', '204'],
    ['Success_Action_Status', 201],
  ])('rejects an invalid %s value', async (field, value) => {
    const { blobId, upload } = await setup();
    mockFetch.mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId, {
      upload_fields: { [field]: value },
    })));

    await expect(upload()).rejects.toThrow(/success_action_status/i);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it('rejects a non-https presigned POST URL', async () => {
    const { blobId, upload } = await setup();
    mockFetch.mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId, {
      upload_url: 'http://s3.example.com/staging-upload',
    })));

    await expect(upload()).rejects.toThrow(/https/);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it.each([200, 204, 400])('requires S3 to return 201, not %i', async (status) => {
    const { blobId, upload } = await setup();
    mockFetch
      .mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId)))
      .mockResolvedValueOnce(new Response(null, { status }));

    await expect(upload()).rejects.toThrow(/expected 201/);
    expect(mockFetch).toHaveBeenCalledTimes(2);
  });

  it('surfaces completion API errors', async () => {
    const { blobId, upload } = await setup();
    mockFetch
      .mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId)))
      .mockResolvedValueOnce(new Response(null, { status: 201 }))
      .mockResolvedValueOnce(jsonResponse(409, { error: 'completion conflict' }));

    await expect(upload()).rejects.toThrow('completion conflict');
    expect(mockFetch).toHaveBeenCalledTimes(3);
  });

  it.each([
    ['a different ID', (_id: string, size: number) => ({ blob_id: `B${'x'.repeat(43)}`, size })],
    ['a different size', (id: string, size: number) => ({ blob_id: id, size: size + 1 })],
    ['a missing ID', (_id: string, size: number) => ({ size })],
    ['a missing size', (id: string) => ({ blob_id: id })],
    ['a non-numeric size', (id: string, size: number) => ({ blob_id: id, size: String(size) })],
  ])('rejects completion with %s', async (_label, makeReply) => {
    const { data, blobId, upload } = await setup();
    mockFetch
      .mockResolvedValueOnce(jsonResponse(200, presignedReply(blobId)))
      .mockResolvedValueOnce(new Response(null, { status: 201 }))
      .mockResolvedValueOnce(jsonResponse(200, makeReply(blobId, data.length)));

    await expect(upload()).rejects.toThrow(/Server reported/);
    expect(mockFetch).toHaveBeenCalledTimes(3);
  });
});

describe('downloadBlob', () => {
  let mockFetch = vi.fn();

  beforeEach(() => {
    mockFetch = vi.fn();
  });

  it('should download blob data', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const blobData = stringToBytes('downloaded content');
    const blobId = computeBlobId(blobData);

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: { get: () => 'application/octet-stream' },
      arrayBuffer: async () => blobData.buffer,
    });

    const result = await downloadBlob(
      mockFetch,
      'https://api.example.com',
      'mock-token',
      spaceId,
      blobId
    );

    expect(result).toEqual(blobData);
    expect(mockFetch).toHaveBeenCalledWith(
      `https://api.example.com/spaces/${spaceId}/blobs/${blobId}`,
      expect.objectContaining({
        method: 'GET',
        headers: { 'Authorization': 'Bearer mock-token' },
        redirect: 'manual',
      })
    );
  });

  it('should handle 307 redirect to S3 for download', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const blobData = stringToBytes('s3 content');
    const blobId = computeBlobId(blobData);
    const s3Url = 'https://s3.amazonaws.com/presigned-download-url';

    mockFetch
      .mockResolvedValueOnce({
        ok: false,
        status: 307,
        headers: { get: (name: string) => (name === 'Location' ? s3Url : null) },
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        arrayBuffer: async () => blobData.buffer,
      });

    const result = await downloadBlob(
      mockFetch,
      'https://api.example.com',
      'mock-token',
      spaceId,
      blobId
    );

    expect(result).toEqual(blobData);

    // Verify S3 download was called without auth header
    expect(mockFetch).toHaveBeenNthCalledWith(
      2,
      s3Url,
      expect.objectContaining({
        method: 'GET',
      })
    );
  });
});

describe('deleteBlob', () => {
  let mockFetch = vi.fn();

  beforeEach(() => {
    mockFetch = vi.fn();
  });

  it('should delete a blob', async () => {
    const keyPair = await generateKeyPair();
    const spaceId = toSpaceId(keyPair.publicKey);
    const blobId = 'B' + 'a'.repeat(43);

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 204,
    });

    await deleteBlob(
      mockFetch,
      'https://api.example.com',
      'mock-token',
      spaceId,
      blobId
    );

    expect(mockFetch).toHaveBeenCalledWith(
      `https://api.example.com/spaces/${spaceId}/blobs/${blobId}`,
      expect.objectContaining({
        method: 'DELETE',
        headers: { 'Authorization': 'Bearer mock-token' },
      })
    );
  });
});
