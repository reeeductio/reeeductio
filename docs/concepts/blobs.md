# Blobs

**Blobs** are rEEEductio's encrypted file storage. Use them whenever you need to store binary data that's too large for a message payload — images, documents, audio files, backups, and so on.

## How blobs work

Blob storage is content-addressed: the blob's ID is derived from its content. Upload the same bytes twice, and you get the same blob ID back.

Encryption happens entirely client-side. The SDK encrypts the file before uploading, and decrypts after downloading. The server and object store (MinIO by default) only ever see ciphertext.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    participant O as Object Store (MinIO/S3)

    C->>C: Encrypt file with blob key
    C->>S: POST /spaces/{id}/blobs/{blob_id}/uploads (metadata only)
    S-->>C: {blob_id, upload_url, upload_id, upload_fields}
    note over S,O: Attempt recorded; no blob reference yet
    C->>O: POST multipart form (encrypted bytes)
    O-->>C: 201 Created
    C->>S: POST /spaces/{id}/blobs/{blob_id}/uploads/{upload_id}/complete
    note over S,O: Verify size + SHA-256, promote, then create reference
    S-->>C: {blob_id, size}
    note over C,O: Server never sees plaintext

    C->>S: GET /spaces/{id}/blobs/{blob_id}
    S-->>C: {download_url}
    C->>O: GET download_url (encrypted bytes)
    C->>C: Decrypt with blob key
```

For S3-backed storage, uploading to the presigned URL alone does not make a blob
visible in a space. The backend must verify the staged bytes and complete the
attempt before creating its reference. This prevents a member from attaching a
known blob ID from another space without uploading its content.

## Blob IDs

Each blob gets a `B`-prefixed content-addressed ID (e.g. `Babc123...`). This ID is stable: the same plaintext content always produces the same blob ID, regardless of when or how many times you upload it.

## Uploading a blob

=== "Python"

    ```python
    # Read a file and upload it
    with open('photo.jpg', 'rb') as f:
        image_data = f.read()

    result = space.upload_encrypted_blob(
        data=image_data,
        content_type='image/jpeg',
    )
    print(result.blob_id)   # B...

    # Save the blob ID in a message so others can find it
    space.post_encrypted_message(
        topic_id='photos',
        message_type='chat.image',
        data=result.blob_id.encode(),
    )
    ```

=== "TypeScript"

    ```typescript
    import { stringToBytes } from 'reeeductio';

    // Read a file (e.g. from a browser <input type="file">)
    const arrayBuffer = await file.arrayBuffer();
    const data = new Uint8Array(arrayBuffer);

    const result = await space.encryptAndUploadBlob(data, file.type);
    console.log(result.blob_id);   // B...

    // Post the blob ID as a message so others can find it
    await space.postEncryptedMessage(
      'photos',
      'chat.image',
      stringToBytes(result.blob_id),
    );
    ```

## Downloading a blob

=== "Python"

    ```python
    # Download and decrypt
    data = space.download_and_decrypt_blob(blob_id='B...')
    with open('downloaded.jpg', 'wb') as f:
        f.write(data)
    ```

=== "TypeScript"

    ```typescript
    const data = await space.downloadAndDecryptBlob('B...');
    // data is a Uint8Array containing the original file bytes
    ```

## Deleting a blob

=== "Python"

    ```python
    space.delete_blob(blob_id='B...')
    ```

=== "TypeScript"

    ```typescript
    await space.deleteBlob('B...');
    ```

!!! warning "Deletion is permanent"
    Once a blob is deleted, it cannot be recovered. If any messages reference the blob ID, those references will be broken.

## Permissions

Blob access needs capabilities, for users and tools alike: `create` on `blobs/{any}` to upload, `read` to download, and `delete` to delete (usually with `must_be_owner`, so members can delete only their own uploads). Membership alone gives no blob access. See [Blobs need capabilities](../how-to/manage-permissions.md#blobs-need-capabilities) for the recommended role setup. A tool needs its own blob capabilities, and its creator needs the same ones.

## Encryption details

Blob encryption uses the same HKDF key hierarchy as the rest of the space. A blob-specific key is derived from `symmetricRoot`. You do not need to manage blob keys manually — the SDK handles it.

## Linking blobs and messages

The convention for sharing a blob in a conversation is to post a message whose `data` payload is the blob ID. Recipients see the message, extract the blob ID, and download and decrypt the blob separately.

This keeps messages small while allowing arbitrarily large file attachments.

## Related concepts

- [Topics & Messages](topics-and-messages.md) — post blob IDs as message payloads
- [Spaces](spaces.md) — blobs are scoped to a single space
- [State & Data](state-and-data.md) — for small structured values, not large files
