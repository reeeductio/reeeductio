/**
 * Test helpers for building messages the way an honest client would.
 */
import { computeMessageHash } from '../messages.js';
import {
  decodeUrlSafeBase64,
  encodeBase64,
  signData,
  stringToBytes,
  toUserId,
} from '../crypto.js';
import type { KeyPair, Message } from '../types.js';

/**
 * Build a correctly hashed and signed message. Pass `signer` to sign with the
 * wrong key while keeping `keyPair` as the claimed sender.
 */
export async function makeSignedMessage(
  spaceId: string,
  topicId: string,
  type: string,
  prevHash: string | null,
  data: Uint8Array | string,
  keyPair: KeyPair,
  options: { serverTimestamp?: number; signer?: KeyPair } = {}
): Promise<Message> {
  const sender = toUserId(keyPair.publicKey);
  const dataB64 = encodeBase64(typeof data === 'string' ? stringToBytes(data) : data);
  const messageHash = computeMessageHash(spaceId, topicId, type, prevHash, dataB64, sender);
  const signature = await signData(decodeUrlSafeBase64(messageHash), (options.signer ?? keyPair).privateKey);
  return {
    message_hash: messageHash,
    topic_id: topicId,
    type,
    prev_hash: prevHash,
    data: dataB64,
    sender,
    signature: encodeBase64(signature),
    server_timestamp: options.serverTimestamp ?? 1000,
  };
}

/** Build a chain of `count` signed messages in one topic. */
export async function makeChain(
  spaceId: string,
  topicId: string,
  keyPair: KeyPair,
  count: number,
  type = 'chat.text'
): Promise<Message[]> {
  const messages: Message[] = [];
  let prev: string | null = null;
  for (let i = 0; i < count; i++) {
    const msg = await makeSignedMessage(spaceId, topicId, type, prev, `m${i}`, keyPair, {
      serverTimestamp: 1000 + i,
    });
    messages.push(msg);
    prev = msg.message_hash;
  }
  return messages;
}
