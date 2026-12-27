/**
 * Test helpers for building messages the way an honest client would.
 */
import { computeMessageHash } from '../messages.js';
import { messageSigningInput, sign } from '../signatures.js';
import {
  encodeBase64,
  stringToBytes,
  toUserId,
  toToolId,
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
  options: { serverTimestamp?: number; signer?: KeyPair; asTool?: boolean; stateHead?: string | null } = {}
): Promise<Message> {
  const sender = options.asTool ? toToolId(keyPair.publicKey) : toUserId(keyPair.publicKey);
  const dataB64 = encodeBase64(typeof data === 'string' ? stringToBytes(data) : data);
  const stateHead = options.stateHead !== undefined ? options.stateHead : topicId === 'state' ? prevHash : null;
  const messageHash = computeMessageHash(spaceId, topicId, type, prevHash, dataB64, sender, stateHead);
  const signature = await sign(messageSigningInput(messageHash), (options.signer ?? keyPair).privateKey);
  return {
    message_hash: messageHash,
    topic_id: topicId,
    type,
    prev_hash: prevHash,
    state_head: stateHead,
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
  type = 'chat.text',
  stateHead: string | null = null
): Promise<Message[]> {
  const messages: Message[] = [];
  let prev: string | null = null;
  for (let i = 0; i < count; i++) {
    const msg = await makeSignedMessage(spaceId, topicId, type, prev, `m${i}`, keyPair, {
      serverTimestamp: 1000 + i,
      stateHead: topicId === 'state' ? prev : stateHead,
    });
    messages.push(msg);
    prev = msg.message_hash;
  }
  return messages;
}

/** Filter and order messages for a list query the way the backend does (from/to/limit). */
export function selectMessages(messages: Message[], params: URLSearchParams): Message[] {
  const from = params.has('from') ? Number(params.get('from')) : undefined;
  const to = params.has('to') ? Number(params.get('to')) : undefined;
  const limit = params.has('limit') ? Number(params.get('limit')) : 100;
  let selected: Message[];
  if (from !== undefined && to !== undefined && from > to) {
    selected = messages
      .filter((m) => m.server_timestamp >= to && m.server_timestamp <= from)
      .sort((a, b) => b.server_timestamp - a.server_timestamp);
  } else {
    selected = messages
      .filter((m) => (from === undefined || m.server_timestamp >= from) && (to === undefined || m.server_timestamp <= to))
      .sort((a, b) => a.server_timestamp - b.server_timestamp);
  }
  return selected.slice(0, limit);
}

/** Builds a valid state chain, signed message by message. */
export class StateChain {
  messages: Message[] = [];

  constructor(readonly spaceId: string) {}

  async add(path: string, data: Uint8Array | string, signer: KeyPair, options: { asTool?: boolean } = {}): Promise<Message> {
    const last = this.messages[this.messages.length - 1];
    const msg = await makeSignedMessage(this.spaceId, 'state', path, last?.message_hash ?? null, data, signer, {
      serverTimestamp: last ? last.server_timestamp + 1 : 100,
      asTool: options.asTool,
      stateHead: last?.message_hash ?? null,
    });
    this.messages.push(msg);
    return msg;
  }

  async setJson(path: string, value: unknown, signer: KeyPair, options: { asTool?: boolean } = {}): Promise<Message> {
    return this.add(path, JSON.stringify(value), signer, options);
  }

  /** Admin adds member, with optional {capId: capability} rights. */
  async register(admin: KeyPair, member: KeyPair, caps: Record<string, unknown> = {}): Promise<void> {
    const id = toUserId(member.publicKey);
    await this.setJson(`auth/users/${id}`, { enabled: true, user_id: id }, admin);
    for (const [capId, cap] of Object.entries(caps)) {
      await this.setJson(`auth/users/${id}/rights/${capId}`, cap, admin);
    }
  }
}
