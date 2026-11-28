/**
 * Binding ciphertexts to their context with AES-GCM associated data.
 *
 * Signature checks alone can't stop a malicious server from moving a
 * ciphertext: it can re-sign the ciphertext with a keypair it made up. The
 * server holds no symmetric keys, though, so if every ciphertext is bound to
 * its space, path or topic, type and writer, a moved or re-signed ciphertext
 * fails to decrypt.
 */
import { describe, it, expect } from 'vitest';
import { Space } from '../client.js';
import {
  generateKeyPair,
  toSpaceId,
  toUserId,
  encodeBase64,
  decodeBase64,
  stringToBytes,
  encryptAesGcm,
  decryptAesGcm,
  messageAad,
  dataAad,
} from '../crypto.js';
import type { KeyPair, Message } from '../types.js';
import { makeSignedMessage, selectMessages, StateChain } from './messageFixtures.js';
import { UnauthorizedWriteError } from '../exceptions.js';

const BASE_URL = 'https://fake-backend';

/**
 * Fake backend: data PUT/GET by path, topic POSTs recorded, and fixed routes
 * for anything else (state reads, message lists).
 */
class FakeServer {
  data = new Map<string, Record<string, unknown>>(); // path -> KVData body
  posts: { topic: string; body: Record<string, unknown> }[] = [];
  routes = new Map<string, unknown>();
  /** State chain served at topics/state/messages */
  state: StateChain | null = null;

  fetch = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input.toString());
    const route = url.pathname.replace(/^\/spaces\/[^/]+\//, '');
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

    if (route === 'auth/challenge') {
      return json(200, { challenge: encodeBase64(new Uint8Array(32).fill(1)), expires_at: Date.now() + 60_000 });
    }
    if (route === 'auth/verify') {
      return json(200, { token: 'mock-token', expires_at: Date.now() + 3_600_000 });
    }
    if (route.startsWith('data/')) {
      const path = route.slice('data/'.length);
      if (init?.method === 'PUT') {
        const body = JSON.parse(init.body as string);
        this.data.set(path, body);
        return json(200, { path, signed_at: body.signed_at });
      }
      const entry = this.data.get(path);
      return entry ? json(200, entry) : json(404, { error: 'not found' });
    }
    const topicMatch = route.match(/^topics\/([^/]+)\/messages$/);
    if (topicMatch && init?.method === 'POST') {
      const body = JSON.parse(init.body as string);
      this.posts.push({ topic: topicMatch[1], body });
      return json(201, { message_hash: body.message_hash, server_timestamp: 1 });
    }
    if (route === 'topics/state/messages' && this.state) {
      return json(200, { messages: selectMessages(this.state.messages, url.searchParams), has_more: false });
    }
    if (this.routes.has(route)) return json(200, this.routes.get(route));
    if (topicMatch) return json(200, { messages: [], has_more: false });
    return json(404, { error: 'not found' });
  }) as typeof fetch;
}

function makeSpace(server: FakeServer, keyPair: KeyPair, spaceId: string, userSymmetricKey?: Uint8Array) {
  return new Space({
    spaceId,
    keyPair,
    symmetricRoot: new Uint8Array(32).fill(1),
    userSymmetricKey,
    baseUrl: BASE_URL,
    fetch: server.fetch,
  });
}

async function setup() {
  const server = new FakeServer();
  const owner = await generateKeyPair();
  const spaceId = toSpaceId(owner.publicKey);
  return { server, owner, spaceId, space: makeSpace(server, owner, spaceId) };
}

const otherUserId = async () => toUserId((await generateKeyPair()).publicKey);

describe('AAD binding', () => {
  describe('data', () => {
    it('binds encrypted data to its space, path and writer', async () => {
      const { server, spaceId, space } = await setup();
      await space.setEncryptedData('accounts/a', stringToBytes('account A'));
      const stored = decodeBase64(server.data.get('accounts/a')!.data as string);
      const me = space.getUserId();

      expect(decryptAesGcm(stored, space.dataKey, dataAad(spaceId, 'accounts/a', me))).toEqual(stringToBytes('account A'));
      const otherSpace = toSpaceId((await generateKeyPair()).publicKey);
      for (const aad of [
        undefined,
        dataAad(spaceId, 'accounts/b', me),
        dataAad(spaceId, 'accounts/a', await otherUserId()),
        dataAad(otherSpace, 'accounts/a', me),
      ]) {
        expect(() => decryptAesGcm(stored, space.dataKey, aad)).toThrow();
      }
    });

    it('rejects a swap re-signed by a server key (the attack signatures alone missed)', async () => {
      const { server, spaceId, space } = await setup();
      await space.setEncryptedData('accounts/a', stringToBytes('account A'));
      await space.setEncryptedData('accounts/b', stringToBytes('account B'));
      expect(await space.getEncryptedData('accounts/a')).toEqual(stringToBytes('account A'));
      const bCiphertext = decodeBase64(server.data.get('accounts/b')!.data as string);

      // The server signs B's ciphertext as a new entry at accounts/a with its own key
      const serverKey = makeSpace(server, await generateKeyPair(), spaceId);
      await serverKey.setPlaintextData('accounts/a', bCiphertext);

      await expect(space.getEncryptedData('accounts/a')).rejects.toThrow();
    });

    it('binds user-private data too', async () => {
      const { server, owner, spaceId } = await setup();
      const aliceKp = await generateKeyPair();
      server.state = new StateChain(spaceId);
      await server.state.register(owner, aliceKp, { data: { op: 'write', path: 'data/{...}' } });
      const alice = makeSpace(server, aliceKp, spaceId, new Uint8Array(32).fill(2));
      await alice.setEncryptedUserData('notes', stringToBytes('notes'));
      expect(await alice.getEncryptedUserData('notes')).toEqual(stringToBytes('notes'));

      const stored = decodeBase64(server.data.get(`user/${alice.getUserId()}/notes`)!.data as string);
      expect(() => decryptAesGcm(stored, alice.userDataKey!)).toThrow();
    });
  });

  describe('messages and state, written through the SDK', () => {
    it('postEncryptedMessage binds to space, topic, type and sender', async () => {
      const { server, spaceId, space } = await setup();
      await space.postEncryptedMessage('chat', 'chat.text', stringToBytes('hello'));
      const [{ topic, body }] = server.posts;
      expect(topic).toBe('chat');
      const stored = decodeBase64(body.data as string);
      const key = space.deriveTopicKey('chat');
      const me = space.getUserId();

      expect(decryptAesGcm(stored, key, messageAad(spaceId, 'chat', 'chat.text', me))).toEqual(stringToBytes('hello'));
      for (const aad of [
        undefined,
        messageAad(spaceId, 'chat', 'chat.other', me),
        messageAad(spaceId, 'chat', 'chat.text', await otherUserId()),
      ]) {
        expect(() => decryptAesGcm(stored, key, aad)).toThrow();
      }
    });

    it('setEncryptedState binds to the state path and sender', async () => {
      const { server, spaceId, space } = await setup();
      await space.setEncryptedState('profiles/alice', stringToBytes('secret'));
      const { topic, body } = server.posts[server.posts.length - 1];
      expect(topic).toBe('state');
      const stored = decodeBase64(body.data as string);
      const aad = messageAad(spaceId, 'state', 'profiles/alice', space.getUserId());

      expect(decryptAesGcm(stored, space.stateKey, aad)).toEqual(stringToBytes('secret'));
      expect(() => decryptAesGcm(stored, space.stateKey)).toThrow();
    });
  });

  describe('messages and state, moved by a malicious server', () => {
    const ciphertext = (space: Space, key: Uint8Array, topic: string, type: string, text: string) =>
      encryptAesGcm(stringToBytes(text), key, messageAad(space.spaceId, topic, type, space.getUserId()));

    it.each(['profiles/bob', 'profiles/alice'])(
      "catches alice's state ciphertext re-sent by a server key at %s",
      async (target) => {
        // The replay rejects it (the key isn't a member), and the ciphertext
        // wouldn't decrypt there anyway (the path and sender are bound into it)
        const { server, owner, spaceId, space } = await setup();
        const ct = ciphertext(space, space.stateKey, 'state', 'profiles/alice', 'alice');
        const madeUp = await generateKeyPair();
        server.state = new StateChain(spaceId);
        await server.state.add('profiles/alice', ct, owner);
        await server.state.add(target, ct, madeUp);

        await expect(space.getEncryptedState(target)).rejects.toThrow(UnauthorizedWriteError);
        expect(() => decryptAesGcm(ct, space.stateKey, messageAad(spaceId, 'state', target, toUserId(madeUp.publicKey))))
          .toThrow();
      }
    );

    it('reads honestly written encrypted state', async () => {
      const { server, owner, spaceId, space } = await setup();
      server.state = new StateChain(spaceId);
      await server.state.add('profiles/alice', ciphertext(space, space.stateKey, 'state', 'profiles/alice', 'alice'), owner);
      expect(await space.getEncryptedState('profiles/alice')).toEqual(stringToBytes('alice'));
    });

    it.each([
      ['re-signed by a server key', 'chat.text', true],
      ['given another type', 'chat.other', false],
    ])('rejects a message %s', async (_label, type, resign) => {
      const { owner, spaceId, space } = await setup();
      const ct = ciphertext(space, space.deriveTopicKey('chat'), 'chat', 'chat.text', 'hi');
      const honest = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, ct, owner);
      expect(space.decryptMessageData(honest, 'chat')).toEqual(stringToBytes('hi'));

      const sender = resign ? await generateKeyPair() : owner;
      const moved: Message = await makeSignedMessage(spaceId, 'chat', type, null, ct, sender);
      expect(() => space.decryptMessageData(moved, 'chat')).toThrow();
    });

    it("rejects another topic's message even with that topic's key", async () => {
      const { owner, spaceId, space } = await setup();
      const key = space.deriveTopicKey('secret');
      const ct = ciphertext(space, key, 'secret', 'chat.text', 'hi');
      const honest = await makeSignedMessage(spaceId, 'secret', 'chat.text', null, ct, owner);
      expect(space.decryptMessageData(honest, 'secret')).toEqual(stringToBytes('hi'));

      const moved = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, ct, owner);
      expect(() => decryptAesGcm(decodeBase64(moved.data), key, messageAad(spaceId, 'chat', 'chat.text', space.getUserId())))
        .toThrow();
    });
  });

  describe('format, shared with the Python SDK (tests/test_aad_binding.py)', () => {
    const space = 'S' + 'A'.repeat(43);
    const user = 'U' + 'B'.repeat(43);

    it('matches the Python SDK byte for byte', () => {
      expect(messageAad(space, 'chat', 'chat.text', user))
        .toEqual(stringToBytes(`reeeductio message v1|${space}|chat|chat.text|${user}`));
      expect(messageAad(space, 'state', 'profiles/alice', user))
        .toEqual(stringToBytes(`reeeductio message v1|${space}|state|profiles/alice|${user}`));
      expect(dataAad(space, 'accounts/a', user))
        .toEqual(stringToBytes(`reeeductio data v1|${space}|accounts/a|${user}`));
    });
  });
});
