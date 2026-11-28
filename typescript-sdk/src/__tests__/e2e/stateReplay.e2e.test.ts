/**
 * E2E check that the client's state replay agrees with the real backend
 * (mirrors python-sdk/tests/test_state_replay_e2e.py, minus the invitation
 * tool, since this SDK can't act as a tool yet).
 *
 * Builds a space through delegated user management, roles, removals and
 * revocations, then has a fresh client replay the whole state chain and read
 * messages and data. The backend accepted every write, so the replay must
 * accept every one too: any rejection means the client and server rules
 * disagree.
 *
 * Run with: npm run test:e2e
 * Requires: docker-compose -f backend/docker-compose.e2e.yml up -d
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { Space } from '../../client.js';
import { generateKeyPair, toSpaceId, toUserId, stringToBytes, bytesToString } from '../../crypto.js';
import type { KeyPair } from '../../types.js';
import { E2E_BACKEND_URL, waitForBackend } from './setup.js';

const CHAT_WRITE = { op: 'write', path: 'topics/chat/{...}' } as const;
const DATA_WRITE = { op: 'write', path: 'data/{...}' } as const;

describe('E2E: state replay agrees with the backend', () => {
  beforeAll(async () => {
    await waitForBackend();
  }, 60000);

  it('replays a real chain built through delegation, roles, removals and revocations', async () => {
    const root = crypto.getRandomValues(new Uint8Array(32));
    const adminKp = await generateKeyPair();
    const spaceId = toSpaceId(adminKp.publicKey);
    const connect = (kp: KeyPair) => new Space({ spaceId, keyPair: kp, symmetricRoot: root, baseUrl: E2E_BACKEND_URL });
    const [aliceKp, bobKp, carolKp, daveKp] = await Promise.all([1, 2, 3, 4].map(() => generateKeyPair()));
    const [aliceId, bobId, carolId, daveId] = [aliceKp, bobKp, carolKp, daveKp].map((k) => toUserId(k.publicKey));

    const admin = connect(adminKp);
    await admin.createRole('user');
    await admin.grantCapabilityToRole('user', 'chat', CHAT_WRITE);
    await admin.grantCapabilityToRole('user', 'data', DATA_WRITE);
    await admin.createUser(aliceId);
    await admin.assignRoleToUser(aliceId, 'user');
    await admin.grantCapabilityToUser(aliceId, 'users', { op: 'write', path: 'state/auth/users/{...}' });
    await admin.grantCapabilityToUser(aliceId, 'chat', CHAT_WRITE);

    const alice = connect(aliceKp);
    for (const id of [bobId, carolId]) {
      await alice.createUser(id);
      await alice.assignRoleToUser(id, 'user');
    }
    await alice.grantCapabilityToUser(bobId, 'chat', CHAT_WRITE);
    await alice.postEncryptedMessage('chat', 'chat.text', stringToBytes('hi from alice'));
    await alice.setEncryptedData('notes/alice', stringToBytes("alice's notes"));

    await connect(carolKp).postEncryptedMessage('chat', 'chat.text', stringToBytes('hi from carol'));
    await connect(carolKp).setPlaintextData('notes/carol', stringToBytes("carol's notes"));
    await connect(bobKp).postEncryptedMessage('chat', 'chat.text', stringToBytes('hi from bob'));

    // Revoke Bob's direct right and his role; add and remove Dave
    await admin.setPlaintextState(`auth/users/${bobId}/rights/chat`, new Uint8Array());
    await admin.setPlaintextState(`auth/users/${bobId}/roles/user`, new Uint8Array());
    await admin.createUser(daveId);
    await admin.setPlaintextState(`auth/users/${daveId}`, new Uint8Array());

    // The backend enforces the revocation
    await expect(
      connect(bobKp).postEncryptedMessage('chat', 'chat.text', stringToBytes('after revocation'))
    ).rejects.toThrow();

    // A fresh client replays the whole chain and checks what it reads against it
    const reader = connect(carolKp);
    const replay = await reader.syncState();
    expect(replay.get(`auth/users/${carolId}`)).not.toBeNull();
    expect(replay.get(`auth/users/${daveId}`)).toBeNull();

    const msgs = (await reader.getMessages('chat', undefined, { useCache: false })).messages;
    expect(msgs.map((m) => bytesToString(reader.decryptMessageData(m, 'chat')))).toEqual([
      'hi from alice',
      'hi from carol',
      'hi from bob',
    ]);
    expect(bytesToString(await reader.getEncryptedData('notes/alice'))).toBe("alice's notes");
    expect(bytesToString(await reader.getPlaintextData('notes/carol'))).toBe("carol's notes");
  }, 60000);
});
