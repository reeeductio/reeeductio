/**
 * Client-side state replay and authorization (mirrors python-sdk/tests/test_state_replay.py).
 *
 * A fake server serves hand-built state chains. Honest chains must replay;
 * chains containing a change the state before it didn't allow must be
 * rejected, as must forks, rollbacks and messages or data from writers who
 * weren't allowed.
 */
import { describe, it, expect } from 'vitest';
import { Space } from '../client.js';
import { StateReplay, authorizeDataEntry, authorizeMessage } from '../replay.js';
import { generateKeyPair, toSpaceId, toUserId, toToolId, encodeBase64 } from '../crypto.js';
import { ChainError, NotFoundError, UnauthorizedWriteError } from '../exceptions.js';
import { setData } from '../kvdata.js';
import type { KeyPair, Message } from '../types.js';
import { makeSignedMessage, selectMessages, StateChain } from './messageFixtures.js';
import { InMemoryMessageStore } from '../local_store.js';
import { checkPermission, messageAllowed, toolCreator } from '../authz.js';

const BASE_URL = 'https://fake-backend';
const CHAT_WRITE = { op: 'write', path: 'topics/chat/{...}' };
const DATA_WRITE = { op: 'write', path: 'data/{...}' };
const PROFILES_WRITE = { op: 'write', path: 'state/profiles/{...}' };

/** Fake backend: state chain, other topics, and a data store. */
class FakeServer {
  state: StateChain;
  topics = new Map<string, Message[]>();
  data = new Map<string, Record<string, unknown>>();

  constructor(spaceId: string) {
    this.state = new StateChain(spaceId);
  }

  fetch = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(input.toString());
    const route = url.pathname.replace(/^\/spaces\/[^/]+\//, '');
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    if (route === 'auth/challenge') return json(200, { challenge: encodeBase64(new Uint8Array(32)), expires_at: Date.now() + 60_000 });
    if (route === 'auth/verify') return json(200, { token: 't', expires_at: Date.now() + 3_600_000 });
    const topic = route.match(/^topics\/([^/]+)\/messages$/);
    if (topic) {
      const msgs = topic[1] === 'state' ? this.state.messages : this.topics.get(topic[1]) ?? [];
      return json(200, { messages: selectMessages(msgs, url.searchParams), has_more: false });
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
    return json(404, { error: 'not found' });
  }) as typeof fetch;
}

async function setup() {
  const owner = await generateKeyPair();
  const spaceId = toSpaceId(owner.publicKey);
  const server = new FakeServer(spaceId);
  return { owner, spaceId, server, space: spaceFor(server, owner, spaceId) };
}

function spaceFor(server: FakeServer, keyPair: KeyPair, spaceId: string): Space {
  return new Space({ spaceId, keyPair, symmetricRoot: new Uint8Array(32).fill(1), baseUrl: BASE_URL, fetch: server.fetch });
}

const uid = (kp: KeyPair) => toUserId(kp.publicKey);
const tid = (kp: KeyPair) => toToolId(kp.publicKey);

/** Register a tool whose creator is the admin and whose only right is profile writes. */
async function registerM4Tool(
  state: StateChain,
  owner: KeyPair,
  tool: KeyPair,
  definition: Record<string, unknown> = {}
): Promise<string> {
  const toolId = tid(tool);
  await state.setJson(
    `auth/tools/${toolId}`,
    { enabled: true, tool_id: toolId, ...definition },
    owner
  );
  await state.setJson(`auth/tools/${toolId}/rights/profiles`, PROFILES_WRITE, owner);
  return toolId;
}

describe('state replay', () => {
  describe('honest chains', () => {
    it('replays a delegation chain', async () => {
      const { owner, server, space } = await setup();
      const alice = await generateKeyPair();
      const bob = await generateKeyPair();
      const s = server.state;
      await s.setJson('auth/roles/user/rights/chat', CHAT_WRITE, owner);
      await s.register(owner, alice, { users: { op: 'write', path: 'state/auth/users/{...}' }, chat: CHAT_WRITE });
      await s.setJson(`auth/users/${uid(alice)}/roles/user`, { user_id: uid(alice), role_id: 'user' }, owner);
      await s.setJson(`auth/users/${uid(bob)}`, { enabled: true, user_id: uid(bob) }, alice);
      await s.setJson(`auth/users/${uid(bob)}/roles/user`, { user_id: uid(bob), role_id: 'user' }, alice);
      await s.setJson(`auth/users/${uid(bob)}/rights/chat`, CHAT_WRITE, alice);

      const replay = await space.syncState();
      expect(replay.head).toBe(s.messages[s.messages.length - 1].message_hash);
    });

    it('syncs incrementally', async () => {
      const { owner, server, space } = await setup();
      await server.state.setJson('profiles/a', 1, owner);
      await space.syncState();
      await server.state.setJson('profiles/b', 2, owner);
      expect(new TextDecoder().decode(await space.getPlaintextState('profiles/b'))).toBe('2');
    });

    it('reads a deleted path as absent', async () => {
      const { owner, server, space } = await setup();
      await server.state.setJson('profiles/x', 1, owner);
      await server.state.add('profiles/x', '', owner);
      await expect(space.getPlaintextState('profiles/x')).rejects.toThrow(NotFoundError);
    });
  });

  describe('changes the state before them did not allow', () => {
    it('rejects a write from a non-member', async () => {
      const { server, space } = await setup();
      await server.state.setJson('profiles/x', 1, await generateKeyPair());
      await expect(space.syncState()).rejects.toThrow(UnauthorizedWriteError);
    });

    it('rejects a self-registration (as if inserted into the database)', async () => {
      const { server, space } = await setup();
      const attacker = await generateKeyPair();
      await server.state.setJson(`auth/users/${uid(attacker)}`, { enabled: true, user_id: uid(attacker) }, attacker);
      await expect(space.syncState()).rejects.toThrow(UnauthorizedWriteError);
    });

    it('rejects privilege escalation', async () => {
      const { owner, server, space } = await setup();
      const alice = await generateKeyPair();
      const bob = await generateKeyPair();
      await server.state.register(owner, alice, { grant: { op: 'write', path: 'state/auth/users/{...}' } });
      await server.state.setJson(`auth/users/${uid(bob)}`, { enabled: true, user_id: uid(bob) }, alice);
      await server.state.setJson(`auth/users/${uid(bob)}/rights/god`, { op: 'write', path: '{...}' }, alice);
      await expect(space.syncState()).rejects.toThrow(UnauthorizedWriteError);
    });

    it('rejects writes by a removed member', async () => {
      const { owner, server, space } = await setup();
      const alice = await generateKeyPair();
      await server.state.register(owner, alice, { profiles: PROFILES_WRITE });
      await server.state.setJson('profiles/before', 1, alice);
      await server.state.add(`auth/users/${uid(alice)}`, '', owner);
      await space.syncState();

      await server.state.setJson('profiles/after', 1, alice);
      await expect(space.syncState()).rejects.toThrow(UnauthorizedWriteError);
    });

    it('stops honoring a revoked capability', async () => {
      const { owner, server, space } = await setup();
      const alice = await generateKeyPair();
      await server.state.register(owner, alice, { profiles: PROFILES_WRITE });
      await server.state.add(`auth/users/${uid(alice)}/rights/profiles`, '', owner);
      await server.state.setJson('profiles/x', 1, alice);
      await expect(space.syncState()).rejects.toThrow(UnauthorizedWriteError);
    });

    it("doesn't cascade removal: users who joined with a deleted tool stay members", async () => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      const carol = await generateKeyPair();
      const s = server.state;
      await s.setJson('auth/roles/user/rights/profiles', PROFILES_WRITE, owner);
      await s.setJson(`auth/tools/${tid(tool)}`, { enabled: true, tool_id: tid(tool) }, owner);
      await s.setJson(`auth/tools/${tid(tool)}/rights/add`, { op: 'create', path: 'state/auth/users/{any}' }, owner);
      await s.setJson(`auth/tools/${tid(tool)}/rights/role`, { op: 'create', path: 'state/auth/users/{any}/roles/user' }, owner);
      await s.setJson(`auth/users/${uid(carol)}`, { enabled: true, user_id: uid(carol) }, tool, { asTool: true });
      await s.setJson(`auth/users/${uid(carol)}/roles/user`, { user_id: uid(carol), role_id: 'user' }, tool, { asTool: true });
      await s.add(`auth/tools/${tid(tool)}`, '', owner);
      await s.setJson('profiles/carol', 1, carol);
      await space.syncState();

      await s.setJson(`auth/users/${uid(await generateKeyPair())}`, {}, tool, { asTool: true });
      await expect(space.syncState()).rejects.toThrow(/active member/);
    });

    it("doesn't let a tool grant roles outside its path", async () => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      const carol = await generateKeyPair();
      const s = server.state;
      await s.setJson('auth/roles/mod/rights/all', { op: 'write', path: '{...}' }, owner);
      await s.setJson(`auth/tools/${tid(tool)}`, { enabled: true, tool_id: tid(tool) }, owner);
      await s.setJson(`auth/tools/${tid(tool)}/rights/add`, { op: 'create', path: 'state/auth/users/{any}' }, owner);
      await s.setJson(`auth/tools/${tid(tool)}/rights/role`, { op: 'create', path: 'state/auth/users/{any}/roles/user' }, owner);
      await s.setJson(`auth/users/${uid(carol)}`, { enabled: true, user_id: uid(carol) }, tool, { asTool: true });
      await space.syncState();
      await s.setJson(`auth/users/${uid(carol)}/roles/mod`, { user_id: uid(carol), role_id: 'mod' }, tool, { asTool: true });
      await expect(space.syncState()).rejects.toThrow(/roles\/mod/);
    });

    // Tools borrow their creator's capabilities, E(T) = R(T) ∩ R(creator(T)),
    // and only users register tools (AUDIT_2026_11 H6). These replay-level tests
    // mirror python-sdk/tests/test_state_replay.py and the backend's H6 tests;
    // the full cross-implementation cases are in
    // shared-test-fixtures/h6_tool_scenarios.json (h6SharedScenarios.test.ts).
    describe('tool grants are limited by the creator', () => {
      const GRANT_RIGHTS = { op: 'create', path: 'state/auth/users/{any}/rights/{...}' };
      const GRANT_ROLES = { op: 'create', path: 'state/auth/users/{any}/roles/{...}' };
      const MAKE_TOOLS = { op: 'create', path: 'state/auth/tools/{...}' };
      const GOD = { op: 'write', path: '{...}' };

      /** Alice (with tool-making and grant rights) creates a tool and gives it rights she holds. */
      async function userMadeTool(s: StateChain, owner: KeyPair, alice: KeyPair, tool: KeyPair, toolRights: Record<string, unknown>) {
        await s.register(owner, alice, { tools: MAKE_TOOLS, grant: GRANT_RIGHTS, roles: GRANT_ROLES, chat: CHAT_WRITE });
        await s.setJson(`auth/tools/${tid(tool)}`, { enabled: true, tool_id: tid(tool) }, alice);
        for (const [capId, cap] of Object.entries(toolRights)) {
          await s.setJson(`auth/tools/${tid(tool)}/rights/${capId}`, cap, alice);
        }
      }

      it("rejects a tool laundering rights its creator lacks", async () => {
        const { owner, server, space } = await setup();
        const alice = await generateKeyPair();
        const tool = await generateKeyPair();
        const s = server.state;
        await userMadeTool(s, owner, alice, tool, { g: GRANT_RIGHTS });
        await space.syncState(); // Everything so far is within Alice's rights
        await s.setJson(`auth/users/${uid(alice)}/rights/god`, GOD, tool, { asTool: true });
        await expect(space.syncState()).rejects.toThrow(/capability grant/);
      });

      it("accepts a tool grant within its creator's rights", async () => {
        const { owner, server, space } = await setup();
        const alice = await generateKeyPair();
        const tool = await generateKeyPair();
        const bob = await generateKeyPair();
        const s = server.state;
        await userMadeTool(s, owner, alice, tool, { g: GRANT_RIGHTS });
        await s.register(owner, bob);
        await s.setJson(`auth/users/${uid(bob)}/rights/chat`, CHAT_WRITE, tool, { asTool: true });
        await space.syncState();
      });

      it("limits a tool's role grants to its creator's rights", async () => {
        const { owner, server, space } = await setup();
        const alice = await generateKeyPair();
        const tool = await generateKeyPair();
        const bob = await generateKeyPair();
        const s = server.state;
        await s.setJson('auth/roles/chatter/rights/chat', CHAT_WRITE, owner);
        await s.setJson('auth/roles/admin/rights/all', GOD, owner);
        await userMadeTool(s, owner, alice, tool, { g: GRANT_ROLES });
        await s.register(owner, bob);
        // Alice holds the chatter role's rights, and the tool needn't
        await s.setJson(`auth/users/${uid(bob)}/roles/chatter`, { user_id: uid(bob), role_id: 'chatter' }, tool, { asTool: true });
        await space.syncState();
        await s.setJson(`auth/users/${uid(bob)}/roles/admin`, { user_id: uid(bob), role_id: 'admin' }, tool, { asTool: true });
        await expect(space.syncState()).rejects.toThrow(/roles\/admin/);
      });

      it('rejects grants by a tool whose creator was removed', async () => {
        for (const kind of ['rights', 'roles'] as const) {
          const { owner, server, space } = await setup();
          const alice = await generateKeyPair();
          const tool = await generateKeyPair();
          const bob = await generateKeyPair();
          const s = server.state;
          await s.setJson('auth/roles/chatter/rights/chat', CHAT_WRITE, owner);
          await userMadeTool(s, owner, alice, tool, { g: GRANT_RIGHTS, r: GRANT_ROLES });
          await s.register(owner, bob);
          await s.add(`auth/users/${uid(alice)}`, '', owner); // Alice is removed
          await space.syncState(); // The tool itself stays registered
          if (kind === 'rights') {
            await s.setJson(`auth/users/${uid(bob)}/rights/chat`, CHAT_WRITE, tool, { asTool: true });
          } else {
            await s.setJson(`auth/users/${uid(bob)}/roles/chatter`, { user_id: uid(bob), role_id: 'chatter' }, tool, { asTool: true });
          }
          await expect(space.syncState()).rejects.toThrow(/grant/);
        }
      });

      it('rejects grants by a tool whose creator lost the right', async () => {
        const { owner, server, space } = await setup();
        const alice = await generateKeyPair();
        const tool = await generateKeyPair();
        const bob = await generateKeyPair();
        const s = server.state;
        await userMadeTool(s, owner, alice, tool, { g: GRANT_RIGHTS });
        await s.register(owner, bob);
        await s.add(`auth/users/${uid(alice)}/rights/chat`, '', owner); // Alice loses chat
        await s.setJson(`auth/users/${uid(bob)}/rights/chat`, CHAT_WRITE, tool, { asTool: true });
        await expect(space.syncState()).rejects.toThrow(/capability grant/);
      });

      it('rejects a tool registration sent by a tool', async () => {
        const { owner, server, space } = await setup();
        const [alice, tool, inner, other] = [await generateKeyPair(), await generateKeyPair(), await generateKeyPair(), await generateKeyPair()];
        const writeTools = { op: 'write', path: 'state/auth/tools/{...}' };
        const s = server.state;
        await s.register(owner, alice, { tools: writeTools, grant: GRANT_RIGHTS, chat: CHAT_WRITE });
        await s.setJson(`auth/tools/${tid(tool)}`, { enabled: true, tool_id: tid(tool) }, alice);
        await s.setJson(`auth/tools/${tid(tool)}/rights/mk`, writeTools, alice);
        await s.setJson(`auth/tools/${tid(other)}`, { enabled: true, tool_id: tid(other) }, alice);
        // Rights for a user-made tool, within the creator's rights: accepted
        await s.setJson(`auth/tools/${tid(other)}/rights/chat`, CHAT_WRITE, tool, { asTool: true });
        await space.syncState();
        for (const target of [inner, other, tool]) {
          await s.setJson(`auth/tools/${tid(target)}`, { enabled: true, tool_id: tid(target) }, tool, { asTool: true });
          await expect(space.syncState()).rejects.toThrow(/sent by a user/);
          s.messages.pop();
        }
      });

      it("bounds a tool's messages by its creator's rights, with cascade", async () => {
        const { owner, spaceId, server, space } = await setup();
        const alice = await generateKeyPair();
        const tool = await generateKeyPair();
        const s = server.state;
        await s.register(owner, alice, { tools: MAKE_TOOLS });
        await s.setJson(`auth/tools/${tid(tool)}`, { enabled: true, tool_id: tid(tool) }, alice);
        await s.setJson(`auth/tools/${tid(tool)}/rights/chat`, CHAT_WRITE, owner);
        const stateHead = s.messages[s.messages.length - 1].message_hash;
        const msg = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', tool, {
          serverTimestamp: 10_000,
          asTool: true,
          stateHead,
        });
        expect(messageAllowed((await space.syncState()).view(), spaceId, msg)).toBe(false);
        await s.setJson(`auth/users/${uid(alice)}/rights/chat`, CHAT_WRITE, owner);
        expect(messageAllowed((await space.syncState()).view(), spaceId, msg)).toBe(true);
        await s.add(`auth/users/${uid(alice)}`, '', owner); // Alice is removed
        expect(messageAllowed((await space.syncState()).view(), spaceId, msg)).toBe(false);
      });

      it('gives no rights to a tool registered by a tool that is present anyway', async () => {
        const owner = await generateKeyPair();
        const spaceId = toSpaceId(owner.publicKey);
        const [alice, maker, inner] = [await generateKeyPair(), await generateKeyPair(), await generateKeyPair()];
        const entries = new Map<string, Message>();
        const put = async (path: string, value: unknown, sender: string) => {
          const m = await makeSignedMessage(spaceId, 'state', path, null, JSON.stringify(value), owner, { serverTimestamp: 1 });
          entries.set(path, { ...m, sender });
        };
        await put(`auth/users/${uid(alice)}`, { enabled: true, user_id: uid(alice) }, uid(owner));
        await put(`auth/users/${uid(alice)}/rights/chat`, CHAT_WRITE, uid(owner));
        await put(`auth/tools/${tid(maker)}`, { enabled: true, tool_id: tid(maker) }, uid(alice));
        await put(`auth/tools/${tid(inner)}`, { enabled: true, tool_id: tid(inner) }, tid(maker));
        await put(`auth/tools/${tid(inner)}/rights/chat`, CHAT_WRITE, uid(alice));
        await put(`auth/tools/${tid(maker)}/rights/chat`, CHAT_WRITE, uid(alice));
        const view = {
          get: (p: string) => entries.get(p) ?? null,
          list: (prefix: string) => [...entries.keys()].filter((p) => p.startsWith(prefix)).sort().map((p) => entries.get(p)!),
        };
        expect(toolCreator(view, spaceId, tid(inner))).toBeNull();
        expect(checkPermission(view, spaceId, tid(inner), 'create', 'topics/chat/messages/', 2)).toBe(false);
        expect(toolCreator(view, spaceId, tid(maker))).toBe(uid(alice));
        expect(checkPermission(view, spaceId, tid(maker), 'create', 'topics/chat/messages/', 2)).toBe(true);
      });
    });

    it('stops honoring an expired role', async () => {
      const { owner, server, space } = await setup();
      const alice = await generateKeyPair();
      const s = server.state;
      await s.setJson('auth/roles/user/rights/profiles', PROFILES_WRITE, owner); // ts 100
      await s.register(owner, alice); // ts 101
      await s.setJson(`auth/users/${uid(alice)}/roles/user`, { user_id: uid(alice), role_id: 'user', expires_at: 105 }, owner); // 102
      await s.setJson('profiles/early', 1, alice); // 103
      await space.syncState();
      await s.setJson('profiles/pad1', 1, owner); // 104
      await s.setJson('profiles/pad2', 1, owner); // 105
      await s.setJson('profiles/late', 1, alice); // 106: expired
      await expect(space.syncState()).rejects.toThrow(UnauthorizedWriteError);
    });
  });

  describe('forks, rollbacks and ordering', () => {
    it('requires the chain to start at the beginning', async () => {
      const { owner, spaceId, server, space } = await setup();
      const m0 = await makeSignedMessage(spaceId, 'state', 'profiles/a', null, '1', owner, { serverTimestamp: 100 });
      const m1 = await makeSignedMessage(spaceId, 'state', 'profiles/b', m0.message_hash, '1', owner, { serverTimestamp: 101 });
      server.state.messages = [m1];
      await expect(space.syncState()).rejects.toThrow(ChainError);
    });

    it('detects a fork', async () => {
      const { owner, spaceId, server, space } = await setup();
      await server.state.setJson('profiles/a', 1, owner);
      await server.state.setJson('profiles/b', 1, owner);
      await space.syncState();

      // Drop the last message and build a different future on the one before
      const dropped = server.state.messages.pop()!;
      server.state.messages.push(
        await makeSignedMessage(spaceId, 'state', 'profiles/c', server.state.messages[0].message_hash, '1', owner, {
          serverTimestamp: dropped.server_timestamp + 1,
        })
      );
      await expect(space.syncState()).rejects.toThrow(ChainError);
    });

    it('detects a fork even when the local store has gaps', async () => {
      const { owner, spaceId, server } = await setup();
      for (const p of ['a', 'b', 'c']) await server.state.setJson(`profiles/${p}`, 1, owner);
      const prunedStore = async () => {
        const store = new InMemoryMessageStore();
        await store.putMessages(spaceId, server.state.messages.slice(1)); // oldest pruned
        return store;
      };
      const withStore = (localStore: InMemoryMessageStore) =>
        new Space({ spaceId, keyPair: owner, symmetricRoot: new Uint8Array(32).fill(1), baseUrl: BASE_URL, fetch: server.fetch, localStore });

      // An honest server: fine despite the gap
      await withStore(await prunedStore()).syncState();

      // The server replaces the third message
      const store = await prunedStore();
      server.state.messages = server.state.messages.slice(0, 2);
      await server.state.setJson('profiles/other', 1, owner);
      await expect(withStore(store).syncState()).rejects.toThrow(/seen earlier/);
    });

    it('requires timestamps to increase', async () => {
      const { owner, spaceId, server, space } = await setup();
      const m0 = await makeSignedMessage(spaceId, 'state', 'profiles/a', null, '1', owner, { serverTimestamp: 100 });
      const m1 = await makeSignedMessage(spaceId, 'state', 'profiles/b', m0.message_hash, '1', owner, { serverTimestamp: 100 });
      server.state.messages = [m0, m1];
      await expect(space.syncState()).rejects.toThrow(ChainError);
    });
  });

  describe('verified state-entry integrity', () => {
    it('rejects every changed field without advancing the verified replay', async () => {
      const { owner, spaceId } = await setup();
      const state = new StateChain(spaceId);
      const genesis = await state.setJson('profiles/genesis', 0, owner);
      const original = await state.setJson('profiles/a', 1, owner);
      const replay = new StateReplay(spaceId);
      await replay.apply(genesis);
      await replay.apply(original);

      const changes: Array<[keyof Message, unknown]> = [
        ['data', encodeBase64(new Uint8Array([9]))],
        ['signature', encodeBase64(new Uint8Array(64))],
        ['prev_hash', null],
        ['state_head', null],
        ['topic_id', 'chat'],
        ['type', 'profiles/other'],
        ['server_timestamp', original.server_timestamp + 1000],
      ];
      for (const [field, value] of changes) {
        const altered = { ...original, [field]: value } as Message;
        expect(() => authorizeMessage(replay, altered), field).toThrow(/complete verified state chain entry|changed the timestamp/);
        expect(replay.head).toBe(original.message_hash);
        expect(replay.messages).toEqual([genesis, original]);
      }
    });
  });

  describe('clone isolation and immutable entries', () => {
    it('copies replay structure while sharing only frozen verified messages', async () => {
      const { owner, spaceId } = await setup();
      const state = new StateChain(spaceId);
      const first = await state.setJson('profiles/a', 1, owner);
      const second = await state.setJson('profiles/b', 2, owner);
      const original = new StateReplay(spaceId);
      const firstInput = { ...first };
      await original.apply(firstInput);
      // The replay owns an immutable verified copy, not mutable caller data.
      firstInput.data = encodeBase64(new Uint8Array([9]));
      expect(original.messages[0].data).toBe(first.data);
      await original.apply(second);

      const cloned = original.clone();
      expect(cloned.messages).not.toBe(original.messages);
      expect(cloned.history).not.toBe(original.history);
      expect(cloned.historyPositions).not.toBe(original.historyPositions);
      expect(cloned.history.get('profiles/a')).not.toBe(original.history.get('profiles/a'));
      expect(cloned.historyPositions.get('profiles/a')).not.toBe(original.historyPositions.get('profiles/a'));
      expect(cloned.messages[0]).toBe(original.messages[0]);
      expect(Object.isFrozen(cloned.messages[0])).toBe(true);

      const third = await makeSignedMessage(
        spaceId, 'state', 'profiles/c', second.message_hash, '3', owner,
        { serverTimestamp: second.server_timestamp + 1, stateHead: second.message_hash }
      );
      await cloned.apply(third);
      expect(cloned.head).toBe(third.message_hash);
      expect(original.head).toBe(second.message_hash);
      expect(original.messages).toHaveLength(2);
      expect(cloned.messages).toHaveLength(3);
      expect(original.view().get('profiles/c')).toBeNull();
      expect(cloned.view().get('profiles/c')?.message_hash).toBe(third.message_hash);

      // The reverse direction is isolated too: advancing the original does
      // not append to the already-cloned cursor or its historical views.
      const fourth = await makeSignedMessage(
        spaceId, 'state', 'profiles/d', second.message_hash, '4', owner,
        { serverTimestamp: second.server_timestamp + 2, stateHead: second.message_hash }
      );
      await original.apply(fourth);
      expect(original.head).toBe(fourth.message_hash);
      expect(cloned.head).toBe(third.message_hash);
      expect(cloned.view().get('profiles/d')).toBeNull();

      // Shared entries remain subject to the complete-entry check; sharing is
      // not a bypass for a tampered row presented under a verified hash.
      const tampered = { ...second, data: encodeBase64(new Uint8Array([8])) };
      expect(() => authorizeMessage(cloned, tampered)).toThrow(/complete verified state chain entry/);
    });
  });

  describe('M4: tool expiry and STATE-visible use limits', () => {
    it('enforces the limit incrementally at exactly N and rejects N+1', async () => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      const toolId = await registerM4Tool(server.state, owner, tool, { use_limit: 2 });

      await server.state.setJson('profiles/a', 1, tool, { asTool: true });
      await space.syncState();
      const second = await server.state.setJson('profiles/b', 2, tool, { asTool: true });
      const accepted = await space.syncState();
      expect(accepted.head).toBe(second.message_hash);
      expect(accepted.toolStateWritePositions.get(toolId)).toHaveLength(2);

      const overLimit = await server.state.setJson('profiles/c', 3, tool, { asTool: true });
      await expect(space.syncState()).rejects.toThrow(/exceeded use limit/);
      expect(accepted.head).toBe(second.message_hash);
      expect(accepted.contains(overLimit.message_hash)).toBe(false);
      expect(accepted.toolStateWritePositions.get(toolId)).toHaveLength(2);
    });

    it('rejects the first write when the limit is zero', async () => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      const toolId = await registerM4Tool(server.state, owner, tool, { use_limit: 0 });
      const registered = await space.syncState();

      await server.state.setJson('profiles/a', 1, tool, { asTool: true });
      await expect(space.syncState()).rejects.toThrow(/exceeded use limit \(0\)/);
      expect(registered.toolStateWritePositions.get(toolId)).toBeUndefined();
    });

    it.each([
      ['missing', {}],
      ['null', { use_limit: null, expires_at: null }],
    ])('treats %s limit and expiry fields as unrestricted and uncounted', async (_label, definition) => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      const toolId = await registerM4Tool(server.state, owner, tool, definition);

      await server.state.setJson('profiles/a', 1, tool, { asTool: true });
      await space.syncState();
      await server.state.setJson('profiles/b', 2, tool, { asTool: true });
      const replay = await space.syncState();
      expect(replay.toolStateWritePositions.get(toolId) ?? []).toHaveLength(0);
    });

    it('counts deletes as uses', async () => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      const toolId = await registerM4Tool(server.state, owner, tool, { use_limit: 1 });

      await server.state.add('profiles/a', '', tool, { asTool: true });
      const accepted = await space.syncState();
      expect(accepted.toolStateWritePositions.get(toolId)).toHaveLength(1);
      await server.state.setJson('profiles/b', 2, tool, { asTool: true });
      await expect(space.syncState()).rejects.toThrow(/exceeded use limit/);
    });

    it('preserves usage across tool deletion and recreation', async () => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      const toolId = await registerM4Tool(server.state, owner, tool, { use_limit: 1 });
      await server.state.setJson('profiles/a', 1, tool, { asTool: true });
      await space.syncState();

      await server.state.add(`auth/tools/${toolId}`, '', owner);
      await registerM4Tool(server.state, owner, tool, { use_limit: 1 });
      await server.state.setJson('profiles/b', 2, tool, { asTool: true });
      await expect(space.syncState()).rejects.toThrow(/exceeded use limit/);
    });

    it('accepts expiry equality and rejects expiry plus one using the event timestamp', async () => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      await registerM4Tool(server.state, owner, tool, { expires_at: 102 });

      const atBoundary = await server.state.setJson('profiles/at-boundary', 1, tool, { asTool: true });
      expect(atBoundary.server_timestamp).toBe(102);
      await space.syncState();
      const expired = await server.state.setJson('profiles/expired', 2, tool, { asTool: true });
      expect(expired.server_timestamp).toBe(103);
      await expect(space.syncState()).rejects.toThrow(/expired/);
    });

    // JSON.stringify maps NaN/Infinity to null (which is unrestricted), so these
    // cases use representable malformed values and huge/unsafe finite numbers.
    const malformedDefinitions: Array<[
      label: string,
      field: 'use_limit' | 'expires_at',
      value: unknown,
    ]> = [
      ['negative use_limit', 'use_limit', -1],
      ['fractional use_limit', 'use_limit', 1.5],
      ['string use_limit', 'use_limit', '2'],
      ['boolean use_limit', 'use_limit', true],
      ['array use_limit', 'use_limit', []],
      ['object use_limit', 'use_limit', {}],
      ['unsafe use_limit', 'use_limit', 2 ** 53],
      ['huge use_limit', 'use_limit', 1e100],
      ['string expires_at', 'expires_at', 'soon'],
      ['boolean expires_at', 'expires_at', true],
      ['array expires_at', 'expires_at', []],
      ['object expires_at', 'expires_at', {}],
      ['unsafe expires_at', 'expires_at', 2 ** 53],
      ['huge expires_at', 'expires_at', 1e100],
      ['huge negative expires_at', 'expires_at', -1e100],
    ];

    it.each(malformedDefinitions)('fails closed for %s', async (_label, field, value) => {
      const { owner, server, space } = await setup();
      const tool = await generateKeyPair();
      const toolId = await registerM4Tool(server.state, owner, tool, { [field]: value });
      const registered = await space.syncState(); // The admin's registration is valid.

      await server.state.setJson('profiles/x', 1, tool, { asTool: true });
      await expect(space.syncState()).rejects.toThrow(/invalid tool definition/);
      expect(registered.toolStateWritePositions.get(toolId)).toBeUndefined();
    });

    it('reconstructs usage from the cache after a restart', async () => {
      const { owner, spaceId, server } = await setup();
      const tool = await generateKeyPair();
      await registerM4Tool(server.state, owner, tool, { use_limit: 1 });
      const first = await server.state.setJson('profiles/a', 1, tool, { asTool: true });
      const localStore = new InMemoryMessageStore();
      const cachedSpace = () => new Space({
        spaceId,
        keyPair: owner,
        symmetricRoot: new Uint8Array(32).fill(1),
        baseUrl: BASE_URL,
        fetch: server.fetch,
        localStore,
      });
      await cachedSpace().syncState();

      const overLimit = await server.state.setJson('profiles/b', 2, tool, { asTool: true });
      const fresh = cachedSpace();
      await expect(fresh.syncState()).rejects.toThrow(/exceeded use limit/);
      expect((await localStore.getHead(spaceId, 'state'))?.message_hash).toBe(first.message_hash);
      expect(await localStore.getMessage(spaceId, 'state', overLimit.message_hash)).toBeNull();
    });

    it('isolates cloned usage, including rejected candidates', async () => {
      const { owner, spaceId } = await setup();
      const tool = await generateKeyPair();
      const state = new StateChain(spaceId);
      const toolId = await registerM4Tool(state, owner, tool, { use_limit: 1 });
      await state.setJson('profiles/a', 1, tool, { asTool: true });
      const replay = new StateReplay(spaceId);
      for (const msg of state.messages) await replay.apply(msg);
      const candidate = replay.clone();

      expect(candidate.toolStateWritePositions).not.toBe(replay.toolStateWritePositions);
      expect(candidate.toolStateWritePositions.get(toolId)).not.toBe(replay.toolStateWritePositions.get(toolId));
      const head = replay.head!;
      const ts = replay.headTimestamp! + 1;
      const overLimit = await makeSignedMessage(
        spaceId, 'state', 'profiles/over', head, '2', tool,
        { serverTimestamp: ts, asTool: true, stateHead: head }
      );
      await expect(candidate.apply(overLimit)).rejects.toThrow(/exceeded use limit/);
      expect(candidate.head).toBe(head);
      expect(candidate.contains(overLimit.message_hash)).toBe(false);
      expect(candidate.toolStateWritePositions.get(toolId)).toHaveLength(1);
      expect(replay.toolStateWritePositions.get(toolId)).toHaveLength(1);

      const raised = await makeSignedMessage(
        spaceId, 'state', `auth/tools/${toolId}`, head,
        JSON.stringify({ enabled: true, tool_id: toolId, use_limit: 2 }), owner,
        { serverTimestamp: ts, stateHead: head }
      );
      await candidate.apply(raised);
      const accepted = await makeSignedMessage(
        spaceId, 'state', 'profiles/accepted', raised.message_hash, '2', tool,
        { serverTimestamp: ts + 1, asTool: true, stateHead: raised.message_hash }
      );
      await candidate.apply(accepted);
      expect(candidate.toolStateWritePositions.get(toolId)).toHaveLength(2);
      expect(replay.toolStateWritePositions.get(toolId)).toHaveLength(1);
      expect(replay.head).toBe(head);
    });

    it('does not consume STATE usage during repeated off-state authorization', async () => {
      const { owner, spaceId } = await setup();
      const tool = await generateKeyPair();
      const state = new StateChain(spaceId);
      const toolId = await registerM4Tool(state, owner, tool, { use_limit: 1 });
      await state.setJson(`auth/tools/${toolId}/rights/chat`, CHAT_WRITE, owner);
      await state.setJson(`auth/tools/${toolId}/rights/data`, DATA_WRITE, owner);
      const replay = new StateReplay(spaceId);
      for (const msg of state.messages) await replay.apply(msg);
      const head = replay.head!;
      const chat = await makeSignedMessage(
        spaceId, 'chat', 'chat.text', null, 'hi', tool,
        { serverTimestamp: 500, asTool: true, stateHead: head }
      );

      authorizeMessage(replay, chat);
      authorizeMessage(replay, chat);
      authorizeDataEntry(replay, 'notes/a', toolId, 500, head);
      authorizeDataEntry(replay, 'notes/a', toolId, 500, head);
      expect(replay.toolStateWritePositions.get(toolId) ?? []).toEqual([]);

      const stateWrite = await makeSignedMessage(
        spaceId, 'state', 'profiles/a', head, '1', tool,
        { serverTimestamp: 501, asTool: true, stateHead: head }
      );
      await replay.apply(stateWrite);
      expect(replay.toolStateWritePositions.get(toolId)).toHaveLength(1);
      authorizeMessage(replay, chat);
      authorizeDataEntry(replay, 'notes/a', toolId, 500, head);
      expect(replay.toolStateWritePositions.get(toolId)).toHaveLength(1);
    });
  });

  describe('messages on other topics', () => {
    it('checks senders against the signed state anchor, not server_timestamp', async () => {
      const { owner, spaceId, server, space } = await setup();
      const alice = await generateKeyPair();
      await server.state.register(owner, alice, { chat: CHAT_WRITE }); // 100, 101
      const preRemovalHead = server.state.messages[server.state.messages.length - 1].message_hash;
      const removal = await server.state.add(`auth/users/${uid(alice)}`, '', owner); // 102: removed

      // Non-expiring rights at the signed historical head remain valid even when
      // the server timestamp is after Alice's removal.
      const before = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', alice, {
        serverTimestamp: 101,
        stateHead: preRemovalHead,
      });
      const after = await makeSignedMessage(spaceId, 'chat', 'chat.text', before.message_hash, 'hi', alice, {
        serverTimestamp: removal.server_timestamp + 10_000,
        stateHead: preRemovalHead,
      });
      server.topics.set('chat', [before, after]);
      expect((await space.getMessages('chat', undefined, { useCache: false })).messages).toHaveLength(2);

      // A backdated timestamp cannot make a message signed at the post-removal
      // head authorized: authorization uses that head, not the timestamp.
      const backdated = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', alice, {
        serverTimestamp: 101,
        stateHead: removal.message_hash,
      });
      server.topics.set('chat', [backdated]);
      await expect(space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(UnauthorizedWriteError);
    });

    it('rejects a message from a member without rights on the topic', async () => {
      const { owner, spaceId, server, space } = await setup();
      const alice = await generateKeyPair();
      await server.state.register(owner, alice, { other: { op: 'write', path: 'topics/other/{...}' } });
      const stateHead = server.state.messages[server.state.messages.length - 1].message_hash;
      server.topics.set('chat', [
        await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', alice, { serverTimestamp: 200, stateHead }),
      ]);
      await expect(space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(UnauthorizedWriteError);
    });

    it('rejects a message anchored to an unknown state head', async () => {
      const { owner, spaceId, server, space } = await setup();
      const alice = await generateKeyPair();
      await server.state.register(owner, alice, { chat: CHAT_WRITE });
      const head = server.state.messages[server.state.messages.length - 1].message_hash;
      const unknownStateMessage = await makeSignedMessage(spaceId, 'state', 'profiles/unknown', head, '1', owner, {
        serverTimestamp: 102,
      });
      const msg = await makeSignedMessage(spaceId, 'chat', 'chat.text', null, 'hi', alice, {
        serverTimestamp: 200,
        stateHead: unknownStateMessage.message_hash,
      });
      server.topics.set('chat', [msg]);
      await expect(space.getMessages('chat', undefined, { useCache: false })).rejects.toThrow(
        /isn't in the verified state chain/
      );
    });
  });

  describe('data, checked as of its state head', () => {
    it('accepts data from a member with rights', async () => {
      const { owner, spaceId, server, space } = await setup();
      const alice = await generateKeyPair();
      await server.state.register(owner, alice, { data: DATA_WRITE });
      await spaceFor(server, alice, spaceId).setPlaintextData('notes/a', new Uint8Array([1]));
      expect(await space.getPlaintextData('notes/a')).toEqual(new Uint8Array([1]));
    });

    it('rejects data anchored before the writer was granted rights', async () => {
      const { owner, spaceId, server, space } = await setup();
      const alice = await generateKeyPair();
      await server.state.register(owner, alice);
      await spaceFor(server, alice, spaceId).setPlaintextData('notes/a', new Uint8Array([1]));
      await server.state.setJson(`auth/users/${uid(alice)}/rights/data`, DATA_WRITE, owner);
      await expect(space.getPlaintextData('notes/a')).rejects.toThrow(UnauthorizedWriteError);
    });

    it('rejects data anchored to a state head not in the chain', async () => {
      const { owner, spaceId, server } = await setup();
      await server.state.setJson('profiles/a', 1, owner);
      await spaceFor(server, owner, spaceId).setPlaintextData('notes/a', new Uint8Array([1]));
      server.state.messages = [];
      await expect(spaceFor(server, owner, spaceId).getPlaintextData('notes/a')).rejects.toThrow(UnauthorizedWriteError);
    });

    it('known limit: accepts backdated data from a removed member', async () => {
      const { owner, spaceId, server, space } = await setup();
      const alice = await generateKeyPair();
      await server.state.register(owner, alice, { data: DATA_WRITE });
      const oldHead = server.state.messages[server.state.messages.length - 1].message_hash;
      await server.state.add(`auth/users/${uid(alice)}`, '', owner);
      await setData(server.fetch, BASE_URL, 't', spaceId, 'notes/a', new Uint8Array([1]), uid(alice), alice.privateKey, oldHead);
      expect(await space.getPlaintextData('notes/a')).toEqual(new Uint8Array([1]));
    });
  });
});
