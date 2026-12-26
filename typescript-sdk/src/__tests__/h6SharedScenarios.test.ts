/**
 * The shared H6 scenarios (shared-test-fixtures/h6_tool_scenarios.json), run
 * against the client-side authorization rules that the state replay uses.
 *
 * The backend (backend/tests/test_h6_shared_scenarios.py) and the Python SDK
 * (python-sdk/tests/test_h6_shared_scenarios.py) run the same file, so all
 * three must reach the same accept/reject decision on every step. The runner
 * is in sharedScenarios.ts.
 */
import { describe, it, expect } from 'vitest';
import { checkPermission } from '../authz.js';
import { generateKeyPair, toSpaceId, toUserId, toToolId } from '../crypto.js';
import { Runner, loadScenarios, runScenario } from './sharedScenarios.js';

const SCENARIOS = loadScenarios('h6_tool_scenarios.json');

describe('shared H6 scenarios', () => {
  for (const scenario of SCENARIOS) {
    it(scenario.name, () => runScenario(scenario));
  }
});

// L15 (capability grants count the grantor's roles) and blobs needing a
// capability, beyond the shared scenarios: expiry judged at the grant's time.
describe('L15: capability grants count the grantor roles', () => {
  const GRANT = { op: 'create', path: 'state/auth/users/{any}/rights/{...}' };
  const CHAT = { op: 'write', path: 'topics/chat/{...}' };
  const TOOLS = { op: 'create', path: 'state/auth/tools/{...}' };

  async function setup(principals: Record<string, 'user' | 'tool'>): Promise<Runner> {
    const owner = await generateKeyPair();
    const ids: Record<string, string> = { owner: toUserId(owner.publicKey) };
    for (const [name, kind] of Object.entries(principals)) {
      const kp = await generateKeyPair();
      ids[name] = kind === 'tool' ? toToolId(kp.publicKey) : toUserId(kp.publicKey);
    }
    const r = new Runner(toSpaceId(owner.publicKey), ids);
    for (const [capId, cap] of [['grant', GRANT], ['chat', CHAT], ['tools', TOOLS]] as const) {
      expect(r.write('owner', `auth/roles/granter/rights/${capId}`, cap)).toBe('accept');
    }
    for (const [name, kind] of Object.entries(principals)) {
      if (kind === 'user') r.run({ do: 'user', name, rights: {} });
    }
    return r;
  }

  const roleGrant = (r: Runner, user: string, expiresAt?: number) =>
    r.write('owner', `auth/users/${r.ids[user]}/roles/granter`, {
      user_id: r.ids[user],
      role_id: 'granter',
      ...(expiresAt === undefined ? {} : { expires_at: expiresAt }),
    });

  it('counts unexpired roles at the time of the grant', async () => {
    const r = await setup({ alice: 'user', bob: 'user' });
    const bob = r.ids.bob;
    expect(r.write('alice', `auth/users/${bob}/rights/chat`, CHAT)).toBe('reject');
    expect(roleGrant(r, 'alice')).toBe('accept');
    expect(r.write('alice', `auth/users/${bob}/rights/chat`, CHAT)).toBe('accept');
    expect(r.write('alice', `auth/users/${bob}/rights/god`, { op: 'write', path: '{...}' })).toBe('reject');
    expect(roleGrant(r, 'alice', r.ts + 3)).toBe('accept');
    expect(r.write('alice', `auth/users/${bob}/rights/c2`, CHAT)).toBe('accept');
    r.ts += 5;
    expect(r.write('alice', `auth/users/${bob}/rights/c3`, CHAT)).toBe('reject');
  });

  it("counts a tool creator's roles", async () => {
    const r = await setup({ alice: 'user', bob: 'user', t: 'tool' });
    expect(roleGrant(r, 'alice')).toBe('accept');
    r.run({ do: 'tool', name: 't', by: 'alice', rights: { grant: GRANT } });
    const bob = r.ids.bob;
    expect(r.write('t', `auth/users/${bob}/rights/chat`, CHAT)).toBe('accept');
    expect(r.write('t', `auth/users/${bob}/rights/god`, { op: 'write', path: '{...}' })).toBe('reject');
    expect(r.write('owner', `auth/users/${r.ids.alice}/roles/granter`, null)).toBe('accept');
    expect(r.write('t', `auth/users/${bob}/rights/c2`, CHAT)).toBe('reject');
  });

  it('blobs need a capability for users and tools (E(T) for tools)', async () => {
    const r = await setup({ alice: 'user', t: 'tool' });
    r.run({ do: 'tool', name: 't', by: 'owner', rights: {} });
    const { alice, t } = r.ids;
    // A tool registered by the owner: its creator holds everything
    const can = (who: string) => checkPermission(r.view, r.spaceId, who, 'create', 'blobs/B1', r.ts);
    expect(can(alice)).toBe(false);
    expect(can(t)).toBe(false);
    expect(r.write('owner', `auth/tools/${t}/rights/b`, { op: 'create', path: 'blobs/{...}' })).toBe('accept');
    expect(can(t)).toBe(true);
    expect(r.write('owner', 'auth/roles/user/rights/blobs', { op: 'create', path: 'blobs/{any}' })).toBe('accept');
    expect(r.write('owner', `auth/users/${alice}/roles/user`, { user_id: alice, role_id: 'user' })).toBe('accept');
    expect(can(alice)).toBe(true);
  });
});
