/**
 * The shared H6 scenarios (shared-test-fixtures/h6_tool_scenarios.json), run
 * against the client-side authorization rules that the state replay uses.
 *
 * The backend (backend/tests/test_h6_shared_scenarios.py) and the Python SDK
 * (python-sdk/tests/test_h6_shared_scenarios.py) run the same file, so all
 * three must reach the same accept/reject decision on every step.
 */
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { checkPermission, dataWriteAllowed, messageAllowed, stateWriteRejection } from '../authz.js';
import type { StateView } from '../authz.js';
import { generateKeyPair, toSpaceId, toUserId, toToolId, encodeBase64 } from '../crypto.js';
import type { Message } from '../types.js';

interface Step {
  do: string;
  [key: string]: unknown;
}
interface Scenario {
  name: string;
  principals: Record<string, 'user' | 'tool'>;
  steps: Step[];
}

const FIXTURE = new URL('../../../shared-test-fixtures/h6_tool_scenarios.json', import.meta.url);
const SCENARIOS: Scenario[] = JSON.parse(readFileSync(FIXTURE, 'utf-8')).scenarios;
const BLOB_ID = 'blob-under-test';

/** Current state: path -> latest message. Deleted paths are absent. */
class DictView implements StateView {
  entries = new Map<string, Message>();
  get(path: string): Message | null {
    return this.entries.get(path) ?? null;
  }
  list(prefix: string): Message[] {
    return [...this.entries.keys()].filter((p) => p.startsWith(prefix)).sort().map((p) => this.entries.get(p)!);
  }
}

function substitute(value: unknown, ids: Record<string, string>): unknown {
  if (typeof value === 'string') {
    let out = value;
    for (const [name, id] of Object.entries(ids)) out = out.split(`<${name}>`).join(id);
    return out;
  }
  if (Array.isArray(value)) return value.map((v) => substitute(v, ids));
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, substitute(v, ids)]));
  }
  return value;
}

class Runner {
  view = new DictView();
  ts = 1000;
  constructor(readonly spaceId: string, readonly ids: Record<string, string>) {}

  msg(topic: string, path: string, sender: string, value: unknown): Message {
    this.ts += 1;
    const data = value === null ? '' : encodeBase64(new TextEncoder().encode(JSON.stringify(value)));
    return { message_hash: `M${this.ts}`, topic_id: topic, type: path, prev_hash: null, data, sender, signature: '', server_timestamp: this.ts };
  }

  apply(m: Message): void {
    if (m.data === '') this.view.entries.delete(m.type);
    else this.view.entries.set(m.type, m);
  }

  write(by: string, path: string, value: unknown): 'accept' | 'reject' {
    const m = this.msg('state', path, this.ids[by], value);
    if (stateWriteRejection(this.view, this.spaceId, m) !== null) return 'reject';
    this.apply(m);
    return 'accept';
  }

  run(raw: Step): string | boolean | null {
    const step = substitute(raw, this.ids) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
    const v = (ok: boolean) => (ok ? 'accept' : 'reject');
    switch (step.do) {
      case 'user':
      case 'tool': {
        const by = step.do === 'user' ? 'owner' : step.by;
        const member = this.ids[step.name];
        const [kind, key] = step.do === 'user' ? ['users', 'user_id'] : ['tools', 'tool_id'];
        expect(this.write(by, `auth/${kind}/${member}`, { [key]: member })).toBe('accept');
        for (const [capId, cap] of Object.entries(step.rights as Record<string, unknown>)) {
          expect(this.write(by, `auth/${kind}/${member}/rights/${capId}`, cap), capId).toBe('accept');
        }
        return null;
      }
      case 'insert':
        this.apply(this.msg('state', step.path, this.ids[step.by], step.value));
        return null;
      case 'check':
        return checkPermission(this.view, this.spaceId, this.ids[step.who], step.op, step.resource, this.ts);
      case 'state':
        return this.write(step.by, step.path, step.value);
      case 'delete':
        return this.write(step.by, step.path, null);
      case 'message':
        return v(messageAllowed(this.view, this.spaceId, this.msg(step.topic, 'chat.text', this.ids[step.by], 'hi')));
      case 'data':
        this.ts += 1;
        return v(dataWriteAllowed(this.view, this.spaceId, step.path, this.ids[step.by], this.ts));
      case 'blob':
        // Blobs aren't in the state chain; the rule is create on blobs/{id}
        return v(checkPermission(this.view, this.spaceId, this.ids[step.by], 'create', `blobs/${BLOB_ID}`, this.ts));
      default:
        throw new Error(`unknown step ${step.do}`);
    }
  }
}

describe('shared H6 scenarios', () => {
  for (const scenario of SCENARIOS) {
    it(scenario.name, async () => {
      const owner = await generateKeyPair();
      const ids: Record<string, string> = { owner: toUserId(owner.publicKey) };
      for (const [name, kind] of Object.entries(scenario.principals)) {
        const kp = await generateKeyPair();
        ids[name] = kind === 'tool' ? toToolId(kp.publicKey) : toUserId(kp.publicKey);
      }
      const runner = new Runner(toSpaceId(owner.publicKey), ids);
      scenario.steps.forEach((step, i) => {
        const outcome = runner.run(step);
        if ('expect' in step) expect(outcome, `${scenario.name} step ${i}: ${JSON.stringify(step)}`).toBe(step.expect);
      });
    });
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
