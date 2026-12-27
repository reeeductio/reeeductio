/**
 * Runner for the shared cross-implementation scenarios in
 * shared-test-fixtures/ (h6_tool_scenarios.json, m9_enabled_scenarios.json),
 * against the client-side authorization rules that the state replay uses.
 * The backend and the Python SDK have runners for the same step format.
 */
import { readFileSync } from 'node:fs';
import { expect } from 'vitest';
import { checkPermission, dataWriteAllowed, isActiveMember, messageAllowed, stateWriteRejection } from '../authz.js';
import type { StateView } from '../authz.js';
import { generateKeyPair, toSpaceId, toUserId, toToolId, encodeBase64 } from '../crypto.js';
import type { Message } from '../types.js';

export interface Step {
  do: string;
  [key: string]: unknown;
}
export interface Scenario {
  name: string;
  principals: Record<string, 'user' | 'tool'>;
  steps: Step[];
}

const BLOB_ID = 'blob-under-test';

/** Current state: path -> latest message. Deleted paths are absent. */
export class DictView implements StateView {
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

export class Runner {
  view = new DictView();
  ts = 1000;
  constructor(readonly spaceId: string, readonly ids: Record<string, string>) {}

  msg(topic: string, path: string, sender: string, value: unknown): Message {
    this.ts += 1;
    const data = value === null ? '' : encodeBase64(new TextEncoder().encode(JSON.stringify(value)));
    return { message_hash: `M${this.ts}`, topic_id: topic, type: path, prev_hash: null, state_head: null, data, sender, signature: '', server_timestamp: this.ts };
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
        expect(this.write(by, `auth/${kind}/${member}`, { [key]: member, enabled: true })).toBe('accept');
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
      case 'active':
        return isActiveMember(this.view, this.spaceId, this.ids[step.who]);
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

/** Load a shared scenario file from shared-test-fixtures/. */
export function loadScenarios(file: string): Scenario[] {
  return JSON.parse(readFileSync(new URL(`../../../shared-test-fixtures/${file}`, import.meta.url), 'utf-8')).scenarios;
}

/** Run one scenario with fresh keys, checking every step that has an expect. */
export async function runScenario(scenario: Scenario): Promise<void> {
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
}
