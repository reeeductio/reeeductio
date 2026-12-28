/** Run the shared M4 tool-usage transitions through TypeScript StateReplay. */
import { describe, it, expect } from 'vitest';
import { UnauthorizedWriteError } from '../exceptions.js';
import { generateKeyPair, toSpaceId, toUserId, toToolId } from '../crypto.js';
import type { KeyPair } from '../types.js';
import { StateReplay } from '../replay.js';
import { makeSignedMessage } from './messageFixtures.js';
import { loadScenarios } from './sharedScenarios.js';
import type { Scenario, Step } from './sharedScenarios.js';

const SCENARIOS = loadScenarios('m4_tool_usage_scenarios.json');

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
  private replay: StateReplay;

  private constructor(
    private readonly spaceId: string,
    private readonly keys: Record<string, KeyPair>,
    private readonly kinds: Record<string, 'user' | 'tool'>,
    private readonly ids: Record<string, string>,
  ) {
    this.replay = new StateReplay(spaceId);
  }

  static async create(principals: Record<string, 'user' | 'tool'>): Promise<Runner> {
    const owner = await generateKeyPair();
    const keys: Record<string, KeyPair> = { owner };
    const kinds: Record<string, 'user' | 'tool'> = { owner: 'user' };
    const ids: Record<string, string> = { owner: toUserId(owner.publicKey) };
    for (const [name, kind] of Object.entries(principals)) {
      const kp = await generateKeyPair();
      keys[name] = kp;
      kinds[name] = kind;
      ids[name] = kind === 'tool' ? toToolId(kp.publicKey) : toUserId(kp.publicKey);
    }
    return new Runner(toSpaceId(owner.publicKey), keys, kinds, ids);
  }

  async write(by: string, path: string, value: unknown): Promise<'accept' | 'reject'> {
    const prev = this.replay.head;
    const ts = (this.replay.headTimestamp ?? 99) + 1;
    const msg = await makeSignedMessage(
      this.spaceId,
      'state',
      path,
      prev,
      value === null ? '' : JSON.stringify(value),
      this.keys[by],
      { serverTimestamp: ts, asTool: this.kinds[by] === 'tool', stateHead: prev },
    );
    const candidate = this.replay.clone();
    try {
      await candidate.apply(msg);
    } catch (e) {
      if (e instanceof UnauthorizedWriteError) return 'reject';
      throw e;
    }
    this.replay = candidate;
    return 'accept';
  }

  async run(raw: Step): Promise<string | number | null> {
    const step = substitute(raw, this.ids) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
    switch (step.do) {
      case 'tool': {
        const by = step.by;
        const member = this.ids[step.name];
        const definition = { tool_id: member, enabled: true, ...(step.definition ?? {}) };
        expect(await this.write(by, `auth/tools/${member}`, definition)).toBe('accept');
        for (const [capId, cap] of Object.entries(step.rights as Record<string, unknown>)) {
          expect(await this.write(by, `auth/tools/${member}/rights/${capId}`, cap), capId).toBe('accept');
        }
        return null;
      }
      case 'state':
        return this.write(step.by, step.path, step.value);
      case 'count':
        return this.replay.toolStateWritePositions.get(this.ids[step.who])?.length ?? 0;
      default:
        throw new Error(`unknown step ${step.do}`);
    }
  }
}

async function runM4Scenario(scenario: Scenario): Promise<void> {
  const runner = await Runner.create(scenario.principals);
  for (const [i, step] of scenario.steps.entries()) {
    const outcome = await runner.run(step);
    if ('expect' in step) {
      expect(outcome, `${scenario.name} step ${i}: ${JSON.stringify(step)}`).toBe(step.expect);
    }
  }
}

describe('shared M4 tool-usage scenarios', () => {
  for (const scenario of SCENARIOS) {
    it(scenario.name, () => runM4Scenario(scenario));
  }
});
