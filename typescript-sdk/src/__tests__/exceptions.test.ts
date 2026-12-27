import { describe, expect, it } from 'vitest';
import {
  ChainConflictError,
  ChainError,
  StateHeadConflictError,
  createApiError,
} from '../exceptions.js';
import { StateHeadConflictError as ExportedStateHeadConflictError } from '../index.js';

describe('chain conflict taxonomy', () => {
  it('exports StateHeadConflictError as a ChainConflictError and ChainError', () => {
    const error = new StateHeadConflictError('stale state anchor');

    expect(ExportedStateHeadConflictError).toBe(StateHeadConflictError);
    expect(error).toBeInstanceOf(StateHeadConflictError);
    expect(error).toBeInstanceOf(ChainConflictError);
    expect(error).toBeInstanceOf(ChainError);
    expect(error.name).toBe('StateHeadConflictError');
  });

  it('maps exact normalized state-head codes/details and intentional state-topic context', () => {
    const stateHeadErrors = [
      createApiError(409, { error: 'State head conflict' }),
      createApiError(409, { error: '  STATE HEAD CONFLICT: stale anchor  ' }),
      createApiError(409, { error: 'write conflict', code: 'STATE-HEAD-CONFLICT' }),
      createApiError(409, { error: 'write conflict', details: { code: 'state_head_conflict' } }),
      createApiError(409, {
        error: 'write conflict',
        details: { detail: '  State head conflict: stale anchor  ' },
      }),
      createApiError(409, { error: 'Chain conflict' }, { topicId: 'state' }),
      createApiError(409, { error: 'State head conflict' }, { topicId: 'chat' }),
    ];

    for (const error of stateHeadErrors) {
      expect(error.constructor).toBe(StateHeadConflictError);
      expect(error).toBeInstanceOf(ChainConflictError);
    }
  });

  it('keeps generic, KV, similar-prefix, and misleading nested details as base conflicts', () => {
    const baseErrors = [
      createApiError(409, { error: "Chain conflict in topic 'chat': prev_hash is stale" }),
      createApiError(409, { error: 'Chain conflict' }, { topicId: 'chat' }),
      createApiError(409, { error: 'Data path conflict' }, { topicId: 'chat' }),
      createApiError(409, { error: 'Chain conflict' }),
      createApiError(409),
      createApiError(409, { error: 'Unknown data conflict' }),
      createApiError(409, { error: 'Data path conflict' }),
      createApiError(409, { error: 'Data replay conflict' }),
      createApiError(409, { error: 'Data operation conflict' }),
      createApiError(409, { error: 'Data path conflict: State head conflict was not the cause' }),
      createApiError(409, { error: 'Data operation conflict: state_head is unchanged' }),
      createApiError(409, {
        error: 'Data path conflict: State head conflict was not the cause',
      }, { topicId: 'chat' }),
      createApiError(409, { error: 'State head conflictish' }),
      createApiError(409, { error: 'write conflict', details: { detail: 'State head conflictish' } }),
      createApiError(409, {
        error: 'Data path conflict',
        details: { detail: 'State head conflict was not the cause' },
      }),
      createApiError(409, {
        error: 'Data operation conflict',
        details: { detail: { detail: 'State head conflict' } },
      }),
      createApiError(409, {
        error: 'Data operation conflict',
        details: { nested: { detail: 'State head conflict' } },
      }),
      createApiError(409, {
        error: 'Data operation conflict',
        details: { code: { code: 'state_head_conflict' } },
      }),
    ];

    for (const error of baseErrors) {
      expect(error.constructor).toBe(ChainConflictError);
      expect(error).toBeInstanceOf(ChainConflictError);
    }
  });
});
