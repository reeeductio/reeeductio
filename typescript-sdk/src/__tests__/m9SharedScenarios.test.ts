/**
 * The shared M9 scenarios (shared-test-fixtures/m9_enabled_scenarios.json),
 * run against the client-side authorization rules with the shared runner.
 *
 * The backend (backend/tests/test_m9_shared_scenarios.py) and the Python SDK
 * (python-sdk/tests/test_m9_shared_scenarios.py) run the same file, so a
 * disabled user or tool is treated identically by all three.
 */
import { describe, it } from 'vitest';
import { loadScenarios, runScenario } from './sharedScenarios.js';

describe('shared M9 scenarios', () => {
  for (const scenario of loadScenarios('m9_enabled_scenarios.json')) {
    it(scenario.name, () => runScenario(scenario));
  }
});
