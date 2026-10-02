import assert from 'node:assert/strict';
import test from 'node:test';

import { hasV3PrivateHandoff, V3_PRIVATE_HANDOFF_ABSENT } from '../helpers/private-handoff.mjs';

// Run by `npm run test:private` only: the private tests must not skip silently.
test('the private handoff is present', () => {
  assert.equal(hasV3PrivateHandoff(), true,
    `${V3_PRIVATE_HANDOFF_ABSENT}: docs/internal/rework-v3/decisions is not a real directory; test:private needs the owner's local handoff`);
});
