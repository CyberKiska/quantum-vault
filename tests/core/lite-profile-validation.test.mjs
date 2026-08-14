import assert from 'node:assert/strict';
import test from 'node:test';

import {
  LITE_MAX_INPUT_AGGREGATE_BYTES,
  liteInputSelectionWithinProfile,
  readLiteCreateProfile,
} from '../../src/core/features/lite-profile-validation.js';

test('Lite profile validation is DOM-free and enforces exact integer and aggregate bounds', () => {
  assert.deepEqual(readLiteCreateProfile('5', '60'), { n: 5, thresholdPercent: 60 });
  assert.equal(readLiteCreateProfile('5.5', '60'), null);
  assert.equal(readLiteCreateProfile('5', '91'), null);
  assert.equal(liteInputSelectionWithinProfile([{ size: LITE_MAX_INPUT_AGGREGATE_BYTES }]), true);
  assert.equal(liteInputSelectionWithinProfile([
    { size: LITE_MAX_INPUT_AGGREGATE_BYTES },
    { size: 1 },
  ]), false);
  assert.equal(liteInputSelectionWithinProfile([{ size: -1 }]), false);
});
