import assert from 'node:assert/strict';
import test from 'node:test';

import {
  createLiteRestoreController,
  LiteRestoreOperationCancelledError,
} from '../../src/core/features/lite-restore-controller.js';

test('Lite restore controller owns cancellation and settlement authority', () => {
  const controller = createLiteRestoreController();
  const operation = controller.begin();
  controller.assertActive(operation);
  assert.equal(controller.status(), 'restore');
  assert.throws(() => controller.begin(), /already active/);
  assert.equal(controller.cancel(), true);
  assert.equal(controller.status(), 'restore-settling');
  assert.throws(() => controller.assertActive(operation), LiteRestoreOperationCancelledError);
  controller.settle(operation);
  assert.equal(controller.status(), null);
  assert.equal(controller.cancel(), false);
});
