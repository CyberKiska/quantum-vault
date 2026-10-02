import assert from 'node:assert/strict';
import test from 'node:test';

import { selectExploratoryV3SelfCheckSubsets, V3_KIT_SELF_CHECK_SUBSET_CAP }
  from '../../src/core/cli/lib/v3-node-kit-transaction.js';

const key = (subset) => subset.join(',');

test('the 2-of-3 geometry checks the three pairs in order', () => {
  const plan = selectExploratoryV3SelfCheckSubsets(3, 2);
  assert.equal(plan.cover, 'exhaustive');
  assert.deepEqual(plan.subsets, [[0, 1], [0, 2], [1, 2]]);
});

test('every subset is checked up to the cap, which is exactly 3-of-7', () => {
  assert.equal(V3_KIT_SELF_CHECK_SUBSET_CAP, 35);
  const plan = selectExploratoryV3SelfCheckSubsets(7, 3);
  assert.equal(plan.cover, 'exhaustive');
  assert.equal(plan.subsets.length, 35);
  assert.equal(new Set(plan.subsets.map(key)).size, 35);
  for (const subset of plan.subsets) {
    assert.equal(subset.length, 3);
    assert.deepEqual([...subset], [...subset].sort((a, b) => a - b));
    assert.ok(subset.every((p, i) => Number.isInteger(p) && p >= 0 && p < 7 && subset.indexOf(p) === i));
  }
});

test('one subset beyond the cap switches to a deterministic, labelled cover', () => {
  const plan = selectExploratoryV3SelfCheckSubsets(9, 2);
  assert.equal(plan.cover, 'cyclic-windows');
  assert.deepEqual(plan.subsets.slice(0, 3), [[0, 1], [1, 2], [2, 3]]);
  assert.deepEqual(plan.subsets.at(-1), [0, 8]);
  assert.equal(plan.subsets.length, 9);
  assert.deepEqual(selectExploratoryV3SelfCheckSubsets(9, 2), plan);
  const wide = selectExploratoryV3SelfCheckSubsets(8, 3);
  assert.equal(wide.cover, 'cyclic-windows');
  assert.equal(new Set(wide.subsets.flat()).size, 8);
});

test('the largest geometry stays bounded and never enumerates its combinations', () => {
  const plan = selectExploratoryV3SelfCheckSubsets(255, 127);
  assert.equal(plan.cover, 'cyclic-windows');
  assert.equal(plan.subsets.length, V3_KIT_SELF_CHECK_SUBSET_CAP);
  assert.ok(plan.subsets.every((subset) => subset.length === 127 && new Set(subset).size === 127));
});

test('an invalid geometry is refused', () => {
  for (const [count, size] of [[3, 1], [3, 3], [3, 4], [256, 2], [2.5, 2], [3, 2.5], ['3', 2], [3, undefined], [0, 0]]) {
    assert.throws(() => selectExploratoryV3SelfCheckSubsets(count, size), /invalid self-check geometry/u, `${count},${size}`);
  }
});
