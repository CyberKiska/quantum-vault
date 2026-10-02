import assert from 'node:assert/strict';
import test from 'node:test';

import { multiplyExploratoryV3ReedSolomonField } from '../../src/core/crypto/v3/m2/qvfr.js';
import { multiplyExploratoryV3ShamirField } from '../../src/core/crypto/v3/m2/qvsh.js';

// The branching definition that the branch-free multiplications replaced, kept here only as the reference.
function branching(left, right, reduction) {
  let a = left;
  let b = right;
  let result = 0;
  for (let index = 0; index < 8; index += 1) {
    if (b & 1) result ^= a;
    const high = a & 0x80;
    a = (a << 1) & 0xff;
    if (high) a ^= reduction;
    b >>>= 1;
  }
  return result;
}

for (const [name, multiply, reduction] of [
  ['Shamir (AES polynomial 0x11b)', multiplyExploratoryV3ShamirField, 0x1b],
  ['Reed-Solomon (RFC 5510 polynomial 0x11d)', multiplyExploratoryV3ReedSolomonField, 0x1d],
]) {
  test(`${name}: the branch-free multiplication equals the branching definition for all 65,536 pairs`, () => {
    for (let left = 0; left < 256; left += 1) {
      for (let right = 0; right < 256; right += 1) {
        const result = multiply(left, right);
        assert.equal(result, branching(left, right, reduction), `${left} * ${right}`);
        assert.ok(Number.isInteger(result) && result >= 0 && result <= 255);
      }
    }
  });

  test(`${name}: the field laws the callers rely on hold`, () => {
    for (let value = 1; value < 256; value += 1) {
      let power = 1;
      for (let step = 0; step < 254; step += 1) power = multiply(power, value);
      assert.equal(multiply(value, power), 1, `inverse of ${value} by exponent 254`);
      assert.equal(multiply(value, 1), value);
      assert.equal(multiply(value, 0), 0);
    }
    for (const [a, b, c] of [[3, 7, 200], [255, 254, 253], [0x57, 0x83, 0x11]]) {
      assert.equal(multiply(a, multiply(b, c)), multiply(multiply(a, b), c));
      assert.equal(multiply(a, b ^ c), multiply(a, b) ^ multiply(a, c));
    }
  });

  test(`${name}: the source of the multiplication has no data-dependent branch`, () => {
    // A guard against reintroducing `if`, a ternary or a short-circuit on the operands.
    assert.doesNotMatch(multiply.toString(), /\bif\b|\?|&&|\|\||\bwhile\b|\bswitch\b/u);
  });
}

test('the two fields differ, with the committed spot values', () => {
  assert.equal(multiplyExploratoryV3ShamirField(0x57, 0x83), 0xc1);
  assert.equal(multiplyExploratoryV3ReedSolomonField(0x80, 0x02), 0x1d);
  assert.notEqual(multiplyExploratoryV3ShamirField(0x80, 0x02), multiplyExploratoryV3ReedSolomonField(0x80, 0x02));
});
