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

// Spec oracle: form the full polynomial product first, then perform long division.
function polynomialRemainder(dividend, divisor) {
  const divisorDegree = 31 - Math.clz32(divisor);
  for (let degree = 31 - Math.clz32(dividend); degree >= divisorDegree; degree--) {
    if (dividend & (1 << degree)) dividend ^= divisor << (degree - divisorDegree);
  }
  return dividend;
}

function polynomialProduct(left, right, modulus) {
  let product = 0;
  for (let bit = 0; bit < 8; bit++) if (right & (1 << bit)) product ^= left << bit;
  return polynomialRemainder(product, modulus);
}

function irreducibleDegreeEight(modulus) {
  for (let divisor = 2; divisor < 32; divisor++) {
    if (polynomialRemainder(modulus, divisor) === 0) return false;
  }
  return true;
}

test('independent polynomial division checks both field tables and the RS evaluation points', () => {
  for (const modulus of [0x11b, 0x11d]) {
    assert.ok(irreducibleDegreeEight(modulus));
    const multiply = modulus === 0x11b ? multiplyExploratoryV3ShamirField : multiplyExploratoryV3ReedSolomonField;
    for (let left = 0; left < 256; left++) {
      for (let right = 0; right < 256; right++) assert.equal(multiply(left, right), polynomialProduct(left, right, modulus));
    }
  }
  for (const reducible of [0x11c, 0x11f]) assert.equal(irreducibleDegreeEight(reducible), false);
  const order = (base) => {
    let point = 1;
    for (let count = 1; count <= 255; count++) {
      point = polynomialProduct(point, base, 0x11d);
      if (point === 1) return count;
    }
    throw new Error('evaluation point did not cycle');
  };
  assert.equal(order(2), 255);
  assert.equal(order(10), 5);
  assert.notEqual(multiplyExploratoryV3ShamirField(0x80, 2), polynomialProduct(0x80, 2, 0x11d));
});
