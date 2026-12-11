import assert from 'node:assert/strict';
import test from 'node:test';
import {
  EXPORT_LOCATOR_STATUS,
  UUID_COLLISION_RETRY_DEVELOPMENT_MAXIMUM,
  UUID_ERROR_CODES,
  ExportLocatorTransactionRegistry,
  UuidLocatorError,
  allocateExportLocator,
  assertUuidV4,
  generateUuidV4,
} from '../../src/core/crypto/disclosure/identifiers.js';

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.ok(error instanceof UuidLocatorError);
    assert.equal(error.code, code);
    assert.ok(!error.message.includes('protected-locator'));
    return true;
  });
}

async function expectCodeAsync(callback, code) {
  await assert.rejects(callback, (error) => {
    assert.ok(error instanceof UuidLocatorError);
    assert.equal(error.code, code);
    assert.ok(!error.message.includes('protected-locator'));
    return true;
  });
}

function fillWith(byte, byte8 = byte) {
  return (output) => {
    output.fill(byte);
    output[8] = byte8;
    return output;
  };
}

function queuedFill(byteValues) {
  let index = 0;
  return (output) => {
    if (index >= byteValues.length) throw new Error('test queue exhausted');
    output.fill(0);
    output[15] = byteValues[index];
    index += 1;
    return output;
  };
}

function locatorForLastByte(value) {
  return generateUuidV4({ fillRandom: queuedFill([value]) });
}

function allocationOptions(overrides = {}) {
  return {
    catalog: { availability: 'absent' },
    directory: { availability: 'unavailable' },
    exclusiveCreate: { availability: 'unavailable' },
    fillRandom: fillWith(0),
    maximumAttempts: 4,
    transactionRegistry: new ExportLocatorTransactionRegistry(),
    ...overrides,
  };
}

test('UUIDv4 generation sets the RFC 9562 version and variant bits exactly', () => {
  assert.equal(
    generateUuidV4({ fillRandom: fillWith(0xff) }),
    'ffffffff-ffff-4fff-bfff-ffffffffffff',
  );
  for (const [source, expectedNibble] of [
    [0x00, '8'],
    [0x10, '9'],
    [0x20, 'a'],
    [0x30, 'b'],
  ]) {
    const locator = generateUuidV4({ fillRandom: fillWith(0, source) });
    assert.equal(locator[14], '4');
    assert.equal(locator[19], expectedNibble);
    assert.equal(assertUuidV4(locator), locator);
  }
});

test('default UUIDv4 generation uses the local W3C Web Crypto CSPRNG surface', () => {
  const locator = generateUuidV4();
  assert.equal(assertUuidV4(locator), locator);
});

test('UUIDv4 validation rejects noncanonical, wrong-version, and wrong-variant forms', () => {
  for (const value of [
    'abcdefab-cdef-4abc-8abc-abcdefabcdef'.toUpperCase(),
    '00000000-0000-5000-8000-000000000000',
    '00000000-0000-4000-7000-000000000000',
    '00000000000040008000000000000000',
    'protected-locator',
  ]) {
    expectCode(() => assertUuidV4(value), UUID_ERROR_CODES.INVALID_UUID);
  }
});

test('generation requires a synchronous Web Crypto-shaped fill contract and no content input', () => {
  expectCode(
    () => generateUuidV4({ fillRandom: () => new Uint8Array(16) }),
    UUID_ERROR_CODES.ENTROPY_UNAVAILABLE,
  );
  expectCode(
    () => generateUuidV4({ fillRandom: async (output) => output }),
    UUID_ERROR_CODES.ENTROPY_UNAVAILABLE,
  );
  expectCode(
    () => generateUuidV4({ contentBytes: new Uint8Array(16) }),
    UUID_ERROR_CODES.INVALID_CONTRACT,
  );
});

test('locator allocation retries transaction, catalog, and directory collisions before exclusive reserve', async () => {
  const locators = [1, 2, 3, 4].map(locatorForLastByte);
  const transactionRegistry = new ExportLocatorTransactionRegistry();
  assert.equal(transactionRegistry.claim(locators[0]), true);
  const reserved = [];
  const result = await allocateExportLocator(allocationOptions({
    catalog: {
      availability: 'accessible',
      contains: async (locator) => locator === locators[1],
    },
    directory: {
      availability: 'accessible',
      contains: async (locator) => locator === locators[2],
    },
    exclusiveCreate: {
      availability: 'available',
      reserve: async (locator) => {
        reserved.push(locator);
        return 'reserved';
      },
    },
    fillRandom: queuedFill([1, 2, 3, 4]),
    transactionRegistry,
  }));

  assert.equal(result.locator, locators[3]);
  assert.equal(result.attempts, 4);
  assert.deepEqual(result.collisions, {
    catalog: 1,
    directory: 1,
    exclusiveCreate: 0,
    transaction: 1,
  });
  assert.deepEqual(reserved, [locators[3]]);
  assert.equal(transactionRegistry.has(locators[1]), false);
  assert.equal(transactionRegistry.has(locators[2]), false);
  assert.equal(transactionRegistry.has(locators[3]), true);
  assert.deepEqual(result.collisionChecks, {
    catalog: 'accessible',
    directory: 'accessible',
    exclusiveCreate: 'reserved',
    transaction: 'claimed',
  });
  assert.equal(result.status, EXPORT_LOCATOR_STATUS);
  assert.equal(result.uniquenessClaim, 'scoped-collision-checked-not-global');
  assert.equal(result.securityUse, 'non-security-locator-not-identity-nonce-replay-or-anonymity');
  assert.ok(Object.isFrozen(result));
  assert.ok(Object.isFrozen(result.collisions));
});

test('exclusive-create collision releases the transaction claim and retries without overwrite', async () => {
  const first = locatorForLastByte(1);
  const second = locatorForLastByte(2);
  const transactionRegistry = new ExportLocatorTransactionRegistry();
  const result = await allocateExportLocator(allocationOptions({
    exclusiveCreate: {
      availability: 'available',
      reserve: async (locator) => (locator === first ? 'collision' : 'reserved'),
    },
    fillRandom: queuedFill([1, 2]),
    transactionRegistry,
  }));
  assert.equal(result.locator, second);
  assert.equal(result.collisions.exclusiveCreate, 1);
  assert.equal(transactionRegistry.has(first), false);
  assert.equal(transactionRegistry.has(second), true);
});

test('repeated collision exhaustion leaves no failed-attempt transaction claims', async () => {
  const transactionRegistry = new ExportLocatorTransactionRegistry();
  const collided = [1, 2, 3, 4].map(locatorForLastByte);
  await expectCodeAsync(
    () => allocateExportLocator(allocationOptions({
      directory: { availability: 'accessible', contains: async () => true },
      fillRandom: queuedFill([1, 2, 3, 4]),
      transactionRegistry,
    })),
    UUID_ERROR_CODES.COLLISION_EXHAUSTED,
  );
  assert.equal(transactionRegistry.size, 0);
  assert.equal(collided.every((locator) => !transactionRegistry.has(locator)), true);
});

test('explicitly unavailable directory and exclusive create remain visible in the result', async () => {
  const result = await allocateExportLocator(allocationOptions());
  assert.deepEqual(result.collisionChecks, {
    catalog: 'absent',
    directory: 'unavailable',
    exclusiveCreate: 'unavailable',
    transaction: 'claimed',
  });
});

test('active inaccessible catalogs and malformed local callbacks fail before unsafe success', async () => {
  let entropyCalls = 0;
  await expectCodeAsync(
    () => allocateExportLocator(allocationOptions({
      catalog: { availability: 'unavailable' },
      fillRandom: (output) => {
        entropyCalls += 1;
        return output;
      },
    })),
    UUID_ERROR_CODES.SCOPE_UNAVAILABLE,
  );
  assert.equal(entropyCalls, 0);

  await expectCodeAsync(
    () => allocateExportLocator(allocationOptions({
      directory: { availability: 'accessible', contains: async () => 'no' },
    })),
    UUID_ERROR_CODES.SCOPE_CHECK_FAILED,
  );
  await expectCodeAsync(
    () => allocateExportLocator(allocationOptions({
      exclusiveCreate: { availability: 'available', reserve: async () => true },
    })),
    UUID_ERROR_CODES.EXCLUSIVE_CREATE_FAILED,
  );
});

test('retry and transaction counts are bounded by lower exploratory caps', async () => {
  await expectCodeAsync(
    () => allocateExportLocator(allocationOptions({
      maximumAttempts: UUID_COLLISION_RETRY_DEVELOPMENT_MAXIMUM + 1,
    })),
    UUID_ERROR_CODES.RESOURCE_LIMIT,
  );
  const transactionRegistry = new ExportLocatorTransactionRegistry({ maximumLocators: 1 });
  assert.equal(transactionRegistry.claim(locatorForLastByte(1)), true);
  expectCode(
    () => transactionRegistry.claim(locatorForLastByte(2)),
    UUID_ERROR_CODES.RESOURCE_LIMIT,
  );
});
