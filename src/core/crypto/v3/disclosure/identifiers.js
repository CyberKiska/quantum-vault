export const V3_EXPORT_LOCATOR_STATUS = 'exploratory-disabled';
export const V3_UUID_COLLISION_RETRY_DEVELOPMENT_MAXIMUM = 16;
export const V3_UUID_TRANSACTION_LOCATOR_DEVELOPMENT_MAXIMUM = 4096;

export const V3_UUID_ERROR_CODES = Object.freeze({
  COLLISION_EXHAUSTED: 'uuid-collision-exhausted',
  ENTROPY_UNAVAILABLE: 'uuid-entropy-unavailable',
  EXCLUSIVE_CREATE_FAILED: 'uuid-exclusive-create-failed',
  INVALID_CONTRACT: 'uuid-contract-invalid',
  INVALID_UUID: 'uuid-invalid',
  RESOURCE_LIMIT: 'uuid-resource-limit',
  SCOPE_CHECK_FAILED: 'uuid-scope-check-failed',
  SCOPE_UNAVAILABLE: 'uuid-scope-unavailable',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_UUID_ERROR_CODES.COLLISION_EXHAUSTED]: 'V3 UUID locator collision retry exhausted',
  [V3_UUID_ERROR_CODES.ENTROPY_UNAVAILABLE]: 'V3 UUID locator entropy is unavailable',
  [V3_UUID_ERROR_CODES.EXCLUSIVE_CREATE_FAILED]: 'V3 UUID locator exclusive create failed',
  [V3_UUID_ERROR_CODES.INVALID_CONTRACT]: 'V3 UUID locator contract is invalid',
  [V3_UUID_ERROR_CODES.INVALID_UUID]: 'V3 UUID locator is invalid',
  [V3_UUID_ERROR_CODES.RESOURCE_LIMIT]: 'V3 UUID locator resource limit exceeded',
  [V3_UUID_ERROR_CODES.SCOPE_CHECK_FAILED]: 'V3 UUID locator scope check failed',
  [V3_UUID_ERROR_CODES.SCOPE_UNAVAILABLE]: 'V3 UUID locator collision scope is unavailable',
});

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const HEX = '0123456789abcdef';

export class V3UuidLocatorError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 UUID locator error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'V3UuidLocatorError';
    this.code = code;
  }
}

function fail(code) {
  throw new V3UuidLocatorError(code);
}

function requireObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);
  }
  return value;
}

function requireAllowedKeys(value, allowed, required = []) {
  requireObject(value);
  const permitted = new Set(allowed);
  if (Object.keys(value).some((key) => !permitted.has(key))
    || required.some((key) => !Object.hasOwn(value, key))) {
    fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);
  }
}

function requireBoundedInteger(value, maximum) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
    fail(V3_UUID_ERROR_CODES.RESOURCE_LIMIT);
  }
  return value;
}

function defaultFillRandom(output) {
  const runtimeCrypto = globalThis.crypto;
  if (!runtimeCrypto || typeof runtimeCrypto.getRandomValues !== 'function') {
    fail(V3_UUID_ERROR_CODES.ENTROPY_UNAVAILABLE);
  }
  try {
    return runtimeCrypto.getRandomValues(output);
  } catch {
    fail(V3_UUID_ERROR_CODES.ENTROPY_UNAVAILABLE);
  }
}

function bytesToUuid(bytes) {
  let encoded = '';
  for (let index = 0; index < bytes.byteLength; index += 1) {
    if (index === 4 || index === 6 || index === 8 || index === 10) encoded += '-';
    encoded += HEX[bytes[index] >>> 4];
    encoded += HEX[bytes[index] & 0x0f];
  }
  return encoded;
}

export function assertV3UuidV4(value) {
  if (typeof value !== 'string' || !UUID_V4.test(value)) {
    fail(V3_UUID_ERROR_CODES.INVALID_UUID);
  }
  return value;
}

export function generateV3UuidV4(options = {}) {
  requireAllowedKeys(options, ['fillRandom']);
  const fillRandom = options.fillRandom ?? defaultFillRandom;
  if (typeof fillRandom !== 'function') fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);

  const random = new Uint8Array(16);
  let returned;
  try {
    returned = fillRandom(random);
  } catch (error) {
    if (error instanceof V3UuidLocatorError) throw error;
    fail(V3_UUID_ERROR_CODES.ENTROPY_UNAVAILABLE);
  }
  // Match the Web Crypto getRandomValues contract. Async or replacement-buffer
  // adapters are rejected so the only accepted input is a synchronously filled
  // fresh local buffer, never caller-supplied content bytes.
  if (returned !== random) fail(V3_UUID_ERROR_CODES.ENTROPY_UNAVAILABLE);

  // RFC 9562 section 5.4: version is 0100 and variant is 10xx.
  random[6] = (random[6] & 0x0f) | 0x40;
  random[8] = (random[8] & 0x3f) | 0x80;
  return assertV3UuidV4(bytesToUuid(random));
}

export class V3ExportLocatorTransactionRegistry {
  #locators = new Set();

  #maximumLocators;

  constructor(options = {}) {
    requireAllowedKeys(options, ['maximumLocators']);
    this.#maximumLocators = requireBoundedInteger(
      options.maximumLocators ?? V3_UUID_TRANSACTION_LOCATOR_DEVELOPMENT_MAXIMUM,
      V3_UUID_TRANSACTION_LOCATOR_DEVELOPMENT_MAXIMUM,
    );
  }

  get size() {
    return this.#locators.size;
  }

  has(locator) {
    return this.#locators.has(assertV3UuidV4(locator));
  }

  claim(locator) {
    const normalized = assertV3UuidV4(locator);
    if (this.#locators.has(normalized)) return false;
    if (this.#locators.size >= this.#maximumLocators) {
      fail(V3_UUID_ERROR_CODES.RESOURCE_LIMIT);
    }
    this.#locators.add(normalized);
    return true;
  }

  release(locator) {
    return this.#locators.delete(assertV3UuidV4(locator));
  }
}

function normalizeCollisionScope(scope, kind) {
  requireObject(scope);
  if (scope.availability === 'accessible') {
    requireAllowedKeys(scope, ['availability', 'contains'], ['availability', 'contains']);
    if (typeof scope.contains !== 'function') fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);
    return Object.freeze({ availability: 'accessible', contains: scope.contains });
  }
  const allowedUnavailable = kind === 'catalog' ? ['absent', 'unavailable'] : ['unavailable'];
  if (!allowedUnavailable.includes(scope.availability)) {
    fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);
  }
  requireAllowedKeys(scope, ['availability'], ['availability']);
  if (kind === 'catalog' && scope.availability === 'unavailable') {
    // An active catalog may not be silently skipped. The initial profile has no
    // catalog, which callers represent explicitly as "absent".
    fail(V3_UUID_ERROR_CODES.SCOPE_UNAVAILABLE);
  }
  return Object.freeze({ availability: scope.availability });
}

function normalizeExclusiveCreate(scope) {
  requireObject(scope);
  if (scope.availability === 'available') {
    requireAllowedKeys(scope, ['availability', 'reserve'], ['availability', 'reserve']);
    if (typeof scope.reserve !== 'function') fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);
    return Object.freeze({ availability: 'available', reserve: scope.reserve });
  }
  if (scope.availability !== 'unavailable') fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);
  requireAllowedKeys(scope, ['availability'], ['availability']);
  return Object.freeze({ availability: 'unavailable' });
}

async function runContains(scope, locator) {
  if (scope.availability !== 'accessible') return false;
  let result;
  try {
    result = await scope.contains(locator);
  } catch {
    fail(V3_UUID_ERROR_CODES.SCOPE_CHECK_FAILED);
  }
  if (typeof result !== 'boolean') fail(V3_UUID_ERROR_CODES.SCOPE_CHECK_FAILED);
  return result;
}

async function reserveExclusive(scope, locator) {
  if (scope.availability !== 'available') return 'unavailable';
  let result;
  try {
    result = await scope.reserve(locator);
  } catch {
    fail(V3_UUID_ERROR_CODES.EXCLUSIVE_CREATE_FAILED);
  }
  if (result !== 'reserved' && result !== 'collision') {
    fail(V3_UUID_ERROR_CODES.EXCLUSIVE_CREATE_FAILED);
  }
  return result;
}

export async function allocateV3ExportLocator(options) {
  requireAllowedKeys(options, [
    'catalog',
    'directory',
    'exclusiveCreate',
    'fillRandom',
    'maximumAttempts',
    'transactionRegistry',
  ], [
    'catalog',
    'directory',
    'exclusiveCreate',
    'transactionRegistry',
  ]);
  if (!(options.transactionRegistry instanceof V3ExportLocatorTransactionRegistry)) {
    fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);
  }
  const catalog = normalizeCollisionScope(options.catalog, 'catalog');
  const directory = normalizeCollisionScope(options.directory, 'directory');
  const exclusiveCreate = normalizeExclusiveCreate(options.exclusiveCreate);
  const maximumAttempts = requireBoundedInteger(
    options.maximumAttempts ?? V3_UUID_COLLISION_RETRY_DEVELOPMENT_MAXIMUM,
    V3_UUID_COLLISION_RETRY_DEVELOPMENT_MAXIMUM,
  );
  if (options.fillRandom !== undefined && typeof options.fillRandom !== 'function') {
    fail(V3_UUID_ERROR_CODES.INVALID_CONTRACT);
  }

  const collisions = {
    catalog: 0,
    directory: 0,
    exclusiveCreate: 0,
    transaction: 0,
  };
  for (let attempt = 1; attempt <= maximumAttempts; attempt += 1) {
    const locator = generateV3UuidV4(
      options.fillRandom === undefined ? {} : { fillRandom: options.fillRandom },
    );
    if (!options.transactionRegistry.claim(locator)) {
      collisions.transaction += 1;
      continue;
    }

    let keepTransactionClaim = false;
    try {
      if (await runContains(catalog, locator)) {
        collisions.catalog += 1;
        continue;
      }
      if (await runContains(directory, locator)) {
        collisions.directory += 1;
        continue;
      }
      const reservation = await reserveExclusive(exclusiveCreate, locator);
      if (reservation === 'collision') {
        collisions.exclusiveCreate += 1;
        continue;
      }

      keepTransactionClaim = true;
      return Object.freeze({
        attempts: attempt,
        collisionChecks: Object.freeze({
          catalog: catalog.availability,
          directory: directory.availability,
          exclusiveCreate: reservation,
          transaction: 'claimed',
        }),
        collisions: Object.freeze({ ...collisions }),
        locator,
        securityUse: 'non-security-locator-not-identity-nonce-replay-or-anonymity',
        status: V3_EXPORT_LOCATOR_STATUS,
        uniquenessClaim: 'scoped-collision-checked-not-global',
        uuidVariantBits: '10',
        uuidVersion: 4,
      });
    } finally {
      if (!keepTransactionClaim) options.transactionRegistry.release(locator);
    }
  }
  fail(V3_UUID_ERROR_CODES.COLLISION_EXHAUSTED);
}
