import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  ArchiveObjectError,
} from '../../src/core/crypto/archive-objects/common.js';
import { readRecoveryRoute } from '../../src/core/crypto/archive-objects/recovery-route.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/recoveryRouteId.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/recoveryRouteId.kat.json';

let kat;
let provider;
let source;

before(async () => {
  [source, kat] = await Promise.all([
    readFile(SOURCE_PATH, 'utf8').then(JSON.parse),
    readFile(KAT_PATH, 'utf8').then(JSON.parse),
  ]);
  const resolved = await buildBrowserPlan({
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  provider = createBrowserBundledDigestProvider({ resolved });
});

function cloneRoute() {
  return structuredClone(source.source);
}

function read(value = source.source) {
  return readRecoveryRoute({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof ArchiveObjectError
    && error.code === code
    && !error.message.includes('121212')
    && !error.message.includes('secret');
}

test('RecoveryRoute reader matches the source-derived SHA3-512 identity KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'recovery-route',
  });
});

test('RecoveryRoute reader cannot imply nonce freshness, secret presence, or an envelope join', () => {
  const result = read();
  assert.deepEqual({
    conformingBytesEnabled: result.conformingBytesEnabled,
    nonceFreshnessEstablished: result.nonceFreshnessEstablished,
    operationallyEnabled: result.operationallyEnabled,
    secretPresent: result.secretPresent,
    status: result.status,
    universalEnvelopeJoinEstablished: result.universalEnvelopeJoinEstablished,
  }, {
    conformingBytesEnabled: false,
    nonceFreshnessEstablished: false,
    operationallyEnabled: false,
    secretPresent: false,
    status: 'exploratory-disabled',
    universalEnvelopeJoinEstablished: false,
  });
});

test('RecoveryRoute rejects field, profile, suite, nonce, and archive aliases', () => {
  for (const [field, value, code] of [
    ['schema', 'quantum-vault-recovery-route/v4', ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['version', 4, ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['archiveId', 'A'.repeat(64), ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['routeNonce', '12'.repeat(31), ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['recoverySecretProfileId', 'QV-RECOVERY-SECRET-64-v1', ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['thresholdSlotSuiteId', 'threshold-kw', ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE],
  ]) {
    const candidate = cloneRoute();
    candidate[field] = value;
    assert.throws(() => read(candidate), assertArchiveObjectError(code), field);
  }

  const extra = cloneRoute();
  extra.slotId = '22'.repeat(32);
  assert.throws(
    () => read(extra),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('RecoveryRoute result owns defensive identity byte snapshots', () => {
  const result = read();
  result.canonicalBytes.fill(0);
  result.identityDigestBytes.fill(0);
  result.identityFrameBytes.fill(0);
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
});
