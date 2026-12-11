import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  ArchiveObjectError,
} from '../../src/core/crypto/archive-objects/common.js';
import {
  OBJECT_BAG_MAXIMUM_OBJECT_BYTES,
  OBJECT_BAG_MAXIMUM_RECORDS,
  verifyObjectBag,
} from '../../src/core/crypto/archive-objects/object-bag.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const SOURCE_ROOT = 'docs/schema/corpus/v3/preimages';

let provider;
let records;

before(async () => {
  const [stateSource, stateKat, routeSource, routeKat] = await Promise.all([
    readFile(`${SOURCE_ROOT}/stateId.source.json`, 'utf8').then(JSON.parse),
    readFile(`${SOURCE_ROOT}/stateId.kat.json`, 'utf8').then(JSON.parse),
    readFile(`${SOURCE_ROOT}/recoveryRouteId.source.json`, 'utf8').then(JSON.parse),
    readFile(`${SOURCE_ROOT}/recoveryRouteId.kat.json`, 'utf8').then(JSON.parse),
  ]);
  records = [
    {
      bytes: canonicalizeJsonToBytes(stateSource.source),
      reference: {
        digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
        digestValue: stateKat.expectedDigestValue,
        objectType: 'archive-state',
      },
    },
    {
      bytes: canonicalizeJsonToBytes(routeSource.source),
      reference: {
        digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
        digestValue: routeKat.expectedDigestValue,
        objectType: 'recovery-route',
      },
    },
  ];
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  provider = createBrowserBundledDigestProvider({ resolved });
});

function verify(candidate = records) {
  return verifyObjectBag({ digestProvider: provider, records: candidate });
}

function cloneRecords() {
  return records.map((record) => ({
    bytes: Uint8Array.from(record.bytes),
    reference: structuredClone(record.reference),
  }));
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof ArchiveObjectError
    && error.code === code
    && !error.message.includes('secret');
}

test('ObjectBag rederives each supported typed reference independent of transport order', () => {
  const forward = verify();
  const reverse = verify([...cloneRecords()].reverse());
  assert.equal(forward.objectCount, 2);
  assert.equal(reverse.objectCount, 2);
  assert.equal(forward.totalBytes, reverse.totalBytes);
  assert.deepEqual(
    new Set(forward.references.map((reference) => reference.objectType)),
    new Set(['archive-state', 'recovery-route']),
  );
});

test('ObjectBag never acquires package, identity, receipt, closure, or trust semantics', () => {
  const result = verify();
  assert.deepEqual({
    bagIdentity: result.bagIdentity,
    claimEligible: result.claimEligible,
    closureEstablished: result.closureEstablished,
    conformingBytesEnabled: result.conformingBytesEnabled,
    identified: result.identified,
    operatingProfileEstablished: result.operatingProfileEstablished,
    packageSnapshot: result.packageSnapshot,
    receiptTargetEligible: result.receiptTargetEligible,
    transportOnly: result.transportOnly,
    trustEstablished: result.trustEstablished,
  }, {
    bagIdentity: null,
    claimEligible: false,
    closureEstablished: false,
    conformingBytesEnabled: false,
    identified: false,
    operatingProfileEstablished: false,
    packageSnapshot: false,
    receiptTargetEligible: false,
    transportOnly: true,
    trustEstablished: false,
  });
});

test('ObjectBag rejects digest mismatch, byte tampering, duplicate identity, and unknown type', () => {
  const mismatch = cloneRecords();
  mismatch[0].reference.digestValue = 'e'.repeat(128);
  assert.throws(
    () => verify(mismatch),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const tampered = cloneRecords();
  tampered[0].bytes[tampered[0].bytes.length - 1] ^= 1;
  assert.throws(() => verify(tampered));

  const duplicate = cloneRecords();
  duplicate.push({
    bytes: Uint8Array.from(duplicate[0].bytes),
    reference: structuredClone(duplicate[0].reference),
  });
  assert.throws(
    () => verify(duplicate),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const unsupported = cloneRecords();
  unsupported[0].reference.objectType = 'envelope';
  assert.throws(
    () => verify(unsupported),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE),
  );
});

test('ObjectBag applies record and per-object bounds before object parsing', () => {
  const overRecords = Array.from(
    { length: OBJECT_BAG_MAXIMUM_RECORDS + 1 },
    () => ({ bytes: new Uint8Array(), reference: records[0].reference }),
  );
  assert.throws(
    () => verify(overRecords),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );

  assert.throws(
    () => verify([{
      bytes: new Uint8Array(OBJECT_BAG_MAXIMUM_OBJECT_BYTES + 1),
      reference: records[0].reference,
    }]),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('ObjectBag rejects shared backing stores and malformed record wrappers', () => {
  if (typeof SharedArrayBuffer !== 'undefined') {
    const shared = new Uint8Array(new SharedArrayBuffer(records[0].bytes.byteLength));
    shared.set(records[0].bytes);
    assert.throws(
      () => verify([{ bytes: shared, reference: records[0].reference }]),
      assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
    );
  }

  assert.throws(
    () => verify([{ bytes: records[0].bytes, label: 'not-semantic', reference: records[0].reference }]),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );
});

test('empty ObjectBag remains an unidentified empty transport with no claims', () => {
  const result = verify([]);
  assert.equal(result.objectCount, 0);
  assert.equal(result.totalBytes, 0);
  assert.equal(result.claimEligible, false);
  assert.equal(result.bagIdentity, null);
});
