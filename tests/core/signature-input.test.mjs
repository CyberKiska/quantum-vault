import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  ArchiveObjectError,
} from '../../src/core/crypto/archive-objects/common.js';
import {
  SIGNATURE_PURPOSE_ROWS,
  readSignatureInput,
  validateCeremonySignatureInput,
} from '../../src/core/crypto/archive-objects/signature-input.js';
import { readCeremonyResult } from '../../src/core/crypto/archive-objects/ceremony-result.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/signatureRequestMatchingDigest.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/signatureRequestMatchingDigest.kat.json';

let kat;
let provider;
let source;

before(async () => {
  [source, kat] = await Promise.all([
    readFile(SOURCE_PATH, 'utf8').then(JSON.parse),
    readFile(KAT_PATH, 'utf8').then(JSON.parse),
  ]);
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  provider = createBrowserBundledDigestProvider({ resolved });
});

function cloneInput() {
  return structuredClone(source.source);
}

function read(value = source.source) {
  return readSignatureInput({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function reference(objectType, digit) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: digit.repeat(128),
    objectType,
  };
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof ArchiveObjectError
    && error.code === code
    && !error.message.includes('f1f1')
    && !error.message.includes('secret');
}

test('SignatureInput reader reproduces the transport-only request-matching KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[1].encodedValueHex);
  assert.equal(toHex(result.frameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.digestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.digestReference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'signature-request-match',
  });
  assert.equal(result.contextMode, 'local-rostered');
  assert.equal(result.purposeEligibility, 'proposed-disabled');
});

test('a reshare purpose without its explicit continuity record is never a generic signature', () => {
  const value = structuredClone(source.source);
  value.purpose = 'personal-reshare-continuity';
  value.target.objectType = 'custody-cohort';
  value.authorizationContext = { actionContextRef: null, governanceRootRef: null, policyRef: null };
  assert.throws(() => read(value), { code: ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE });
});

test('implementation purpose rows exactly mirror the public ordered registry', async () => {
  const registry = JSON.parse(await readFile('docs/schema/v3/registry/signature-purposes.json', 'utf8'));
  assert.deepEqual(
    SIGNATURE_PURPOSE_ROWS,
    registry.purposes.map((entry) => ({
      actionContextRef: entry.actionContextRef,
      contextMode: entry.contextMode,
      eligibility: entry.eligibility,
      governanceRootRef: entry.governanceRootRef,
      policyRef: entry.policyRef,
      purpose: entry.purpose,
      targetObjectType: entry.targetObjectType,
    })),
  );
});

test('request-matching digest is never a signature or authorization result', () => {
  const result = read();
  assert.deepEqual({
    authorization: result.authorization,
    conformingBytesEnabled: result.conformingBytesEnabled,
    digestRole: result.digestRole,
    signatureMath: result.signatureMath,
    signatureMessageIsCanonicalBytes: result.signatureMessageIsCanonicalBytes,
    signingEnabled: result.signingEnabled,
    suiteAccepted: result.suiteAccepted,
    verificationEnabled: result.verificationEnabled,
  }, {
    authorization: 'not-applicable',
    conformingBytesEnabled: false,
    digestRole: 'transport-request-matching-only',
    signatureMath: 'not-evaluated',
    signatureMessageIsCanonicalBytes: true,
    signingEnabled: false,
    suiteAccepted: false,
    verificationEnabled: false,
  });
});

test('SignatureInput resolves the exact context pattern without purpose-only fallback', () => {
  const governedGenesis = cloneInput();
  governedGenesis.authorizationContext.actionContextRef = reference('custody-ceremony-plan', 'a');
  governedGenesis.authorizationContext.policyRef = reference('custody-action-policy', 'b');
  governedGenesis.authorizationContext.governanceRootRef = reference('governance-root', 'c');
  const governedResult = read(governedGenesis);
  assert.equal(governedResult.contextMode, 'governed dealer-genesis');
  assert.equal(governedResult.purposeEligibility, 'reserved-disabled');
  assert.equal(governedResult.authorization, 'not-evaluated');

  const governedRebind = structuredClone(governedGenesis);
  governedRebind.authorizationContext.actionContextRef = reference('transformation-plan', 'a');
  assert.equal(read(governedRebind).contextMode, 'governed state-rebind');

  const partial = cloneInput();
  partial.authorizationContext.policyRef = reference('custody-action-policy', 'b');
  assert.throws(
    () => read(partial),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});

test('SignatureInput handles same-target only for the exact governance-root row', () => {
  const selfConsistency = cloneInput();
  selfConsistency.purpose = 'governance-root-issuance';
  selfConsistency.target = reference('governance-root', 'd');
  selfConsistency.authorizationContext.governanceRootRef = structuredClone(selfConsistency.target);
  assert.equal(read(selfConsistency).contextMode, 'genesis consistency only');

  selfConsistency.authorizationContext.governanceRootRef = reference('governance-root', 'e');
  assert.throws(
    () => read(selfConsistency),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});

test('SignatureInput rejects unknown purposes, wrong target/context types, and suite aliases', () => {
  for (const [mutate, code] of [
    [(value) => { value.purpose = 'generic-signature'; }, ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    [(value) => { value.target.objectType = 'archive-state'; }, ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID],
    [(value) => { value.signatureSuite = 'ML-DSA-87'; }, ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE],
    [(value) => { delete value.authorizationContext.policyRef; }, ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    [(value) => { value.signerKeyRef.objectType = 'governance-root'; }, ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID],
  ]) {
    const candidate = cloneInput();
    mutate(candidate);
    assert.throws(() => read(candidate), assertArchiveObjectError(code));
  }
});

test('SignatureInput result owns defensive message, frame, and digest snapshots', () => {
  const result = read();
  result.canonicalBytes.fill(0);
  result.frameBytes.fill(0);
  result.digestBytes.fill(0);
  assert.equal(toHex(result.canonicalBytes), kat.fields[1].encodedValueHex);
  assert.equal(toHex(result.frameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.digestBytes), kat.expectedDigestValue);
});

test('ceremony signature-input join binds the exact result and precommitted actor key', async () => {
  const ceremonySource = JSON.parse(await readFile(
    'docs/schema/corpus/v3/preimages/ceremonyResultId.source.json',
    'utf8',
  ));
  const ceremony = readCeremonyResult({
    bytes: canonicalizeJsonToBytes(ceremonySource.source),
    digestProvider: provider,
  });
  const input = cloneInput();
  input.target = structuredClone(ceremony.reference);
  input.signerKeyRef = structuredClone(ceremony.value.actorAuthenticationKeyRef);
  const validate = (value) => validateCeremonySignatureInput({
    ceremonyResultBytes: canonicalizeJsonToBytes(ceremonySource.source),
    digestProvider: provider,
    signatureInputBytes: canonicalizeJsonToBytes(value),
  });
  const report = validate(input);
  assert.equal(report.targetJoinEstablished, true);
  assert.equal(report.signerJoinEstablished, true);
  assert.equal(report.actorAuthorizationEstablished, false);
  assert.equal(report.signatureMath, 'not-evaluated');

  const wrongTarget = structuredClone(input);
  wrongTarget.target.digestValue = 'e'.repeat(128);
  assert.throws(validate.bind(null, wrongTarget), assertArchiveObjectError(
    ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID,
  ));

  const wrongActor = structuredClone(input);
  wrongActor.signerKeyRef.digestValue = 'e'.repeat(128);
  assert.throws(validate.bind(null, wrongActor), assertArchiveObjectError(
    ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID,
  ));
});
