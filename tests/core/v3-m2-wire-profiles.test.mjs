import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { verifyV3M2WireProfiles } from '../../scripts/verify-v3-m2-wire-profiles.mjs';
import { encodeExploratoryV3LocalRollbackSpoolRecordAad } from '../../src/core/crypto/v3/qenc/contexts.js';

const load = async (path) => JSON.parse(await readFile(path, 'utf8'));
const base = Object.freeze({
  descriptorSchema: await load('docs/schema/v3/m2/inner-capsule-descriptor.schema.json'),
  errorRegistry: await load('docs/schema/v3/registry/error-codes.json'),
  localSpoolKats: await load('docs/schema/corpus/v3/m2/local-spool-contexts.kat.json'),
  mathematicsKats: await load('docs/schema/corpus/v3/m2/mathematics.kat.json'),
  merkleLeafSchema: await load('docs/schema/v3/preimage-sources/cohort-merkle-leaf-source.schema.json'),
  preimageSourceRegistry: await load('docs/schema/v3/preimage-sources/registry.json'),
  providerRegistry: await load('docs/schema/v3/registry/provider-operations.json'),
  profile: await load('docs/schema/v3/m2/wire-profiles.json'),
  representationSchema: await load('docs/schema/v3/preimage-sources/representation-manifest-source.schema.json'),
  recoveryIntentSchema: await load('docs/schema/v3/m2/recovery-intent.schema.json'),
  reviewPhase: await load('docs/schema/v3/registry/review-phase.json'),
  sealedContextKats: await load('docs/schema/corpus/v3/m2/sealed-carrier-contexts.kat.json'),
});

function request(mutator = () => {}) {
  const value = structuredClone(base);
  mutator(value);
  return value;
}

test('M2 wire profiles freeze exact proposed-disabled formats without enabling providers or release', () => {
  const report = verifyV3M2WireProfiles(request());
  assert.deepEqual(report, {
    conformingBytesEnabled: false,
    mathematicsVectors: 32,
    profiles: 7,
    providerOperationsEnabled: false,
    releaseEnabled: false,
    status: 'proposed-disabled',
  });
});

test('M2 wire profile verifier rejects gate, field, field-polynomial, and resource drift', () => {
  for (const [mutator, pattern] of [
    [(value) => { value.profile.conformingBytesEnabled = true; }, /must keep conformingBytesEnabled false/],
    [(value) => { value.profile.representation.header.fields[2].offset = 9; }, /QVRP.flags offset mismatch/],
    [(value) => { value.profile.representation.limits.manifestMaximumBytes += 1; }, /manifest bound must include/],
    [(value) => { value.profile.shamir.field.modulus = '0x11d'; }, /QVSH field mismatch/],
    [(value) => { value.profile.shamir.dealer.honestDealerSelfCheck = 'recompute shares only'; }, /honest-dealer end-to-end self-check contract mismatch/],
    [(value) => { value.profile.erasure.field.modulus = '0x11b'; }, /QVFR field mismatch/],
    [(value) => { value.profile.erasure.limits.fragmentMaximumBytes += 1; }, /QVFR total maximum mismatch/],
    [(value) => { value.profile.closureCarrier.limits.recordMaximumCount += 1; }, /object count must include/],
    [(value) => { value.profile.closureCarrier.limits.objectMaximumBytes += 1; }, /exact maximum QVEN frame/],
    [(value) => { value.profile.closureCarrier.header.fields[3].name = 'snapshotLength'; }, /QVCL header field order mismatch/],
    [(value) => { value.profile.closureCarrier.bodyOrder.reverse(); }, /QVCL body order mismatch/],
    [(value) => { value.profile.closureCarrier.packageRules.recordReaders[3].referencePaths.pop(); }, /closed record-reader table mismatch/],
    [(value) => { value.profile.closureCarrier.packageRules.typedReferenceOrdering = 'locale order'; }, /comparator and traversal contract mismatch/],
    [(value) => { value.profile.innerCapsule.header.fields[4].name = 'reserved'; }, /QVIC header field order mismatch/],
    [(value) => { value.profile.innerCapsule.bodyOrder.reverse(); }, /QVIC body order mismatch/],
    [(value) => { value.profile.innerCapsule.stage9JoinOrder[19].rule = 'count capsule'; }, /stage-9 join order mismatch/],
    [(value) => { value.profile.innerCapsule.stage9FailurePrecedence[1].failureResult = 'context-mismatch'; }, /stage-9 failure precedence mismatch/],
    [(value) => { value.profile.recoveryExecution.stage11Order[1].subchecks.reverse(); }, /stage-11 subcheck order/],
    [(value) => { value.profile.recoveryExecution.stage11Order[1].simultaneousFailureRule = 'before any provider call'; }, /fragment-before-share coverage order mismatch/],
    [(value) => { value.profile.recoveryExecution.stage11Order[8].subchecks[5].failureResult = 'payload-authentication-failed'; }, /stage-11 subcheck order/],
    [(value) => { value.profile.recoveryExecution.providerPreflight.randomizedProbeRule = 'compare fresh randomized outputs with a fixed expected value'; }, /provider-preflight contract mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.aadContext.fields[1].exactBytes = 63; }, /local-spool QVHF context descriptor mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.filesystem = 'use a temporary file'; }, /authenticated rollback-spool contract mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.qvfrFailureSchedule = 'implementation-defined'; }, /authenticated rollback-spool contract mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.qvfrBoundedScratch = 'retain all admitted fragment records'; }, /authenticated rollback-spool contract mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.qvplSchedule = 'persist raw QVPL'; }, /authenticated rollback-spool contract mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.qvplSourceChangeRule = 'trust the path'; }, /authenticated rollback-spool contract mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.aadContext.purposeLimits[0].recordCountMaximum = 8192; }, /local-spool QVHF context descriptor mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.cleanup = 'commit output and clean up later'; }, /authenticated rollback-spool contract mismatch/],
    [(value) => { value.profile.recoveryExecution.ephemeralRollbackSpool.qvrpSchedule = 'validate then spool'; }, /authenticated rollback-spool contract mismatch/],
    [(value) => { value.localSpoolKats.substitutionNegatives[0].expectedAesGcmDecryptCalls = 0; }, /local-spool context KAT contract mismatch/],
    [(value) => { value.providerRegistry.operations.find(({ id }) => id === 'aes-256-gcm-decrypt').semanticContract.compositionBindings.pop(); }, /local-spool composition binding mismatch/],
    [(value) => { value.preimageSourceRegistry.entries.find(({ preimageId }) => preimageId === 'envelopeId').semanticValidator = 'none'; }, /semantic-validator registry binding mismatch/],
    [(value) => { value.profile.sealedCarrier.paddingClasses[12].capacityBytes += 1; }, /padding schedule mismatch/],
    [(value) => { value.profile.sealedCarrier.recordContext.aadPurposeId = value.profile.sealedCarrier.recordContext.keyPurposeId; }, /purposes must differ/],
    [(value) => { value.profile.sealedCarrier.recordContext.perRecordKeyUse = 'one GCM invocation'; }, /one encrypted message/],
    [(value) => { value.profile.sealedCarrier.streaming.largeOpenInvocationCount = 'two-pass'; }, /two byte-identical decryptions/],
    [(value) => { value.profile.sealedCarrier.limits.sourceNativeAdvertisedOperationalMaximumBytes += 1; }, /source-native structural and operational limits mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.sourceNativeStructuralInspection = 'read the whole wire maximum into memory'; }, /source-native two-pass and bounded-admission contract mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.sourceNativeOperationalAdmission = 'inspect then decide'; }, /source-native two-pass and bounded-admission contract mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.sourceNativeOpenPassOne = 'parse hidden fields during authentication'; }, /source-native two-pass and bounded-admission contract mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.sourceNativeOpenPassTwo = 'retain plaintext QVFR'; }, /source-native two-pass and bounded-admission contract mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.sourceNativeOpenInvocationCount = 'implementation-defined'; }, /source-native two-pass and bounded-admission contract mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.sourceNativeRecordFailureCounters = 'implementation-defined'; }, /source-native two-pass and bounded-admission contract mismatch/],
    [(value) => { value.profile.sealedCarrier.keyTrial.structuralPhase = 'reject aliased non-shared byte views'; }, /key-trial normalization contract mismatch/],
    [(value) => { value.profile.sealedCarrier.keyTrial.structuralPhase = 'sort caller inputs'; }, /key-trial normalization contract mismatch/],
    [(value) => { value.profile.sealedCarrier.keyTrial.providerPreflight += ' altered'; }, /key-trial normalization contract mismatch/],
    [(value) => { value.profile.sealedCarrier.keyTrial.privateConsistencyPhase = 'check first candidate'; }, /key-trial normalization contract mismatch/],
    [(value) => { value.profile.sealedCarrier.keyTrial.normalizationWorkCounters = 'implementation-defined'; }, /key-trial normalization contract mismatch/],
    [(value) => { value.providerRegistry.operations.find(({ id }) => id === 'ml-kem-1024-seed-expand').status = 'proposed'; }, /candidate-normalization provider operation ml-kem-1024-seed-expand/],
    [(value) => { value.providerRegistry.operations.find(({ id }) => id === 'ml-kem-1024-seed-expand').semanticContract.seedBytes = 63; }, /candidate-normalization provider operation geometry mismatch/],
    [(value) => { value.providerRegistry.operations.find(({ id }) => id === 'ml-kem-1024-seed-expand').semanticContract.useRestriction = 'fresh-key-generation'; }, /candidate-normalization provider operation geometry mismatch/],
    [(value) => { value.providerRegistry.operations.find(({ id }) => id === 'ml-kem-1024-decapsulate').semanticContract.sharedSecretBytes = 64; }, /candidate-normalization provider operation geometry mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.smallOpen = 'parse while decrypting'; }, /streaming source-binding contract mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.recordFailureCounters = 'implementation-defined'; }, /streaming source-binding contract mismatch/],
    [(value) => { value.profile.sealedCarrier.streaming.sourceRule = 'any readable source'; }, /streaming source-binding contract mismatch/],
    [(value) => { value.profile.sealedCarrier.publicResults.carrierDependentProviderFailure = 'provider-failure'; }, /provider-failure result normalization/],
    [(value) => { value.profile.sealedCarrier.publicResults.resourceExhaustion = 'format-invalid'; }, /public result taxonomy mismatch/],
    [(value) => { value.profile.resultTaxonomy.familyRules[0].result = 'locked-or-corrupt'; }, /result taxonomy exact contract mismatch/],
    [(value) => { value.profile.resultTaxonomy.registeredResults.pop(); }, /result taxonomy exact contract mismatch/],
    [(value) => { value.errorRegistry.errorCodes.find(({ id }) => id === 'locked').plaintextRelease = true; }, /public result locked is not fail-closed/],
    [(value) => { value.sealedContextKats.contexts[0].purposeId = 'wrong-purpose/v1'; }, /context purpose binding mismatch/],
    [(value) => { value.merkleLeafSchema.properties.shareLength = { "const": 40 }; }, /leaf share length mismatch/],
    [(value) => { value.profile.failureOrder[6].stage = 6; }, /failure order must be exact/],
    [(value) => { value.profile.failureOrder[6].rule = 'authenticate some records'; }, /failure order must be exact/],
    [(value) => { value.profile.crossLanguageEvidence.negative.push('non-CSPRNG-manifest-salt'); }, /immutable negative-vector requirements/],
    [(value) => { value.profile.crossLanguageEvidence.creatorQualificationAndRuntimeFaultInjection = []; }, /creator-qualification and runtime fault-injection obligations/],
  ]) assert.throws(() => verifyV3M2WireProfiles(request(mutator)), pattern);
});

test('local rollback-spool QVHF context enforces exact source and record geometry before provider work', () => {
  const source = Buffer.alloc(64, 0x5a);
  const values = [
    'validated-qvrp-before-stage12-release',
    source,
    0,
    2,
    1_048_576,
    2_097_152,
  ];
  const frame = encodeExploratoryV3LocalRollbackSpoolRecordAad(values);
  assert.equal(frame.byteLength, 265);

  const maximumQvplFrame = encodeExploratoryV3LocalRollbackSpoolRecordAad([
    'reconstructed-qvpl-before-payload-authentication',
    source,
    16_385,
    16_386,
    393_240,
    17_181_311_000,
  ]);
  assert.equal(maximumQvplFrame.byteLength, 276);

  const qvctFrame = encodeExploratoryV3LocalRollbackSpoolRecordAad([
    'authenticated-qvfr-from-qvct-source', source, 0, 1, 32, 32,
  ]);
  const qvcsFrame = encodeExploratoryV3LocalRollbackSpoolRecordAad([
    'authenticated-qvfr-from-qvcs-pass2', source, 0, 1, 32, 32,
  ]);
  assert.notDeepEqual(qvctFrame, qvcsFrame);
  const qvctKat = base.localSpoolKats.context.purposeContextFrames
    .find(({ spoolPurpose }) => spoolPurpose === 'authenticated-qvfr-from-qvct-source');
  const qvcsKat = base.localSpoolKats.context.purposeContextFrames
    .find(({ spoolPurpose }) => spoolPurpose === 'authenticated-qvfr-from-qvcs-pass2');
  assert.notEqual(qvctKat.expectedFrameSha3_512, qvcsKat.expectedFrameSha3_512);

  const maximumQvctFrame = encodeExploratoryV3LocalRollbackSpoolRecordAad([
    'authenticated-qvfr-from-qvct-source', source, 8_192, 8_193, 725_028, 8_590_659_620,
  ]);
  assert.equal(maximumQvctFrame.byteLength, 263);

  for (const mutate of [
    (input) => { input[0] = 'unregistered-spool-purpose'; },
    (input) => { input[1] = Buffer.alloc(63); },
    (input) => { input[2] = 2; },
    (input) => { input[3] = 0; },
    (input) => { input[4] = 1_048_575; },
    (input) => { input[5] = 17_179_869_185; },
  ]) {
    const input = [...values];
    mutate(input);
    assert.throws(() => encodeExploratoryV3LocalRollbackSpoolRecordAad(input), /invalid/);
  }
  assert.throws(() => encodeExploratoryV3LocalRollbackSpoolRecordAad([
    'authenticated-qvfr-from-qvct-source', source, 8_192, 8_193, 725_029, 8_590_659_621,
  ]), /invalid/);
  assert.throws(() => encodeExploratoryV3LocalRollbackSpoolRecordAad([
    'authenticated-qvfr-from-qvcs-pass2', source, 8_192, 8_193, 725_029, 8_590_659_621,
  ]), /invalid/);
  assert.throws(() => encodeExploratoryV3LocalRollbackSpoolRecordAad([
    'reconstructed-qvpl-before-payload-authentication', source, 16_385, 16_386, 393_241, 17_181_311_001,
  ]), /invalid/);
  if (typeof SharedArrayBuffer !== 'undefined') {
    const input = [...values];
    input[1] = new Uint8Array(new SharedArrayBuffer(64));
    assert.throws(() => encodeExploratoryV3LocalRollbackSpoolRecordAad(input), /invalid/);
  }
});

test('M2 verifier rejects descriptor-schema and immutable mathematics-vector substitution', () => {
  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.descriptorSchema.required = value.descriptorSchema.required.filter((name) => name !== 'capsuleIndex');
  })), /schema SHA3-512 pin mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.descriptorSchema.title = `${value.descriptorSchema.title} substituted`;
  })), /descriptor schema SHA3-512 pin mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.profile.innerCapsule.descriptorSchemaSha3_512 = '00'.repeat(64);
  })), /descriptor schema SHA3-512 pin mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.mathematicsKats.erasure.generatorK2N3HexRows[0] = '010003';
  })), /matrix KAT mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.mathematicsKats.erasure.vandermondeHighIndexBoundary.value = 5;
  })), /high-index Vandermonde boundary mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.mathematicsKats.shamir.qvshCases[1].recoverySubsets.pop();
  })), /subset count mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.mathematicsKats.shamir.fieldInverseCases[1].inverse ^= 1;
  })), /inverse KAT mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.mathematicsKats.shamir.qvshCases[0].duplicateIdenticalExtra.duplicateWireHex = '00';
  })), /identical-duplicate behavior mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.mathematicsKats.erasure.qvfrCases[4].originalLengthModSourceBlockBytes = 2;
  })), /geometry\/residue mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.mathematicsKats.erasure.qvfrCases[3].recoverySubsets[9].decodingMatrixHexRows[0] = '000000';
  })), /decoding matrix mismatch/);

  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    const frame = Buffer.from(value.mathematicsKats.erasure.qvfrCases[0].fragments[0].frameHex, 'hex');
    frame[36] ^= 1;
    value.mathematicsKats.erasure.qvfrCases[0].fragments[0].frameHex = frame.toString('hex');
  })), /frame digest mismatch/);
});

test('M2 verifier refuses a review-phase promotion masquerading as profile evidence', () => {
  assert.throws(() => verifyV3M2WireProfiles(request((value) => {
    value.reviewPhase.phase = 'm1-implementation';
  })), /must not promote the review phase/);
});

test('M2 verifier rejects portable intent schema and cohort-admission drift', () => {
  for (const change of [
    (value) => { value.recoveryIntentSchema.additionalProperties = true; },
    (value) => { value.recoveryIntentSchema.required = ['expectedStateRef']; },
    (value) => { value.profile.recoveryExecution.originAnchorPolicy.portableInput.maximumBytes = 4097; },
  ]) assert.throws(() => verifyV3M2WireProfiles(request(change)), /RecoveryIntent|origin-anchor/);
});
