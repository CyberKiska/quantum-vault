import assert from 'node:assert/strict';
import test from 'node:test';
import {
  V3_AUXILIARY_DISCLOSURE_DEVELOPMENT_MAXIMUM,
  V3_DISCLOSURE_DOWNGRADE_DECISION_TYPES,
  V3_DISCLOSURE_ERROR_CODES,
  V3_DISCLOSURE_PROFILE_IDS,
  V3_DISCLOSURE_STATUS,
  V3_OPERATING_PROFILE_IDS,
  V3DisclosureError,
  createV3AuxiliaryDisclosureRecord,
  createV3InitialDisclosureResult,
  evaluateV3DisclosureFloor,
  getV3DisclosureDowngradeRequirements,
  getV3DisclosureProfile,
} from '../../src/core/crypto/v3/disclosure/profiles.js';

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.ok(error instanceof V3DisclosureError);
    assert.equal(error.code, code);
    assert.ok(!error.message.includes('protected-target'));
    return true;
  });
}

function auxiliaryRecord(overrides = {}) {
  return createV3AuxiliaryDisclosureRecord({
    carrier: 'external-handoff',
    confirmation: 'explicit-interactive',
    disclosureClass: 'recipient-delivery',
    fieldCategories: ['recipient-relationship', 'artifact-existence'],
    intendedAudience: 'recipient',
    ...overrides,
  });
}

function initialResult(profileId, overrides = {}) {
  const sealed = profileId === V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized;
  return createV3InitialDisclosureResult({
    auxiliaryDisclosures: [],
    observedCarrierProfile: profileId,
    outerSchemaConformance: 'pass',
    visibleGeneration: 3,
    visiblePaddedSizeClass: sealed ? 'experimental-capacity-4096' : 'not-applicable',
    visibleSuite: sealed ? 'QV-SEALING-SUITE-OBSERVED-v1' : 'QV-TRANSPARENT-CARRIER-v1',
    ...overrides,
  });
}

test('disclosure profiles preserve the two closed proposed-disabled meanings', () => {
  assert.deepEqual(Object.keys(V3_DISCLOSURE_PROFILE_IDS).sort(), [
    'sealedMetadataMinimized',
    'transparentAudit',
  ]);
  const sealed = getV3DisclosureProfile(V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized);
  const transparent = getV3DisclosureProfile(V3_DISCLOSURE_PROFILE_IDS.transparentAudit);
  assert.equal(sealed.status, V3_DISCLOSURE_STATUS);
  assert.equal(sealed.preOpenInspectability, 'bounded-outer-fields-only');
  assert.equal(sealed.recipientKeyPrivacy, 'not-established');
  assert.equal(transparent.intendedSemantics, 'deliberately-linkable-transparent-audit');
  assert.ok(Object.isFrozen(sealed));
  expectCode(
    () => getV3DisclosureProfile('QV-DISCLOSURE-UNKNOWN-v1'),
    V3_DISCLOSURE_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
});

test('locked sealed result reports correlation and leaves authenticated inner lanes unevaluated', () => {
  const record = auxiliaryRecord();
  const result = initialResult(V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
    auxiliaryDisclosures: [record],
  });
  assert.deepEqual(result, {
    auxiliaryDisclosures: [record],
    committedMinimumDisclosureFloor: 'not-evaluated',
    floorSatisfied: 'not-evaluated',
    format: 'quantum-vault-v3-disclosure-result/v1',
    noClearArchiveCohortTag: 'pass',
    observedCarrierProfile: V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    outerSchemaConformance: 'pass',
    preOpenState: 'locked',
    recipientKeyPrivacy: 'not-established',
    sizeCorrelation: 'visible',
    status: V3_DISCLOSURE_STATUS,
    visibleGeneration: 3,
    visiblePaddedSizeClass: 'experimental-capacity-4096',
    visibleSuite: 'QV-SEALING-SUITE-OBSERVED-v1',
  });
  assert.ok(Object.isFrozen(result));
  assert.ok(Object.isFrozen(result.auxiliaryDisclosures));
});

test('transparent result remains intentionally linkable and has no padding claim', () => {
  const result = initialResult(V3_DISCLOSURE_PROFILE_IDS.transparentAudit);
  assert.equal(result.preOpenState, 'transparent');
  assert.equal(result.noClearArchiveCohortTag, 'not-evaluated');
  assert.equal(result.visiblePaddedSizeClass, 'not-applicable');
  assert.equal(result.sizeCorrelation, 'not-applicable');
  assert.equal(result.recipientKeyPrivacy, 'not-established');
});

test('auxiliary disclosure records are closed category-only reports without protected values', () => {
  const record = auxiliaryRecord();
  assert.deepEqual(record.fieldCategories, ['artifact-existence', 'recipient-relationship']);
  assert.equal(record.localTransaction, 'transaction-local-not-exported-by-default');
  assert.ok(Object.isFrozen(record));
  assert.ok(Object.isFrozen(record.fieldCategories));
  assert.equal(JSON.stringify(record).includes('protected-target'), false);

  for (const mutation of [
    { targetRef: 'protected-target' },
    { fieldCategories: ['recipient-relationship', 'recipient-relationship'] },
    { fieldCategories: ['protected-target'] },
    { confirmation: 'implicit' },
  ]) {
    expectCode(
      () => auxiliaryRecord(mutation),
      V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
    );
  }
});

test('disclosure results snapshot caller-owned auxiliary records', () => {
  const mutable = structuredClone(auxiliaryRecord());
  const result = initialResult(V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
    auxiliaryDisclosures: [mutable],
  });
  mutable.fieldCategories[0] = 'protected-target';
  mutable.disclosureClass = 'protected-target';
  assert.equal(result.auxiliaryDisclosures[0].disclosureClass, 'recipient-delivery');
  assert.deepEqual(
    result.auxiliaryDisclosures[0].fieldCategories,
    ['artifact-existence', 'recipient-relationship'],
  );
  assert.ok(Object.isFrozen(result.auxiliaryDisclosures[0]));
  assert.ok(Object.isFrozen(result.auxiliaryDisclosures[0].fieldCategories));
});

test('disclosure results reject extra fields, unsupported profiles, and unsafe outer values', () => {
  expectCode(
    () => initialResult(V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
      protectedTarget: 'protected-target',
    }),
    V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT,
  );
  expectCode(
    () => initialResult('QV-DISCLOSURE-UNKNOWN-v1'),
    V3_DISCLOSURE_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  expectCode(
    () => initialResult(V3_DISCLOSURE_PROFILE_IDS.transparentAudit, {
      visiblePaddedSizeClass: 'unexpected-padding',
    }),
    V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT,
  );
  expectCode(
    () => initialResult(V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
      visibleSuite: 'protected target with spaces',
    }),
    V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT,
  );

  const record = auxiliaryRecord();
  expectCode(
    () => initialResult(V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
      auxiliaryDisclosures: Array(
        V3_AUXILIARY_DISCLOSURE_DEVELOPMENT_MAXIMUM + 1,
      ).fill(record),
    }),
    V3_DISCLOSURE_ERROR_CODES.RESOURCE_LIMIT,
  );
});

test('disclosure floor blocks below-floor share counting, reconstruction, and plaintext release', () => {
  const rejected = evaluateV3DisclosureFloor({
    committedMinimumDisclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    observedCarrierProfileId: V3_DISCLOSURE_PROFILE_IDS.transparentAudit,
  });
  assert.deepEqual(rejected, {
    committedMinimumDisclosureFloor: V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    floorSatisfied: 'fail',
    observedCarrierProfile: V3_DISCLOSURE_PROFILE_IDS.transparentAudit,
    plaintextReleaseAllowedByDisclosureFloor: false,
    reconstructionAllowedByDisclosureFloor: false,
    shareCountingAllowedByDisclosureFloor: false,
    status: V3_DISCLOSURE_STATUS,
    transparentDisclosureWarning: 'published-transparent-material-cannot-be-recalled',
  });

  for (const observedCarrierProfileId of Object.values(V3_DISCLOSURE_PROFILE_IDS)) {
    const accepted = evaluateV3DisclosureFloor({
      committedMinimumDisclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.transparentAudit,
      observedCarrierProfileId,
    });
    assert.equal(accepted.floorSatisfied, 'pass');
    assert.equal(accepted.shareCountingAllowedByDisclosureFloor, true);
  }
});

test('downgrade requirements distinguish local selection from governed authorization but enable neither', () => {
  const base = {
    currentMinimumDisclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    requestedMinimumDisclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.transparentAudit,
  };
  const personal = getV3DisclosureDowngradeRequirements({
    ...base,
    operatingProfileId: V3_OPERATING_PROFILE_IDS.personalBackup,
  });
  assert.equal(personal.decisionType, V3_DISCLOSURE_DOWNGRADE_DECISION_TYPES.local);
  assert.equal(personal.governanceResult, 'not-applicable');
  assert.equal(personal.enabled, false);
  assert.equal(personal.requiresSuccessorState, true);
  assert.equal(personal.inPlaceChangeAllowed, false);
  assert.equal(personal.carrierOnlyChangeAllowed, false);
  assert.equal(personal.requiredMilestone, 'M4');

  for (const operatingProfileId of [
    V3_OPERATING_PROFILE_IDS.auditedArchive,
    V3_OPERATING_PROFILE_IDS.longTermArchive,
  ]) {
    const governed = getV3DisclosureDowngradeRequirements({
      ...base,
      operatingProfileId,
    });
    assert.equal(governed.decisionType, V3_DISCLOSURE_DOWNGRADE_DECISION_TYPES.governed);
    assert.equal(governed.governanceResult, 'not-evaluated');
    assert.equal(governed.enabled, false);
  }
});

test('same-floor, strengthening, and unknown operating-profile requests fail closed', () => {
  const base = {
    currentMinimumDisclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    operatingProfileId: V3_OPERATING_PROFILE_IDS.personalBackup,
    requestedMinimumDisclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.transparentAudit,
  };
  expectCode(
    () => getV3DisclosureDowngradeRequirements({
      ...base,
      requestedMinimumDisclosureProfileId: base.currentMinimumDisclosureProfileId,
    }),
    V3_DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE,
  );
  expectCode(
    () => getV3DisclosureDowngradeRequirements({
      ...base,
      currentMinimumDisclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.transparentAudit,
      requestedMinimumDisclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    }),
    V3_DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE,
  );
  expectCode(
    () => getV3DisclosureDowngradeRequirements({
      ...base,
      operatingProfileId: 'QV-OPERATING-UNKNOWN-v1',
    }),
    V3_DISCLOSURE_ERROR_CODES.UNSUPPORTED_OPERATING_PROFILE,
  );
});
