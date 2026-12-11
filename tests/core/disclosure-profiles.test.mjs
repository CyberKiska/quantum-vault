import assert from 'node:assert/strict';
import test from 'node:test';
import {
  AUXILIARY_DISCLOSURE_DEVELOPMENT_MAXIMUM,
  DISCLOSURE_DOWNGRADE_DECISION_TYPES,
  DISCLOSURE_ERROR_CODES,
  DISCLOSURE_PROFILE_IDS,
  DISCLOSURE_STATUS,
  OPERATING_PROFILE_IDS,
  DisclosureError,
  createAuxiliaryDisclosureRecord,
  createInitialDisclosureResult,
  evaluateDisclosureFloor,
  getDisclosureDowngradeRequirements,
  getDisclosureProfile,
} from '../../src/core/crypto/disclosure/profiles.js';

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.ok(error instanceof DisclosureError);
    assert.equal(error.code, code);
    assert.ok(!error.message.includes('protected-target'));
    return true;
  });
}

function auxiliaryRecord(overrides = {}) {
  return createAuxiliaryDisclosureRecord({
    carrier: 'external-handoff',
    confirmation: 'explicit-interactive',
    disclosureClass: 'recipient-delivery',
    fieldCategories: ['recipient-relationship', 'artifact-existence'],
    intendedAudience: 'recipient',
    ...overrides,
  });
}

function initialResult(profileId, overrides = {}) {
  const sealed = profileId === DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized;
  return createInitialDisclosureResult({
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
  assert.deepEqual(Object.keys(DISCLOSURE_PROFILE_IDS).sort(), [
    'sealedMetadataMinimized',
    'transparentAudit',
  ]);
  const sealed = getDisclosureProfile(DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized);
  const transparent = getDisclosureProfile(DISCLOSURE_PROFILE_IDS.transparentAudit);
  assert.equal(sealed.status, DISCLOSURE_STATUS);
  assert.equal(sealed.preOpenInspectability, 'bounded-outer-fields-only');
  assert.equal(sealed.recipientKeyPrivacy, 'not-established');
  assert.equal(transparent.intendedSemantics, 'deliberately-linkable-transparent-audit');
  assert.ok(Object.isFrozen(sealed));
  expectCode(
    () => getDisclosureProfile('QV-DISCLOSURE-UNKNOWN-v1'),
    DISCLOSURE_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
});

test('locked sealed result reports correlation and leaves authenticated inner lanes unevaluated', () => {
  const record = auxiliaryRecord();
  const result = initialResult(DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
    auxiliaryDisclosures: [record],
  });
  assert.deepEqual(result, {
    auxiliaryDisclosures: [record],
    committedMinimumDisclosureFloor: 'not-evaluated',
    floorSatisfied: 'not-evaluated',
    format: 'quantum-vault-v3-disclosure-result/v1',
    noClearArchiveCohortTag: 'pass',
    observedCarrierProfile: DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    outerSchemaConformance: 'pass',
    preOpenState: 'locked',
    recipientKeyPrivacy: 'not-established',
    sizeCorrelation: 'visible',
    status: DISCLOSURE_STATUS,
    visibleGeneration: 3,
    visiblePaddedSizeClass: 'experimental-capacity-4096',
    visibleSuite: 'QV-SEALING-SUITE-OBSERVED-v1',
  });
  assert.ok(Object.isFrozen(result));
  assert.ok(Object.isFrozen(result.auxiliaryDisclosures));
});

test('transparent result remains intentionally linkable and has no padding claim', () => {
  const result = initialResult(DISCLOSURE_PROFILE_IDS.transparentAudit);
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
      DISCLOSURE_ERROR_CODES.INVALID_RECORD,
    );
  }
});

test('disclosure results snapshot caller-owned auxiliary records', () => {
  const mutable = structuredClone(auxiliaryRecord());
  const result = initialResult(DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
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
    () => initialResult(DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
      protectedTarget: 'protected-target',
    }),
    DISCLOSURE_ERROR_CODES.INVALID_RESULT,
  );
  expectCode(
    () => initialResult('QV-DISCLOSURE-UNKNOWN-v1'),
    DISCLOSURE_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  expectCode(
    () => initialResult(DISCLOSURE_PROFILE_IDS.transparentAudit, {
      visiblePaddedSizeClass: 'unexpected-padding',
    }),
    DISCLOSURE_ERROR_CODES.INVALID_RESULT,
  );
  expectCode(
    () => initialResult(DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
      visibleSuite: 'protected target with spaces',
    }),
    DISCLOSURE_ERROR_CODES.INVALID_RESULT,
  );

  const record = auxiliaryRecord();
  expectCode(
    () => initialResult(DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized, {
      auxiliaryDisclosures: Array(
        AUXILIARY_DISCLOSURE_DEVELOPMENT_MAXIMUM + 1,
      ).fill(record),
    }),
    DISCLOSURE_ERROR_CODES.RESOURCE_LIMIT,
  );
});

test('disclosure floor blocks below-floor share counting, reconstruction, and plaintext release', () => {
  const rejected = evaluateDisclosureFloor({
    committedMinimumDisclosureProfileId: DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    observedCarrierProfileId: DISCLOSURE_PROFILE_IDS.transparentAudit,
  });
  assert.deepEqual(rejected, {
    committedMinimumDisclosureFloor: DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    floorSatisfied: 'fail',
    observedCarrierProfile: DISCLOSURE_PROFILE_IDS.transparentAudit,
    plaintextReleaseAllowedByDisclosureFloor: false,
    reconstructionAllowedByDisclosureFloor: false,
    shareCountingAllowedByDisclosureFloor: false,
    status: DISCLOSURE_STATUS,
    transparentDisclosureWarning: 'published-transparent-material-cannot-be-recalled',
  });

  for (const observedCarrierProfileId of Object.values(DISCLOSURE_PROFILE_IDS)) {
    const accepted = evaluateDisclosureFloor({
      committedMinimumDisclosureProfileId: DISCLOSURE_PROFILE_IDS.transparentAudit,
      observedCarrierProfileId,
    });
    assert.equal(accepted.floorSatisfied, 'pass');
    assert.equal(accepted.shareCountingAllowedByDisclosureFloor, true);
  }
});

test('downgrade requirements distinguish local selection from governed authorization but enable neither', () => {
  const base = {
    currentMinimumDisclosureProfileId: DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    requestedMinimumDisclosureProfileId: DISCLOSURE_PROFILE_IDS.transparentAudit,
  };
  const personal = getDisclosureDowngradeRequirements({
    ...base,
    operatingProfileId: OPERATING_PROFILE_IDS.personalBackup,
  });
  assert.equal(personal.decisionType, DISCLOSURE_DOWNGRADE_DECISION_TYPES.local);
  assert.equal(personal.governanceResult, 'not-applicable');
  assert.equal(personal.enabled, false);
  assert.equal(personal.requiresSuccessorState, true);
  assert.equal(personal.inPlaceChangeAllowed, false);
  assert.equal(personal.carrierOnlyChangeAllowed, false);
  assert.equal(personal.requiredMilestone, 'M4');

  for (const operatingProfileId of [
    OPERATING_PROFILE_IDS.auditedArchive,
    OPERATING_PROFILE_IDS.longTermArchive,
  ]) {
    const governed = getDisclosureDowngradeRequirements({
      ...base,
      operatingProfileId,
    });
    assert.equal(governed.decisionType, DISCLOSURE_DOWNGRADE_DECISION_TYPES.governed);
    assert.equal(governed.governanceResult, 'not-evaluated');
    assert.equal(governed.enabled, false);
  }
});

test('same-floor, strengthening, and unknown operating-profile requests fail closed', () => {
  const base = {
    currentMinimumDisclosureProfileId: DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    operatingProfileId: OPERATING_PROFILE_IDS.personalBackup,
    requestedMinimumDisclosureProfileId: DISCLOSURE_PROFILE_IDS.transparentAudit,
  };
  expectCode(
    () => getDisclosureDowngradeRequirements({
      ...base,
      requestedMinimumDisclosureProfileId: base.currentMinimumDisclosureProfileId,
    }),
    DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE,
  );
  expectCode(
    () => getDisclosureDowngradeRequirements({
      ...base,
      currentMinimumDisclosureProfileId: DISCLOSURE_PROFILE_IDS.transparentAudit,
      requestedMinimumDisclosureProfileId: DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    }),
    DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE,
  );
  expectCode(
    () => getDisclosureDowngradeRequirements({
      ...base,
      operatingProfileId: 'QV-OPERATING-UNKNOWN-v1',
    }),
    DISCLOSURE_ERROR_CODES.UNSUPPORTED_OPERATING_PROFILE,
  );
});
