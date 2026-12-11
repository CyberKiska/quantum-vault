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
  PARTICIPANT_SET_MAXIMUM_PARTICIPANTS,
  readParticipantSet,
} from '../../src/core/crypto/archive-objects/participant-set.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/participantSetId.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/participantSetId.kat.json';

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

function cloneSet() {
  return structuredClone(source.source);
}

function read(value = source.source) {
  return readParticipantSet({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof ArchiveObjectError
    && error.code === code
    && !error.message.includes('a1a1')
    && !error.message.includes('secret');
}

function participant(index) {
  const participantId = index.toString(16).padStart(64, '0');
  const digest = (index + 1).toString(16).padStart(128, '0');
  return {
    authenticationKeyRef: {
      digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
      digestValue: digest,
      objectType: 'public-key',
    },
    participantId,
    role: 'custodian',
  };
}

test('ParticipantSet reader matches the source-derived SHA3-512 identity KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'participant-set',
  });
  assert.equal(result.participantCount, 2);
});

test('ParticipantSet remains a disabled roster and establishes no authority claim', () => {
  const result = read();
  assert.deepEqual({
    authorityEstablished: result.authorityEstablished,
    conformingBytesEnabled: result.conformingBytesEnabled,
    deliveryEstablished: result.deliveryEstablished,
    independenceEstablished: result.independenceEstablished,
    keyPossessionEstablished: result.keyPossessionEstablished,
    leafRosterCompletenessEvaluated: result.leafRosterCompletenessEvaluated,
    operationallyEnabled: result.operationallyEnabled,
    productionEligible: result.productionEligible,
    releaseEligible: result.releaseEligible,
    status: result.status,
  }, {
    authorityEstablished: false,
    conformingBytesEnabled: false,
    deliveryEstablished: false,
    independenceEstablished: false,
    keyPossessionEstablished: false,
    leafRosterCompletenessEvaluated: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
});

test('ParticipantSet enforces unsigned-byte participant order and uniqueness', () => {
  const reversed = cloneSet();
  reversed.participants.reverse();
  assert.throws(
    () => read(reversed),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const duplicateParticipant = cloneSet();
  duplicateParticipant.participants[1].participantId =
    duplicateParticipant.participants[0].participantId;
  assert.throws(
    () => read(duplicateParticipant),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const duplicateKey = cloneSet();
  duplicateKey.participants[1].authenticationKeyRef = structuredClone(
    duplicateKey.participants[0].authenticationKeyRef,
  );
  assert.throws(
    () => read(duplicateKey),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});

test('ParticipantSet enforces the one-through-255 roster bound before identity hashing', () => {
  const empty = cloneSet();
  empty.participants = [];
  assert.throws(
    () => read(empty),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const maximum = cloneSet();
  maximum.participants = Array.from(
    { length: PARTICIPANT_SET_MAXIMUM_PARTICIPANTS },
    (_, index) => participant(index),
  );
  assert.equal(read(maximum).participantCount, PARTICIPANT_SET_MAXIMUM_PARTICIPANTS);

  const overMaximum = cloneSet();
  overMaximum.participants = Array.from(
    { length: PARTICIPANT_SET_MAXIMUM_PARTICIPANTS + 1 },
    (_, index) => participant(index),
  );
  assert.throws(
    () => read(overMaximum),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('ParticipantSet rejects closed-shape, role, identifier, and key substitutions', () => {
  const missing = cloneSet();
  delete missing.participantSetProfileId;
  assert.throws(
    () => read(missing),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const extraParticipantField = cloneSet();
  extraParticipantField.participants[0].displayName = 'excluded';
  assert.throws(
    () => read(extraParticipantField),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const wrongRole = cloneSet();
  wrongRole.participants[0].role = 'owner';
  assert.throws(
    () => read(wrongRole),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE),
  );

  const wrongKeyType = cloneSet();
  wrongKeyType.participants[0].authenticationKeyRef.objectType = 'governance-root';
  assert.throws(
    () => read(wrongKeyType),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const uppercaseId = cloneSet();
  uppercaseId.participants[0].participantId = 'A'.repeat(64);
  assert.throws(
    () => read(uppercaseId),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );
});

test('ParticipantSet result owns defensive identity byte snapshots', () => {
  const result = read();
  result.canonicalBytes.fill(0);
  result.identityDigestBytes.fill(0);
  result.identityFrameBytes.fill(0);
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
});
