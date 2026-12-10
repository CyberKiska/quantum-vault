import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { buildV3M2MathKats } from './generate-v3-m2-math-kats.mjs';
import { buildV3M2LocalSpoolKats } from './generate-v3-m2-local-spool-kats.mjs';
import { buildV3M2SealedCarrierContextKats } from './generate-v3-m2-sealed-context-kats.mjs';
import { readJsonStrict } from './lib/strict-json.mjs';

const PROFILE_SHA3_512 =
  'e475c5b905514d31805c857655c64fb64d05d6b9306ceb0a3f8534b1e30bccd651377a5be9369fb6d4198df2c267b5ca5ed00fe50a961317aa07bd22d707c662';
const QVCL_RECORD_READERS_SHA3_512 =
  '1fbe52ddcd1ad9d416bb49114fbd7247695f31db3cea84c21b0c80b8b4228060f07dd796f33bd98bf71667fabcc3d9f8dabee7a791749af2e6f4c139d18eb573';
const QVCL_TRAVERSAL_SHA3_512 =
  '5672a8766cbb8007b92ee801ff1bf6ec0e1ff01f6aff07f03821343124e4fece346d9eb044d9c5c73b3c1d50295e2cc35b021619296db823794ab9d134ecdf6f';
const REPRESENTATION_PATH_PROFILE_SHA3_512 = 'b5d847a54c35c860e08007836234c7cefbc5d9927a9b31ef6fb4ca0799870a4b122d1e4fb8feafe11eaa9cfab0ec7cfb7338df8914db90e46157bbfbd409ab3d';
const QVFR_STANDALONE_VALIDATION_SHA3_512 = 'ec24db961327159be4662b02a2c3a91497e106bac926630e641683b2de4daeb62bfab55e286a6b14e07fa078d2d17a127c8b7333231973c2c0ae576ebac08dce';
const QVIC_STAGE9_FAILURE_PRECEDENCE_SHA3_512 = 'f4bec02fb7b8f3814050466d334b87582e16d8be9fb0707d6833493366f867d88ace504d1c81fc243c017b07323f54f6e5c72765bbb0b3c48998526cad3f4b0e';
const QVIC_STAGE9_JOIN_ORDER_SHA3_512 =
  'e68fd1e6c52e6937b275eabea778653941f099e65946ba797794a32677c3e58b316338d1db271d1519e48add7511e77ebd24a7000561e013182be1284369f7f4';
const RECOVERY_EXECUTION_SHA3_512 = 'a5d19a438c7d4c24484fc1019dd01c406b2b609b25bd0384cc56b7105b93803a69aa7a458756c477fb4b873c4a2e75396a90a8d9a46bcc46bf6467a17a63726d';
const QVCS_KEY_TRIAL_SHA3_512 =
  '802b27ab0141948a77701e58b50f3356c0ee7fa941ab5aa72fb2b8993c8b09e7387a7d4ae98ab7241818b7a719da2038aa848844d3babee4a659a173d186d0c5';
const QVCS_STREAMING_SHA3_512 =
  '97a2250020879f1823c23d2f4a579c13a48f85746377d216608795cfbc9ab2055d6791190737ffd090b390a9cdfa50d41e380940f979523f473a8b8378064183';
const RESULT_TAXONOMY_SHA3_512 =
  'a320d2b0f82d2ed75ba5ce57d3b907465c23828fc107227bd50b6779a50a532650b23efb6d45dab2c8ddad975c803421c163cc466433b404339550ae719a36f9';
const FAILURE_ORDER_SHA3_512 =
  '77c6669dc1e7c632da48bec79ea79434ff77e4a7720a414d08f2f0e5d29a8fbe11347bcf54a33e86e1ff96435c225b3c48b332d85f867ac92eb4d98068dec220';
const RECOVERY_INTENT_SCHEMA_SHA3_512 = '7f6e25f53626a0491529806a5646fd3144b4984109bcd1b9408fabe9be14ca8d71e08d4d86d7fb31ca65f270513e7e5cc6fced6187a627d6c13d950509583030';
const MIB = 1_048_576;
const MAX_PAYLOAD_FRAME = 17_181_311_000;
const QVCL_RECORD_READER_ORDER = Object.freeze([
  'archive-state',
  'custody-ceremony-result',
  'custody-cohort',
  'envelope',
  'participant-set',
  'public-description',
  'recovery-route',
]);
const QVCL_TRAVERSAL_KEYS = Object.freeze([
  'closureProfileId',
  'closureControlObject',
  'snapshotStage',
  'snapshotProfileId',
  'snapshotPredecessor',
  'snapshotControlObject',
  'inventory',
  'criticalRoots',
  'typedReferenceSortKey',
  'typedReferenceOrdering',
  'rootRoleOrdering',
  'recordOrder',
  'recordIdentity',
  'recordCardinality',
  'referenceExtraction',
  'closureIncludedInInventory',
  'forbiddenDependencyObjectTypes',
  'forbiddenDependencyPhase',
  'allowedNonPackageTerminals',
  'transitiveRule',
  'networkMutableLatestAndLocalTrustPins',
]);
const EXPECTED_PUBLIC_RESULTS = Object.freeze({
  beforeAuthorization: 'locked',
  wrongKeyKemTrialGcmPreludePaddingOrAuthenticatedInnerFailure: 'locked-or-corrupt',
  outerUnsupportedGeneration: 'unsupported-generation',
  outerUnsupportedSuite: 'unsupported-suite',
  outerStructuralInvalidity: 'format-invalid',
  resourceExhaustion: 'resource-limit',
  userDenialOrInvalidLocalCandidateSet: 'policy-ineligible',
  cancellation: 'cancelled',
  carrierIndependentProviderPreflightFailure: 'provider-failure',
  carrierDependentProviderFailure: 'locked-or-corrupt',
});
const PUBLIC_RESULT_OWNER_ADRS = Object.freeze({
  cancelled: '008',
  'format-invalid': '009',
  locked: '004',
  'locked-or-corrupt': '004',
  'policy-ineligible': '009',
  'provider-failure': '014',
  'resource-limit': '008',
  'staging-failed': '012',
  unanchored: '000',
  'unsupported-generation': '001',
  'unsupported-suite': '009',
});
const QVCT_PREFLIGHT_CALL_COUNTS = Object.freeze({
  'random-bytes': 1,
  'kmac256-l256': 5,
  'kmac256-l64': 1,
  'aes-256-kw-unwrap-32': 1,
  'aes-256-gcm-encrypt': 1,
  'aes-256-gcm-decrypt': 2,
});
const QVCS_PREFLIGHT_CALL_COUNTS = Object.freeze({
  'random-bytes': 1,
  'ml-kem-1024-seed-expand': 1,
  'ml-kem-1024-encapsulate': 1,
  'ml-kem-1024-decapsulate': 1,
  'kmac256-l256': 9,
  'kmac256-l64': 2,
  'aes-256-kw-unwrap-32': 1,
  'aes-256-gcm-encrypt': 1,
  'aes-256-gcm-decrypt': 3,
});
const QVCL_HEADER_FIELDS = Object.freeze([
  { offset: 0, bytes: 4, name: 'magic', encoding: 'ASCII', value: 'QVCL' },
  { offset: 4, bytes: 2, name: 'formatGeneration', encoding: 'UINT16_BE', value: 3 },
  { offset: 6, bytes: 2, name: 'flags', encoding: 'UINT16_BE', value: 0 },
  { offset: 8, bytes: 4, name: 'closureLength', encoding: 'UINT32_BE' },
  { offset: 12, bytes: 4, name: 'snapshotLength', encoding: 'UINT32_BE' },
  { offset: 16, bytes: 4, name: 'recordCount', encoding: 'UINT32_BE' },
  { offset: 20, bytes: 8, name: 'recordAreaLength', encoding: 'UINT64_BE' },
]);
const QVCL_BODY_ORDER = Object.freeze([
  'canonicalRecoveryClosure[closureLength]',
  'canonicalArchivePackageSnapshot[snapshotLength]',
  'for each snapshot.inventory reference in order: UINT64_BE(objectLength) || exactObjectBytes[objectLength]',
]);
const QVIC_HEADER_FIELDS = Object.freeze([
  { offset: 0, bytes: 4, name: 'magic', encoding: 'ASCII', value: 'QVIC' },
  { offset: 4, bytes: 2, name: 'formatGeneration', encoding: 'UINT16_BE', value: 3 },
  { offset: 6, bytes: 2, name: 'flags', encoding: 'UINT16_BE', value: 0 },
  { offset: 8, bytes: 4, name: 'descriptorLength', encoding: 'UINT32_BE' },
  { offset: 12, bytes: 2, name: 'shareLength', encoding: 'UINT16_BE', value: 41 },
  { offset: 14, bytes: 2, name: 'reserved', encoding: 'UINT16_BE', value: 0 },
  { offset: 16, bytes: 8, name: 'closureCarrierLength', encoding: 'UINT64_BE' },
  { offset: 24, bytes: 8, name: 'fragmentLength', encoding: 'UINT64_BE' },
]);
const QVIC_BODY_ORDER = Object.freeze([
  'canonicalInnerCapsuleDescriptor[descriptorLength]',
  'QVSH[shareLength]',
  'QVCL[closureCarrierLength]',
  'QVFR[fragmentLength]',
]);
const QVIC_STAGE9_PRECEDENCE_RESULTS = Object.freeze([
  'format-invalid', 'fixity-failed', 'context-mismatch', 'per-subcheck',
]);
const QVIC_STAGE9_SUBCHECK_RESULTS = Object.freeze([
  ['fixity-failed'],
  ['fixity-failed'],
  ['context-mismatch', 'context-mismatch'],
  ['context-mismatch'],
  ['context-mismatch'],
  ['context-mismatch', 'context-mismatch'],
  ['context-mismatch', 'context-mismatch'],
  ['context-mismatch'],
  ['context-mismatch'],
  ['context-mismatch'],
  ['context-mismatch'],
  ['context-mismatch', 'context-mismatch', 'policy-ineligible'],
  Array(6).fill('context-mismatch'),
  Array(4).fill('context-mismatch'),
  Array(3).fill('context-mismatch'),
  Array(3).fill('context-mismatch'),
  ['context-mismatch', 'context-mismatch'],
  ['context-mismatch', 'context-mismatch'],
  ['context-mismatch', 'context-mismatch'],
  ['fixity-failed', 'fixity-failed', 'fixity-failed', 'fixity-failed'],
]);
const STAGE11_SUBCHECK_RESULTS = Object.freeze([
  ['context-mismatch', 'context-mismatch'],
  ['insufficient-fragment-coverage', 'insufficient-share-coverage'],
  ['fixity-failed', 'fixity-failed'],
  ['resource-limit', 'format-invalid', 'unsupported-suite', 'context-mismatch', 'fixity-failed', 'context-mismatch', 'context-mismatch'],
  ['fixity-failed'],
  ['slot-authentication-failed'],
  ['slot-authentication-failed'],
  ['payload-authentication-failed'],
  ['payload-authentication-failed', 'resource-limit', 'format-invalid', 'fixity-failed', 'fixity-failed', 'staging-failed'],
]);
const STAGE11_NAMES = Object.freeze([
  'same-context-aggregation-and-deduplication',
  'coverage-counts-before-secret-work',
  'fragment-reconstruction',
  'payload-frame-preflight-identity-and-context',
  'share-reconstruction',
  'threshold-slot-open',
  'complete-slot-set-authentication',
  'payload-record-authentication',
  'representation-validation-and-staging',
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assertOrderedSubchecks(entries, expectedResults, label) {
  assert(entries.length === expectedResults.length
    && entries.every((entry, index) => entry.order === index + 1),
  `${label} outer order mismatch`);
  for (let index = 0; index < entries.length; index += 1) {
    const subchecks = entries[index].subchecks;
    assert(Array.isArray(subchecks)
      && subchecks.length === expectedResults[index].length
      && subchecks.every((entry, subindex) => entry.suborder === subindex + 1)
      && sameJson(subchecks.map(({ failureResult }) => failureResult), expectedResults[index]),
    `${label} subcheck order or failure-result mismatch at ${index + 1}`);
  }
}

function combinations(values, size, start = 0, prefix = [], output = []) {
  if (prefix.length === size) {
    output.push(prefix);
    return output;
  }
  for (let index = start; index <= values.length - (size - prefix.length); index += 1) {
    combinations(values, size, index + 1, [...prefix, values[index]], output);
  }
  return output;
}

function gfMultiply(left, right, reduction) {
  let a = left;
  let b = right;
  let result = 0;
  for (let bit = 0; bit < 8; bit += 1) {
    if ((b & 1) !== 0) result ^= a;
    const high = a & 0x80;
    a = (a << 1) & 0xff;
    if (high !== 0) a ^= reduction;
    b >>>= 1;
  }
  return result;
}

function gfPower(value, exponent, reduction) {
  let base = value;
  let power = exponent;
  let result = 1;
  while (power > 0) {
    if ((power & 1) !== 0) result = gfMultiply(result, base, reduction);
    base = gfMultiply(base, base, reduction);
    power = Math.floor(power / 2);
  }
  return result;
}

function invertMatrix(input, reduction) {
  const size = input.length;
  const rows = input.map((row, rowIndex) => [
    ...row,
    ...Array.from({ length: size }, (_, columnIndex) => Number(rowIndex === columnIndex)),
  ]);
  for (let column = 0; column < size; column += 1) {
    let pivot = column;
    while (pivot < size && rows[pivot][column] === 0) pivot += 1;
    assert(pivot < size, 'KAT decoding matrix is singular');
    [rows[column], rows[pivot]] = [rows[pivot], rows[column]];
    const pivotInverse = gfPower(rows[column][column], 254, reduction);
    for (let index = 0; index < 2 * size; index += 1) {
      rows[column][index] = gfMultiply(rows[column][index], pivotInverse, reduction);
    }
    for (let row = 0; row < size; row += 1) {
      if (row === column) continue;
      const factor = rows[row][column];
      if (factor === 0) continue;
      for (let index = 0; index < 2 * size; index += 1) {
        rows[row][index] ^= gfMultiply(factor, rows[column][index], reduction);
      }
    }
  }
  return rows.map((row) => row.slice(size));
}

function interpolateSharesAt(shares, coordinate) {
  const output = Buffer.alloc(32);
  for (let byteIndex = 0; byteIndex < output.byteLength; byteIndex += 1) {
    for (let shareIndex = 0; shareIndex < shares.length; shareIndex += 1) {
      let basis = 1;
      const current = shares[shareIndex];
      for (let otherIndex = 0; otherIndex < shares.length; otherIndex += 1) {
        if (shareIndex === otherIndex) continue;
        const other = shares[otherIndex];
        basis = gfMultiply(
          basis,
          gfMultiply(
            coordinate ^ other.coordinate,
            gfPower(current.coordinate ^ other.coordinate, 254, 0x1b),
            0x1b,
          ),
          0x1b,
        );
      }
      output[byteIndex] ^= gfMultiply(current.evaluations[byteIndex], basis, 0x1b);
    }
  }
  return output;
}

function decodeFragmentSubset(vector, fragmentIndices) {
  const generator = vector.generatorMatrixHexRows.map((row) => [...Buffer.from(row, 'hex')]);
  const selected = generator.map((row) => fragmentIndices.map((index) => row[index]));
  const decodingMatrix = invertMatrix(selected, 0x1d);
  const bodies = vector.fragments.map(({ frameHex }) => Buffer.from(frameHex, 'hex').subarray(36));
  const padded = Buffer.alloc(vector.blockCount * vector.recoveryCount * vector.sourceSymbolBytes);
  for (let block = 0; block < vector.blockCount; block += 1) {
    for (let offset = 0; offset < vector.sourceSymbolBytes; offset += 1) {
      const received = fragmentIndices.map((index) => bodies[index][block * vector.sourceSymbolBytes + offset]);
      for (let sourceIndex = 0; sourceIndex < vector.recoveryCount; sourceIndex += 1) {
        padded[((block * vector.recoveryCount) + sourceIndex) * vector.sourceSymbolBytes + offset]
          = received.reduce((value, element, index) => value ^ gfMultiply(
            element,
            decodingMatrix[index][sourceIndex],
            0x1d,
          ), 0);
      }
    }
  }
  return { decodingMatrix, padded };
}

function sha3_512(value) {
  return createHash('sha3-512').update(value).digest('hex');
}

function canonicalSha3_512(value) {
  return sha3_512(canonicalizeJsonToBytes(value));
}

function projectKeys(value, keys) {
  return Object.fromEntries(keys.map((key) => [key, value[key]]));
}

function assertHeader(header, expectedBytes, label) {
  assert(header?.fixedBytes === expectedBytes, `${label} fixed size mismatch`);
  let offset = 0;
  for (const field of header.fields) {
    assert(Number.isSafeInteger(field.offset) && field.offset === offset, `${label}.${field.name} offset mismatch`);
    assert(Number.isSafeInteger(field.bytes) && field.bytes > 0, `${label}.${field.name} width mismatch`);
    offset += field.bytes;
  }
  assert(offset === expectedBytes, `${label} field widths do not cover the fixed header`);
}

function assertExactHeaderFields(header, expectedFields, label) {
  assert(header.fields.length === expectedFields.length, `${label} header field order mismatch`);
  for (const [index, expected] of expectedFields.entries()) {
    const actual = header.fields[index];
    assert(sameJson(Object.keys(actual).sort(), Object.keys(expected).sort())
      && Object.entries(expected).every(([name, value]) => actual[name] === value),
    `${label} header field order mismatch`);
  }
}

function assertProposedDisabled(profile) {
  assert(profile.format === 'quantum-vault-v3-m2-wire-profile-registry/v1', 'M2 profile format mismatch');
  assert(profile.status === 'proposed-disabled', 'M2 profile must remain proposed-disabled');
  assert(profile.formatGeneration === 3, 'M2 format generation mismatch');
  for (const flag of ['conformingBytesEnabled', 'providerOperationsEnabled', 'plaintextReleaseEnabled']) {
    assert(profile[flag] === false, `M2 profile must keep ${flag} false`);
  }
  assert(profile.integerEncoding === 'unsigned-big-endian', 'M2 integer encoding mismatch');
  assert(profile.unknownFlagsPolicy === 'reject' && profile.trailingBytesPolicy === 'reject', 'M2 parser must reject unknown flags and trailing bytes');
  for (const standard of [
    'NIST-FIPS-202-final-2015-08-04',
    'NIST-FIPS-203-final-2024-08-13',
    'NIST-SP-800-38D-final-2007-11-28',
    'NIST-SP-800-38F-final-2012-12-13',
    'NIST-SP-800-185-final-2016-12-22',
    'RFC-5510-2009-04',
    'RFC-5958-2010-08',
    'RFC-8785-2020-06',
    'RFC-9162-2021-12',
    'RFC-9935-2026-03',
  ]) assert(profile.standards.includes(standard), `M2 standards inventory omits ${standard}`);
}

function verifyRepresentation(profile, schema) {
  const representation = profile.representation;
  assert(representation.profileId === 'QV-PRIVATE-REPRESENTATION-v1', 'representation profile mismatch');
  assertHeader(representation.header, 24, 'QVRP');
  assert(representation.header.fields[0].value === 'QVRP', 'QVRP magic mismatch');
  assert(representation.limits.minimumEntries === 1 && representation.limits.maximumEntries === 4096, 'QVRP entry bounds mismatch');
  assert(representation.limits.manifestMaximumBytes === MIB - 24, 'QVRP manifest bound must include the fixed header');
  assert(representation.limits.headerAndManifestMaximumBytes === MIB, 'QVRP control-region bound mismatch');
  assert(representation.limits.streamMaximumBytes === 16 * 1024 * 1024 * 1024, 'QVRP stream bound mismatch');
  assert(representation.entryIdentity.purposeId === 'representation-entry-id/v1', 'representation-entry purpose mismatch');
  assert(sameJson(representation.entryIdentity.fields.map(({ id, type }) => ({ id, type })), [
    { id: 1, type: 'ASCII_ID' },
    { id: 2, type: 'UINT64' },
    { id: 3, type: 'OCTETS' },
  ]), 'representation-entry field table mismatch');
  assert(representation.manifestSalt.bytes === 32
    && representation.manifestSalt.generation.includes('fresh qualified CSPRNG')
    && representation.manifestSalt.reuse.includes('forbidden'),
  'representation manifest salt generation contract mismatch');
  assert(representation.pathProfile.normalization === 'none'
    && representation.pathProfile.characterSet === 'portable-ASCII-subset-without-whitespace'
    && representation.pathProfile.rejectAsciiCaseFoldDuplicates === true
    && representation.pathProfile.rejectWhitespace === true
    && representation.pathProfile.rejectAncestorDescendantCollisions === true
    && representation.pathProfile.asciiCaseFold.includes('0x41 through 0x5a')
    && representation.pathProfile.prefixCollisionRule.includes('exact-byte and asciiCaseFold prefix tries')
    && canonicalSha3_512(representation.pathProfile) === REPRESENTATION_PATH_PROFILE_SHA3_512,
  'representation path portability contract mismatch');
  assert(schema.properties.entries.minItems === 1 && schema.properties.entries.maxItems === 4096, 'representation manifest schema entry bounds mismatch');
  assert(schema.properties.entries.items.$ref === '#/$defs/entry', 'representation entry schema reference mismatch');
  assert(schema.$defs.entry.properties.logicalName.maxLength === 1024, 'representation logical-name schema bound mismatch');
  assert(schema.$defs.entry.properties.digest.allOf[1].properties.objectType.const === 'representation-entry', 'representation entry digest type mismatch');
}

function verifyShamir(profile, kats) {
  const shamir = profile.shamir;
  assert(shamir.profileId === 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1', 'QVSH profile mismatch');
  assert(shamir.field.modulus === '0x11b' && shamir.field.logTableOrGeneratorNormative === false, 'QVSH field mismatch');
  assert(shamir.parameters.invariant === '2 <= threshold < shareCount <= 255', 'QVSH threshold geometry mismatch');
  assert(shamir.dealer.coefficientSampling.includes('including zero'), 'QVSH must permit zero coefficients');
  assert(shamir.dealer.honestDealerSelfCheck.includes('recompute every QVSH')
    && shamir.dealer.honestDealerSelfCheck.includes('reconstruct the exact padded QVPL source')
    && shamir.dealer.honestDealerSelfCheck.includes('re-encode that reconstructed source and compare every produced QVFR')
    && shamir.dealer.honestDealerSelfCheck.includes('open the unique threshold slot')
    && shamir.dealer.honestDealerSelfCheck.includes('authenticate the complete canonical slot-set tag')
    && shamir.dealer.honestDealerSelfCheck.includes('authenticate every QVPL record')
    && shamir.dealer.honestDealerSelfCheck.includes('strictly parse the complete QVRP')
    && shamir.dealer.honestDealerSelfCheck.includes('sole internal QVRP manifest commitment to payload-header and state joins')
    && shamir.dealer.honestDealerSelfCheck.includes('rolls back the complete creation transaction before any output commit')
    && shamir.dealer.selfCheckClaim.includes('not a malicious-dealer proof or VSS'),
  'QVSH honest-dealer end-to-end self-check contract mismatch');
  assert(shamir.reconstruction.interpolationFormula.includes('inverse(x_i XOR x_m)')
    && shamir.reconstruction.interpolationFormula.includes('p_b(0)'),
  'QVSH interpolation formula mismatch');
  assert(shamir.reconstruction.extraShareWorkSchedule.includes('increasing coordinate order without early exit')
    && shamir.reconstruction.extraShareWorkSchedule.includes('32*extraShareCount byte comparisons')
    && shamir.reconstruction.extraShareWorkSchedule.includes('no mismatch coordinate'),
  'QVSH all-extra deterministic work schedule mismatch');
  assertHeader(shamir.wire, 41, 'QVSH');
  assert(shamir.wire.fields[0].value === 'QVSH' && shamir.wire.fields.at(-1).bytes === 32, 'QVSH wire mismatch');
  const expectedMultiplicationInputs = [[0, 255], [1, 255], [2, 128], [3, 87], [83, 202], [255, 255]];
  assert(sameJson(
    kats.shamir.fieldMultiplications.map(({ left, right }) => [left, right]),
    expectedMultiplicationInputs,
  ), 'QVSH multiplication boundary inventory mismatch');
  for (const entry of kats.shamir.fieldMultiplications) {
    assert(gfMultiply(entry.left, entry.right, 0x1b) === entry.result, 'QVSH multiplication KAT mismatch');
  }
  const inverseCases = kats.shamir.fieldInverseCases;
  assert(inverseCases[0].value === 0
    && inverseCases[0].outcome === 'error-zero-has-no-inverse',
  'QVSH zero-inverse boundary mismatch');
  for (const entry of inverseCases.slice(1)) {
    assert(entry.outcome === 'value'
      && entry.product === 1
      && gfMultiply(entry.value, entry.inverse, 0x1b) === 1,
    'QVSH inverse KAT mismatch');
  }
  const expectedCases = [
    ['threshold-2-share-count-3', 2, 3],
    ['threshold-3-share-count-5', 3, 5],
  ];
  assert(kats.shamir.qvshCases.length === expectedCases.length, 'QVSH KAT case count mismatch');
  for (const [caseId, threshold, shareCount] of expectedCases) {
    const vector = kats.shamir.qvshCases.find((entry) => entry.caseId === caseId);
    assert(vector
      && vector.threshold === threshold
      && vector.shareCount === shareCount
      && vector.shares.length === shareCount
      && vector.coefficientRowsHex.length === threshold - 1,
    `QVSH ${caseId} geometry mismatch`);
    const decodedShares = vector.shares.map((share) => {
      const bytes = Buffer.from(share.wireHex, 'hex');
      assert(bytes.byteLength === 41, `QVSH ${caseId} width mismatch`);
      assert(bytes.subarray(0, 4).toString('ascii') === 'QVSH', `QVSH ${caseId} magic mismatch`);
      assert(bytes.readUInt16BE(4) === 1 && bytes.readUInt16BE(6) === 0, `QVSH ${caseId} version/flags mismatch`);
      assert(bytes[8] === share.coordinate, `QVSH ${caseId} coordinate mismatch`);
      assert(bytes.subarray(9).toString('hex') === share.evaluationsHex, `QVSH ${caseId} evaluation mismatch`);
      return { coordinate: share.coordinate, evaluations: bytes.subarray(9) };
    });
    if (threshold === 3) {
      assert(vector.coefficientRowsHex.some((row) => Buffer.from(row, 'hex').includes(0)),
        'QVSH 3-of-5 coefficients must exercise the permitted zero boundary');
    }
    const expectedSubsets = combinations(decodedShares, threshold)
      .map((subset) => subset.map(({ coordinate }) => coordinate).join(','));
    assert(vector.recoverySubsets.length === expectedSubsets.length, `QVSH ${caseId} subset count mismatch`);
    assert(sameJson(
      vector.recoverySubsets.map(({ coordinates }) => coordinates.join(',')),
      expectedSubsets,
    ), `QVSH ${caseId} subset inventory mismatch`);
    for (const subset of vector.recoverySubsets) {
      const selected = subset.coordinates.map((coordinate) => (
        decodedShares.find((share) => share.coordinate === coordinate)
      ));
      const recovered = interpolateSharesAt(selected, 0).toString('hex');
      assert(recovered === vector.secretHex
        && subset.recoveredSecretHex === vector.secretHex,
      `QVSH ${caseId} subset recovery mismatch`);
    }
    const basis = decodedShares.slice(0, threshold);
    for (const extra of decodedShares.slice(threshold)) {
      assert(interpolateSharesAt(basis, extra.coordinate).equals(extra.evaluations),
        `QVSH ${caseId} extra-share consistency mismatch`);
    }
    const duplicate = vector.duplicateIdenticalExtra;
    assert(duplicate.disposition === 'accept-count-once-after-byte-identical-check'
      && duplicate.inputCoordinates.length === shareCount + 1
      && duplicate.inputCoordinates.at(-1) === duplicate.duplicateCoordinate
      && sameJson(duplicate.uniqueCoordinates, decodedShares.map(({ coordinate }) => coordinate))
      && duplicate.duplicateWireHex === vector.shares.at(-1).wireHex
      && duplicate.recoveredSecretHex === vector.secretHex,
    `QVSH ${caseId} identical-duplicate behavior mismatch`);
  }
}

function verifyErasure(profile, kats) {
  const erasure = profile.erasure;
  assert(erasure.profileId === 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1', 'QVFR profile mismatch');
  assert(erasure.field.modulus === '0x11d'
    && erasure.field.primitiveElement === '0x02'
    && erasure.field.zeroInverse === 'error'
    && erasure.field.nonzeroInverse === 'a^254',
  'QVFR field mismatch');
  assert(erasure.matrix.systematicGenerator === 'G=inverse(V[:,0..k-1]) * V[:,0..n-1]', 'RFC 5510 generator mismatch');
  assert(erasure.matrix.scope.includes('not FEC Encoding ID 5'), 'QVFR must not claim RFC 5510 transport framing compatibility');
  assert(erasure.parameters.invariant === '2 <= recoveryCount < fragmentCount <= 255', 'QVFR geometry mismatch');
  assertHeader(erasure.wire, 36, 'QVFR');
  assert(erasure.wire.fields[0].value === 'QVFR' && erasure.wire.fields[5].name === 'recoveryCount', 'QVFR header mismatch');
  assert(erasure.standaloneValidationOrder.length === 5
    && erasure.standaloneValidationOrder.every((entry, index) => entry.order === index + 1)
    && canonicalSha3_512(erasure.standaloneValidationOrder) === QVFR_STANDALONE_VALIDATION_SHA3_512,
  'QVFR standalone validation order mismatch');
  const maximumBlocks = Math.ceil(MAX_PAYLOAD_FRAME / (2 * 4096));
  const maximumBody = maximumBlocks * 4096;
  assert(maximumBlocks === 2_097_329, 'QVFR maximum block count calculation changed');
  assert(erasure.limits.blockCountMaximum === maximumBlocks, 'QVFR maximum block count mismatch');
  assert(erasure.limits.fragmentBodyMaximumBytes === maximumBody, 'QVFR body maximum mismatch');
  assert(erasure.limits.fragmentMaximumBytes === 36 + maximumBody, 'QVFR total maximum mismatch');
  assert(erasure.workProfile.formula === 'workUnits=blockCount*4096*k*n+2*k^3 where k=recoveryCount and n=the authenticated distinct same-context fragment count after deduplication'
    && erasure.workProfile.profileTheoreticalMaximumWorkUnits === 4_381_523_161_938
    && erasure.workProfile.cancellationObservationMaximumWorkUnits === MIB
    && erasure.workProfile.enablementRule.includes('substantially lower local maximumRsWorkUnits'),
  'QVFR bounded-work contract mismatch');
  assert(erasure.decoder.extraFragmentWorkSchedule.includes('increasing fragmentIndex order without early exit')
    && erasure.decoder.extraFragmentWorkSchedule.includes('irreversible mismatch accumulator')
    && erasure.decoder.extraFragmentWorkSchedule.includes('no mismatch index'),
  'QVFR all-extra deterministic work schedule mismatch');
  assert(sameJson(kats.erasure.generatorK2N3HexRows, ['010002', '000103']), 'RFC 5510 k=2,n=3 matrix KAT mismatch');
  assert(sameJson(kats.erasure.generatorK3N5HexRows, ['0100000838', '0001000e22', '000001071b']), 'RFC 5510 k=3,n=5 matrix KAT mismatch');
  const expectedMultiplicationInputs = [[0, 255], [1, 255], [2, 128], [3, 87], [83, 202], [255, 255]];
  assert(sameJson(
    kats.erasure.fieldMultiplications.map(({ left, right }) => [left, right]),
    expectedMultiplicationInputs,
  ), 'QVFR multiplication boundary inventory mismatch');
  for (const entry of kats.erasure.fieldMultiplications) {
    assert(gfMultiply(entry.left, entry.right, 0x1d) === entry.result, 'QVFR multiplication KAT mismatch');
  }
  const highIndex = kats.erasure.vandermondeHighIndexBoundary;
  assert(highIndex.row === 253
    && highIndex.column === 254
    && highIndex.unreducedExponent === 64_262
    && highIndex.reducedExponent === 2
    && highIndex.value === 0x04
    && gfPower(2, highIndex.unreducedExponent, 0x1d) === 0x04,
  'RFC 5510 high-index Vandermonde boundary mismatch');
  const inverseCases = kats.erasure.fieldInverseCases;
  assert(inverseCases[0].value === 0
    && inverseCases[0].outcome === 'error-zero-has-no-inverse',
  'QVFR zero-inverse boundary mismatch');
  for (const entry of inverseCases.slice(1)) {
    assert(entry.outcome === 'value'
      && entry.product === 1
      && gfMultiply(entry.value, entry.inverse, 0x1d) === 1,
    'QVFR inverse KAT mismatch');
  }
  const expectedGeometries = [
    [2, 3, kats.erasure.generatorK2N3HexRows],
    [3, 5, kats.erasure.generatorK3N5HexRows],
  ];
  const expectedResidues = new Map([
    ['mod-zero', (sourceBlockBytes) => ({ length: sourceBlockBytes, residue: 0 })],
    ['mod-one', (sourceBlockBytes) => ({ length: sourceBlockBytes + 1, residue: 1 })],
    ['mod-last-byte', (sourceBlockBytes) => ({
      length: (2 * sourceBlockBytes) - 1,
      residue: sourceBlockBytes - 1,
    })],
  ]);
  assert(kats.erasure.qvfrCases.length === 6, 'QVFR KAT case count mismatch');
  for (const [recoveryCount, fragmentCount, expectedGenerator] of expectedGeometries) {
    const geometryCases = kats.erasure.qvfrCases.filter((entry) => (
      entry.recoveryCount === recoveryCount && entry.fragmentCount === fragmentCount
    ));
    assert(geometryCases.length === 3, `QVFR k=${recoveryCount},n=${fragmentCount} residue inventory mismatch`);
    for (const vector of geometryCases) {
      const expected = expectedResidues.get(vector.residueClass)?.(vector.sourceBlockBytes);
      assert(expected
        && vector.sourceBlockBytes === recoveryCount * 4096
        && vector.originalLength === expected.length
        && vector.originalLengthModSourceBlockBytes === expected.residue
        && sameJson(vector.generatorMatrixHexRows, expectedGenerator),
      `QVFR ${vector.caseId} geometry/residue mismatch`);
      const source = Buffer.from(vector.originalHex, 'hex');
      assert(source.byteLength === vector.originalLength
        && sha3_512(source) === vector.sourceSha3_512,
      `QVFR ${vector.caseId} source mismatch`);
      for (const fragment of vector.fragments) {
        const frame = Buffer.from(fragment.frameHex, 'hex');
        assert(frame.byteLength === 36 + (vector.blockCount * 4096), `QVFR ${vector.caseId} frame length mismatch`);
        assert(frame.subarray(0, 4).toString('ascii') === 'QVFR', `QVFR ${vector.caseId} magic mismatch`);
        assert(frame.readUInt16BE(4) === 1
          && frame.readUInt16BE(6) === 0
          && frame.readUInt16BE(8) === 1,
        `QVFR ${vector.caseId} version/flags/codec mismatch`);
        assert(frame[10] === fragment.fragmentIndex
          && frame[11] === recoveryCount
          && frame[12] === fragmentCount
          && frame[13] === 8
          && frame.readUInt16BE(14) === 0
          && frame.readUInt32BE(16) === 4096
          && frame.readBigUInt64BE(20) === BigInt(vector.originalLength)
          && frame.readBigUInt64BE(28) === BigInt(vector.blockCount),
        `QVFR ${vector.caseId} header mismatch`);
        assert(sha3_512(frame) === fragment.frameSha3_512, `QVFR ${vector.caseId} frame digest mismatch`);
        assert(sha3_512(frame.subarray(36)) === fragment.bodySha3_512, `QVFR ${vector.caseId} body digest mismatch`);
      }
      const expectedSubsets = combinations(
        Array.from({ length: fragmentCount }, (_, index) => index),
        recoveryCount,
      ).map((indices) => indices.join(','));
      assert(sameJson(
        vector.recoverySubsets.map(({ fragmentIndices }) => fragmentIndices.join(',')),
        expectedSubsets,
      ), `QVFR ${vector.caseId} recovery-subset inventory mismatch`);
      for (const subset of vector.recoverySubsets) {
        const { decodingMatrix, padded } = decodeFragmentSubset(vector, subset.fragmentIndices);
        assert(sameJson(
          decodingMatrix.map((row) => Buffer.from(row).toString('hex')),
          subset.decodingMatrixHexRows,
        ), `QVFR ${vector.caseId} decoding matrix mismatch`);
        assert(sha3_512(padded) === vector.paddedSourceSha3_512
          && subset.recoveredPaddedSha3_512 === vector.paddedSourceSha3_512,
        `QVFR ${vector.caseId} padded reconstruction mismatch`);
        const recovered = padded.subarray(0, vector.originalLength);
        const virtualTail = padded.subarray(vector.originalLength);
        assert(sha3_512(recovered) === vector.sourceSha3_512
          && subset.recoveredOriginalSha3_512 === vector.sourceSha3_512
          && subset.virtualTailBytes === vector.virtualPaddingBytes
          && subset.virtualTailAllZero === true
          && virtualTail.every((value) => value === 0),
        `QVFR ${vector.caseId} source/tail reconstruction mismatch`);
      }
    }
  }
}

function verifyClosureAndCapsule(profile, descriptorSchema, merkleLeafSchema, preimageSourceRegistry) {
  const closure = profile.closureCarrier;
  assertHeader(closure.header, 28, 'QVCL');
  assertExactHeaderFields(closure.header, QVCL_HEADER_FIELDS, 'QVCL');
  assert(sameJson(closure.bodyOrder, QVCL_BODY_ORDER), 'QVCL body order mismatch');
  const packageRules = closure.packageRules;
  assert(sameJson(
    Object.keys(packageRules).sort(),
    [...QVCL_TRAVERSAL_KEYS, 'recordReaders'].sort(),
  ), 'QVCL package-rule member set mismatch');
  assert(sameJson(
    packageRules.recordReaders.map(({ objectType }) => objectType),
    QVCL_RECORD_READER_ORDER,
  ) && canonicalSha3_512(packageRules.recordReaders) === QVCL_RECORD_READERS_SHA3_512,
  'QVCL closed record-reader table mismatch');
  assert(preimageSourceRegistry.format === 'quantum-vault-v3-preimage-source-registry/v1'
    && Array.isArray(preimageSourceRegistry.entries),
  'QVCL semantic-validator source registry mismatch');
  const preimageSources = new Map(preimageSourceRegistry.entries.map((entry) => [entry.preimageId, entry]));
  assert(preimageSources.size === preimageSourceRegistry.entries.length,
    'QVCL semantic-validator source registry contains duplicate IDs');
  for (const reader of packageRules.recordReaders) {
    const binding = reader.semanticValidator;
    const entry = preimageSources.get(reader.preimageId);
    assert(binding?.registryPath === 'docs/schema/v3/preimage-sources/registry.json'
      && binding.preimageId === reader.preimageId
      && binding.semanticValidatorId === entry?.semanticValidator
      && /^[0-9a-f]{128}$/.test(binding.entrySha3_512)
      && canonicalSha3_512(entry) === binding.entrySha3_512,
    `QVCL ${reader.objectType} semantic-validator registry binding mismatch`);
  }
  const envelopeReader = packageRules.recordReaders.find(({ objectType }) => objectType === 'envelope');
  assert(sameJson(envelopeReader.referencePaths, ['/manifest/payloadRef', '/manifest/slots/*'])
    && envelopeReader.referenceTraversal.includes('recipientAcceptanceKeyRef then recipientKeyRef'),
  'QVCL envelope per-slot reference traversal mismatch');
  assert(canonicalSha3_512(projectKeys(packageRules, QVCL_TRAVERSAL_KEYS))
    === QVCL_TRAVERSAL_SHA3_512,
  'QVCL comparator and traversal contract mismatch');
  assert(packageRules.transitiveRule.includes('seed breadth-first traversal only from those roots')
    && packageRules.transitiveRule.includes('visitedInventory exactly equals snapshot.inventory exactly equals closure.dependencies')
    && packageRules.transitiveRule.includes('same complete inventory edge set')
    && packageRules.transitiveRule.includes('without requiring bytes'),
  'QVCL root-seeded closed traversal contract mismatch');
  const maximumArea = closure.limits.aggregateObjectBytesMaximum
    + (closure.limits.recordMaximumCount * closure.limits.recordLengthPrefixBytes);
  assert(closure.limits.recordMaximumCount + 2 === closure.limits.verificationObjectMaximumCount, 'QVCL object count must include closure and snapshot');
  assert(closure.limits.objectMaximumBytes === 1_048_588,
    'QVCL object maximum must carry the exact maximum QVEN frame');
  assert(maximumArea === closure.limits.recordAreaMaximumBytes, 'QVCL record area maximum mismatch');
  assert(closure.limits.headerClosureAndSnapshotMaximumBytes + maximumArea === closure.limits.carrierMaximumBytes, 'QVCL maximum mismatch');
  assert(closure.packageRules.inventory === 'exactly-equal-to-closure.dependencies', 'QVCL inventory join mismatch');
  assert(closure.packageRules.closureIncludedInInventory === false, 'QVCL closure must not self-enter inventory');
  assert(closure.packageRules.forbiddenDependencyObjectTypes.includes('recovery-closure'), 'QVCL must prohibit a closure cycle');
  assert(sameJson(closure.packageRules.forbiddenDependencyObjectTypes,
    ['archive-package-snapshot', 'recovery-closure', 'representation-entry', 'representation-manifest'])
    && closure.packageRules.forbiddenDependencyPhase.startsWith('standalone-framing: ')
    && closure.packageRules.forbiddenDependencyPhase.includes('as format-invalid'),
  'QVCL forbidden closure dependencies must be refused as format-invalid at standalone framing');
  assert(closure.packageRules.recordIdentity.includes('recompute')
    && closure.packageRules.recordCardinality.includes('one and only one'),
  'QVCL must bind every exact record to one inventory reference');

  const capsule = profile.innerCapsule;
  assertHeader(capsule.header, 32, 'QVIC');
  assertExactHeaderFields(capsule.header, QVIC_HEADER_FIELDS, 'QVIC');
  assert(sameJson(capsule.bodyOrder, QVIC_BODY_ORDER), 'QVIC body order mismatch');
  assert(capsule.stage9FailurePrecedence.length === 4
    && capsule.stage9FailurePrecedence.every((entry, index) => entry.order === index + 1)
    && sameJson(capsule.stage9FailurePrecedence.map(({ failureResult }) => failureResult), QVIC_STAGE9_PRECEDENCE_RESULTS)
    && canonicalSha3_512(capsule.stage9FailurePrecedence) === QVIC_STAGE9_FAILURE_PRECEDENCE_SHA3_512,
  'QVIC stage-9 failure precedence mismatch');
  assertOrderedSubchecks(capsule.stage9JoinOrder, QVIC_STAGE9_SUBCHECK_RESULTS, 'QVIC stage-9');
  assert(canonicalSha3_512(capsule.stage9JoinOrder) === QVIC_STAGE9_JOIN_ORDER_SHA3_512,
  'QVIC stage-9 join order mismatch');
  assert(capsule.stage9JoinOrder[9].subchecks[0].rule.includes('QVPL does not yet exist')
    && capsule.stage9JoinOrder[10].subchecks[0].rule.includes('QVRP is not authenticated or inspected')
    && capsule.stage9JoinOrder[11].subchecks[0].rule.includes('already rejected duplicate route slots')
    && capsule.stage9JoinOrder[13].subchecks[3].rule.includes('QVCT has no QVSP')
    && capsule.stage9JoinOrder[17].subchecks[0].rule.includes('state-rebind is reserved')
    && sameJson(capsule.stage9JoinOrder[19].subchecks.map(({ failureResult }) => failureResult), Array(4).fill('fixity-failed')),
  'QVIC stage-9 per-capsule boundary or failure-class contract mismatch');
  const maximum = capsule.limits.headerAndDescriptorMaximumBytes
    + capsule.limits.shareBytes
    + capsule.limits.closureCarrierMaximumBytes
    + capsule.limits.fragmentMaximumBytes;
  assert(maximum === capsule.limits.innerCapsuleMaximumBytes, 'QVIC maximum mismatch');
  assert(capsule.descriptorSchemaPath === 'docs/schema/v3/m2/inner-capsule-descriptor.schema.json',
    'QVIC descriptor schema path mismatch');
  assert(descriptorSchema.properties.schema.const === capsule.descriptorSchema
    && sameJson(descriptorSchema.properties.profileId.enum, [capsule.profileId, 'QV-PERSONAL-RESHARED-CAPSULE-v1', 'QV-INNER-CAPSULE-INVENTORY-v1']),
  'QVIC descriptor profile mismatch');
  assert(/^[0-9a-f]{128}$/.test(capsule.descriptorSchemaSha3_512)
    && sha3_512(canonicalizeJsonToBytes(descriptorSchema)) === capsule.descriptorSchemaSha3_512,
  'QVIC descriptor schema SHA3-512 pin mismatch');
  assert(descriptorSchema.required.includes('capsuleIndex')
    && descriptorSchema.required.includes('merkleLeaf')
    && descriptorSchema.required.includes('merkleProofHex'),
  'QVIC descriptor must bind capsule index, leaf, and proof');
  assert(descriptorSchema.properties.merkleProofHex.maxLength === 1026, 'QVIC proof bound mismatch');
  assert(capsule.merkleProofGrammar.includes('exactly 1+64*siblingCount bytes')
    && capsule.merkleProofGrammar.includes('0..8'),
  'QVIC proof grammar mismatch');
  assert(merkleLeafSchema.properties.shareLength.const === 41, 'QVIC leaf share length mismatch');
  assert(merkleLeafSchema.properties.fragmentLength.minimum === 4132
    && merkleLeafSchema.properties.fragmentLength.maximum === profile.erasure.limits.fragmentMaximumBytes,
  'QVIC leaf fragment length mismatch');

  const transparent = profile.transparentCarrier;
  assertHeader(transparent.header, 16, 'QVCT');
  assert(transparent.body === 'exact-QVIC-bytes', 'QVCT body ambiguity');
  assert(transparent.maximumBytes === 16 + maximum, 'QVCT maximum mismatch');
}

function verifyRecoveryExecution(profile, localSpoolKats, providerRegistry) {
  const recovery = profile.recoveryExecution;
  assert(recovery && typeof recovery === 'object' && !Array.isArray(recovery),
    'M2 recovery execution contract is absent');

  const preflight = recovery.providerPreflight;
  assert(preflight.stage === 5
    && preflight.timing.includes('after explicit local authorization')
    && preflight.timing.includes('before candidate-private consistency')
    && preflight.inputs.includes('deterministic operations use fixed public known-answer tuples')
    && preflight.inputs.includes('randomized ML-KEM encapsulation use fresh throwaway capability or self-consistency probes')
    && preflight.deterministicKatRule.includes('exact fixed public KAT inputs and exact expected outputs')
    && preflight.randomizedProbeRule.includes('one exact 40-octet request')
    && preflight.randomizedProbeRule.includes('only the returned byte type and exact length are checked')
    && preflight.randomizedProbeRule.includes('fixed public KAT encapsulation key')
    && preflight.randomizedProbeRule.includes('constant-time compares the two 32-octet values')
    && preflight.randomizedProbeRule.includes('neither randomized output is compared with a fixed expected value or retained')
    && preflight.randomnessClaim.includes('do not establish entropy quality unpredictability independence health or provider trust')
    && sameJson(preflight.qvctCallCounts, QVCT_PREFLIGHT_CALL_COUNTS)
    && sameJson(preflight.qvcsCallCounts, QVCS_PREFLIGHT_CALL_COUNTS)
    && preflight.qvctCoverage.includes('threshold-and-payload deterministic tuple')
    && preflight.qvctCoverage.includes('rollback-spool tuple')
    && preflight.qvcsCoverage.includes('sealed-carrier tuple')
    && preflight.successRetention.includes('fixed public nonsecret test constants')
    && preflight.successRetention.includes('can never qualify an artifact candidate')
    && preflight.failureResult === 'provider-failure'
    && preflight.laterExceptionRule.includes('staging-failed')
    && preflight.laterExceptionRule.includes('no fallback provider retry'),
  'M2 carrier-independent provider-preflight contract mismatch');

  const spool = recovery.ephemeralRollbackSpool;
  const aadContext = spool.aadContext;
  assert(spool.scope.includes('transaction-local implementation mechanism only')
    && spool.keyAndNonce.includes('fresh qualified CSPRNG 40-octet output')
    && spool.keyAndNonce.includes('UINT32_BE(recordIndex)')
    && spool.records.includes('at most 1048576 plaintext octets')
    && sameJson(spool.purposes, [
      'authenticated-qvfr-from-qvct-source',
      'authenticated-qvfr-from-qvcs-pass2',
      'validated-qvrp-before-stage12-release',
      'reconstructed-qvpl-before-payload-authentication',
    ])
    && spool.filesystem.includes('platform-neutral requirement')
    && spool.filesystem.includes('non-following regular storage object inside a private transaction-owned namespace')
    && spool.filesystem.includes('POSIX maps this to an exclusively created mode-0600 no-follow regular file')
    && spool.filesystem.includes('runtime without an equivalent ownership isolation replacement-detection and cleanup guarantee is unsupported')
    && spool.qvfrSchedule.includes('zero-based spoolRecordIndex as the outer loop')
    && spool.qvfrSchedule.includes('increasing admitted fragmentIndex as the inner loop')
    && spool.qvfrSchedule.includes('lowest recoveryCount fragments are the basis and all later fragments are extras')
    && spool.qvfrSchedule.includes('bind it to the first complete raw outer-QVCT SHA3-512')
    && spool.qvfrSchedule.includes('admit it only after a second complete same-source identity is equal')
    && spool.qvfrSchedule.includes('decrypt and retain every basis record exactly once')
    && spool.qvfrSchedule.includes('decrypt each extra record exactly once')
    && spool.qvfrSchedule.includes('immediately encrypt it into one reconstructed-qvpl-before-payload-authentication spool')
    && spool.qvfrSchedule.includes('no raw reconstructed QVPL byte may be persisted')
    && spool.qvfrSchedule.includes('wipe the complete batch before the next index')
    && spool.qvplSchedule.includes('independently authenticated state.payloadRef')
    && spool.qvplSchedule.includes('exactly once at order 4')
    && spool.qvplSchedule.includes('exactly once at order 8')
    && spool.qvplSchedule.includes('large payload only exactly once more at order 9')
    && spool.qvplSchedule.includes('small order 9')
    && spool.qvplSourceChangeRule.includes('freeze the exact complete ciphertext-spool byte length EOF and raw SHA3-512')
    && spool.qvplSourceChangeRule.includes('orders 4 8 and large-only 9')
    && spool.qvplSourceChangeRule.includes('any other change is staging-failed')
    && spool.qvfrBoundedScratch.includes('9437184-byte tracked-live-secret ceiling')
    && spool.qvfrBoundedScratch.includes('checked arithmetic over exact per-record maxima')
    && spool.qvfrBoundedScratch.includes('retained basis-record plaintext clones')
    && spool.qvfrBoundedScratch.includes('one output working record')
    && spool.qvfrBoundedScratch.includes('one retained extra-record plaintext clone when extras exist')
    && spool.qvfrBoundedScratch.includes('recoveryCount*4096-byte block output')
    && spool.qvfrBoundedScratch.includes('maximum-record transient-copy allowance')
    && spool.qvfrBoundedScratch.includes('mutually exclusive source/provider result')
    && spool.qvfrBoundedScratch.includes('tentative-spool pending-plaintext copy')
    && spool.qvfrBoundedScratch.includes('every individual allocation is at most 1048576 bytes')
    && spool.qvfrBoundedScratch.includes('return resource-limit with zero order-3 source-spool decryptions')
    && spool.qvfrBoundedScratch.includes('never raw QVPL QVRP or representation plaintext')
    && spool.qvfrFailureSchedule.includes('r*admittedFragmentCount+p earlier source-spool decryptions completed')
    && spool.qvfrFailureSchedule.includes('r*admittedFragmentCount+p+1 were attempted')
    && spool.qvfrFailureSchedule.includes('schedule no later spool decrypt or matrix work')
    && spool.qvfrFailureSchedule.includes('authenticated extra-fragment byte mismatches instead accumulate through every later batch')
    && spool.qvplFailureSchedule.includes('destroys the output key and rolls back all ciphertext')
    && spool.qvplFailureSchedule.includes('every repeated decryption is permitted only for the byte-identical nonce AAD ciphertext and tag tuple')
    && spool.qvrpSchedule.includes('tees each authenticated plaintext byte simultaneously')
    && spool.qvrpSchedule.includes('stage12 decrypts records exactly once')
    && spool.failureResult.includes('staging-failed internally')
    && spool.failureResult.includes('locked-or-corrupt for QVCS')
    && spool.plaintextPolicy.includes('no raw QVCS outer plaintext or QVCT public-but-sensitive QVFR')
    && spool.plaintextPolicy.includes('QVFR staging is ciphertext-only and purpose-separated')
    && spool.plaintextPolicy.includes('no external consumer callback')
    && spool.cleanup.includes('only after that required cleanup succeeds atomically commit final output')
    && spool.cleanup.includes('cleanup failure keeps final output uncommitted'),
  'M2 authenticated rollback-spool contract mismatch');
  assert(aadContext.contextId === 'localRollbackSpoolRecordAad'
    && aadContext.encoding === 'QVHF-v1'
    && aadContext.purposeId === 'local-spool-record-aad/v1'
    && aadContext.maximumFrameBytes === 276
    && sameJson(aadContext.fields.map(({ id, type }) => ({ id, type })), [
      { id: 1, type: 'ASCII_ID' },
      { id: 2, type: 'OCTETS' },
      { id: 3, type: 'UINT64' },
      { id: 4, type: 'UINT64' },
      { id: 5, type: 'UINT64' },
      { id: 6, type: 'UINT64' },
    ])
    && sameJson(aadContext.fields[0].allowedValues, spool.purposes)
    && aadContext.fields[1].exactBytes === 64
    && aadContext.fields[2].maximum === 16_385
    && aadContext.fields[3].maximum === 16_386
    && aadContext.fields[4].maximum === MIB
    && aadContext.fields[5].maximum === MAX_PAYLOAD_FRAME
    && sameJson(aadContext.purposeLimits, [
      { spoolPurpose: 'authenticated-qvfr-from-qvct-source', totalPlaintextMaximumBytes: 8590659620, recordCountMaximum: 8193, recordIndexMaximum: 8192 },
      { spoolPurpose: 'authenticated-qvfr-from-qvcs-pass2', totalPlaintextMaximumBytes: 8590659620, recordCountMaximum: 8193, recordIndexMaximum: 8192 },
      { spoolPurpose: 'validated-qvrp-before-stage12-release', totalPlaintextMaximumBytes: 17179869184, recordCountMaximum: 16384, recordIndexMaximum: 16383 },
      { spoolPurpose: 'reconstructed-qvpl-before-payload-authentication', totalPlaintextMaximumBytes: MAX_PAYLOAD_FRAME, recordCountMaximum: 16386, recordIndexMaximum: 16385 },
    ])
    && aadContext.geometry.includes('recordCount=ceil(totalPlaintextLength/1048576)')
    && aadContext.sourceIdentityBinding.includes('exact outer QVCT source')
    && aadContext.sourceIdentityBinding.includes('same complete source identity again before admitting the spool')
    && aadContext.sourceIdentityBinding.includes('exact pass-one QVCS carrier')
    && aadContext.sourceIdentityBinding.includes('exact pass-one QVPL frame')
    && aadContext.sourceIdentityBinding.includes('independently authenticated state.payloadRef')
    && aadContext.sourceIdentityBinding.includes('recompute payload-id/v1'),
  'M2 local-spool QVHF context descriptor mismatch');

  assert(providerRegistry.format === 'quantum-vault-v3-provider-operation-registry/v1'
    && providerRegistry.status === 'proposed-disabled',
  'M2 local-spool provider registry mismatch');
  for (const operationId of ['aes-256-gcm-encrypt', 'aes-256-gcm-decrypt']) {
    const operation = providerRegistry.operations.find(({ id }) => id === operationId);
    const binding = operation?.semanticContract?.compositionBindings?.find(
      ({ id }) => id === 'local-rollback-spool-records-v1',
    );
    assert(binding?.status === 'proposed-disabled'
      && binding.compositionProfile === profile.format
      && binding.compositionRegistry === 'docs/schema/v3/m2/wire-profiles.json'
      && binding.aadContextId === aadContext.contextId
      && binding.aadPurpose === aadContext.purposeId
      && binding.aadFieldTable.includes('purpose-specific-source-binding-SHA3-512-exact-64')
      && binding.nonceConstruction.includes('u32be-record-index')
      && binding.recordIndexMaximum === 16_385
      && binding.distinctMessageMaximumCountPerSpoolKey === 16_386
      && binding.purposeSpecificLimits.length === 4
      && binding.purposeSpecificLimits[0].spoolPurpose === 'authenticated-qvfr-from-qvct-source'
      && binding.purposeSpecificLimits[0].distinctMessageMaximumCountPerSpoolKey === 8_193,
    `M2 ${operationId} local-spool composition binding mismatch`);
  }
  assert(localSpoolKats.format === 'quantum-vault-v3-m2-local-spool-context-kat/v1'
    && localSpoolKats.status === 'proposed-disabled-public-test-constants-not-independent-evidence'
    && localSpoolKats.context.id === aadContext.contextId
    && localSpoolKats.context.purposeId === aadContext.purposeId
    && localSpoolKats.context.expectedFrameBytes <= aadContext.maximumFrameBytes
    && sameJson(localSpoolKats.context.purposeContextFrames.map(({ spoolPurpose }) => spoolPurpose), spool.purposes)
    && localSpoolKats.context.purposeContextFrames.every((entry) => (
      entry.expectedFrameBytes <= aadContext.maximumFrameBytes
      && /^[0-9a-f]{128}$/.test(entry.expectedFrameSha3_512)
      && entry.expectedFrameHex.length === entry.expectedFrameBytes * 2
    ))
    && localSpoolKats.publicInputs.spoolPurpose === 'reconstructed-qvpl-before-payload-authentication'
    && /^[0-9a-f]{128}$/.test(localSpoolKats.publicInputs.sourceBindingSha3_512Hex)
    && localSpoolKats.publicInputs.recordCount === 1
    && localSpoolKats.publicInputs.currentRecordPlaintextLength * 2 === localSpoolKats.publicInputs.plaintextHex.length
    && localSpoolKats.publicInputs.totalPlaintextLength === localSpoolKats.publicInputs.currentRecordPlaintextLength
    && localSpoolKats.aes256Gcm.ciphertextHex.length === localSpoolKats.publicInputs.plaintextHex.length
    && localSpoolKats.substitutionNegatives.length === 6
    && sameJson(localSpoolKats.substitutionNegatives.map(({ id }) => id), [
      'purpose-substitution',
      'source-identity-substitution',
      'record-index-substitution',
      'record-count-substitution',
      'current-record-length-substitution',
      'total-length-substitution',
    ])
    && localSpoolKats.substitutionNegatives.every((entry) => (
      entry.expectedResult === 'authentication-failed'
      && entry.expectedAesGcmDecryptCalls === 1
      && entry.plaintextCallbackForbidden === true
    ))
    && localSpoolKats.semanticConstructionNegatives.length === 6
    && localSpoolKats.semanticConstructionNegatives.every((entry) => entry.expectedProviderCallCount === 0)
    && localSpoolKats.claims.fixedValuesArePublicNonsecretTestConstants === true
    && localSpoolKats.claims.providerOrReleaseEnabled === false
    && localSpoolKats.claims.independentImplementationEvidence === false
    && sameJson(localSpoolKats, buildV3M2LocalSpoolKats()),
  'M2 local-spool context KAT contract mismatch');

  const origin = recovery.originAnchorPolicy;
  assert(origin.evaluationStage === 10
    && origin.personalLocalInput.includes('non-artifact deployment-local input')
    && origin.personalLocalInput.includes('exactly one expectedCohortRef')
    && origin.portableInput.maximumBytes === 4096
    && origin.portableInput.encoding === 'RFC8785-canonical-UTF8-JSON'
    && origin.portableInput.forbidden.includes('expectedStateRef')
    && origin.localResult.anchoredStateRef === 'derived-from-identity-checked-cohort-stateRef'
    && origin.missingOrMismatchResult === 'unanchored'
    && origin.effect.includes('not counted for reconstruction')
    && origin.effect.includes('cannot enter stage 11')
    && origin.trustBoundary.includes('no vendor CA server network directory live policy service'),
  'M2 independent origin-anchor contract mismatch');

  const stage11 = recovery.stage11Order;
  assertOrderedSubchecks(stage11, STAGE11_SUBCHECK_RESULTS, 'M2 stage-11');
  assert(sameJson(stage11.map(({ name }) => name), STAGE11_NAMES),
    'M2 stage-11 operation names mismatch');
  assert(stage11[0].secretWork === false
    && sameJson(stage11[0].providerCallCounts, {})
    && stage11[0].subchecks[0].rule.includes('closureRef packageSnapshotRef')
    && stage11[0].subchecks[0].rule.includes('originalLength blockCount'),
  'M2 stage-11 same-context tuple mismatch');
  assert(stage11[1].secretWork === false
    && sameJson(stage11[1].providerCallCounts, {})
    && stage11[1].subchecks[0].counter === 'eligibleDistinctFragmentCount'
    && stage11[1].subchecks[1].counter === 'eligibleDistinctShareCount'
    && stage11[1].simultaneousFailureRule.includes('terminal first failure is insufficient-fragment-coverage')
    && stage11[1].simultaneousFailureRule.includes('before every stage11 order-3-or-later matrix operation')
    && stage11[1].simultaneousFailureRule.includes('provider-preflight and carrier-authentication calls completed at earlier global stages remain counted separately'),
  'M2 fragment-before-share coverage order mismatch');
  assert(stage11[2].providerCallCounts['qvcs-local-spool-aes-256-gcm-decrypt']
      === 'sourceSpoolRecordCount*admittedFragmentCount where sourceSpoolRecordCount=ceil(fragmentLength/1048576)'
    && stage11[2].providerCallCounts['qvct-local-spool-aes-256-gcm-decrypt']
      === 'sourceSpoolRecordCount*admittedFragmentCount where sourceSpoolRecordCount=ceil(fragmentLength/1048576)'
    && stage11[2].providerCallCounts['local-spool-aes-256-gcm-encrypt-reconstructed-qvpl'] === 'qvplSpoolRecordCount where qvplSpoolRecordCount=ceil(originalLength/1048576)'
    && stage11[2].action.includes('qvfrSchedule, qvfrBoundedScratch, and qvfrFailureSchedule')
    && stage11[2].subchecks[0].rule.includes('virtual tail byte')
    && stage11[2].subchecks[1].rule.includes('increasing fragmentIndex without early exit')
    && stage11[2].subchecks[1].rule.includes('every authenticated extra fragment'),
  'M2 deterministic QVFR reconstruction mismatch');
  assert(stage11[3].secretWork === false
    && sameJson(stage11[3].providerCallCounts, { 'local-spool-aes-256-gcm-decrypt-reconstructed-qvpl': 'qvplSpoolRecordCount' })
    && stage11[3].subchecks[0].rule.includes('before allocation narrowing identity calculation or secret work')
    && stage11[3].subchecks[1].rule.includes('exact EOF')
    && stage11[3].subchecks[4].rule.includes('both state.payloadRef and envelope.manifest.payloadRef')
    && stage11[3].subchecks[5].rule.includes('payloadHeader.archiveId')
    && stage11[3].subchecks[6].rule.includes('payloadHeader.representationRootRef'),
  'M2 pre-secret QVPL preflight and context order mismatch');
  assert(stage11[4].secretWork === true
    && stage11[4].subchecks[0].rule.includes('increasing order without early exit')
    && stage11[4].subchecks[0].rule.includes('32*extraShareCount'),
  'M2 deterministic QVSH reconstruction mismatch');
  assert(sameJson(stage11[5].providerCallCounts, {
    'kmac256-l256': 1,
    'aes-256-kw-unwrap-32': 1,
  }) && stage11[5].subchecks[0].failureResult === 'slot-authentication-failed'
    && sameJson(stage11[6].providerCallCounts, { 'kmac256-l256': 2 })
    && stage11[6].subchecks[0].failureResult === 'slot-authentication-failed',
  'M2 threshold-slot and slot-set provider schedule mismatch');
  assert(sameJson(stage11[7].providerCallCounts, {
    'local-spool-aes-256-gcm-decrypt-reconstructed-qvpl': 'qvplSpoolRecordCount',
    'kmac256-l256': 2,
    'kmac256-l64': 1,
    'aes-256-gcm-decrypt': 'recordCount',
  }) && stage11[7].subchecks[0].rule.includes('authenticate every QVPL record')
    && stage11[7].sourceBinding.includes('raw FIPS-202 SHA3-512'),
  'M2 QVPL authentication schedule mismatch');
  assert(stage11[8].providerCallCounts.small['local-spool-aes-256-gcm-decrypt-reconstructed-qvpl'] === 0
    && stage11[8].providerCallCounts.large['local-spool-aes-256-gcm-decrypt-reconstructed-qvpl'] === 'qvplSpoolRecordCount'
    && stage11[8].providerCallCounts.large['aes-256-gcm-decrypt'] === 'recordCount'
    && stage11[8].providerCallCounts.large['local-spool-aes-256-gcm-encrypt-validated-qvrp'] === 'ceil(qvrpLength/1048576)'
    && stage11[8].subchecks[0].rule.includes('tee each authenticated plaintext byte simultaneously')
    && stage11[8].subchecks[0].rule.includes('raw QVPL SHA3-512 equality')
    && stage11[8].subchecks[4].rule.includes('payloadHeader.representationRootRef')
    && stage11[8].subchecks[4].rule.includes('independently bound state.representationManifestRef')
    && stage11[8].subchecks[5].failureResult === 'staging-failed'
    && stage11[8].successEffect.includes('only stage 12 restore policy'),
  'M2 QVRP validation and staging schedule mismatch');

  assert(sameJson(recovery.postPreflightProviderFailures, {
    thresholdKmacOrAesKw: 'slot-authentication-failed',
    payloadKmacOrAesGcm: 'payload-authentication-failed',
    localRollbackSpool: 'staging-failed',
    sealedPublicCoarsening: 'locked-or-corrupt',
    providerFailureAfterStage5: 'forbidden',
    fallbackOrRetry: 'forbidden',
  }), 'M2 post-preflight failure normalization mismatch');
  assert(recovery.observableWorkPolicy.claim.includes('do not establish timing')
    && recovery.observableWorkPolicy.suppression.includes('no externally observable per-candidate per-record')
    && recovery.observableWorkPolicy.remoteOracleUse.includes('forbidden')
    && recovery.observableWorkPolicy.dummyWorkLimit.includes('gigabyte AES-GCM work is neither required nor permitted'),
  'M2 observable-work nonclaim mismatch');
  assert(canonicalSha3_512(recovery) === RECOVERY_EXECUTION_SHA3_512,
    'M2 recovery execution exact contract mismatch');
}

function verifySealedCarrier(profile, providerRegistry) {
  const sealed = profile.sealedCarrier;
  assertHeader(sealed.outerHeader, 1668, 'QVCS');
  assert(sealed.outerHeader.outerCoreBytes === 1636, 'QVCS outer-core width mismatch');
  assert(sealed.outerHeader.fields.find(({ name }) => name === 'carrierSalt')?.freshCSPRNG === true, 'QVCS carrierSalt contract mismatch');
  assert(sealed.sealedPlaintext.fixedPreludeBytes === 176 && sealed.sealedPlaintext.bytesBeforeInnerCapsule === 184, 'QVSP fixed widths mismatch');
  const qvspOffsets = sealed.sealedPlaintext.fields.map(({ offset }) => offset);
  assert(sameJson(qvspOffsets, [0, 4, 6, 8, 10, 12, 14, 15, 16, 80, 144, 176]), 'QVSP offset table mismatch');
  const capacities = [
    65_536, 262_144, 1_048_576, 4_194_304, 16_777_216, 67_108_864,
    268_435_456, 536_870_912, 1_073_741_824, 2_147_483_648,
    4_294_967_296, 8_589_934_592, 12_884_901_888,
  ];
  assert(sameJson(sealed.paddingClasses.map(({ capacityBytes }) => capacityBytes), capacities), 'QVCS padding schedule mismatch');
  assert(sameJson(sealed.paddingClasses.map(({ id }) => id), capacities.map((_, index) => index + 1)), 'QVCS padding class IDs mismatch');
  const paddedMaximum = capacities.at(-1);
  const recordCount = Math.ceil(paddedMaximum / MIB);
  const recordArea = paddedMaximum + (24 * recordCount);
  assert(recordCount === 12_288 && sealed.limits.recordMaximumCount === recordCount, 'QVCS record count mismatch');
  assert(sealed.limits.paddedPlaintextMaximumBytes === paddedMaximum, 'QVCS padded maximum mismatch');
  assert(sealed.limits.recordAreaMaximumBytes === recordArea, 'QVCS record area mismatch');
  assert(sealed.limits.carrierMaximumBytes === 1668 + recordArea, 'QVCS maximum mismatch');
  assert(sealed.limits.truePlaintextMaximumBytes === 184 + profile.innerCapsule.limits.innerCapsuleMaximumBytes, 'QVSP true-plaintext maximum mismatch');
  assert(sealed.limits.maximumPaddingBytesAtMaximumInner
    === paddedMaximum - sealed.limits.truePlaintextMaximumBytes,
  'QVSP maximum padding mismatch');
  assert(sealed.limits.sourceNativeStructuralInspectionMaximumBytes
      === sealed.limits.carrierMaximumBytes
    && sealed.limits.sourceNativeAdvertisedOperationalMaximumBytes === 17 * MIB
    && sealed.limits.sourceNativeAdvertisedOperationalMaximumBytes
      < sealed.limits.sourceNativeStructuralInspectionMaximumBytes,
  'QVCS source-native structural and operational limits mismatch');
  const customizations = Object.values(sealed.derivations)
    .filter((value) => value && typeof value === 'object' && typeof value.customization === 'string')
    .map(({ customization }) => customization);
  assert(new Set(customizations).size === customizations.length, 'QVCS KMAC customizations must be distinct');
  assert(sealed.recordContext.keyPurposeId !== sealed.recordContext.aadPurposeId, 'QVCS record key and AAD purposes must differ');
  assert(sealed.recordContext.perRecordKeyUse.includes('exactly one distinct encrypted message')
    && sealed.recordContext.perRecordKeyUse.includes('one encryption invocation')
    && sealed.recordContext.perRecordKeyUse.includes('repeat decryption is permitted only for the byte-identical nonce, AAD, ciphertext, and tag'),
  'QVCS must bind each derived record key to one encrypted message while permitting only byte-identical repeat decryption');
  assert(sealed.streaming.largeOpenPassOne.includes('authenticate every record')
    && sealed.streaming.largeOpenPassTwo.includes('reauthenticate each byte-identical nonce AAD ciphertext and tag')
    && sealed.streaming.largeOpenInvocationCount.includes('exactly 2*recordCount GCM decryption invocations'),
  'QVCS two-pass open must account for two byte-identical decryptions per record');
  assert(sealed.streaming.sourceNativeStructuralInspection.includes('12885198468-byte QVCS wire maximum')
    && sealed.streaming.sourceNativeStructuralInspection.includes('exactly recordCount separate 8-byte record framing headers')
    && sealed.streaming.sourceNativeStructuralInspection.includes('reads no ciphertext or tag body byte')
    && sealed.streaming.sourceNativeStructuralInspection.includes('invokes no cryptographic provider')
    && sealed.streaming.sourceNativeOperationalAdmission.includes('17825792-byte implementation maximum')
    && sealed.streaming.sourceNativeOperationalAdmission.includes('before any source read or cryptographic provider entry')
    && sealed.streaming.sourceNativeOperationalAdmission.includes('zero record-body reads and zero provider calls')
    && sealed.streaming.sourceNativeOpenPassOne.includes('regardless of paddedPlaintextLength or the 8388608-byte byte-array threshold')
    && sealed.streaming.sourceNativeOpenPassOne.includes('parse or count no QVSP QVIC padding closure share fragment or other hidden field')
    && sealed.streaming.sourceNativeOpenPassTwo.includes('purpose authenticated-qvfr-from-qvcs-pass2')
    && sealed.streaming.sourceNativeOpenPassTwo.includes('forbid a third outer pass')
    && sealed.streaming.sourceNativeOpenInvocationCount.includes('exactly 2*N outer AES-256-GCM decryption invocations regardless of source size')
    && sealed.streaming.sourceNativeRecordFailureCounters.includes('pass-one failure attempts exactly f+1')
    && sealed.streaming.sourceNativeRecordFailureCounters.includes('pass-two failure attempts exactly N+f+1')
    && sealed.streaming.sourceNativeRecordFailureCounters.includes('commits and releases nothing'),
  'QVCS source-native two-pass and bounded-admission contract mismatch');
  const keyTrial = sealed.keyTrial;
  assert(keyTrial.candidateMinimumCount === 0
    && keyTrial.candidateMaximumCount === 64
    && sameJson(keyTrial.candidateTuple.exactMembers, [
      'keyObjectGeneration',
      'kemSuiteId',
      'privateKeyEncodingId',
      'privateKeyDer',
      'claimedPublicKeyRef',
    ])
    && keyTrial.candidateTuple.privateKeyDer.includes('exact 86-octet')
    && keyTrial.candidateTuple.privateKeyDer.includes('not backed by SharedArrayBuffer')
    && keyTrial.candidateTuple.privateKeyDer.includes('defensively copies its exact viewed range')
    && keyTrial.candidateTuple.privateKeyDer.includes('API types')
    && keyTrial.candidateTuple.privateKeyDer.includes('implementation surfaces and not format authority')
    && keyTrial.candidateTuple.ordering.includes('reject duplicate claimedPublicKeyRef')
    && keyTrial.structuralPhase.includes('multiple inputs may alias one non-shared backing store')
    && keyTrial.structuralPhase.includes('each view is copied independently')
    && keyTrial.structuralPhase.includes('post-snapshot mutation have no semantics and are not rejection reasons')
    && keyTrial.structuralPhase.includes('SharedArrayBuffer views')
    && keyTrial.structuralPhase.includes('before provider entry reject count above 64 as resource-limit')
    && keyTrial.zeroCandidates.includes('zero provider-preflight')
    && keyTrial.providerPreflight.includes('single carrier-independent recoveryExecution.providerPreflight QVCS batch')
    && keyTrial.privateConsistencyPhase.includes('for every structurally valid candidate without early exit')
    && keyTrial.dummyContinuation.includes('public test-only seed ek ciphertext')
    && keyTrial.dummyContinuation.includes('can never clear a failure bit qualify a candidate')
    && keyTrial.privateConsistencyResult.includes('schedules zero carrier-ciphertext decapsulations')
    && keyTrial.workRule.includes('fixed all-zero 32-byte value')
    && keyTrial.successCardinality.includes('exactly one')
    && keyTrial.candidateOperationFailure.includes('accept no match'),
  'QVCS closed key-trial normalization contract mismatch');

  const expectedProviderRoles = {
    seedExpansion: 'ml-kem-1024-seed-expand',
    pairwiseEncapsulation: 'ml-kem-1024-encapsulate',
    pairwiseDecapsulation: 'ml-kem-1024-decapsulate',
    carrierTrialDecapsulation: 'ml-kem-1024-decapsulate',
    keyCheck: 'kmac256-l256',
  };
  assert(sameJson(keyTrial.providerRoles, expectedProviderRoles),
    'QVCS candidate-normalization provider-role binding mismatch');
  const providerOperations = new Map(providerRegistry.operations.map((entry) => [entry.id, entry]));
  for (const operationId of new Set(Object.values(expectedProviderRoles))) {
    const operation = providerOperations.get(operationId);
    assert(operation?.status === 'proposed-disabled'
      && operation.semanticContract?.closure === 'complete'
      && sameJson(operation.semanticContract.blockers, []),
    `QVCS candidate-normalization provider operation ${operationId} is not closed proposed-disabled`);
  }
  const seedExpand = providerOperations.get(expectedProviderRoles.seedExpansion)?.semanticContract;
  const encapsulate = providerOperations.get(expectedProviderRoles.pairwiseEncapsulation)?.semanticContract;
  const decapsulate = providerOperations.get(expectedProviderRoles.pairwiseDecapsulation)?.semanticContract;
  const keyCheck = providerOperations.get(expectedProviderRoles.keyCheck)?.semanticContract;
  assert(seedExpand?.operation === 'keygen-internal-seed-expansion'
    && seedExpand.primitive === 'FIPS-203-ML-KEM.KeyGen_internal(d,z)'
    && seedExpand.seedBytes === 64
    && seedExpand.dBytes === 32
    && seedExpand.zBytes === 32
    && seedExpand.inputRepresentation.includes('exact-86-byte-ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1')
    && seedExpand.randomnessInput === 'none'
    && seedExpand.randomnessOutput === 'none'
    && seedExpand.encapsulationKeyBytes === 1568
    && seedExpand.decapsulationKey === 'provider-internal-never-returned'
    && seedExpand.privateKeyBoundary === 'seed-only-the-64-byte-seed-is-the-only-private-key-input-and-no-private-key-is-output'
    && seedExpand.useRestriction === 'candidate-normalization-and-seed-only-private-key-import-only-never-fresh-key-generation'
    && seedExpand.expandedOutputLifetime.includes('never-portable-interchange-artifact-or-persistence')
    && seedExpand.pairwiseConsistency.includes('separate-ml-kem-1024-encapsulate-and-ml-kem-1024-decapsulate')
    && seedExpand.providerSerializationAuthority === false
    && seedExpand.formatAuthority.includes('provider-and-api-encodings-are-nonnormative-adapters')
    && keyTrial.privateConsistencyPhase.includes('FIPS 203 ML-KEM.KeyGen_internal(d,z) inside the provider')
    && keyTrial.privateConsistencyPhase.includes('the seed is the only private key that crosses the provider boundary')
    && keyTrial.privateConsistencyPhase.includes('fresh pairwise encapsulation and one decapsulation')
    && seedExpand.qvUseGate.includes('candidate-import-semantics-only')
    && seedExpand.qvUseGate.includes('does-not-enable-provider-recipient-key-generation')
    && encapsulate?.encapsulationKeyBytes === 1568
    && encapsulate.ciphertextBytes === 1568
    && encapsulate.sharedSecretBytes === 32
    && decapsulate?.seedBytes === 64
    && decapsulate.privateKeyInput === 'exact-64-byte-seed-d-concatenated-with-z'
    && decapsulate.ciphertextBytes === 1568
    && decapsulate.sharedSecretBytes === 32
    && decapsulate.implicitRejectionMeaning === 'not-success-and-not-authentication-evidence'
    && keyCheck?.outputBytes === 32
    && keyCheck.outputBits === 256
    && keyCheck.xof === false,
  'QVCS candidate-normalization provider operation geometry mismatch');
  assert(canonicalSha3_512(sealed.keyTrial) === QVCS_KEY_TRIAL_SHA3_512,
    'QVCS key-trial normalization contract mismatch');
  assert(canonicalSha3_512(sealed.streaming) === QVCS_STREAMING_SHA3_512,
    'QVCS streaming source-binding contract mismatch');
  assert(sealed.streaming.authenticatedInnerRetention.includes('stream authenticated QVFR bytes directly')
    && sealed.streaming.authenticatedInnerRetention.includes('third outer-carrier decryption pass is forbidden')
    && sealed.streaming.authenticatedInnerSpoolCounters.includes('do not alter the exact 2*outerRecordCount')
    && sealed.streaming.recordFailureSchedule.includes('expose no failing index')
    && sealed.streaming.cancellation.includes('check before every read allocation KEM KMAC GCM matrix work unit'),
  'QVCS authenticated-inner streaming contract mismatch');
  assert(sealed.publicResults.carrierIndependentProviderPreflightFailure === 'provider-failure'
    && sealed.publicResults.carrierDependentProviderFailure === 'locked-or-corrupt',
  'QVCS provider-failure result normalization mismatch');
  assert(sealed.creationRandomness.reuse.includes('never cached or reused'), 'QVCS cross-carrier key reuse must be forbidden');
}

function verifyPublicResultTaxonomy(profile, errorRegistry) {
  const actual = profile.sealedCarrier.publicResults;
  assert(sameJson(Object.keys(actual).sort(), Object.keys(EXPECTED_PUBLIC_RESULTS).sort())
    && Object.entries(EXPECTED_PUBLIC_RESULTS).every(([name, value]) => actual[name] === value),
  'QVCS public result taxonomy mismatch');
  assert(errorRegistry.format === 'quantum-vault-v3-error-code-registry/v1'
    && errorRegistry.status === 'proposed'
    && Array.isArray(errorRegistry.errorCodes),
  'M2 error-code registry contract mismatch');
  const byId = new Map(errorRegistry.errorCodes.map((entry) => [entry.id, entry]));
  assert(byId.size === errorRegistry.errorCodes.length, 'M2 error-code registry contains duplicate IDs');
  for (const [id, ownerAdr] of Object.entries(PUBLIC_RESULT_OWNER_ADRS)) {
    const record = byId.get(id);
    assert(record?.ownerAdr === ownerAdr && record.plaintextRelease === false,
      `QVCS public result ${id} is not fail-closed in the error-code registry`);
  }
  const registeredResults = profile.resultTaxonomy.registeredResults;
  assert(registeredResults.length === new Set(registeredResults).size
    && sameJson(registeredResults, [...registeredResults].sort())
    && registeredResults.every((id) => byId.get(id)?.plaintextRelease === false),
  'M2 result taxonomy is not a sorted fail-closed subset of the error-code registry');
  assert(canonicalSha3_512(profile.resultTaxonomy) === RESULT_TAXONOMY_SHA3_512,
    'M2 result taxonomy exact contract mismatch');
}

function verifySealedContextKats(profile, kats) {
  assert(kats.format === 'quantum-vault-v3-m2-sealed-carrier-context-kat/v1'
    && kats.status === 'proposed-disabled-reference-vectors-not-independent-evidence'
    && kats.registryPath === 'docs/schema/v3/m2/sealed-carrier-registry.json'
    && kats.suiteId === profile.sealedCarrier.suiteId,
  'M2 sealed-carrier context KAT identity mismatch');
  assert(sameJson(kats.contexts.map(({ id, purposeId }) => ({ id, purposeId })), [
    { id: 'sealedCarrierKeyContext', purposeId: profile.sealedCarrier.keyContext.purposeId },
    { id: 'sealedCarrierRecordKeyContext', purposeId: profile.sealedCarrier.recordContext.keyPurposeId },
    { id: 'sealedCarrierRecordAad', purposeId: profile.sealedCarrier.recordContext.aadPurposeId },
  ]), 'M2 sealed-carrier context purpose binding mismatch');
  assert(kats.purposeSubstitutionNegatives.length === 2
    && kats.purposeSubstitutionNegatives.every((entry) => (
      entry.expectedProviderCallCount === 0 && entry.plaintextCallbackForbidden === true
    )),
  'M2 sealed-carrier context negative contract mismatch');
  assert(sameJson(kats, buildV3M2SealedCarrierContextKats()),
    'M2 sealed-carrier context corpus differs from its reproducible generator');
}

export function verifyV3M2WireProfiles({
  descriptorSchema,
  errorRegistry,
  mathematicsKats,
  localSpoolKats,
  merkleLeafSchema,
  preimageSourceRegistry,
  providerRegistry,
  profile,
  representationSchema,
  recoveryIntentSchema,
  reviewPhase,
  sealedContextKats,
}) {
  assertProposedDisabled(profile);
  assert(mathematicsKats.format === 'quantum-vault-v3-m2-mathematics-kat/v1'
    && mathematicsKats.status === 'proposed-disabled-reference-vectors-not-independent-evidence',
  'M2 mathematics corpus must remain proposed-disabled reference-only evidence');
  assert(reviewPhase.phase === 'm1-exploratory', 'M2 profile verification must not promote the review phase');
  assert(recoveryIntentSchema && canonicalSha3_512(recoveryIntentSchema)
    === RECOVERY_INTENT_SCHEMA_SHA3_512, 'M2 RecoveryIntent schema contract mismatch');
  verifyRepresentation(profile, representationSchema);
  verifyShamir(profile, mathematicsKats);
  verifyErasure(profile, mathematicsKats);
  verifyClosureAndCapsule(profile, descriptorSchema, merkleLeafSchema, preimageSourceRegistry);
  verifyRecoveryExecution(profile, localSpoolKats, providerRegistry);
  verifySealedCarrier(profile, providerRegistry);
  verifyPublicResultTaxonomy(profile, errorRegistry);
  verifySealedContextKats(profile, sealedContextKats);
  assert(sameJson(mathematicsKats, buildV3M2MathKats()), 'M2 mathematics corpus differs from its reproducible generator');
  assert(profile.failureOrder.length === 12
    && profile.failureOrder.every((entry, index) => entry.stage === index + 1)
    && canonicalSha3_512(profile.failureOrder) === FAILURE_ORDER_SHA3_512,
  'M2 failure order must be exact and contiguous');
  assert(profile.crossLanguageEvidence.status === 'required-before-m2-completion', 'M2 cannot claim completed cross-language evidence');
  assert(profile.crossLanguageEvidence.negative.length >= 10
    && profile.crossLanguageEvidence.negative.every((entry) => !entry.includes('non-CSPRNG'))
    && profile.crossLanguageEvidence.negative.every((entry) => !entry.includes('wrong-ML-KEM-slot-interleave')),
  'M2 immutable negative-vector requirements are incomplete or contain non-byte cases');
  assert(profile.crossLanguageEvidence.creatorQualificationAndRuntimeFaultInjection.length >= 8
    && profile.crossLanguageEvidence.creatorQualificationAndRuntimeFaultInjection.some((entry) => entry.includes('same-transaction duplicate-salt collision rejection'))
    && profile.crossLanguageEvidence.creatorQualificationAndRuntimeFaultInjection.some((entry) => entry.includes('expected ordered-edge trace'))
    && profile.crossLanguageEvidence.creatorQualificationAndRuntimeFaultInjection.some((entry) => entry.includes('cleanup before output commit'))
    && profile.crossLanguageEvidence.creatorQualificationAndRuntimeFaultInjection.some((entry) => entry.includes('non-SharedArrayBuffer aliased candidate byte views'))
    && profile.crossLanguageEvidence.negativeVectorContract.includes('never misrepresented as distinguishable archive byte strings'),
  'M2 creator-qualification and runtime fault-injection obligations are incomplete');
  assert(profile.nonClaims.length >= 8, 'M2 security nonclaims are incomplete');
  assert(sha3_512(canonicalizeJsonToBytes(profile)) === PROFILE_SHA3_512, 'M2 wire-profile SHA3-512 pin mismatch');
  return {
    conformingBytesEnabled: profile.conformingBytesEnabled,
    mathematicsVectors: mathematicsKats.erasure.qvfrCases.reduce(
      (total, vector) => total + vector.fragments.length,
      0,
    ) + mathematicsKats.shamir.qvshCases.reduce(
      (total, vector) => total + vector.shares.length,
      0,
    ),
    profiles: 7,
    providerOperationsEnabled: profile.providerOperationsEnabled,
    releaseEnabled: profile.plaintextReleaseEnabled,
    status: profile.status,
  };
}

export async function runV3M2WireProfileCheck({ rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const root = rootDir || resolve(scriptDir, '..');
  const read = (path) => readJsonStrict(resolve(root, path));
  return verifyV3M2WireProfiles({
    descriptorSchema: await read('docs/schema/v3/m2/inner-capsule-descriptor.schema.json'),
    errorRegistry: await read('docs/schema/v3/registry/error-codes.json'),
    mathematicsKats: await read('docs/schema/corpus/v3/m2/mathematics.kat.json'),
    localSpoolKats: await read('docs/schema/corpus/v3/m2/local-spool-contexts.kat.json'),
    merkleLeafSchema: await read('docs/schema/v3/preimage-sources/cohort-merkle-leaf-source.schema.json'),
    preimageSourceRegistry: await read('docs/schema/v3/preimage-sources/registry.json'),
    providerRegistry: await read('docs/schema/v3/registry/provider-operations.json'),
    profile: await read('docs/schema/v3/m2/wire-profiles.json'),
    representationSchema: await read('docs/schema/v3/preimage-sources/representation-manifest-source.schema.json'),
    recoveryIntentSchema: await read('docs/schema/v3/m2/recovery-intent.schema.json'),
    reviewPhase: await read('docs/schema/v3/registry/review-phase.json'),
    sealedContextKats: await read('docs/schema/corpus/v3/m2/sealed-carrier-contexts.kat.json'),
  });
}

async function main() {
  const report = await runV3M2WireProfileCheck();
  console.log(`V3 M2 wire profiles: VALID ${report.status.toUpperCase()} (${report.profiles} profiles, ${report.mathematicsVectors} exact share/fragment frames, ${Number(report.providerOperationsEnabled)} provider paths, ${Number(report.releaseEnabled)} release paths)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 M2 wire profiles: FAIL: ${error.message}`);
    process.exit(1);
  });
}
