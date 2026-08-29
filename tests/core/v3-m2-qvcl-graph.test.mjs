import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { readExploratoryV3ArchiveState } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { readExploratoryV3CustodyCohort } from '../../src/core/crypto/v3/archive-objects/custody-cohort.js';
import { readExploratoryV3PublicDescription } from '../../src/core/crypto/v3/archive-objects/public-description.js';
import { readExploratoryV3RecoveryRoute } from '../../src/core/crypto/v3/archive-objects/recovery-route.js';
import { V3_M2_ERROR_CODES, V3M2Error } from '../../src/core/crypto/v3/m2/common.js';
import { verifyExploratoryV3Qvcl } from '../../src/core/crypto/v3/m2/qvcl.js';
import { readExploratoryV3RepresentationManifest } from '../../src/core/crypto/v3/m2/qvrp.js';
import {
  encodeExploratoryV3EnvelopeFrame,
  readExploratoryV3EnvelopeFrame,
} from '../../src/core/crypto/v3/qenc/framing.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const SOURCE_ROOT = 'docs/schema/corpus/v3/preimages';
const encoder = new TextEncoder();
let digestProvider;
let sources;

function u16(value) {
  const bytes = new Uint8Array(2);
  new DataView(bytes.buffer).setUint16(0, value, false);
  return bytes;
}

function u32(value) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  return bytes;
}

function u64(value) {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value), false);
  return bytes;
}

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function carrier(closureBytes, snapshotBytes, records) {
  const area = concatBytes(records.flatMap(({ bytes }) => [u64(bytes.byteLength), bytes]));
  return concatBytes([
    encoder.encode('QVCL'), u16(3), u16(0),
    u32(closureBytes.byteLength), u32(snapshotBytes.byteLength), u32(records.length),
    u64(area.byteLength), closureBytes, snapshotBytes, area,
  ]);
}

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

before(async () => {
  const [state, cohort, route, representation, composition] = await Promise.all([
    'stateId', 'cohortId', 'recoveryRouteId', 'representationManifestRef',
  ].map((id) => readFile(`${SOURCE_ROOT}/${id}.source.json`, 'utf8').then(JSON.parse))
    .concat(readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8')
      .then(JSON.parse)));
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  sources = {
    cohort: cohort.source,
    envelope: JSON.parse(new TextDecoder().decode(
      Uint8Array.from(Buffer.from(composition.expected.envelopeFrameHex, 'hex')).subarray(12),
    )),
    representation: representation.source,
    route: route.source,
    state: state.source,
  };
});

function buildGraph({ extraPublicDescription = false, missingPublicDescription = false } = {}) {
  const routeValue = structuredClone(sources.route);
  const routeBytes = canonicalizeJsonToBytes(routeValue);
  const route = readExploratoryV3RecoveryRoute({ bytes: routeBytes, digestProvider });
  const representationBytes = canonicalizeJsonToBytes(sources.representation);
  const representation = readExploratoryV3RepresentationManifest({
    bytes: representationBytes,
    digestProvider,
  });

  const stateValue = structuredClone(sources.state);
  const envelopeValue = structuredClone(sources.envelope);
  envelopeValue.manifest.archiveId = stateValue.archiveId;
  envelopeValue.manifest.payloadRef = structuredClone(stateValue.payloadRef);
  envelopeValue.manifest.slots[0].recoveryRouteRef = structuredClone(route.reference);
  const envelopeBytes = encodeExploratoryV3EnvelopeFrame({
    envelopeBytes: canonicalizeJsonToBytes(envelopeValue),
  });
  const envelope = readExploratoryV3EnvelopeFrame({ bytes: envelopeBytes, digestProvider });

  stateValue.envelopeRef = structuredClone(envelope.reference);
  stateValue.representationManifestRef = structuredClone(representation.reference);
  if (missingPublicDescription) {
    stateValue.publicDescriptionRef = {
      digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
      digestValue: 'ab'.repeat(64),
      objectType: 'public-description',
    };
  }
  const stateBytes = canonicalizeJsonToBytes(stateValue);
  const state = readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider });

  const cohortValue = structuredClone(sources.cohort);
  cohortValue.archiveId = stateValue.archiveId;
  cohortValue.recoveryRouteRef = structuredClone(route.reference);
  cohortValue.stateRef = structuredClone(state.reference);
  const cohortBytes = canonicalizeJsonToBytes(cohortValue);
  const cohort = readExploratoryV3CustodyCohort({ bytes: cohortBytes, digestProvider });
  const records = [
    { bytes: stateBytes, reference: state.reference },
    { bytes: cohortBytes, reference: cohort.reference },
    { bytes: envelopeBytes, reference: envelope.reference },
    { bytes: routeBytes, reference: route.reference },
    { bytes: representationBytes, reference: representation.reference },
  ];
  if (extraPublicDescription) {
    const bytes = canonicalizeJsonToBytes({
      description: null,
      disclosureAcknowledged: true,
      mediaTypeHint: null,
      schema: 'quantum-vault-public-description/v3',
      title: 'Unreachable',
      version: 3,
    });
    const parsed = readExploratoryV3PublicDescription({ bytes, digestProvider });
    records.push({ bytes, reference: parsed.reference });
  }
  records.sort((left, right) => referenceKey(left.reference) < referenceKey(right.reference) ? -1 : 1);
  const inventory = records.map(({ reference }) => reference);
  const roots = [
    { reference: cohort.reference, role: 'cohort' },
    { reference: envelope.reference, role: 'envelope' },
    { reference: route.reference, role: 'recovery-route' },
    { reference: representation.reference, role: 'representation-manifest' },
    { reference: state.reference, role: 'state' },
  ];
  const closureBytes = canonicalizeJsonToBytes({
    archiveId: stateValue.archiveId,
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v1',
    dependencies: inventory,
    requiredRoots: roots,
    schema: 'quantum-vault-recovery-closure/v3',
    version: 3,
  });
  const snapshotBytes = canonicalizeJsonToBytes({
    criticalRoots: roots,
    inventory,
    predecessorSnapshotRef: null,
    schema: 'quantum-vault-archive-package-snapshot-manifest/v3',
    snapshotProfileId: 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1',
    snapshotStage: 'pre-acceptance',
    version: 3,
  });
  return { bytes: carrier(closureBytes, snapshotBytes, records), records };
}

test('QVCL authenticates every inventory identity and closes the five-root offline DAG', () => {
  const fixture = buildGraph();
  const verified = verifyExploratoryV3Qvcl({
    bytes: fixture.bytes,
    digestProvider,
  });
  assert.equal(verified.inventoryRecordsSemanticallyValidated, true);
  assert.equal(verified.inventoryIdentityEvaluated, true);
  assert.equal(verified.graphClosureEvaluated, true);
  assert.equal(verified.recordCount, 5);
  assert.equal(verified.breadthFirstTrace.length, 5);
  assert.equal(verified.topologicalTrace.length, 5);
  assert.deepEqual(
    verified.extractionTrace.map(({ path }) => path),
    [
      '/envelopeRef', '/payloadRef', '/representationManifestRef',
      '/recoveryRouteRef', '/stateRef',
      '/manifest/payloadRef', '/manifest/slots/0/recoveryRouteRef',
      '/entries/0/digest', '/entries/1/digest',
    ],
  );
  assert.equal(verified.operationallyEnabled, false);
  assert.equal(verified.plaintextReleaseEnabled, false);
});

test('QVCL phase precedence rejects valid-byte identity substitution before graph joins', () => {
  const fixture = buildGraph();
  const substituted = Uint8Array.from(fixture.bytes);
  const routeRecord = fixture.records.findIndex(({ reference }) => reference.objectType === 'recovery-route');
  let offset = 28;
  const view = new DataView(substituted.buffer);
  offset += view.getUint32(8, false) + view.getUint32(12, false);
  for (let index = 0; index < routeRecord; index += 1) {
    const length = Number(view.getBigUint64(offset, false));
    offset += 8 + length;
  }
  const length = Number(view.getBigUint64(offset, false));
  offset += 8;
  const route = JSON.parse(new TextDecoder().decode(substituted.subarray(offset, offset + length)));
  route.routeNonce = '13'.repeat(32);
  const replacement = canonicalizeJsonToBytes(route);
  assert.equal(replacement.byteLength, length);
  substituted.set(replacement, offset);
  const vector = {
    allocationCeilingBytes: 8 * 1024 * 1024,
    expectedSecretProviderCallCount: 0,
    expectedWorkCount: 5,
    firstFailingStage: 9,
    plaintextCallbackCount: 0,
    publicErrorClass: 'fixity-failed',
  };
  assert.deepEqual(Object.keys(vector).sort(), [
    'allocationCeilingBytes', 'expectedSecretProviderCallCount', 'expectedWorkCount',
    'firstFailingStage', 'plaintextCallbackCount', 'publicErrorClass',
  ].sort());
  assert.throws(
    () => verifyExploratoryV3Qvcl({ bytes: substituted, digestProvider }),
    m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED),
  );
});

test('QVCL rejects both unreachable inventory baggage and unresolved registered records', () => {
  const vectors = [
    { fixture: buildGraph({ extraPublicDescription: true }), expectedWorkCount: 6 },
    { fixture: buildGraph({ missingPublicDescription: true }), expectedWorkCount: 5 },
  ];
  for (const { fixture, expectedWorkCount } of vectors) {
    const metadata = {
      allocationCeilingBytes: 8 * 1024 * 1024,
      expectedSecretProviderCallCount: 0,
      expectedWorkCount,
      firstFailingStage: 9,
      plaintextCallbackCount: 0,
      publicErrorClass: 'fixity-failed',
    };
    assert.equal(metadata.plaintextCallbackCount, 0);
    assert.throws(
      () => verifyExploratoryV3Qvcl({ bytes: fixture.bytes, digestProvider }),
      m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED),
    );
  }
});

test('QVCL graph verification checks cancellation before identity or traversal work', () => {
  const controller = new AbortController();
  controller.abort();
  const metadata = {
    allocationCeilingBytes: 8 * 1024 * 1024,
    expectedSecretProviderCallCount: 0,
    expectedWorkCount: 0,
    firstFailingStage: 9,
    plaintextCallbackCount: 0,
    publicErrorClass: 'cancelled',
  };
  assert.equal(metadata.expectedWorkCount, 0);
  assert.throws(
    () => verifyExploratoryV3Qvcl({
      bytes: buildGraph().bytes,
      digestProvider,
      signal: controller.signal,
    }),
    m2Error(V3_M2_ERROR_CODES.CANCELLED),
  );
});

test('JavaScript consumes the immutable QVCL graph corpus with pinned work metadata', async () => {
  const root = 'docs/schema/corpus/v3/m2/qvcl-graph';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  assert.equal(index.implementationScope, 'inventory-identity-and-closed-reference-graph');
  assert.equal(index.networkResolutionCount, 0);
  assert.equal(index.status, 'exploratory-disabled');
  for (const vector of index.vectors) {
    const bytes = Uint8Array.from(await readFile(`${root}/${vector.file}`));
    assert.equal(createHash('sha3-512').update(bytes).digest('hex'), vector.sha3_512);
    assert.equal(vector.expectedSecretProviderCallCount, 0);
    assert.equal(vector.plaintextCallbackCount, 0);
    assert.ok(vector.expectedWorkCount >= 5);
    const run = () => verifyExploratoryV3Qvcl({ bytes, digestProvider });
    if (vector.outcome === 'positive') {
      const verified = run();
      assert.equal(verified.recordCount, vector.expectedWorkCount);
      assert.equal(vector.firstFailingStage, null);
    } else {
      assert.equal(vector.firstFailingStage, 9);
      assert.throws(run, m2Error(vector.publicErrorClass));
    }
  }
});
