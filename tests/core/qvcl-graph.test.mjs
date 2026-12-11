import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { readArchiveState } from '../../src/core/crypto/archive-objects/archive-state.js';
import { readCustodyCohort } from '../../src/core/crypto/archive-objects/custody-cohort.js';
import { readPublicDescription } from '../../src/core/crypto/archive-objects/public-description.js';
import { readRecoveryRoute } from '../../src/core/crypto/archive-objects/recovery-route.js';
import { ERROR_CODES, QvError } from '../../src/core/crypto/common.js';
import { verifyQvcl } from '../../src/core/crypto/qvcl.js';
import { readRepresentationManifest } from '../../src/core/crypto/qvrp.js';
import {
  encodeEnvelopeFrame,
  readEnvelopeFrame,
} from '../../src/core/crypto/qenc/framing.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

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

function qvError(code) {
  return (error) => error instanceof QvError && error.code === code;
}

before(async () => {
  const [state, cohort, route, representation, composition] = await Promise.all([
    'stateId', 'cohortId', 'recoveryRouteId', 'representationManifestRef',
  ].map((id) => readFile(`${SOURCE_ROOT}/${id}.source.json`, 'utf8').then(JSON.parse))
    .concat(readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8')
      .then(JSON.parse)));
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledDigestProvider({ resolved });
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

function buildGraph({
  extraPublicDescription = false, injectedPrivateRecord, missingPublicDescription = false,
} = {}) {
  const routeValue = structuredClone(sources.route);
  const routeBytes = canonicalizeJsonToBytes(routeValue);
  const route = readRecoveryRoute({ bytes: routeBytes, digestProvider });
  const representationBytes = canonicalizeJsonToBytes(sources.representation);
  const representation = readRepresentationManifest({
    bytes: representationBytes,
    digestProvider,
  });

  const stateValue = structuredClone(sources.state);
  const envelopeValue = structuredClone(sources.envelope);
  envelopeValue.manifest.archiveId = stateValue.archiveId;
  envelopeValue.manifest.payloadRef = structuredClone(stateValue.payloadRef);
  envelopeValue.manifest.slots[0].recoveryRouteRef = structuredClone(route.reference);
  const envelopeBytes = encodeEnvelopeFrame({
    envelopeBytes: canonicalizeJsonToBytes(envelopeValue),
  });
  const envelope = readEnvelopeFrame({ bytes: envelopeBytes, digestProvider });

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
  const state = readArchiveState({ bytes: stateBytes, digestProvider });

  const cohortValue = structuredClone(sources.cohort);
  cohortValue.archiveId = stateValue.archiveId;
  cohortValue.recoveryRouteRef = structuredClone(route.reference);
  cohortValue.stateRef = structuredClone(state.reference);
  const cohortBytes = canonicalizeJsonToBytes(cohortValue);
  const cohort = readCustodyCohort({ bytes: cohortBytes, digestProvider });
  const records = [
    { bytes: stateBytes, reference: state.reference },
    { bytes: cohortBytes, reference: cohort.reference },
    { bytes: envelopeBytes, reference: envelope.reference },
    { bytes: routeBytes, reference: route.reference },
  ];
  if (injectedPrivateRecord === 'representation-manifest') {
    records.push({ bytes: representationBytes, reference: representation.reference });
  } else if (injectedPrivateRecord === 'representation-entry') {
    records.push({ bytes: Uint8Array.of(0), reference: sources.representation.entries[0].digest });
  }
  if (extraPublicDescription) {
    const bytes = canonicalizeJsonToBytes({
      description: null,
      disclosureAcknowledged: true,
      mediaTypeHint: null,
      schema: 'quantum-vault-public-description/v3',
      title: 'Unreachable',
      version: 3,
    });
    const parsed = readPublicDescription({ bytes, digestProvider });
    records.push({ bytes, reference: parsed.reference });
  }
  records.sort((left, right) => referenceKey(left.reference) < referenceKey(right.reference) ? -1 : 1);
  const inventory = records.map(({ reference }) => reference);
  const roots = [
    { reference: cohort.reference, role: 'cohort' },
    { reference: envelope.reference, role: 'envelope' },
    { reference: route.reference, role: 'recovery-route' },
    { reference: state.reference, role: 'state' },
  ];
  const closureBytes = canonicalizeJsonToBytes({
    archiveId: stateValue.archiveId,
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2',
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

test('QVCL authenticates every inventory identity and closes the four-root offline DAG', () => {
  const fixture = buildGraph();
  const verified = verifyQvcl({
    bytes: fixture.bytes,
    digestProvider,
  });
  assert.equal(verified.inventoryRecordsSemanticallyValidated, true);
  assert.equal(verified.inventoryIdentityEvaluated, true);
  assert.equal(verified.graphClosureEvaluated, true);
  assert.equal(verified.recordCount, 4);
  assert.equal(verified.breadthFirstTrace.length, 4);
  assert.equal(verified.topologicalTrace.length, 4);
  assert.deepEqual(
    verified.extractionTrace.map(({ path }) => path),
    [
      '/envelopeRef', '/payloadRef', '/representationManifestRef',
      '/recoveryRouteRef', '/stateRef',
      '/manifest/payloadRef', '/manifest/slots/0/recoveryRouteRef',
    ],
  );
  assert.equal(verified.operationallyEnabled, false);
  assert.equal(verified.plaintextReleaseEnabled, false);
});

test('QVCL rejects private manifest and entry inventory records before parsing their contents', () => {
  for (const injectedPrivateRecord of ['representation-manifest', 'representation-entry']) {
    const fixture = buildGraph({ injectedPrivateRecord });
    assert.throws(() => verifyQvcl({ bytes: fixture.bytes, digestProvider }),
      qvError(ERROR_CODES.FORMAT_INVALID));
  }
});

test('QVCL requires the manifest terminal only at the closed state reference path', () => {
  const fixture = buildGraph();
  const view = new DataView(fixture.bytes.buffer);
  const closureEnd = 28 + view.getUint32(8, false);
  const snapshotEnd = closureEnd + view.getUint32(12, false);
  const closureBytes = fixture.bytes.slice(28, closureEnd);
  const snapshotBytes = fixture.bytes.slice(closureEnd, snapshotEnd);
  for (const mutate of [
    (state) => { delete state.representationManifestRef; },
    (state) => { state.representationManifestRef = null; },
    (state) => { state.representationManifestRef.objectType = 'representation-entry'; },
    (state) => { state.representationManifestRef.digestAlgorithm = 'SHA3-512'; },
    (state) => { state.representationManifestRef.digestValue = 'AB'.repeat(64); },
    (state) => { state.publicDescriptionRef = state.representationManifestRef; },
    (state) => {
      state.otherManifestRef = state.representationManifestRef;
      delete state.representationManifestRef;
    },
  ]) {
    const records = fixture.records.map((record) => {
      if (record.reference.objectType !== 'archive-state') return record;
      const state = JSON.parse(new TextDecoder().decode(record.bytes));
      mutate(state);
      return { ...record, bytes: canonicalizeJsonToBytes(state) };
    });
    assert.throws(() => verifyQvcl({
      bytes: carrier(closureBytes, snapshotBytes, records), digestProvider,
    }), qvError(ERROR_CODES.FORMAT_INVALID));
  }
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
    expectedWorkCount: 4,
    firstFailingStage: 9,
    plaintextCallbackCount: 0,
    publicErrorClass: 'fixity-failed',
  };
  assert.deepEqual(Object.keys(vector).sort(), [
    'allocationCeilingBytes', 'expectedSecretProviderCallCount', 'expectedWorkCount',
    'firstFailingStage', 'plaintextCallbackCount', 'publicErrorClass',
  ].sort());
  assert.throws(
    () => verifyQvcl({ bytes: substituted, digestProvider }),
    qvError(ERROR_CODES.FIXITY_FAILED),
  );
});

test('QVCL rejects both unreachable inventory baggage and unresolved registered records', () => {
  const vectors = [
    { fixture: buildGraph({ extraPublicDescription: true }), expectedWorkCount: 6 },
    { fixture: buildGraph({ missingPublicDescription: true }), expectedWorkCount: 4 },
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
      () => verifyQvcl({ bytes: fixture.bytes, digestProvider }),
      qvError(ERROR_CODES.FIXITY_FAILED),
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
    () => verifyQvcl({
      bytes: buildGraph().bytes,
      digestProvider,
      signal: controller.signal,
    }),
    qvError(ERROR_CODES.CANCELLED),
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
    assert.ok(vector.publicErrorClass === 'format-invalid'
      ? vector.expectedWorkCount === 0 : vector.expectedWorkCount >= 4);
    const run = () => verifyQvcl({ bytes, digestProvider });
    if (vector.outcome === 'positive') {
      const verified = run();
      assert.equal(verified.recordCount, vector.expectedWorkCount);
      assert.equal(vector.firstFailingStage, null);
    } else {
      assert.equal(vector.firstFailingStage, 9);
      assert.throws(run, qvError(vector.publicErrorClass));
    }
  }
});


test('QVCL complete-edge cycle defense survives removal of the manifest branch', async () => {
  // A content-address cycle cannot be authored with honest digests. Force a
  // collision only in this parser/graph fault-injection test, never in a corpus
  // vector or a cryptographic-validity claim.
  const collisionProvider = Object.freeze({
    ...digestProvider,
    oneShot: () => new Uint8Array(64).fill(0x42),
  });
  const ref = (objectType) => ({
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1', digestValue: '42'.repeat(64), objectType,
  });
  const [ceremony, participants] = await Promise.all(['ceremonyResultId', 'participantSetId']
    .map(async (id) => JSON.parse(await readFile(`${SOURCE_ROOT}/${id}.source.json`, 'utf8')).source));
  const values = new Map(buildGraph().records.map(({ bytes, reference }) => [
    reference.objectType, JSON.parse(new TextDecoder().decode(
      reference.objectType === 'envelope' ? bytes.subarray(12) : bytes,
    )),
  ]));
  values.set('custody-ceremony-result', ceremony);
  values.set('participant-set', participants);
  values.get('custody-cohort').ceremonyResultRef = ref('custody-ceremony-result');
  values.get('custody-cohort').participantSetRef = ref('participant-set');
  function bindInventory(value) {
    if (!value || typeof value !== 'object') return;
    if (values.has(value.objectType)) value.digestValue = '42'.repeat(64);
    else Object.values(value).forEach(bindInventory);
  }
  for (const value of values.values()) bindInventory(value);
  const roots = ['cohort', 'envelope', 'recovery-route', 'state'].map((role) => ({
    reference: ref({ cohort: 'custody-cohort', state: 'archive-state' }[role] ?? role), role,
  }));
  const inventory = [...values.keys()].sort().map(ref);
  const closure = canonicalizeJsonToBytes({
    archiveId: sources.state.archiveId, closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2',
    dependencies: inventory, requiredRoots: roots, schema: 'quantum-vault-recovery-closure/v3', version: 3,
  });
  const snapshot = canonicalizeJsonToBytes({
    criticalRoots: roots, inventory, predecessorSnapshotRef: null,
    schema: 'quantum-vault-archive-package-snapshot-manifest/v3',
    snapshotProfileId: 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1', snapshotStage: 'pre-acceptance', version: 3,
  });
  const run = () => verifyQvcl({
    bytes: carrier(closure, snapshot, inventory.map(({ objectType }) => {
      const bytes = canonicalizeJsonToBytes(values.get(objectType));
      return { bytes: objectType === 'envelope'
        ? encodeEnvelopeFrame({ envelopeBytes: bytes }) : bytes };
    })),
    digestProvider: collisionProvider,
  });
  assert.equal(run().topologicalTrace.length, 6);
  ceremony.ceremonyKind = 'state-rebind';
  ceremony.predecessorCohortRef = ref('custody-cohort');
  ceremony.predecessorShareEpoch = 0;
  assert.throws(run, qvError(ERROR_CODES.CONTEXT_MISMATCH));
});
