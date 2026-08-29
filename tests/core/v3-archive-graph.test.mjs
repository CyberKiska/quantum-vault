import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { validateExploratoryV3ArchiveGraph } from '../../src/core/crypto/v3/archive-objects/archive-graph.js';
import { readExploratoryV3ArchiveState } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { readExploratoryV3CeremonyResult } from '../../src/core/crypto/v3/archive-objects/ceremony-result.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  V3ArchiveObjectError,
} from '../../src/core/crypto/v3/archive-objects/common.js';
import { readExploratoryV3ParticipantSet } from '../../src/core/crypto/v3/archive-objects/participant-set.js';
import { readExploratoryV3RecoveryRoute } from '../../src/core/crypto/v3/archive-objects/recovery-route.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const SOURCE_ROOT = 'docs/schema/corpus/v3/preimages';

let envelopeTemplate;
let provider;
let sources;

before(async () => {
  const [state, cohort, route, participantSet, ceremony, kat] = await Promise.all([
    'stateId',
    'cohortId',
    'recoveryRouteId',
    'participantSetId',
    'ceremonyResultId',
  ].map((id) => readFile(`${SOURCE_ROOT}/${id}.source.json`, 'utf8').then(JSON.parse))
    .concat(readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8').then(JSON.parse)));
  sources = {
    ceremony: ceremony.source,
    cohort: cohort.source,
    participantSet: participantSet.source,
    route: route.source,
    state: state.source,
  };
  const frame = Uint8Array.from(Buffer.from(kat.expected.envelopeFrameHex, 'hex'));
  envelopeTemplate = JSON.parse(new TextDecoder().decode(frame.subarray(12)));
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  provider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

function bytes(value) {
  return canonicalizeJsonToBytes(value);
}

function typedReference(objectType, digit) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: digit.repeat(128),
    objectType,
  };
}

function readState(value) {
  return readExploratoryV3ArchiveState({ bytes: bytes(value), digestProvider: provider });
}

function readRoute(value) {
  return readExploratoryV3RecoveryRoute({ bytes: bytes(value), digestProvider: provider });
}

function envelopeFor({ routeRef, state }) {
  const envelope = structuredClone(envelopeTemplate);
  envelope.manifest.archiveId = state.archiveId;
  envelope.manifest.payloadRef = structuredClone(state.payloadRef);
  envelope.manifest.slots[0].recoveryRouteRef = structuredClone(routeRef);
  return envelope;
}

function buildPersonalGraph() {
  const stateValue = structuredClone(sources.state);
  const state = readState(stateValue);
  const routeValue = structuredClone(sources.route);
  routeValue.archiveId = stateValue.archiveId;
  const route = readRoute(routeValue);
  const cohort = structuredClone(sources.cohort);
  cohort.archiveId = stateValue.archiveId;
  cohort.stateRef = structuredClone(state.reference);
  cohort.recoveryRouteRef = structuredClone(route.reference);
  const envelope = envelopeFor({ routeRef: route.reference, state: stateValue });
  return {
    ceremonyResultBytes: null,
    cohort,
    envelope,
    envelopeRef: structuredClone(stateValue.envelopeRef),
    participantSetBytes: null,
    route: routeValue,
    state: stateValue,
  };
}

function graphArgs(graph) {
  return {
    ceremonyResultBytes: graph.ceremonyResultBytes === null
      ? null
      : bytes(graph.ceremonyResultBytes),
    cohortBytes: bytes(graph.cohort),
    digestProvider: provider,
    envelopeBytes: bytes(graph.envelope),
    envelopeRef: graph.envelopeRef,
    participantSetBytes: graph.participantSetBytes === null
      ? null
      : bytes(graph.participantSetBytes),
    recoveryRouteBytes: bytes(graph.route),
    stateBytes: bytes(graph.state),
  };
}

function buildRosteredGraph() {
  const graph = buildPersonalGraph();
  graph.state.operatingProfileId = 'QV-OPERATING-AUDITED-ARCHIVE-v1';
  graph.state.archiveApprovalPolicyRef = typedReference('archive-approval-policy', 'c');
  graph.state.governanceRootRef = typedReference('governance-root', 'd');
  const state = readState(graph.state);

  const participantSet = structuredClone(sources.participantSet);
  participantSet.archiveId = graph.state.archiveId;
  const participantSetResult = readExploratoryV3ParticipantSet({
    bytes: bytes(participantSet),
    digestProvider: provider,
  });

  const ceremony = structuredClone(sources.ceremony);
  ceremony.archiveId = graph.state.archiveId;
  ceremony.stateRef = structuredClone(state.reference);
  ceremony.recoveryRouteRef = structuredClone(readRoute(graph.route).reference);
  ceremony.participantSetRef = structuredClone(participantSetResult.reference);
  ceremony.fragmentCount = 3;
  ceremony.outputCardinality = 3;
  ceremony.rootDescriptor.leafCount = 3;
  ceremony.shareCount = 3;
  const ceremonyResult = readExploratoryV3CeremonyResult({
    bytes: bytes(ceremony),
    digestProvider: provider,
  });

  graph.cohort.stateRef = structuredClone(state.reference);
  graph.cohort.recoveryRouteRef = structuredClone(readRoute(graph.route).reference);
  graph.cohort.participantSetRef = structuredClone(participantSetResult.reference);
  graph.cohort.ceremonyResultRef = structuredClone(ceremonyResult.reference);
  graph.cohort.fragmentCount = 3;
  graph.cohort.outputCardinality = 3;
  graph.cohort.rootDescriptor.leafCount = 3;
  graph.cohort.shareCount = 3;
  graph.envelope = envelopeFor({
    routeRef: graph.cohort.recoveryRouteRef,
    state: graph.state,
  });
  graph.ceremonyResultBytes = ceremony;
  graph.participantSetBytes = participantSet;
  return graph;
}

function assertRelationshipError(error) {
  return error instanceof V3ArchiveObjectError
    && error.code === V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID
    && !error.message.includes('secret');
}

test('archive graph establishes the exact personal structural route join only', () => {
  const report = validateExploratoryV3ArchiveGraph(graphArgs(buildPersonalGraph()));
  assert.deepEqual({
    authorityEstablished: report.authorityEstablished,
    envelopeIdentityEstablished: report.envelopeIdentityEstablished,
    graphIntegrityEstablished: report.graphIntegrityEstablished,
    holderJoin: report.holderJoin,
    leafSetJoinEstablished: report.leafSetJoinEstablished,
    operationallyEnabled: report.operationallyEnabled,
    plaintextReleaseEnabled: report.plaintextReleaseEnabled,
    predecessorJoin: report.predecessorJoin,
    structuralJoinsEstablished: report.structuralJoinsEstablished,
    universalRecoveryRouteJoinEstablished: report.universalRecoveryRouteJoinEstablished,
  }, {
    authorityEstablished: false,
    envelopeIdentityEstablished: false,
    graphIntegrityEstablished: false,
    holderJoin: 'personal-not-applicable',
    leafSetJoinEstablished: false,
    operationallyEnabled: false,
    plaintextReleaseEnabled: false,
    predecessorJoin: 'not-applicable',
    structuralJoinsEstablished: true,
    universalRecoveryRouteJoinEstablished: true,
  });
});

test('archive graph closes the rostered result-to-cohort equality relation', () => {
  const report = validateExploratoryV3ArchiveGraph(graphArgs(buildRosteredGraph()));
  assert.equal(report.holderJoin, 'rostered-structural-match');
  assert.equal(report.predecessorJoin, 'not-applicable');
  assert.equal(report.references.participantSet.objectType, 'participant-set');
  assert.equal(report.references.ceremonyResult.objectType, 'custody-ceremony-result');
  assert.equal(report.authorityEstablished, false);
});

test('archive graph rejects archive, payload, state, and universal route substitution', () => {
  for (const mutate of [
    (graph) => { graph.envelope.manifest.archiveId = 'e'.repeat(64); },
    (graph) => { graph.envelope.manifest.payloadRef = typedReference('immutable-payload', 'e'); },
    (graph) => { graph.cohort.stateRef = typedReference('archive-state', 'e'); },
    (graph) => { graph.envelope.manifest.slots[0].recoveryRouteRef = typedReference('recovery-route', 'e'); },
  ]) {
    const graph = buildPersonalGraph();
    mutate(graph);
    assert.throws(() => validateExploratoryV3ArchiveGraph(graphArgs(graph)), assertRelationshipError);
  }
});

test('archive graph rejects hidden roster objects on the personal branch', () => {
  const graph = buildPersonalGraph();
  graph.participantSetBytes = structuredClone(sources.participantSet);
  assert.throws(() => validateExploratoryV3ArchiveGraph(graphArgs(graph)), assertRelationshipError);
});

test('archive graph rejects a one-field ceremony/cohort mismatch even with a recomputed result ref', () => {
  const graph = buildRosteredGraph();
  graph.ceremonyResultBytes.distributionNonce = 'e'.repeat(64);
  const recomputed = readExploratoryV3CeremonyResult({
    bytes: bytes(graph.ceremonyResultBytes),
    digestProvider: provider,
  });
  graph.cohort.ceremonyResultRef = structuredClone(recomputed.reference);
  assert.throws(() => validateExploratoryV3ArchiveGraph(graphArgs(graph)), assertRelationshipError);
});

test('archive graph requires both exact roster objects for a rostered cohort', () => {
  for (const missing of ['participantSetBytes', 'ceremonyResultBytes']) {
    const graph = buildRosteredGraph();
    graph[missing] = null;
    assert.throws(() => validateExploratoryV3ArchiveGraph(graphArgs(graph)), assertRelationshipError);
  }
});
