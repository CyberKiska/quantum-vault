import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import {
  V3_G0_CHECKPOINT_FORMAT,
  V3_G0_CHECKPOINT_PROFILE,
  buildV3G0AcceptanceCheckpoint,
  verifyV3G0AcceptanceCheckpoint,
} from '../../scripts/lib/v3-g0-checkpoint.mjs';
import { V3_G0_APPROVAL_REPORT_PROFILE, V3_G0_AUTHORITY_POLICY_PROFILE } from '../../scripts/lib/v3-g0-approval.mjs';
import { V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE } from '../../scripts/lib/v3-g0-acceptance-snapshot.mjs';
import { V3_G0_DISPOSITION_SNAPSHOT_PROFILE } from '../../scripts/lib/v3-g0-disposition.mjs';
import {
  V3_G0_FINAL_READINESS_PROFILE,
  V3_G0_PREAUTHORIZATION_READINESS_PROFILE,
} from '../../scripts/lib/v3-g0-readiness-core.mjs';
import {
  V3_G0_SUCCESSOR_PHASE,
  V3_M1_DELTA_POLICY,
  V3_M1_DELTA_POLICY_DIGEST,
} from '../../scripts/lib/v3-g0-transition.mjs';
import { V3_GROUNDWORK_BASELINE_PROFILE } from '../../scripts/lib/v3-groundwork-baseline.mjs';
import {
  V3_PRIVATE_REVIEW_BUNDLE_PROFILE,
  V3_PRIVATE_REVIEW_PACKET_BYTES_PROFILE,
} from '../../scripts/lib/v3-private-review-packet.mjs';
import {
  captureV3G0ReadinessEvidenceFromRawOptions,
} from '../../scripts/verify-v3-g0-readiness.mjs';
import { privateHandoff } from '../helpers/private-handoff.mjs';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

const ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

function digestJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function ref(preimageProfile, fill) {
  return {
    digestAlgorithm: 'SHA3-512',
    digestValue: fill.repeat(128),
    preimageProfile,
  };
}

function checkpointFixture() {
  const subject = {
    acceptanceSnapshotRef: ref(V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE, '1'),
    acceptedDecision: 'accept-g0-predecessor-root',
    authorityPolicyRef: ref(V3_G0_AUTHORITY_POLICY_PROFILE, '5'),
    authorizationReportRef: ref(V3_G0_APPROVAL_REPORT_PROFILE, '6'),
    dispositionRegistryRef: ref('QV-G0-DISPOSITION-REGISTRY-JCS-v1', '7'),
    finalReadinessReportRef: ref(V3_G0_FINAL_READINESS_PROFILE, '8'),
    g0DispositionSnapshotRef: ref(V3_G0_DISPOSITION_SNAPSHOT_PROFILE, '9'),
    groundworkBaselineRef: ref(V3_GROUNDWORK_BASELINE_PROFILE, '2'),
    m1DeltaPolicy: structuredClone(V3_M1_DELTA_POLICY),
    preauthorizationReadinessRef: ref(V3_G0_PREAUTHORIZATION_READINESS_PROFILE, '3'),
    predecessorPhase: 'g0-review',
    privateReviewPacketRef: ref(V3_PRIVATE_REVIEW_PACKET_BYTES_PROFILE, '4'),
    reviewRevisionRef: ref(V3_PRIVATE_REVIEW_BUNDLE_PROFILE, 'a'),
    successorPhase: V3_G0_SUCCESSOR_PHASE,
    transitionContext: {
      acceptanceSnapshotDigest: '1'.repeat(128),
      groundworkBaselineDigest: '2'.repeat(128),
      m1DeltaPolicyDigest: V3_M1_DELTA_POLICY_DIGEST,
      preauthorizationReadinessDigest: '3'.repeat(128),
      privateReviewPacketDigest: '4'.repeat(128),
      successorPhase: V3_G0_SUCCESSOR_PHASE,
    },
  };
  return {
    digestAlgorithm: 'SHA3-512',
    digestValue: digestJson(subject),
    format: V3_G0_CHECKPOINT_FORMAT,
    preimageProfile: V3_G0_CHECKPOINT_PROFILE,
    subject,
  };
}

function rawOptions(authorityDigest = '5'.repeat(128)) {
  return {
    expectedAuthorityPolicyDigest: authorityDigest,
    readinessOptions: {
      approvalEnvelopes: [{
        path: 'docs/internal/rework-v3/approval-evidence/does-not-exist-g0-envelope.json',
        sha3_512: '6'.repeat(128),
      }],
      authorityPolicyPath: resolve(ROOT_DIR, 'does-not-exist-g0-policy.json'),
      authorityPolicySha3_512: authorityDigest,
      groundworkBaselinePath: resolve(ROOT_DIR, 'does-not-exist-g0-baseline.json'),
      groundworkBaselineSha3_512: '7'.repeat(128),
      reviewPacketPath: resolve(ROOT_DIR, 'does-not-exist-g0-review.packet'),
      reviewPacketSha3_512: '8'.repeat(128),
      rootDir: ROOT_DIR,
    },
  };
}

function redigest(checkpoint) {
  checkpoint.digestValue = digestJson(checkpoint.subject);
  return checkpoint;
}

test('G0 checkpoint v3 is a single initial acceptance root with no mutation grant', async () => {
  const checkpoint = checkpointFixture();
  assert.equal(checkpoint.format, 'quantum-vault-v3-g0-acceptance-checkpoint/v3');
  assert.equal(checkpoint.preimageProfile, 'QV-G0-ACCEPTANCE-CHECKPOINT-JCS-v3');
  assert.equal(checkpoint.subject.predecessorPhase, 'g0-review');
  assert.equal(checkpoint.subject.successorPhase, 'm1-implementation');
  assert.equal(checkpoint.subject.m1DeltaPolicy.changeSetAuthorization.g0GrantsMutationAuthority, false);
  assert.equal('sequence' in checkpoint.subject, false);
  assert.equal('predecessorCheckpointRef' in checkpoint.subject, false);

  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({ checkpoint, ...rawOptions() }),
    /ENOENT|no such file or directory/i,
  );
});

test('construction is async and requires raw digest-pinned evidence', async () => {
  const result = buildV3G0AcceptanceCheckpoint(rawOptions());
  assert(result instanceof Promise);
  await assert.rejects(result, /ENOENT|no such file or directory/i);

  const cwdAmbiguous = rawOptions();
  cwdAmbiguous.readinessOptions.reviewPacketPath = 'relative-review.packet';
  await assert.rejects(
    buildV3G0AcceptanceCheckpoint(cwdAmbiguous),
    /reviewPacketPath must be an absolute path/,
  );
});

test('checkpoint construction snapshots accessor-backed caller options once', async () => {
  const initial = rawOptions();
  let policyDigestReads = 0;
  let readinessOptionsReads = 0;
  const accessorBacked = {};
  Object.defineProperties(accessorBacked, {
    expectedAuthorityPolicyDigest: {
      enumerable: true,
      get() {
        policyDigestReads += 1;
        return policyDigestReads === 1
          ? initial.expectedAuthorityPolicyDigest
          : 'not-a-digest';
      },
    },
    readinessOptions: {
      enumerable: true,
      get() {
        readinessOptionsReads += 1;
        return readinessOptionsReads === 1
          ? initial.readinessOptions
          : { rootDir: ROOT_DIR };
      },
    },
  });

  await assert.rejects(
    buildV3G0AcceptanceCheckpoint(accessorBacked),
    /ENOENT|no such file or directory/i,
  );
  assert.equal(policyDigestReads, 1);
  assert.equal(readinessOptionsReads, 1);
});

test('forged success reports are not accepted by checkpoint construction or verification', async () => {
  const forgedReadiness = { blockerCount: 0, blockers: [], result: 'verified-ready' };
  await assert.rejects(
    buildV3G0AcceptanceCheckpoint({ ...rawOptions(), readinessReport: forgedReadiness }),
    /construction options member set mismatch/,
  );
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({
      checkpoint: checkpointFixture(),
      ...rawOptions(),
      finalReadinessReport: forgedReadiness,
    }),
    /verification options member set mismatch/,
  );
});

test('caller-supplied trees and empty implementation-root lists cannot bypass live capture', async () => {
  for (const injected of [
    { currentImplementationRoots: [] },
    { currentProtectedTree: { files: [], paths: [], totalBytes: 0 } },
    { implementationRootsAtAcceptance: [] },
  ]) {
    await assert.rejects(
      buildV3G0AcceptanceCheckpoint({ ...rawOptions(), ...injected }),
      /construction options member set mismatch/,
    );
  }
  const options = rawOptions();
  options.readinessOptions.currentImplementationRoots = [];
  await assert.rejects(
    buildV3G0AcceptanceCheckpoint(options),
    /raw readiness options member set mismatch/,
  );
});

test('authority is pinned externally and cannot be inferred from artifact-carried policy data', async () => {
  const missing = rawOptions();
  delete missing.expectedAuthorityPolicyDigest;
  await assert.rejects(
    buildV3G0AcceptanceCheckpoint(missing),
    /construction options member set mismatch/,
  );

  const malformed = rawOptions();
  malformed.expectedAuthorityPolicyDigest = 'not-a-digest';
  await assert.rejects(
    buildV3G0AcceptanceCheckpoint(malformed),
    /independently supplied authority policy digest is invalid/,
  );

  const mismatch = rawOptions('5'.repeat(128));
  mismatch.readinessOptions.authorityPolicySha3_512 = 'b'.repeat(128);
  await assert.rejects(
    buildV3G0AcceptanceCheckpoint(mismatch),
    /differs from independently supplied expected digest/,
  );

  const artifactPolicySubstitution = checkpointFixture();
  artifactPolicySubstitution.subject.authorityPolicyRef.digestValue = 'b'.repeat(128);
  redigest(artifactPolicySubstitution);
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({
      checkpoint: artifactPolicySubstitution,
      ...rawOptions('5'.repeat(128)),
    }),
    /authority policy reference differs from independently supplied expected digest/,
  );
});

test('stale or substituted preauthorization and acceptance snapshots fail closed', async () => {
  const stalePreauthorization = checkpointFixture();
  stalePreauthorization.subject.preauthorizationReadinessRef.digestValue = 'b'.repeat(128);
  redigest(stalePreauthorization);
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({ checkpoint: stalePreauthorization, ...rawOptions() }),
    /transition binds a different preauthorization report/,
  );

  const staleSnapshot = checkpointFixture();
  staleSnapshot.subject.acceptanceSnapshotRef.digestValue = 'c'.repeat(128);
  redigest(staleSnapshot);
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({ checkpoint: staleSnapshot, ...rawOptions() }),
    /transition binds a different acceptance snapshot/,
  );
});

test('self-consistent carried references still require raw report recomputation', async () => {
  const substituted = checkpointFixture();
  substituted.subject.preauthorizationReadinessRef.digestValue = 'b'.repeat(128);
  substituted.subject.transitionContext.preauthorizationReadinessDigest = 'b'.repeat(128);
  substituted.subject.acceptanceSnapshotRef.digestValue = 'c'.repeat(128);
  substituted.subject.transitionContext.acceptanceSnapshotDigest = 'c'.repeat(128);
  redigest(substituted);
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({ checkpoint: substituted, ...rawOptions() }),
    /ENOENT|no such file or directory/i,
  );
});

test('legacy checkpoint sequence and predecessor objects are rejected, not interpreted', async () => {
  const legacy = checkpointFixture();
  legacy.format = 'quantum-vault-v3-g0-acceptance-checkpoint/v2';
  legacy.preimageProfile = 'QV-G0-ACCEPTANCE-CHECKPOINT-JCS-v2';
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({ checkpoint: legacy, ...rawOptions() }),
    /format mismatch/,
  );

  const replay = checkpointFixture();
  replay.subject.sequence = 0;
  replay.subject.predecessorCheckpointRef = null;
  redigest(replay);
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({ checkpoint: replay, ...rawOptions() }),
    /subject member set mismatch/,
  );
});

test('checkpoint cannot be changed into a broad M1 mutation authorization', async () => {
  const checkpoint = checkpointFixture();
  checkpoint.subject.m1DeltaPolicy.changeSetAuthorization.g0GrantsMutationAuthority = true;
  redigest(checkpoint);
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({ checkpoint, ...rawOptions() }),
    /M1 delta policy mismatch/,
  );
});

test('content-addressed checkpoint subject rejects unauthenticated edits', async () => {
  const checkpoint = checkpointFixture();
  checkpoint.subject.dispositionRegistryRef.digestValue = 'd'.repeat(128);
  await assert.rejects(
    verifyV3G0AcceptanceCheckpoint({ checkpoint, ...rawOptions() }),
    /checkpoint digest mismatch/,
  );
});

test('current branch is substantively blocked and cannot produce a checkpoint', privateHandoff, async () => {
  const { inputs, recomputed } = await captureV3G0ReadinessEvidenceFromRawOptions({
    rootDir: ROOT_DIR,
  });
  assert.deepEqual(
    Object.keys(inputs.approvalVerification).sort(),
    [
      'authorityInputSha3_512',
      'envelopeInputPaths',
      'envelopeInputSha3_512',
      'envelopes',
      'policy',
      'status',
    ],
  );
  assert.deepEqual(inputs.approvalVerification.envelopeInputPaths, []);
  assert.deepEqual(inputs.approvalVerification.envelopeInputSha3_512, []);
  const preauthorization = recomputed.preauthorizationReport;
  assert.equal(preauthorization.result, 'blocked');
  assert(preauthorization.blockerCount > 0);
  assert(preauthorization.blockers.some((entry) => entry.code === 'G0_PRIVATE_REVIEW_LANE_UNAVAILABLE'));
  assert(preauthorization.blockers.some((entry) => entry.code === 'G0_PROTECTED_BASELINE_MANIFEST_UNAVAILABLE'));

  await assert.rejects(
    buildV3G0AcceptanceCheckpoint({
      expectedAuthorityPolicyDigest: '5'.repeat(128),
      readinessOptions: { rootDir: ROOT_DIR },
    }),
    /raw readiness options member set mismatch/,
  );
});
