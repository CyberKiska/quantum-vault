import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildV3G0AcceptanceCheckpoint,
  verifyV3G0AcceptanceCheckpoint,
} from '../../scripts/lib/v3-g0-checkpoint.mjs';
import { buildV3GroundworkBaselineRecord } from '../../scripts/lib/v3-groundwork-baseline.mjs';

const EMPTY_SHA3_512 = 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26';

function file(path, fill = '1', byteLength = 1) {
  return { byteLength, path, sha3_512: fill.repeat(128) };
}

function manifest(files = [file('scripts/gate.mjs'), file('src/core.js', '2')]) {
  return {
    files,
    format: 'quantum-vault-v3-protected-tree-manifest/v1',
    paths: ['scripts', 'src'],
    totalBytes: files.reduce((sum, entry) => sum + entry.byteLength, 0),
  };
}

function baselineRecord() {
  return buildV3GroundworkBaselineRecord({
    manifest: manifest(),
    source: {
      captureMode: 'clean-git-protected-tree',
      gitCommit: '3'.repeat(40),
      gitStatusPorcelainSha3_512: EMPTY_SHA3_512,
      gitTree: '4'.repeat(40),
      protectedPathsClean: true,
    },
  });
}

function inputs() {
  return {
    authorizationReport: {
      format: 'quantum-vault-v3-authorization-verification-report/v1',
      result: 'verified-authorized',
      verifiedPrincipals: ['principal:automated-security-review'],
    },
    dispositionRecord: {
      format: 'quantum-vault-v3-review-disposition-registry/v1',
      status: 'g0-accepted-later-gates-blocked',
    },
    groundworkBaselineRecord: baselineRecord(),
    readinessReport: {
      blockerCount: 0,
      blockers: [],
      evaluated: { adrs: 16 },
      ready: true,
    },
    reviewBundleManifest: {
      canonicalization: 'RFC8785',
      digestAlgorithm: 'SHA3-512',
      excludedMutableOutputs: [],
      files: [{ byteLength: 1, path: 'decision.md', sha3_512: '5'.repeat(128) }],
      format: 'quantum-vault-v3-private-review-bundle-manifest/v1',
      preimageProfile: 'QV-PRIVATE-REVIEW-BUNDLE-JCS-v1',
    },
  };
}

test('G0 checkpoint binds zero-blocker readiness, authorization, dispositions, review subject, and baseline', () => {
  const evidence = inputs();
  const checkpoint = buildV3G0AcceptanceCheckpoint({ ...evidence, implementationRootsAtAcceptance: [] });
  const report = verifyV3G0AcceptanceCheckpoint({
    ...evidence,
    checkpoint,
    currentImplementationRoots: [],
    currentProtectedTree: evidence.groundworkBaselineRecord.subject.manifest,
  });
  assert.equal(report.checkpointDigest, checkpoint.digestValue);
  assert.equal(report.predecessorFiles, 2);
  assert.equal(report.newProtectedFiles, 0);
});

test('G0 checkpoint permits only new M1 files beneath the exact accepted protected root', () => {
  const evidence = inputs();
  const checkpoint = buildV3G0AcceptanceCheckpoint({ ...evidence, implementationRootsAtAcceptance: [] });
  const currentFiles = [
    ...evidence.groundworkBaselineRecord.subject.manifest.files,
    file('src/core/crypto/v3/reader.js', '6'),
  ].sort((left, right) => left.path < right.path ? -1 : 1);
  const report = verifyV3G0AcceptanceCheckpoint({
    ...evidence,
    checkpoint,
    currentImplementationRoots: ['src/core/crypto/v3'],
    currentProtectedTree: manifest(currentFiles),
  });
  assert.equal(report.newProtectedFiles, 1);

  const forbiddenFiles = [
    ...evidence.groundworkBaselineRecord.subject.manifest.files,
    file('scripts/bypass.mjs', '7'),
  ].sort((left, right) => left.path < right.path ? -1 : 1);
  assert.throws(
    () => verifyV3G0AcceptanceCheckpoint({
      ...evidence,
      checkpoint,
      currentImplementationRoots: ['src/core/crypto/v3'],
      currentProtectedTree: manifest(forbiddenFiles),
    }),
    /forbiddenAdded=scripts\/bypass\.mjs/,
  );
});

test('G0 checkpoint rejects mutation or removal of every predecessor file', () => {
  const evidence = inputs();
  const checkpoint = buildV3G0AcceptanceCheckpoint({ ...evidence, implementationRootsAtAcceptance: [] });
  const changed = manifest([file('scripts/gate.mjs', '8'), file('src/core.js', '2')]);
  assert.throws(
    () => verifyV3G0AcceptanceCheckpoint({
      ...evidence,
      checkpoint,
      currentImplementationRoots: [],
      currentProtectedTree: changed,
    }),
    /changed=scripts\/gate\.mjs/,
  );
  const removed = manifest([file('src/core.js', '2')]);
  assert.throws(
    () => verifyV3G0AcceptanceCheckpoint({
      ...evidence,
      checkpoint,
      currentImplementationRoots: [],
      currentProtectedTree: removed,
    }),
    /removed=scripts\/gate\.mjs/,
  );
});

test('G0 checkpoint cannot be created from blocked or unauthenticated evidence', () => {
  const blocked = inputs();
  blocked.readinessReport.ready = false;
  blocked.readinessReport.blockerCount = 1;
  blocked.readinessReport.blockers = [{ code: 'BLOCKED' }];
  assert.throws(() => buildV3G0AcceptanceCheckpoint({ ...blocked, implementationRootsAtAcceptance: [] }), /zero-blocker readiness/);

  const unauthorized = inputs();
  unauthorized.authorizationReport.result = 'unsupported';
  assert.throws(() => buildV3G0AcceptanceCheckpoint({ ...unauthorized, implementationRootsAtAcceptance: [] }), /verified authorization/);

  assert.throws(
    () => buildV3G0AcceptanceCheckpoint({ ...inputs(), implementationRootsAtAcceptance: ['src/core/crypto/v3'] }),
    /zero implementation roots/,
  );
});

test('G0 checkpoint rejects substituted evidence and self-digest mutation', () => {
  const evidence = inputs();
  const checkpoint = buildV3G0AcceptanceCheckpoint({ ...evidence, implementationRootsAtAcceptance: [] });
  const substituted = structuredClone(evidence.authorizationReport);
  substituted.verifiedPrincipals = ['principal:unreviewed'];
  assert.throws(
    () => verifyV3G0AcceptanceCheckpoint({
      ...evidence,
      authorizationReport: substituted,
      checkpoint,
      currentImplementationRoots: [],
      currentProtectedTree: evidence.groundworkBaselineRecord.subject.manifest,
    }),
    /authorization report reference digest mismatch/,
  );

  const mutation = structuredClone(checkpoint);
  mutation.subject.m1DeltaPolicy.allowedNewRoots.push('src/unreviewed');
  assert.throws(
    () => verifyV3G0AcceptanceCheckpoint({
      ...evidence,
      checkpoint: mutation,
      currentImplementationRoots: [],
      currentProtectedTree: evidence.groundworkBaselineRecord.subject.manifest,
    }),
    /allowed-new-root set mismatch|checkpoint digest mismatch/,
  );
});
