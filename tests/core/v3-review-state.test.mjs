import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  assertClosedRepositoryRoot,
  detectV3M1ImplementationRoots,
  evaluateV3ReviewPhase,
  g0ReviewValidationModeForDispositionStatus,
  loadV3GroundworkBaselineRecord,
  verifyV3M1AcceptanceCheckpoint,
} from '../../scripts/verify-v3-review-state.mjs';
import {
  V3_GROUNDWORK_BASELINE_PROFILE,
  buildV3GroundworkBaselineRecord,
} from '../../scripts/lib/v3-groundwork-baseline.mjs';
import {
  V3_GROUNDWORK_PROTECTED_PATHS,
  V3_M1_IMPLEMENTATION_ROOTS,
  V3_REVIEW_PHASE_CLAIM_LIMITS,
  V3_REVIEW_PHASE_FORMAT,
  assertV3ReviewPhaseRecord,
} from '../../scripts/lib/v3-phase.mjs';

const EMPTY_SHA3_512 = 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26';

test('root instructions permit only a regular AGENTS.md and retain the closed namespace', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-agent-instructions-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await assertClosedRepositoryRoot(root);
  const instructions = join(root, 'AGENTS.md');
  await writeFile(instructions, '# Repository instructions\n');
  await assertClosedRepositoryRoot(root);

  await rm(instructions);
  await mkdir(instructions);
  await assert.rejects(() => assertClosedRepositoryRoot(root), /AGENTS.md must be a regular/);
  await rm(instructions, { recursive: true });
  await writeFile(join(root, 'README.md'), '# Readme\n');
  await symlink('README.md', instructions);
  await assert.rejects(() => assertClosedRepositoryRoot(root), /AGENTS.md must be a regular/);
  await rm(instructions);
  await writeFile(join(root, 'AGENTS.js'), 'export {};\n');
  await assert.rejects(() => assertClosedRepositoryRoot(root), /unregistered repository root entries/);
});

function source({ commit = '1'.repeat(40), tree = '2'.repeat(40) } = {}) {
  return {
    captureMode: 'clean-git-protected-tree',
    gitCommit: commit,
    gitStatusPorcelainSha3_512: EMPTY_SHA3_512,
    gitTree: tree,
    protectedPathsClean: true,
  };
}

function manifest({ paths = [...V3_GROUNDWORK_PROTECTED_PATHS], digest = '3'.repeat(128) } = {}) {
  const path = paths.includes('package.json') ? 'package.json' : `${paths[0]}/fixture.js`;
  return {
    files: [{
      byteLength: 2,
      executable: false,
      path,
      sha3_512: digest,
    }],
    format: 'quantum-vault-v3-protected-tree-manifest/v2',
    paths,
    totalBytes: 2,
  };
}

function baselineRecord(options = {}) {
  return buildV3GroundworkBaselineRecord({
    manifest: manifest(options),
    source: source(options),
  });
}

function phaseRecord(phase, baseline = baselineRecord()) {
  return {
    claimLimits: [...V3_REVIEW_PHASE_CLAIM_LIMITS],
    format: V3_REVIEW_PHASE_FORMAT,
    groundworkBaselineRef: {
      digestAlgorithm: 'SHA3-512',
      digestValue: baseline.digestValue,
      preimageProfile: V3_GROUNDWORK_BASELINE_PROFILE,
    },
    groundworkProtectedPaths: [...V3_GROUNDWORK_PROTECTED_PATHS],
    m1ImplementationRoots: [...V3_M1_IMPLEMENTATION_ROOTS],
    phase,
  };
}

async function baselineDirectory() {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-review-state-'));
  const directory = join(root, 'docs', 'schema', 'v3', 'registry', 'groundwork-baselines');
  await mkdir(directory, { recursive: true });
  return { directory, root };
}

async function writeBaselineRecord(directory, filenameDigest, record) {
  const path = join(directory, `${filenameDigest}.json`);
  await writeFile(path, `${JSON.stringify(record, null, 2)}\n`);
  return path;
}

test('phase v3 accepts only its verifier-owned closed shape and fixed policy sets', () => {
  const record = phaseRecord('g0-groundwork');
  assert.equal(assertV3ReviewPhaseRecord(record), record);
  const mutations = [
    (value) => { value.extra = true; },
    (value) => { value.groundworkBaselineRef.extra = true; },
    (value) => { value.m1ImplementationRoots = value.m1ImplementationRoots.slice(1); },
    (value) => { value.groundworkProtectedPaths = value.groundworkProtectedPaths.slice(1); },
    (value) => { value.claimLimits[0] = 'groundwork is accepted'; },
    (value) => { value.groundworkBaselineRef.preimageProfile = 'QV-G0-CODE-BASELINE-JCS-v1'; },
    (value) => { value.groundworkBaselineRef.digestValue = 'A'.repeat(128); },
  ];
  for (const mutate of mutations) {
    const changed = structuredClone(record);
    mutate(changed);
    assert.throws(() => assertV3ReviewPhaseRecord(changed));
  }
  const legacy = structuredClone(record);
  legacy.format = 'quantum-vault-v3-review-phase/v2';
  assert.throws(() => assertV3ReviewPhaseRecord(legacy), /unsupported v3 review phase format/);
});

test('archived phase schema mirrors the executable closed contract', async () => {
  const schema = JSON.parse(await readFile('docs/schema/v3/registry/review-phase.schema.json', 'utf8'));
  assert.equal(schema.properties.format.const, V3_REVIEW_PHASE_FORMAT);
  assert.deepEqual(schema.properties.m1ImplementationRoots.const, V3_M1_IMPLEMENTATION_ROOTS);
  assert.deepEqual(schema.properties.groundworkProtectedPaths.const, V3_GROUNDWORK_PROTECTED_PATHS);
  assert.deepEqual(schema.properties.claimLimits.const, V3_REVIEW_PHASE_CLAIM_LIMITS);
  assert.equal(schema.properties.groundworkBaselineRef.properties.preimageProfile.const, V3_GROUNDWORK_BASELINE_PROFILE);
  assert.deepEqual(
    [...schema.required].sort(),
    ['claimLimits', 'format', 'groundworkBaselineRef', 'groundworkProtectedPaths', 'm1ImplementationRoots', 'phase'].sort(),
  );
});

test('groundwork phase fails closed when an M1 implementation root appears', () => {
  const baseline = baselineRecord();
  assert.throws(
    () => evaluateV3ReviewPhase({
      currentGroundworkManifest: baseline.subject.manifest,
      detectedImplementationRoots: ['src/core/crypto/v3'],
      groundworkBaselineRecord: baseline,
      phaseRecord: phaseRecord('g0-groundwork', baseline),
    }),
    /M1 implementation exists before G0 acceptance/,
  );
});

test('M1 root discovery rejects dangling links and non-directory path components', async () => {
  const danglingRoot = await mkdtemp(join(tmpdir(), 'qv-v3-m1-root-dangling-'));
  await mkdir(join(danglingRoot, 'docs', 'schema', 'corpus', 'v3'), { recursive: true });
  await symlink('missing-target', join(danglingRoot, 'docs', 'schema', 'corpus', 'v3', 'vectors'));
  await assert.rejects(
    () => detectV3M1ImplementationRoots(danglingRoot),
    /M1 implementation-root path contains a symbolic link/,
  );

  const fileParentRoot = await mkdtemp(join(tmpdir(), 'qv-v3-m1-root-file-'));
  await writeFile(join(fileParentRoot, 'rust'), 'not a directory\n');
  await assert.rejects(
    () => detectV3M1ImplementationRoots(fileParentRoot),
    /M1 implementation-root path contains a non-directory entry/,
  );
});

test('M1 phase still requires an acceptance checkpoint and an exact predecessor tree', () => {
  const baseline = baselineRecord();
  assert.deepEqual(evaluateV3ReviewPhase({
    currentGroundworkManifest: baseline.subject.manifest,
    detectedImplementationRoots: [],
    groundworkBaselineRecord: baseline,
    phaseRecord: phaseRecord('m1-implementation', baseline),
  }), {
    phase: 'm1-implementation',
    requireBlockedSnapshot: false,
    requireProgressState: false,
    requireExploratoryReadiness: false,
    requireG0Readiness: true,
    requireG0AcceptanceCheckpoint: true,
    detectedImplementationRoots: [],
  });
  assert.throws(
    () => verifyV3M1AcceptanceCheckpoint(),
    /M1 transition is blocked until an immutable G0-acceptance checkpoint/,
  );
});

test('G0 review permits consistent incremental review but still forbids implementation roots', () => {
  const baseline = baselineRecord();
  assert.deepEqual(evaluateV3ReviewPhase({
    currentGroundworkManifest: baseline.subject.manifest,
    detectedImplementationRoots: [],
    groundworkBaselineRecord: baseline,
    phaseRecord: phaseRecord('g0-review', baseline),
  }), {
    phase: 'g0-review',
    requireBlockedSnapshot: false,
    requireProgressState: true,
    requireExploratoryReadiness: false,
    requireG0Readiness: false,
    requireG0AcceptanceCheckpoint: false,
    detectedImplementationRoots: [],
  });
});

test('exploratory phase permits M1 roots and protected-tree drift without claiming G0 readiness', () => {
  const baseline = baselineRecord();
  const changed = structuredClone(baseline.subject.manifest);
  changed.files[0].sha3_512 = '4'.repeat(128);
  assert.deepEqual(evaluateV3ReviewPhase({
    currentGroundworkManifest: changed,
    detectedImplementationRoots: ['src/core/crypto/v3'],
    groundworkBaselineRecord: baseline,
    phaseRecord: phaseRecord('m1-exploratory', baseline),
  }), {
    phase: 'm1-exploratory',
    requireBlockedSnapshot: false,
    requireProgressState: false,
    requireExploratoryReadiness: true,
    requireG0Readiness: false,
    requireG0AcceptanceCheckpoint: false,
    detectedImplementationRoots: ['src/core/crypto/v3'],
  });
});

test('G0 review routes terminal ledgers through composed readiness instead of progress validation', () => {
  assert.equal(g0ReviewValidationModeForDispositionStatus('blocked-open-findings'), 'progress');
  assert.equal(g0ReviewValidationModeForDispositionStatus('g0-review-in-progress'), 'progress');
  assert.equal(g0ReviewValidationModeForDispositionStatus('g0-accepted-later-gates-blocked'), 'composed-readiness');
  assert.throws(
    () => g0ReviewValidationModeForDispositionStatus('accepted-without-gate'),
    /unsupported review-disposition status/,
  );
});

test('review phase rejects a changed current protected tree', () => {
  const baseline = baselineRecord();
  const changed = structuredClone(baseline.subject.manifest);
  changed.files[0].sha3_512 = '4'.repeat(128);
  assert.throws(
    () => evaluateV3ReviewPhase({
      currentGroundworkManifest: changed,
      detectedImplementationRoots: [],
      groundworkBaselineRecord: baseline,
      phaseRecord: phaseRecord('g0-groundwork', baseline),
    }),
    /protected groundwork tree mismatch: .*changed=package\.json/,
  );
});

test('content-addressed loader accepts only the fixed digest-derived baseline record', async () => {
  const { directory, root } = await baselineDirectory();
  const baseline = baselineRecord();
  await writeBaselineRecord(directory, baseline.digestValue, baseline);
  const loaded = await loadV3GroundworkBaselineRecord({
    rootDir: root,
    reference: phaseRecord('g0-groundwork', baseline).groundworkBaselineRef,
  });
  assert.deepEqual(JSON.parse(JSON.stringify(loaded)), baseline);
});

test('content-addressed loader rejects missing, substituted, and wrong-path records', async () => {
  const missing = await baselineDirectory();
  const baseline = baselineRecord();
  const reference = phaseRecord('g0-groundwork', baseline).groundworkBaselineRef;
  await assert.rejects(
    () => loadV3GroundworkBaselineRecord({
      rootDir: missing.root,
      reference: { ...reference, untrustedPath: '../outside.json' },
    }),
    /reference member set mismatch/,
  );
  await assert.rejects(
    () => loadV3GroundworkBaselineRecord({ rootDir: missing.root, reference }),
    /ENOENT/,
  );

  const substituted = await baselineDirectory();
  const other = baselineRecord({ commit: '5'.repeat(40) });
  await writeBaselineRecord(substituted.directory, baseline.digestValue, other);
  await assert.rejects(
    () => loadV3GroundworkBaselineRecord({ rootDir: substituted.root, reference }),
    /does not match its phase reference or filename/,
  );

  const wrongPaths = await baselineDirectory();
  const wrongPathRecord = baselineRecord({ paths: ['src'] });
  await writeBaselineRecord(wrongPaths.directory, wrongPathRecord.digestValue, wrongPathRecord);
  await assert.rejects(
    () => loadV3GroundworkBaselineRecord({
      rootDir: wrongPaths.root,
      reference: phaseRecord('g0-groundwork', wrongPathRecord).groundworkBaselineRef,
    }),
    /paths differ from the verifier-owned closed set/,
  );
});

test('content-addressed loader rejects a symbolic-link baseline record', async () => {
  const { directory, root } = await baselineDirectory();
  const baseline = baselineRecord();
  const outside = await mkdtemp(join(tmpdir(), 'qv-v3-review-state-outside-'));
  const target = await writeBaselineRecord(outside, baseline.digestValue, baseline);
  await symlink(target, join(directory, `${baseline.digestValue}.json`));
  await assert.rejects(
    () => loadV3GroundworkBaselineRecord({
      rootDir: root,
      reference: phaseRecord('g0-groundwork', baseline).groundworkBaselineRef,
    }),
    /forbids symbolic-link path components/,
  );
});
