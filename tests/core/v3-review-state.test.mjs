import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  evaluateV3ReviewPhase,
  g0ReviewValidationModeForDispositionStatus,
  runV3ReviewStateCheck,
  verifyV3M1AcceptanceCheckpoint,
} from '../../scripts/verify-v3-review-state.mjs';

const roots = ['docs/schema/corpus/v3/vectors', 'rust/qv-verify', 'src/core/crypto/v3'];
const protectedPaths = [
  '.gitattributes', '.github/workflows', '.gitignore', '.nvmrc', 'bin', 'index.html',
  'package-lock.json', 'package.json', 'playwright.config.mjs', 'public', 'scripts', 'src',
  'style.css', 'tests',
];
const baseline = {
  digestAlgorithm: 'SHA3-512',
  digestValue: 'a'.repeat(128),
  preimageProfile: 'QV-G0-CODE-BASELINE-JCS-v1',
};

function phaseRecord(phase) {
  return {
    format: 'quantum-vault-v3-review-phase/v1',
    phase,
    m1ImplementationRoots: roots,
    groundworkProtectedPaths: protectedPaths,
    groundworkCodeBaseline: baseline,
  };
}

test('current review phase validates through its phase-specific gate', async () => {
  const declared = JSON.parse(await readFile('docs/schema/v3/registry/review-phase.json', 'utf8'));
  const report = await runV3ReviewStateCheck();
  assert.deepEqual(report, {
    phase: declared.phase,
    requireBlockedSnapshot: declared.phase === 'g0-groundwork',
    requireProgressState: declared.phase === 'g0-review',
    requireG0Readiness: declared.phase === 'm1-implementation',
    requireG0AcceptanceCheckpoint: declared.phase === 'm1-implementation',
    detectedImplementationRoots: report.detectedImplementationRoots,
  });
  if (declared.phase !== 'm1-implementation') assert.deepEqual(report.detectedImplementationRoots, []);
});

test('groundwork phase fails closed when an M1 implementation root appears', () => {
  assert.throws(
    () => evaluateV3ReviewPhase({
      phaseRecord: phaseRecord('g0-groundwork'),
      detectedImplementationRoots: ['src/core/crypto/v3'],
      computedGroundworkCodeBaseline: baseline,
    }),
    /M1 implementation exists before G0 acceptance/,
  );
});

test('M1 phase requires readiness plus the currently unavailable acceptance checkpoint', () => {
  assert.deepEqual(evaluateV3ReviewPhase({
    phaseRecord: phaseRecord('m1-implementation'),
    detectedImplementationRoots: ['src/core/crypto/v3'],
    computedGroundworkCodeBaseline: baseline,
  }), {
    phase: 'm1-implementation',
    requireBlockedSnapshot: false,
    requireProgressState: false,
    requireG0Readiness: true,
    requireG0AcceptanceCheckpoint: true,
    detectedImplementationRoots: ['src/core/crypto/v3'],
  });
  assert.throws(
    () => verifyV3M1AcceptanceCheckpoint(),
    /M1 transition is blocked until an immutable G0-acceptance checkpoint/,
  );
});

test('G0 review phase permits consistent incremental review but still forbids implementation roots', () => {
  assert.deepEqual(evaluateV3ReviewPhase({
    phaseRecord: phaseRecord('g0-review'),
    detectedImplementationRoots: [],
    computedGroundworkCodeBaseline: baseline,
  }), {
    phase: 'g0-review',
    requireBlockedSnapshot: false,
    requireProgressState: true,
    requireG0Readiness: false,
    requireG0AcceptanceCheckpoint: false,
    detectedImplementationRoots: [],
  });
  assert.throws(
    () => evaluateV3ReviewPhase({
      phaseRecord: phaseRecord('g0-review'),
      detectedImplementationRoots: ['src/core/crypto/v3'],
      computedGroundworkCodeBaseline: baseline,
    }),
    /M1 implementation exists before G0 acceptance/,
  );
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

test('groundwork phase fails closed when production code differs from its reviewed baseline', () => {
  assert.throws(
    () => evaluateV3ReviewPhase({
      phaseRecord: phaseRecord('g0-groundwork'),
      detectedImplementationRoots: [],
      computedGroundworkCodeBaseline: {
        ...baseline,
        digestValue: 'b'.repeat(128),
      },
    }),
    /production code differs from the frozen G0 groundwork baseline/,
  );
});
