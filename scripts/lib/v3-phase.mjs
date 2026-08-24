import { resolve } from 'node:path';
import { readBoundedV3ReviewFile } from '../build-v3-private-review-bundle.mjs';
import { parseJsonBytesStrict } from './strict-json.mjs';
import { V3_GROUNDWORK_BASELINE_PROFILE } from './v3-groundwork-baseline.mjs';
import { V3_M1_PROTECTED_ROOTS } from './v3-g0-transition.mjs';

export const V3_REVIEW_PHASE_FORMAT = 'quantum-vault-v3-review-phase/v3';

export const V3_REVIEW_PHASES = Object.freeze([
  'g0-groundwork',
  'g0-review',
  'm1-exploratory',
  'm1-implementation',
]);

export const V3_M1_IMPLEMENTATION_ROOTS = V3_M1_PROTECTED_ROOTS;

export const V3_GROUNDWORK_PROTECTED_PATHS = Object.freeze([
  '.gitattributes',
  '.github/workflows',
  '.gitignore',
  '.nvmrc',
  'bin',
  'index.html',
  'package-lock.json',
  'package.json',
  'playwright.config.mjs',
  'public',
  'scripts',
  'src',
  'style.css',
  'tests',
]);

export const V3_REVIEW_PHASE_CLAIM_LIMITS = Object.freeze([
  'g0-groundwork permits decision correction validators review evidence and explicitly nonconforming provider or resource probes but no v3 implementation path or conforming bytes',
  'g0-review permits truthful incremental ownership review and disposition progress while the protected code baseline remains unchanged',
  'm1-exploratory permits nonconforming implementation and test work without an authority policy approval receipts authenticated g0-review or a G0 checkpoint',
  'm1-exploratory keeps candidate decisions providers conforming bytes production enablement release claims and secret-bearing persistence disabled',
  'while either G0 phase is active the exact protected code baseline must match; any change is explicit through a reviewed baseline update and never authorizes M1',
  'the groundwork baseline remains immutable historical evidence and exploratory deltas are unapproved successor work rather than accepted G0 evidence',
  'changing to m1-implementation makes the G0 readiness predicate mandatory in ordinary CI',
  'the phase marker never substitutes for accepted ADRs review-revision binding finding dispositions or G0 sign-off',
]);

export const V3_REVIEW_PHASE_MAX_BYTES = 1024 * 1024;
export const V3_REVIEW_PHASE_PATH = 'docs/schema/v3/registry/review-phase.json';

const PHASE_SET = new Set(V3_REVIEW_PHASES);
const SHA3_512_HEX = /^[0-9a-f]{128}$/;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)), `${label} member set mismatch`);
}

export function assertV3ReviewPhaseRecord(record) {
  exactKeys(record, [
    'claimLimits',
    'format',
    'groundworkBaselineRef',
    'groundworkProtectedPaths',
    'm1ImplementationRoots',
    'phase',
  ], 'v3 review phase record');
  assert(record.format === V3_REVIEW_PHASE_FORMAT, `unsupported v3 review phase format ${JSON.stringify(record.format)}`);
  assert(PHASE_SET.has(record.phase), `unknown v3 review phase ${JSON.stringify(record.phase)}`);
  assert(sameJson(record.m1ImplementationRoots, V3_M1_IMPLEMENTATION_ROOTS), 'M1 implementation-root set differs from the verifier-owned closed set');
  assert(sameJson(record.groundworkProtectedPaths, V3_GROUNDWORK_PROTECTED_PATHS), 'groundwork protected-path set differs from the verifier-owned closed set');
  assert(sameJson(record.claimLimits, V3_REVIEW_PHASE_CLAIM_LIMITS), 'review phase claim limits differ from the verifier-owned closed set');
  exactKeys(
    record.groundworkBaselineRef,
    ['digestAlgorithm', 'digestValue', 'preimageProfile'],
    'groundwork code baseline reference',
  );
  assert(record.groundworkBaselineRef.digestAlgorithm === 'SHA3-512', 'groundwork baseline reference must use SHA3-512');
  assert(record.groundworkBaselineRef.preimageProfile === V3_GROUNDWORK_BASELINE_PROFILE, 'groundwork baseline reference profile mismatch');
  assert(SHA3_512_HEX.test(record.groundworkBaselineRef.digestValue), 'groundwork baseline reference digest must be 128 lowercase hexadecimal characters');
  return record;
}

export function validationModeForV3Phase(phase) {
  if (!PHASE_SET.has(phase)) throw new Error(`unknown v3 review phase ${JSON.stringify(phase)}`);
  if (phase === 'g0-groundwork' || phase === 'm1-exploratory') return 'groundwork';
  if (phase === 'g0-review') return 'progress';
  return 'accepted-disabled';
}

export async function readV3ReviewPhaseRecordWithBytes({ rootDir } = {}) {
  if (typeof rootDir !== 'string' || rootDir.length === 0) {
    throw new Error('rootDir is required to read the v3 review phase');
  }
  const bytes = await readBoundedV3ReviewFile(
    resolve(rootDir, V3_REVIEW_PHASE_PATH),
    V3_REVIEW_PHASE_MAX_BYTES,
    V3_REVIEW_PHASE_PATH,
    { rootDir },
  );
  const record = parseJsonBytesStrict(bytes, {
    maxBytes: V3_REVIEW_PHASE_MAX_BYTES,
    maxDepth: 16,
    source: V3_REVIEW_PHASE_PATH,
  });
  assertV3ReviewPhaseRecord(record);
  return { bytes, record };
}

export async function readV3ReviewPhaseRecord(options = {}) {
  return (await readV3ReviewPhaseRecordWithBytes(options)).record;
}

export async function readV3ReviewPhase({ rootDir, phase } = {}) {
  if (phase !== undefined) {
    if (!PHASE_SET.has(phase)) throw new Error(`unknown v3 review phase ${JSON.stringify(phase)}`);
    return phase;
  }
  return (await readV3ReviewPhaseRecord({ rootDir })).phase;
}
