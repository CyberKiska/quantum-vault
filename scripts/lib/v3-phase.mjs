import { resolve } from 'node:path';
import { readJsonStrict } from './strict-json.mjs';

export const V3_REVIEW_PHASES = Object.freeze([
  'g0-groundwork',
  'g0-review',
  'm1-implementation',
]);

const PHASE_SET = new Set(V3_REVIEW_PHASES);

export function validationModeForV3Phase(phase) {
  if (!PHASE_SET.has(phase)) throw new Error(`unknown v3 review phase ${JSON.stringify(phase)}`);
  if (phase === 'g0-groundwork') return 'groundwork';
  if (phase === 'g0-review') return 'progress';
  return 'accepted-disabled';
}

export async function readV3ReviewPhase({ rootDir, phase } = {}) {
  if (phase !== undefined) {
    if (!PHASE_SET.has(phase)) throw new Error(`unknown v3 review phase ${JSON.stringify(phase)}`);
    return phase;
  }
  if (typeof rootDir !== 'string' || rootDir.length === 0) {
    throw new Error('rootDir is required when the v3 review phase is not supplied');
  }
  const record = await readJsonStrict(resolve(rootDir, 'docs/schema/v3/registry/review-phase.json'));
  if (record?.format !== 'quantum-vault-v3-review-phase/v1') {
    throw new Error(`unsupported v3 review phase format ${JSON.stringify(record?.format)}`);
  }
  if (!PHASE_SET.has(record.phase)) throw new Error(`unknown v3 review phase ${JSON.stringify(record.phase)}`);
  return record.phase;
}
