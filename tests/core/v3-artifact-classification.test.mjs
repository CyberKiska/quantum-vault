import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { createExploratoryV3MemoryByteSource } from '../../src/core/crypto/v3/m2/byte-source.js';
import { classifyExploratoryV3Artifact as classify, classifyExploratoryV3ArtifactSource as classifySource } from '../../src/core/crypto/v3/artifact-classification.js';
import { V3M2Error } from '../../src/core/crypto/v3/m2/common.js';

const corpus = 'docs/schema/corpus/v3/m2';
const bytes = async (path) => Uint8Array.from(await readFile(`${corpus}/${path}`));
const json = async (path) => JSON.parse(await readFile(`${corpus}/${path}`, 'utf8'));
const DISABLED = { conformingBytesEnabled: false, operationallyEnabled: false,
  plaintextReleaseEnabled: false, productionEligible: false, releaseEligible: false,
  status: 'exploratory-disabled' };

test('sealed capsules classify by outer suite, size class and framing only', async () => {
  const index = await json('sealed-recovery/index.json');
  const results = [];
  for (const { file } of index.vectors[0].capsules) {
    results.push(classify({ bytes: await bytes(`sealed-recovery/${file}`) }));
  }
  assert.deepEqual({ ...results[0] }, { ...DISABLED, byteLength: 67_228, carrier: 'qvcs',
    formatGeneration: 3, innerMetadata: 'hidden-until-opened', kind: 'sealed-capsule',
    paddedSizeClassId: 1, recipientKeyPrivacy: 'not-established', recordCount: 1,
    suiteId: 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1' });
  // One distribution's capsules are indistinguishable here: nothing to group by.
  for (const result of results) assert.deepEqual(result, results[0]);
  const visible = JSON.stringify(results);
  for (const hidden of [index.expectedCohortRef.digestValue,
    index.candidate.claimedPublicKeyRef.digestValue, 'custody-cohort', 'archive-state']) {
    assert.equal(visible.includes(hidden), false);
  }
  assert.doesNotMatch(visible, /[0-9a-f]{32}/, 'no digest-sized identifier is reported');
});

test('structural corpus carriers keep their recorded class; inner families are not artifacts', async () => {
  const index = await json('structural-readers/index.json');
  for (const vector of index.vectors) {
    const input = await bytes(`structural-readers/${vector.file}`);
    const result = classify({ bytes: input });
    assert.deepEqual(await classifySource({ source: createExploratoryV3MemoryByteSource(input) }), result);
    const extension = vector.file.split('.').pop();
    if (!['qvcs', 'qvct'].includes(extension)) {
      assert.deepEqual({ ...result }, { ...DISABLED, kind: 'unsupported' }, vector.file);
    } else if (vector.outcome === 'positive') {
      assert.equal(result.kind, extension === 'qvcs' ? 'sealed-capsule' : 'transparent-capsule');
      assert.equal(result.innerMetadata, extension === 'qvcs' ? 'hidden-until-opened' : 'public');
    } else {
      assert.deepEqual({ ...result },
        { ...DISABLED, carrier: extension, kind: 'invalid', reason: vector.publicErrorClass });
    }
  }
});

test('truncation, trailing bytes and generation or suite substitution are invalid', async () => {
  const valid = await bytes('structural-readers/qvcs-positive.qvcs');
  const patch = (offset, value) => { const copy = Uint8Array.from(valid); copy[offset] = value; return copy; };
  for (const [input, reason] of [
    [valid.subarray(0, valid.length - 1), 'format-invalid'],
    [Uint8Array.from([...valid, 0]), 'format-invalid'],
    [valid.subarray(0, 100), 'format-invalid'],
    [patch(5, 4), 'unsupported-generation'],
    [patch(9, 2), 'unsupported-suite'],
    [patch(11, 14), 'format-invalid'],
  ]) {
    assert.deepEqual({ ...classify({ bytes: Uint8Array.from(input) }) },
      { ...DISABLED, carrier: 'qvcs', kind: 'invalid', reason });
  }
  // A transparent carrier's generation is an outer format generation too.
  const transparent = Uint8Array.from(await bytes('structural-readers/qvct-positive.qvct'));
  transparent[5] = 2;
  assert.deepEqual({ ...classify({ bytes: transparent }) },
    { ...DISABLED, carrier: 'qvct', kind: 'invalid', reason: 'unsupported-generation' });
});

test('predecessor, unknown and short inputs are one unsupported class', () => {
  for (const input of [new Uint8Array(), new TextEncoder().encode('QVC'),
    new TextEncoder().encode('QVv1-5-0 predecessor container'), new Uint8Array(4096).fill(0x51),
    new TextEncoder().encode('{"expectedCohortRef":null}')]) {
    assert.deepEqual({ ...classify({ bytes: input }) }, { ...DISABLED, kind: 'unsupported' });
  }
});

test('classification rejects shared or non-byte input and honours cancellation', async () => {
  const valid = await bytes('structural-readers/qvct-positive.qvct');
  const is = (code) => (error) => error instanceof V3M2Error && error.code === code;
  assert.throws(() => classify({ bytes: valid, signal: AbortSignal.abort() }), is('cancelled'));
  assert.throws(() => classify({ bytes: new Uint8Array(new SharedArrayBuffer(16)) }), is('format-invalid'));
  assert.throws(() => classify({ bytes: 'QVCS' }), is('format-invalid'));
});
