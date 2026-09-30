import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3DiscardPublication, createExploratoryV3SelfCheckPublication,
  recoverExploratoryV3Kit } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { withExploratoryV3ValidatedRecipientCandidates } from '../../src/core/crypto/v3/m2/qvcs.js';

// Public committed sealed-recovery vectors and their synthetic key: no platform
// adapter, external tool or qualification reader is involved in these cases.
if (process.version !== 'v24.20.0' || process.versions.openssl !== '3.5.7') {
  test('kit recovery needs the exact Node 24.20.0 / OpenSSL 3.5.7 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
const capsules = await Promise.all(index.vectors[0].capsules.map(async ({ file }) =>
  Uint8Array.from(await readFile(`${root}/${file}`))));
const expected = Uint8Array.from(Buffer.from(index.expectedEntryHex, 'hex'));
const { privateKeyDerHex, ...identity } = index.candidate;
const recoveryIntent = { expectedCohortRef: index.expectedCohortRef };
const provider = await createExploratoryV3NodeRecoveryProvider();
const flip = (bytes, at) => { const copy = Uint8Array.from(bytes); copy[at] ^= 1; return copy; };

async function attempt(inputs, { excludeUnopened = true, intent = recoveryIntent } = {}) {
  const publication = createExploratoryV3SelfCheckPublication(expected), report = {};
  let error = null;
  try {
    await withExploratoryV3ValidatedRecipientCandidates({
      candidates: [{ ...identity, privateKeyDer: Uint8Array.from(Buffer.from(privateKeyDerHex, 'hex')) }],
      digestProvider: provider.digestProvider, operations: provider.carrierOperations,
      consume: (candidates) => recoverExploratoryV3Kit({ provider, candidates, capsules: inputs,
        recoveryIntent: intent, publication: publication.operations, excludeUnopened, report }) });
  } catch (caught) { error = caught.code ?? caught.message; }
  return { recovered: publication.complete, inputs: report.inputs, error };
}

test('a damaged, truncated or foreign extra input no longer blocks a sufficient intact set', async () => {
  const [a, b, c] = capsules;
  assert.deepEqual(await attempt([a, b, c]),
    { recovered: true, inputs: ['opened', 'opened', 'opened'], error: null });
  for (const [damaged, status] of [
    [flip(c, c.length >> 1), 'locked-or-corrupt'],
    [flip(c, c.length - 1), 'locked-or-corrupt'],
    [flip(c, 40), 'locked-or-corrupt'],
    [c.subarray(0, c.length - 1), 'format-invalid'],
    [new TextEncoder().encode('QVv1-5-0 predecessor container'), 'unsupported'],
  ]) {
    assert.deepEqual(await attempt([a, Uint8Array.from(damaged), b]),
      { recovered: true, inputs: ['opened', status, 'opened'], error: null });
  }
  assert.deepEqual(await attempt([a, a, c]),
    { recovered: true, inputs: ['opened', 'duplicate', 'opened'], error: null });
});

test('exclusion never lowers the threshold or replaces authentication', async () => {
  const [a, b, c] = capsules;
  // Below threshold the sealed lane keeps its existing coarse public class.
  assert.deepEqual(await attempt([a, flip(b, 5000), flip(c, 5000)]), { recovered: false,
    inputs: ['opened', 'locked-or-corrupt', 'locked-or-corrupt'], error: 'locked-or-corrupt' });
  assert.deepEqual(await attempt([a, a]),
    { recovered: false, inputs: ['opened', 'duplicate'], error: 'locked-or-corrupt' });
  assert.deepEqual(await attempt([flip(a, 5000), flip(b, 5000)]), { recovered: false,
    inputs: ['locked-or-corrupt', 'locked-or-corrupt'], error: 'locked-or-corrupt' });
  // A wrong independent pin is still refused after every input opened.
  const wrongPin = { expectedCohortRef: { ...index.expectedCohortRef, digestValue: 'ab'.repeat(64) } };
  assert.deepEqual(await attempt([a, b, c], { intent: wrongPin }),
    { recovered: false, inputs: ['opened', 'opened', 'opened'], error: 'unanchored' });
});

test('creation self-check path stays all-or-nothing and reports no per-input status', async () => {
  const [a, b, c] = capsules;
  assert.deepEqual(await attempt([a, b, c], { excludeUnopened: false }),
    { recovered: true, inputs: undefined, error: null });
  assert.deepEqual(await attempt([a, b, flip(c, 5000)], { excludeUnopened: false }),
    { recovered: false, inputs: undefined, error: 'locked-or-corrupt' });
});

test('drill sink completes only after full authenticated recovery and keeps no plaintext', async () => {
  const drill = createExploratoryV3DiscardPublication();
  await withExploratoryV3ValidatedRecipientCandidates({
    candidates: [{ ...identity, privateKeyDer: Uint8Array.from(Buffer.from(privateKeyDerHex, 'hex')) }],
    digestProvider: provider.digestProvider, operations: provider.carrierOperations,
    consume: (candidates) => recoverExploratoryV3Kit({ provider, candidates, capsules: capsules.slice(0, 2),
      recoveryIntent, publication: drill.operations, excludeUnopened: true }) });
  assert.equal(drill.complete, true);
  assert.deepEqual(Object.keys(drill), ['complete', 'operations']);
});

}
