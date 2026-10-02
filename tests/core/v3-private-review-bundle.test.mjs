import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  buildV3PrivateReviewBundle,
  isExcludedV3PrivateReviewBundlePath,
  summarizeV3PrivateReviewBundle,
  verifyRecordedV3PrivateReviewBundle,
} from '../../scripts/build-v3-private-review-bundle.mjs';
import { privateHandoff } from '../helpers/private-handoff.mjs';

test('private review bundle is deterministic and binds gate-defining sources', privateHandoff, async () => {
  const first = await buildV3PrivateReviewBundle();
  const second = await buildV3PrivateReviewBundle();
  assert.deepEqual(second.reviewRevision, first.reviewRevision);
  assert.deepEqual(second.manifest, first.manifest);

  const paths = first.manifest.files.map((entry) => entry.path);
  for (const required of [
    'docs/schema/v3/registry/review-findings.json',
    'docs/schema/v3/registry/review-phase.json',
    '.gitattributes',
    'scripts/benchmark-digest-profile.mjs',
    'scripts/lib/strict-json.mjs',
    'scripts/lib/v3-phase.mjs',
    'scripts/provider-matrix.mjs',
    'scripts/provider-selftest.mjs',
    'scripts/verify-crypto-provider-boundary.mjs',
    'scripts/verify-digest-boundary.mjs',
    'scripts/verify-v3-development-readiness.mjs',
    'scripts/verify-v3-g0-readiness.mjs',
    'scripts/verify-v3-m2-sealed-carrier-registry.mjs',
    'src/core/crypto/v3/qenc/contexts.js',
    'docs/schema/v3/m2/sealed-carrier-registry.json',
    'docs/schema/corpus/v3/m2/sealed-carrier-contexts.kat.json',
  ]) assert(paths.includes(required), `private bundle omits ${required}`);
  assert.equal(paths.includes('docs/schema/v3/registry/review-dispositions.json'), false);
  assert.equal(paths.some((path) => path.startsWith('docs/internal/rework-v3/approval-evidence/')), false);
});

test('approval evidence is pruned as an excluded subtree, not parsed as review-subject content', () => {
  assert.equal(isExcludedV3PrivateReviewBundlePath('docs/internal/rework-v3/approval-evidence'), true);
  assert.equal(isExcludedV3PrivateReviewBundlePath('docs/internal/rework-v3/approval-evidence/owner.qsig'), true);
  assert.equal(isExcludedV3PrivateReviewBundlePath('docs/internal/rework-v3/approval-evidence-sibling/owner.qsig'), false);
});

test('exact-snapshot mode returns the same bytes that its manifest hashes', privateHandoff, async () => {
  const bundle = await buildV3PrivateReviewBundle({ includeFileBytes: true });
  for (const entry of bundle.manifest.files) {
    const bytes = bundle.fileBytesByPath[entry.path];
    assert(bytes instanceof Uint8Array, `missing exact snapshot bytes for ${entry.path}`);
    assert.equal(bytes.byteLength, entry.byteLength);
    assert.equal(createHash('sha3-512').update(bytes).digest('hex'), entry.sha3_512);
  }
});

test('default-safe bundle summary does not disclose private paths or per-file digests', privateHandoff, async () => {
  const bundle = await buildV3PrivateReviewBundle();
  const summary = summarizeV3PrivateReviewBundle(bundle);
  assert.deepEqual(Object.keys(summary).sort(), [
    'digestAlgorithm',
    'digestValue',
    'fileCount',
    'preimageProfile',
    'sourceKind',
    'status',
    'totalBytes',
  ]);
  assert.equal(summary.status, 'computed-not-accepted');
  assert.equal(summary.fileCount, bundle.manifest.files.length);
  assert.equal(summary.digestValue, bundle.reviewRevision.digestValue);
  const serialized = JSON.stringify(summary);
  assert.equal(serialized.includes('docs/internal/'), false);
  assert.equal(serialized.includes('sha3_512'), false);
});

test('recorded review revision remains fail-closed until an exact reviewed bundle is recorded', privateHandoff, async () => {
  await assert.rejects(
    () => verifyRecordedV3PrivateReviewBundle(),
    /recorded private review revision does not match current bundle/,
  );
});
