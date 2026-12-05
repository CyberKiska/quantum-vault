import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, open, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { describeBuildArtifact, verifyBuildArtifact } from '../../scripts/verify-v31-large-build-artifact.mjs';
import { isV3M2QualifiedFixtureRuntime } from '../../scripts/lib/v3-m2-qualified-runtime.mjs';

const skip = !isV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const hash = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
const chunk = 1_048_576;
test('detached preservation binds exact bytes, chunk order, length and the independent record pin', { skip }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'qv-fixity-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'binary');
  const record = join(dir, 'record');
  for (const length of [1, chunk - 1, chunk, chunk + 1, 2 * chunk + 1]) {
    const bytes = Buffer.alloc(length, 0xa5);
    bytes[length - 1] = 0;
    await writeFile(file, bytes);
    const canonical = await describeBuildArtifact(file);
    const manifest = JSON.parse(canonical);
    assert.equal(manifest.byteLength, length);
    assert.equal(manifest.sha256, createHash('sha256').update(bytes).digest('hex'));
    assert.equal(manifest.sha3_512, hash(bytes));
    assert.deepEqual(manifest.chunksSha3_512, Array.from({ length: Math.ceil(length / chunk) },
      (_, i) => hash(bytes.subarray(i * chunk, (i + 1) * chunk))));
    await writeFile(record, canonical);
    await verifyBuildArtifact(file, record, hash(canonical));
  }
  const canonical = await describeBuildArtifact(file);
  await assert.rejects(verifyBuildArtifact(file, record, '0'.repeat(128)), /pin mismatch/);
  const obj = JSON.parse(canonical);
  for (const invalid of [
    Buffer.concat([canonical, Buffer.from('\n')]),
    Buffer.from(JSON.stringify({ ...obj, profile: 'unknown' })),
    Buffer.from(JSON.stringify({ ...obj, chunksSha3_512: obj.chunksSha3_512.toReversed() })),
    Buffer.from(JSON.stringify({ ...obj, sha256: '0'.repeat(64) })),
  ]) {
    await writeFile(record, invalid);
    await assert.rejects(verifyBuildArtifact(file, record, hash(invalid)), /artifact or record mismatch/);
  }
  await writeFile(record, canonical);
  await writeFile(file, Buffer.alloc(obj.byteLength));
  await assert.rejects(verifyBuildArtifact(file, record, hash(canonical)), /artifact or record mismatch/);
  const link = join(dir, 'link');
  await symlink(file, link);
  await assert.rejects(describeBuildArtifact(link));
  await assert.rejects(describeBuildArtifact(dir));
  await writeFile(file, '');
  await assert.rejects(describeBuildArtifact(file), /size/);
  const fd = await open(file, 'r+');
  try { await fd.truncate(1_073_741_825); } finally { await fd.close(); }
  await assert.rejects(describeBuildArtifact(file), /size/);
});
