import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import test from 'node:test';

import { verifyBuildDirectory } from '../../scripts/verify-build.mjs';

function hashHex(bytes, algorithm) {
  return createHash(algorithm).update(bytes).digest('hex');
}

test('offline build verification accepts exact bytes and rejects tampering', async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'qv-build-verify-'));
  try {
    const payload = Buffer.from('verified artifact');
    await mkdir(path.join(root, 'assets'));
    await writeFile(path.join(root, 'assets', 'main.js'), payload);
    await writeFile(path.join(root, 'BUILD.manifest.json'), `${JSON.stringify({
      type: 'quantum-vault-build-manifest/v1',
      version: 1,
      artifacts: [{
        path: 'assets/main.js',
        sizeBytes: payload.length,
        sha256: hashHex(payload, 'sha256'),
        'sha3-512': hashHex(payload, 'sha3-512'),
      }],
    })}\n`);

    const verified = await verifyBuildDirectory(root);
    assert.equal(verified.artifactCount, 1);
    assert.match(verified.manifestSha256, /^[0-9a-f]{64}$/);

    await writeFile(path.join(root, 'assets', 'main.js'), 'tampered');
    await assert.rejects(() => verifyBuildDirectory(root), /verification failed/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
