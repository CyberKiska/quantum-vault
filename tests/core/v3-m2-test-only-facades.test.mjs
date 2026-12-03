import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

// The in-memory and spool reconstruct facades of m2/recovery.js are the gate's stage-11 test entry points.
// Product code publishes only through reconstructExploratoryV3ArchiveToTransactionalPublication.
const root = fileURLToPath(new URL('../../', import.meta.url));
const facade = /\breconstructExploratoryV3Archive(?:WithTransactionalSpool)?\b/u;
const owner = path.join(root, 'src/core/crypto/v3/m2/recovery.js');

function sources(directory) {
  return fs.readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) return sources(full);
    return /\.(?:m?js)$/u.test(entry.name) ? [full] : [];
  });
}

test('no product source or reader script uses the test-only reconstruct facades', () => {
  assert.match('import { reconstructExploratoryV3Archive } from', facade);
  assert.match('reconstructExploratoryV3ArchiveWithTransactionalSpool(options)', facade);
  assert.doesNotMatch('reconstructExploratoryV3ArchiveToTransactionalPublication(options)', facade);
  const product = [...sources(path.join(root, 'src')),
    path.join(root, 'scripts/v3-offline-reader.mjs'), path.join(root, 'scripts/build-v3-offline-reader.mjs')];
  assert.ok(product.includes(owner));
  const users = product.filter((file) => file !== owner && facade.test(fs.readFileSync(file, 'utf8')));
  assert.deepEqual(users.map((file) => path.relative(root, file)), []);
});
