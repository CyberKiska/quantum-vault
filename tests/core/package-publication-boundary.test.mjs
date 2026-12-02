import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

test('the private npm package contains only the V3 reader source and its guide', async (t) => {
  const pkg = JSON.parse(await readFile('package.json', 'utf8'));
  assert.equal(pkg.private, true);
  assert.deepEqual(Object.keys(pkg.dependencies ?? {}), []);
  const cache = await mkdtemp(join(tmpdir(), 'qv-pack-boundary-'));
  t.after(() => rm(cache, { recursive: true, force: true }));
  const args = ['pack', '--dry-run', '--json', '--ignore-scripts', '--cache', cache];
  const npm = process.env.npm_execpath;
  const { stdout } = await promisify(execFile)(
    npm ? process.execPath : process.platform === 'win32' ? 'npm.cmd' : 'npm',
    npm ? [npm, ...args] : args, { timeout: 30_000, maxBuffer: 4 * 1024 * 1024 },
  );
  const [{ files }] = JSON.parse(stdout);
  const paths = files.map(file => file.path);
  const allowed = ['LICENSE', 'README.md', 'package.json', 'docs/README.md', 'docs/v3-offline-kit.md',
    'scripts/build-v3-offline-reader.mjs', 'scripts/build-v3-posix-adapter.mjs', 'scripts/v3-offline-reader.mjs'];
  assert.deepEqual(paths.filter(p => !p.startsWith('src/')).sort(), allowed.sort());
  for (const file of ['src/core/cli/native/v3-posix.c', 'src/core/crypto/v3/create-archive.js']) {
    assert.ok(paths.includes(file), file);
  }
});
