import assert from 'node:assert/strict';
import test from 'node:test';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

test('npm package excludes private and proposed v3 groundwork', async () => {
  const root = resolve('.');
  const packageDocument = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
  assert(!packageDocument.files.some((entry) => (
    entry === 'docs/'
    || entry === 'docs/schema/'
    || entry.startsWith('docs/internal')
    || entry.startsWith('docs/schema/v3')
    || entry.startsWith('docs/schema/corpus/v3')
  )), 'package files allowlist contains an internal or v3 ancestor');

  const temporary = await mkdtemp(join(tmpdir(), 'qv-pack-boundary-'));
  try {
    const npmCli = process.env.npm_execpath;
    const command = npmCli ? process.execPath : (process.platform === 'win32' ? 'npm.cmd' : 'npm');
    const prefix = npmCli ? [npmCli] : [];
    const { stdout } = await execFileAsync(command, [
      ...prefix,
      'pack',
      '--dry-run',
      '--json',
      '--ignore-scripts',
      '--cache',
      join(temporary, 'cache'),
    ], {
      cwd: root,
      maxBuffer: 4 * 1024 * 1024,
      timeout: 30_000,
    });
    const result = JSON.parse(stdout);
    const paths = result.flatMap((entry) => entry.files.map((file) => file.path));
    assert(paths.some((path) => path === 'docs/schema/qv-common-types.schema.json'));
    assert(!paths.some((path) => path.startsWith('docs/internal/')), 'npm package contains private documentation');
    assert(!paths.some((path) => path.startsWith('docs/schema/v3/')), 'npm package contains proposed v3 schemas or ledgers');
    assert(!paths.some((path) => path.startsWith('docs/schema/corpus/v3/')), 'npm package contains proposed v3 corpus planning');
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
});
