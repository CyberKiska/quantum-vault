import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const exactRuntime = process.version === 'v26.14.0' && process.versions.openssl === '3.5.9';
const repository = fileURLToPath(new URL('../../', import.meta.url));
// The adapter builder loads only on the exact runtime on darwin arm64; building a reader runs with the
// opt-in platform suite.
const skip = !(exactRuntime && process.platform === 'darwin' && process.arch === 'arm64')
  && 'exact Node 26.14.0 / OpenSSL 3.5.9 on darwin arm64 required';
const buildSkip = skip || (process.env.QV_QUALIFY !== '1' && 'set QV_QUALIFY=1 with the exact offline toolchain');
const { readToolchain } = skip ? {}
  : await import('../../scripts/build-posix-adapter.mjs');
const fake = (outputs) => (exe, args) => {
  const key = `${path.basename(exe)} ${args.join(' ')}`;
  return key in outputs ? { status: 0, stdout: outputs[key] } : { status: 1, stdout: '' };
};
const good = (compiler = 'Apple clang version 21.0.0 (clang-2100.4.1.1)') => ({
  'cc --version': `${compiler}\nTarget: arm64-apple-darwin27.2.0\nThread model: posix\n`,
  'xcrun --show-sdk-version': '27.2\n', 'xcrun --show-sdk-build-version': '26B118\n',
});

test('the compiler identity is returned with its target and SDK, whatever the Xcode version', { skip }, () => {
  assert.equal(readToolchain(fake(good('Apple clang version 99.0.0 (clang-9999.0.0.0)'))).compiler,
    'Apple clang version 99.0.0 (clang-9999.0.0.0)');
  assert.deepEqual(readToolchain(fake(good())), { compiler: 'Apple clang version 21.0.0 (clang-2100.4.1.1)',
    sdkBuild: '26B118', sdkVersion: '27.2', target: 'arm64-apple-darwin27.2.0' });
});

test('an empty or unreadable compiler identity is refused', { skip }, () => {
  assert.throws(() => readToolchain(fake(good(''))), /empty/u);
  assert.throws(() => readToolchain(fake({ ...good(), 'cc --version': '' })), /empty/u);
  assert.throws(() => readToolchain(fake({ ...good(), 'xcrun --show-sdk-version': ' \n' })), /empty/u);
  assert.throws(() => readToolchain(fake({})), /unreadable/u);
  assert.throws(() => readToolchain(() => ({ error: new Error('x'), status: null })), /unreadable/u);
});

test('the reader manifest records the compiler and SDK that built the adapter', { skip: buildSkip }, () => {
  const scratch = fs.mkdtempSync('/private/tmp/qv-reader-toolchain-');
  const reader = path.join(scratch, 'reader');
  try {
    const build = spawnSync(process.execPath, [path.join(repository, 'scripts/build-offline-reader.mjs'), reader],
      { cwd: repository, encoding: 'utf8', timeout: 60_000 });
    assert.ifError(build.error);
    assert.equal(build.status, 0, build.stdout + build.stderr);
    const manifest = JSON.parse(fs.readFileSync(path.join(reader, 'reader-manifest.json'), 'utf8'));
    assert.deepEqual(Object.keys(manifest.toolchain), ['compiler', 'sdkBuild', 'sdkVersion', 'target']);
    assert.match(manifest.toolchain.compiler, /^Apple clang version /u);
  } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
});
