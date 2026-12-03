import { spawnSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const root = fileURLToPath(new URL('../', import.meta.url));
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9'
  || process.platform !== 'darwin' || process.arch !== 'arm64') throw new Error('unqualified build tuple');
// Compiler identities (first line of `cc --version`) the adapter may be built with. An identity is added only
// in a platform requalification that ran on it, never because Xcode was updated.
export const ALLOWED_COMPILERS = Object.freeze(['Apple clang version 21.0.0 (clang-2100.4.1.1)']);
const CC = '/usr/bin/cc';
// `run` is injectable so tests can supply an identity without a second compiler.
export function readToolchain(run = (exe, args) => spawnSync(exe, args, { encoding: 'utf8' })) {
  const out = (exe, args) => {
    const r = run(exe, args);
    if (r.error || r.status !== 0 || typeof r.stdout !== 'string') throw new Error('toolchain identity unreadable');
    return r.stdout;
  };
  const lines = out(CC, ['--version']).split('\n');
  const compiler = lines[0].trim();
  const target = lines.find((l) => l.startsWith('Target: '))?.slice(8).trim() ?? '';
  const sdkVersion = out('/usr/bin/xcrun', ['--show-sdk-version']).trim();
  const sdkBuild = out('/usr/bin/xcrun', ['--show-sdk-build-version']).trim();
  if (!compiler || !target || !sdkVersion || !sdkBuild) throw new Error('toolchain identity empty');
  if (!ALLOWED_COMPILERS.includes(compiler)) throw new Error('compiler identity not in the build allowlist');
  return { compiler, sdkBuild, sdkVersion, target };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const output = path.resolve(process.argv[2] ?? '/private/tmp/qv-v3-posix.node');
  readToolchain();
  mkdirSync(path.dirname(output), { recursive: true });
  const result = spawnSync(CC, ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
    '-fstack-protector-strong', '-bundle', '-undefined', 'dynamic_lookup',
    '-I', path.resolve(process.execPath, '../../include/node'),
    path.join(root, 'src/core/cli/native/v3-posix.c'), '-o', output], { stdio: 'inherit' });
  if (result.status !== 0) throw new Error('native adapter build failed');
  console.log(output);
}
