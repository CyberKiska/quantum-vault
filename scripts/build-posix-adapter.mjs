import { spawnSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const root = fileURLToPath(new URL('../', import.meta.url));
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9'
  || process.platform !== 'darwin' || process.arch !== 'arm64') throw new Error('unqualified build tuple');
const CC = '/usr/bin/cc';
// Read the compiler and SDK identity the reader manifest records. Any Xcode version may build the adapter.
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
  return { compiler, sdkBuild, sdkVersion, target };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const output = path.resolve(process.argv[2] ?? '/private/tmp/qv-posix.node');
  readToolchain();
  mkdirSync(path.dirname(output), { recursive: true });
  const result = spawnSync(CC, ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
    '-fstack-protector-strong', '-bundle', '-undefined', 'dynamic_lookup',
    '-I', path.resolve(process.execPath, '../../include/node'),
    path.join(root, 'src/core/cli/native/posix.c'), '-o', output], { stdio: 'inherit' });
  if (result.status !== 0) throw new Error('native adapter build failed');
  console.log(output);
}
