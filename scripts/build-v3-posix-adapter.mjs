import { spawnSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = fileURLToPath(new URL('../', import.meta.url));
if (process.version !== 'v24.20.0' || process.versions.openssl !== '3.5.7'
  || process.platform !== 'darwin' || process.arch !== 'arm64') throw new Error('unqualified build tuple');
const output = path.resolve(process.argv[2] ?? '/private/tmp/qv-v3-posix.node');
mkdirSync(path.dirname(output), { recursive: true });
const result = spawnSync('/usr/bin/cc', ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
  '-fstack-protector-strong', '-bundle', '-undefined', 'dynamic_lookup',
  '-I', path.resolve(process.execPath, '../../include/node'),
  path.join(root, 'src/core/cli/native/v3-posix.c'), '-o', output], { stdio: 'inherit' });
if (result.status !== 0) throw new Error('native adapter build failed');
console.log(output);
