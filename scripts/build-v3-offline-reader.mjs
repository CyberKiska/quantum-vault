import { promises as fs } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { readToolchain } from './build-v3-posix-adapter.mjs';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
const root = fileURLToPath(new URL('../', import.meta.url));
const output = process.argv[2];
if (!output || !path.isAbsolute(output) || process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  throw new Error('exact runtime and new absolute output directory required');
}
const toolchain = readToolchain(); // Refuses an unlisted or unreadable compiler before anything is built.
await fs.mkdir(output, { mode: 0o700 }); // Existing readers/working kits are never replaced.
function run(exe, args) { const r = spawnSync(exe, args, { stdio: 'inherit' }); if (r.status !== 0) throw new Error('offline build operation failed'); }
run(process.execPath, [path.join(root, 'scripts/build-v3-posix-adapter.mjs'), path.join(output, 'v3-posix.node')]);
await build({ entryPoints: [path.join(root, 'scripts/v3-offline-reader.mjs')], bundle: true, platform: 'node',
  format: 'esm', target: 'node26', define: { QV_PRODUCT_VERSION: JSON.stringify(
    JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8')).version) }, outfile: path.join(output, 'reader.mjs'), logLevel: 'warning' });
await fs.copyFile(process.execPath, path.join(output, 'node'));
await fs.copyFile(path.join(root, 'docs/v3-offline-kit.md'), path.join(output, 'RECOVERY.md'));
// The supported way to start the reader: a cleared environment before the runtime starts.
await fs.writeFile(path.join(output, 'qv'), `#!/bin/sh
set -eu
PATH=/usr/bin:/bin
export PATH
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
ulimit -c 0
# Node opens internal descriptors at startup. Check the caller's fd 3 before exec.
if (: <&3) 2>/dev/null; then source=fd3; else source=tty; fi
# Bound the recovery heap while leaving the creator on its independently measured runtime settings.
case "\${1:-}" in
  restore|verify) set -- --max-old-space-size=64 --max-semi-space-size=2 "$dir/reader.mjs" "$@" ;;
  *) set -- "$dir/reader.mjs" "$@" ;;
esac
exec /usr/bin/env -i PATH=/usr/bin:/bin HOME="\${HOME:-/}" QV_SECRET_SOURCE="$source" "$dir/node" "$@"
`, { flag: 'wx', mode: 0o700 });
const files = {};
for (const name of (await fs.readdir(output)).sort()) {
  files[name] = createHash('sha3-512').update(await fs.readFile(path.join(output, name))).digest('hex');
}
await fs.writeFile(path.join(output, 'reader-manifest.json'), canonicalizeJsonToBytes({ files,
  format: 'qv-exploratory-offline-reader/v1', toolchain }), { flag: 'wx', mode: 0o600 });
console.log(JSON.stringify({ status: 'exploratory-disabled', directory: output, files: Object.keys(files),
  conformingBytesEnabled: false, productionEligible: false }));
