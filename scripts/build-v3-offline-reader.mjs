import { promises as fs } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG } from '../src/core/cli/lib/v3-pkcs8-backup.js';
const root = fileURLToPath(new URL('../', import.meta.url));
const output = process.argv[2];
if (!output || !path.isAbsolute(output) || process.version !== 'v26.13.0' || process.versions.openssl !== '3.5.9') {
  throw new Error('exact runtime and new absolute output directory required');
}
await fs.mkdir(output, { mode: 0o700 }); // Existing readers/working kits are never replaced.
function run(exe, args) { const r = spawnSync(exe, args, { stdio: 'inherit' }); if (r.status !== 0) throw new Error('offline build operation failed'); }
run(process.execPath, [path.join(root, 'scripts/build-v3-posix-adapter.mjs'), path.join(output, 'v3-posix.node')]);
await build({ entryPoints: [path.join(root, 'scripts/v3-offline-reader.mjs')], bundle: true, platform: 'node',
  format: 'esm', target: 'node24', outfile: path.join(output, 'reader.mjs'), logLevel: 'warning' });
await fs.copyFile(process.execPath, path.join(output, 'node'));
await fs.writeFile(path.join(output, 'qv-openssl.cnf'), V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG, { flag: 'wx' });
await fs.copyFile(path.join(root, 'docs/v3-offline-kit.md'), path.join(output, 'RECOVERY.md'));
// The supported way to start the reader: a cleared environment before the runtime starts.
await fs.writeFile(path.join(output, 'qv-reader'), "#!/bin/sh\n# Starts the offline reader with a cleared environment, so that no inherited NODE_OPTIONS,\n# NODE_PATH, OPENSSL_* or other variable reaches the bundled runtime. Arguments and fd 3\n# (the secret pipe) pass through exec unchanged.\nset -eu\ndir=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd -P)\n# No core file: the process holds seeds and plaintext.\nulimit -c 0\nexec /usr/bin/env -i PATH=/usr/bin:/bin HOME=\"${HOME:-/}\" \"$dir/node\" \"$dir/reader.mjs\" \"$@\"\n", { flag: 'wx', mode: 0o700 });
const files = {};
for (const name of (await fs.readdir(output)).sort()) {
  files[name] = createHash('sha3-512').update(await fs.readFile(path.join(output, name))).digest('hex');
}
await fs.writeFile(path.join(output, 'reader-manifest.json'), canonicalizeJsonToBytes({ files,
  format: 'qv-exploratory-offline-reader/v1' }), { flag: 'wx', mode: 0o600 });
console.log(JSON.stringify({ status: 'exploratory-disabled', directory: output, files: Object.keys(files),
  conformingBytesEnabled: false, productionEligible: false }));
