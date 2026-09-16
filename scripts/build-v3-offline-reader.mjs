import { promises as fs } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
const root = fileURLToPath(new URL('../', import.meta.url));
const output = process.argv[2];
if (!output || !path.isAbsolute(output) || process.version !== 'v24.20.0' || process.versions.openssl !== '3.5.7') {
  throw new Error('exact runtime and new absolute output directory required');
}
await fs.mkdir(output, { mode: 0o700 }); // Existing readers/working kits are never replaced.
function run(exe, args) { const r = spawnSync(exe, args, { stdio: 'inherit' }); if (r.status !== 0) throw new Error('offline build operation failed'); }
run(process.execPath, [path.join(root, 'scripts/build-v3-posix-adapter.mjs'), path.join(output, 'v3-posix.node')]);
await build({ entryPoints: [path.join(root, 'scripts/v3-offline-reader.mjs')], bundle: true, platform: 'node',
  format: 'esm', target: 'node24', outfile: path.join(output, 'reader.mjs'), logLevel: 'warning' });
await fs.copyFile(process.execPath, path.join(output, 'node'));
const openssl = '/opt/homebrew/Cellar/openssl@3/3.6.3';
for (const name of ['openssl', 'libcrypto.3.dylib', 'libssl.3.dylib']) {
  await fs.copyFile(path.join(openssl, name === 'openssl' ? 'bin' : 'lib', name), path.join(output, name));
  for (const library of ['libcrypto.3.dylib', 'libssl.3.dylib']) {
    run('/usr/bin/install_name_tool', ['-change', path.join(openssl, 'lib', library), `@loader_path/${library}`, path.join(output, name)]);
  }
  if (name !== 'openssl') run('/usr/bin/install_name_tool', ['-id', `@loader_path/${name}`, path.join(output, name)]);
  run('/usr/bin/codesign', ['--force', '--sign', '-', path.join(output, name)]);
}
await fs.copyFile(path.join(root, 'docs/v3-offline-kit.md'), path.join(output, 'RECOVERY.md'));
const files = {};
for (const name of (await fs.readdir(output)).sort()) {
  files[name] = createHash('sha3-512').update(await fs.readFile(path.join(output, name))).digest('hex');
}
await fs.writeFile(path.join(output, 'reader-manifest.json'), canonicalizeJsonToBytes({ files,
  format: 'qv-exploratory-offline-reader/v1' }), { flag: 'wx', mode: 0o600 });
console.log(JSON.stringify({ status: 'exploratory-disabled', directory: output, files: Object.keys(files),
  conformingBytesEnabled: false, productionEligible: false }));
