import { promises as fs } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { loadExploratoryV3PosixAdapter, readExploratoryV3File } from './v3-node-file-transaction.js';
import { decodeV3CanonicalJson } from '../../crypto/v3/format/canonical-json.js';
const READERS = new WeakSet();
const FILES = ['RECOVERY.md', 'libcrypto.3.dylib', 'libssl.3.dylib', 'node', 'openssl', 'reader.mjs', 'v3-posix.node'];
export function assertExploratoryV3PreservedReader(reader) {
  if (!READERS.has(reader)) throw new Error('live offline-reader check required');
}
export async function checkExploratoryV3PreservedReader(directory) {
  const root = await fs.realpath(directory);
  // The reader is explicitly selected trusted software; this inventory supplies
  // availability/fixity evidence, never software origin or authority.
  const adapter = loadExploratoryV3PosixAdapter(path.join(root, 'v3-posix.node'));
  const manifestBytes = readExploratoryV3File({ adapter, filePath: path.join(root, 'reader-manifest.json'), maximum: 16384 });
  const { value } = decodeV3CanonicalJson(manifestBytes, { maximumBytes: 16384 });
  if (Object.keys(value).sort().join() !== 'files,format' || value.format !== 'qv-exploratory-offline-reader/v1'
    || Object.keys(value.files).sort().join() !== FILES.join()) throw new Error('invalid offline reader inventory');
  for (const name of FILES) {
    const file = path.join(root, name), stat = await fs.lstat(file);
    if (!stat.isFile() || stat.size > 256 * 1024 * 1024
      || createHash('sha3-512').update(readExploratoryV3File({ adapter, filePath: file, maximum: 256 * 1024 * 1024 })).digest('hex') !== value.files[name]) throw new Error('offline reader changed');
  }
  const child = spawn(path.join(root, 'node'), [path.join(root, 'reader.mjs'), 'probe'], {
    cwd: root, env: { HOME: root, OPENSSL_CONF: '/dev/null', PATH: '/usr/bin:/bin' },
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  let output = '', over = false;
  child.stdout.on('data', (chunk) => { output += chunk; if (output.length > 4096) { over = true; child.kill('SIGKILL'); } });
  const timer = setTimeout(() => { over = true; child.kill('SIGKILL'); }, 30_000);
  let code;
  try { code = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', resolve); }); }
  finally { clearTimeout(timer); }
  if (code !== 0 || over || output.trim() !== 'qv-exploratory-offline-reader-ready') throw new Error('offline reader probe failed');
  const reader = Object.freeze({ checked: true, directory: root,
    identity: createHash('sha3-512').update(manifestBytes).digest('hex') });
  READERS.add(reader);
  return reader;
}
