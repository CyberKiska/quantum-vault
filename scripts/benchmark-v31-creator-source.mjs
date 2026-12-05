// Source-only engineering measurement. All fixture bytes are public and synthetic.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { openV3CreatorSourceFile } from '../src/core/cli/lib/v3-node-creator-source.js';
import { loadExploratoryV3PosixAdapter } from '../src/core/cli/lib/v3-node-file-transaction.js';
import { assertExploratoryV3NodeRuntime } from '../src/core/cli/lib/v3-node-recovery-provider.js';

const total = 2 ** 30;
const expected = 'a15a4290e628c008b631ac9ae1f2737ccb1539debb08ab2caf338e84336c0f60d49c6a3f3686ced30b130f54f9ec13801659e90bf934382f7d41dc37906e1767';
assertExploratoryV3NodeRuntime();
const [native, workerSource] = process.argv.slice(2);
if (!native || !path.isAbsolute(native) || process.argv.length > 4) {
  throw new Error('usage: node scripts/benchmark-v31-creator-source.mjs /absolute/path/to/v3-posix.node');
}
const adapter = loadExploratoryV3PosixAdapter(native);
if (workerSource) {
  const input = openV3CreatorSourceFile({ adapter, filePath: workerSource, maximum: total });
  try {
    if (input.byteLength !== total) throw new Error('expected complete fixture');
    const scans = [];
    for (let pass = 0; pass < 2; pass++) {
      const start = performance.now();
      if (await input.scan() !== expected) throw new Error('synthetic fixture digest mismatch');
      scans.push(Math.round(performance.now() - start));
    }
    console.log(JSON.stringify({ scanTimesMs: scans, scanProcessPeakRssBytes: process.resourceUsage().maxRSS * 1024 }));
  } finally { input.close(); }
} else {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'qv-creator-source-'));
  try {
    const file = path.join(dir, 'synthetic');
    const blockBytes = 1024 * 1024, index = Buffer.alloc(4);
    const fd = fs.openSync(file, 'wx', 0o600);
    const start = performance.now();
    try {
      for (let i = 0; i < total / blockBytes; i++) {
        index.writeUInt32BE(i);
        const chunk = createHash('shake256', { outputLength: blockBytes })
          .update('QV-V31-SOURCE-BENCH-v1\0', 'ascii').update(index).digest();
        let offset = 0;
        while (offset < chunk.length) {
          const count = fs.writeSync(fd, chunk, offset, chunk.length - offset);
          if (count < 1) throw new Error('short fixture write');
          offset += count;
        }
      }
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    const generateMs = Math.round(performance.now() - start);
    const child = spawnSync(process.execPath, ['--max-old-space-size=64', '--max-semi-space-size=2',
      fileURLToPath(import.meta.url), native, file], { encoding: 'utf8' });
    if (child.error || child.status !== 0) throw new Error('source scan failed', { cause: child.error ?? child.stderr });
    const stats = fs.statSync(file);
    console.log(JSON.stringify({ node: process.version, openssl: process.versions.openssl,
      osBuild: adapter.osBuild, sourceBytes: stats.size, sourceDiskBytes: stats.blocks * 512,
      sourceSha3_512: expected, generateMs, ...JSON.parse(child.stdout) }));
  } finally { fs.rmSync(dir, { recursive: true }); }
}
