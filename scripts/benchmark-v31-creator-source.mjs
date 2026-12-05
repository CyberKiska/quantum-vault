// Creator source and optional QVPL-only engineering measurement. All fixture bytes are public and synthetic.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { openV3CreatorSourceFile } from '../src/core/cli/lib/v3-node-creator-source.js';
import { loadExploratoryV3PosixAdapter } from '../src/core/cli/lib/v3-node-file-transaction.js';
import { assertExploratoryV3NodeRuntime, createExploratoryV3NodeRecoveryProvider } from '../src/core/cli/lib/v3-node-recovery-provider.js';

import { defineExploratoryV3ImmutableByteSource } from '../src/core/crypto/v3/m2/byte-source.js';
import { readExploratoryV3PayloadFrameSource } from '../src/core/crypto/v3/qenc/framing.js';
import { stageExploratoryV3PayloadSource } from '../src/core/crypto/v3/qenc/payload.js';

const total = 2 ** 30;
const blockBytes = 1024 * 1024;
const expectedPayload = 'c3ea7b5db61a6f52a394cbf2362a2ac0a046ce8eaf603abe212f6fcc3e756b87362586a52bc4e76a24fcc1c16da58ead125cdc142d63446df2403c4bee84ba01';
const expected = 'a15a4290e628c008b631ac9ae1f2737ccb1539debb08ab2caf338e84336c0f60d49c6a3f3686ced30b130f54f9ec13801659e90bf934382f7d41dc37906e1767';
assertExploratoryV3NodeRuntime();
const [native, mode, workerSource] = process.argv.slice(2);
if (!native || !path.isAbsolute(native) || process.argv.length > 5
  || (mode !== undefined && !['--with-payload', '--scan', '--payload'].includes(mode))
  || Boolean(workerSource) !== ['--scan', '--payload'].includes(mode)) {
  throw new Error('usage: node scripts/benchmark-v31-creator-source.mjs /absolute/path/to/v3-posix.node [--with-payload]');
}
const adapter = loadExploratoryV3PosixAdapter(native);
function fixtureBlock(i) {
  const index = Buffer.alloc(4);
  index.writeUInt32BE(i);
  return createHash('shake256', { outputLength: blockBytes })
    .update('QV-V31-SOURCE-BENCH-v1\0', 'ascii').update(index).digest();
}
function fileSource(fd, verifyPublicFixture = false) {
  return defineExploratoryV3ImmutableByteSource({ byteLength: fs.fstatSync(fd).size, read({ length, offset }) {
    const bytes = new Uint8Array(length);
    let done = 0;
    while (done < length) {
      const n = fs.readSync(fd, bytes, done, length - done, Number(offset) + done);
      if (!n) throw new Error('short fixture read');
      done += n;
    }
    if (verifyPublicFixture && (length !== blockBytes || offset % BigInt(blockBytes) !== 0n
      || !fixtureBlock(Number(offset / BigInt(blockBytes))).equals(bytes))) {
      bytes.fill(0);
      throw new Error('public fixture block differs');
    }
    return bytes;
  } });
}
function writeAll(fd, bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    const count = fs.writeSync(fd, bytes, offset, bytes.length - offset);
    if (count < 1) throw new Error('short fixture write');
    offset += count;
  }
}
if (mode === '--payload') {
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  const kat = JSON.parse(fs.readFileSync(new URL('../docs/schema/corpus/v3/crypto-suite/composition.kat.json', import.meta.url)));
  const inputFd = fs.openSync(workerSource, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    if (fs.fstatSync(inputFd).size !== total) throw new Error('wrong length');
    const tmp = fs.mkdtempSync(path.join(path.dirname(workerSource), 'payload-probe-'));
    try {
      const scratch = path.join(tmp, 'ciphertext');
      const fd = fs.openSync(scratch, 'wx+', 0o600);
      try {
        fs.unlinkSync(scratch);
        if (fs.fstatSync(fd).nlink !== 0) throw new Error('scratch is linked');
        let start = performance.now();
        const crypto = await stageExploratoryV3PayloadSource({ archiveId: kat.inputs.archiveId,
          // Public fixture key, domain and reference, used only with this fixed synthetic input.
          dek: Buffer.from(kat.inputs.dek, 'hex'), payloadDomain: Buffer.from('c7'.repeat(32), 'hex'),
          representationRootRef: kat.source.header.representationRootRef, operations: provider.payloadOperations,
          digestProvider: provider.digestProvider, source: fileSource(inputFd, true),
          expectedPlaintextSha3_512: Buffer.from(expected, 'hex'), write(bytes) { writeAll(fd, bytes); return true; } });
        fs.fsyncSync(fd);
        const encodeMs = Math.round(performance.now() - start);
        start = performance.now();
        const parsed = await readExploratoryV3PayloadFrameSource({ digestProvider: provider.digestProvider, source: fileSource(fd) });
        const stats = fs.fstatSync(fd);
        if (parsed.reference.digestValue !== crypto.reference.digestValue || parsed.reference.digestValue !== expectedPayload
          || stats.size !== crypto.frameBytes) {
          throw new Error('staged frame readback failed');
        }
        console.log(JSON.stringify({ encodeMs, frameReadbackMs: Math.round(performance.now() - start),
          payloadRefSha3_512: parsed.reference.digestValue, frameBytes: stats.size, scratchDiskBytes: stats.blocks * 512,
          payloadProcessPeakRssBytes: process.resourceUsage().maxRSS * 1024 }));
      } finally { fs.closeSync(fd); }
    } finally { fs.rmSync(tmp, { recursive: true }); }
  } finally { fs.closeSync(inputFd); }
} else if (mode === '--scan') {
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
    const fd = fs.openSync(file, 'wx', 0o600);
    const start = performance.now();
    try {
      for (let i = 0; i < total / blockBytes; i++) {
        writeAll(fd, fixtureBlock(i));
      }
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    const generateMs = Math.round(performance.now() - start);
    function runWorker(operation) {
      const child = spawnSync(process.execPath, ['--max-old-space-size=64', '--max-semi-space-size=2',
        fileURLToPath(import.meta.url), native, operation, file], { encoding: 'utf8' });
      if (child.error || child.status !== 0) throw new Error('measurement failed', { cause: child.error ?? child.stderr });
      return JSON.parse(child.stdout);
    }
    const scans = runWorker('--scan');
    const payload = mode === '--with-payload' ? runWorker('--payload') : {};
    const stats = fs.statSync(file);
    console.log(JSON.stringify({ node: process.version, openssl: process.versions.openssl,
      osBuild: adapter.osBuild, sourceBytes: stats.size, sourceDiskBytes: stats.blocks * 512,
      sourceSha3_512: expected, generateMs, ...scans, ...payload }));
  } finally { fs.rmSync(dir, { recursive: true }); }
}
