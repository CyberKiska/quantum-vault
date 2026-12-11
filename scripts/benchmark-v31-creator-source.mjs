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
import { withExploratoryV3EncodedQvfrSet, readExploratoryV3QvfrSource, withExploratoryV3StreamedReconstructedQvpl,
  defineExploratoryV3QvfrTentativeOutputOperations } from '../src/core/crypto/v3/m2/qvfr.js';
import { readExploratoryV3PayloadFrameSource } from '../src/core/crypto/v3/qenc/framing.js';
import { readExploratoryV3QvrpSource, V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES, withExploratoryV3SingleEntryQvrpSource } from '../src/core/crypto/v3/m2/qvrp.js';
import { stageExploratoryV3PayloadSource } from '../src/core/crypto/v3/qenc/payload.js';

const [native, mode, workerSource] = process.argv.slice(2);
const representationMode = mode === '--with-representation' || mode === '--representation';
const total = representationMode ? V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES : 2 ** 30;
const blockBytes = 1024 * 1024;
const expectedPayload = 'c3ea7b5db61a6f52a394cbf2362a2ac0a046ce8eaf603abe212f6fcc3e756b87362586a52bc4e76a24fcc1c16da58ead125cdc142d63446df2403c4bee84ba01';
const expectedFragments = [
  '94d55047bf3886c56b58c4e0ddedb7df4d01fbdc44745e474a8edbd1a5e260fed6c35e0c9d5e695b50043e2a9d62486a57b380667d83799d37e9a48871ff6306',
  '43f4c8e34a6f415a56690dc62e444d7913574f5f96bffd2e71453ba70a184379bdcb4419f21ee0cbbaf9ebb7e73851b183b2c4b59b96ccb18e62fe33a8b8f422',
  '95e7f6c8abba5a2d6050b6c69d5a7e1a46c4199d759740885abbfb3e4eab52475909bd66a17e6c6f82c5e4cfe371ebf05bdcdf514fcf77d12de0cbdab205cd0f',
];
const expected = representationMode
  ? '1e2da7b7adc790639cbfe95bc692d1d7d234afec1dd48c687a7933698fb05131f246440702c9088ac8a38c225a1824743d9a251a7fc234ad1b1dbcea2d668fcf'
  : 'a15a4290e628c008b631ac9ae1f2737ccb1539debb08ab2caf338e84336c0f60d49c6a3f3686ced30b130f54f9ec13801659e90bf934382f7d41dc37906e1767';
assertExploratoryV3NodeRuntime();
if (!native || !path.isAbsolute(native) || process.argv.length > 5
  || (mode !== undefined && !['--with-representation', '--representation', '--with-payload', '--with-fragments', '--with-fragment-recovery', '--scan', '--payload', '--fragments', '--recover-fragments'].includes(mode))
  || Boolean(workerSource) !== ['--scan', '--representation', '--payload', '--fragments', '--recover-fragments'].includes(mode)) {
  throw new Error('usage: node scripts/benchmark-v31-creator-source.mjs /absolute/path/to/v3-posix.node [--with-representation|--with-payload|--with-fragments|--with-fragment-recovery]');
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
async function measureFragments({ parsed, provider, temporary }) {
  const fragmentDisk = [], refs = [], pairRecoveryMs = [];
  const start = performance.now();
  let verifiedMs = 0;
  await withExploratoryV3EncodedQvfrSet({ source: parsed.source, expectedPayloadRef: parsed.reference,
    recoveryCount: 2, fragmentCount: 3, digestProvider: provider.digestProvider, openTemporaryFragment({ index }) {
      const name = path.join(temporary, 'fragment-' + index);
      const fd = fs.openSync(name, 'wx+', 0o600);
      try {
        fs.unlinkSync(name);
        if (fs.fstatSync(fd).nlink !== 0) throw new Error('fragment remains linked');
        return { write(bytes) { writeAll(fd, bytes); return true; }, finish() {
          fs.fsyncSync(fd);
          fragmentDisk.push(fs.fstatSync(fd).blocks * 512);
          return fileSource(fd);
        }, remove() { fs.closeSync(fd); return true; } };
      } catch (error) { fs.closeSync(fd); throw error; }
    }, async consume(fragments) {
      verifiedMs = Math.round(performance.now() - start);
      refs.push(...fragments.map(f => ({ bytes: f.totalBytes, sha3_512: f.fragmentReference.digestValue })));
      if (!refs.every((ref, i) => ref.bytes === 536887332 && ref.sha3_512 === expectedFragments[i])) {
        throw new Error('pinned fragment commitment differs');
      }
      if (mode !== '--recover-fragments') return;
      // Exercise the existing decoder in a developer measurement, keeping the
      // ordinary product work ceiling intact. Hash-only tentative output.
      const parsedFragments = [];
      for (const f of fragments) parsedFragments.push(await readExploratoryV3QvfrSource({ source: f.source,
        digestProvider: provider.digestProvider }));
      for (const pair of [[0,1],[0,2],[1,2]]) {
        const began = performance.now();
        const operations = defineExploratoryV3QvfrTentativeOutputOperations({ async stage({ source, expectedByteLength }) {
          const hash = createHash('sha3-512'); let length = 0;
          for await (const chunk of source) { hash.update(chunk); length += chunk.length; }
          if (BigInt(length) !== expectedByteLength) throw new Error('short reconstructed ciphertext');
          return { digest: hash.digest() };
        }, rollback: () => true });
        await withExploratoryV3StreamedReconstructedQvpl({ authenticatedFragments: pair.map(i => parsedFragments[i]),
          maximumRsWorkUnits: 2n ** 32n, operations, consume(output) {
            if (!output.digest.equals(parsed.sourceSha3_512)) throw new Error('reconstructed ciphertext differs');
          } });
        pairRecoveryMs.push(Math.round(performance.now() - began));
      }
    } });
  return { verifiedFragmentSetMs: verifiedMs, fragmentDiskBytes: fragmentDisk,
    fragments: refs, pairRecoveryMs, fragmentProcessPeakRssBytes: process.resourceUsage().maxRSS * 1024 };
}
if (['--representation', '--payload','--fragments','--recover-fragments'].includes(mode)) {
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
        const stage = representation => stageExploratoryV3PayloadSource({ ...representation, archiveId: kat.inputs.archiveId,
          // Distinct public fixture domains for the two fixed synthetic inputs.
          dek: Buffer.from(kat.inputs.dek, 'hex'), payloadDomain: Buffer.from((representationMode ? 'd4' : 'c7').repeat(32), 'hex'),
          operations: provider.payloadOperations, digestProvider: provider.digestProvider,
          write(bytes) { writeAll(fd, bytes); return true; } });
        let crypto, qvrp;
        if (representationMode) {
          const held = openV3CreatorSourceFile({ adapter, filePath: workerSource, maximum: total });
          try {
            const captured = await held.verifiedEntrySource(provider.digestProvider);
            if (captured.sha3_512 !== expected) throw new Error('public fixture digest differs');
            crypto = await withExploratoryV3SingleEntryQvrpSource({ source: captured.source, digestProvider: provider.digestProvider,
              salt: 'ed'.repeat(32), privateMetadata: { logicalName: 'cap.bin', mediaType: null } }, async representation => {
              const checked = await readExploratoryV3QvrpSource({ source: representation.source, digestProvider: provider.digestProvider });
              if (checked.representationReference.digestValue !== representation.representationRootRef.digestValue
                || checked.metrics.aggregateEntryBytes !== total) throw new Error('representation readback failed');
              qvrp = { bytes: Number(representation.source.byteLength), sha3_512: Buffer.from(representation.expectedPlaintextSha3_512).toString('hex'),
                manifestReference: checked.representationReference.digestValue };
              return stage(representation);
            });
            if (await held.scan() !== expected) throw new Error('source changed');
          } finally { held.close(); }
        } else {
          crypto = await stage({ representationRootRef: kat.source.header.representationRootRef,
            source: fileSource(inputFd, true), expectedPlaintextSha3_512: Buffer.from(expected, 'hex') });
        }
        fs.fsyncSync(fd);
        const encodeMs = Math.round(performance.now() - start);
        start = performance.now();
        const parsed = await readExploratoryV3PayloadFrameSource({ digestProvider: provider.digestProvider, source: fileSource(fd) });
        const stats = fs.fstatSync(fd);
        if (parsed.reference.digestValue !== crypto.reference.digestValue || (!representationMode && parsed.reference.digestValue !== expectedPayload)
          || stats.size !== crypto.frameBytes) {
          throw new Error('staged frame readback failed');
        }
        const frameReadbackMs = Math.round(performance.now() - start);
        const payloadProcessPeakRssBytes = process.resourceUsage().maxRSS * 1024;
        const stripes = mode === '--payload' || representationMode ? {} : await measureFragments({ parsed, provider, temporary: tmp });
        console.log(JSON.stringify({ encodeMs, frameReadbackMs, qvrp,
          payloadRefSha3_512: parsed.reference.digestValue, frameBytes: stats.size, scratchDiskBytes: stats.blocks * 512,
          payloadProcessPeakRssBytes, ...stripes }));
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
        writeAll(fd, fixtureBlock(i).subarray(0, Math.min(blockBytes, total - i * blockBytes)));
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
    const scans = representationMode ? {} : runWorker('--scan');
    const operation = { '--with-representation': '--representation', '--with-payload': '--payload', '--with-fragments': '--fragments',
      '--with-fragment-recovery': '--recover-fragments' }[mode];
    const payload = operation ? runWorker(operation) : {};
    const stats = fs.statSync(file);
    console.log(JSON.stringify({ node: process.version, openssl: process.versions.openssl,
      osBuild: adapter.osBuild, sourceBytes: stats.size, sourceDiskBytes: stats.blocks * 512,
      sourceSha3_512: expected, generateMs, ...scans, ...payload }));
  } finally { fs.rmSync(dir, { recursive: true }); }
}
