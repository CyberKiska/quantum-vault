import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';

const CHUNK = 1_048_576;
const MAX_RECORD = 192 * 1024;
const MAX_ARTIFACT = 1024 * CHUNK;
const FLAGS = constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW;
const hash = (bytes) => createHash('sha3-512').update(bytes).digest('hex');

async function visitRegularFile(path, maximum, visit) {
  const file = await open(path, FLAGS);
  try {
    const before = await file.stat({ bigint: true });
    if (!before.isFile() || before.size < 1n || before.size > BigInt(maximum)) {
      throw new Error('file type or size outside profile');
    }
    const length = Number(before.size);
    const buffer = Buffer.alloc(Math.min(length, CHUNK));
    for (let offset = 0; offset < length;) {
      const count = Math.min(buffer.length, length - offset);
      let read = 0;
      while (read < count) {
        const { bytesRead } = await file.read(buffer, read, count - read, offset + read);
        if (bytesRead === 0) throw new Error('file shortened during read');
        read += bytesRead;
      }
      visit(buffer.subarray(0, count));
      offset += count;
    }
    const after = await file.stat({ bigint: true });
    if (['dev', 'ino', 'size', 'ctimeNs', 'mtimeNs'].some((key) => after[key] !== before[key])) {
      throw new Error('file changed during read');
    }
    return length;
  } finally {
    await file.close();
  }
}

export async function describeBuildArtifact(path) {
  assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  const sha256 = createHash('sha256');
  const sha3 = createHash('sha3-512');
  const chunksSha3_512 = [];
  const byteLength = await visitRegularFile(path, MAX_ARTIFACT, (bytes) => {
    chunksSha3_512.push(hash(bytes));
    sha256.update(bytes);
    sha3.update(bytes);
  });
  return Buffer.from(canonicalizeJsonToBytes({
    byteLength, chunkBytes: CHUNK, chunksSha3_512,
    profile: 'QV-LARGE-BUILD-ARTIFACT-FIXITY-v1',
    sha256: sha256.digest('hex'), sha3_512: sha3.digest('hex'),
  }));
}

export async function verifyBuildArtifact(path, recordPath, pin) {
  assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  if (typeof pin !== 'string' || pin.length !== 128 || !/^[a-f0-9]+$/.test(pin)) {
    throw new Error('invalid record pin');
  }
  let record;
  // MAX_RECORD is smaller than CHUNK, so a complete regular record has one callback.
  await visitRegularFile(recordPath, MAX_RECORD, (bytes) => { record = Buffer.from(bytes); });
  if (hash(record) !== pin) throw new Error('record pin mismatch');
  // Comparing exact canonical bytes also refuses duplicate fields, unknown profiles and chunk reordering.
  if (!(await describeBuildArtifact(path)).equals(record)) throw new Error('artifact or record mismatch');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [operation, ...args] = process.argv.slice(2);
    if (operation === 'describe' && args.length === 1) {
      process.stdout.write(await describeBuildArtifact(args[0]));
    } else if (operation === 'verify' && args.length === 3) {
      await verifyBuildArtifact(...args);
      process.stdout.write('Artifact and independently pinned record match.\n');
    } else {
      throw new Error('usage');
    }
  } catch {
    process.stderr.write('Large build artifact check refused.\n');
    process.exitCode = 1;
  }
}
