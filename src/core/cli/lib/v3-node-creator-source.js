import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { setImmediate as yieldToSignal } from 'node:timers/promises';
import { checkV3M2Cancellation as check } from '../../crypto/v3/m2/common.js';
import { createExploratoryV3VerifiedSnapshotByteSource, defineExploratoryV3ImmutableByteSource } from '../../crypto/v3/m2/byte-source.js';
import { V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES, validateV3MultiEntryNames } from '../../crypto/v3/m2/qvrp.js';
import { V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES } from '../../crypto/v3/create-archive.js';

const stat = (fd) => fs.fstatSync(fd, { bigint: true });
const sameFile = (left, right) => left.dev === right.dev && left.ino === right.ino;

// The caller owns this handle until close. Each pass uses the same descriptor.
// A consumer synchronously borrows each chunk until the next read.
export function openV3CreatorSourceFile({ adapter, filePath, maximum, signal }) {
  check(signal);
  if (!Number.isSafeInteger(maximum) || maximum < 0 || !path.isAbsolute(filePath)
    || path.normalize(filePath) !== filePath) throw new Error('invalid creator source');
  const parent = path.dirname(filePath), name = path.basename(filePath);
  const dir = adapter.openDirectory(parent);
  let fd, closed = false, reading = false, expectedDigest;
  function close() {
    if (closed) return;
    closed = true;
    try { if (fd !== undefined) fs.closeSync(fd); } finally { fs.closeSync(dir); }
  }

  try {
    const parentIdentity = stat(dir);
    fd = adapter.openAt(dir, name, 1);
    const initial = stat(fd);
    if (!initial.isFile() || initial.size > BigInt(maximum)) throw new Error('creator source exceeds bound');
    const byteLength = Number(initial.size);
    function checkBinding() {
      if (closed) throw new Error('creator source closed');
      const current = stat(fd);
      if (!sameFile(current, initial) || current.size !== initial.size
        || current.mtimeNs !== initial.mtimeNs || current.ctimeNs !== initial.ctimeNs) {
        throw new Error('creator source changed');
      }
      const namedDir = adapter.openDirectory(parent);
      try {
        if (!sameFile(stat(namedDir), parentIdentity)) throw new Error('creator source directory changed');
        const namedFile = adapter.openAt(namedDir, name, 1);
        try {
          if (!sameFile(stat(namedFile), initial)) throw new Error('creator source path changed');
        } finally { fs.closeSync(namedFile); }
      } finally { fs.closeSync(namedDir); }
    }

    async function scan(consumeChunk) {
      if (closed || reading) throw new Error('creator source unavailable');
      reading = true;
      let buffer;
      try {
        check(signal);
        checkBinding();
        buffer = new Uint8Array(Math.min(64 * 1024, byteLength));
        const hash = createHash('sha3-512');
        let offset = 0;
        while (offset < byteLength) {
          await yieldToSignal();
          check(signal);
          if (closed) throw new Error('creator source closed');
          const count = fs.readSync(fd, buffer, 0, Math.min(buffer.length, byteLength - offset), offset);
          if (!count) throw new Error('creator source truncated');
          const chunk = buffer.subarray(0, count);
          hash.update(chunk);
          if (consumeChunk) consumeChunk(chunk, offset);
          offset += count;
        }
        check(signal);
        checkBinding();
        const digest = hash.digest('hex');
        if (expectedDigest !== undefined && expectedDigest !== digest) throw new Error('creator source differs from initial capture');
        expectedDigest = digest;
        return digest;
      } finally { buffer?.fill(0); reading = false; }
    }
    async function verifiedEntrySource(digestProvider) {
      if (closed || reading || byteLength > V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES) throw new Error('creator source unavailable');
      reading = true;
      try {
        checkBinding();
        const source = defineExploratoryV3ImmutableByteSource({ byteLength, async read({ offset, length, signal: readSignal }) {
          await yieldToSignal();
          check(readSignal);
          if (closed) throw new Error('creator source closed');
          const bytes = new Uint8Array(length);
          try {
            let done = 0;
            while (done < length) {
              const count = fs.readSync(fd, bytes, done, length - done, Number(offset) + done);
              if (!count) throw new Error('creator source truncated');
              done += count;
            }
            return bytes;
          } catch (error) { bytes.fill(0); throw error; }
        } });
        const snapshot = await createExploratoryV3VerifiedSnapshotByteSource({ source, digestProvider, resourceProfile: 'large', signal });
        checkBinding();
        if (expectedDigest !== undefined && expectedDigest !== snapshot.sha3_512) throw new Error('creator source differs from initial capture');
        expectedDigest = snapshot.sha3_512;
        return snapshot;
      } finally { reading = false; }
    }
    return Object.freeze({ byteLength, identity: `${initial.dev}:${initial.ino}`, checkBinding, scan, verifiedEntrySource, close });
  } catch (error) { close(); throw error; }
}

// The current product encoder still takes a single bounded in-memory snapshot.
export async function captureV3KitCreationSource({ adapter, filePath, signal }) {
  const input = openV3CreatorSourceFile({ adapter, filePath, maximum: V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES, signal });
  let bytes;
  function close() {
    bytes?.fill(0);
    input.close();
  }
  try {
    bytes = new Uint8Array(input.byteLength);
    await input.scan((chunk, offset) => bytes.set(chunk, offset));
    return Object.freeze({ bytes, close, async revalidate() {
      try { await input.scan(); } finally { close(); }
    } });
  } catch (error) { close(); throw error; }
}

// Hold every source from admission through the final shared revalidation. Never follow source paths twice by name.
export async function captureV3KitCreationSources({ adapter, sources, signal }) {
  validateV3MultiEntryNames(sources);
  const sorted = [...sources].sort((a, b) => a.logicalName < b.logicalName ? -1 : 1);
  const held = [], identities = new Set(), layout = [];
  let total = 0, bytes;
  function close() {
    bytes?.fill(0);
    let issue;
    for (const handle of held) {
      try { handle.close(); } catch (error) { issue ??= error; }
    }
    if (issue) throw issue;
  }
  try {
    for (const { source, logicalName, mediaType } of sorted) {
      const handle = openV3CreatorSourceFile({ adapter, filePath: source, maximum: V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES - total, signal });
      held.push(handle);
      if (identities.has(handle.identity)) throw new Error('repeated creation source');
      identities.add(handle.identity);
      layout.push(Object.freeze({ logicalName, mediaType, length: handle.byteLength }));
      total += handle.byteLength;
    }
    bytes = new Uint8Array(total);
    let start = 0;
    for (const handle of held) {
      await handle.scan((chunk, offset) => bytes.set(chunk, start + offset));
      start += handle.byteLength;
    }
    return Object.freeze({ bytes, entryLayout: Object.freeze(layout), close, async revalidate() {
      try {
        for (const handle of held) await handle.scan();
        for (const handle of held) handle.checkBinding();
      } finally { close(); }
    } });
  } catch (error) { close(); throw error; }
}
