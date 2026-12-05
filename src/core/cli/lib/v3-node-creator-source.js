import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { setImmediate as yieldToSignal } from 'node:timers/promises';
import { checkV3M2Cancellation as check } from '../../crypto/v3/m2/common.js';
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
    return Object.freeze({ byteLength, scan, close });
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
