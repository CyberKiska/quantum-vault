import { open } from 'node:fs/promises';
import {
  parseJsonBytesStrict as parseJsonBytesStrictCore,
  parseJsonTextStrict,
} from '../../src/core/crypto/manifest/strict-json.js';

const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;

function assertMaxBytes(maxBytes, source) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new RangeError(`${source}: maxBytes must be a positive safe integer`);
  }
}

/**
 * Bounded adapter for repository control documents. The shared strict decoder
 * rejects duplicate member names (including escape-equivalent names), invalid
 * strings, non-finite numbers, excess nesting, and trailing data.
 */
export function parseJsonStrict(text, {
  source = '<json>',
  maxBytes = DEFAULT_MAX_BYTES,
  maxDepth = 256,
} = {}) {
  if (typeof text !== 'string') throw new TypeError(`${source}: JSON input must be text`);
  assertMaxBytes(maxBytes, source);
  const byteLength = Buffer.byteLength(text, 'utf8');
  if (byteLength > maxBytes) {
    throw new RangeError(`${source}: JSON input exceeds the ${maxBytes}-byte limit`);
  }
  try {
    return parseJsonTextStrict(text, { maxDepth });
  } catch (error) {
    throw new SyntaxError(`${source}: ${error?.message || error}`);
  }
}

export function parseJsonBytesStrict(bytes, {
  source = '<json>',
  maxBytes = DEFAULT_MAX_BYTES,
  maxDepth = 256,
} = {}) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError(`${source}: JSON input must be bytes`);
  assertMaxBytes(maxBytes, source);
  if (bytes.byteLength > maxBytes) {
    throw new RangeError(`${source}: JSON input exceeds the ${maxBytes}-byte limit`);
  }
  try {
    return parseJsonBytesStrictCore(bytes, { maxDepth });
  } catch (error) {
    throw new SyntaxError(`${source}: ${error?.message || error}`);
  }
}

export async function readJsonStrictWithBytes(path, options = {}) {
  const source = String(path);
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxDepth = options.maxDepth ?? 256;
  assertMaxBytes(maxBytes, source);
  const handle = await open(path, 'r');
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new TypeError(`${source}: JSON input must be a regular file`);
    if (info.size > maxBytes) throw new RangeError(`${source}: JSON input exceeds the ${maxBytes}-byte limit`);
    const capacity = Math.min(maxBytes + 1, info.size + 1);
    const bytes = Buffer.alloc(capacity);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset > maxBytes || offset > info.size) {
      throw new RangeError(`${source}: JSON input exceeded its bounded size while being read`);
    }
    try {
      const boundedBytes = bytes.subarray(0, offset);
      return {
        bytes: boundedBytes,
        value: parseJsonBytesStrictCore(boundedBytes, { maxDepth }),
      };
    } catch (error) {
      throw new SyntaxError(`${source}: ${error?.message || error}`);
    }
  } finally {
    await handle.close();
  }
}

export async function readJsonStrict(path, options = {}) {
  return (await readJsonStrictWithBytes(path, options)).value;
}
