import { constants as fsConstants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { join, relative, resolve, sep } from 'node:path';

// Bounded, no-follow reads of repository files, with before/after containment
// checks against the repository root when one is given.
function isEscapingRelativePath(path) {
  return path === '..' || path.startsWith(`..${sep}`) || path.startsWith('../') || resolve(path) === path;
}

function snapshotFields(info) {
  return Object.freeze({
    ctimeNs: info.ctimeNs,
    dev: info.dev,
    ino: info.ino,
    mode: info.mode,
    mtimeNs: info.mtimeNs,
    size: info.size,
  });
}

// Node does not expose openat2(RESOLVE_BENEATH), directory-fd-relative openat,
// or an atomic tree snapshot. The before/after component and realpath checks
// below detect ordinary replacement and alias attacks but cannot prove that a
// hostile parent was never swapped and restored between syscalls. Consequently
// this live walk is a packet-generation lane; a digest-bound verified packet is
// the authoritative input for a clean-checkout review.
async function snapshotContainedPath(rootDir, path, expectedType, label) {
  const resolvedRoot = resolve(rootDir);
  const resolvedPath = resolve(path);
  const lexicalRelative = relative(resolvedRoot, resolvedPath);
  if (isEscapingRelativePath(lexicalRelative)) throw new Error(`review bundle path escapes repository root: ${label}`);
  const relativeSegments = lexicalRelative === '' ? [] : lexicalRelative.split(sep);
  const componentPaths = [resolvedRoot];
  for (let index = 0; index < relativeSegments.length; index += 1) {
    componentPaths.push(join(resolvedRoot, ...relativeSegments.slice(0, index + 1)));
  }
  const components = [];
  for (const [index, componentPath] of componentPaths.entries()) {
    const info = await lstat(componentPath, { bigint: true });
    const isFinal = index === componentPaths.length - 1;
    if (info.isSymbolicLink()) throw new Error(`review bundle forbids symbolic-link path components: ${label}`);
    if (!isFinal && !info.isDirectory()) throw new Error(`review bundle path parent is not a directory: ${label}`);
    if (isFinal && expectedType === 'directory' && !info.isDirectory()) throw new Error(`review bundle path must be a real directory: ${label}`);
    if (isFinal && expectedType === 'file' && !info.isFile()) throw new Error(`review bundle path must be a real file: ${label}`);
    components.push({ path: componentPath, fields: snapshotFields(info) });
  }
  const canonicalRoot = await realpath(resolvedRoot);
  const canonicalPath = await realpath(resolvedPath);
  const canonicalRelative = relative(canonicalRoot, canonicalPath);
  if (isEscapingRelativePath(canonicalRelative)) throw new Error(`review bundle real path escapes repository root: ${label}`);
  return { canonicalPath, canonicalRoot, components, expectedType, label };
}

async function assertPathSnapshotUnchanged(rootDir, path, snapshot) {
  const current = await snapshotContainedPath(rootDir, path, snapshot.expectedType, snapshot.label);
  if (current.canonicalRoot !== snapshot.canonicalRoot || current.canonicalPath !== snapshot.canonicalPath) {
    throw new Error(`review bundle path changed while being collected: ${snapshot.label}`);
  }
  if (current.components.length !== snapshot.components.length) {
    throw new Error(`review bundle path components changed while being collected: ${snapshot.label}`);
  }
  for (let index = 0; index < snapshot.components.length; index += 1) {
    const before = snapshot.components[index];
    const after = current.components[index];
    if (before.path !== after.path) throw new Error(`review bundle path components changed while being collected: ${snapshot.label}`);
    for (const field of ['dev', 'ino', 'mode', 'size', 'mtimeNs', 'ctimeNs']) {
      if (before.fields[field] !== after.fields[field]) {
        throw new Error(`review bundle path changed while being collected: ${snapshot.label}`);
      }
    }
  }
}

export async function readBoundedV3ReviewFile(path, maxBytes, label, { rootDir = null } = {}) {
  const containmentSnapshot = rootDir
    ? await snapshotContainedPath(rootDir, path, 'file', label)
    : null;
  const pathInfo = await lstat(path, { bigint: true });
  if (pathInfo.isSymbolicLink() || !pathInfo.isFile()) throw new Error(`review bundle path must be a real file: ${label}`);
  if (pathInfo.size > BigInt(maxBytes)) throw new Error(`review bundle file exceeds ${maxBytes} bytes: ${label}`);
  if (!Number.isInteger(fsConstants.O_NOFOLLOW)) throw new Error('review bundle requires O_NOFOLLOW support');
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const info = await handle.stat({ bigint: true });
    if (!info.isFile() || info.size > BigInt(maxBytes)) throw new Error(`review bundle file exceeds ${maxBytes} bytes: ${label}`);
    if (info.dev !== pathInfo.dev || info.ino !== pathInfo.ino) throw new Error(`review bundle path changed before open: ${label}`);
    const expectedSize = Number(info.size);
    const bytes = Buffer.alloc(Math.min(maxBytes + 1, expectedSize + 1));
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const finalInfo = await handle.stat({ bigint: true });
    if (offset > maxBytes || offset !== expectedSize) throw new Error(`review bundle file changed while being read: ${label}`);
    for (const field of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']) {
      if (finalInfo[field] !== info[field]) throw new Error(`review bundle file changed while being read: ${label}`);
    }
    if (containmentSnapshot) await assertPathSnapshotUnchanged(rootDir, path, containmentSnapshot);
    return bytes.subarray(0, offset);
  } finally {
    await handle.close();
  }
}
