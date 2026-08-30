import { constants, promises as fs } from 'node:fs';
import path from 'node:path';

import {
  defineExploratoryV3StagedPublicationFromOutputSink,
  defineExploratoryV3TransactionalSpoolOperations,
} from '../../crypto/v3/m2/transactional-spool.js';

export const V3_NODE_POSIX_TRANSACTIONAL_ADAPTER_STATUS = 'exploratory-disabled';
export const V3_NODE_POSIX_TRANSACTIONAL_ADAPTER_PROFILE = Object.freeze({
  atomicCommitPoint: 'successful-hard-link',
  conformingBytesEnabled: false,
  crashRecovery: 'inspect-destination-after-uncertain-commit',
  cryptographicBackend: 'injected-exploratory-provider',
  persistenceBackend: 'Node.js/POSIX-path-apis',
  postCommitCleanup: 'best-effort-after-visible-commit',
  productionEligible: false,
  providerQualification: 'nonqualified-provider-surface',
  qualificationBlocker: 'descriptor-relative-no-replace-link-and-orphan-recovery-required',
  releaseEligible: false,
  status: V3_NODE_POSIX_TRANSACTIONAL_ADAPTER_STATUS,
  threatModelExclusion: 'concurrent-same-uid-path-replacement',
});

const DIRECTORY_MODE = 0o700;
const FILE_MODE = 0o600;
const PREFIX = '.qv-v3-transaction-';
const OPEN_DIRECTORY = constants.O_RDONLY | (constants.O_DIRECTORY ?? 0)
  | (constants.O_NOFOLLOW ?? 0);
const OPEN_EXCLUSIVE_FILE = constants.O_CREAT | constants.O_EXCL | constants.O_RDWR
  | (constants.O_NOFOLLOW ?? 0);

function unsupported() {
  throw new Error('exploratory V3 Node/POSIX adapter is unsupported');
}

function checkPlatform() {
  if (process.platform === 'win32'
    || constants.O_NOFOLLOW === undefined
    || constants.O_DIRECTORY === undefined) unsupported();
}

function checkCancellation(signal) {
  if (signal?.aborted === true) {
    const error = new Error('exploratory V3 Node/POSIX operation cancelled');
    error.name = 'AbortError';
    throw error;
  }
}

function checkedPosition(value) {
  const position = typeof value === 'bigint' ? Number(value) : value;
  if (!Number.isSafeInteger(position) || position < 0) {
    throw new RangeError('unsafe POSIX file position');
  }
  return position;
}

function requireAbsolute(candidate) {
  if (typeof candidate !== 'string' || !path.isAbsolute(candidate)
    || path.normalize(candidate) !== candidate) {
    throw new TypeError('an absolute normalized path is required');
  }
  return candidate;
}

function sameIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}

async function requireDirectoryIdentity(directory) {
  const descriptor = await fs.open(directory.path, OPEN_DIRECTORY);
  try {
    const current = await descriptor.stat();
    const named = await fs.lstat(directory.path);
    if (!current.isDirectory() || !named.isDirectory()
      || !sameIdentity(current, named)
      || !sameIdentity(current, directory.identity)) unsupported();
  } finally {
    await descriptor.close();
  }
}

async function openDirectory(directoryPath) {
  const handle = await fs.open(directoryPath, OPEN_DIRECTORY);
  try {
    const identity = await handle.stat();
    const named = await fs.lstat(directoryPath);
    if (!identity.isDirectory() || !named.isDirectory() || !sameIdentity(identity, named)) {
      unsupported();
    }
    return Object.freeze({ identity, path: directoryPath });
  } finally {
    await handle.close();
  }
}

async function syncDirectory(directory) {
  await requireDirectoryIdentity(directory);
  const handle = await fs.open(directory.path, OPEN_DIRECTORY);
  try { await handle.sync(); } finally { await handle.close(); }
}

async function makeNamespace(parent, signal) {
  checkCancellation(signal);
  await requireDirectoryIdentity(parent);
  const namespacePath = await fs.mkdtemp(path.join(parent.path, PREFIX));
  let complete = false;
  try {
    await fs.chmod(namespacePath, DIRECTORY_MODE);
    const directory = await openDirectory(namespacePath);
    if ((directory.identity.mode & 0o777) !== DIRECTORY_MODE
      || directory.identity.dev !== parent.identity.dev) unsupported();
    await syncDirectory(parent);
    checkCancellation(signal);
    complete = true;
    return directory;
  } finally {
    if (!complete) {
      try { await fs.rmdir(namespacePath); } catch { /* best-effort failed creation cleanup */ }
    }
  }
}

async function createPrivateFile(directory, name, signal) {
  checkCancellation(signal);
  await requireDirectoryIdentity(directory);
  const filePath = path.join(directory.path, name);
  const handle = await fs.open(filePath, OPEN_EXCLUSIVE_FILE, FILE_MODE);
  let complete = false;
  try {
    await handle.chmod(FILE_MODE);
    const identity = await handle.stat();
    const named = await fs.lstat(filePath);
    if (!identity.isFile() || !named.isFile() || identity.nlink !== 1
      || !sameIdentity(identity, named) || (identity.mode & 0o777) !== FILE_MODE) unsupported();
    await syncDirectory(directory);
    checkCancellation(signal);
    complete = true;
    return { directory, handle, identity, path: filePath, closed: false };
  } finally {
    if (!complete) {
      try { await handle.close(); } catch { /* best effort */ }
      try { await fs.unlink(filePath); } catch { /* best effort */ }
    }
  }
}

async function requireFileIdentity(file, { links = 1 } = {}) {
  if (file.closed) throw new Error('transaction file is closed');
  await requireDirectoryIdentity(file.directory);
  const current = await file.handle.stat();
  const named = await fs.lstat(file.path);
  if (!current.isFile() || !named.isFile() || current.nlink !== links
    || named.nlink !== links || !sameIdentity(current, named)
    || !sameIdentity(current, file.identity) || (current.mode & 0o777) !== FILE_MODE) {
    throw new Error('transaction file identity changed');
  }
  return current;
}

async function closeFile(file) {
  if (!file.closed) {
    file.closed = true;
    await file.handle.close();
  }
}

async function writeExactly(file, bytes, offset, signal) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  let written = 0;
  while (written < bytes.byteLength) {
    checkCancellation(signal);
    await requireFileIdentity(file);
    const result = await file.handle.write(
      bytes, written, bytes.byteLength - written, checkedPosition(offset + written),
    );
    if (!Number.isSafeInteger(result.bytesWritten) || result.bytesWritten < 1
      || result.bytesWritten > bytes.byteLength - written) unsupported();
    written += result.bytesWritten;
    checkCancellation(signal);
  }
}

async function readAtMost(file, length, offset, signal) {
  if (!Number.isSafeInteger(length) || length < 0) throw new RangeError('invalid read length');
  checkCancellation(signal);
  await requireFileIdentity(file);
  const output = new Uint8Array(length);
  try {
    const result = await file.handle.read(output, 0, length, checkedPosition(offset));
    checkCancellation(signal);
    return output.slice(0, result.bytesRead);
  } finally { output.fill(0); }
}

async function unlinkOwnedFile(file) {
  try { await requireFileIdentity(file); } catch (error) {
    try { await closeFile(file); } catch { /* best effort descriptor cleanup */ }
    throw error;
  }
  await closeFile(file);
  const named = await fs.lstat(file.path);
  if (!named.isFile() || named.nlink !== 1 || !sameIdentity(named, file.identity)) {
    throw new Error('transaction file replacement detected');
  }
  await fs.unlink(file.path);
  await syncDirectory(file.directory);
}

async function unlinkClosedOwnedFile(file) {
  if (!file.closed) return unlinkOwnedFile(file);
  await requireDirectoryIdentity(file.directory);
  const named = await fs.lstat(file.path);
  if (!named.isFile() || named.nlink !== 1 || !sameIdentity(named, file.identity)) {
    throw new Error('transaction file replacement detected');
  }
  await fs.unlink(file.path);
  await syncDirectory(file.directory);
}

async function removeEmptyNamespace(directory) {
  await requireDirectoryIdentity(directory);
  await fs.rmdir(directory.path);
}

function normalizeCryptographicOperations(operations) {
  if (!operations || typeof operations !== 'object' || Array.isArray(operations)
    || Object.keys(operations).sort().join('\0')
      !== ['decryptRecord', 'encryptRecord', 'randomBytes'].sort().join('\0')
    || [operations.decryptRecord, operations.encryptRecord, operations.randomBytes]
      .some((operation) => typeof operation !== 'function')) {
    throw new TypeError('exact exploratory spool cryptographic operations are required');
  }
  return operations;
}

export async function createExploratoryV3NodePosixTransactionalSpoolOperations({
  cryptographicOperations,
  parentDirectory,
}) {
  checkPlatform();
  const parent = await openDirectory(requireAbsolute(parentDirectory));
  const crypto = normalizeCryptographicOperations(cryptographicOperations);
  return defineExploratoryV3TransactionalSpoolOperations({
    ...crypto,
    createStore: async ({ signal }) => {
      const directory = await makeNamespace(parent, signal);
      try {
        const file = await createPrivateFile(directory, 'encrypted-spool', signal);
        return { file, offset: 0 };
      } catch (error) {
        try { await removeEmptyNamespace(directory); } catch { /* best effort */ }
        throw error;
      }
    },
    writeStore: async ({ bytes, signal, store }) => {
      await writeExactly(store.file, bytes, store.offset, signal);
      store.offset += bytes.byteLength;
      return true;
    },
    finishStore: async ({ expectedByteLength, signal, store }) => {
      checkCancellation(signal);
      const expected = checkedPosition(expectedByteLength);
      const identity = await requireFileIdentity(store.file);
      if (store.offset !== expected || identity.size !== expected) return false;
      await store.file.handle.sync();
      await closeFile(store.file);
      const reopened = await fs.open(store.file.path, constants.O_RDONLY | constants.O_NOFOLLOW);
      let transferred = false;
      try {
        const reopenedIdentity = await reopened.stat();
        const named = await fs.lstat(store.file.path);
        if (!reopenedIdentity.isFile() || reopenedIdentity.nlink !== 1
          || !sameIdentity(reopenedIdentity, store.file.identity)
          || !sameIdentity(reopenedIdentity, named)) return false;
        store.file.handle = reopened;
        store.file.closed = false;
        transferred = true;
        checkCancellation(signal);
        return true;
      } finally {
        if (!transferred) await reopened.close();
      }
    },
    readStore: async ({ length, offset, signal, store }) => (
      readAtMost(store.file, length, checkedPosition(offset), signal)
    ),
    removeStore: async ({ store }) => {
      await unlinkClosedOwnedFile(store.file);
      await removeEmptyNamespace(store.file.directory);
      await syncDirectory(parent);
      return true;
    },
    quarantineStore: async ({ store }) => {
      const file = store.file;
      try { await requireFileIdentity(file); } catch (error) {
        try { await closeFile(file); } catch { /* best effort descriptor cleanup */ }
        throw error;
      }
      try {
        const quarantinePath = path.join(file.directory.path, 'encrypted-quarantine');
        await fs.link(file.path, quarantinePath);
        const linked = await fs.lstat(quarantinePath);
        const original = await file.handle.stat();
        if (!linked.isFile() || linked.nlink !== 2 || !sameIdentity(linked, original)) {
          try { await fs.unlink(quarantinePath); } catch { /* preserve for inspection */ }
          return false;
        }
        await fs.unlink(file.path);
        file.path = quarantinePath;
        file.identity = linked;
        await file.handle.sync();
        await syncDirectory(file.directory);
        return true;
      } finally {
        await closeFile(file);
      }
    },
  });
}

export async function createExploratoryV3NodePosixSingleFilePublicationOperations({
  outputPath,
}) {
  checkPlatform();
  const finalPath = requireAbsolute(outputPath);
  const parent = await openDirectory(path.dirname(finalPath));
  return defineExploratoryV3StagedPublicationFromOutputSink({
    createSink: async ({ expectedByteLength, signal }) => {
      const expectedLength = checkedPosition(expectedByteLength);
      const directory = await makeNamespace(parent, signal);
      let file;
      try { file = await createPrivateFile(directory, 'staged-output', signal); } catch (error) {
        try { await removeEmptyNamespace(directory); } catch { /* best effort */ }
        throw error;
      }
      let offset = 0;
      let terminal = false;
      const rollback = async () => {
        if (terminal) return true;
        try {
          await unlinkClosedOwnedFile(file);
          await removeEmptyNamespace(directory);
          await syncDirectory(parent);
          terminal = true;
          return true;
        } catch { return false; }
      };
      return {
        write: async ({ bytes, offset: requestedOffset, signal: writeSignal }) => {
          if (terminal || requestedOffset !== offset) return false;
          await writeExactly(file, bytes, offset, writeSignal);
          offset += bytes.byteLength;
          return true;
        },
        commit: async ({ expectedByteLength: committedLength }) => {
          if (terminal || committedLength !== expectedLength || offset !== committedLength) {
            return false;
          }
          try {
            await requireDirectoryIdentity(parent);
            const identity = await requireFileIdentity(file);
            if (identity.size !== committedLength) return false;
            await file.handle.sync();
            await closeFile(file);
            await fs.link(file.path, finalPath);
            // A successful no-overwrite hard link is the irreversible visibility boundary.
            // Nothing after this statement may report an uncommitted result: rollback
            // cannot promise removal once another process can observe or open finalPath.
            terminal = true;
            try {
              const published = await fs.lstat(finalPath);
              const staged = await fs.lstat(file.path);
              if (!published.isFile() || published.nlink !== 2
                || !sameIdentity(published, file.identity)
                || !sameIdentity(staged, file.identity)) return true;
              // Make the public link durable before deleting the already-durable
              // private recovery link. If this sync fails, retain the private link.
              await syncDirectory(parent);
              await fs.unlink(file.path);
              await syncDirectory(directory);
              await removeEmptyNamespace(directory);
              await syncDirectory(parent);
            } catch { /* visible commit wins; orphan cleanup requires later inspection */ }
            return true;
          } catch {
            return false;
          }
        },
        rollback,
      };
    },
  });
}
