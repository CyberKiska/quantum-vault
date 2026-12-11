import fs from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { setImmediate as yieldToSignal } from 'node:timers/promises';
import { checkV3M2Cancellation as check } from '../../crypto/v3/m2/common.js';
import { defineExploratoryV3ImmutableByteSource, readExploratoryV3ByteSource, V3_BYTE_SOURCE_READ_MAXIMUM_BYTES } from '../../crypto/v3/m2/byte-source.js';
import { isExploratoryV3StreamedCreationBudget } from '../../crypto/v3/m2/qvfr.js';
import { admitLargeRecovery, checkLargeRecoveryAdmission } from '../../crypto/v3/m2/recovery-resource-limits.js';
import { defineExploratoryV3TransactionalSpoolOperations, defineExploratoryV3Stage12QvrpPublicationOperations,
  V3_TRANSACTIONAL_SPOOL_RECORD_BYTES } from '../../crypto/v3/m2/transactional-spool.js';
import { V3_QUALIFIED_PLATFORM_TUPLES, exploratoryV3AdapterEnvironment } from './v3-platform-tuples.js';

const require = createRequire(import.meta.url);
const same = (a, b) => a.dev === b.dev && a.ino === b.ino;
const PREFIX = '.qv-v3-transaction-';
const MAXIMUM = 17 * 1024 * 1024;
export const V3_FILE_TRANSACTION_PROFILE = Object.freeze({ status: 'exploratory-disabled',
  productionEligible: false, conformingBytesEnabled: false, releaseEligible: false,
  publicationUnit: 'one-file', commitPoint: 'descriptor-relative-linkat-no-replace',
  platform: 'darwin-arm64-local-apfs', macosBuild: V3_QUALIFIED_PLATFORM_TUPLES[0].osBuild, powerLossDurability: 'not-established',
  flush: 'F_FULLFSYNC-no-fallback',
  exclusion: 'compromised-process-or-private-namespace-contents; root; hostile-storage' });

export function loadExploratoryV3PosixAdapter(nativePath) {
  if (process.platform !== 'darwin' || process.arch !== 'arm64' || process.version !== 'v26.14.0'
    || process.versions.openssl !== '3.5.9' || !path.isAbsolute(nativePath)) throw new Error('unsupported file adapter tuple');
  return require(nativePath);
}
function parent(adapter, outputPath) {
  if (!path.isAbsolute(outputPath) || path.normalize(outputPath) !== outputPath
    || path.basename(outputPath).startsWith(PREFIX)) throw new Error('invalid output path');
  return privateDirectory(adapter, path.dirname(outputPath));
}
function privateDirectory(adapter, directoryPath) {
  if (!path.isAbsolute(directoryPath) || path.normalize(directoryPath) !== directoryPath) {
    throw new Error('invalid private directory');
  }
  const fd = adapter.openDirectory(directoryPath);
  try {
    adapter.assertPrivate(fd, 0o700);
    const identity = fs.fstatSync(fd);
    return { fd, identity };
  } catch (error) { fs.closeSync(fd); throw error; }
}
function namedIdentity(adapter, directory, name, mode = 1) {
  const fd = adapter.openAt(directory, name, mode);
  try { return fs.fstatSync(fd); } finally { fs.closeSync(fd); }
}

export function preflightLargeRecoveryDisk({ adapter, directoryPath, admission, restore }) {
  checkLargeRecoveryAdmission(admission);
  const { fd, identity } = privateDirectory(adapter, directoryPath);
  try {
    const available = adapter.availableDiskBytes(fd);
    const needed = BigInt(admission.spoolBytes + (restore ? admission.entry : 0));
    if (typeof available !== 'bigint' || available < needed) throw new Error('insufficient space for recovery');
    return identity;
  } finally { fs.closeSync(fd); }
}

// Recovery scratch uses the core's authenticated record format and ephemeral keys.
// Unlink the empty 0600 file before the first ciphertext write. The kernel
// releases the inode on last close, including SIGKILL. Keep the empty 0700
// namespace locked until cleanup so the operator can recognize an interrupted
// operation. At any earlier interruption only an empty stage can be named.
export function createExploratoryV3FileSpoolOperations({ adapter, cryptographicOperations, directoryPath, admission,
  expectedParentIdentity, report = {} }) {
  if (admission !== undefined) checkLargeRecoveryAdmission(admission);
  return defineExploratoryV3TransactionalSpoolOperations({ ...cryptographicOperations,
    ...fileStoreOperations({ adapter, directoryPath, limits: admission, expectedParentIdentity, report }) });
}

function fileStoreOperations({ adapter, directoryPath, limits, expectedParentIdentity, report = {} }) {
  exploratoryV3AdapterEnvironment(adapter);
  const stores = new Set();
  let allocated = 0;
  Object.assign(report, { storesCreated: 0, storesClosed: 0, peakCiphertextBytes: 0,
    maximumReadBytes: 0, maximumWriteBytes: 0 });

  function close(store) {
    let cleaned = true;
    try {
      if (store.linked) {
        if (!same(fs.fstatSync(store.fileFd), namedIdentity(adapter, store.nsFd, 'output'))) {
          throw new Error('spool stage identity changed');
        }
        adapter.unlinkAt(store.nsFd, 'output', 0);
      }
      if (store.created) {
        if (store.nsFd === undefined || !same(fs.fstatSync(store.nsFd),
          namedIdentity(adapter, store.parentFd, store.name, 2))) throw new Error('spool namespace changed');
        adapter.fullSync(store.nsFd);
        adapter.unlinkAt(store.parentFd, store.name, 1);
        adapter.fullSync(store.parentFd);
      }
    } catch { cleaned = false; }
    for (const fd of [store.fileFd, store.nsFd, store.parentFd]) {
      if (fd !== undefined) try { fs.closeSync(fd); } catch { cleaned = false; }
    }
    if (stores.delete(store)) {
      allocated -= store.size;
      report.storesClosed++;
    }
    return cleaned;
  }

  function assertFile(store) {
    if (!stores.has(store)) throw new Error('unknown spool');
    const stat = fs.fstatSync(store.fileFd);
    if (stat.nlink !== 0 || stat.size !== store.size) throw new Error('spool file changed');
  }

  return {
    createStore: ({ signal }) => {
      check(signal);
      if (stores.size >= (limits?.maximumStores ?? 8)) throw new Error('too many recovery spools');
      const dir = directoryPath ?? adapter.userTemporaryDirectory();
      const { fd: parentFd, identity } = privateDirectory(adapter, dir);
      if (expectedParentIdentity && !same(expectedParentIdentity, identity)) {
        fs.closeSync(parentFd); throw new Error('scratch volume or directory changed after preflight');
      }
      const store = { parentFd, name: PREFIX + randomUUID(), size: 0, finished: false };
      try {
        adapter.mkdirAt(parentFd, store.name);
        store.created = true;
        store.nsFd = adapter.openAt(parentFd, store.name, 2);
        adapter.lock(store.nsFd);
        adapter.assertPrivate(store.nsFd, 0o700);
        store.fileFd = adapter.openAt(store.nsFd, 'output', 0);
        store.linked = true;
        adapter.assertPrivate(store.fileFd, 0o600);
        const stat = fs.fstatSync(store.fileFd);
        if (stat.nlink !== 1 || stat.size !== 0 ||
          !same(stat, namedIdentity(adapter, store.nsFd, 'output'))) throw new Error('invalid new spool');
        adapter.unlinkAt(store.nsFd, 'output', 0);
        store.linked = false;
        if (fs.fstatSync(store.fileFd).nlink !== 0) throw new Error('spool remains linked');
        adapter.fullSync(store.nsFd);
        adapter.fullSync(parentFd);
        check(signal);
        stores.add(store);
        report.storesCreated++;
        return store;
      } catch (error) {
        if (!close(store)) throw new Error('spool setup cleanup incomplete', { cause: error });
        throw error;
      }
    },
    writeStore: async ({ bytes, signal, store }) => {
      await yieldToSignal();
      check(signal);
      assertFile(store);
      if (store.finished || !(bytes instanceof Uint8Array) || bytes.length > V3_TRANSACTIONAL_SPOOL_RECORD_BYTES
        || bytes.length > (limits?.spoolFileBytes ?? MAXIMUM) - store.size
        || bytes.length > (limits?.spoolBytes ?? 64 * 1024 * 1024) - allocated) return false;
      report.maximumWriteBytes = Math.max(report.maximumWriteBytes, bytes.length);
      let offset = 0;
      while (offset < bytes.length) {
        const n = fs.writeSync(store.fileFd, bytes, offset, bytes.length - offset, store.size);
        if (n < 1 || n > bytes.length - offset) throw new Error('invalid spool write');
        offset += n;
        store.size += n;
        allocated += n;
        report.peakCiphertextBytes = Math.max(report.peakCiphertextBytes, allocated);
        check(signal);
      }
      return true;
    },
    finishStore: ({ expectedByteLength, signal, store }) => {
      check(signal);
      assertFile(store);
      if (store.finished || expectedByteLength !== BigInt(store.size)) return false;
      adapter.fullSync(store.fileFd);
      store.finished = true;
      return true;
    },
    readStore: async ({ length, offset, signal, store }) => {
      await yieldToSignal();
      check(signal);
      assertFile(store);
      const position = Number(offset);
      if (!store.finished || !Number.isSafeInteger(position) || position < 0 || position > store.size
        || !Number.isSafeInteger(length) || length < 0 || length > V3_TRANSACTIONAL_SPOOL_RECORD_BYTES) {
        throw new Error('invalid spool read');
      }
      report.maximumReadBytes = Math.max(report.maximumReadBytes, length);
      const out = new Uint8Array(Math.min(length, store.size - position));
      let cursor = 0;
      while (cursor < out.length) {
        const n = fs.readSync(store.fileFd, out, cursor, out.length - cursor, position + cursor);
        if (n < 1 || n > out.length - cursor) throw new Error('invalid spool read');
        cursor += n;
        check(signal);
      }
      return out;
    },
    removeStore: ({ store }) => stores.has(store) && close(store),
    quarantineStore: () => false,
  };
}

// The scratch volume holds one QVPL, the QVFR set and a complete recovery
// self-check. Each delivery volume must also hold its own complete carriers.
export function createV3StreamedCreatorStorage({ adapter, budget, directories, retentionFiles = [], expectedParents, signal }) {
  if (!isExploratoryV3StreamedCreationBudget(budget) || !Array.isArray(directories) || directories.length !== budget.n) {
    throw new Error('invalid streamed creator budget');
  }
  const scratchDirectory = directories[0], repeated = new Map();
  const files = [...directories.map(directoryPath => ({ directoryPath, bytes: budget.carrier })), ...retentionFiles];
  for (const { directoryPath, bytes } of files) {
    if (!Number.isSafeInteger(bytes) || bytes < 1) throw new Error('invalid delivery reservation');
    const expected = expectedParents.get(directoryPath);
    if (!expected) throw new Error('missing delivery parent');
    repeated.set(expected.dev, (repeated.get(expected.dev) ?? 0) + bytes);
  }
  const scratch = expectedParents.get(scratchDirectory);
  const recovery = admitLargeRecovery(Array(budget.n).fill(budget.carrier));
  repeated.set(scratch.dev, repeated.get(scratch.dev) + budget.spoolBytes + recovery.spoolBytes);
  for (const directoryPath of new Set(files.map(file => file.directoryPath))) {
    const { fd, identity } = privateDirectory(adapter, directoryPath);
    try {
      const required = repeated.get(identity.dev);
      const available = adapter.availableDiskBytes(fd);
      if (!same(identity, expectedParents.get(directoryPath)) || !Number.isSafeInteger(required)
        || typeof available !== 'bigint' || available < BigInt(required)) throw new Error('streamed creator disk preflight failed');
    } finally { fs.closeSync(fd); }
  }
  const pool = fileStoreOperations({ adapter, directoryPath: scratchDirectory, expectedParentIdentity: scratch,
    limits: { maximumStores: budget.maximumStores, spoolBytes: budget.spoolBytes, spoolFileBytes: Math.max(budget.qvpl, budget.carrier) } });
  function open(limit) {
    const store = pool.createStore({ signal });
    return { write(bytes) {
      if (bytes.length > limit - store.size) throw new Error('creator store exceeds admitted size');
      return pool.writeStore({ store, bytes, signal });
    }, finish() {
      if (!pool.finishStore({ store, expectedByteLength: BigInt(store.size), signal })) throw new Error('creator store finish failed');
      return defineExploratoryV3ImmutableByteSource({ byteLength: store.size,
        read: args => pool.readStore({ ...args, store }) });
    }, remove() { return pool.removeStore({ store }); } };
  }
  return { scratchDirectory, scratchIdentity: scratch, openPayloadStore: () => open(budget.qvpl),
    openCarrierStore: ({ byteLength }) => {
      if (byteLength > budget.carrier) throw new Error('sealed carrier exceeds admitted size');
      return open(byteLength);
    },
    openTemporaryFragment: ({ byteLength }) => {
      if (byteLength > budget.fragment) throw new Error('fragment exceeds admitted size');
      return open(byteLength);
    } };
}

export async function publishV3StreamedKitFile({ adapter, outputPath, source, expectedSha3, budget, expectedParentIdentity,
  signal, testOnlyFault = () => {} }) {
  if (!isExploratoryV3StreamedCreationBudget(budget) || source.byteLength < 1n || source.byteLength > BigInt(budget.carrier)
    || !/^[0-9a-f]{128}$/.test(expectedSha3)) throw new Error('invalid streamed carrier publication');
  const environment = exploratoryV3AdapterEnvironment(adapter);
  if (environment !== 'qualified') throw new Error('streamed creation requires a qualified platform');
  const directory = parent(adapter, outputPath), name = path.basename(outputPath);
  const outcome = { environment, outputPath, visibility: 'not-committed', durability: 'not-requested',
    cleanup: 'not-needed', pathConfirmed: false, parentIdentity: { dev: directory.identity.dev, ino: directory.identity.ino } };
  const operations = fileStoreOperations({ adapter, directoryPath: path.dirname(outputPath), expectedParentIdentity,
    limits: { maximumStores: 1, spoolBytes: budget.carrier, spoolFileBytes: budget.carrier } });
  let store;
  try {
    if (!same(directory.identity, expectedParentIdentity)) throw new Error('delivery directory changed');
    store = operations.createStore({ signal });
    outcome.namespace = store.name;
    outcome.cleanup = 'pending';
    const written = createHash('sha3-512');
    for (let offset = 0n; offset < source.byteLength;) {
      const length = Math.min(Number(source.byteLength - offset), V3_BYTE_SOURCE_READ_MAXIMUM_BYTES);
      const bytes = await readExploratoryV3ByteSource({ source, offset, length, signal });
      try {
        written.update(bytes);
        if (!await operations.writeStore({ store, bytes, signal })) throw new Error('short carrier write');
      } finally { bytes.fill(0); }
      offset += BigInt(length);
    }
    if (written.digest('hex') !== expectedSha3 || !operations.finishStore({ store, expectedByteLength: source.byteLength, signal })) {
      throw new Error('staged carrier differs');
    }
    const staged = createHash('sha3-512');
    for (let offset = 0; offset < store.size;) {
      const bytes = await operations.readStore({ store, offset, length: Math.min(store.size - offset, V3_BYTE_SOURCE_READ_MAXIMUM_BYTES), signal });
      try { staged.update(bytes); offset += bytes.length; } finally { bytes.fill(0); }
    }
    if (staged.digest('hex') !== expectedSha3) throw new Error('carrier readback differs');
    testOnlyFault('before-carrier-clone');
    check(signal);
    adapter.assertPrivate(directory.fd, 0o700);
    adapter.cloneUnlinkedAt(store.fileFd, directory.fd, name);
    outcome.visibility = 'committed';
    outcome.durability = 'unconfirmed';
    testOnlyFault('after-carrier-clone');
    const dest = adapter.openAt(directory.fd, name, 1);
    try {
      adapter.assertPrivate(dest, 0o600);
      const identity = fs.fstatSync(dest);
      if (identity.size !== store.size || identity.nlink !== 1) throw new Error('delivered carrier size or links changed');
      adapter.fullSync(dest);
      adapter.fullSync(directory.fd);
      const confirmed = parent(adapter, outputPath);
      try { outcome.pathConfirmed = same(confirmed.identity, directory.identity)
        && same(namedIdentity(adapter, confirmed.fd, name), identity); } finally { fs.closeSync(confirmed.fd); }
      if (!outcome.pathConfirmed) throw new Error('delivered path changed');
      outcome.durability = 'full-sync-confirmed';
    } finally { fs.closeSync(dest); }
  } catch { /* Retain the truthful per-file commit state on any failure. */ }
  finally {
    if (store) outcome.cleanup = operations.removeStore({ store }) ? 'complete' : 'incomplete';
    fs.closeSync(directory.fd);
  }
  return Object.freeze(outcome);
}

// A private namespace is trusted against content modification. Ancestor renames
// and symlink replacement cannot redirect *at operations away from held handles.
export function createExploratoryV3FileTransaction({ adapter, outputPath, expectedByteLength,
  signal, admission, expectedParentIdentity, testOnlyFault = () => {} }) {
  check(signal);
  if (admission !== undefined) checkLargeRecoveryAdmission(admission);
  if (!Number.isSafeInteger(expectedByteLength) || expectedByteLength < 0 || expectedByteLength > (admission?.entry ?? MAXIMUM)) {
    throw new Error('file publication bound exceeded');
  }
  // Every check below is identical in both states; only the claims differ.
  const environment = exploratoryV3AdapterEnvironment(adapter);
  const assured = (value) => (environment === 'qualified' ? value : 'unqualified-environment');
  const directory = parent(adapter, outputPath);
  if (expectedParentIdentity && !same(directory.identity, expectedParentIdentity)) {
    fs.closeSync(directory.fd); throw new Error('planned output parent changed');
  }
  const namespace = `${PREFIX}${randomUUID()}`;
  const outcome = { outputPath, namespace, environment, visibility: 'not-committed', durability: 'not-requested',
    cleanup: 'pending', pathConfirmed: false, parentIdentity: { dev: directory.identity.dev, ino: directory.identity.ino } };
  let namespaceCreated = false, committing = false;
  let namespaceFd, fileFd, fileIdentity, offset = 0, terminal = false, closed = false;
  const writtenHash = createHash('sha3-512');
  const close = () => {
    if (closed) return;
    closed = true;
    for (const fd of [fileFd, namespaceFd, directory.fd]) {
      if (fd !== undefined) { try { fs.closeSync(fd); } catch { outcome.cleanup = 'incomplete'; } }
    }
  };
  const identity = () => {
    if (!same(fs.fstatSync(fileFd), fileIdentity)
      || !same(namedIdentity(adapter, namespaceFd, 'output'), fileIdentity)) throw new Error('staged file changed');
  };
  const privateStage = () => {
    adapter.assertPrivate(directory.fd, 0o700);
    adapter.assertPrivate(namespaceFd, 0o700);
    adapter.assertPrivate(fileFd, 0o600);
  };
  const cleanup = () => {
    testOnlyFault('cleanup');
    identity();
    adapter.unlinkAt(namespaceFd, 'output', 0);
    testOnlyFault('stage-unlinked');
    adapter.fullSync(namespaceFd);
    adapter.unlinkAt(directory.fd, namespace, 1);
    adapter.fullSync(directory.fd);
    outcome.cleanup = 'complete';
  };
  const rollback = () => {
    if (terminal) return outcome.visibility === 'committed' || outcome.cleanup === 'complete';
    terminal = true;
    try { cleanup(); return true; } catch { outcome.cleanup = 'incomplete'; return false; }
    finally { close(); }
  };
  try {
    adapter.mkdirAt(directory.fd, namespace);
    namespaceCreated = true;
    namespaceFd = adapter.openAt(directory.fd, namespace, 2);
    adapter.lock(namespaceFd);
    adapter.assertPrivate(namespaceFd, 0o700);
    fileFd = adapter.openAt(namespaceFd, 'output', 0);
    fileIdentity = fs.fstatSync(fileFd);
    privateStage();
    if (fileIdentity.nlink !== 1 || (fileIdentity.mode & 0o777) !== 0o600) throw new Error('invalid stage');
    adapter.lock(fileFd);
    adapter.fullSync(namespaceFd);
    adapter.fullSync(directory.fd);
    testOnlyFault('created');
    check(signal);
  } catch (error) {
    if (fileFd !== undefined) rollback();
    else if (!namespaceCreated) { outcome.cleanup = 'not-needed'; close(); }
    else {
      try { adapter.unlinkAt(directory.fd, namespace, 1); outcome.cleanup = 'complete'; }
      catch { outcome.cleanup = 'incomplete'; }
      close();
    }
    error.publication = Object.freeze({ ...outcome });
    throw error;
  }
  // Both publication callers drive the same no-replace commit. The packaged
  // restore yields to OS signals between readback blocks and after full sync.
  function* commitSteps({ signal: s = signal } = {}) {
    if (terminal || committing) return outcome.visibility === 'committed';
    committing = true;
    try {
      check(s);
      if (offset !== expectedByteLength || fs.fstatSync(fileFd).size !== expectedByteLength) return false;
      identity();
      const beforeReadback = fs.fstatSync(fileFd, { bigint: true });
      if (beforeReadback.nlink !== 1n) throw new Error('unexpected stage link');
      const expected = writtenHash.digest('hex');
      const readHash = createHash('sha3-512'), buffer = new Uint8Array(65536);
      try {
        let position = 0;
        while (position < expectedByteLength) {
          testOnlyFault('readback');
          yield;
          if (terminal) return false;
          check(s);
          const count = fs.readSync(fileFd, buffer, 0, Math.min(buffer.length, expectedByteLength - position), position);
          if (!count) throw new Error('stage truncated');
          readHash.update(buffer.subarray(0, count)); position += count;
        }
        if (readHash.digest('hex') !== expected || fs.fstatSync(fileFd).size !== expectedByteLength) {
          throw new Error('staged output readback mismatch');
        }
      } finally { buffer.fill(0); }
      identity();
      testOnlyFault('before-file-sync');
      adapter.fullSync(fileFd);
      testOnlyFault('before-link');
      yield;
      if (terminal) return false;
      check(s);
      privateStage();
      identity();
      const currentStage = fs.fstatSync(fileFd, { bigint: true });
      if (currentStage.size !== beforeReadback.size || currentStage.nlink !== 1n
        || currentStage.mtimeNs !== beforeReadback.mtimeNs || currentStage.ctimeNs !== beforeReadback.ctimeNs) {
        throw new Error('staged output changed during readback');
      }
      // Recheck the name before commitment; the held descriptor is authoritative
      // even if an ancestor moves in the remaining window.
      const current = parent(adapter, outputPath);
      try { if (!same(current.identity, directory.identity)) throw new Error('output parent moved'); }
      finally { fs.closeSync(current.fd); }
      adapter.linkAt(namespaceFd, 'output', directory.fd, path.basename(outputPath));
      outcome.visibility = 'committed';
      outcome.durability = 'unconfirmed';
      terminal = true;
    } catch { return false; }
    finally { committing = false; }
    // Never throw or report rollback after successful linkat, including cancellation.
    try {
      testOnlyFault('visible');
      const current = parent(adapter, outputPath);
      try { outcome.pathConfirmed = same(current.identity, directory.identity)
        && same(namedIdentity(adapter, current.fd, path.basename(outputPath)), fileIdentity)
        && assured(true); }
      finally { fs.closeSync(current.fd); }
      testOnlyFault('directory-sync');
      adapter.fullSync(directory.fd);
      outcome.durability = assured('full-sync-confirmed');
      cleanup();
    } catch { outcome.cleanup = 'incomplete'; }
    finally { close(); }
    return true;
  }
  return Object.freeze({
    outcome: () => Object.freeze({ ...outcome }),
    write: ({ bytes, signal: s = signal }) => {
      if (terminal || committing || !(bytes instanceof Uint8Array) || bytes.length > expectedByteLength - offset) return false;
      check(s);
      privateStage();
      identity();
      let cursor = 0;
      while (cursor < bytes.length) {
        testOnlyFault('write');
        check(s);
        privateStage();
        const count = fs.writeSync(fileFd, bytes, cursor, bytes.length - cursor, offset);
        if (count < 1 || count > bytes.length - cursor) throw new Error('invalid short write');
        writtenHash.update(bytes.subarray(cursor, cursor + count));
        cursor += count; offset += count;
        check(s);
      }
      return true;
    },
    commit: (options) => {
      const steps = commitSteps(options);
      let step = steps.next();
      while (!step.done) step = steps.next();
      return step.value;
    },
    commitCooperatively: async (options) => {
      const steps = commitSteps(options);
      let step = steps.next();
      while (!step.done) {
        await yieldToSignal();
        step = steps.next();
      }
      return step.value;
    },
    rollback,
  });
}

export function publishExploratoryV3File({ bytes: input, ...options }) {
  if (!(input instanceof Uint8Array) || input.length > MAXIMUM
    || input.buffer instanceof SharedArrayBuffer) throw new Error('invalid publication bytes');
  const bytes = Uint8Array.from(input);
  try {
    const transaction = createExploratoryV3FileTransaction({ ...options, expectedByteLength: bytes.length });
    try {
      if (!transaction.write({ bytes, signal: options.signal }) || !transaction.commit({ signal: options.signal })) {
        transaction.rollback();
      }
    } catch { transaction.rollback(); }
    return transaction.outcome();
  } finally { bytes.fill(0); }
}

export function createExploratoryV3SingleEntryPublication({ adapter, outputPath, admission, expectedParentIdentity, testOnlyFault }) {
  let transaction, initialFailure;
  const operations = defineExploratoryV3Stage12QvrpPublicationOperations({
    begin: ({ entryCount, aggregateEntryBytes, signal }) => {
      if (entryCount !== 1) throw new Error('only single-entry restoration is qualified');
      try {
        transaction = createExploratoryV3FileTransaction({ adapter, outputPath, admission, expectedParentIdentity,
          expectedByteLength: Number(aggregateEntryBytes), signal, testOnlyFault });
      } catch (error) { initialFailure = error.publication; throw error; }
      return transaction;
    },
    beginEntry: () => ({}),
    writeEntry: async ({ bytes, signal }) => {
      if (!(bytes instanceof Uint8Array) || bytes.length > V3_TRANSACTIONAL_SPOOL_RECORD_BYTES) return false;
      await yieldToSignal();
      return transaction.write({ bytes, signal });
    },
    finishEntry: () => true,
    finish: () => true,
    commit: ({ signal }) => transaction.commitCooperatively({ signal }),
    rollback: () => transaction.rollback(),
  });
  return { operations, outcome: () => transaction?.outcome() ?? initialFailure ?? { outputPath, visibility: 'not-committed',
    durability: 'not-requested', cleanup: 'not-needed', pathConfirmed: false } };
}

// Explicit orphan inspection never resumes publication. Active transactions hold
// an advisory lock. A surviving public hard link is retained even after cleanup.
export const V3_FILE_NAMESPACE = /^\.qv-v3-transaction-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export function inspectExploratoryV3FileOrphan({ adapter, directoryPath, namespace }) {
  if (!V3_FILE_NAMESPACE.test(namespace)) throw new Error('invalid transaction namespace');
  const directory = parent(adapter, path.join(directoryPath, 'inspection-only'));
  let ns, staged;
  try {
    ns = adapter.openAt(directory.fd, namespace, 2);
    adapter.lock(ns);
    adapter.assertPrivate(ns, 0o700);
    const names = adapter.listAt(ns, 1, 1);
    const checkNamespace = () => {
      if (!same(fs.fstatSync(ns), namedIdentity(adapter, directory.fd, namespace, 2))) throw new Error('stage changed');
    };
    checkNamespace();
    if (!names.length) {
      adapter.unlinkAt(directory.fd, namespace, 1);
      adapter.fullSync(directory.fd);
      return { visibility: 'unknown-inspect-destination', durability: 'unknown-after-crash', cleanup: 'complete', namespace };
    }
    if (names[0] !== 'output') throw new Error('unexpected stage content');
    staged = adapter.openAt(ns, 'output', 1);
    adapter.lock(staged);
    adapter.assertPrivate(staged, 0o600);
    const identity = fs.fstatSync(staged);
    if (identity.nlink < 1 || identity.nlink > 2 || !same(identity, namedIdentity(adapter, ns, 'output'))) {
      throw new Error('staged output changed');
    }
    const visibility = identity.nlink === 1 ? 'not-committed' : 'committed-or-linked-elsewhere';
    adapter.unlinkAt(ns, 'output', 0);
    adapter.fullSync(ns);
    checkNamespace();
    adapter.unlinkAt(directory.fd, namespace, 1);
    adapter.fullSync(directory.fd);
    return { visibility, durability: 'unknown-after-crash', cleanup: 'complete', namespace };
  } finally {
    for (const fd of [staged, ns, directory.fd]) if (fd !== undefined) fs.closeSync(fd);
  }
}

export function readExploratoryV3File({ adapter, filePath, maximum }) {
  if (!path.isAbsolute(filePath) || path.normalize(filePath) !== filePath) throw new Error('explicit normalized input path required');
  const dir = adapter.openDirectory(path.dirname(filePath));
  let fd;
  try {
    fd = adapter.openAt(dir, path.basename(filePath), 1);
    const before = fs.fstatSync(fd);
    if (!Number.isSafeInteger(before.size) || before.size > maximum) throw new Error('input exceeds bound');
    const bytes = new Uint8Array(before.size);
    try {
      let offset = 0;
      while (offset < bytes.length) {
        const count = fs.readSync(fd, bytes, offset, bytes.length - offset, offset);
        if (count < 1) throw new Error('input truncated');
        offset += count;
      }
      const eof = new Uint8Array(1);
      const after = fs.fstatSync(fd);
      if (fs.readSync(fd, eof, 0, 1, offset) !== 0 || !same(before, after)
        || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) {
        throw new Error('input changed during snapshot');
      }
      return bytes;
    } catch (error) { bytes.fill(0); throw error; }
  } finally { if (fd !== undefined) fs.closeSync(fd); fs.closeSync(dir); }
}

export function captureExploratoryV3OutputDirectory({ adapter, directoryPath }) {
  const opened = parent(adapter, path.join(directoryPath, 'qualification-only'));
  try { return Object.freeze({ dev: opened.identity.dev, ino: opened.identity.ino }); }
  finally { fs.closeSync(opened.fd); }
}
