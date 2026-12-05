import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { setImmediate as yieldToSignal } from 'node:timers/promises';
import { assertExploratoryV3PrivateEntryMetadata } from '../../crypto/v3/m2/qvrp.js';
import { checkV3M2Cancellation as check } from '../../crypto/v3/m2/common.js';
import { defineExploratoryV3Stage12QvrpPublicationOperations } from '../../crypto/v3/m2/transactional-spool.js';
import { exploratoryV3AdapterEnvironment } from './v3-platform-tuples.js';

export const V3_TREE_NAMESPACE = /^\.qv-v3-tree-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const MAX_BYTES = 8 * 1024 * 1024;
const MAX_PLAN = 160 * 1024;
const stat = fd => fs.fstatSync(fd, { bigint: true });
const identity = st => `${st.dev}:${st.ino}`;
function requireTrue(value) { if (!value) throw new Error('invalid private output tree'); }
function openPrivate(adapter, dir, name, mode) {
  const fd = adapter.openAt(dir, name, mode);
  try {
    adapter.assertPrivate(fd, mode === 2 ? 0o700 : 0o600);
    const info = stat(fd);
    requireTrue(info.dev === stat(dir).dev && (mode === 2 || info.nlink === 1n));
    return fd;
  } catch (error) { fs.closeSync(fd); throw error; }
}
function openParent(adapter, directoryPath) {
  requireTrue(path.isAbsolute(directoryPath) && path.normalize(directoryPath) === directoryPath);
  const fd = adapter.openDirectory(directoryPath);
  try { adapter.assertPrivate(fd, 0o700); return fd; } catch (error) { fs.closeSync(fd); throw error; }
}
function namedId(adapter, dir, name, mode) {
  const fd = openPrivate(adapter, dir, name, mode);
  try { return identity(stat(fd)); } finally { fs.closeSync(fd); }
}
function writeAll(fd, bytes) {
  let position = 0;
  while (position < bytes.length) {
    const count = fs.writeSync(fd, bytes, position, bytes.length - position);
    requireTrue(count > 0);
    position += count;
  }
}
export function planV3PrivateDirectory(entries) {
  requireTrue(Array.isArray(entries) && entries.length > 0 && entries.length <= 128);
  const tree = new Map(), indexed = [];
  let directories = 1, total = 0, previous = '';
  for (const entry of entries) {
    const { logicalName, length } = entry;
    assertExploratoryV3PrivateEntryMetadata({ logicalName, mediaType: null });
    requireTrue(previous < logicalName && Number.isSafeInteger(length) && length >= 0 && length <= MAX_BYTES - total);
    previous = logicalName;
    total += length;
    const segments = logicalName.split('/');
    let current = tree;
    for (const [index, segment] of segments.entries()) {
      const key = segment.toLowerCase();
      const leaf = index === segments.length - 1;
      let node = current.get(key);
      if (node) requireTrue(!leaf && node.name === segment && node.children);
      else {
        node = leaf ? { name: segment, length } : { name: segment, children: new Map() };
        if (!leaf) requireTrue(++directories <= 512);
        node.index = indexed.length; indexed.push(node);
        current.set(key, node);
      }
      current = node.children;
    }
  }
  return { tree, total, indexed };
}
function readPlan(adapter, ns) {
  const file = openPrivate(adapter, ns, 'plan', 1);
  try {
    const before = stat(file);
    requireTrue(before.size > 0n && before.size <= BigInt(MAX_PLAN));
    const bytes = Buffer.alloc(Number(before.size));
    try {
      let offset = 0;
      while (offset < bytes.length) {
        const n = fs.readSync(file, bytes, offset, bytes.length - offset, offset);
        requireTrue(n > 0); offset += n;
      }
      const after = stat(file);
      requireTrue(before.size === after.size && before.mtimeNs === after.mtimeNs && before.ctimeNs === after.ctimeNs);
      return JSON.parse(bytes.toString('utf8'));
    } finally { bytes.fill(0); }
  } finally { fs.closeSync(file); }
}

// An inode record is flushed before renaming the empty pending object
// into its manifest name. Thus a torn final record can describe only an object
// which has not yet reached the tree.
function readInodes(adapter, ns, indexed) {
  const fd = openPrivate(adapter, ns, 'inodes', 1);
  try {
    const size = Number(stat(fd).size);
    requireTrue(size <= indexed.length * 20);
    const bytes = Buffer.alloc(20);
    for (let offset = 0; offset + 20 <= size; offset += 20) {
      let count = 0;
      while (count < 20) {
        const n = fs.readSync(fd, bytes, count, 20 - count, offset + count);
        requireTrue(n > 0); count += n;
      }
      const node = indexed[bytes.readUInt32BE(0)];
      requireTrue(node && !node.id);
      node.id = bytes.readBigUInt64BE(4) + ':' + bytes.readBigUInt64BE(12);
    }
  } finally { fs.closeSync(fd); }
}

// Always validate the whole visible tree first. An unexpected child or a
// hard-linked regular file prevents removal of any planned entry.
function inspectTree(adapter, fd, nodes, action, depth = 0) {
  requireTrue(depth <= 32);
  const children = adapter.listAt(fd, nodes.size);
  for (const name of children) {
    const node = nodes.get(name.toLowerCase());
    requireTrue(node?.name === name);
    const mode = node.children ? 2 : 1;
    const child = openPrivate(adapter, fd, name, mode);
    try {
      requireTrue(node.id === identity(stat(child)));
      if (node.children) inspectTree(adapter, child, node.children, action, depth + 1);
      else requireTrue(stat(child).size <= BigInt(node.length));
      if (action === 'remove') {
        requireTrue(namedId(adapter, fd, name, mode) === identity(stat(child)));
        adapter.unlinkAt(fd, name, mode === 2 ? 1 : 0);
      }
    } finally { fs.closeSync(child); }
  }
  if (action === 'remove') adapter.fullSync(fd);
}
function cleanHeldTree(adapter, parent, ns, namespace) {
  requireTrue(namedId(adapter, parent, namespace, 2) === identity(stat(ns)));
  const listing = adapter.listAt(ns, 4);
  requireTrue(listing.every(name => ['tree', 'plan', 'inodes', 'pending'].includes(name)));
  let pendingMode;
  if (listing.includes('pending')) {
    // Only an as-yet-unpublished, empty file/directory can occupy this name.
    let pending;
    try { pending = openPrivate(adapter, ns, 'pending', 2); pendingMode = 2; }
    catch (error) {
      if (error.errno !== 20) throw error; // ENOTDIR on a regular file.
      pending = openPrivate(adapter, ns, 'pending', 1); pendingMode = 1;
    }
    try {
      if (pendingMode === 2) requireTrue(adapter.listAt(pending, 0).length === 0);
      else requireTrue(stat(pending).size === 0n);
    } finally { fs.closeSync(pending); }
  }
  if (listing.includes('tree')) {
    const tree = openPrivate(adapter, ns, 'tree', 2);
    try {
      if (listing.includes('inodes') || adapter.listAt(tree, 640).length !== 0) {
        const record = readPlan(adapter, ns);
        requireTrue(record.version === 1 && record.namespace === namespace
          && record.parent === identity(stat(parent)) && record.stage === identity(stat(ns)) && record.root === identity(stat(tree)));
        const plan = planV3PrivateDirectory(record.entries);
        readInodes(adapter, ns, plan.indexed);
        inspectTree(adapter, tree, plan.tree, 'check');
        inspectTree(adapter, tree, plan.tree, 'remove');
      }
      requireTrue(namedId(adapter, ns, 'tree', 2) === identity(stat(tree)));
      adapter.unlinkAt(ns, 'tree', 1);
    } finally { fs.closeSync(tree); }
  }
  if (pendingMode) adapter.unlinkAt(ns, 'pending', pendingMode === 2 ? 1 : 0);
  for (const name of ['inodes','plan']) {
    if (!listing.includes(name)) continue;
    const file = openPrivate(adapter, ns, name, 1);
    try {
      requireTrue(stat(file).size <= BigInt(name === 'plan' ? MAX_PLAN : 640 * 20)
        && namedId(adapter, ns, name, 1) === identity(stat(file)));
      adapter.unlinkAt(ns, name, 0);
    } finally { fs.closeSync(file); }
  }
  adapter.fullSync(ns);
  requireTrue(namedId(adapter, parent, namespace, 2) === identity(stat(ns)));
  adapter.unlinkAt(parent, namespace, 1);
  adapter.fullSync(parent);
}

export function inspectV3DirectoryOrphan({ adapter, directoryPath, namespace }) {
  requireTrue(V3_TREE_NAMESPACE.test(namespace));
  const parent = openParent(adapter, directoryPath);
  try {
    const ns = openPrivate(adapter, parent, namespace, 2);
    try {
      adapter.lock(ns);
      cleanHeldTree(adapter, parent, ns, namespace);
      return { namespace, cleanup: 'complete', visibility: 'unknown-inspect-destination', durability: 'unknown-after-crash' };
    } finally { fs.closeSync(ns); }
  } finally { fs.closeSync(parent); }
}

export function createV3DirectoryPublication({ adapter, outputPath, testOnlyFault = () => {} }) {
  const environment = exploratoryV3AdapterEnvironment(adapter);
  const namespace = '.qv-v3-tree-' + randomUUID();
  const directoryPath = path.dirname(outputPath), outputName = path.basename(outputPath);
  requireTrue(path.isAbsolute(outputPath) && path.normalize(outputPath) === outputPath && outputName.length > 0
    && !outputName.startsWith('.qv-v3-'));
  const outcome = { outputPath, namespace, environment, visibility: 'not-committed', pathConfirmed: false,
    durability: 'not-requested', cleanup: 'not-needed' };
  let parent, ns, root, inodes, file, entries, nodes, locked = false, created = false, terminal = false, index = 0, transactionSignal;
  function closeFile() {
    if (file?.fd !== undefined) {
      const fd = file.fd;
      file.fd = undefined;
      fs.closeSync(fd);
    }
  }
  function close() {
    try { closeFile(); } catch { outcome.cleanup = 'incomplete'; }
    for (const fd of [inodes, root, ns, parent]) {
      if (fd !== undefined) try { fs.closeSync(fd); } catch { outcome.cleanup = 'incomplete'; }
    }
    inodes = root = ns = parent = undefined;
  }
  function rollback() {
    if (terminal) return outcome.visibility === 'committed' || outcome.cleanup === 'complete';
    terminal = true;
    try {
      closeFile();
      if (created) {
        if (ns === undefined) ns = openPrivate(adapter, parent, namespace, 2);
        if (!locked) { adapter.lock(ns); locked = true; }
        cleanHeldTree(adapter, parent, ns, namespace);
        outcome.cleanup = 'complete';
      }
    } catch { outcome.cleanup = 'incomplete'; }
    finally { close(); }
    return outcome.cleanup !== 'incomplete';
  }
  function createRegistered(dir, node, mode) {
    if (mode === 2) adapter.mkdirAt(ns, 'pending');
    const owned = openPrivate(adapter, ns, 'pending', mode);
    try {
      const st = stat(owned), record = Buffer.alloc(20);
      record.writeUInt32BE(node.index, 0); record.writeBigUInt64BE(st.dev, 4); record.writeBigUInt64BE(st.ino, 12);
      writeAll(inodes, record); adapter.fullSync(inodes);
      requireTrue(namedId(adapter, ns, 'pending', mode === 2 ? 2 : 1) === identity(st));
      adapter.renameExclusiveAt(ns, 'pending', dir, node.name);
      node.id = identity(st);
      return owned;
    } catch (error) { fs.closeSync(owned); throw error; }
  }
  // Open each nested directory from its pinned parent. Close each previous
  // descriptor as soon as the next component has been checked.
  function entryParent(logicalName, create, action) {
    const segments = logicalName.split('/');
    const name = segments.pop();
    let dir = root, children = nodes;
    try {
      for (const segment of segments) {
        const node = children.get(segment.toLowerCase());
        requireTrue(node?.name === segment && node.children);
        const next = create && !node.id ? createRegistered(dir, node, 2) : openPrivate(adapter, dir, segment, 2);
        if (dir !== root) fs.closeSync(dir);
        dir = next;
        const id = identity(stat(dir));
        requireTrue(node.id === id);
        children = node.children;
      }
      const node = children.get(name.toLowerCase());
      requireTrue(node?.name === name && !node.children);
      return action(dir, name, node);
    } finally { if (dir !== root) fs.closeSync(dir); }
  }
  function verifyDirectory(fd, children, sync) {
    const names = new Set(adapter.listAt(fd, children.size));
    requireTrue(names.size === children.size);
    for (const node of children.values()) {
      requireTrue(names.has(node.name));
      const child = openPrivate(adapter, fd, node.name, node.children ? 2 : 1);
      try {
        const now = stat(child);
        requireTrue(node.id === identity(now));
        if (node.children) verifyDirectory(child, node.children, sync);
        else requireTrue(node.length === Number(now.size) && node.mtimeNs === now.mtimeNs && node.ctimeNs === now.ctimeNs);
      } finally { fs.closeSync(child); }
    }
    if (sync) adapter.fullSync(fd);
  }
  const operations = defineExploratoryV3Stage12QvrpPublicationOperations({
    begin({ aggregateEntryBytes, entryCount, entries: manifest, signal }) {
      check(signal);
      requireTrue(!entries && !terminal);
      const plan = planV3PrivateDirectory(manifest);
      requireTrue(plan.total === Number(aggregateEntryBytes) && manifest.length === entryCount);
      nodes = plan.tree;
      entries = manifest.map(({ logicalName, length }) => ({ logicalName, length }));
      transactionSignal = signal;
      try {
        parent = openParent(adapter, directoryPath);
        adapter.mkdirAt(parent, namespace); created = true; outcome.cleanup = 'pending';
        ns = openPrivate(adapter, parent, namespace, 2); adapter.lock(ns); locked = true;
        adapter.mkdirAt(ns, 'tree'); root = openPrivate(adapter, ns, 'tree', 2);
        const receipt = Buffer.from(JSON.stringify({ version: 1, namespace,
          parent: identity(stat(parent)), stage: identity(stat(ns)), root: identity(stat(root)), entries }), 'utf8');
        try {
          requireTrue(receipt.length <= MAX_PLAN);
          const fd = openPrivate(adapter, ns, 'plan', 0);
          try { writeAll(fd, receipt); adapter.fullSync(fd); } finally { fs.closeSync(fd); }
        } finally { receipt.fill(0); }
        inodes = openPrivate(adapter, ns, 'inodes', 0);
        adapter.fullSync(ns); adapter.fullSync(parent);
        testOnlyFault('created');
        return {};
      } catch (error) { rollback(); throw error; }
    },
    beginEntry({ index: expected, logicalName, expectedByteLength, signal }) {
      check(signal);
      requireTrue(!terminal && !file && expected === index && entries[index]?.logicalName === logicalName
        && entries[index].length === Number(expectedByteLength));
      entryParent(logicalName, true, (dir, name, node) => {
        file = { fd: createRegistered(dir, node, 0), node, size: 0, hash: createHash('sha3-512') };
      });
      return file;
    },
    async writeEntry({ entryTransaction, bytes, offset, signal }) {
      await yieldToSignal(); check(signal);
      requireTrue(file && file === entryTransaction && file.size === Number(offset)
        && bytes.length <= 1048576 && bytes.length <= file.node.length - file.size);
      writeAll(file.fd, bytes); file.size += bytes.length; file.hash.update(bytes);
      testOnlyFault('write');
      return true;
    },
    async finishEntry({ entryTransaction, signal }) {
      check(signal);
      requireTrue(file && file === entryTransaction && file.size === file.node.length);
      const fd = file.fd, before = stat(fd);
      requireTrue(before.nlink === 1n && before.size === BigInt(file.size) && identity(before) === file.node.id);
      const hash = createHash('sha3-512'), buffer = Buffer.alloc(65536);
      try {
        let offset = 0;
        while (offset < file.size) {
          await yieldToSignal(); check(signal);
          const n = fs.readSync(fd, buffer, 0, Math.min(buffer.length, file.size - offset), offset);
          requireTrue(n > 0);
          hash.update(buffer.subarray(0, n)); offset += n;
        }
        requireTrue(hash.digest('hex') === file.hash.digest('hex'));
      } finally { buffer.fill(0); }
      adapter.assertPrivate(fd, 0o600); adapter.fullSync(fd);
      const after = stat(fd);
      requireTrue(before.mtimeNs === after.mtimeNs && before.ctimeNs === after.ctimeNs && after.nlink === 1n);
      file.node.mtimeNs = after.mtimeNs; file.node.ctimeNs = after.ctimeNs;
      closeFile(); file = undefined; index++;
      return true;
    },
    finish: () => !terminal && !file && index === entries.length,
    async commit() {
      requireTrue(!terminal && !file && index === entries.length);
      check(transactionSignal);
      verifyDirectory(root, nodes, true);
      testOnlyFault('before-rename');
      await yieldToSignal(); check(transactionSignal);
      verifyDirectory(root, nodes, false);
      await yieldToSignal(); check(transactionSignal);
      requireTrue(namedId(adapter, ns, 'tree', 2) === identity(stat(root))
        && namedId(adapter, parent, namespace, 2) === identity(stat(ns)));
      const current = openParent(adapter, directoryPath);
      try { requireTrue(identity(stat(current)) === identity(stat(parent))); } finally { fs.closeSync(current); }
      adapter.renameExclusiveAt(ns, 'tree', parent, outputName);
      terminal = true; outcome.visibility = 'committed'; outcome.durability = 'unconfirmed';
      try {
        testOnlyFault('visible');
        const confirmed = openParent(adapter, directoryPath);
        try { outcome.pathConfirmed = identity(stat(confirmed)) === identity(stat(parent))
          && namedId(adapter, confirmed, outputName, 2) === identity(stat(root))
          && (environment === 'qualified' || 'unqualified-environment'); } finally { fs.closeSync(confirmed); }
        adapter.fullSync(parent);
        outcome.durability = environment === 'qualified' ? 'full-sync-confirmed' : 'unqualified-environment';
        cleanHeldTree(adapter, parent, ns, namespace);
        outcome.cleanup = 'complete';
      } catch { outcome.cleanup = 'incomplete'; }
      finally { close(); }
      return true;
    },
    rollback,
  });
  return { operations, outcome: () => ({ ...outcome }) };
}
