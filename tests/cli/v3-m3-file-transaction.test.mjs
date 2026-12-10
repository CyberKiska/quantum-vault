import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { afterEach, test } from 'node:test';
import { createExploratoryV3EncryptedTransactionalSpool, rollbackExploratoryV3EncryptedTransactionalSpool,
  withExploratoryV3ReconstructedQvplSpoolRecords } from '../../src/core/crypto/v3/m2/transactional-spool.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { planExploratoryV3StreamedCreation } from '../../src/core/crypto/v3/m2/qvfr.js';
import { createExploratoryV3MemoryByteSource } from '../../src/core/crypto/v3/m2/byte-source.js';
import { publishV3StreamedCarrier, loadExploratoryV3PosixAdapter, createExploratoryV3FileSpoolOperations, createExploratoryV3FileTransaction,
  publishExploratoryV3File, inspectExploratoryV3FileOrphan, readExploratoryV3File } from '../../src/core/cli/lib/v3-node-file-transaction.js';
if (process.env.QV_M3_QUALIFY !== '1') {
  test('M3 platform qualification is explicitly invoked', { skip: 'set QV_M3_QUALIFY=1 with the exact offline toolchain' }, () => {});
} else {
const native = process.env.QV_M3_NATIVE ?? '/private/tmp/qv-v3-posix.node';
const adapter = loadExploratoryV3PosixAdapter(native);
const roots = [];
const bytes = new TextEncoder().encode('public synthetic publication\n');
const root = () => { const r = fs.mkdtempSync('/private/tmp/qv-m3-file-'); roots.push(r); return r; };
afterEach(() => { for (const r of roots.splice(0)) fs.rmSync(r, { recursive: true, force: true }); });
const fail = () => { throw Object.assign(new Error('injected disk failure'), { code: 'ENOSPC' }); };

test('streamed carrier publication commits a complete unlinked inode and refuses an existing name', async () => {
  const directory = root(), outputPath = path.join(directory, 'carrier.qvct');
  const bytes = Buffer.alloc(134_567, 65), source = createExploratoryV3MemoryByteSource(bytes);
  const budget = planExploratoryV3StreamedCreation({ entryBytes: bytes.length, fragmentCount: 3, recoveryCount: 2 });
  const expectedSha3 = createHash('sha3-512').update(bytes).digest('hex');
  const options = { adapter, outputPath, source, expectedSha3, budget, expectedParentIdentity: fs.statSync(directory) };
  for (const fault of ['before-carrier-clone', 'after-carrier-clone']) {
    const done = await publishV3StreamedCarrier({ ...options, testOnlyFault(point) {
      if (point === fault) {
        const namespace = fs.readdirSync(directory).find(name => name.startsWith('.qv-v3-transaction-'));
        assert.deepEqual(fs.readdirSync(path.join(directory, namespace)), []);
        throw new Error('injected');
      }
    } });
    const committed = fault === 'after-carrier-clone';
    assert.equal(done.visibility, committed ? 'committed' : 'not-committed');
    assert.equal(done.cleanup, 'complete');
    assert.deepEqual(fs.readdirSync(directory), committed ? ['carrier.qvct'] : []);
    if (committed) assert.ok(fs.readFileSync(outputPath).equals(bytes));
  }
  fs.writeFileSync(outputPath, 'existing');
  const refused = await publishV3StreamedCarrier(options);
  assert.equal(refused.visibility, 'not-committed');
  assert.equal(refused.cleanup, 'complete');
  assert.equal(fs.readFileSync(outputPath, 'utf8'), 'existing');
});

test('real no-replace file, exclusive collision, symlink target and symlink ancestor', () => {
  const directory = root(), outputPath = path.join(directory, 'out');
  const result = publishExploratoryV3File({ adapter, outputPath, bytes });
  assert.equal(result.visibility, 'committed'); assert.equal(result.durability, 'full-sync-confirmed');
  assert.equal(result.cleanup, 'complete'); assert.equal(result.pathConfirmed, true);
  assert.deepEqual(fs.readFileSync(outputPath), Buffer.from(bytes));
  assert.equal(publishExploratoryV3File({ adapter, outputPath, bytes: new Uint8Array([9]) }).visibility, 'not-committed');
  assert.deepEqual(fs.readdirSync(directory), ['out']);
  fs.symlinkSync(outputPath, path.join(directory, 'alias'));
  assert.equal(publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'alias'), bytes }).visibility, 'not-committed');
  fs.mkdirSync(path.join(directory, 'parent'), { mode: 0o700 });
  fs.symlinkSync(path.join(directory, 'parent'), path.join(directory, 'parent-alias'));
  assert.throws(() => publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'parent-alias', 'out'), bytes }));
});

test('encrypted scratch is unlinked before IO, verifies the real ciphertext and cleans on failure', async () => {
  const directory = root();
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  const expectedSourceBindingSha3_512 = createHash('sha3-512').update('public-spool-test').digest();
  const expectedSpoolPurpose = 'reconstructed-qvpl-before-payload-authentication';
  const plain = Buffer.from('synthetic-private-entry-marker-243 '.repeat(29));
  let fileFd;
  const report = {};
  const observed = { ...adapter, openAt(...args) {
    const fd = adapter.openAt(...args);
    if (args[2] === 0) fileFd = fd;
    return fd;
  } };
  const operations = createExploratoryV3FileSpoolOperations({ adapter: observed,
    cryptographicOperations: provider.spoolCryptography, directoryPath: directory, report });
  const create = (signal, source = [plain]) => createExploratoryV3EncryptedTransactionalSpool({
    digestProvider: provider.digestProvider, operations, signal, source,
    sourceBindingSha3_512: expectedSourceBindingSha3_512, spoolPurpose: expectedSpoolPurpose,
    totalPlaintextLength: plain.length });
  for (const tamper of [false, true]) {
    const spool = await create();
    const [namespace] = fs.readdirSync(directory);
    assert.deepEqual(fs.readdirSync(path.join(directory, namespace)), []);
    assert.throws(() => inspectExploratoryV3FileOrphan({ adapter, directoryPath: directory, namespace }));
    const stat = fs.fstatSync(fileFd);
    assert.equal(stat.nlink, 0);
    assert.equal(stat.size, plain.length + 24);
    const record = Buffer.alloc(stat.size);
    assert.equal(fs.readSync(fileFd, record, 0, record.length, 0), record.length);
    assert.ok(!record.includes(plain.subarray(0, 32)));
    if (tamper) fs.writeSync(fileFd, Buffer.from([record[8] ^ 1]), 0, 1, 8);
    let consumed = 0;
    const read = () => withExploratoryV3ReconstructedQvplSpoolRecords({ expectedSourceBindingSha3_512,
      expectedSpoolPurpose, spool, consume: (chunk) => {
        assert.deepEqual(Buffer.from(chunk), plain); consumed++; return true;
      } });
    if (tamper) {
      await assert.rejects(read);
      assert.equal(consumed, 0);
    } else {
      await read();
      assert.equal(consumed, 1);
      await rollbackExploratoryV3EncryptedTransactionalSpool({ spool });
    }
    assert.throws(() => fs.fstatSync(fileFd), {code: 'EBADF'});
    assert.deepEqual(fs.readdirSync(directory), []);
  }
  const controller = new AbortController();
  await assert.rejects(create(controller.signal, (async function* () {
    yield plain;
    controller.abort();
  })()));
  assert.deepEqual(fs.readdirSync(directory), []);
  assert.equal(report.storesCreated, 3);
  assert.equal(report.storesClosed, 3);
  assert.equal(report.peakCiphertextBytes, plain.length + 24);
});

test('file spool enforces aggregate, file and IO bounds and yields to cancellation before writing', async () => {
  const directory = root();
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  const operations = createExploratoryV3FileSpoolOperations({ adapter, directoryPath: directory,
    cryptographicOperations: provider.spoolCryptography });
  const block = new Uint8Array(1024 * 1024);
  const stores = [];
  try {
    for (let n = 0; n < 8; n++) stores.push(operations.createStore({}));
    assert.throws(() => operations.createStore({}));
    assert.equal(await operations.writeStore({ bytes: new Uint8Array(block.length + 1), store: stores[0] }), false);
    const controller = new AbortController();
    setImmediate(() => controller.abort());
    await assert.rejects(operations.writeStore({bytes: block, signal: controller.signal, store: stores[0]}));
    for (let i = 0; i < 64; i++) {
      assert.equal(await operations.writeStore({bytes: block, store: stores[Math.floor(i / 17)]}), true);
      if (i === 16) assert.equal(await operations.writeStore({bytes: block, store: stores[0]}), false);
    }
    assert.equal(await operations.writeStore({bytes: new Uint8Array(1), store: stores[4]}), false);
    assert.equal(operations.finishStore({expectedByteLength: 17n * BigInt(block.length), store: stores[0]}), true);
    await assert.rejects(operations.readStore({length: block.length + 1, offset: 0n, store: stores[0]}));
    assert.equal(await operations.writeStore({bytes: block, store: stores[0]}), false);
  } finally {
    for (const store of stores) assert.equal(operations.removeStore({ store }), true);
  }
  assert.deepEqual(fs.readdirSync(directory), []);
});

test('SIGKILL of a writer holding encrypted scratch leaves only a cleanable empty namespace', () => {
  const directory = root();
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import { loadExploratoryV3PosixAdapter, createExploratoryV3FileSpoolOperations }
      from './src/core/cli/lib/v3-node-file-transaction.js';
    import { createExploratoryV3NodeRecoveryProvider } from './src/core/cli/lib/v3-node-recovery-provider.js';
    import { createExploratoryV3EncryptedTransactionalSpool } from './src/core/crypto/v3/m2/transactional-spool.js';
    import fs from 'node:fs';
    const adapter = loadExploratoryV3PosixAdapter(process.argv[1]);
    const provider = await createExploratoryV3NodeRecoveryProvider({profile: 'transparent'});
    const operations = createExploratoryV3FileSpoolOperations({adapter, directoryPath: process.argv[2],
      cryptographicOperations: provider.spoolCryptography});
    await createExploratoryV3EncryptedTransactionalSpool({digestProvider: provider.digestProvider, operations,
      source: [new Uint8Array(65536)], sourceBindingSha3_512: new Uint8Array(64),
      spoolPurpose: 'reconstructed-qvpl-before-payload-authentication', totalPlaintextLength: 65536});
    fs.writeSync(1, 'encrypted-spool-finished');
    process.kill(process.pid, 'SIGKILL');
  `, native, directory], {encoding: 'utf8', timeout: 10000});
  assert.equal(child.stdout, 'encrypted-spool-finished', child.stderr);
  assert.equal(child.signal, 'SIGKILL');
  const [namespace] = fs.readdirSync(directory);
  assert.deepEqual(fs.readdirSync(path.join(directory, namespace)), []);
  assert.equal(inspectExploratoryV3FileOrphan({ adapter, directoryPath: directory, namespace }).cleanup, 'complete');
  assert.deepEqual(fs.readdirSync(directory), []);
});

test('native regular-input admission promptly refuses an unopened FIFO', () => {
  const directory = root();
  assert.equal(spawnSync('/usr/bin/mkfifo', [path.join(directory, 'fifo')]).status, 0);
  const child = spawnSync(process.execPath, ['-e',
    'const a=require(process.argv[1]); const d=a.openDirectory(process.argv[2]); try { a.openAt(d, "fifo", 1); process.exitCode=1; } catch(e) { if (!e.errno) throw e; }',
    native, directory], {timeout: 3000});
  assert.equal(child.status, 0, child.error?.message ?? child.stderr.toString());
});

test('Stage 12 observes OS cancellation during readback and immediately before link', () => {
  for (const stage of ['readback', 'before-link', 'visible']) {
    const directory = root();
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import { createExploratoryV3SingleEntryPublication, loadExploratoryV3PosixAdapter }
        from './src/core/cli/lib/v3-node-file-transaction.js';
      import { setImmediate } from 'node:timers/promises';
      const [native, outputPath, target] = process.argv.slice(1);
      let sent = false, readbacks = 0;
      const controller = new AbortController();
      process.on('SIGTERM', () => controller.abort());
      const p = createExploratoryV3SingleEntryPublication({adapter: loadExploratoryV3PosixAdapter(native),
        outputPath, testOnlyFault(stage) {
          if (stage === 'readback') readbacks++;
          if (!sent && stage === target) { sent = true; process.kill(process.pid, 'SIGTERM'); }
        }});
      p.operations.begin({entryCount: 1, aggregateEntryBytes: 8 * 1024 * 1024, signal: controller.signal});
      for (let n=0; n<8; n++) await p.operations.writeEntry({bytes: new Uint8Array(1024*1024), signal: controller.signal});
      const committed = await p.operations.commit({});
      if (!committed) p.operations.rollback({});
      await setImmediate();
      console.log(JSON.stringify({committed, sent, aborted: controller.signal.aborted, readbacks, cleanup: p.outcome().cleanup}));
    `, native, path.join(directory, 'restored'), stage], { encoding: 'utf8', timeout: 10000 });
    assert.equal(child.status, 0, child.stderr);
    const result = JSON.parse(child.stdout);
    assert.equal(result.sent, true);
    assert.equal(result.aborted, true);
    assert.equal(result.committed, stage === 'visible');
    assert.equal(result.cleanup, 'complete');
    if (stage === 'readback') assert.ok(result.readbacks <= 2);
    assert.deepEqual(fs.readdirSync(directory), stage === 'visible' ? ['restored'] : []);
  }
});

test('a refused mkdir leaves the existing namespace alone', () => {
  const directory = root();
  let collision;
  const collidingAdapter = { ...adapter, mkdirAt(fd, name) {
    collision = name;
    adapter.mkdirAt(fd, name);
    return adapter.mkdirAt(fd, name);
  } };
  assert.throws(() => createExploratoryV3FileTransaction({ adapter: collidingAdapter,
    outputPath: path.join(directory, 'out'), expectedByteLength: 1 }),
  (error) => error.publication?.cleanup === 'not-needed');
  assert.deepEqual(fs.readdirSync(directory), [collision]);
});

test('a live publisher retains its namespace lock after unlinking its stage', () => {
  const directory = root();
  let checked = false;
  const result = publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'out'), bytes,
    testOnlyFault(event) {
      if (event !== 'stage-unlinked') return;
      const namespace = fs.readdirSync(directory).find((name) => name.startsWith('.qv-v3-transaction-'));
      assert.throws(() => inspectExploratoryV3FileOrphan({ adapter, directoryPath: directory, namespace }));
      checked = true;
    } });
  assert.equal(checked, true);
  assert.equal(result.cleanup, 'complete');
  assert.deepEqual(fs.readdirSync(directory), ['out']);
});

test('disk errors, zero/short writes, cancellation and required rollback cleanup', () => {
  for (const event of ['write', 'readback', 'before-file-sync', 'before-link']) {
    const directory = root(), outputPath = path.join(directory, 'out');
    const result = publishExploratoryV3File({ adapter, outputPath, bytes,
      testOnlyFault: (at) => { if (at === event) fail(); } });
    assert.equal(result.visibility, 'not-committed'); assert.equal(result.cleanup, 'complete');
    assert.deepEqual(fs.readdirSync(directory), []);
  }
  const directory = root(), outputPath = path.join(directory, 'out');
  const original = fs.writeSync;
  try {
    fs.writeSync = (fd, b, off, len, pos) => original(fd, b, off, Math.min(2, len), pos);
    assert.equal(publishExploratoryV3File({ adapter, outputPath, bytes }).visibility, 'committed');
    fs.writeSync = (fd, b, off, len, pos) => original(fd, Buffer.alloc(len, 0xff), 0, len, pos);
    assert.equal(publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'corrupt'), bytes }).visibility, 'not-committed');
    fs.writeSync = () => 0;
    assert.equal(publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'zero'), bytes }).visibility, 'not-committed');
  } finally { fs.writeSync = original; }
  const controller = new AbortController();
  const cancelled = publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'cancel'), bytes,
    signal: controller.signal, testOnlyFault: (at) => { if (at === 'write') controller.abort(); } });
  assert.equal(cancelled.visibility, 'not-committed');
  const incomplete = publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'failed'), bytes,
    testOnlyFault: (at) => { if (['write', 'cleanup'].includes(at)) fail(); } });
  assert.equal(incomplete.visibility, 'not-committed'); assert.equal(incomplete.cleanup, 'incomplete');
  assert.equal(inspectExploratoryV3FileOrphan({ adapter, directoryPath: directory,
    namespace: incomplete.namespace }).visibility, 'not-committed');
});

test('visibility survives directory-sync/cleanup failure and cancellation; retry never replaces', () => {
  for (const event of ['directory-sync', 'cleanup', 'visible']) {
    const directory = root(), outputPath = path.join(directory, 'out');
    const controller = new AbortController();
    const result = publishExploratoryV3File({ adapter, outputPath, bytes, signal: controller.signal,
      testOnlyFault: (at) => { if (at === event) { controller.abort(); fail(); } } });
    assert.equal(result.visibility, 'committed'); assert.equal(result.cleanup, 'incomplete');
    assert.equal(result.durability, event === 'cleanup' ? 'full-sync-confirmed' : 'unconfirmed');
    assert.deepEqual(fs.readFileSync(outputPath), Buffer.from(bytes));
    assert.equal(publishExploratoryV3File({ adapter, outputPath, bytes }).visibility, 'not-committed');
    assert.equal(inspectExploratoryV3FileOrphan({ adapter, directoryPath: directory,
      namespace: result.namespace }).visibility, 'committed-or-linked-elsewhere');
    assert.deepEqual(fs.readdirSync(directory), ['out']);
  }
});

test('every flush is an F_FULLFSYNC with no fallback, and a failed one fails closed', () => {
  // The native call works on a file and a directory and rejects a bad descriptor with its errno.
  const probe = root(), probeFd = fs.openSync(path.join(probe, 'probe'), 'w');
  try { fs.writeSync(probeFd, 'x'); assert.equal(adapter.fullSync(probeFd), true); } finally { fs.closeSync(probeFd); }
  const probeDirectory = adapter.openDirectory(probe);
  try { assert.equal(adapter.fullSync(probeDirectory), true); } finally { fs.closeSync(probeDirectory); }
  assert.throws(() => adapter.fullSync(99_999), (error) => error.errno === 9);
  assert.throws(() => adapter.fullSync(-1), /nonnegative descriptor required/u);
  assert.throws(() => adapter.fullSync(), (error) => error.errno === 22);

  // One publication flushes the namespace, the directory, the staged file, the directory after the link, and
  // the namespace and directory again in cleanup; none of it goes through a plain fsync.
  const plainFsync = fs.fsyncSync;
  const calls = [];
  const counting = { ...adapter, fullSync: (fd) => { calls.push(fs.fstatSync(fd).isDirectory() ? 'directory' : 'file'); return adapter.fullSync(fd); } };
  try {
    fs.fsyncSync = () => { throw new Error('a plain fsync is not a full sync'); };
    const directory = root(), outputPath = path.join(directory, 'out');
    const result = publishExploratoryV3File({ adapter: counting, outputPath, bytes });
    assert.deepEqual([result.visibility, result.durability, result.cleanup], ['committed', 'full-sync-confirmed', 'complete']);
    assert.deepEqual(calls, ['directory', 'directory', 'file', 'directory', 'directory', 'directory']);
  } finally { fs.fsyncSync = plainFsync; }

  // A failure of the n-th full sync is never reported as durable: before the link nothing is committed; after
  // the link the file stays committed and reports `unconfirmed` (or an incomplete cleanup) and is never replaced.
  for (let failing = 1; failing <= calls.length; failing += 1) {
    let seen = 0;
    const failingAdapter = { ...adapter, fullSync: (fd) => {
      seen += 1;
      if (seen === failing) throw Object.assign(new Error('injected F_FULLFSYNC failure'), { errno: 5 });
      return adapter.fullSync(fd);
    } };
    const directory = root(), outputPath = path.join(directory, 'out');
    let result;
    try { result = publishExploratoryV3File({ adapter: failingAdapter, outputPath, bytes }); } catch (error) { result = error.publication; }
    if (failing <= 3) {
      assert.equal(result?.visibility ?? 'not-committed', 'not-committed', `full sync ${failing}`);
      assert.equal(fs.existsSync(outputPath), false);
    } else {
      assert.equal(result.visibility, 'committed', `full sync ${failing}`);
      assert.equal(result.durability, failing === 4 ? 'unconfirmed' : 'full-sync-confirmed');
      assert.equal(result.cleanup, 'incomplete');
      assert.deepEqual(fs.readFileSync(outputPath), Buffer.from(bytes));
      assert.equal(publishExploratoryV3File({ adapter, outputPath, bytes }).visibility, 'not-committed');
    }
  }
});

test('descriptor-relative link cannot be redirected by parent replacement in the final window', () => {
  const directory = root(), original = path.join(directory, 'parent'), moved = path.join(directory, 'moved');
  fs.mkdirSync(original, { mode: 0o700 });
  const replacement = { ...adapter, linkAt(...args) {
    fs.renameSync(original, moved); fs.mkdirSync(original, { mode: 0o700 });
    return adapter.linkAt(...args);
  } };
  const result = publishExploratoryV3File({ adapter: replacement, outputPath: path.join(original, 'out'), bytes });
  assert.equal(result.visibility, 'committed'); assert.equal(result.pathConfirmed, false);
  assert.deepEqual(fs.readdirSync(original), []);
  assert.deepEqual(fs.readFileSync(path.join(moved, 'out')), Buffer.from(bytes));
});

test('actual SIGKILL before and after link leaves inspectable staging; final output is retained', () => {
  for (const at of ['before-link', 'visible', 'stage-unlinked']) {
    const directory = root(), outputPath = path.join(directory, 'out');
    const module = new URL('../../src/core/cli/lib/v3-node-file-transaction.js', import.meta.url).href;
    const code = `import {loadExploratoryV3PosixAdapter,publishExploratoryV3File} from ${JSON.stringify(module)};
      publishExploratoryV3File({adapter:loadExploratoryV3PosixAdapter(${JSON.stringify(native)}),
      outputPath:${JSON.stringify(outputPath)},bytes:new Uint8Array([1,2,3]),
      testOnlyFault:(event)=>{if(event===${JSON.stringify(at)})process.kill(process.pid,'SIGKILL')}});`;
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', code]);
    assert.equal(child.signal, 'SIGKILL');
    const namespace = fs.readdirSync(directory).find((n) => n.startsWith('.qv-v3-transaction-'));
    const result = inspectExploratoryV3FileOrphan({ adapter, directoryPath: directory, namespace });
    assert.equal(result.visibility, at === 'stage-unlinked' ? 'unknown-inspect-destination' : at === 'visible' ? 'committed-or-linked-elsewhere' : 'not-committed');
    assert.equal(fs.existsSync(outputPath), at !== 'before-link');
  }
});

test('live stages cannot be orphan-cleaned; pre-aborted work makes no output', () => {
  const directory = root(), outputPath = path.join(directory, 'out');
  const tx = createExploratoryV3FileTransaction({ adapter, outputPath, expectedByteLength: 1 });
  assert.throws(() => inspectExploratoryV3FileOrphan({ adapter, directoryPath: directory, namespace: tx.outcome().namespace }));
  assert.equal(tx.rollback(), true);
  assert.throws(() => publishExploratoryV3File({ adapter, outputPath, bytes, signal: AbortSignal.abort() }));
  assert.deepEqual(fs.readdirSync(directory), []);
});

test('extended and inherited ACL grants fail closed before writing or committing', () => {
  const grant = (target) => {
    const result = spawnSync('/bin/chmod', ['+a',
      'everyone allow read,write,execute,delete,add_file,add_subdirectory,file_inherit,directory_inherit', target]);
    assert.equal(result.status, 0, result.stderr.toString());
  };
  const directory = root(); grant(directory);
  assert.equal(fs.statSync(directory).mode & 0o777, 0o700);
  let writes = 0;
  assert.throws(() => publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'out'), bytes,
    testOnlyFault: (at) => { if (at === 'write') writes++; } }));
  assert.equal(writes, 0); assert.deepEqual(fs.readdirSync(directory), []);
  // Also reject permissions introduced after the parent preflight. Rollback can
  // still remove owned staging; it never relaxes the caller's ACL policy.
  for (const at of ['created', 'before-link']) for (const target of ['namespace', 'file']) {
    const dir = root(); writes = 0;
    const result = publishExploratoryV3File({ adapter, outputPath: path.join(dir, 'out'), bytes,
      testOnlyFault: (event) => {
        if (event === 'write') writes++;
        if (event !== at) return;
        const stage = path.join(dir, fs.readdirSync(dir)[0]);
        grant(target === 'file' ? path.join(stage, 'output') : stage);
      } });
    if (at === 'created') assert.equal(writes, 0);
    assert.equal(result.visibility, 'not-committed'); assert.equal(result.cleanup, 'complete');
    assert.deepEqual(fs.readdirSync(dir), []);
  }
});

test('file publisher executes its exact 17 MiB artifact bound and rejects one byte beyond it', () => {
  const directory = root(), outputPath = path.join(directory, 'maximum');
  const data = new Uint8Array(17 * 1024 * 1024).fill(0x35);
  const expected = createHash('sha3-512').update(data).digest('hex');
  const result = publishExploratoryV3File({ adapter, outputPath, bytes: data });
  assert.equal(result.visibility, 'committed'); assert.equal(result.cleanup, 'complete');
  assert.equal(fs.statSync(outputPath).size, data.length);
  assert.equal(createHash('sha3-512').update(fs.readFileSync(outputPath)).digest('hex'), expected);
  assert.throws(() => createExploratoryV3FileTransaction({ adapter,
    outputPath: path.join(directory, 'over-limit'), expectedByteLength: data.length + 1 }));
  assert.deepEqual(fs.readdirSync(directory), ['maximum']);
});

test('an unqualified OS build runs every check but reports only unqualified claims', () => {
  assert.equal(adapter.osBuild, '26B131', 'the real host is the qualified tuple');
  const unqualified = { ...adapter, osBuild: '99Z999' };
  const directory = root(), outputPath = path.join(directory, 'out');
  const qualifiedResult = publishExploratoryV3File({ adapter, outputPath: path.join(directory, 'qualified'), bytes });
  assert.deepEqual([qualifiedResult.environment, qualifiedResult.durability, qualifiedResult.pathConfirmed],
    ['qualified', 'full-sync-confirmed', true]);
  const result = publishExploratoryV3File({ adapter: unqualified, outputPath, bytes });
  assert.deepEqual([result.environment, result.visibility, result.cleanup, result.durability, result.pathConfirmed],
    ['unqualified', 'committed', 'complete', 'unqualified-environment', 'unqualified-environment']);
  assert.deepEqual(fs.readFileSync(outputPath), Buffer.from(bytes));
  // The same refusals hold: no replacement, no symlink target or ancestor, private parent, ACL rejection.
  assert.equal(publishExploratoryV3File({ adapter: unqualified, outputPath, bytes: new Uint8Array([9]) }).visibility, 'not-committed');
  fs.symlinkSync(outputPath, path.join(directory, 'alias'));
  assert.equal(publishExploratoryV3File({ adapter: unqualified, outputPath: path.join(directory, 'alias'), bytes }).visibility, 'not-committed');
  fs.mkdirSync(path.join(directory, 'parent'), { mode: 0o700 });
  fs.symlinkSync(path.join(directory, 'parent'), path.join(directory, 'parent-alias'));
  assert.throws(() => publishExploratoryV3File({ adapter: unqualified, outputPath: path.join(directory, 'parent-alias', 'out'), bytes }));
  fs.mkdirSync(path.join(directory, 'open'), { mode: 0o755 });
  fs.chmodSync(path.join(directory, 'open'), 0o755);
  assert.throws(() => publishExploratoryV3File({ adapter: unqualified, outputPath: path.join(directory, 'open', 'out'), bytes }));
  // A failure is never relabelled as an unqualified success.
  const failed = publishExploratoryV3File({ adapter: unqualified, outputPath: path.join(directory, 'failed'), bytes,
    testOnlyFault: (at) => { if (at === 'directory-sync') fail(); } });
  assert.deepEqual([failed.environment, failed.visibility, failed.durability], ['unqualified', 'committed', 'unconfirmed']);
  const refused = publishExploratoryV3File({ adapter: unqualified, outputPath: path.join(directory, 'refused'), bytes,
    testOnlyFault: (at) => { if (at === 'before-link') fail(); } });
  assert.deepEqual([refused.visibility, refused.durability, refused.pathConfirmed], ['not-committed', 'not-requested', false]);
});

test('an adapter without a usable observed build is refused before any file work', () => {
  const directory = root();
  for (const osBuild of [undefined, '', 'x'.repeat(17), '24G8/30', 7, null]) {
    assert.throws(() => publishExploratoryV3File({ adapter: { ...adapter, osBuild },
      outputPath: path.join(directory, 'out'), bytes }), /unsupported file adapter tuple/, String(osBuild));
  }
  assert.deepEqual(fs.readdirSync(directory), []);
});

test('ancestors need search permission only; the final directory is still opened for reading', () => {
  const directory = root(), ancestor = path.join(directory, 'ancestor'), inner = path.join(ancestor, 'inner');
  fs.mkdirSync(inner, { recursive: true, mode: 0o700 });
  fs.chmodSync(ancestor, 0o700);
  fs.writeFileSync(path.join(inner, 'input.bin'), bytes, { mode: 0o600 });
  // Search and write but no read permission on the ancestor: A30-11.
  fs.chmodSync(ancestor, 0o300);
  try {
    assert.deepEqual(readExploratoryV3File({ adapter, filePath: path.join(inner, 'input.bin'), maximum: 1024 }), bytes);
    assert.equal(publishExploratoryV3File({ adapter, outputPath: path.join(inner, 'out'), bytes }).visibility, 'committed');
    // Search permission is still required of every ancestor, and the final directory must be readable.
    fs.chmodSync(ancestor, 0o600);
    assert.throws(() => readExploratoryV3File({ adapter, filePath: path.join(inner, 'input.bin'), maximum: 1024 }));
    fs.chmodSync(ancestor, 0o300);
    fs.chmodSync(inner, 0o300);
    assert.throws(() => readExploratoryV3File({ adapter, filePath: path.join(inner, 'input.bin'), maximum: 1024 }));
  } finally { fs.chmodSync(inner, 0o700); fs.chmodSync(ancestor, 0o700); }
});

}
