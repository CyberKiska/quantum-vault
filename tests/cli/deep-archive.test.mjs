import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createReaderCli } from '../helpers/reader-cli.mjs';
import { sharedKitCases } from '../helpers/rust-companion.mjs';

import { withHeldCapsuleFiles, withKitRecoveryFiles } from '../../src/core/cli/lib/node-kit-inputs.js';
import { admitLargeRecovery, checkLargeRecoveryAdmission, sourceRecoveryLimits } from '../../src/core/crypto/recovery-resource-limits.js';
import { preflightLargeRecoveryDisk } from '../../src/core/cli/lib/node-file-transaction.js';
import { KIT_MEMORY_SPOOL_MAXIMUM_BYTES, kitNeedsFileSpool, withKitCapsuleSnapshots } from '../../src/core/cli/lib/node-kit-recovery.js';

test('capsule snapshots are wiped on early refusal and on successful recovery', async () => {
  for (const refuse of [false, true]) {
    const retained = [];
    const read = (name) => {
      if (name === 'missing') throw new Error('missing');
      const buffer = Uint8Array.of(42);
      retained.push(buffer);
      return buffer;
    };
    const attempt = withKitCapsuleSnapshots(['a', 'missing', 'b'], read, (capsules, readable) => {
      assert.deepEqual(readable, [true, false, true]);
      assert.deepEqual(capsules.map((bytes) => bytes[0]), [42, 42]);
      if (refuse) throw new Error('refused');
      return true;
    });
    if (refuse) await assert.rejects(attempt, /refused/);
    else assert.equal(await attempt, true);
    assert.deepEqual(retained.map((bytes) => bytes[0]), [0, 0]);
  }
});

test('an unused input is reported as a resource limit when over the capsule bound and as unreadable otherwise', async (t) => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'qv-unused-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'small.qvcs'), Uint8Array.of(7));
  fs.writeFileSync(path.join(dir, 'oversize.qvcs'), '');
  fs.truncateSync(path.join(dir, 'oversize.qvcs'), 17 * 1024 * 1024 + 1);
  const adapter = {
    openDirectory: () => fs.openSync(dir, 'r'),
    openAt: (_, name) => fs.openSync(path.join(dir, name), 'r'),
  };
  const paths = ['small.qvcs', 'oversize.qvcs', 'missing.qvcs'].map((name) => path.join(dir, name));
  const seen = await withKitRecoveryFiles({ adapter, paths }, ({ capsules }, readable) => {
    assert.deepEqual(capsules.map((bytes) => [...bytes]), [[7]]);
    return readable;
  });
  assert.deepEqual(seen, [true, 'resource-limit', 'unreadable']);
});

test('a selection whose capsules could rebuild more than the memory budget spools to a file', () => {
  const of = (...lengths) => ({ capsules: lengths.map((length) => ({ byteLength: length })) });
  // Many small capsules can rebuild a large representation; their total length is the bound, not the largest one.
  assert.equal(kitNeedsFileSpool(of(KIT_MEMORY_SPOOL_MAXIMUM_BYTES / 2, KIT_MEMORY_SPOOL_MAXIMUM_BYTES / 2)), false);
  assert.equal(kitNeedsFileSpool(of(...Array(15).fill(560_000))), true);
  assert.equal(kitNeedsFileSpool(of(KIT_MEMORY_SPOOL_MAXIMUM_BYTES / 2, KIT_MEMORY_SPOOL_MAXIMUM_BYTES / 2 + 1)), true);
  assert.equal(kitNeedsFileSpool({ sourceCapsules: [] }), true);
});

test('file admission rejects an oversized batch before reading capsules or invoking a provider', async (t) => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'qv-admission-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'sparse.qvcs');
  fs.writeFileSync(file, '');
  fs.truncateSync(file, 17 * 1024 * 1024);
  const opened = [];
  const adapter = {
    openDirectory: () => fs.openSync(dir, 'r'),
    openAt: () => { const fd = fs.openSync(file, 'r'); opened.push(fd); return fd; },
  };
  await assert.rejects(withKitRecoveryFiles({ adapter, paths: Array(4).fill(file) },
    () => assert.fail('oversized batch admitted')), /batch exceeds/);
  assert.equal(opened.length, 4);
  for (const fd of opened) assert.throws(() => fs.fstatSync(fd), { code: 'EBADF' });
});

test('ordinary admission charges each held path before deduplication and excludes unopened files', async t => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'qv-budget-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'first'), alias = path.join(dir, 'linked'), other = path.join(dir, 'last');
  fs.writeFileSync(file, '');
  fs.linkSync(file, alias);
  fs.writeFileSync(other, '');
  const adapter = { openDirectory: () => fs.openSync(dir, 'r'),
    openAt: (_, name) => fs.openSync(path.join(dir, name), 'r') };
  const { carrier, batch } = sourceRecoveryLimits();
  const admit = paths => withHeldCapsuleFiles({ adapter, paths, maximumInputs: 16 },
    files => files.map(file => file?.size ?? null));
  for (const delta of [-1, 0, 1]) {
    fs.truncateSync(file, carrier + delta);
    assert.deepEqual(await admit([file]), [delta > 0 ? null : carrier + delta]);
  }
  fs.truncateSync(file, carrier);
  for (const delta of [-1, 0, 1]) {
    const tail = batch - 3 * carrier + delta;
    fs.truncateSync(other, tail);
    const attempt = admit([file, file, alias, other, path.join(dir, 'missing')]);
    if (delta > 0) await assert.rejects(attempt, /batch exceeds/);
    else assert.deepEqual(await attempt, [carrier, carrier, carrier, tail, null]);
  }
});

test('large recovery admits carrier and disk bounds before hashing or opening keys', async t => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'qv-large-admission-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'sparse');
  fs.writeFileSync(file, '');
  const cap = 1_073_768_068;
  let available = 0n, diskProbes = 0;
  const adapter = {
    openDirectory: () => fs.openSync(dir, 'r'),
    openAt: () => fs.openSync(file, 'r'),
    assertPrivate() {},
    availableDiskBytes(fd) { assert.ok(fs.fstatSync(fd).isDirectory()); diskProbes++; return available; },
  };
  const limit = error => error.code === 'resource-limit';
  const attempt = () => withKitRecoveryFiles({ adapter, paths: [file], resourceProfile: 'large',
    preflightLarge: admission => {
      preflightLargeRecoveryDisk({ adapter, directoryPath: dir, admission, restore: true });
      assert.fail('admission should refuse before hashing');
    } }, assert.fail);
  fs.truncateSync(file, cap + 1);
  await assert.rejects(attempt(), { code: 'resource-limit', reader: { error: 'resource-limit' } });
  assert.equal(diskProbes, 0);
  fs.truncateSync(file, cap);
  const admission = admitLargeRecovery([cap]);
  available = BigInt(admission.spoolBytes + admission.entry) - 1n;
  await assert.rejects(attempt(), /insufficient space/);
  assert.equal(diskProbes, 1);
  available++;
  const identity = preflightLargeRecoveryDisk({ adapter, directoryPath: dir, admission, restore: true });
  assert.equal(identity.ino, fs.statSync(dir).ino);
  assert.throws(() => preflightLargeRecoveryDisk({ adapter, directoryPath: dir, admission: { ...admission }, restore: true }), limit);
  assert.equal(diskProbes, 2);
  assert.doesNotThrow(() => checkLargeRecoveryAdmission(admission, [{ source: { byteLength: BigInt(cap) } }]));
  assert.throws(() => checkLargeRecoveryAdmission(admission, [{ source: { byteLength: BigInt(cap - 1) } }]), limit);
  assert.throws(() => checkLargeRecoveryAdmission(admission, []), limit);
  for (const invalid of [undefined, null, [], [0], [-1], [1.1], [NaN], ['1'], [cap + 1], Array(17).fill(1)]) {
    assert.throws(() => admitLargeRecovery(invalid), limit);
  }
  for (const profile of [null, 'default', 'LARGE', {}, ['large']]) assert.throws(() => sourceRecoveryLimits(profile));
  for (let count = 1; count <= 16; count++) {
    for (const length of [1, 4096, 1_048_576, cap]) {
      const limits = admitLargeRecovery(Array(count).fill(length));
      assert.equal(limits.qvpl, Math.min(count * length, 1_100_000_000));
      assert.equal(limits.entry, Math.min(count * length, 1_000_000_000));
      for (let k = 2; k <= Math.min(count, 15); k++) {
        const blocks = Math.ceil(limits.qvpl / (4096 * k));
        assert.ok(limits.maximumRsWorkUnits >= BigInt(blocks * 4096 * k * count + 2 * k ** 3));
      }
    }
  }
});

test('packaged Deep Archive recovery binds the pin, every carrier and the entire slot set',
  { skip: process.env.QV_QUALIFY !== '1' && 'requires the platform reader' }, async (t) => {
    const dir = fs.mkdtempSync('/private/tmp/qv-deep-');
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const vector = (file) => path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/deep-archive', file);
    const legacy = sharedKitCases;
    const cli = createReaderCli({ reader: process.env.QV_READER, cwd: dir, home: dir });
    const config = path.join(dir, 'request.json'), output = path.join(dir, 'recovered');
    const pin = vector('positive-pin.json'), stripped = path.join(dir, 'legacy-pin.json');
    const state = JSON.parse(fs.readFileSync(pin));
    fs.writeFileSync(stripped, canonicalizeJsonToBytes({ expectedCohortRef: state.expectedCohortRef }));
    const valid = [0, 1, 2].map((n) => vector('positive-' + n + '.qvct'));
    const altered = [0, 1].map((n) => vector('extra-slot-' + n + '.qvct'));
    async function restore(capsules, intent, keys = []) {
      fs.writeFileSync(config, canonicalizeJsonToBytes({ capsules, intent, keyBackup: keys, keyRef: keys, output }));
      return cli('restore', config);
    }
    async function verify(capsules, intent) {
      fs.writeFileSync(config, canonicalizeJsonToBytes({ capsules, intent, keyBackup: [], keyRef: [] }));
      return cli('verify', config);
    }
    for (const [intent, error] of [[pin, 'locked-or-incomplete'], [vector('extra-slot-pin.json'), 'unanchored']]) {
      const result = await verify([valid[0]], intent);
      assert.deepEqual([result.code, result.result.inputs, result.result.recoverable, result.result.error],
        [1, ['opened'], false, error]);
    }
    assert.equal((await restore([valid[0]], pin)).code, 1);
    assert.equal(fs.existsSync(output), false);
    const malformed = path.join(dir, 'bad-header.qvct');
    const bytes = fs.readFileSync(valid[2]);
    bytes[16] ^= 1;
    fs.writeFileSync(malformed, bytes);
    assert.equal((await verify([valid[0], valid[1], malformed], pin)).code, 1);
    for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
      const result = await restore([valid[a], valid[b]], pin);
      assert.equal(result.code, 0, JSON.stringify(result.result));
      assert.equal(fs.readFileSync(output, 'utf8'), 'authenticated recovery output\n');
      assert.equal(result.result.publication.cleanup, 'complete');
      fs.unlinkSync(output);
    }
    const missing = path.join(dir, 'missing');
    fs.writeFileSync(config, canonicalizeJsonToBytes({ capsule: valid[0], intent: pin, keyBackup: missing,
      keyRef: missing, newPublicKey: missing, output }));
    const rotated = await cli('rotate', config);
    assert.deepEqual([rotated.code, rotated.result.error], [1, 'locked-or-incomplete']);
    assert.equal(fs.existsSync(output), false);
    const sealed = path.join(legacy, 'owner/capsule-1.qvcs');
    const generic = [1, 2].map((n) => path.join(legacy, 'transparent/capsule-' + n + '.qvct'));
    const forged = path.join(dir, 'upgrade.json');
    fs.writeFileSync(forged, canonicalizeJsonToBytes({ ...JSON.parse(fs.readFileSync(path.join(legacy, 'transparent/pin.json'))),
      expectedArchiveStateProfileId: state.expectedArchiveStateProfileId }));
    for (const [capsules, intent, keys] of [
      [valid, stripped], [generic, forged], [altered, vector('extra-slot-pin.json')], [[...valid, altered[0]], pin],
      [[...valid, sealed], pin], [[...valid, missing], pin], [[valid[0], valid[0]], pin], [valid, pin, [missing]],
    ]) {
      const result = await restore(capsules, intent, keys);
      assert.equal(result.code, 1);
      assert.equal(fs.existsSync(output), false);
      assert.equal(fs.readdirSync(dir).some((name) => name.startsWith('.qv-')), false);
    }
  });
