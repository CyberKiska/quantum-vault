import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';
import { sharedKitCases } from '../helpers/rust-companion.mjs';

import { withV3KitRecoveryFiles } from '../../src/core/cli/lib/v3-node-kit-inputs.js';
import { V3_KIT_MEMORY_SPOOL_MAXIMUM_BYTES, v3KitNeedsFileSpool, withV3KitCapsuleSnapshots } from '../../src/core/cli/lib/v3-node-kit-recovery.js';

test('capsule snapshots are wiped on early refusal and on successful recovery', async () => {
  for (const refuse of [false, true]) {
    const retained = [];
    const read = (name) => {
      if (name === 'missing') throw new Error('missing');
      const buffer = Uint8Array.of(42);
      retained.push(buffer);
      return buffer;
    };
    const attempt = withV3KitCapsuleSnapshots(['a', 'missing', 'b'], read, (capsules, readable) => {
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
  const seen = await withV3KitRecoveryFiles({ adapter, paths }, ({ capsules }, readable) => {
    assert.deepEqual(capsules.map((bytes) => [...bytes]), [[7]]);
    return readable;
  });
  assert.deepEqual(seen, [true, 'resource-limit', 'unreadable']);
});

test('a selection whose capsules could rebuild more than the memory budget spools to a file', () => {
  const of = (...lengths) => ({ capsules: lengths.map((length) => ({ byteLength: length })) });
  // Many small capsules can rebuild a large representation; their total length is the bound, not the largest one.
  assert.equal(v3KitNeedsFileSpool(of(V3_KIT_MEMORY_SPOOL_MAXIMUM_BYTES / 2, V3_KIT_MEMORY_SPOOL_MAXIMUM_BYTES / 2)), false);
  assert.equal(v3KitNeedsFileSpool(of(...Array(15).fill(560_000))), true);
  assert.equal(v3KitNeedsFileSpool(of(V3_KIT_MEMORY_SPOOL_MAXIMUM_BYTES / 2, V3_KIT_MEMORY_SPOOL_MAXIMUM_BYTES / 2 + 1)), true);
  assert.equal(v3KitNeedsFileSpool({ sourceCapsules: [] }), true);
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
  await assert.rejects(withV3KitRecoveryFiles({ adapter, paths: Array(4).fill(file) },
    () => assert.fail('oversized batch admitted')), /batch exceeds/);
  assert.equal(opened.length, 4);
  for (const fd of opened) assert.throws(() => fs.fstatSync(fd), { code: 'EBADF' });
});

test('packaged Deep Archive recovery binds the pin, every carrier and the entire slot set',
  { skip: process.env.QV_M3_QUALIFY !== '1' && 'requires the platform reader' }, async (t) => {
    const dir = fs.mkdtempSync('/private/tmp/qv-deep-');
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const vector = (file) => path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/deep-archive', file);
    const legacy = sharedKitCases;
    const cli = createReaderCli({ reader: process.env.QV_M3_READER, cwd: dir, home: dir });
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
