import { V3_CORE_DIGEST_ALGORITHM_ID } from '../../src/core/crypto/constants.js';
import { withV3KitRecoveryFiles } from '../../src/core/cli/lib/v3-node-kit-inputs.js';
import { loadExploratoryV3PosixAdapter } from '../../src/core/cli/lib/v3-node-file-transaction.js';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { after, before, test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { exportExploratoryV3ExternalRecipientKey } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { exportExploratoryV3RecoveryIntent } from '../../src/core/crypto/v3/m2/recovery-intent.js';
import { writeExploratoryV3Qvct } from '../../src/core/crypto/v3/m2/qvct.js';
import { buildV3M2MaximumSealedRecoveryCorpusFixture, buildV3M2RecoveryFixture } from '../helpers/v3-m2-recovery-fixture.mjs';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';
import { V3_PERSONAL_INVENTORY_PROFILE_ID } from '../../src/core/crypto/v3/archive-objects/archive-state.js';

test('packaged restore selects its spool from the whole kit and enforces the default representation limit', {
  skip: (process.platform !== 'darwin' || process.arch !== 'arm64' || process.version !== 'v26.14.0'
    || process.versions.openssl !== '3.5.9') && 'requires the packaged reader runtime on darwin arm64',
}, async t => {
  const root = fs.mkdtempSync('/private/tmp/qv-recovery-bounds-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const reader = process.env.QV_M3_READER ?? path.join(root, 'reader');
  if (!process.env.QV_M3_READER) {
    const builder = path.resolve(import.meta.dirname, '../../scripts/build-v3-offline-reader.mjs');
    const build = spawnSync(process.execPath, [builder, reader], { encoding: 'utf8' });
    assert.ifError(build.error);
    assert.equal(build.status, 0, build.stdout + build.stderr);
  }
  const cli = createReaderCli({ reader, cwd: root, home: root });
  await t.test('public sealed suite refusal precedes provider setup, backup and fd 3 in packaged verify and restore', async () => {
    const adapter = loadExploratoryV3PosixAdapter(path.join(reader, 'v3-posix.node'));
    const pin = path.join(root, 'ordinary-pin.json'), unsupported = path.join(root, 'unsupported.qvcs'), config = path.join(root, 'suite-config');
    const absent = path.join(root, 'absent'), output = path.join(root, 'no-release');
    fs.writeFileSync(pin, exportExploratoryV3RecoveryIntent({ expectedCohortRef: {
      objectType: 'custody-cohort', digestAlgorithm: V3_CORE_DIGEST_ALGORITHM_ID, digestValue: 'ab'.repeat(64) } }));
    const corpus = fs.readFileSync(path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/structural-readers/qvcs-positive.qvcs'));
    for (const [code, detail] of [[2, 'provider-unavailable'], [23, 'unknown']]) {
      const capsule = Buffer.from(corpus); capsule.writeUInt16BE(code, 8); fs.writeFileSync(unsupported, capsule);
      for (const resourceProfile of [undefined, 'large']) {
        const paths = [absent, unsupported];
        let calls = 0;
        await assert.rejects(withV3KitRecoveryFiles({ adapter, paths, resourceProfile, prepareRecovery() { calls++; } }, () => { calls++; }),
          error => error.reader?.error === 'unsupported-suite' && error.reader.detail === detail);
        assert.equal(calls, 0);
        for (const command of ['verify', 'restore']) {
          fs.writeFileSync(config, canonical({ capsules: paths, intent: pin, keyBackup: absent + '.p8', keyRef: absent + '.ref',
            ...(command === 'restore' ? { output } : {}), ...(resourceProfile ? { resourceProfile } : {}) }));
          const result = await cli(command, config, { secret: Buffer.from('invalid-secret') });
          assert.equal(result.code, 1); assert.equal(result.result.error, 'unsupported-suite', JSON.stringify(result));
          assert.equal(result.result.detail, detail); assert.equal(fs.existsSync(output), false);
        }
      }
    }
  });
  for (const [name, qvrpByteLength, k] of [
    ['small carriers, QVPL one byte over the memory spool', 2_096_365, 3],
    ['maximum encoded QVRP', 8_388_608, 2],
    ['encoded QVRP one byte over the maximum', 8_388_609, 2],
  ]) {
    await t.test(name, async () => {
      const dir = fs.mkdtempSync(path.join(root, 'case-'));
      const inventory = qvrpByteLength > 8_388_608;
      const fixture = await buildV3M2RecoveryFixture({ qvrpByteLength, shareCount: k + 1, shareThreshold: k,
        fragmentRecoveryCount: k, ...(inventory ? { archiveStateProfileId: V3_PERSONAL_INVENTORY_PROFILE_ID,
          listInventory: true } : {}) });
      const intent = path.join(dir, 'pin');
      const output = path.join(dir, 'restored');
      const config = path.join(dir, 'config');
      const indices = k === 3 ? [0, 1, 3] : [0, 2];
      const capsules = [];
      let total = 0;
      try {
        for (const index of indices) {
          const { bytes } = await writeExploratoryV3Qvct({ innerCapsuleBytes: fixture.capsules[index],
            digestProvider: fixture.digestProvider });
          const file = path.join(dir, `part-${index}`);
          try {
            if (k === 3) assert.ok(bytes.length <= 1_050_268, 'must take the capsule snapshot path');
            total += bytes.length;
            fs.writeFileSync(file, bytes, { mode: 0o600 });
          } finally { bytes.fill(0); }
          capsules.push(file);
        }
        if (k === 3) {
          assert.equal(fixture.payloadFrameByteLength, 2 * 1024 * 1024 + 1);
          assert.ok(total > 2 * 1024 * 1024);
        }
        assert.equal(fixture.qvrpByteLength, qvrpByteLength);
        fs.writeFileSync(intent, exportExploratoryV3RecoveryIntent({ expectedCohortRef: fixture.expectedCohortRef,
          ...(inventory ? { expectedArchiveStateProfileId: V3_PERSONAL_INVENTORY_PROFILE_ID } : {}) }));
        const request = { capsules, intent, keyBackup: [], keyRef: [], output, acknowledgeUnqualifiedEnvironment: true };
        fs.writeFileSync(config, canonical(request));
        let result = await cli('restore', config);
        assert.deepEqual(result.result.inputs, Array(k).fill('opened'));
        if (qvrpByteLength > 8_388_608) {
          assert.equal(result.code, 1, JSON.stringify(result));
          assert.equal(result.result.error, 'locked-or-incomplete');
          assert.equal(result.result.publication.visibility, 'not-committed');
          assert.equal(fs.existsSync(output), false);
          fs.writeFileSync(config, canonical({ ...request, resourceProfile: 'large' }));
          result = await cli('restore', config);
        }
        assert.equal(result.code, 0, JSON.stringify(result));
        const confirmed = result.result.environment === 'qualified' ? true : 'unqualified-environment';
        assert.equal(result.result.publication.pathConfirmed, confirmed);
        assert.equal(result.result.publication.cleanup, 'complete');
        assert.ok(fs.readFileSync(output).equals(fixture.expectedEntry));
        if (qvrpByteLength > 8_388_608) {
          fs.unlinkSync(output);
          for (const resourceProfile of ['LARGE', null, {}]) {
            fs.writeFileSync(config, canonical({ ...request, resourceProfile }));
            const refused = await cli('restore', config);
            assert.equal(refused.code, 1);
            assert.equal(refused.result.error, 'invalid-configuration');
            assert.equal(fs.existsSync(output), false);
          }
        }
        assert.ok(fs.readdirSync(dir).every(name => !name.startsWith('.qv-v3-')));
      } finally {
        for (const capsule of fixture.capsules) capsule.fill(0);
        fixture.expectedEntry.fill(0);
      }
    });
  }
});

if (process.env.QV_M3_QUALIFY !== '1') {
  test('maximum packaged recovery requires the qualified platform', { skip: 'set QV_M3_QUALIFY=1 and QV_M3_READER' }, () => {});
} else {
  const expectedBytes = 8_388_062;
  // SHA3-512 of the genuine maximum corpus entry, also restored by the Rust reader.
  const expectedHash = 'd289e5db00c462ef40ea8fb43996f30fdfb9c29a75e8ef146cb1a131f41e0b93d0d4f99608aa4692879c98841cd3059341c306852f5db4a6a5fcd30a789eb3c9';
  const digest = bytes => createHash('sha3-512').update(bytes).digest('hex');
  const root = fs.mkdtempSync('/private/tmp/qv-cold-maximum-');
  const childHome = path.join(root, 'home');
  const outputDirectory = path.join(root, 'destination');
  const output = path.join(outputDirectory, 'restored');
  const reader = path.join(root, 'reader', 'qv');
  const sourceTree = path.resolve(import.meta.dirname, '../..');
  const policy = `(version 1)(allow default)(deny network*)(deny file-read* (subpath "/Users") (subpath "/opt") (subpath ${JSON.stringify(sourceTree)}))`;
  const secret = Buffer.from(randomBytes(32).toString('hex'), 'ascii');
  const capsules = [0, 1, 2].map(index => path.join(root, `capsule-${index}.qvcs`));
  const intent = path.join(root, 'pin.json');
  const keyBackup = path.join(root, 'key.p8');
  const keyRef = path.join(root, 'key-ref.json');
  let configSequence = 0;

  before(async () => {
    assert.ok(process.env.QV_M3_READER, 'QV_M3_READER must name a freshly built offline reader');
    fs.cpSync(process.env.QV_M3_READER, path.dirname(reader), { recursive: true });
    fs.mkdirSync(childHome, { mode: 0o700 });
    fs.mkdirSync(outputDirectory, { mode: 0o700 });
    const fixture = await buildV3M2MaximumSealedRecoveryCorpusFixture();
    try {
      assert.equal(fixture.qvrpByteLength, 8_388_608);
      assert.equal(fixture.expectedEntry.length, expectedBytes);
      assert.equal(digest(fixture.expectedEntry), expectedHash);
      for (const [index, bytes] of fixture.capsules.entries()) {
        assert.equal(bytes.length, 16_779_268);
        fs.writeFileSync(capsules[index], bytes, { mode: 0o600 });
      }
      fs.writeFileSync(intent, exportExploratoryV3RecoveryIntent({ expectedCohortRef: fixture.expectedCohortRef }));
      fs.writeFileSync(keyRef, canonical(fixture.candidate.claimedPublicKeyRef));
      const backup = await exportExploratoryV3ExternalRecipientKey({
        provider: await createExploratoryV3NodeRecoveryProvider(), recipient: fixture.candidate, passphrase: secret,
      });
      try { fs.writeFileSync(keyBackup, backup, { mode: 0o600 }); } finally { backup.fill(0); }
    } finally { fixture.dispose(); }
  });

  after(() => {
    secret.fill(0);
    fs.rmSync(root, { recursive: true, force: true });
  });

  function launch(verb, config, { measure = false } = {}) {
    const configPath = path.join(root, `config-${++configSequence}.json`);
    fs.writeFileSync(configPath, canonical(config), { mode: 0o600 });
    const usagePath = path.join(root, `rss-${configSequence}`);
    let args = ['-p', policy, reader, verb, configPath];
    let exe = '/usr/bin/sandbox-exec';
    if (measure) {
      args = ['-l', '-o', usagePath, exe, ...args];
      exe = '/usr/bin/time';
    }
    const child = spawn(exe, args, { cwd: childHome, env: { HOME: childHome, PATH: '/usr/bin:/bin' },
      stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
    child.stdio[3].on('error', e => { if (e.code !== 'EPIPE' && e.code !== 'ECONNRESET') throw e; });
    child.stdio[3].end(config.keyBackup?.length ? Buffer.concat([secret, Buffer.from('\n')]) : undefined);
    let stdout = '', stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    const done = new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, signal) => {
        try {
          const match = measure && /^(\s*\d+)\s+maximum resident set size$/m.exec(fs.readFileSync(usagePath, 'utf8'));
          resolve({ code, signal, result: stdout.trim() ? JSON.parse(stdout) : null,
            stderr, peakRssBytes: match ? Number(match[1]) : undefined });
        } catch (error) { reject(error); }
      });
    });
    return { child, done };
  }

  const config = (selected, extra) => ({ capsules: selected, intent, keyBackup, keyRef, ...extra });
  const listStages = () => fs.readdirSync(outputDirectory).filter(name => name.startsWith('.qv-v3-transaction-'));
  const clean = namespace => launch('clean-orphan', { directory: outputDirectory, namespace }).done;

  test('large profile cold-restores audit capsules above the ordinary per-input ceiling', async t => {
    const qvrpByteLength = 36 * 1024 * 1024;
    const fixture = await buildV3M2RecoveryFixture({ qvrpByteLength, archiveStateProfileId: V3_PERSONAL_INVENTORY_PROFILE_ID,
      listInventory: true });
    const selected = [], pin = path.join(root, 'large-audit-pin');
    try {
      // The synthetic outer uses the published QVCT prefix and an exact u64 inner length.
      // This fixture is independent of the product's bounded QVCT writer.
      const corpus = path.join(sourceTree, 'docs/schema/corpus/v3/m2/deep-archive/positive-0.qvct');
      const header = fs.readFileSync(corpus).subarray(0, 16);
      for (const index of [0, 2]) {
        const inner = fixture.capsules[index], file = path.join(root, `large-audit-${index}.qvct`);
        header.writeBigUInt64BE(BigInt(inner.length), 8);
        fs.writeFileSync(file, header, { mode: 0o600 });
        fs.appendFileSync(file, inner);
        assert.ok(fs.statSync(file).size > 17 * 1024 * 1024);
        selected.push(file);
      }
      fs.writeFileSync(pin, exportExploratoryV3RecoveryIntent({ expectedCohortRef: fixture.expectedCohortRef,
        expectedArchiveStateProfileId: V3_PERSONAL_INVENTORY_PROFILE_ID }));
      const audit = { capsules: selected, intent: pin };
      const ordinaryAudit = await launch('audit', audit).done;
      assert.equal(ordinaryAudit.code, 0);
      assert.deepEqual(ordinaryAudit.result.inputs.map(item => item.status), ['unreadable', 'unreadable']);
      const largeAudit = await launch('audit', { ...audit, resourceProfile: 'large' }).done;
      assert.equal(largeAudit.code, 0, JSON.stringify(largeAudit));
      assert.equal(largeAudit.result.pinMatched, true);
      assert.deepEqual(largeAudit.result.cohorts[0].present, [0, 2]);
      assert.equal(largeAudit.result.cohorts[0].inventory, 'listed');
      const corrupt = path.join(root, 'audit-corrupt-tail');
      fs.copyFileSync(selected[0], corrupt);
      const fd = fs.openSync(corrupt, 'r+');
      try {
        const byte = Buffer.alloc(1), offset = fs.fstatSync(fd).size - 1;
        fs.readSync(fd, byte, 0, 1, offset); byte[0] ^= 1;
        fs.writeSync(fd, byte, 0, 1, offset);
      } finally { fs.closeSync(fd); }
      const other = path.join(root, 'other-public-cohort.qvct');
      fs.copyFileSync(path.join(sourceTree, 'docs/schema/corpus/v3/m2/personal-threshold/positive-0.qvct'), other);
      const inputs = [corrupt, selected[1], path.join(root, 'absent-audit-file'), capsules[0], selected[1], other];
      const mixed = await launch('audit', { ...audit, capsules: inputs, resourceProfile: 'large' }).done;
      assert.deepEqual(mixed.result.inputs.map(item => item.status), ['invalid', 'authentic', 'unreadable', 'sealed', 'authentic', 'authentic']);
      assert.deepEqual(mixed.result.cohorts[0].repeated, [2]);
      assert.deepEqual(mixed.result.cohorts.map(c => c.pinned), [true, false]);
      assert.doesNotMatch(JSON.stringify(mixed.result), /[0-9a-f]{32}|qvct|qvcs|\//u);
      const oversized = path.join(root, 'audit-over-cap');
      fs.writeFileSync(oversized, ''); fs.truncateSync(oversized, 1_073_768_069);
      const over = await launch('audit', { capsules: [selected[1], oversized], resourceProfile: 'large' }).done;
      assert.equal(over.code, 1);
      assert.equal(over.result.error, 'resource-limit');
      for (const options of [{ keyBackup: [] }, { output }, { resourceProfile: 'future' }]) {
        const denied = await launch('audit', { ...audit, resourceProfile: 'large', ...options }).done;
        assert.equal(denied.code, 1); assert.equal(denied.result.error, 'invalid-configuration');
      }
      const request = { capsules: selected, intent: pin, output, keyRef: [], keyBackup: [] };
      const overRestore = await launch('restore', { ...request, capsules: [selected[0], oversized], resourceProfile: 'large' }).done;
      assert.equal(overRestore.code, 1);
      assert.equal(overRestore.result.error, 'resource-limit');
      assert.equal(fs.existsSync(output), false);
      const refused = await launch('restore', request).done;
      assert.equal(refused.code, 1);
      assert.equal(fs.existsSync(output), false);
      const restored = await launch('restore', { ...request, resourceProfile: 'large' }, { measure: true }).done;
      assert.equal(restored.code, 0, JSON.stringify(restored));
      assert.equal(restored.result.publication.cleanup, 'complete');
      assert.equal(digest(fs.readFileSync(output)), digest(fixture.expectedEntry));
      t.diagnostic(`QVPL=${fixture.payloadFrameByteLength}, QVRP=${qvrpByteLength}, capsules=${selected.map(f => fs.statSync(f).size)}, peak RSS=${restored.peakRssBytes}`);
      fs.unlinkSync(output);
      assert.deepEqual(fs.readdirSync(outputDirectory), []);
    } finally {
      for (const capsule of fixture.capsules) capsule.fill(0);
      fixture.expectedEntry.fill(0);
    }
  });

  test('all three maximum-file pairs cold-restore through the packaged reader with measured RSS', async t => {
    for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
      const result = await launch('restore', config([capsules[a], capsules[b]], { output }), { measure: true }).done;
      assert.equal(result.code, 0, JSON.stringify(result));
      assert.equal(result.result.publication.pathConfirmed, true);
      assert.equal(result.result.publication.cleanup, 'complete');
      assert.deepEqual(result.result.inputs, ['opened', 'opened']);
      assert.equal(fs.statSync(output).size, expectedBytes);
      assert.equal(digest(fs.readFileSync(output)), expectedHash);
      t.diagnostic(`pair=${a + 1},${b + 1} entryBytes=${expectedBytes} peakRssBytes=${result.peakRssBytes}`);
      // Whole-process regression threshold on the already listed macOS arm64 runtime.
      assert.ok(result.peakRssBytes > 0 && result.peakRssBytes <= 256 * 1024 * 1024, `peak RSS ${result.peakRssBytes} bytes`);
      fs.unlinkSync(output);
      assert.deepEqual(fs.readdirSync(outputDirectory), []);
    }
    const verified = await launch('verify', config(capsules), { measure: true }).done;
    assert.equal(verified.code, 0, JSON.stringify(verified));
    assert.deepEqual(verified.result.inputs, ['opened', 'opened', 'opened']);
    t.diagnostic(`all-three verify peakRssBytes=${verified.peakRssBytes}`);
    assert.ok(verified.peakRssBytes > 0 && verified.peakRssBytes <= 256 * 1024 * 1024, `peak RSS ${verified.peakRssBytes} bytes`);
    assert.deepEqual(fs.readdirSync(childHome), []);
    const large = await launch('verify', config(capsules, { resourceProfile: 'large' })).done;
    assert.equal(large.code, 0, JSON.stringify(large));
    assert.deepEqual(large.result.inputs, ['opened', 'opened', 'opened']);
    assert.deepEqual(fs.readdirSync(childHome), []);
  });

  test('large transparent capsules restore cold using the independently selected pin and no key', async t => {
    const fixture = await buildV3M2RecoveryFixture({ qvrpByteLength: 8_388_608 });
    const transparent = [];
    try {
      for (const index of [0, 2]) {
        const { bytes } = await writeExploratoryV3Qvct({
          innerCapsuleBytes: fixture.capsules[index], digestProvider: fixture.digestProvider,
        });
        const file = path.join(root, `part-${index}.qvct`);
        try { fs.writeFileSync(file, bytes, { mode: 0o600 }); } finally { bytes.fill(0); }
        transparent.push(file);
      }
      // Both independently constructed fixtures describe the identical cohort.
      assert.deepEqual(fs.readFileSync(intent), Buffer.from(exportExploratoryV3RecoveryIntent({
        expectedCohortRef: fixture.expectedCohortRef,
      })));
    } finally {
      for (const inner of fixture.capsules) inner.fill(0);
      fixture.expectedEntry.fill(0);
    }
    const result = await launch('restore', { capsules: transparent, output, intent, keyRef: [], keyBackup: [] },
      { measure: true }).done;
    assert.equal(result.code, 0, JSON.stringify(result));
    assert.equal(result.result.publication.pathConfirmed, true);
    assert.equal(digest(fs.readFileSync(output)), expectedHash);
    t.diagnostic(`transparent parity pair peakRssBytes=${result.peakRssBytes}`);
    assert.ok(result.peakRssBytes > 0 && result.peakRssBytes <= 256 * 1024 * 1024, `peak RSS ${result.peakRssBytes} bytes`);
    fs.unlinkSync(output);
    assert.deepEqual(fs.readdirSync(outputDirectory), []);
  });

  test('maximum corpus refuses a foreign pin and a damaged last carrier record below threshold', async () => {
    const wrong = JSON.parse(fs.readFileSync(intent, 'utf8'));
    wrong.expectedCohortRef.digestValue = 'ab'.repeat(64);
    const wrongPath = path.join(root, 'other-pin');
    fs.writeFileSync(wrongPath, canonical(wrong));
    const damaged = path.join(root, 'damaged');
    fs.copyFileSync(capsules[1], damaged);
    const fd = fs.openSync(damaged, 'r+');
    try {
      const last = fs.fstatSync(fd).size - 1;
      const byte = Buffer.alloc(1);
      fs.readSync(fd, byte, 0, 1, last);
      byte[0] ^= 1;
      fs.writeSync(fd, byte, 0, 1, last);
    } finally { fs.closeSync(fd); }
    const foreign = await launch('restore', config(capsules.slice(0, 2), { intent: wrongPath, output })).done;
    assert.equal(foreign.code, 1, JSON.stringify(foreign));
    assert.equal(foreign.result.error, 'unanchored');
    assert.deepEqual(fs.readdirSync(outputDirectory), []);
    const refused = await launch('restore', config([capsules[0], damaged], { output })).done;
    assert.equal(refused.code, 1, JSON.stringify(refused));
    assert.equal(refused.result.error, 'locked-or-incomplete');
    assert.deepEqual(refused.result.inputs, ['opened', 'not-evaluated']);
    assert.deepEqual(fs.readdirSync(outputDirectory), []);
    // A GCM provider error is ambiguous even with an intact threshold already present.
    const withSpare = await launch('restore', config([capsules[0], capsules[2], damaged], { output })).done;
    assert.equal(withSpare.code, 1, JSON.stringify(withSpare));
    assert.equal(withSpare.result.error, 'locked-or-incomplete');
    assert.deepEqual(withSpare.result.inputs, ['opened', 'opened', 'not-evaluated']);
    assert.deepEqual(fs.readdirSync(outputDirectory), []);
    // An independently detectable public framing error can still be excluded.
    fs.truncateSync(damaged, 64);
    const framing = await launch('verify', config([capsules[0], damaged, capsules[2]])).done;
    assert.equal(framing.code, 0, JSON.stringify(framing));
    assert.deepEqual(framing.result.inputs, ['opened', 'format-invalid', 'opened']);
  });

  // Darwin lsof size and link-count fields only. The authenticated spool retains
  // an open unlinked descriptor; the final plaintext publication stage has a name.
  function unlinkedScratch(pid, stages) {
    const r = spawnSync('/usr/sbin/lsof', ['-nP', '-a', '-p', String(pid), '+L1', '-F', 'fstkn'],
      { encoding: 'utf8', timeout: 3000 });
    if (r.error) throw r.error;
    for (const record of r.stdout.split(/^f/m).slice(1)) {
      const size = Number(/^s(\d+)$/m.exec(record)?.[1]);
      const name = /^n([^\n]+)$/m.exec(record)?.[1];
      if (/^k0$/m.test(record) && /^tREG$/m.test(record) && size > 16
        && stages.some(stage => name?.startsWith(path.join(outputDirectory, stage) + '/'))) return size;
    }
    return 0;
  }

  async function stopInStage(phase, signal, t) {
    const { child, done } = launch('restore', config(capsules.slice(0, 2), { output }));
    let stopped = false, sentAt;
    try {
      const deadline = Date.now() + 120_000;
      while (Date.now() < deadline && child.exitCode === null && child.signalCode === null) {
        const stages = listStages();
        const named = stages.find(name => (fs.statSync(path.join(outputDirectory, name, 'output'),
          { throwIfNoEntry: false })?.size ?? 0) > 0);
        if (phase === 'scratch' ? stages.length && !named : named) {
          child.kill('SIGSTOP');
          const size = phase === 'scratch' ? unlinkedScratch(child.pid, stages) : 0;
          if ((phase === 'scratch' && size > 0) || (phase === 'publication' && fs.existsSync(path.join(outputDirectory, named, 'output')))) {
            stopped = true;
            assert.equal(fs.existsSync(output), false);
            t.diagnostic(`${signal} during ${phase}: unlinkedScratchBytes=${size}, namespaceCount=${stages.length}`);
            if (signal === 'SIGKILL') {
              const active = await clean(named ?? stages[0]);
              assert.deepEqual([active.code, active.result?.error], [1, 'orphan-refused']);
            }
            sentAt = Date.now();
            child.kill(signal);
            if (signal !== 'SIGKILL') child.kill('SIGCONT');
            break;
          }
          child.kill('SIGCONT');
        }
        await delay(5);
      }
      assert.ok(stopped, `no live ${phase} observed before the reader exited`);
      let timeout;
      const exitDeadline = new Promise((_, reject) => {
        timeout = setTimeout(() => reject(new Error(`reader failed to exit within 10 seconds of ${signal}`)), 10_000);
      });
      let result;
      try { result = await Promise.race([done, exitDeadline]); } finally { clearTimeout(timeout); }
      t.diagnostic(`${signal} during ${phase}: timeToExitMs=${Date.now() - sentAt}`);
      if (signal === 'SIGKILL') {
        assert.equal(result.signal, 'SIGKILL');
        assert.equal(fs.existsSync(output), false);
        const orphans = listStages();
        assert.ok(orphans.length > 0);
        let plaintextStages = 0;
        for (const name of orphans) {
          const dir = path.join(outputDirectory, name);
          const entries = fs.readdirSync(dir);
          if (entries.length) {
            assert.equal(phase, 'publication', 'unlinked scratch left a named file');
            assert.deepEqual(entries, ['output']);
            const staged = path.join(dir, 'output'), size = fs.statSync(staged).size;
            assert.ok(size > 0 && size <= expectedBytes);
            // Inspect the interrupted private staging file before invoking the orphan cleaner.
            const fd = fs.openSync(staged, 'r'), sample = Buffer.alloc(Math.min(size, 64));
            try { assert.equal(fs.readSync(fd, sample), sample.length); } finally { fs.closeSync(fd); }
            assert.ok(sample.every(byte => byte === 0x5a));
            t.diagnostic(`post-kill private plaintext stage bytes=${size}`);
            plaintextStages++;
          }
          const removed = await clean(name);
          assert.equal(removed.code, 0, JSON.stringify(removed));
          assert.equal(removed.result.cleanup, 'complete');
        }
        assert.equal(plaintextStages, phase === 'publication' ? 1 : 0);
      } else {
        assert.equal(result.code, 1, JSON.stringify(result));
        assert.equal(result.result.error, 'cancelled');
      }
      assert.deepEqual(fs.readdirSync(outputDirectory), []);
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      await done;
    }
  }

  test('cancel, crash and clean a real large recovery before publication', async t => {
    await stopInStage('scratch', 'SIGTERM', t);
    await stopInStage('scratch', 'SIGKILL', t);
    await stopInStage('publication', 'SIGTERM', t);
    await stopInStage('publication', 'SIGKILL', t);
    const retry = await launch('restore', config(capsules.slice(0, 2), { output })).done;
    assert.equal(retry.code, 0, JSON.stringify(retry));
    assert.equal(retry.result.publication.pathConfirmed, true);
    assert.equal(digest(fs.readFileSync(output)), expectedHash);
    fs.unlinkSync(output);
    assert.deepEqual(fs.readdirSync(outputDirectory), []);
  });
}
