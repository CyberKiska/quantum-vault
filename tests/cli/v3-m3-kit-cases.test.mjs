import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';

// Platform suite: the shared kit cases (created by tests/helpers/v3-kit-case-export.mjs and committed in the
// companion) through the built reader. The companion's v3_kit_cases.rs asserts the same table on the same files;
// every expectation comes from the contract, never from running either reader.
const qualify = process.env.QV_M3_QUALIFY === '1';
const recoveryOnly = process.env.QV_M3_ACK_UNQUALIFIED_RECOVERY === '1';
if (qualify && recoveryOnly) throw new Error('choose qualification or acknowledged recovery');
if (!qualify && !recoveryOnly) {
  test('shared kit recovery is explicitly invoked', { skip: 'set QV_M3_QUALIFY=1 or QV_M3_ACK_UNQUALIFIED_RECOVERY=1' }, () => {});
} else {
const reader = process.env.QV_M3_READER;
if (!reader) throw new Error('QV_M3_READER must name a freshly built offline reader');
const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const rustRoot = process.env.QV_M2_RUST_ROOT ?? path.resolve(repository, '..', 'qv-cli');
const shared = path.join(rustRoot, 'crates/qvault-cli/tests/data/v3-kit-cases');
if (!fs.existsSync(path.join(shared, 'README.md'))) throw new Error(`the shared kit cases are missing: ${shared}`);
const SECRET = '0123456789abcdef'.repeat(4);
const root = fs.mkdtempSync('/private/tmp/qv-m3-kit-cases-');
const home = path.join(root, 'fresh-home'); fs.mkdirSync(home, { mode: 0o700 });
const cases = path.join(root, 'cases');
const cli = createReaderCli({ reader, cwd: root, home, coldPolicy: '' });
let serial = 0;
const config = (value) => {
  const p = path.join(root, `config-${(serial += 1)}.json`);
  fs.writeFileSync(p, canonical(recoveryOnly ? { ...value, acknowledgeUnqualifiedEnvironment: true } : value));
  return p;
};
const secretsFor = (count) => Buffer.from(Array.from({ length: count }, () => SECRET).join('\n'));
const entry = Buffer.alloc(4096, 0x5a);
fs.mkdirSync(path.join(root, 'restore'), { mode: 0o700 });

const file = (...parts) => path.join(cases, ...parts);
const kits = {
  owner: { capsules: [1, 2, 3].map((i) => file('owner', `capsule-${i}.qvcs`)), keys: [file('owner', 'key.p8')],
    refs: [file('owner', 'key.p8.public-ref.json')], pin: file('owner', 'pin.json') },
  custodian: { capsules: [1, 2, 3].map((i) => file('custodian', `capsule-${i}.qvcs`)),
    keys: [1, 2, 3].map((i) => file('custodian', `key-${i}.p8`)), refs: [1, 2, 3].map((i) => file('custodian', `key-${i}.p8.public-ref.json`)),
    pin: file('custodian', 'pin.json') },
  transparent: { capsules: [1, 2, 3].map((i) => file('transparent', `capsule-${i}.qvct`)), keys: [], refs: [], pin: file('transparent', 'pin.json') },
};

// `keys` are indexes into the kit's keys; the secrets reach the reader on fd 3, one line per key.
const verify = (kit, capsules, keys, pin = kit.pin) => cli('verify', config({ capsules, intent: pin,
  keyBackup: keys.map((i) => kit.keys[i]), keyRef: keys.map((i) => kit.refs[i]) }), { secret: secretsFor(keys.length) });
const recover = async (kit, name, capsules, keys, pin = kit.pin) => {
  const output = path.join(root, 'restore', name);
  const run = await cli('recover', config({ capsules, intent: pin, keyBackup: keys.map((i) => kit.keys[i]),
    keyRef: keys.map((i) => kit.refs[i]), output }), { secret: secretsFor(keys.length) });
  return { run, output };
};
const restoredEntry = async (kit, name, capsules, keys) => {
  const { run, output } = await recover(kit, name, capsules, keys);
  assert.equal(run.code, 0, `${name}: ${JSON.stringify(run)}`);
  assert.deepEqual(fs.readFileSync(output), entry, name);
  return run.result.inputs;
};

before(() => { fs.cpSync(shared, cases, { recursive: true }); });
after(() => fs.rmSync(root, { recursive: true, force: true }));

test('the shared files are the documented kits', () => {
  assert.deepEqual(fs.readFileSync(file('entry.bin')), entry);
  for (const kit of Object.values(kits)) for (const p of [...kit.capsules, ...kit.keys, ...kit.refs, kit.pin]) assert.ok(fs.statSync(p).isFile(), p);
});

test('any two capsules of the owner kit recover the entry, and verify agrees', async () => {
  const kit = kits.owner;
  for (const [name, picks] of [['12', [0, 1]], ['13', [0, 2]], ['23', [1, 2]], ['21', [1, 0]], ['123', [0, 1, 2]]]) {
    assert.deepEqual(await restoredEntry(kit, `owner-${name}`, picks.map((i) => kit.capsules[i]), [0]), picks.map(() => 'opened'), name);
    const drill = await verify(kit, picks.map((i) => kit.capsules[i]), [0]);
    assert.equal(drill.code, 0, JSON.stringify(drill));
    assert.equal(drill.result.recoverable, true);
  }
});

test('a flipped capsule is excluded and a byte-identical copy counts once', async () => {
  const kit = kits.owner;
  assert.deepEqual(await restoredEntry(kit, 'flipped', [kit.capsules[0], kit.capsules[1], file('owner', 'capsule-3-flipped.qvcs')], [0]),
    ['opened', 'opened', 'locked-or-corrupt']);
  const copy = path.join(root, 'copy-of-1.qvcs');
  fs.copyFileSync(kit.capsules[0], copy);
  assert.deepEqual(await restoredEntry(kit, 'copy', [kit.capsules[0], copy, kit.capsules[1]], [0]), ['opened', 'duplicate', 'opened']);
  const drill = await verify(kit, [kit.capsules[0], copy], [0]);
  assert.equal(drill.code, 1);
  assert.deepEqual([drill.result.recoverable, drill.result.error, drill.result.inputs], [false, 'locked-or-incomplete', ['opened', 'duplicate']]);
});

test('unreadable, non-V3 and repeated inputs are excluded, not refused', async () => {
  const kit = kits.owner, [one, two, three] = kit.capsules;
  // Each case works in a fresh scratch directory; `edit` turns a copy of capsule 3 into the case's input.
  const scratch = () => fs.mkdtempSync(path.join(root, 'exclusion-'));
  const input = (name, edit) => {
    const file = path.join(scratch(), name);
    fs.writeFileSync(file, edit(Buffer.from(fs.readFileSync(three)))); return file;
  };
  const flipMagic = (bytes) => { bytes[0] ^= 0x01; return bytes; };
  assert.deepEqual(await restoredEntry(kit, 'exclusion-magic', [one, two, input('magic.qvcs', flipMagic)], [0]), ['opened', 'opened', 'unsupported']);
  assert.deepEqual(await restoredEntry(kit, 'exclusion-empty', [one, two, input('empty.qvcs', () => Buffer.alloc(0))], [0]), ['opened', 'opened', 'unsupported']);
  assert.deepEqual(await restoredEntry(kit, 'exclusion-missing', [one, two, path.join(scratch(), 'missing.qvcs')], [0]), ['opened', 'opened', 'unreadable']);
  // The superuser reads a mode 000 file; there is then nothing to show.
  const locked = input('locked.qvcs', (bytes) => bytes);
  fs.chmodSync(locked, 0o000);
  if (process.geteuid() !== 0) {
    assert.deepEqual(await restoredEntry(kit, 'exclusion-locked', [one, two, locked], [0]), ['opened', 'opened', 'unreadable']);
  }
  // The same file supplied twice is one capsule, whatever the position.
  assert.deepEqual(await restoredEntry(kit, 'exclusion-same-file', [one, one, two], [0]), ['opened', 'duplicate', 'opened']);
  const drill = await verify(kit, [one, input('magic.qvcs', flipMagic), input('short.qvcs', (bytes) => bytes.subarray(0, 100))], [0]);
  assert.equal(drill.code, 1);
  assert.deepEqual([drill.result.recoverable, drill.result.error, drill.result.inputs],
    [false, 'locked-or-incomplete', ['opened', 'unsupported', 'format-invalid']]);
});

test('custodian capsules recover with their own keys; one capsule alone only confirms', async () => {
  const kit = kits.custodian;
  for (const [name, picks] of [['12', [0, 1]], ['13', [0, 2]], ['23', [1, 2]]]) {
    assert.deepEqual(await restoredEntry(kit, `custodian-${name}`, picks.map((i) => kit.capsules[i]), picks), ['opened', 'opened'], name);
  }
  assert.deepEqual(await restoredEntry(kit, 'custodian-all-capsules', kit.capsules, [0, 1]), ['opened', 'opened', 'locked-or-corrupt']);
  const alone = await verify(kit, [kit.capsules[0]], [0]);
  assert.equal(alone.code, 1);
  assert.deepEqual([alone.result.recoverable, alone.result.inputs], [false, ['opened']]);
  const other = await verify(kit, [kit.capsules[1]], [0]);
  assert.deepEqual(other.result.inputs, ['locked-or-corrupt']);
});

test('any two transparent capsules recover the entry without a key', async () => {
  const kit = kits.transparent;
  for (const [name, picks] of [['12', [0, 1]], ['13', [0, 2]], ['23', [1, 2]], ['123', [0, 1, 2]]]) {
    assert.deepEqual(await restoredEntry(kit, `transparent-${name}`, picks.map((i) => kit.capsules[i]), []), picks.map(() => 'opened'), name);
  }
  const drill = await verify(kit, [kit.capsules[0], kit.capsules[2]], []);
  assert.equal(drill.code, 0, JSON.stringify(drill));
});

test('the pin of another kit is unanchored for every case', async () => {
  for (const [name, kit, keys, pin] of [['owner', kits.owner, [0], kits.custodian.pin], ['custodian', kits.custodian, [0, 1], kits.owner.pin],
    ['transparent', kits.transparent, [], kits.owner.pin]]) {
    const drill = await verify(kit, [kit.capsules[0], kit.capsules[1]], keys, pin);
    assert.equal(drill.code, 1, name);
    assert.deepEqual([drill.result.error, drill.result.inputs], ['unanchored', ['opened', 'opened']], name);
  }
  const dir = fs.mkdtempSync(path.join(root, 'restore', 'wrong-pin-'));
  const occupied = path.join(dir, 'occupied');
  const sentinel = Buffer.from('keep the existing output');
  fs.writeFileSync(occupied, sentinel, { flag: 'wx' });
  // A stage created and removed during refusal would still update the directory.
  fs.utimesSync(dir, 1_600_000_000, 1_600_000_000);
  const directoryMtime = fs.statSync(dir, { bigint: true }).mtimeNs;
  for (const name of ['absent', 'occupied']) {
    const target = path.relative(path.join(root, 'restore'), path.join(dir, name));
    const { run } = await recover(kits.owner, target, kits.owner.capsules.slice(0, 2), [0], kits.custodian.pin);
    assert.equal(run.code, 1);
    assert.equal(run.result.error, 'unanchored');
    assert.deepEqual(fs.readdirSync(dir), ['occupied']);
    assert.equal(fs.statSync(dir, { bigint: true }).mtimeNs, directoryMtime);
    assert.deepEqual(fs.readFileSync(occupied), sentinel);
  }
});

}
