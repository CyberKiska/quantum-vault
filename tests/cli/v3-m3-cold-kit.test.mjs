import { createV3StreamedKit } from '../../src/core/cli/lib/v3-node-streamed-transparent-kit.js';
import { captureV3KitCreationSource, openV3CreatorSourceFile } from '../../src/core/cli/lib/v3-node-creator-source.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { before, after, test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3ArchiveKit } from '../../src/core/cli/lib/v3-node-kit-transaction.js';
import { checkExploratoryV3PreservedReader } from '../../src/core/cli/lib/v3-offline-reader.js';
import { loadExploratoryV3PosixAdapter } from '../../src/core/cli/lib/v3-node-file-transaction.js';
import { exportExploratoryV3ExternalRecipientKey } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { V3_EXTERNAL_BACKUP_BYTES } from '../../src/core/crypto/v3/recipient-keys/external-backup.js';
import { buildV3M3RecipientFixture } from '../helpers/v3-m3-recipient-fixture.mjs';

if (process.env.QV_M3_QUALIFY !== '1') {
  test('M3 platform qualification is explicitly invoked', { skip: 'set QV_M3_QUALIFY=1 with the exact offline toolchain' }, () => {});
} else {
const reader = process.env.QV_M3_READER;
if (!reader) throw new Error('QV_M3_READER must name a freshly built offline reader');
const root = fs.mkdtempSync('/private/tmp/qv-m3-kit-');
const freshHome = path.join(root, 'fresh-home'); fs.mkdirSync(freshHome, { mode: 0o700 });
const original = path.join(root, 'original-machine'); fs.mkdirSync(original, { mode: 0o700 });
const coldPolicy = `(version 1)(allow default)(deny network*)
      (deny file-read* (subpath "/Users") (subpath "/opt")
        (subpath ${JSON.stringify(original)}))`;

// Public synthetic value in the required generated-secret format; never a real secret.
const passphrase = new TextEncoder().encode('0123456789abcdef'.repeat(4));
const source = new Uint8Array(65536).fill(0x7b);
const expectedDigest = createHash('sha3-512').update(source).digest('hex');
let provider, adapter, preservedReader, backup, recipientRef;
const dirs = (name) => {
  const r = path.join(root, name); fs.mkdirSync(r, { mode: 0o700 });
  for (const p of ['capsules', 'key', 'pin-a', 'pin-b', 'restore']) fs.mkdirSync(path.join(r, p), { mode: 0o700 });
  return { r, capsuleDirectory: path.join(r, 'capsules'), keyBackupPath: path.join(r, 'key', 'key.p8'),
    pinPaths: [path.join(r, 'pin-a', 'intent.json'), path.join(r, 'pin-b', 'intent.json')] };
};
const options = (d) => ({ sourceBytes: source, provider, adapter, recipientBackup: backup,
  recipientRef, passphrase, ...d, acknowledgeIndependentRetention: true, preservedReader });
const writeConfig = (name, value) => { const p = path.join(root, name); fs.writeFileSync(p, canonical(value)); return p; };
async function cli(command, config, { cold = false, secret = passphrase, entry, nodeArgs = [] } = {}) {
  const args = [...(Array.isArray(command) ? command : [command]), ...(command === 'probe' ? [] : [config])];
  let exe = path.join(reader, entry ? 'node' : 'qv'), argv = entry ? [...nodeArgs, entry, ...args] : args;
  if (cold) {
    // Deny network and all reads of original installation/repository data. The
    // bundled reader has no test helper imports or retained original key seed.
    argv = ['-p', coldPolicy, exe, ...argv]; exe = '/usr/bin/sandbox-exec';
  }
  const child = spawn(exe, argv, { cwd: root, env: { HOME: freshHome, PATH: '/usr/bin:/bin', OPENSSL_CONF: '/dev/null' },
    stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  child.stdout.on('data', (b) => { stdout += b; }); child.stderr.on('data', (b) => { stderr += b; });
  child.stdio[3].on('error', () => {}); child.stdio[3].end(Buffer.concat([secret, Buffer.from('\n')]));
  const [code, terminationSignal] = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', (...status) => resolve(status)); });
  return { code, terminationSignal, stderr, result: stdout.trim() ? JSON.parse(stdout.trim()) : null };
}
before(async () => {
  provider = await createExploratoryV3NodeRecoveryProvider();
  adapter = loadExploratoryV3PosixAdapter(path.join(reader, 'v3-posix.node'));
  preservedReader = await checkExploratoryV3PreservedReader(reader);
  const fixture = await buildV3M3RecipientFixture(provider);
  try {
    recipientRef = fixture.candidate.claimedPublicKeyRef;
    backup = await exportExploratoryV3ExternalRecipientKey({ provider, recipient: fixture.candidate, passphrase });
  } finally { fixture.dispose(); }
});
after(() => fs.rmSync(root, { recursive: true, force: true }));

test('source replacement after self-check prevents the first archive kit output', async () => {
  const d = dirs('source-changed');
  const filePath = path.join(d.r, 'entry.bin');
  fs.writeFileSync(filePath, source);
  const capture = await captureV3KitCreationSource({ adapter, filePath });
  try {
    const result = await createExploratoryV3ArchiveKit({ ...options(d), sourceBytes: capture.bytes,
      revalidateSource: capture.revalidate, testOnlyFault(at) {
        if (at === 'self-checked') {
          fs.renameSync(filePath, filePath + '.initial');
          fs.writeFileSync(filePath, source);
        }
      } });
    assert.equal(result.errorCode, 'kit-incomplete');
    assert.deepEqual(result.outputs, []);
    assert.deepEqual(fs.readdirSync(d.capsuleDirectory), []);
  } finally { capture.close(); }
});

test('cold sandbox rejects original-runtime reads and loopback networking', async () => {
  const code = `import fs from 'node:fs'; import net from 'node:net';
    try { fs.openSync(${JSON.stringify(process.execPath)}, 'r'); process.exit(9); }
    catch (error) { if (!['EACCES','EPERM'].includes(error.code)) process.exit(8); }
    const server = net.createServer();
    server.on('error', (error) => { if (!['EACCES','EPERM'].includes(error.code)) process.exit(7);
      console.log('original-runtime-denied network-denied'); });
    server.listen(0, '127.0.0.1', () => { server.close(); process.exitCode = 6; });`;
  const child = spawn('/usr/bin/sandbox-exec', ['-p', coldPolicy, path.join(reader, 'node'),
    '--input-type=module', '-e', code], { cwd: freshHome, env: { HOME: freshHome, PATH: '/usr/bin:/bin' }, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '', error = '';
  child.stdout.on('data', (b) => { output += b; }); child.stderr.on('data', (b) => { error += b; });
  const status = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', resolve); });
  assert.equal(status, 0, error); assert.equal(output.trim(), 'original-runtime-denied network-denied');
});

test('large owner-key readback requires the exact protected ciphertext before opening', async () => {
  const d = dirs('large-owner-ciphertext'), file = path.join(d.r, 'input');
  fs.writeFileSync(file, Buffer.alloc(32768, 0x54));
  const heldSource = openV3CreatorSourceFile({ adapter, filePath: file, maximum: 32768 });
  try {
    let different = false;
    const result = await createV3StreamedKit({ adapter, heldSource, makeProvider: () => provider, custody: 'owner-key',
      ownerKey: { outputPath: d.keyBackupPath, load: () => ({ backup: Uint8Array.from(backup), claimedPublicKeyRef: recipientRef,
        passphrase: Uint8Array.from(passphrase) }) }, capsuleDirectory: d.capsuleDirectory, pinPaths: d.pinPaths,
      acknowledgeIndependentRetention: true, preservedReader, testOnlyFault(phase) {
        if (phase === 'after-protected-key') {
          different = !fs.readFileSync(d.keyBackupPath).equals(backup);
          fs.writeFileSync(d.keyBackupPath, backup);
        }
      } });
    assert.equal(different, true);
    assert.equal(result.kitComplete, false); assert.equal(result.errorCode, 'kit-incomplete');
    assert.equal(Object.hasOwn(result, 'keyBackupSha3_512'), false);
    assert.deepEqual(result.deliveryCheck.subsets, []); assert.ok(d.pinPaths.every(pin => !fs.existsSync(pin)));
  } finally { heldSource.close(); }
});

test('large owner-key creation reopens every delivered quorum with the retained backup', async () => {
  const d = dirs('large-owner'), source = Buffer.alloc(2_200_001, 0x97);
  const file = path.join(d.r, 'input'), key = path.join(d.r, 'original.p8'), ref = path.join(d.r, 'original-ref');
  fs.writeFileSync(file, source); fs.writeFileSync(key, backup); fs.writeFileSync(ref, canonical(recipientRef));
  const config = { acknowledgeIndependentRetention: true, capsuleDirectory: d.capsuleDirectory,
    keyBackup: key, keyBackupOutput: d.keyBackupPath, keyRef: ref, pinOutputs: d.pinPaths, source: file, resourceProfile: 'large' };
  const refused = await cli('create', writeConfig('large-owner-geometry.json', { ...config, threshold: 3, capsuleCount: 17, keyBackup: file + '.missing' }));
  assert.equal(refused.result.error, 'invalid-configuration');
  const created = await cli(['create', '--custody', 'owner-key'], writeConfig('large-owner.json', config));
  assert.equal(created.code, 0, JSON.stringify(created));
  const { outputs, kitComplete, deliveryCheck, custodyMode } = created.result;
  assert.equal(kitComplete, true); assert.equal(custodyMode, 'owner-key');
  assert.equal(created.result.keyBackupSha3_512, createHash('sha3-512').update(fs.readFileSync(d.keyBackupPath)).digest('hex'));
  assert.equal(outputs.length, 7); assert.deepEqual(deliveryCheck.subsets.map(row => row.recovered), [true, true, true]);
  assert.equal(deliveryCheck.fullSet, true);
  fs.unlinkSync(file); fs.unlinkSync(key); fs.unlinkSync(ref);
  const capsules = outputs.filter(o => o.kind === 'capsule').map(o => o.outputPath);
  const output = path.join(d.r, 'restore', 'entry');
  const read = await cli('restore', writeConfig('large-owner-recover.json', { capsules: [capsules[0], capsules[2]], intent: d.pinPaths[1],
    keyBackup: d.keyBackupPath, keyRef: d.keyBackupPath + '.public-ref.json', output, resourceProfile: 'large' }), { cold: true });
  assert.equal(read.code, 0, JSON.stringify(read)); assert.deepEqual(fs.readFileSync(output), source);
});

for (const threshold of [2, 3]) test(`large owner recovers each ${threshold}-of-4 subset and the full set`, async () => {
  const d = dirs('large-owner-four-' + threshold), input = Buffer.alloc(120_001, threshold);
  const source = path.join(d.r, 'source'), key = path.join(d.r, 'owner.p8'), ref = path.join(d.r, 'reference');
  fs.writeFileSync(source, input); fs.writeFileSync(key, backup); fs.writeFileSync(ref, canonical(recipientRef));
  const config = { acknowledgeIndependentRetention: true, threshold, capsuleCount: 4, capsuleDirectory: d.capsuleDirectory,
    keyBackup: key, keyBackupOutput: d.keyBackupPath, keyRef: ref, pinOutputs: d.pinPaths, source, resourceProfile: 'large' };
  const created = await cli('create', writeConfig('four-owner-' + threshold, config));
  assert.equal(created.code, 0, JSON.stringify(created));
  const checks = created.result.deliveryCheck;
  assert.equal(checks.subsets.length, threshold === 2 ? 6 : 4); assert.ok(checks.subsets.every(s => s.recovered));
  assert.equal(checks.fullSet, true); assert.equal(created.result.readback.byteIdentical, 4);
});

let good, goodResult, restoreConfig;
test('CLI creates seven read-back outputs; fresh offline process recovers after original machine loss', async () => {
  good = dirs('complete');
  fs.writeFileSync(path.join(original, 'key.p8'), backup);
  fs.writeFileSync(path.join(original, 'key-ref.json'), canonical(recipientRef));
  fs.writeFileSync(path.join(original, 'source.bin'), source);
  const creation = writeConfig('create.json', { acknowledgeIndependentRetention: true,
    capsuleDirectory: good.capsuleDirectory, keyBackup: path.join(original, 'key.p8'),
    keyBackupOutput: good.keyBackupPath, keyRef: path.join(original, 'key-ref.json'),
    pinOutputs: good.pinPaths, source: path.join(original, 'source.bin') });
  const created = await cli('create', creation);
  assert.equal(created.code, 0, JSON.stringify(created));
  goodResult = created.result;
  assert.equal(goodResult.kitComplete, true); assert.equal(goodResult.outputs.length, 7);
  assert.equal(goodResult.privateMetadata, 'minimal-default');
  assert.deepEqual(goodResult.deliveryCheck, { subsetSize: 2, cap: 35, cover: 'exhaustive', planned: 3, fullSet: true,
    subsets: [[0, 1], [0, 2], [1, 2]].map((capsules) => ({ capsules, recovered: true })) });
  const capsules = goodResult.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  assert.equal(new Set(capsules.map((p) => fs.readFileSync(p).toString('hex'))).size, 3);
  assert.ok(capsules.every((p) => /^[0-9a-f-]{36}\.qvcs$/.test(path.basename(p))));
  fs.rmSync(original, { recursive: true });
  restoreConfig = { capsules: capsules.slice(0, 2), intent: good.pinPaths[1], keyBackup: good.keyBackupPath,
    keyRef: `${good.keyBackupPath}.public-ref.json`, output: path.join(good.r, 'restore', 'recovered.bin') };
  const recovered = await cli('restore', writeConfig('recover.json', restoreConfig), { cold: true });
  assert.equal(recovered.code, 0, JSON.stringify(recovered));
  assert.equal(recovered.result.publication.visibility, 'committed');
  assert.deepEqual([recovered.result.environment, recovered.result.publication.durability, recovered.result.publication.pathConfirmed],
    ['qualified', 'full-sync-confirmed', true]);
  assert.deepEqual(recovered.result.inputs, ['opened', 'opened']);
  assert.equal(createHash('sha3-512').update(fs.readFileSync(restoreConfig.output)).digest('hex'), expectedDigest);
  assert.equal(fs.existsSync(original), false);
  assert.deepEqual(fs.readdirSync(freshHome), []);
  const retry = await cli('restore', writeConfig('retry.json', restoreConfig), { cold: true });
  assert.equal(retry.code, 1); assert.equal(retry.result.publication.visibility, 'not-committed');
  assert.equal(createHash('sha3-512').update(fs.readFileSync(restoreConfig.output)).digest('hex'), expectedDigest);
});

test('cold key/pin loss, wrong reference, corrupt/noncanonical/duplicate/oversized pin, insufficient capsules fail closed', async () => {
  // Each refusal names only a non-secret fact: the operator's own configuration
  // or the explicit input by role. Key- and content-dependent causes stay coarse.
  const unusable = (input) => ({ error: 'input-unusable', input });
  const variants = [[{ keyBackup: path.join(root, 'lost-key') }, unusable('keyBackup')],
    [{ intent: path.join(root, 'lost-pin') }, unusable('intent')],
    [{ capsules: restoreConfig.capsules.slice(0, 1) }, { error: 'invalid-configuration' }],
    [{ capsules: Array(17).fill(restoreConfig.capsules[0]) }, { error: 'invalid-configuration' }],
    [{ capsules: [restoreConfig.capsules[0], path.join(root, 'lost-capsule')] }, unusable('capsules')]];
  const wrongRef = path.join(root, 'wrong-key-reference.json');
  fs.writeFileSync(wrongRef, canonical({ ...recipientRef, digestValue: 'ab'.repeat(64) }));
  variants.push([{ keyRef: wrongRef }, { error: 'locked-or-incomplete' }]);
  const badRef = path.join(root, 'malformed-key-reference.json');
  fs.writeFileSync(badRef, canonical({ ...recipientRef, objectType: 'custody-cohort' }));
  variants.push([{ keyRef: badRef }, unusable('keyRef')]);
  const badKey = path.join(root, 'foreign-key.p8');
  fs.writeFileSync(badKey, Buffer.alloc(V3_EXTERNAL_BACKUP_BYTES, 0x30));
  variants.push([{ keyBackup: badKey }, unusable('keyBackup')]);
  const pin = fs.readFileSync(good.pinPaths[0]);
  for (const [name, bytes] of [['truncated', pin.subarray(0, 20)], ['noncanonical', Buffer.concat([pin, Buffer.from('\n')])],
    ['oversized', Buffer.alloc(4097)], ['duplicate', Buffer.from('{"expectedCohortRef":null,"expectedCohortRef":null}')]]) {
    const p = path.join(root, `${name}.json`); fs.writeFileSync(p, bytes); variants.push([{ intent: p }, unusable('intent')]);
  }
  for (const [index, [variant, expected]] of variants.entries()) {
    const output = path.join(good.r, 'restore', `negative-${index}`);
    const result = await cli('restore', writeConfig(`negative-${index}.json`, { ...restoreConfig, ...variant, output }), { cold: true });
    assert.equal(result.code, 1, JSON.stringify(result)); assert.equal(fs.existsSync(output), false);
    const { error, input } = result.result;
    assert.deepEqual(input === undefined ? { error } : { error, input }, expected, JSON.stringify(result));
    assert.equal(result.result.publication.visibility, 'not-committed');
  }
  // A secret in the wrong format is refused before key work; a well-formed wrong
  // secret is indistinguishable from any other locked input.
  for (const [secret, error] of [[new TextEncoder().encode('correct horse battery staple'), 'secret-input-invalid'],
    [new TextEncoder().encode('F'.repeat(64)), 'secret-input-invalid'],
    [new TextEncoder().encode('f'.repeat(64)), 'locked-or-incomplete']]) {
    const output = path.join(good.r, 'restore', `secret-${error}-${secret.length}-${secret[0]}`);
    const result = await cli('restore', writeConfig('secret.json', { ...restoreConfig, output }), { cold: true, secret });
    assert.equal(result.code, 1); assert.equal(result.result.error, error); assert.equal(fs.existsSync(output), false);
  }
  // The retired command name is unknown to the V3-only reader.
  const unknown = await cli('recover', writeConfig('unknown-command.json', restoreConfig), { cold: true });
  assert.equal(unknown.code, 1); assert.equal(unknown.result.error, 'invalid-configuration');
});

test('a damaged spare capsule is excluded by position; drill and inspection reveal no inner identifier', async () => {
  const capsules = goodResult.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  const damaged = path.join(good.r, 'damaged.qvcs'), truncated = path.join(good.r, 'truncated.qvcs');
  const bytes = fs.readFileSync(capsules[2]);
  fs.writeFileSync(truncated, bytes.subarray(0, bytes.length - 1));
  bytes[bytes.length >> 1] ^= 1; fs.writeFileSync(damaged, bytes);
  const output = path.join(good.r, 'restore', 'with-damaged-spare');
  const recovered = await cli('restore', writeConfig('damaged-spare.json',
    { ...restoreConfig, capsules: [capsules[0], damaged, capsules[1]], output }), { cold: true });
  assert.equal(recovered.code, 0, JSON.stringify(recovered));
  assert.deepEqual(recovered.result.inputs, ['opened', 'locked-or-corrupt', 'opened']);
  assert.equal(createHash('sha3-512').update(fs.readFileSync(output)).digest('hex'), expectedDigest);
  // A copy of a capsule is counted once: four inputs, up to twice the kit's three, are accepted.
  const copy = path.join(good.r, 'copy-of-first.qvcs'); fs.copyFileSync(capsules[0], copy);
  const copied = await cli('restore', writeConfig('with-copy.json', { ...restoreConfig,
    capsules: [capsules[0], copy, capsules[1], capsules[2]], output: path.join(good.r, 'restore', 'with-copy') }), { cold: true });
  assert.equal(copied.code, 0, JSON.stringify(copied));
  assert.deepEqual(copied.result.inputs, ['opened', 'duplicate', 'opened', 'opened']);
  const onlyCopies = await cli('restore', writeConfig('only-copies.json', { ...restoreConfig,
    capsules: [capsules[0], copy], output: path.join(good.r, 'restore', 'only-copies') }), { cold: true });
  assert.equal(onlyCopies.code, 1); assert.deepEqual(onlyCopies.result.inputs, ['opened', 'duplicate']);
  assert.equal(fs.existsSync(path.join(good.r, 'restore', 'only-copies')), false);
  // Exclusion never lowers the threshold: one intact capsule is still refused.
  const below = await cli('restore', writeConfig('below-threshold.json', { ...restoreConfig,
    capsules: [capsules[0], damaged, truncated], output: path.join(good.r, 'restore', 'below-threshold') }), { cold: true });
  assert.equal(below.code, 1);
  assert.deepEqual(below.result.inputs, ['opened', 'locked-or-corrupt', 'format-invalid']);
  assert.equal(below.result.error, 'locked-or-incomplete');
  assert.equal(fs.existsSync(path.join(good.r, 'restore', 'below-threshold')), false);

  const { output: unused, ...drillConfig } = restoreConfig;
  const before = fs.readdirSync(path.join(good.r, 'restore')).sort();
  const drill = await cli('verify', writeConfig('drill.json',
    { ...drillConfig, capsules: [capsules[0], capsules[1], damaged] }), { cold: true });
  assert.equal(drill.code, 0, JSON.stringify(drill));
  assert.deepEqual(drill.result, { status: 'exploratory-disabled', conformingBytesEnabled: false,
    productionEligible: false, environment: 'qualified', recoverable: true, inputs: ['opened', 'opened', 'locked-or-corrupt'] });
  assert.deepEqual(fs.readdirSync(path.join(good.r, 'restore')).sort(), before, 'a drill writes no plaintext');
  const failedDrill = await cli('verify', writeConfig('failed-drill.json',
    { ...drillConfig, capsules: [capsules[0], truncated] }), { cold: true });
  assert.equal(failedDrill.code, 1); assert.equal(failedDrill.result.recoverable, false);
  assert.deepEqual(failedDrill.result.inputs, ['opened', 'format-invalid']);

  const inspected = await cli('inspect', writeConfig('inspect.json', { artifacts: [capsules[0], capsules[1],
    good.pinPaths[0], truncated, path.join(root, 'absent')] }), { cold: true });
  assert.equal(inspected.code, 0, JSON.stringify(inspected));
  const sealed = { byteLength: 67228, carrier: 'qvcs', formatGeneration: 3, innerMetadata: 'hidden-until-opened',
    kind: 'sealed-capsule', paddedSizeClassId: 1, recipientKeyPrivacy: 'not-established', recordCount: 1,
    suiteId: 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1' };
  assert.deepEqual(inspected.result.artifacts, [sealed, sealed, { kind: 'unsupported' },
    { carrier: 'qvcs', kind: 'invalid', reason: 'format-invalid' }, { kind: 'unreadable' }]);
  const pin = JSON.parse(fs.readFileSync(good.pinPaths[0], 'utf8')).expectedCohortRef.digestValue;
  for (const shown of [inspected, drill, recovered, below].map((r) => JSON.stringify(r.result))) {
    assert.doesNotMatch(shown, /[0-9a-f]{32}/, 'no digest-sized identifier is printed');
    for (const hidden of [pin, recipientRef.digestValue, ...capsules.map((p) => path.basename(p, '.qvcs'))]) {
      assert.equal(shown.includes(hidden), false);
    }
  }
});

// A reader copy whose adapter reports another OS build: the real addon behind a
// directory shim, so every check still executes. Tests only; a shim never enters
// a built reader.
function readerReportingBuild(name, osBuild) {
  const dir = path.join(root, name); fs.mkdirSync(dir, { mode: 0o700 });
  fs.copyFileSync(path.join(reader, 'reader.mjs'), path.join(dir, 'reader.mjs'));
  fs.mkdirSync(path.join(dir, 'v3-posix.node'));
  fs.writeFileSync(path.join(dir, 'v3-posix.node', 'index.js'),
    `module.exports = { ...require(${JSON.stringify(path.join(reader, 'v3-posix.node'))}), osBuild: ${JSON.stringify(osBuild)} };\n`);
  return path.join(dir, 'reader.mjs');
}

test('an unqualified OS build never creates, provisions or probes, and recovers only on the invocation\'s own acknowledgement', async () => {
  const entry = readerReportingBuild('reader-unqualified-build', '99Z999');
  const refusal = { error: 'unsupported-environment', component: 'os-build', osBuild: '99Z999', environment: 'unqualified' };
  const shape = (r) => ({ error: r.result.error, component: r.result.component, osBuild: r.result.osBuild, environment: r.result.environment });
  const absent = path.join(root, 'absent-config.json');
  // Creation-grade commands refuse before any configuration is read, acknowledged or not.
  const acknowledgedCreate = writeConfig('create-acknowledged.json', { acknowledgeUnqualifiedEnvironment: true,
    acknowledgeIndependentRetention: true, capsuleDirectory: good.capsuleDirectory, keyBackup: good.keyBackupPath,
    keyBackupOutput: path.join(root, 'never.p8'), keyRef: `${good.keyBackupPath}.public-ref.json`,
    pinOutputs: good.pinPaths, source: path.join(root, 'never-source.bin') });
  for (const [command, config] of [['probe', absent], ['provision-key', absent], ['create', absent], ['create', acknowledgedCreate],
    [['create', '--custody', 'distinct-custodian'], absent], [['create', '--custody', 'transparent'], absent], ['rotate', absent]]) {
    const refused = await cli(command, config, { entry });
    assert.equal(refused.code, 1, `${command}: ${JSON.stringify(refused)}`);
    assert.deepEqual(shape(refused), refusal, command);
  }
  assert.equal(fs.existsSync(path.join(root, 'never.p8')), false);
  // Recovery commands refuse without the acknowledgement, before any input or secret is read.
  const output = path.join(good.r, 'restore', 'unqualified-unacknowledged');
  const configs = { restore: { ...restoreConfig, output }, verify: (({ output: _o, ...rest }) => rest)(restoreConfig),
    inspect: { artifacts: restoreConfig.capsules } };
  for (const [command, config] of Object.entries(configs)) {
    for (const extra of [{}, { acknowledgeUnqualifiedEnvironment: false }]) {
      const refused = await cli(command, writeConfig(`${command}-unacknowledged.json`, { ...config, ...extra }),
        { entry, cold: true, secret: new TextEncoder().encode('correct horse battery staple') });
      assert.equal(refused.code, 1, `${command}: ${JSON.stringify(refused)}`);
      assert.deepEqual(shape(refused), refusal, command);
    }
  }
  assert.equal(fs.existsSync(output), false);
  const malformed = await cli('restore', writeConfig('recover-bad-acknowledgement.json',
    { ...restoreConfig, output, acknowledgeUnqualifiedEnvironment: 'yes' }), { entry, cold: true });
  assert.deepEqual([malformed.code, malformed.result.error], [1, 'invalid-configuration']);
  // With the acknowledgement the same cryptographic path runs; only the claims differ.
  const recovered = await cli('restore', writeConfig('recover-acknowledged.json',
    { ...restoreConfig, output, acknowledgeUnqualifiedEnvironment: true }), { entry, cold: true });
  assert.equal(recovered.code, 0, JSON.stringify(recovered));
  assert.equal(recovered.result.environment, 'unqualified');
  assert.deepEqual([recovered.result.publication.visibility, recovered.result.publication.cleanup,
    recovered.result.publication.durability, recovered.result.publication.pathConfirmed],
  ['committed', 'complete', 'unqualified-environment', 'unqualified-environment']);
  assert.deepEqual(recovered.result.inputs, ['opened', 'opened']);
  assert.equal(createHash('sha3-512').update(fs.readFileSync(output)).digest('hex'), expectedDigest);
  const drill = await cli('verify', writeConfig('verify-acknowledged.json',
    { ...configs.verify, acknowledgeUnqualifiedEnvironment: true }), { entry, cold: true });
  assert.equal(drill.code, 0, JSON.stringify(drill));
  assert.deepEqual([drill.result.environment, drill.result.recoverable, drill.result.inputs], ['unqualified', true, ['opened', 'opened']]);
  const inspected = await cli('inspect', writeConfig('inspect-acknowledged.json',
    { ...configs.inspect, acknowledgeUnqualifiedEnvironment: true }), { entry, cold: true });
  assert.equal(inspected.code, 0, JSON.stringify(inspected));
  assert.equal(inspected.result.environment, 'unqualified');
  assert.deepEqual(inspected.result.artifacts.map((a) => a.kind), ['sealed-capsule', 'sealed-capsule']);
  // A wrong secret is still refused as before, and an existing output is still never replaced.
  const wrongSecret = await cli('restore', writeConfig('recover-acknowledged-wrong.json',
    { ...restoreConfig, output: path.join(good.r, 'restore', 'unqualified-wrong'), acknowledgeUnqualifiedEnvironment: true }),
  { entry, cold: true, secret: new TextEncoder().encode('f'.repeat(64)) });
  assert.deepEqual([wrongSecret.code, wrongSecret.result.error, wrongSecret.result.environment], [1, 'locked-or-incomplete', 'unqualified']);
  const again = await cli('restore', writeConfig('recover-acknowledged-again.json',
    { ...restoreConfig, output, acknowledgeUnqualifiedEnvironment: true }), { entry, cold: true });
  assert.equal(again.code, 1); assert.equal(again.result.publication.visibility, 'not-committed');
  // The acknowledgement is harmless where the build is qualified, and results say so.
  const qualified = await cli('verify', writeConfig('verify-qualified-acknowledged.json',
    { ...configs.verify, acknowledgeUnqualifiedEnvironment: true }), { cold: true });
  assert.deepEqual([qualified.code, qualified.result.environment, qualified.result.recoverable], [0, 'qualified', true]);
});

test('creation refuses an unqualified adapter before any work', async () => {
  const d = dirs('unqualified-create');
  await assert.rejects(createExploratoryV3ArchiveKit({ ...options(d), adapter: { ...adapter, osBuild: '99Z999' } }),
    /creation requires a qualified platform/);
  for (const directory of [d.capsuleDirectory, path.dirname(d.keyBackupPath), path.dirname(d.pinPaths[0])]) {
    assert.deepEqual(fs.readdirSync(directory), []);
  }
});

test('an unsupported environment is named by component before configuration, inputs or secret', async () => {
  const stub = (name, populate) => {
    const dir = path.join(root, name); fs.mkdirSync(dir, { mode: 0o700 });
    fs.copyFileSync(path.join(reader, 'reader.mjs'), path.join(dir, 'reader.mjs'));
    populate(dir);
    return path.join(dir, 'reader.mjs');
  };
  const withoutAdapter = stub('reader-without-adapter', (dir) =>
    fs.writeFileSync(path.join(dir, 'v3-posix.node'), 'not a native module'));
  // A runtime other than the exact Node/OpenSSL tuple: the real reader with a spoofed version.
  const spoof = path.join(root, 'spoof-version.cjs');
  fs.writeFileSync(spoof, "Object.defineProperty(process, 'version', { value: 'v24.20.1' });\n");
  for (const [entry, component, nodeArgs] of [[withoutAdapter, 'file-adapter', []],
    [path.join(reader, 'reader.mjs'), 'runtime', ['--require', spoof]]]) {
    for (const command of ['probe', 'restore', 'inspect']) {
      const refused = await cli(command, path.join(root, 'absent-config.json'), { entry, nodeArgs });
      assert.equal(refused.code, 1, JSON.stringify(refused));
      assert.deepEqual([refused.result.error, refused.result.component], ['unsupported-environment', component]);
    }
  }
});

test('provisioned key: generated, protected and read back, then used to create and cold-recover', async () => {
  const d = dirs('provisioned');
  const keyHome = path.join(d.r, 'owner-key'); fs.mkdirSync(keyHome, { mode: 0o700 });
  const keyPath = path.join(keyHome, 'key.p8'), refPath = `${keyPath}.public-ref.json`;
  const provision = writeConfig('provision.json', { keyBackupOutput: keyPath });
  const provisioned = await cli('provision-key', provision);
  assert.equal(provisioned.code, 0, JSON.stringify(provisioned));
  assert.equal(provisioned.result.keyProvisioned, true);
  assert.equal(provisioned.result.keyBackupSha3_512, createHash('sha3-512').update(fs.readFileSync(keyPath)).digest('hex'));
  assert.deepEqual(provisioned.result.outputs.map((o) => [o.kind, o.visibility, o.durability, o.cleanup]),
    [['protected-key', 'committed', 'full-sync-confirmed', 'complete'],
      ['public-key-reference', 'committed', 'full-sync-confirmed', 'complete'],
      ['public-key', 'committed', 'full-sync-confirmed', 'complete']]);
  assert.equal(fs.readFileSync(`${keyPath}.public-key.der`).length, 1590);
  const written = fs.readFileSync(keyPath);
  assert.equal(written.length, V3_EXTERNAL_BACKUP_BYTES);
  assert.notDeepEqual(JSON.parse(fs.readFileSync(refPath, 'utf8')), recipientRef, 'not the synthetic fixture key');
  // An existing key is never replaced, and a malformed secret provisions nothing.
  const again = await cli('provision-key', provision);
  assert.equal(again.code, 1); assert.equal(again.result.keyProvisioned, false);
  assert.equal(again.result.keyBackupSha3_512, undefined);
  assert.equal(Object.hasOwn(again.result, 'fingerprint'), false, 'no fingerprint for a key that was never stored');
  assert.equal(again.result.outputs[0].visibility, 'not-committed');
  assert.deepEqual(fs.readFileSync(keyPath), written);
  const weak = await cli('provision-key', writeConfig('provision-weak.json',
    { keyBackupOutput: path.join(keyHome, 'weak.p8') }), { secret: new TextEncoder().encode('correct horse battery staple') });
  assert.equal(weak.code, 1); assert.equal(weak.result.error, 'secret-input-invalid');
  assert.equal(fs.existsSync(path.join(keyHome, 'weak.p8')), false);

  fs.writeFileSync(path.join(d.r, 'source.bin'), source);
  const created = await cli('create', writeConfig('create-provisioned.json', { acknowledgeIndependentRetention: true,
    capsuleDirectory: d.capsuleDirectory, keyBackup: keyPath, keyBackupOutput: d.keyBackupPath, keyRef: refPath,
    pinOutputs: d.pinPaths, source: path.join(d.r, 'source.bin') }));
  assert.equal(created.code, 0, JSON.stringify(created));
  assert.equal(created.result.kitComplete, true);
  const capsules = created.result.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  fs.rmSync(path.join(d.r, 'source.bin')); fs.rmSync(keyHome, { recursive: true });
  const output = path.join(d.r, 'restore', 'recovered.bin');
  const recovered = await cli('restore', writeConfig('recover-provisioned.json', { capsules: capsules.slice(1),
    intent: d.pinPaths[0], keyBackup: d.keyBackupPath, keyRef: `${d.keyBackupPath}.public-ref.json`, output }), { cold: true });
  assert.equal(recovered.code, 0, JSON.stringify(recovered));
  assert.equal(createHash('sha3-512').update(fs.readFileSync(output)).digest('hex'), expectedDigest);
  // The synthetic fixture key cannot open a kit sealed to the provisioned key.
  const foreign = await cli('verify', writeConfig('verify-foreign-key.json', { capsules: capsules.slice(0, 2),
    intent: d.pinPaths[0], keyBackup: good.keyBackupPath, keyRef: `${good.keyBackupPath}.public-ref.json` }), { cold: true });
  assert.equal(foreign.code, 1);
  assert.deepEqual([foreign.result.error, foreign.result.inputs], ['locked-or-incomplete', ['locked-or-corrupt', 'locked-or-corrupt']]);
});

test('partial pin export and cancellation preserve visible capsules and mark kit incomplete', async () => {
  const partial = dirs('partial');
  const result = await createExploratoryV3ArchiveKit({ ...options(partial),
    testOnlyFault: (at) => { if (at === 'before-cohort-pin') throw new Error('pin export failed'); } });
  assert.equal(result.kitComplete, false);
  assert.equal(result.outputs.filter((o) => o.visibility === 'committed').length, 5);
  assert.equal(fs.readdirSync(partial.capsuleDirectory).length, 3);
  assert.equal(fs.readdirSync(path.dirname(partial.pinPaths[0])).length, 0);
  const keyPartial = dirs('key-partial');
  const failedKey = await createExploratoryV3ArchiveKit({ ...options(keyPartial),
    testOnlyFault: (at) => { if (at === 'before-protected-key') throw new Error('key export failed'); } });
  assert.equal(failedKey.kitComplete, false);
  assert.equal(failedKey.outputs.length, 3);
  assert.ok(failedKey.outputs.every((o) => o.visibility === 'committed'));
  const cancelled = dirs('cancelled'), controller = new AbortController();
  const stopped = await createExploratoryV3ArchiveKit({ ...options(cancelled), signal: controller.signal,
    testOnlyFault: (at) => { if (at === 'after-capsule') controller.abort(); } });
  assert.equal(stopped.kitComplete, false); assert.equal(stopped.errorCode, 'cancelled');
  assert.equal(stopped.outputs.length, 1); assert.equal(stopped.outputs[0].visibility, 'committed');
});

test('creation recovers from every delivered pair and then the full set, and each success is observable', async () => {
  const d = dirs('every-subset'), seen = [];
  const result = await createExploratoryV3ArchiveKit({ ...options(d),
    testOnlyFault: (at) => { if (at.startsWith('delivery-subset-recovered:')) seen.push(at.split(':')[1]); } });
  assert.equal(result.kitComplete, true);
  assert.equal(result.custodyMode, 'owner-key');
  assert.equal(result.openingKeyConcentration, 'one-owner-key-for-every-capsule');
  assert.deepEqual(seen, ['0-1', '0-2', '1-2']);
  assert.deepEqual(result.deliveryCheck.subsets.map((r) => r.recovered), [true, true, true]);
  assert.equal(result.deliveryCheck.fullSet, true);
});

test('a capsule corrupted or removed after publication leaves the kit visible, committed and incomplete', async () => {
  for (const [damage, position] of [['flip', 2], ['flip', 0], ['remove', 1]]) {
    const d = dirs(`damaged-${damage}-${position}`), paths = [];
    const result = await createExploratoryV3ArchiveKit({ ...options(d), testOnlyFault: (at, outcome) => {
      if (at === 'after-capsule') paths.push(outcome.outputPath);
      if (at !== 'after-public-key-reference') return;
      if (damage === 'remove') { fs.rmSync(paths[position]); return; }
      const bytes = fs.readFileSync(paths[position]); bytes[bytes.length - 1] ^= 1; fs.writeFileSync(paths[position], bytes);
    } });
    assert.equal(result.kitComplete, false); assert.equal(result.errorCode, 'kit-incomplete');
    assert.equal(result.outputs.length, 7);
    assert.ok(result.outputs.every((o) => o.visibility === 'committed'));
    // A pair recovers exactly when it avoids the damaged position.
    assert.deepEqual(result.deliveryCheck.subsets.map((r) => [r.capsules.join('-'), r.recovered]),
      [[0, 1], [0, 2], [1, 2]].map((pair) => [pair.join('-'), !pair.includes(position)]));
    assert.equal(result.deliveryCheck.fullSet, false);
    assert.equal(fs.readdirSync(d.capsuleDirectory).length, damage === 'remove' ? 2 : 3);
  }
});

test('cancellation between subset checks keeps every published file committed and the kit incomplete', async () => {
  const d = dirs('subset-cancelled'), controller = new AbortController();
  const result = await createExploratoryV3ArchiveKit({ ...options(d), signal: controller.signal,
    testOnlyFault: (at) => { if (at === 'delivery-subset-recovered:0-1') controller.abort(); } });
  assert.equal(result.kitComplete, false); assert.equal(result.errorCode, 'cancelled');
  assert.equal(result.outputs.length, 7);
  assert.ok(result.outputs.every((o) => o.visibility === 'committed'));
  assert.equal(result.deliveryCheck.subsets.length, 1); assert.equal(result.deliveryCheck.fullSet, null);
});

test('owner-key creation takes the same explicit private metadata pair, and refuses a bad one before any output', async () => {
  const d = dirs('owner-metadata');
  const chosen = await createExploratoryV3ArchiveKit({ ...options(d), privateMetadata: { logicalName: 'letters/2025.txt', mediaType: 'text/plain' } });
  assert.equal(chosen.kitComplete, true, JSON.stringify(chosen)); assert.equal(chosen.privateMetadata, 'operator-chosen');
  assert.equal(JSON.stringify(chosen).includes('2025.txt'), false);
  const refused = dirs('owner-metadata-refused');
  const bad = await createExploratoryV3ArchiveKit({ ...options(refused), privateMetadata: { logicalName: '../escape', mediaType: null } });
  assert.equal(bad.kitComplete, false); assert.equal(bad.errorCode, 'kit-incomplete'); assert.equal(bad.outputs.length, 0);
  assert.equal(fs.readdirSync(refused.capsuleDirectory).length, 0);
  const config = writeConfig('create-name-only.json', { acknowledgeIndependentRetention: true, capsuleDirectory: refused.capsuleDirectory,
    keyBackup: path.join(root, 'absent.p8'), keyBackupOutput: refused.keyBackupPath, keyRef: path.join(root, 'absent-ref.json'),
    pinOutputs: refused.pinPaths, source: path.join(root, 'absent.bin'), logicalName: 'only-a-name.txt' });
  const named = await cli('create', config);
  assert.equal(named.code, 1); assert.equal(named.result.error, 'invalid-configuration');
});

test('an owner-key kit takes any personal geometry as a pair, checks every minimal subset, and refuses others before output', async () => {
  const d = dirs('owner-2-of-4');
  const wide = await createExploratoryV3ArchiveKit({ ...options(d), geometry: { threshold: 2, capsules: 4 } });
  assert.equal(wide.kitComplete, true, JSON.stringify(wide));
  assert.equal(wide.outputs.filter((o) => o.kind === 'capsule').length, 4);
  assert.deepEqual([wide.deliveryCheck.subsetSize, wide.deliveryCheck.cover, wide.deliveryCheck.planned, wide.deliveryCheck.fullSet], [2, 'exhaustive', 6, true]);
  assert.equal(wide.openingKeyConcentration, 'one-owner-key-for-every-capsule');
  const refused = dirs('owner-2-of-17');
  await assert.rejects(createExploratoryV3ArchiveKit({ ...options(refused), geometry: { threshold: 2, capsules: 17 } }), /unsupported personal geometry/);
  assert.equal(fs.readdirSync(refused.capsuleDirectory).length, 0);
  const base = { acknowledgeIndependentRetention: true, capsuleDirectory: refused.capsuleDirectory, keyBackup: path.join(root, 'absent.p8'),
    keyBackupOutput: refused.keyBackupPath, keyRef: path.join(root, 'absent-ref.json'), pinOutputs: refused.pinPaths, source: path.join(root, 'absent.bin') };
  for (const [name, geometry] of [['count-only', { capsuleCount: 4 }], ['threshold-only', { threshold: 2 }],
    ['too-wide', { capsuleCount: 17, threshold: 2 }], ['all', { capsuleCount: 4, threshold: 4 }]]) {
    const run = await cli('create', writeConfig(`create-geometry-${name}.json`, { ...base, ...geometry }));
    assert.deepEqual([run.code, run.result.error], [1, 'invalid-configuration'], name);
  }
});

test('replacement gets fresh files and pin; old kit remains usable and is never adopted implicitly', async () => {
  const replacement = dirs('replacement');
  const next = await createExploratoryV3ArchiveKit(options(replacement));
  assert.equal(next.kitComplete, true);
  assert.notDeepEqual(fs.readFileSync(replacement.pinPaths[0]), fs.readFileSync(good.pinPaths[0]));
  const capsules = next.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  const output = path.join(replacement.r, 'restore', 'wrong-pin');
  const failed = await cli('restore', writeConfig('wrong-distribution.json', { ...restoreConfig, capsules, output }), { cold: true });
  assert.equal(failed.code, 1); assert.equal(fs.existsSync(output), false);
  // Every capsule opened; only the independently retained pin refuses them.
  assert.deepEqual([failed.result.error, failed.result.inputs], ['unanchored', ['opened', 'opened', 'opened']]);
  const recovered = await cli('restore', writeConfig('old-kit-again.json', { ...restoreConfig,
    output: path.join(good.r, 'restore', 'old-still-works') }), { cold: true });
  assert.equal(recovered.code, 0, JSON.stringify(recovered));
});

test('source mutation after call uses the initial snapshot; fake reader evidence and absent acknowledgement reject', async () => {
  const d = dirs('source-mutation'), mutable = Uint8Array.from(source);
  const pending = createExploratoryV3ArchiveKit({ ...options(d), sourceBytes: mutable });
  mutable.fill(0);
  const result = await pending;
  assert.equal(result.kitComplete, true);
  await assert.rejects(createExploratoryV3ArchiveKit({ ...options(d), preservedReader: { checked: true } }));
  await assert.rejects(createExploratoryV3ArchiveKit({ ...options(d), acknowledgeIndependentRetention: false }));
});

test('the reader carries its own runtime and no configuration, external key tool or library', () => {
  assert.deepEqual(fs.readdirSync(reader).sort(),
    ['RECOVERY.md', 'node', 'qv', 'reader-manifest.json', 'reader.mjs', 'v3-posix.node']);
  assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(path.join(reader, 'reader-manifest.json'), 'utf8')).files),
    ['RECOVERY.md', 'node', 'qv', 'reader.mjs', 'v3-posix.node']);
});

test('the launcher clears an inherited NODE_OPTIONS that a direct run would execute', () => {
  // A --require of a missing module makes Node exit before any reader code runs.
  const env = { PATH: '/usr/bin:/bin', HOME: freshHome, NODE_OPTIONS: `--require=${path.join(reader, 'absent-preload.cjs')}` };
  const direct = spawnSync(path.join(reader, 'node'), [path.join(reader, 'reader.mjs'), 'probe'], { env, encoding: 'utf8' });
  assert.notEqual(direct.status, 0);
  const launched = spawnSync(path.join(reader, 'qv'), ['probe'], { env, encoding: 'utf8' });
  assert.equal(launched.status, 0, launched.stderr);
  assert.equal(launched.stdout.trim(), 'qv-exploratory-offline-reader-ready');
});

test('the launcher starts the reader without core files', () => {
  // A stub reader reports its own core-file limit. The wrapper raises nothing and lowers it to 1024 blocks first,
  // so only the launcher can bring the soft limit to zero.
  const dir = path.join(root, 'launcher-core'); fs.mkdirSync(dir, { mode: 0o700 });
  fs.copyFileSync(path.join(reader, 'qv'), path.join(dir, 'qv')); fs.chmodSync(path.join(dir, 'qv'), 0o700);
  fs.symlinkSync(path.join(reader, 'node'), path.join(dir, 'node'));
  fs.writeFileSync(path.join(dir, 'reader.mjs'), 'console.log(JSON.stringify(process.report.getReport().userLimits.core_file_size_blocks));\n');
  const run = spawnSync('/bin/sh', ['-c', 'ulimit -c 1024; exec "$0"', path.join(dir, 'qv')],
    { env: { PATH: '/usr/bin:/bin', HOME: freshHome }, encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout.trim()).soft, 0);
});

test('the launcher passes arguments and the fd 3 secret through to the reader', async () => {
  const keyHome = path.join(root, 'launcher-key'); fs.mkdirSync(keyHome, { mode: 0o700 });
  const config = writeConfig('launcher-provision.json', { keyBackupOutput: path.join(keyHome, 'key.p8') });
  const child = spawn(path.join(reader, 'qv'), ['provision-key', config], { cwd: root,
    env: { PATH: '/usr/bin:/bin', HOME: freshHome, NODE_OPTIONS: '--require=/nonexistent/preload.cjs' },
    stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
  let stdout = '';
  child.stdout.on('data', (b) => { stdout += b; });
  child.stdio[3].on('error', () => {}); child.stdio[3].end(Buffer.concat([passphrase, Buffer.from('\n')]));
  const code = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', resolve); });
  assert.equal(code, 0, stdout);
  assert.equal(JSON.parse(stdout.trim()).keyProvisioned, true);
  assert.equal(fs.readFileSync(path.join(keyHome, 'key.p8')).length, V3_EXTERNAL_BACKUP_BYTES);
});

}
