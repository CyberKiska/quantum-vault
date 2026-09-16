import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { before, after, test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3ArchiveKit } from '../../src/core/cli/lib/v3-node-kit-transaction.js';
import { checkExploratoryV3PreservedReader } from '../../src/core/cli/lib/v3-offline-reader.js';
import { loadExploratoryV3PosixAdapter } from '../../src/core/cli/lib/v3-node-file-transaction.js';
import { selectExploratoryV3OpenSslBackupPlan, exportExploratoryV3ExternalRecipientKey } from '../../src/core/cli/lib/v3-openssl-pkcs8.js';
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

const passphrase = new TextEncoder().encode('public-synthetic-test-password-2026');
const source = new Uint8Array(65536).fill(0x7b);
const expectedDigest = createHash('sha3-512').update(source).digest('hex');
let provider, backupPlan, adapter, preservedReader, backup, recipientRef;
const dirs = (name) => {
  const r = path.join(root, name); fs.mkdirSync(r, { mode: 0o700 });
  for (const p of ['capsules', 'key', 'pin-a', 'pin-b', 'restore']) fs.mkdirSync(path.join(r, p), { mode: 0o700 });
  return { r, capsuleDirectory: path.join(r, 'capsules'), keyBackupPath: path.join(r, 'key', 'key.p8'),
    pinPaths: [path.join(r, 'pin-a', 'intent.json'), path.join(r, 'pin-b', 'intent.json')] };
};
const options = (d) => ({ sourceBytes: source, provider, backupPlan, adapter, recipientBackup: backup,
  recipientRef, passphrase, ...d, acknowledgeIndependentRetention: true, preservedReader });
const writeConfig = (name, value) => { const p = path.join(root, name); fs.writeFileSync(p, canonical(value)); return p; };
async function cli(command, config, { cold = false } = {}) {
  const args = [path.join(reader, 'reader.mjs'), command, config];
  let exe = path.join(reader, 'node'), argv = args;
  if (cold) {
    // Deny network and all reads of original installation/repository data. The
    // bundled reader has no test helper imports or retained original key seed.
    exe = '/usr/bin/sandbox-exec'; argv = ['-p', coldPolicy, path.join(reader, 'node'), ...args];
  }
  const child = spawn(exe, argv, { cwd: root, env: { HOME: freshHome, PATH: '/usr/bin:/bin', OPENSSL_CONF: '/dev/null' },
    stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  child.stdout.on('data', (b) => { stdout += b; }); child.stderr.on('data', (b) => { stderr += b; });
  child.stdio[3].on('error', () => {}); child.stdio[3].end(Buffer.concat([passphrase, Buffer.from('\n')]));
  const [code, terminationSignal] = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', (...status) => resolve(status)); });
  return { code, terminationSignal, stderr, result: stdout.trim() ? JSON.parse(stdout.trim()) : null };
}
before(async () => {
  provider = await createExploratoryV3NodeRecoveryProvider();
  backupPlan = await selectExploratoryV3OpenSslBackupPlan({ executable: path.join(reader, 'openssl') });
  adapter = loadExploratoryV3PosixAdapter(path.join(reader, 'v3-posix.node'));
  preservedReader = await checkExploratoryV3PreservedReader(reader);
  const fixture = await buildV3M3RecipientFixture(provider);
  try {
    recipientRef = fixture.candidate.claimedPublicKeyRef;
    backup = await exportExploratoryV3ExternalRecipientKey({ plan: backupPlan, provider, recipient: fixture.candidate, passphrase });
  } finally { fixture.dispose(); }
});
after(() => fs.rmSync(root, { recursive: true, force: true }));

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
  const capsules = goodResult.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  assert.equal(new Set(capsules.map((p) => fs.readFileSync(p).toString('hex'))).size, 3);
  assert.ok(capsules.every((p) => /^[0-9a-f-]{36}\.qvcs$/.test(path.basename(p))));
  fs.rmSync(original, { recursive: true });
  restoreConfig = { capsules: capsules.slice(0, 2), intent: good.pinPaths[1], keyBackup: good.keyBackupPath,
    keyRef: `${good.keyBackupPath}.public-ref.json`, output: path.join(good.r, 'restore', 'recovered.bin') };
  const recovered = await cli('recover', writeConfig('recover.json', restoreConfig), { cold: true });
  assert.equal(recovered.code, 0, JSON.stringify(recovered));
  assert.equal(recovered.result.publication.visibility, 'committed');
  assert.equal(createHash('sha3-512').update(fs.readFileSync(restoreConfig.output)).digest('hex'), expectedDigest);
  assert.equal(fs.existsSync(original), false);
  assert.deepEqual(fs.readdirSync(freshHome), []);
  const retry = await cli('recover', writeConfig('retry.json', restoreConfig), { cold: true });
  assert.equal(retry.code, 1); assert.equal(retry.result.publication.visibility, 'not-committed');
  assert.equal(createHash('sha3-512').update(fs.readFileSync(restoreConfig.output)).digest('hex'), expectedDigest);
});

test('cold key/pin loss, wrong reference, corrupt/noncanonical/duplicate/oversized pin, insufficient capsules fail closed', async () => {
  const variants = [];
  variants.push({ keyBackup: path.join(root, 'lost-key') }, { intent: path.join(root, 'lost-pin') },
    { capsules: restoreConfig.capsules.slice(0, 1) });
  const wrongRef = path.join(root, 'wrong-key-reference.json');
  fs.writeFileSync(wrongRef, canonical({ ...recipientRef, digestValue: 'ab'.repeat(64) }));
  variants.push({ keyRef: wrongRef });
  const pin = fs.readFileSync(good.pinPaths[0]);
  for (const [name, bytes] of [['truncated', pin.subarray(0, 20)], ['noncanonical', Buffer.concat([pin, Buffer.from('\n')])],
    ['oversized', Buffer.alloc(4097)], ['duplicate', Buffer.from('{"expectedCohortRef":null,"expectedCohortRef":null}')]]) {
    const p = path.join(root, `${name}.json`); fs.writeFileSync(p, bytes); variants.push({ intent: p });
  }
  for (const [index, variant] of variants.entries()) {
    const output = path.join(good.r, 'restore', `negative-${index}`);
    const result = await cli('recover', writeConfig(`negative-${index}.json`, { ...restoreConfig, ...variant, output }), { cold: true });
    assert.equal(result.code, 1, JSON.stringify(result)); assert.equal(fs.existsSync(output), false);
  }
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

test('replacement gets fresh files and pin; old kit remains usable and is never adopted implicitly', async () => {
  const replacement = dirs('replacement');
  const next = await createExploratoryV3ArchiveKit(options(replacement));
  assert.equal(next.kitComplete, true);
  assert.notDeepEqual(fs.readFileSync(replacement.pinPaths[0]), fs.readFileSync(good.pinPaths[0]));
  const capsules = next.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  const output = path.join(replacement.r, 'restore', 'wrong-pin');
  const failed = await cli('recover', writeConfig('wrong-distribution.json', { ...restoreConfig, capsules, output }), { cold: true });
  assert.equal(failed.code, 1); assert.equal(fs.existsSync(output), false);
  const recovered = await cli('recover', writeConfig('old-kit-again.json', { ...restoreConfig,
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

}
