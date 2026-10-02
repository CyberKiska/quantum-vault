import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG, encryptExploratoryV3SeedKeyForBackup,
  exportExploratoryV3ExternalRecipientKey, provisionExploratoryV3ExternalRecipientKey,
  selectExploratoryV3Pkcs8BackupPlan, withExploratoryV3ExternalRecipientKey,
  withExploratoryV3ExternalRecipientKeys } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { deriveExploratoryV3RecipientPublicKeyReference } from '../../src/core/crypto/v3/m2/qvcs.js';
import { decodeExploratoryV3RecipientPublicKeySpki } from '../../src/core/crypto/v3/recipient-keys/public-key-wrapper.js';
import { V3_EXTERNAL_BACKUP_BYTES } from '../../src/core/crypto/v3/recipient-keys/external-backup.js';
import { buildV3M3RecipientFixture } from '../helpers/v3-m3-recipient-fixture.mjs';
import { V3_M3_BACKUP_VECTOR } from '../helpers/v3-m3-backup-vector.mjs';

if (process.version !== 'v24.20.0' || process.versions.openssl !== '3.5.7') {
  test('key backup needs the exact Node 24.20.0 / OpenSSL 3.5.7 runtime', { skip: 'unqualified runtime' }, () => {});
} else {
const readerScript = fileURLToPath(new URL('../../scripts/v3-offline-reader.mjs', import.meta.url));
// Public synthetic value in the required generated-secret format; never a real secret.
const secretText = V3_M3_BACKUP_VECTOR.secret;
const passphrase = new TextEncoder().encode(secretText);
const vector = Uint8Array.from(Buffer.from(V3_M3_BACKUP_VECTOR.backupHex, 'hex'));
const wrong = new TextEncoder().encode('f'.repeat(64));
let sandbox, config, plan, provider, fixture;
const selectPlan = (script = readerScript, configPath = config) => selectExploratoryV3Pkcs8BackupPlan({ script, config: configPath });
const stub = async (name, source) => {
  const file = path.join(sandbox, name);
  await writeFile(file, source);
  return file;
};
// The child process only needs the exact runtime and the seed-only configuration.
const exportUnderConfig = (code) => execFileSync(process.execPath, [`--openssl-config=${config}`, '-e', code],
  { env: {}, input: '', encoding: 'utf8' }).trim();
const keyOptions = (extra) => ({ plan, provider, backup: vector, passphrase,
  claimedPublicKeyRef: fixture.candidate.claimedPublicKeyRef, consume: () => true, ...extra });

before(async () => {
  sandbox = await mkdtemp(path.join(tmpdir(), 'qv-m3-pkcs8-'));
  config = path.join(sandbox, 'qv-openssl.cnf');
  await writeFile(config, V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG);
  provider = await createExploratoryV3NodeRecoveryProvider();
  plan = await selectPlan();
  fixture = await buildV3M3RecipientFixture(provider);
});
after(async () => { fixture?.dispose(); await rm(sandbox, { recursive: true, force: true }); });

test('PKCS#8 backup readback reuses exact key admission and rejects loss, corruption and wrong password', async () => {
  const recipient = fixture.candidate;
  const backup = await exportExploratoryV3ExternalRecipientKey({ plan, provider, recipient, passphrase });
  assert.equal(backup.length, V3_EXTERNAL_BACKUP_BYTES);
  let borrowed;
  const options = keyOptions({ backup, consume: ([key]) => { borrowed = key.privateKeyDer; assert.deepEqual(borrowed, recipient.privateKeyDer); return true; } });
  assert.equal(await withExploratoryV3ExternalRecipientKey(options), true);
  assert.ok(borrowed.every((b) => b === 0));
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options, backup: new Uint8Array() }));
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options, passphrase: wrong }),
    /external protected-key operation failed/);
  for (const index of [102, 150, 197]) {
    const corrupted = backup.slice(); corrupted[index] ^= 1;
    await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options, backup: corrupted }));
  }
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options,
    claimedPublicKeyRef: { ...recipient.claimedPublicKeyRef, digestValue: 'aa'.repeat(64) } }));
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan, provider, recipient, passphrase,
    signal: AbortSignal.abort() }));
  for (const patch of [{ kemSuiteId: 'wrong' }, { keyObjectGeneration: 'wrong' },
    { privateKeyEncodingId: 'wrong' }, { privateKeyDer: recipient.privateKeyDer.slice(1) },
    { privateKeyDer: Buffer.concat([recipient.privateKeyDer, Buffer.from([0])]) }]) {
    await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan, provider,
      recipient: { ...recipient, ...patch }, passphrase }));
  }
  const mutable = backup.slice(), mutablePass = passphrase.slice();
  const pending = withExploratoryV3ExternalRecipientKey({ ...options, backup: mutable, passphrase: mutablePass });
  mutable.fill(0); mutablePass.fill(0);
  assert.equal(await pending, true);
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options,
    consume: ([key]) => { borrowed = key.privateKeyDer; throw new Error('consumer failed'); } }));
  assert.ok(borrowed.every((b) => b === 0));
  const controller = new AbortController();
  const cancelled = withExploratoryV3ExternalRecipientKey({ ...options, signal: controller.signal });
  controller.abort();
  await assert.rejects(cancelled);
});

// Independence, not a product path: any OpenSSL 3.5+ decrypts the standard
// container. The host's tool is used only when one is present.
const stockOpenSsl = () => [process.env.QV_M3_OPENSSL, '/opt/homebrew/bin/openssl', '/usr/local/bin/openssl', '/usr/bin/openssl']
  .filter(Boolean).find((exe) => {
    const match = /^OpenSSL (\d+)\.(\d+)/.exec(spawnSync(exe, ['version'], { encoding: 'utf8', env: {} }).stdout ?? '');
    return match && (Number(match[1]) > 3 || (Number(match[1]) === 3 && Number(match[2]) >= 5));
  });
async function stockDecrypt(exe, backup, secret) {
  const child = spawn(exe, ['pkcs8', '-inform', 'DER', '-outform', 'DER', '-passin', 'fd:3',
    '-provider', 'default', '-propquery', 'provider=default', '-provparam', 'ml-kem.output_formats=seed-only'],
  { env: {}, stdio: ['pipe', 'pipe', 'ignore', 'pipe'] });
  const chunks = [];
  child.stdout.on('data', (chunk) => chunks.push(chunk));
  child.stdin.end(backup);
  child.stdio[3].end(`${secret}\n`);
  const status = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', resolve); });
  return { status, output: Uint8Array.from(Buffer.concat(chunks)) };
}

test('the committed public vector opens in process and with a stock OpenSSL command', async (t) => {
  let wrapper;
  assert.equal(await withExploratoryV3ExternalRecipientKey(keyOptions({
    consume: ([key]) => { wrapper = Uint8Array.from(key.privateKeyDer); return true; } })), true);
  assert.deepEqual(wrapper, fixture.candidate.privateKeyDer);
  await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ passphrase: wrong })));
  const stock = stockOpenSsl();
  if (!stock) return t.skip('no OpenSSL 3.5+ command-line tool on this host');
  const decrypted = await stockDecrypt(stock, vector, secretText);
  assert.equal(decrypted.status, 0);
  assert.deepEqual(decrypted.output, fixture.candidate.privateKeyDer);
  assert.notEqual((await stockDecrypt(stock, vector, 'f'.repeat(64))).status, 0);
});

test('only the closed 198-byte profile is admitted, before any decryption', async () => {
  const profile = /unsupported external PKCS#8 profile/;
  const mutate = (index, delta = 1) => { const bytes = vector.slice(); bytes[index] ^= delta; return bytes; };
  // Every fixed octet: header and OIDs, PRF, iteration count, cipher OID and the
  // ciphertext tag. Salt (35..50) and IV (84..99) are the only free header bytes.
  const fixed = [...Array(35).keys(), ...Array(33).keys().map((i) => i + 51), 100, 101];
  assert.equal(fixed.length, 70);
  for (const index of fixed) {
    await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ backup: mutate(index) })), profile, `byte ${index}`);
  }
  // The withdrawn 199-byte profile: same container, 1,000,000 iterations.
  const old = Buffer.concat([Buffer.from('3081c4306006092a864886f70d01050d3053303206092a864886f70d01050c30250410', 'hex'),
    vector.subarray(35, 51), Buffer.from('02030f4240', 'hex'), vector.subarray(55, 100), Buffer.from('0460', 'hex'), vector.subarray(102)]);
  assert.equal(old.length, 199);
  await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ backup: Uint8Array.from(old) })));
  for (const bad of [vector.subarray(0, 197), Uint8Array.from([...vector, 0]), new Uint8Array(198), new Uint8Array()]) {
    await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ backup: Uint8Array.from(bad) })));
  }
});

test('a valid container for another ML-KEM parameter set is refused after decryption', async () => {
  for (const name of ['ml-kem-512', 'ml-kem-768']) {
    // Same 198-byte profile and the right secret: only the key type differs.
    const hex = exportUnderConfig(`const { generateKeyPairSync } = require('node:crypto');
      const { privateKey } = generateKeyPairSync('${name}');
      process.stdout.write(privateKey.export({ format: 'der', type: 'pkcs8', cipher: 'aes-256-cbc',
        passphrase: Buffer.from('${secretText}') }).toString('hex'));`);
    const backup = Uint8Array.from(Buffer.from(hex, 'hex'));
    assert.equal(backup.length, V3_EXTERNAL_BACKUP_BYTES, name);
    await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ backup })),
      /external protected-key operation failed/, name);
  }
  const { privateKey } = generateKeyPairSync('ml-kem-1024');
  assert.equal(privateKey.export({ format: 'der', type: 'pkcs8' }).length, 3266,
    'the main process keeps the default representation; seed-only output is the child configuration only');
});

test('the seed-only configuration reaches only the export child, which fails closed without it', () => {
  assert.throws(() => encryptExploratoryV3SeedKeyForBackup({ privateKeyDer: fixture.candidate.privateKeyDer,
    secret: passphrase }), /V3 M2 format is invalid|unsupported external PKCS#8 profile/);
  for (const patch of [(d) => d.slice(1), (d) => Uint8Array.from([...d, 0]), (d) => { const c = d.slice(); c[3] ^= 1; return c; }]) {
    assert.throws(() => encryptExploratoryV3SeedKeyForBackup({
      privateKeyDer: patch(fixture.candidate.privateKeyDer), secret: passphrase }));
  }
  assert.throws(() => encryptExploratoryV3SeedKeyForBackup({ privateKeyDer: fixture.candidate.privateKeyDer,
    secret: new TextEncoder().encode('F'.repeat(64)) }), /64 lowercase hexadecimal/);
});

test('plan selection is exact and every export re-checks its pinned files', async () => {
  const fake = await stub('fake-reader.mjs', '// not the reader\n');
  await assert.rejects(selectPlan('relative/reader.mjs', config), /absolute/);
  await assert.rejects(selectPlan(readerScript, path.join(sandbox, 'absent.cnf')));
  await assert.rejects(selectPlan(path.join(sandbox, 'absent.mjs'), config));
  const edited = await stub('edited.cnf', `${V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG}ml-kem.input_formats = seed-only\n`);
  await assert.rejects(selectPlan(readerScript, edited), /unsupported OpenSSL configuration/);
  await assert.rejects(selectPlan(readerScript, readerScript), /unsupported OpenSSL configuration/);
  // Plans are issued only by the selector.
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan: { ...plan }, provider,
    recipient: fixture.candidate, passphrase }), /external plan required/);
  // A file changed after selection refuses the export before any child starts.
  const ownConfig = path.join(sandbox, 'own.cnf');
  await writeFile(ownConfig, V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG);
  const ownPlan = await selectPlan(fake, ownConfig);
  await writeFile(ownConfig, `${V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG}# changed\n`);
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan: ownPlan, provider,
    recipient: fixture.candidate, passphrase }), /plan changed/);
  await writeFile(ownConfig, V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG);
  await writeFile(fake, '// changed after selection\n');
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan: ownPlan, provider,
    recipient: fixture.candidate, passphrase }), /plan changed/);
});

test('the export child receives the secret and the key only on anonymous pipes and returns a bounded result', async () => {
  const record = path.join(sandbox, 'child-record.json');
  const script = await stub('recording-reader.mjs', `import fs from 'node:fs';
    const fd3 = fs.readFileSync(3), stdin = fs.readFileSync(0);
    fs.writeFileSync(${JSON.stringify(record)}, JSON.stringify({ argv: process.argv.slice(1),
      execArgv: process.execArgv, env: process.env, fd3: fd3.toString('hex'), stdinBytes: stdin.length }));
    process.stdout.write(Buffer.from(${JSON.stringify(V3_M3_BACKUP_VECTOR.backupHex)}, 'hex'));`);
  const recordingPlan = await selectPlan(script);
  const backup = await exportExploratoryV3ExternalRecipientKey({ plan: recordingPlan, provider,
    recipient: fixture.candidate, passphrase });
  assert.deepEqual(backup, vector);
  const seen = JSON.parse(await readFile(record, 'utf8'));
  assert.deepEqual(seen.argv, [await realpath(script), 'internal-export']);
  assert.deepEqual(seen.execArgv, [`--openssl-config=${await realpath(config)}`]);
  assert.equal(seen.fd3, Buffer.from(`${secretText}\n`).toString('hex'));
  assert.equal(seen.stdinBytes, 86);
  assert.equal(JSON.stringify([seen.argv, seen.execArgv, seen.env]).includes(secretText), false);
  assert.deepEqual(Object.keys(seen.env).filter((name) => /^(NODE|OPENSSL)/.test(name)), []);

  // A child that exits non-zero, overruns the bound, emits another profile or
  // returns a backup for another key or secret yields no export.
  const behaviours = {
    'exits non-zero': 'process.exit(3);',
    'overruns the bound': `process.stdout.write(Buffer.alloc(${V3_EXTERNAL_BACKUP_BYTES + 1}, 0x30));`,
    'emits garbage of the right length': `process.stdout.write(Buffer.alloc(${V3_EXTERNAL_BACKUP_BYTES}, 0x30));`,
    'emits nothing': '',
  };
  for (const [label, body] of Object.entries(behaviours)) {
    const misbehaving = await selectPlan(await stub(`misbehaving-${label.replaceAll(' ', '-')}.mjs`, body));
    await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan: misbehaving, provider,
      recipient: fixture.candidate, passphrase }), undefined, label);
  }
  const otherSecret = new TextEncoder().encode('f'.repeat(64));
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan: recordingPlan, provider,
    recipient: fixture.candidate, passphrase: otherSecret }), /external protected-key operation failed/,
  'a result that does not reopen under the supplied secret is never released');
  const hanging = await selectPlan(await stub('hanging.mjs', 'setInterval(() => {}, 1000);'));
  const controller = new AbortController();
  const pending = exportExploratoryV3ExternalRecipientKey({ plan: hanging, provider,
    recipient: fixture.candidate, passphrase, signal: controller.signal });
  setTimeout(() => controller.abort(), 300);
  await assert.rejects(pending);
});

test('backup secret must be a generated 256-bit value; human passwords never start a child', async () => {
  const marker = path.join(sandbox, 'child-started');
  const script = await stub('marker-reader.mjs', `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(marker)}, 'x');`);
  const markerPlan = await selectPlan(script);
  for (const weak of ['public-synthetic-test-passphrase-2026', 'correct horse battery staple',
    'F'.repeat(64), 'f'.repeat(63), 'f'.repeat(65), `${'f'.repeat(63)} `, `${'f'.repeat(63)}g`]) {
    await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan: markerPlan, provider,
      recipient: fixture.candidate, passphrase: new TextEncoder().encode(weak) }));
    await assert.rejects(provisionExploratoryV3ExternalRecipientKey({ plan: markerPlan, provider,
      passphrase: new TextEncoder().encode(weak) }));
    await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ passphrase: new TextEncoder().encode(weak) })));
  }
  await assert.rejects(readFile(marker), { code: 'ENOENT' });
});

test('several custodians\' keys open together, each under its own secret, and any failure fails the whole call', async () => {
  const other = new TextEncoder().encode('0123456789abcdef'.repeat(4).split('').reverse().join(''));
  const a = await provisionExploratoryV3ExternalRecipientKey({ plan, provider, passphrase });
  const b = await provisionExploratoryV3ExternalRecipientKey({ plan, provider, passphrase: other });
  const entry = (key, secret) => ({ backup: key.backup, passphrase: secret, claimedPublicKeyRef: key.publicKeyRef });
  let seen;
  assert.equal(await withExploratoryV3ExternalRecipientKeys({ plan, provider, keys: [entry(a, passphrase), entry(b, other)],
    consume: (candidates) => { seen = candidates.map((c) => c.claimedPublicKeyRef.digestValue).sort(); return true; } }), true);
  assert.deepEqual(seen, [a.publicKeyRef.digestValue, b.publicKeyRef.digestValue].sort());
  // Secrets are matched to keys by position; swapping them, or one wrong secret, opens nothing.
  for (const keys of [[entry(a, other), entry(b, passphrase)], [entry(a, passphrase), entry(b, wrong)],
    [entry(a, passphrase), { ...entry(b, other), claimedPublicKeyRef: a.publicKeyRef }]]) {
    await assert.rejects(withExploratoryV3ExternalRecipientKeys({ plan, provider, keys, consume: () => true }));
  }
  // The same key twice is refused, and so are none and more than three.
  await assert.rejects(withExploratoryV3ExternalRecipientKeys({ plan, provider, keys: [entry(a, passphrase), entry(a, passphrase)],
    consume: () => true }));
  for (const keys of [[], [entry(a, passphrase), entry(b, other), entry(a, passphrase), entry(b, other)], undefined]) {
    await assert.rejects(withExploratoryV3ExternalRecipientKeys({ plan, provider, keys, consume: () => true }), /one to three/u);
  }
});

test('provisioning generates a fresh key and releases only its protected export, public reference and public key', async () => {
  const first = await provisionExploratoryV3ExternalRecipientKey({ plan, provider, passphrase });
  const second = await provisionExploratoryV3ExternalRecipientKey({ plan, provider, passphrase });
  assert.deepEqual(Object.keys(first).sort(), ['backup', 'publicKeyRef', 'publicKeySpki']);
  assert.equal(first.backup.length, V3_EXTERNAL_BACKUP_BYTES);
  assert.equal(first.publicKeyRef.objectType, 'public-key');
  // The public key is what a creator seals to; it must be the key the reference names, and only that.
  assert.deepEqual(deriveExploratoryV3RecipientPublicKeyReference({ digestProvider: provider.digestProvider,
    publicKey: decodeExploratoryV3RecipientPublicKeySpki(first.publicKeySpki) }), first.publicKeyRef);
  assert.notEqual(first.publicKeyRef.digestValue, second.publicKeyRef.digestValue);
  let seed;
  assert.equal(await withExploratoryV3ExternalRecipientKey({ plan, provider, backup: first.backup, passphrase,
    claimedPublicKeyRef: first.publicKeyRef, consume: ([key]) => { seed = key.privateKeyDer.slice(22); return true; } }), true);
  assert.equal(new Set(seed).size > 16, true, 'seed is not a fixture or constant pattern');
  const stock = stockOpenSsl();
  if (stock) {
    const decrypted = await stockDecrypt(stock, first.backup, secretText);
    assert.equal(decrypted.status, 0);
    assert.deepEqual(decrypted.output.subarray(22), seed, 'a stock OpenSSL decrypts a freshly provisioned backup to the same seed');
  }
  // A backup never opens under another key's reference or another secret.
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ plan, provider, backup: first.backup, passphrase,
    claimedPublicKeyRef: second.publicKeyRef, consume: () => true }));
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ plan, provider, backup: first.backup,
    passphrase: wrong, claimedPublicKeyRef: first.publicKeyRef, consume: () => true }));
  await assert.rejects(provisionExploratoryV3ExternalRecipientKey({ plan, provider, passphrase,
    signal: AbortSignal.abort() }));
  await assert.rejects(provisionExploratoryV3ExternalRecipientKey({ plan: { ...plan }, provider, passphrase }));
});

}
