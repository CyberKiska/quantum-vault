import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { after, before, test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { protectedBackupSha3_512, exportExploratoryV3ExternalRecipientKey, provisionExploratoryV3ExternalRecipientKey,
  withExploratoryV3ExternalRecipientKey, withExploratoryV3ExternalRecipientKeys } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { deriveExploratoryV3RecipientPublicKeyReference } from '../../src/core/crypto/v3/m2/qvcs.js';
import { decodeExploratoryV3RecipientPublicKeySpki } from '../../src/core/crypto/v3/recipient-keys/public-key-wrapper.js';
import { V3_EXTERNAL_BACKUP_BYTES } from '../../src/core/crypto/v3/recipient-keys/external-backup.js';
import { buildV3M3RecipientFixture } from '../helpers/v3-m3-recipient-fixture.mjs';
import { V3_M3_BACKUP_VECTOR } from '../helpers/v3-m3-backup-vector.mjs';

if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  test('key backup needs the exact Node 26.14.0 / OpenSSL 3.5.9 runtime', { skip: 'unqualified runtime' }, () => {});
} else {
// Public synthetic value in the required generated-secret format; never a real secret.
const secretText = V3_M3_BACKUP_VECTOR.secret;
const passphrase = new TextEncoder().encode(secretText);
const vector = Uint8Array.from(Buffer.from(V3_M3_BACKUP_VECTOR.backupHex, 'hex'));
const wrong = new TextEncoder().encode('f'.repeat(64));
let provider, fixture;
const keyOptions = (extra) => ({ provider, backup: vector, passphrase,
  claimedPublicKeyRef: fixture.candidate.claimedPublicKeyRef, consume: () => true, ...extra });

before(async () => {
  provider = await createExploratoryV3NodeRecoveryProvider();
  fixture = await buildV3M3RecipientFixture(provider);
});
after(() => { fixture?.dispose(); });

test('an independent ciphertext digest detects every one-bit backup alteration before key use', () => {
  const expected = protectedBackupSha3_512(vector);
  for (let bit = 0; bit < vector.length * 8; bit++) {
    const different = Uint8Array.from(vector);
    different[bit >>> 3] ^= 1 << (bit & 7);
    assert.notEqual(protectedBackupSha3_512(different), expected);
  }
});

test('PKCS#8 backup readback reuses exact key admission and rejects loss, corruption and wrong password', async () => {
  const recipient = fixture.candidate;
  const backup = await exportExploratoryV3ExternalRecipientKey({ provider, recipient, passphrase });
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
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ provider, recipient, passphrase,
    signal: AbortSignal.abort() }));
  for (const patch of [{ kemSuiteId: 'wrong' }, { keyObjectGeneration: 'wrong' },
    { privateKeyEncodingId: 'wrong' }, { privateKeyDer: recipient.privateKeyDer.slice(1) },
    { privateKeyDer: Buffer.concat([recipient.privateKeyDer, Buffer.from([0])]) }]) {
    await assert.rejects(exportExploratoryV3ExternalRecipientKey({ provider,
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
    const { privateKey } = generateKeyPairSync(name);
    const backup = Uint8Array.from(privateKey.export({ format: 'der', type: 'pkcs8', cipher: 'aes-256-cbc',
      passphrase: Buffer.from(secretText) }));
    assert.equal(backup.length, V3_EXTERNAL_BACKUP_BYTES, name);
    await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ backup })),
      /external protected-key operation failed/, name);
  }
  const { privateKey } = generateKeyPairSync('ml-kem-1024');
  assert.equal(privateKey.export({ format: 'der', type: 'pkcs8' }).length, 86,
    'Node 26 exports a key whose seed it holds as the 86-byte seed-only form, in every process');
});

test('a classical private key is refused on readback and on export', async () => {
  for (const name of ['ed25519', 'x25519']) {
    const { privateKey } = generateKeyPairSync(name);
    const backup = Uint8Array.from(privateKey.export({ format: 'der', type: 'pkcs8', cipher: 'aes-256-cbc',
      passphrase: Buffer.from(secretText) }));
    await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ backup })), name);
    const privateKeyDer = Uint8Array.from(privateKey.export({ format: 'der', type: 'pkcs8' }));
    await assert.rejects(exportExploratoryV3ExternalRecipientKey({ provider, passphrase,
      recipient: { ...fixture.candidate, privateKeyDer } }), name);
  }
});

test('the export writes the closed 198-byte profile and refuses malformed wrappers and secrets', async () => {
  const recipient = fixture.candidate;
  assert.equal((await exportExploratoryV3ExternalRecipientKey({ provider, recipient, passphrase })).length,
    V3_EXTERNAL_BACKUP_BYTES);
  for (const patch of [(d) => d.slice(1), (d) => Uint8Array.from([...d, 0]), (d) => { const c = d.slice(); c[3] ^= 1; return c; }]) {
    await assert.rejects(exportExploratoryV3ExternalRecipientKey({ provider, passphrase,
      recipient: { ...recipient, privateKeyDer: patch(recipient.privateKeyDer) } }));
  }
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ provider, recipient,
    passphrase: new TextEncoder().encode('F'.repeat(64)) }), /64 lowercase hexadecimal/);
  // A key whose reference is not the one the export reopens under is never released.
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ provider, passphrase, recipient: { ...recipient,
    claimedPublicKeyRef: { ...recipient.claimedPublicKeyRef, digestValue: 'aa'.repeat(64) } } }));
});

test('backup secret must be a generated 256-bit value; human passwords are refused before any key work', async () => {
  for (const weak of ['public-synthetic-test-passphrase-2026', 'correct horse battery staple',
    'F'.repeat(64), 'f'.repeat(63), 'f'.repeat(65), `${'f'.repeat(63)} `, `${'f'.repeat(63)}g`]) {
    await assert.rejects(exportExploratoryV3ExternalRecipientKey({ provider,
      recipient: fixture.candidate, passphrase: new TextEncoder().encode(weak) }));
    await assert.rejects(provisionExploratoryV3ExternalRecipientKey({ provider,
      passphrase: new TextEncoder().encode(weak) }));
    await assert.rejects(withExploratoryV3ExternalRecipientKey(keyOptions({ passphrase: new TextEncoder().encode(weak) })));
  }
});

test('several custodians\' keys open together, each under its own secret, and any failure fails the whole call', async () => {
  const other = new TextEncoder().encode('0123456789abcdef'.repeat(4).split('').reverse().join(''));
  const a = await provisionExploratoryV3ExternalRecipientKey({ provider, passphrase });
  const b = await provisionExploratoryV3ExternalRecipientKey({ provider, passphrase: other });
  const entry = (key, secret) => ({ backup: key.backup, passphrase: secret, claimedPublicKeyRef: key.publicKeyRef });
  let seen;
  assert.equal(await withExploratoryV3ExternalRecipientKeys({ provider, keys: [entry(a, passphrase), entry(b, other)],
    consume: (candidates) => { seen = candidates.map((c) => c.claimedPublicKeyRef.digestValue).sort(); return true; } }), true);
  assert.deepEqual(seen, [a.publicKeyRef.digestValue, b.publicKeyRef.digestValue].sort());
  // Secrets are matched to keys by position; swapping them, or one wrong secret, opens nothing.
  for (const keys of [[entry(a, other), entry(b, passphrase)], [entry(a, passphrase), entry(b, wrong)],
    [entry(a, passphrase), { ...entry(b, other), claimedPublicKeyRef: a.publicKeyRef }]]) {
    await assert.rejects(withExploratoryV3ExternalRecipientKeys({ provider, keys, consume: () => true }));
  }
  // The same key twice is refused, and so are none and more than three.
  await assert.rejects(withExploratoryV3ExternalRecipientKeys({ provider, keys: [entry(a, passphrase), entry(a, passphrase)],
    consume: () => true }));
  for (const keys of [[], [entry(a, passphrase), entry(b, other), entry(a, passphrase), entry(b, other)], undefined]) {
    await assert.rejects(withExploratoryV3ExternalRecipientKeys({ provider, keys, consume: () => true }), /one to three/u);
  }
});

test('provisioning generates a fresh key and releases only its protected export, public reference and public key', async () => {
  const first = await provisionExploratoryV3ExternalRecipientKey({ provider, passphrase });
  const second = await provisionExploratoryV3ExternalRecipientKey({ provider, passphrase });
  assert.deepEqual(Object.keys(first).sort(), ['backup', 'publicKeyRef', 'publicKeySpki']);
  assert.equal(first.backup.length, V3_EXTERNAL_BACKUP_BYTES);
  assert.equal(first.publicKeyRef.objectType, 'public-key');
  // The public key is what a creator seals to; it must be the key the reference names, and only that.
  assert.deepEqual(deriveExploratoryV3RecipientPublicKeyReference({ digestProvider: provider.digestProvider,
    publicKey: decodeExploratoryV3RecipientPublicKeySpki(first.publicKeySpki) }), first.publicKeyRef);
  assert.notEqual(first.publicKeyRef.digestValue, second.publicKeyRef.digestValue);
  let seed;
  assert.equal(await withExploratoryV3ExternalRecipientKey({ provider, backup: first.backup, passphrase,
    claimedPublicKeyRef: first.publicKeyRef, consume: ([key]) => { seed = key.privateKeyDer.slice(22); return true; } }), true);
  assert.equal(new Set(seed).size > 16, true, 'seed is not a fixture or constant pattern');
  const stock = stockOpenSsl();
  if (stock) {
    const decrypted = await stockDecrypt(stock, first.backup, secretText);
    assert.equal(decrypted.status, 0);
    assert.deepEqual(decrypted.output.subarray(22), seed, 'a stock OpenSSL decrypts a freshly provisioned backup to the same seed');
  }
  // A backup never opens under another key's reference or another secret.
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ provider, backup: first.backup, passphrase,
    claimedPublicKeyRef: second.publicKeyRef, consume: () => true }));
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ provider, backup: first.backup,
    passphrase: wrong, claimedPublicKeyRef: first.publicKeyRef, consume: () => true }));
  await assert.rejects(provisionExploratoryV3ExternalRecipientKey({ provider, passphrase,
    signal: AbortSignal.abort() }));
});

}
