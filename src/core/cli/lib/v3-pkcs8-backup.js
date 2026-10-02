// Key backup as a standard RFC 5958 EncryptedPrivateKeyInfo, produced and consumed
// by the pinned Node/OpenSSL itself. Not a QV encrypted-key format: only the closed
// PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC profile of external-backup.js is admitted.
import { spawn } from 'node:child_process';
import { createHash, createPrivateKey } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fromHex, timingSafeEqual } from '../../crypto/bytes.js';
import { deriveExploratoryV3RecipientPublicKeyReference, encodeExploratoryV3RecipientSeedKey,
  withExploratoryV3ValidatedRecipientCandidates } from '../../crypto/v3/m2/qvcs.js';
import { validateV3TypedReference } from '../../crypto/v3/digest-profile.js';
import { checkV3M2Cancellation as check, requireUnsharedBytes } from '../../crypto/v3/m2/common.js';

import { V3_EXTERNAL_BACKUP_BYTES, validateExploratoryV3ExternalBackup } from '../../crypto/v3/recipient-keys/external-backup.js';
import { encodeExploratoryV3RecipientPublicKeySpki } from '../../crypto/v3/recipient-keys/public-key-wrapper.js';

// Selects seed-only ML-KEM output, for the export child process only. Node's
// seed expansion relies on the default `both` export, so this never applies to
// the main process.
export const V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG = [
  'nodejs_conf = nodejs_init', '[nodejs_init]', 'providers = provider_sect',
  '[provider_sect]', 'default = default_sect', '[default_sect]', 'activate = 1',
  'ml-kem.output_formats = seed-only', ''].join('\n');

const PLANS = new WeakSet();
const FAILURE = 'external protected-key operation failed';
// RFC 9935 `both` export of an imported seed-only key: prefix, seed, expanded-key header, key.
const BOTH_PREFIX = fromHex('30820cbe020100300b060960864801650304040304820caa30820ca60440');
const EXPANDED_KEY_HEADER = fromHex('04820c60');
const BOTH_BYTES = BOTH_PREFIX.byteLength + 64 + EXPANDED_KEY_HEADER.byteLength + 3168;
const SEED_WRAPPER_BYTES = 86;

const sha3 = (bytes) => createHash('sha3-512').update(bytes).digest('hex');

async function run(args, input, passphrase, signal, maximum) {
  check(signal);
  const chunks = [];
  let length = 0;
  let failed = false;
  // The same pinned runtime with an empty environment: no NODE_OPTIONS, no OPENSSL_CONF.
  const child = spawn(process.execPath, args, { cwd: path.dirname(args[1]), env: {},
    stdio: ['pipe', 'pipe', 'ignore', 'pipe'] });
  const abort = () => { failed = true; child.kill('SIGKILL'); };
  const timer = setTimeout(abort, 30_000);
  signal?.addEventListener('abort', abort, { once: true });
  child.stdout.on('data', (bytes) => {
    length += bytes.length;
    if (length > maximum) { bytes.fill(0); abort(); } else chunks.push(bytes);
  });
  child.stdin.on('error', abort);
  child.stdio[3].on('error', abort);
  const exited = new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (code) => resolve(code));
  });
  child.stdin.end(input);
  // Never put the password in argv, environment, a command string or a file.
  const passwordLine = Buffer.concat([passphrase, Buffer.from('\n')]);
  child.stdio[3].end(passwordLine);
  try {
    const code = await exited;
    check(signal);
    if (code !== 0 || failed) throw new Error(FAILURE);
    const joined = Buffer.concat(chunks);
    try { return Uint8Array.from(joined); } finally { joined.fill(0); }
  } finally {
    clearTimeout(timer);
    passwordLine.fill(0);
    signal?.removeEventListener('abort', abort);
    for (const bytes of chunks) bytes.fill(0);
  }
}

// `script` is the file that implements `internal-export` (the reader), `config`
// the exact seed-only configuration. Both are digest-pinned for this plan.
export async function selectExploratoryV3Pkcs8BackupPlan({ script, config, signal }) {
  check(signal);
  if (process.version !== 'v24.20.0' || process.versions.openssl !== '3.5.7') {
    throw new Error('V3 requires Node 24.20.0 / OpenSSL 3.5.7');
  }
  if (!path.isAbsolute(script) || !path.isAbsolute(config)) throw new TypeError('explicit absolute paths required');
  const sources = {};
  for (const [name, file] of [['script', script], ['config', config]]) {
    const resolved = await fs.realpath(file);
    if (!(await fs.stat(resolved)).isFile()) throw new Error('regular file required');
    sources[name] = Object.freeze({ file: resolved, sha3_512: sha3(await fs.readFile(resolved)) });
  }
  if (sources.config.sha3_512 !== sha3(V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG)) throw new Error('unsupported OpenSSL configuration');
  const plan = Object.freeze({ script: sources.script.file, config: sources.config.file,
    sources: Object.freeze(sources), status: 'exploratory-disabled',
    conformingBytesEnabled: false, productionEligible: false });
  PLANS.add(plan);
  return plan;
}

async function assertPlan(plan) {
  if (!PLANS.has(plan)) throw new Error('external provider plan required');
  for (const { file, sha3_512 } of Object.values(plan.sources)) {
    if (sha3(await fs.readFile(file)) !== sha3_512) throw new Error('external provider plan changed');
  }
}

// A generated 256-bit secret, not a human password: PBKDF2 is not memory-hard, so
// the backup must not be weaker than the ML-KEM-1024/AES-256 sealing it protects.
// The 2,048 PBKDF2 iterations add nothing against a 256-bit secret; they are the
// OpenSSL default and not a security parameter. Entropy cannot be checked here.
export function assertExploratoryV3BackupSecret(input) {
  requireUnsharedBytes(input, 64);
  if (input.some((b) => !((b >= 48 && b <= 57) || (b >= 97 && b <= 102)))) {
    throw new Error('external backup secret must be 64 lowercase hexadecimal characters');
  }
}
function password(input) {
  assertExploratoryV3BackupSecret(input);
  return Uint8Array.from(input);
}
function candidate(privateKeyDer, claimedPublicKeyRef) {
  return { privateKeyDer, claimedPublicKeyRef, keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
    kemSuiteId: 'ML-KEM-1024-FIPS203-v1', privateKeyEncodingId: 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1' };
}

// Runs in the main process under the default configuration, which re-exports an
// imported ML-KEM key as `both`; only its seed is taken, and the unchanged
// admission path (expansion, key checks, pairwise test, reference) validates it.
// The KeyObject itself cannot be wiped; its copies here are.
function seedWrapperFromBackup(backup, secret) {
  const encrypted = Buffer.from(backup);
  const passphrase = Buffer.from(secret);
  let both;
  try {
    const key = createPrivateKey({ key: encrypted, format: 'der', type: 'pkcs8', passphrase });
    if (key.asymmetricKeyType !== 'ml-kem-1024') throw new Error(FAILURE);
    both = key.export({ format: 'der', type: 'pkcs8' });
    const seedEnd = BOTH_PREFIX.byteLength + 64;
    if (both.byteLength !== BOTH_BYTES
      || !timingSafeEqual(both.subarray(0, BOTH_PREFIX.byteLength), BOTH_PREFIX)
      || !timingSafeEqual(both.subarray(seedEnd, seedEnd + EXPANDED_KEY_HEADER.byteLength), EXPANDED_KEY_HEADER)) {
      throw new Error(FAILURE);
    }
    const seed = Uint8Array.from(both.subarray(BOTH_PREFIX.byteLength, seedEnd));
    try { return encodeExploratoryV3RecipientSeedKey(seed); } finally { seed.fill(0); }
  } catch { throw new Error(FAILURE); } finally {
    encrypted.fill(0); passphrase.fill(0); both?.fill(0);
  }
}

// Child side of the export (the reader's `internal-export`): meaningful only when
// the process runs under V3_PKCS8_SEED_ONLY_OPENSSL_CONFIG. Under any other
// configuration the output is not the closed profile and is refused here.
export function encryptExploratoryV3SeedKeyForBackup({ privateKeyDer, secret }) {
  requireUnsharedBytes(privateKeyDer, SEED_WRAPPER_BYTES);
  assertExploratoryV3BackupSecret(secret);
  const wrapper = Buffer.from(privateKeyDer);
  const passphrase = Buffer.from(secret);
  let encrypted;
  try {
    const seed = privateKeyDer.slice(22);
    const canonical = encodeExploratoryV3RecipientSeedKey(seed);
    try { if (!timingSafeEqual(canonical, privateKeyDer)) throw new Error(FAILURE); } finally { seed.fill(0); canonical.fill(0); }
    const key = createPrivateKey({ key: wrapper, format: 'der', type: 'pkcs8' });
    if (key.asymmetricKeyType !== 'ml-kem-1024') throw new Error(FAILURE);
    encrypted = key.export({ format: 'der', type: 'pkcs8', cipher: 'aes-256-cbc', passphrase });
    const backup = Uint8Array.from(encrypted);
    validateExploratoryV3ExternalBackup(backup);
    return backup;
  } finally { wrapper.fill(0); passphrase.fill(0); encrypted?.fill(0); }
}

// One or more custodians' keys opened together, each under its own secret. Any key that does not open fails
// the whole call: a custodian is told to retry without that key rather than having it silently dropped.
export const V3_EXTERNAL_RECIPIENT_KEY_MAXIMUM_COUNT = 3;
export async function withExploratoryV3ExternalRecipientKeys({ plan, keys, provider, consume, signal }) {
  if (!PLANS.has(plan)) throw new Error('external plan required before key input');
  if (!Array.isArray(keys) || keys.length < 1 || keys.length > V3_EXTERNAL_RECIPIENT_KEY_MAXIMUM_COUNT) {
    throw new Error('one to three recipient keys required');
  }
  const prepared = [];
  try {
    for (const { backup, passphrase, claimedPublicKeyRef } of keys) {
      validateExploratoryV3ExternalBackup(backup);
      const reference = validateV3TypedReference(claimedPublicKeyRef);
      prepared.push({ reference, pass: password(passphrase), encrypted: Uint8Array.from(backup), der: undefined });
    }
    for (const item of prepared) {
      check(signal);
      item.der = seedWrapperFromBackup(item.encrypted, item.pass);
    }
    check(signal);
    return await withExploratoryV3ValidatedRecipientCandidates({
      candidates: prepared.map(({ der, reference }) => candidate(der, reference)),
      digestProvider: provider.digestProvider, operations: provider.carrierOperations, signal, consume,
    });
  } finally { for (const item of prepared) { item.pass.fill(0); item.encrypted.fill(0); item.der?.fill(0); } }
}

export function withExploratoryV3ExternalRecipientKey({ plan, backup, passphrase, claimedPublicKeyRef, provider, consume, signal }) {
  return withExploratoryV3ExternalRecipientKeys({ plan, keys: [{ backup, passphrase, claimedPublicKeyRef }], provider, consume, signal });
}

// A throwaway key for a creation-time check that must not need a custodian's key. It is never exported,
// stored or delivered; carriers sealed to it exist only in memory for the check.
export async function withExploratoryV3EphemeralRecipientKey({ provider, consume, signal }) {
  let seed, keys, privateKeyDer, publicKey;
  try {
    seed = await provider.carrierOperations.randomBytes({ bytes: 64, signal });
    privateKeyDer = encodeExploratoryV3RecipientSeedKey(seed);
    keys = await provider.carrierOperations.seedExpand({ seed, signal });
    publicKey = Uint8Array.from(keys.publicKey);
    const publicKeyRef = deriveExploratoryV3RecipientPublicKeyReference({ publicKey,
      digestProvider: provider.digestProvider, signal });
    return await withExploratoryV3ValidatedRecipientCandidates({ candidates: [candidate(privateKeyDer, publicKeyRef)],
      digestProvider: provider.digestProvider, operations: provider.carrierOperations, signal,
      consume: (candidates) => consume(candidates, { publicKey, publicKeyRef }) });
  } finally { seed?.fill(0); privateKeyDer?.fill(0); keys?.privateKey.fill(0); keys?.publicKey.fill(0); publicKey?.fill(0); }
}

export async function exportExploratoryV3ExternalRecipientKey({ plan, recipient, passphrase,
  provider, signal }) {
  if (!PLANS.has(plan)) throw new Error('external plan required before key input');
  const pass = password(passphrase);
  try {
    return await withExploratoryV3ValidatedRecipientCandidates({ candidates: [recipient],
      digestProvider: provider.digestProvider, operations: provider.carrierOperations, signal,
      consume: async ([validated]) => {
        await assertPlan(plan);
        const backup = await run([`--openssl-config=${plan.config}`, plan.script, 'internal-export'],
          validated.privateKeyDer, pass, signal, V3_EXTERNAL_BACKUP_BYTES);
        validateExploratoryV3ExternalBackup(backup);
        await withExploratoryV3ExternalRecipientKey({ plan, backup, passphrase: pass,
          claimedPublicKeyRef: validated.claimedPublicKeyRef, provider, signal, consume: () => true });
        return backup;
      },
    });
  } finally { pass.fill(0); }
}

// Explicit provisioning, never a side effect of archive creation. The seed d||z
// comes from the provider's random-bytes operation and is expanded internally.
// Only the protected export (re-imported by the exporter before it returns) and
// the public reference leave this function.
export async function provisionExploratoryV3ExternalRecipientKey({ plan, passphrase, provider, signal }) {
  if (!PLANS.has(plan)) throw new Error('external plan required before key input');
  assertExploratoryV3BackupSecret(passphrase);
  let seed, keys, privateKeyDer;
  try {
    seed = await provider.carrierOperations.randomBytes({ bytes: 64, signal });
    privateKeyDer = encodeExploratoryV3RecipientSeedKey(seed);
    keys = await provider.carrierOperations.seedExpand({ seed, signal });
    const publicKeyRef = deriveExploratoryV3RecipientPublicKeyReference({ publicKey: keys.publicKey,
      digestProvider: provider.digestProvider, signal });
    const backup = await exportExploratoryV3ExternalRecipientKey({ plan, passphrase, provider, signal,
      recipient: candidate(privateKeyDer, publicKeyRef) });
    return { backup, publicKeyRef, publicKeySpki: encodeExploratoryV3RecipientPublicKeySpki(keys.publicKey) };
  } finally { seed?.fill(0); privateKeyDer?.fill(0); keys?.privateKey.fill(0); keys?.publicKey.fill(0); }
}
