// External OpenSSL PKCS#8 workflow, not a QV encrypted-key format. Only the
// qualified PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC encoding is admitted here.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { deriveExploratoryV3RecipientPublicKeyReference, encodeExploratoryV3RecipientSeedKey,
  withExploratoryV3ValidatedRecipientCandidates } from '../../crypto/v3/m2/qvcs.js';
import { validateV3TypedReference } from '../../crypto/v3/digest-profile.js';
import { checkV3M2Cancellation as check, requireUnsharedBytes } from '../../crypto/v3/m2/common.js';

import { validateExploratoryV3ExternalBackup } from '../../crypto/v3/recipient-keys/external-backup.js';

const PLANS = new WeakSet();
const PARAMS = Object.freeze(['-provider', 'default', '-propquery', 'provider=default',
  '-provparam', 'ml-kem.input_formats=seed-only', '-provparam', 'ml-kem.output_formats=seed-only',
  '-provparam', 'ml-kem.retain_seed=yes', '-provparam', 'ml-kem.import_pct_type=random']);

async function run(executable, args, input, passphrase, signal, maximum = 4096) {
  check(signal);
  const chunks = [];
  let length = 0;
  let failed = false;
  const child = spawn(executable, args, { env: { OPENSSL_CONF: '/dev/null', LC_ALL: 'C' },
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
  const passwordLine = passphrase === undefined ? undefined : Buffer.concat([passphrase, Buffer.from('\n')]);
  child.stdio[3].end(passwordLine);
  try {
    const code = await exited;
    check(signal);
    if (code !== 0 || failed) throw new Error('external protected-key operation failed');
    const joined = Buffer.concat(chunks);
    try { return Uint8Array.from(joined); } finally { joined.fill(0); }
  } finally {
    clearTimeout(timer);
    passwordLine?.fill(0);
    signal?.removeEventListener('abort', abort);
    for (const bytes of chunks) bytes.fill(0);
  }
}

export async function selectExploratoryV3OpenSslBackupPlan({ executable, signal }) {
  if (!path.isAbsolute(executable)) throw new TypeError('explicit absolute OpenSSL path required');
  const resolved = await fs.realpath(executable);
  const stat = await fs.stat(resolved);
  if (!stat.isFile()) throw new Error('OpenSSL executable required');
  const version = Buffer.from(await run(resolved, ['version'], undefined, undefined, signal)).toString().trim();
  if (version !== 'OpenSSL 3.6.3 9 Jun 2026 (Library: OpenSSL 3.6.3 9 Jun 2026)') {
    throw new Error('unsupported external OpenSSL version');
  }
  const base = path.dirname(resolved);
  const libraryDirectory = path.basename(base) === 'bin' ? path.resolve(base, '../lib') : base;
  const sources = {};
  for (const file of [resolved, path.join(libraryDirectory, 'libcrypto.3.dylib'), path.join(libraryDirectory, 'libssl.3.dylib')]) {
    sources[file] = createHash('sha3-512').update(await fs.readFile(file)).digest('hex');
  }
  const sha3_512 = sources[resolved];
  const plan = Object.freeze({ executable: resolved, sha3_512, version, sources: Object.freeze(sources),
    status: 'exploratory-disabled', conformingBytesEnabled: false, productionEligible: false });
  PLANS.add(plan);
  return plan;
}

async function assertPlan(plan) {
  if (!PLANS.has(plan)) throw new Error('external provider plan required');
  for (const [file, digest] of Object.entries(plan.sources)) {
    if (createHash('sha3-512').update(await fs.readFile(file)).digest('hex') !== digest) {
      throw new Error('external provider plan changed');
    }
  }
}
// A generated 256-bit secret, not a human password: PBKDF2 is not memory-hard, so
// the backup must not be weaker than the ML-KEM-1024/AES-256 sealing it protects.
// This is the exact output of `openssl rand -hex 32`; entropy cannot be checked here.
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

export async function withExploratoryV3ExternalRecipientKey({ plan, backup, passphrase,
  claimedPublicKeyRef, provider, consume, signal }) {
  if (!PLANS.has(plan)) throw new Error('external plan required before key input');
  validateExploratoryV3ExternalBackup(backup);
  const reference = validateV3TypedReference(claimedPublicKeyRef);
  const pass = password(passphrase);
  const encrypted = Uint8Array.from(backup);
  let der;
  try {
    await assertPlan(plan);
    der = await run(plan.executable, ['pkcs8', '-inform', 'DER', '-outform', 'DER',
      '-passin', 'fd:3', ...PARAMS], encrypted, pass, signal, 86);
    return await withExploratoryV3ValidatedRecipientCandidates({
      candidates: [candidate(der, reference)], digestProvider: provider.digestProvider,
      operations: provider.carrierOperations, signal, consume,
    });
  } finally { pass.fill(0); encrypted.fill(0); der?.fill(0); }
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
        const backup = await run(plan.executable, ['pkcs8', '-topk8', '-inform', 'DER', '-outform', 'DER',
          '-v2', 'aes-256-cbc', '-v2prf', 'hmacWithSHA256', '-iter', '1000000', '-saltlen', '16',
          '-passout', 'fd:3', ...PARAMS], validated.privateKeyDer, pass, signal, 199);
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
    return { backup, publicKeyRef };
  } finally { seed?.fill(0); privateKeyDer?.fill(0); keys?.privateKey.fill(0); keys?.publicKey.fill(0); }
}
