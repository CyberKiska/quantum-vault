import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import fs from 'node:fs';
import { dirname, resolve } from 'node:path';
import { canonicalizeJsonToBytes as canonical } from '../src/core/crypto/manifest/jcs.js';
import { readV3BackupSecrets } from '../src/core/cli/lib/v3-secret-input.js';
import { readBoundedV3ReviewFile } from './build-v3-private-review-bundle.mjs';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';
import { createV3G0ApprovalEnvelope, verifyClaimsShape, verifyV3G0ApprovalSet, v3G0AuthorityKeyRecord,
  verifyV3G0PolicyRecord, V3_G0_APPROVAL_CLAIMS_FORMAT, V3_G0_AUTHORITY_POLICY_FORMAT,
  V3_G0_AUTHORITY_POLICY_PROFILE } from './lib/v3-g0-approval.mjs';
import { frameSuccessorClaims, verifySuccessorDecision } from './lib/v3-m1-authorization.mjs';
import { buildV3G0AcceptanceCheckpoint, verifyV3G0AcceptanceCheckpoint } from './lib/v3-g0-checkpoint.mjs';

const max = 1024 * 1024;
const bytes = path => readBoundedV3ReviewFile(resolve(path), max, 'authority input');
const json = async path => parseJsonBytesStrict(await bytes(path), { maxBytes: max, maxDepth: 64 });
const sha3 = data => createHash('sha3-512').update(data).digest('hex');
function pinned(data, expected) {
  if (!/^[0-9a-f]{128}$/.test(expected) || sha3(data) !== expected) throw new Error('independent digest mismatch');
}
async function secretFromPipe() {
  const [secret] = await readV3BackupSecrets(1, { terminal: false, signal: new AbortController().signal,
    adapter: { assertSecretPipe(fd) {
      const s = fs.fstatSync(fd);
      if (!s.isFIFO() && !s.isSocket()) throw new Error('descriptor 3 must be a pipe');
    } } });
  return secret;
}
function generate(path, passphrase) {
  const parent = dirname(resolve(path));
  const info = fs.lstatSync(parent);
  if (!info.isDirectory() || fs.realpathSync(parent) !== parent || (info.mode & 0o077) !== 0 ||
      info.uid !== process.getuid()) throw new Error('key output requires a private owner-controlled directory');
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
  const encrypted = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase });
  const keyFd = fs.openSync(path, 'wx', 0o600);
  try {
    fs.writeFileSync(keyFd, encrypted);
    fs.fsyncSync(keyFd);
  } finally { fs.closeSync(keyFd); }
  const dirFd = fs.openSync(parent, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
  try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
  return { encryptedKeySha3_512: sha3(encrypted), key: v3G0AuthorityKeyRecord({ publicKey }) };
}
async function run([verb, ...args]) {
  const arity = { keygen: 1, policy: 1, request: 5, sign: 4, 'successor-sign': 4, 'successor-receipt': 2, verify: 2, 'checkpoint-build': 2, 'checkpoint-verify': 3 };
  if (!Object.hasOwn(arity, verb) || args.length !== arity[verb]) throw new Error('invalid authority command or argument count');
  assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  const [one, two, three, four, five] = args;
  if (verb === 'keygen') {
    const secret = await secretFromPipe();
    try { return generate(one, secret); } finally { secret.fill(0); }
  }
  if (verb === 'policy') {
    const policy = { ...await json(one), format: V3_G0_AUTHORITY_POLICY_FORMAT, gate: 'G0',
      profile: V3_G0_AUTHORITY_POLICY_PROFILE, status: 'active' };
    verifyV3G0PolicyRecord(policy);
    return policy;
  }
  if (verb === 'request') {
    const policy = await json(one);
    pinned(canonical(policy), two);
    verifyV3G0PolicyRecord(policy);
    const subject = await json(three);
    if (!policy.principals.some(entry => entry.id === four && entry.roles.includes(five))) throw new Error('role absent from policy');
    const claims = { ...subject, authorityPolicySha3_512: two, decision: 'accept-g0-disabled',
      format: V3_G0_APPROVAL_CLAIMS_FORMAT, gate: 'G0', policySequence: policy.policySequence,
      principal: four, purpose: 'Quantum Vault v3 G0 technical authorization', role: five };
    verifyClaimsShape(claims);
    return claims;
  }
  if (verb === 'sign' || verb === 'successor-sign') {
    const claims = await json(one);
    pinned(canonical(claims), two);
    const successorFrame = verb === 'successor-sign' ? frameSuccessorClaims(claims) : undefined;
    if (!successorFrame) verifyClaimsShape(claims);
    const pem = await bytes(three);
    pinned(pem, four);
    if (!pem.subarray(0, 37).equals(Buffer.from('-----BEGIN ENCRYPTED PRIVATE KEY-----'))) throw new Error('encrypted PKCS#8 required');
    const passphrase = await secretFromPipe();
    try {
      const privateKey = createPrivateKey({ key: pem, format: 'pem', passphrase });
      const { keyId } = v3G0AuthorityKeyRecord({ publicKey: createPublicKey(privateKey) });
      if (successorFrame) {
        if (claims.keyId !== keyId) throw new Error('successor claims target a different key');
        return { principal: claims.principal, role: claims.role, keyId,
          signature: cryptoSign(null, successorFrame, privateKey).toString('base64') };
      }
      return createV3G0ApprovalEnvelope({ claims, privateKey, keyId });
    } finally { passphrase.fill(0); }
  }
  const options = await json(one);
  if (verb === 'successor-receipt') return { decisionDigest: verifySuccessorDecision({ ...options, policyDigest: two }) };
  if (verb === 'verify') return verifyV3G0ApprovalSet({ ...options, expectedAuthorityPolicyDigest: two });
  const input = { readinessOptions: options, expectedAuthorityPolicyDigest: two };
  if (verb === 'checkpoint-build') return buildV3G0AcceptanceCheckpoint(input);
  return verifyV3G0AcceptanceCheckpoint({ ...input, checkpoint: await json(three) });
}
try {
  process.stdout.write(canonical(await run(process.argv.slice(2))));
} catch (error) {
  process.stderr.write(`G0 authority command refused: ${error.code || error.message}\n`);
  process.exitCode = 1;
}
