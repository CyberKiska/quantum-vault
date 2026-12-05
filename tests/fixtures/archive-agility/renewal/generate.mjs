// Reproducible public test keys, never deployment roots or trusted time.
import * as crypto from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { slh_dsa_sha2_256s as slh } from '@noble/post-quantum/slh-dsa.js';
import { canonicalizeJsonToBytes as jcs } from '../../../../src/core/crypto/manifest/jcs.js';
import {
  deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference as derive,
  V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID as suite,
} from '../../../../src/core/crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import { encodeExploratoryV3QsigVector } from '../../../../src/core/crypto/v3/auth/qsig.js';
import { createDigestProvider } from '../generate.mjs';
import { assertV3M2QualifiedFixtureRuntime } from '../../../../scripts/lib/v3-m2-qualified-runtime.mjs';
assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const profile = 'QV-LOCAL-EVIDENCE-SUCCESSION-EXPERIMENT-v1', realm = '31'.repeat(32);
export function hash(label, parts) {
  const sha = crypto.createHash('sha3-512').update(profile + '\0' + label + '\0', 'ascii');
  for (const bytes of parts) {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(bytes.length);
    sha.update(len);
    sha.update(bytes);
  }
  return sha.digest('hex');
}
const asHex = (b) => Buffer.from(b).toString('hex'), b64 = (b) => Buffer.from(b).toString('base64');
const keys = [51, 52, 53].map((n) => slh.keygen(new Uint8Array(slh.lengths.seed).fill(n)));
const [witness, oldKey, newKey] = keys;
const digestProvider = await createDigestProvider();
const subject = Buffer.from('Synthetic original object, signatures and previous policy\n');
const parts = [subject], proofs = [];
for (const [index, [earliest, latest]] of [[100, 102], [180, 184]].entries()) {
  const message = jcs({
    profile,
    action: 'witness-time',
    realm,
    index,
    imprint: hash('witness-imprint', parts),
    earliest,
    latest,
  });
  const signature = slh.sign(message, witness.secretKey, { extraEntropy: false });
  parts.push(message, signature);
  proofs.push({ earliest, latest, signature: b64(signature) });
}
const evidence = {
  profile,
  action: 'evidence-checkpoint',
  realm,
  epoch: 17,
  subjectDigest: hash('subject', [subject]),
  tip: hash('evidence-tip', parts),
  count: 2,
  witnessKey: asHex(witness.publicKey),
  witnessFrom: 80,
  witnessUntil: 240,
  asOf: 210,
  ineligibleFrom: 150,
};
const root = (key, epoch, previous) => ({
  profile,
  action: 'root',
  realm,
  epoch,
  previous,
  signerKey: asHex(key.publicKey),
});
const old = root(oldKey, 1, null), oldRoot = hash('root', [jcs(old)]);
const next = root(newKey, 2, oldRoot), newRoot = hash('root', [jcs(next)]);
const policy = {
  profile,
  action: 'rotation-checkpoint',
  realm,
  epoch: 24,
  oldRoot,
  newRoot,
  allowRotation: true,
};
const policyDigest = hash('checkpoint', [jcs(policy)]);
const ref = (objectType, digestValue) => ({
  objectType,
  digestValue,
  digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
});
const target = ref('governance-root', newRoot);
const responses = [oldKey, newKey].map((key, i) => {
  const signerKeyRef = derive({ digestProvider, publicKeyBytes: key.publicKey }).reference;
  const message = jcs({
    authorizationContext: {
      actionContextRef: null,
      policyRef: i === 0 ? ref('governance-policy', policyDigest) : null,
      governanceRootRef: i === 0 ? ref('governance-root', oldRoot) : target,
    },
    formatGeneration: 3,
    purpose: i === 0 ? 'governance-root-rotation' : 'governance-root-issuance',
    schema: 'quantum-vault-signature-input/v3',
    signatureSuite: suite,
    signerKeyRef,
    target,
    version: 3,
  });
  const signatureBytes = slh.sign(message, key.secretKey, { extraEntropy: false });
  return b64(encodeExploratoryV3QsigVector({ suiteCode: 2, signatureInputBytes: message, signatureBytes }));
});
const alternateFirst = b64(
  slh.sign(parts[1], witness.secretKey, { extraEntropy: new Uint8Array(32).fill(99) }),
);
for (const key of keys) key.secretKey.fill(0);
await writeFile(
  new URL('vectors.json', import.meta.url),
  JSON.stringify({
    subject: b64(subject),
    proofs,
    alternateFirst,
    evidence,
    evidenceDigest: hash('checkpoint', [jcs(evidence)]),
    old,
    next,
    policy,
    policyDigest,
    responses,
  }) + '\n',
);
