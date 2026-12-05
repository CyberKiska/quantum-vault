import * as crypto from 'node:crypto';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { decodeV3CanonicalJson } from '../../src/core/crypto/v3/format/canonical-json.js';
import {
  deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
  V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID as SUITE,
} from '../../src/core/crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import {
  inspectExploratoryV3Qsig,
  V3_QSIG_MAXIMUM_BYTES,
  verifyMatchedExploratoryV3QsigResponse,
} from '../../src/core/crypto/v3/auth/qsig.js';
import { createNodeNativeV3SlhDsaSha2_256sVerificationProvider } from '../../src/core/crypto/v3/providers/node-native-slh-dsa.js';
import { createNodeNativeExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/node-native.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../src/core/crypto/v3/providers/node-v3-plan.js';
import { assertV3M2QualifiedFixtureRuntime } from './v3-m2-qualified-runtime.mjs';

export const EVIDENCE_PROFILE = 'QV-LOCAL-EVIDENCE-SUCCESSION-EXPERIMENT-v1';
function requireThat(ok) {
  if (!ok) throw new Error('evidence or succession refused');
}
function hex(s, n = 128) {
  return typeof s === 'string' && s.length === n && /^[0-9a-f]+$/u.test(s);
}
function uint(n) {
  return Number.isSafeInteger(n) && n >= 0;
}
function snapshot(b, max) {
  requireThat(
    b instanceof Uint8Array && !(b.buffer instanceof SharedArrayBuffer) && b.length > 0 && b.length <= max,
  );
  return Buffer.from(b);
}
function hash(purpose, parts) {
  const h = crypto.createHash('sha3-512').update(EVIDENCE_PROFILE).update(Buffer.from([0])).update(purpose)
    .update(Buffer.from([0]));
  for (const b of parts) {
    const size = Buffer.alloc(4);
    size.writeUInt32BE(b.length);
    h.update(size).update(b);
  }
  return h.digest('hex');
}
function record(bytes, action, additional) {
  const value = decodeV3CanonicalJson(bytes, {
    maximumBytes: 4096,
    maximumArrayItems: 0,
    maximumDepth: 2,
    maximumObjectMembers: 16,
    maximumStringUtf8Bytes: 128,
  }).value;
  const names = ['profile', 'action', 'realm', ...additional];
  requireThat(
    value?.profile === EVIDENCE_PROFILE && value.action === action && hex(value.realm, 64) &&
      Object.keys(value).length === names.length && names.every((k) => Object.hasOwn(value, k)),
  );
  return value;
}
function checkpoint(bytes, pin, epoch, action, fields) {
  const data = snapshot(bytes, 4096);
  requireThat(hex(pin) && hash('checkpoint', [data]) === pin && uint(epoch) && epoch > 0);
  const cp = record(data, action, ['epoch', ...fields]);
  requireThat(cp.epoch === epoch);
  return cp;
}
function ref(objectType, digestValue) {
  return { digestAlgorithm: 'QV-DIGEST-SHA3-512-v1', digestValue, objectType };
}

export async function openEvidenceSuccessionAuditor(profile) {
  requireThat(profile === EVIDENCE_PROFILE);
  assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  const resolved = await buildNodeV3SymmetricExploratoryPlan({
    cryptoModule: crypto,
    runtimeCrypto: crypto.webcrypto,
  });
  const digestProvider = createNodeNativeExploratoryDigestProvider({ cryptoModule: crypto, resolved });
  const verifier = createNodeNativeV3SlhDsaSha2_256sVerificationProvider({ cryptoModule: crypto });
  async function auditEvidence(
    { subject, checkpointBytes, currentCheckpointDigest, currentEpoch, observations },
  ) {
    const cp = checkpoint(checkpointBytes, currentCheckpointDigest, currentEpoch, 'evidence-checkpoint', [
      'subjectDigest',
      'tip',
      'count',
      'witnessKey',
      'witnessFrom',
      'witnessUntil',
      'asOf',
      'ineligibleFrom',
    ]);
    const original = snapshot(subject, 8 * 1024 * 1024);
    requireThat(
      cp.subjectDigest === hash('subject', [original]) && hex(cp.tip) && hex(cp.witnessKey) &&
        uint(cp.count) && cp.count <= 8 &&
        [cp.witnessFrom, cp.witnessUntil, cp.asOf, cp.ineligibleFrom].every(uint) &&
        cp.witnessFrom < cp.witnessUntil &&
        Array.isArray(observations),
    );
    const signed = [];
    const count = observations.length;
    requireThat(uint(count) && count <= 8);
    for (let i = 0; i < count; i++) {
      const { earliest, latest, signature } = observations[i];
      requireThat(uint(earliest) && uint(latest) && earliest <= latest && signature?.length === 29792);
      signed.push({ earliest, latest, signature: snapshot(signature, 29792) });
    }
    const report = (historicalExistence, verifiedWitnessSignatures) => ({
      historicalExistence,
      verifiedWitnessSignatures,
      historicalAuthorship: 'not-established',
      archiveApprovalGranted: false,
      currentAuthorizationGranted: false,
    });
    if (!count && cp.count > 0) return report('indeterminate-missing-chain', 0);
    requireThat(count === cp.count);
    const parts = [original];
    const key = Buffer.from(cp.witnessKey, 'hex');
    let last = 0, withinTrust = cp.asOf >= cp.witnessFrom && cp.asOf < cp.witnessUntil;
    for (const [index, { earliest, latest, signature }] of signed.entries()) {
      requireThat(earliest >= last && latest <= cp.asOf);
      withinTrust &&= earliest >= cp.witnessFrom && latest < cp.witnessUntil;
      const message = canonical({
        profile,
        action: 'witness-time',
        realm: cp.realm,
        index,
        imprint: hash('witness-imprint', parts),
        earliest,
        latest,
      });
      requireThat(
        await verifier.verify({
          suiteId: SUITE,
          context: new Uint8Array(),
          message,
          publicKey: key,
          signature,
        }),
      );
      parts.push(message, signature);
      last = latest;
    }
    requireThat(hash('evidence-tip', parts) === cp.tip);
    if (!count) return report('indeterminate-missing-chain', 0);
    if (!withinTrust) return report('indeterminate-witness-trust', count);
    return report(
      signed[0].latest < cp.ineligibleFrom ? 'witnessed-before-cutoff' : 'indeterminate-at-or-after-cutoff',
      count,
    );
  }
  async function auditSuccession(
    {
      predecessorBytes,
      successorBytes,
      checkpointBytes,
      currentCheckpointDigest,
      currentEpoch,
      rotationResponse,
      issuanceResponse,
    },
  ) {
    const cp = checkpoint(checkpointBytes, currentCheckpointDigest, currentEpoch, 'rotation-checkpoint', [
      'oldRoot',
      'newRoot',
      'allowRotation',
    ]);
    requireThat(cp.allowRotation === true && hex(cp.oldRoot) && hex(cp.newRoot));
    const roots = [predecessorBytes, successorBytes].map((bytes) => {
      const raw = snapshot(bytes, 4096), manifest = record(raw, 'root', ['epoch', 'previous', 'signerKey']);
      requireThat(
        uint(manifest.epoch) && manifest.epoch > 0 && hex(manifest.signerKey) &&
          (manifest.epoch === 1 ? manifest.previous === null : hex(manifest.previous)),
      );
      return { ...manifest, digest: hash('root', [raw]) };
    });
    const [old, next] = roots;
    requireThat(
      cp.realm === old.realm && cp.realm === next.realm && old.digest === cp.oldRoot &&
        next.digest === cp.newRoot &&
        next.epoch === old.epoch + 1 && next.previous === old.digest && old.signerKey !== next.signerKey,
    );
    const target = ref('governance-root', next.digest);
    const responses = [rotationResponse, issuanceResponse].map((x) => snapshot(x, V3_QSIG_MAXIMUM_BYTES));
    for (let i = 0; i < 2; i++) {
      const key = Buffer.from(roots[i].signerKey, 'hex');
      const signerKeyRef =
        deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference({ digestProvider, publicKeyBytes: key })
          .reference;
      const message = canonical({
        authorizationContext: {
          actionContextRef: null,
          governanceRootRef: i === 0 ? ref('governance-root', old.digest) : target,
          policyRef: i === 0 ? ref('governance-policy', currentCheckpointDigest) : null,
        },
        formatGeneration: 3,
        purpose: i === 0 ? 'governance-root-rotation' : 'governance-root-issuance',
        schema: 'quantum-vault-signature-input/v3',
        signatureSuite: SUITE,
        signerKeyRef,
        target,
        version: 3,
      });
      requireThat(
        inspectExploratoryV3Qsig({ bytes: responses[i], digestProvider }).embeddedPublicKeyBytes === null,
      );
      const result = await verifyMatchedExploratoryV3QsigResponse({
        bytes: responses[i],
        outstandingSignatureInputBytes: message,
        publicKeyBytes: key,
        digestProvider,
        verifier,
      });
      requireThat(result.valid);
    }
    return {
      authorizedCandidate: true,
      successorEpoch: next.epoch,
      successorDigest: next.digest,
      installed: false,
    };
  }
  return { auditEvidence, auditSuccession };
}
