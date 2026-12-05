import * as crypto from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { decodeV3CanonicalJson } from '../../src/core/crypto/v3/format/canonical-json.js';
import { readExploratoryV3ArchiveState } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { V3_SIGNATURE_INPUT_SCHEMA } from '../../src/core/crypto/v3/archive-objects/signature-input.js';
import {
  deriveExploratoryV3MlDsa87PublicKeyReference,
  V3_ML_DSA_87_SIGNATURE_SUITE_ID,
} from '../../src/core/crypto/v3/auth/ml-dsa-87-key.js';
import {
  deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
  V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
} from '../../src/core/crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import {
  inspectExploratoryV3Qsig,
  V3_QSIG_MAXIMUM_BYTES,
  verifyMatchedExploratoryV3QsigResponse,
} from '../../src/core/crypto/v3/auth/qsig.js';
import { compareV3TypedReferences } from '../../src/core/crypto/v3/digest-profile.js';
import { createNodeNativeV3MlDsa87VerificationProvider } from '../../src/core/crypto/v3/providers/node-native-ml-dsa.js';
import { createNodeNativeV3SlhDsaSha2_256sVerificationProvider } from '../../src/core/crypto/v3/providers/node-native-slh-dsa.js';
import { createNodeNativeExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/node-native.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../src/core/crypto/v3/providers/node-v3-plan.js';
import { assertV3M2QualifiedFixtureRuntime } from './v3-m2-qualified-runtime.mjs';

export const APPROVAL_AUDIT_PROFILE = 'QV-LOCAL-GOVERNED-APPROVAL-EXPERIMENT-v1';
const FAMILIES = new Map([
  ['ML-DSA', {
    suite: V3_ML_DSA_87_SIGNATURE_SUITE_ID,
    bytes: 2592,
    derive: deriveExploratoryV3MlDsa87PublicKeyReference,
    provider: createNodeNativeV3MlDsa87VerificationProvider,
  }],
  ['SLH-DSA', {
    suite: V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
    bytes: 64,
    derive: deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
    provider: createNodeNativeV3SlhDsaSha2_256sVerificationProvider,
  }],
]);
function check(condition) {
  if (!condition) throw new Error('governed approval audit refused');
}
function fields(obj, names) {
  check(
    obj !== null && typeof obj === 'object' && !Array.isArray(obj) &&
      Object.keys(obj).length === names.length && names.every((key) => Object.hasOwn(obj, key)),
  );
}
function snapshot(bytes, maximum) {
  check(
    bytes instanceof Uint8Array && !(bytes.buffer instanceof SharedArrayBuffer) &&
      bytes.length > 0 && bytes.length <= maximum,
  );
  return Buffer.from(bytes);
}
function hex(value, n) {
  return typeof value === 'string' && value.length === n && /^[0-9a-f]+$/u.test(value);
}
function orderedFamilies(values) {
  return Array.isArray(values) && values.length <= 2 &&
    values.every((f, i) => FAMILIES.has(f) && (i === 0 || values[i - 1] < f));
}
export async function openGovernedApprovalAuditor(profile) {
  check(profile === APPROVAL_AUDIT_PROFILE);
  assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  const resolved = await buildNodeV3SymmetricExploratoryPlan({
    cryptoModule: crypto,
    runtimeCrypto: crypto.webcrypto,
  });
  const digestProvider = createNodeNativeExploratoryDigestProvider({ cryptoModule: crypto, resolved });
  return async function audit(
    { stateBytes, expectedStateDigest, checkpointBytes, currentCheckpointDigest, currentEpoch, responses },
  ) {
    const bytes = snapshot(checkpointBytes, 8192);
    check(hex(currentCheckpointDigest, 128) && hex(expectedStateDigest, 128));
    const digest = crypto.createHash('sha3-512').update(APPROVAL_AUDIT_PROFILE).update(Buffer.from([0]))
      .update(bytes).digest('hex');
    check(digest === currentCheckpointDigest);
    const checkpoint = decodeV3CanonicalJson(bytes, {
      maximumBytes: 8192,
      maximumArrayItems: 2,
      maximumObjectMembers: 6,
      maximumDepth: 4,
      maximumStringUtf8Bytes: 5184,
    }).value;
    fields(checkpoint, ['profile', 'governanceRootRef', 'epoch', 'mode', 'signers', 'requiredFamilies']);
    check(
      checkpoint.profile === profile && Number.isSafeInteger(currentEpoch) && currentEpoch > 0 &&
        currentEpoch === checkpoint.epoch,
    );
    const state = readExploratoryV3ArchiveState({ bytes: snapshot(stateBytes, 16384), digestProvider });
    const { governanceRootRef, archiveApprovalPolicyRef: policyRef } = state.value;
    fields(checkpoint.governanceRootRef, ['objectType', 'digestAlgorithm', 'digestValue']);
    check(
      state.reference.digestValue === expectedStateDigest && governanceRootRef && policyRef &&
        compareV3TypedReferences(governanceRootRef, checkpoint.governanceRootRef) &&
        policyRef.digestValue === digest,
    );
    check(
      ['integrity-only', 'any-eligible', 'required-families'].includes(checkpoint.mode) &&
        orderedFamilies(checkpoint.requiredFamilies) &&
        (checkpoint.mode === 'required-families') === (checkpoint.requiredFamilies.length > 0) &&
        Array.isArray(checkpoint.signers) && checkpoint.signers.length <= 2 &&
        (checkpoint.mode === 'integrity-only') === (checkpoint.signers.length === 0) &&
        orderedFamilies(checkpoint.signers.map((s) => s?.family)) && Array.isArray(responses) &&
        responses.length <= 2,
    );
    const roster = checkpoint.signers.map((s) => {
      fields(s, ['family', 'publicKeyHex', 'eligible', 'authorized']);
      const suite = FAMILIES.get(s.family);
      check(
        typeof s.eligible === 'boolean' && typeof s.authorized === 'boolean' &&
          hex(s.publicKeyHex, 2 * suite.bytes),
      );
      const publicKey = Buffer.from(s.publicKeyHex, 'hex');
      return {
        ...s,
        suite,
        publicKey,
        ref: suite.derive({ digestProvider, publicKeyBytes: publicKey }).reference,
      };
    });
    check(checkpoint.requiredFamilies.every((f) => roster.some((s) => s.family === f)));
    const submitted = [];
    const responseCount = responses.length;
    for (let i = 0; i < responseCount; i++) submitted.push(snapshot(responses[i], V3_QSIG_MAXIMUM_BYTES));
    if (checkpoint.mode === 'integrity-only') check(submitted.length === 0);
    const observations = [];
    for (const carrier of submitted) {
      const inspected = inspectExploratoryV3Qsig({ bytes: carrier, digestProvider });
      const family = [...FAMILIES].find(([, suite]) => suite.suite === inspected.signatureSuite)?.[0];
      check(family !== undefined);
      const signer = roster.find((s) => s.family === family);
      check(inspected.embeddedPublicKeyBytes === null && !observations.some((s) => s.family === family));
      const claimedKey = inspected.signatureInput.value.signerKeyRef;
      const request = canonicalizeJsonToBytes({
        authorizationContext: { actionContextRef: null, governanceRootRef, policyRef },
        formatGeneration: 3,
        purpose: 'archive-state-approval',
        schema: V3_SIGNATURE_INPUT_SCHEMA,
        signatureSuite: inspected.signatureSuite,
        signerKeyRef: claimedKey,
        target: state.reference,
        version: 3,
      });
      check(Buffer.from(request).equals(inspected.signatureInputBytes));
      if (!signer || !compareV3TypedReferences(signer.ref, claimedKey)) {
        observations.push({
          family,
          signatureValid: null,
          signerPinned: false,
          algorithmEligible: signer?.eligible ?? null,
          signerAuthorized: false,
        });
        continue;
      }
      const math = await verifyMatchedExploratoryV3QsigResponse({
        bytes: carrier,
        digestProvider,
        outstandingSignatureInputBytes: request,
        publicKeyBytes: signer.publicKey,
        verifier: signer.suite.provider({ cryptoModule: crypto }),
      });
      observations.push({
        family: signer.family,
        signatureValid: math.valid,
        signerPinned: true,
        algorithmEligible: signer.eligible,
        signerAuthorized: signer.authorized,
      });
    }
    const effective = observations.filter((s) =>
      s.signatureValid && s.algorithmEligible && s.signerAuthorized
    );
    const satisfied = checkpoint.mode === 'integrity-only'
      ? null
      : observations.every((s) => s.signatureValid) &&
        (checkpoint.mode === 'any-eligible'
          ? effective.length > 0
          : checkpoint.requiredFamilies.every((f) => effective.some((s) => s.family === f)));
    return {
      stateIntegrity: 'matches-independent-state-pin',
      epoch: checkpoint.epoch,
      mode: checkpoint.mode,
      signatureRuleSatisfied: satisfied,
      observations,
      plaintextReleaseAuthorized: false,
      evidenceTime: 'not-evaluated',
    };
  };
}
