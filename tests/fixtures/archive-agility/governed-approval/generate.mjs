// Public deterministic synthetic inputs. Never use these keys for real approvals.
import * as crypto from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { canonicalizeJsonToBytes } from '../../../../src/core/crypto/manifest/jcs.js';
import { readExploratoryV3ArchiveState } from '../../../../src/core/crypto/v3/archive-objects/archive-state.js';
import {
  deriveExploratoryV3MlDsa87PublicKeyReference,
  V3_ML_DSA_87_SIGNATURE_SUITE_ID,
} from '../../../../src/core/crypto/v3/auth/ml-dsa-87-key.js';
import {
  deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
  V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
} from '../../../../src/core/crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import { encodeExploratoryV3QsigVector } from '../../../../src/core/crypto/v3/auth/qsig.js';
import { APPROVAL_AUDIT_PROFILE } from '../../../../scripts/lib/v31-governed-approval-auditor.mjs';
import { assertV3M2QualifiedFixtureRuntime } from '../../../../scripts/lib/v3-m2-qualified-runtime.mjs';
import { createDigestProvider, governance, request } from '../generate.mjs';

assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const digestProvider = await createDigestProvider();
const suite = [
  {
    family: 'ML-DSA',
    impl: ml_dsa87,
    code: 1,
    id: V3_ML_DSA_87_SIGNATURE_SUITE_ID,
    derive: deriveExploratoryV3MlDsa87PublicKeyReference,
  },
  {
    family: 'SLH-DSA',
    impl: slh_dsa_sha2_256s,
    code: 2,
    id: V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
    derive: deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
  },
];
const keys = suite.map((s) => s.impl.keygen(new Uint8Array(s.impl.lengths.seed).fill(101 + s.code)));
const fixtureSource = JSON.parse(
  await readFile(new URL('../../../../docs/schema/corpus/v3/preimages/stateId.source.json', import.meta.url)),
);
const vectors = [];
for (const mode of ['dual', 'any', 'unauthorized', 'integrity']) {
  const count = { dual: 2, any: 2, unauthorized: 1, integrity: 0 }[mode];
  const signers = keys.slice(0, count).map((key, i) => ({
    family: suite[i].family,
    eligible: mode !== 'any' || i === 1,
    authorized: mode !== 'unauthorized',
    publicKeyHex: Buffer.from(key.publicKey).toString('hex'),
  }));
  const required = mode === 'dual' ? ['ML-DSA', 'SLH-DSA'] : mode === 'unauthorized' ? ['ML-DSA'] : [];
  const checkpoint = {
    profile: APPROVAL_AUDIT_PROFILE,
    epoch: 17,
    governanceRootRef: governance,
    requiredFamilies: required,
    signers,
    mode: mode === 'integrity' ? 'integrity-only' : mode === 'any' ? 'any-eligible' : 'required-families',
  };
  const checkpointDigest = crypto.createHash('sha3-512').update(APPROVAL_AUDIT_PROFILE).update(
    Buffer.from([0]),
  )
    .update(canonicalizeJsonToBytes(checkpoint)).digest('hex');
  const policyRef = { ...governance, objectType: 'archive-approval-policy', digestValue: checkpointDigest };
  const state = {
    ...fixtureSource.source,
    governanceRootRef: governance,
    archiveApprovalPolicyRef: policyRef,
    operatingProfileId: 'QV-OPERATING-AUDITED-ARCHIVE-v1',
  };
  const { reference: target } = readExploratoryV3ArchiveState({
    bytes: canonicalizeJsonToBytes(state),
    digestProvider,
  });
  const responses = keys.slice(0, count).map((key, i) => {
    const { impl, derive, code, id } = suite[i];
    const signerKeyRef = derive({ digestProvider, publicKeyBytes: key.publicKey }).reference;
    const sigInput = request({ signerKeyRef, signatureSuite: id }, policyRef, target, governance);
    const sig = impl.sign(sigInput, key.secretKey, { extraEntropy: false });
    return Buffer.from(
      encodeExploratoryV3QsigVector({ signatureInputBytes: sigInput, signatureBytes: sig, suiteCode: code }),
    ).toString('base64');
  });
  const vector = {
    name: mode,
    checkpoint,
    checkpointDigest,
    state,
    stateDigest: target.digestValue,
    responses,
  };
  if (mode === 'dual') {
    const other = ml_dsa87.keygen(new Uint8Array(ml_dsa87.lengths.seed).fill(119));
    const signerKeyRef = suite[0].derive({ digestProvider, publicKeyBytes: other.publicKey }).reference;
    const message = request({ signerKeyRef, signatureSuite: suite[0].id }, policyRef, target, governance);
    const sig = ml_dsa87.sign(message, other.secretKey, { extraEntropy: false });
    other.secretKey.fill(0);
    for (
      const [name, embeddedPublicKeyBytes] of [['foreignResponse', null], [
        'embeddedForeignResponse',
        other.publicKey,
      ]]
    ) {
      vector[name] = Buffer.from(
        encodeExploratoryV3QsigVector({
          signatureInputBytes: message,
          signatureBytes: sig,
          suiteCode: 1,
          embeddedPublicKeyBytes,
        }),
      ).toString('base64');
    }
  }
  vectors.push(vector);
}
for (const key of keys) key.secretKey.fill(0);
await writeFile(new URL('vectors.json', import.meta.url), JSON.stringify(vectors) + '\n');
