import * as cryptoModule from 'node:crypto';
import { createPrivateKey, createPublicKey, randomUUID, sign, verify } from 'node:crypto';
import { Socket } from 'node:net';
import path from 'node:path';
import { canonicalizeJsonToBytes as canonical } from '../../crypto/manifest/jcs.js';
import { decodeV3CanonicalJson } from '../../crypto/v3/format/canonical-json.js';
import { compareV3TypedReferences, validateV3TypedReference } from '../../crypto/v3/digest-profile.js';
import { V3_PERSONAL_MAXIMUM_CAPSULES, V3_PERSONAL_THRESHOLD_PROFILE_ID } from '../../crypto/v3/archive-objects/archive-state.js';
import { emitResharedPersonalCohort, reshareGeometry } from '../../crypto/v3/create-archive.js';
import { checkV3M2Cancellation as check } from '../../crypto/v3/m2/common.js';
import { exportExploratoryV3RecoveryIntent } from '../../crypto/v3/m2/recovery-intent.js';
import { verifyExploratoryV3Qvic, disposeExploratoryV3VerifiedQvic } from '../../crypto/v3/m2/qvic.js';
import { copyExploratoryV3QvclRecordBytes } from '../../crypto/v3/m2/qvcl.js';
import { withExploratoryV3ReconstructedSecret } from '../../crypto/v3/m2/qvsh.js';
import { withExploratoryV3ReconstructedQvpl } from '../../crypto/v3/m2/qvfr.js';
import { createExploratoryV3DiscardPublication, recoverExploratoryV3Kit, V3_KIT_CAPSULE_MAXIMUM_BYTES } from './v3-node-kit-recovery.js';
import { captureRetentionDirectories, createKitPublisher, publishPins, selectExploratoryV3SelfCheckSubsets } from './v3-node-kit-transaction.js';
import { readExploratoryV3File } from './v3-node-file-transaction.js';
import { assertExploratoryV3PreservedReader } from './v3-offline-reader.js';
import { exploratoryV3AdapterEnvironment } from './v3-platform-tuples.js';

import { V3_SIGNATURE_SUITE_ID, V3_COMPOSITE_SIGNATURE_SUITE_ID, RESHARE_QSIG_RECORD_PROFILE } from '../../crypto/v3/archive-objects/signature-input.js';
import { inspectExploratoryV3Qsig, encodeExploratoryV3QsigVector, compositeSignerReferences } from '../../crypto/v3/auth/qsig.js';
import { deriveExploratoryV3MlDsa87PublicKeyReference, parseExploratoryV3MlDsa87Spki } from '../../crypto/v3/auth/ml-dsa-87-key.js';
import { parseExploratoryV3SlhDsaSha2_256sSpki } from '../../crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import { signCandidateCompositeQsig } from '../../crypto/v3/providers/node-native-slh-dsa.js';

export const RESHARE_RECEIPT_MAXIMUM_BYTES = 53_483;

const PROFILE = 'QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1';
const CONTEXT = Buffer.from(PROFILE, 'ascii');
const MAX_QVPL = 1_048_576;
const equal = (a, b) => Buffer.from(a.buffer, a.byteOffset, a.byteLength).equals(b);
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));

export async function readPersonalReshareSigningKey({ adapter, signal }) {
  check(signal);
  adapter.assertSecretPipe(3);
  const stream = new Socket({ fd: 3, readable: true, writable: false });
  const bytes = Buffer.alloc(16_384);
  const abort = () => stream.destroy(new Error('signing key read stopped'));
  const deadline = setTimeout(abort, 30_000);
  signal.addEventListener('abort', abort, { once: true });
  let length = 0;
  try {
    for await (const chunk of stream) {
      try {
        if (chunk.length > bytes.length - length) throw new Error('key input exceeds cap');
        bytes.set(chunk, length);
        length += chunk.length;
      } finally { chunk.fill(0); }
    }
    check(signal);
    // One complete DER SEQUENCE. The runtime parser alone accepts trailing bytes.
    const prefix = bytes[1];
    const long = prefix & 0x80 ? prefix & 0x7f : 0;
    if (length < 2 || bytes[0] !== 0x30 || (prefix === 0x80) || long > 2 || (long && bytes[2] === 0)) throw new Error('invalid key framing');
    const size = long ? bytes.readUIntBE(2, long) : prefix;
    if (size + 2 + long !== length || (long && size < 128)) throw new Error('invalid key length');
    const key = createPrivateKey({ key: bytes.subarray(0, length), format: 'der', type: 'pkcs8' });
    if (key.asymmetricKeyType !== 'ml-dsa-87') throw new Error('owner key type');
    return key;
  } finally {
    clearTimeout(deadline);
    bytes.fill(0);
    signal.removeEventListener('abort', abort);
    stream.destroy();
  }
}

function readOwner(ownerPublicKey) {
  const key = createPublicKey({ key: ownerPublicKey, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ml-dsa-87' || !equal(key.export({ type: 'spki', format: 'der' }), ownerPublicKey)) {
    throw new Error('invalid independently retained owner public key');
  }
  return key;
}

function receiptSigner(suiteId, ownerPublicKey, ownerSlhPublicKey, digestProvider) {
  const ml = parseExploratoryV3MlDsa87Spki(ownerPublicKey);
  if (suiteId === V3_SIGNATURE_SUITE_ID && ownerSlhPublicKey === null) {
    return { raw: ml, signerKeyRef: deriveExploratoryV3MlDsa87PublicKeyReference({ publicKeyBytes: ml, digestProvider }).reference };
  }
  if (suiteId !== V3_COMPOSITE_SIGNATURE_SUITE_ID || !ownerSlhPublicKey) throw new Error('unsupported receipt owner profile');
  const raw = Buffer.concat([ml, parseExploratoryV3SlhDsaSha2_256sSpki(ownerSlhPublicKey)]);
  const refs = compositeSignerReferences({ publicKeyBytes: raw, digestProvider });
  return { raw, signerKeyRef: refs.reference, componentSignerKeyRefs: refs.componentRefs };
}

export async function signPersonalReshareQsig({ record, digestProvider, ownerPublicKey, privateKey,
  suiteId = V3_SIGNATURE_SUITE_ID, ownerSlhPublicKey = null, slhPrivateKey = null }) {
  const { raw, signerKeyRef, componentSignerKeyRefs } = receiptSigner(suiteId, ownerPublicKey, ownerSlhPublicKey, digestProvider);
  if (!equal(createPublicKey(privateKey).export({ type: 'spki', format: 'der' }), ownerPublicKey)) throw new Error('wrong owner signing key');
  const signatureInputBytes = canonical({ authorizationContext: { actionContextRef: null, governanceRootRef: null, policyRef: null },
    continuityRecord: record, ...(componentSignerKeyRefs ? { componentSignerKeyRefs } : {}), formatGeneration: 3,
    purpose: 'personal-reshare-continuity', schema: 'quantum-vault-signature-input/v3', signatureSuite: suiteId,
    signerKeyRef, target: record.successor.cohortRef, version: 3 });
  if (suiteId === V3_COMPOSITE_SIGNATURE_SUITE_ID) return signCandidateCompositeQsig({
    candidateSuiteId: suiteId, signatureInputBytes, cryptoModule, digestProvider, privateKeys: [privateKey, slhPrivateKey] });
  if (slhPrivateKey !== null) throw new Error('unexpected SLH signing key');
  const { readExploratoryV3SignatureInput } = await import('../../crypto/v3/archive-objects/signature-input.js');
  readExploratoryV3SignatureInput({ bytes: signatureInputBytes, candidateSuiteId: suiteId, digestProvider });
  return encodeExploratoryV3QsigVector({ suiteCode: 1, candidateSuiteId: suiteId, signatureInputBytes, embeddedPublicKeyBytes: raw,
    signatureBytes: sign(null, signatureInputBytes, { key: privateKey, context: Buffer.alloc(0) }) });
}

export function verifyPersonalReshareReceipt({ receiptBytes, ownerPublicKey, predecessorIntent, successorIntent,
  digestProvider, receiptSuiteId = V3_SIGNATURE_SUITE_ID, ownerSlhPublicKey = null }) {
  if (receiptBytes?.[0] !== 0x7b) {
    const owner = receiptSigner(receiptSuiteId, ownerPublicKey, ownerSlhPublicKey, digestProvider);
    const inspected = inspectExploratoryV3Qsig({ bytes: receiptBytes, digestProvider, candidateSuiteId: receiptSuiteId });
    if (!inspected.embeddedPublicKeyBytes || !equal(owner.raw, inspected.embeddedPublicKeyBytes)) throw new Error('wrong receipt owner');
    const body = inspected.signatureInput.value.continuityRecord;
    for (const [branch, pin] of [[body.predecessor, predecessorIntent], [body.successor, successorIntent]]) {
      if (pin.expectedArchiveStateProfileId !== V3_PERSONAL_THRESHOLD_PROFILE_ID
        || !compareV3TypedReferences(branch.cohortRef, pin.expectedCohortRef)) throw new Error('unanchored continuity');
    }
    const sig = inspected.signatureBytes, msg = inspected.signatureInputBytes;
    const checks = [[readOwner(ownerPublicKey), sig.subarray(0, 4627)]];
    if (ownerSlhPublicKey) checks.push([createPublicKey({ key: ownerSlhPublicKey, type: 'spki', format: 'der' }), sig.subarray(4627)]);
    const results = checks.map(([key, component]) => {
      try { return verify(null, msg, { key, context: Buffer.alloc(0) }, component); }
      catch { return false; }
    });
    if (!results.every(Boolean)) throw new Error('invalid signed continuity');
    return true;
  }
  if (receiptSuiteId !== V3_SIGNATURE_SUITE_ID || ownerSlhPublicKey !== null) throw new Error('legacy receipt does not satisfy the selected suite');
  const { value } = decodeV3CanonicalJson(receiptBytes, { maximumBytes: 16_384 });
  if (!exact(value, ['record', 'signatureHex']) || typeof value.signatureHex !== 'string'
    || !/^[0-9a-f]{9254}$/.test(value.signatureHex)) throw new Error('invalid continuity signature framing');
  const { record } = value;
  const refs = { stateRef: 'archive-state', envelopeRef: 'envelope', payloadRef: 'immutable-payload', recoveryRouteRef: 'recovery-route' };
  if (!exact(record, ['profile', 'predecessor', 'successor', ...Object.keys(refs)]) || record.profile !== PROFILE) throw new Error('invalid continuity record');
  for (const [name, kind] of Object.entries(refs)) {
    validateV3TypedReference(record[name]);
    if (record[name].objectType !== kind) throw new Error('invalid continuity reference');
  }
  for (const [branch, intent, epoch] of [[record.predecessor, predecessorIntent, 0], [record.successor, successorIntent, 1]]) {
    if (!exact(branch, ['cohortRef', 'shareEpoch', 'threshold', 'capsules']) || branch.shareEpoch !== epoch
      || intent.expectedArchiveStateProfileId !== V3_PERSONAL_THRESHOLD_PROFILE_ID
      || !compareV3TypedReferences(branch.cohortRef, intent.expectedCohortRef)) throw new Error('unanchored continuity');
    reshareGeometry(branch.threshold, branch.capsules);
  }
  if ((record.predecessor.threshold === record.successor.threshold
    && record.predecessor.capsules === record.successor.capsules) || compareV3TypedReferences(record.predecessor.cohortRef, record.successor.cohortRef)
    || !verify(null, canonical(record), { key: readOwner(ownerPublicKey), context: CONTEXT }, Buffer.from(value.signatureHex, 'hex'))) {
    throw new Error('invalid signed continuity');
  }
  return true;
}

async function authenticateSet({ capsules, recoveryIntent, provider, signal }) {
  const sink = createExploratoryV3DiscardPublication();
  await recoverExploratoryV3Kit({ capsules, recoveryIntent, provider, candidates: [], publication: sink.operations, signal });
  if (!sink.complete) throw new Error('recovery did not complete');
}

export async function preparePersonalReshare({ capsules, recoveryIntent, provider, threshold, count, ownerPublicKey, privateKey, signal, receiptSuiteId = V3_SIGNATURE_SUITE_ID, ownerSlhPublicKey = null, slhPrivateKey = null }) {
  const geometry = reshareGeometry(threshold, count);
  if (recoveryIntent.expectedArchiveStateProfileId !== V3_PERSONAL_THRESHOLD_PROFILE_ID || provider.profile !== 'transparent'
    || !Array.isArray(capsules) || capsules.length < 2 || capsules.length > V3_PERSONAL_MAXIMUM_CAPSULES || privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ml-dsa-87'
    || !readOwner(ownerPublicKey).equals(createPublicKey(privateKey))) throw new Error('unusable predecessor or owner authority');
  const input = [], verified = [], borrowed = [];
  let archive, complete = false;
  try {
    for (const bytes of capsules) {
      if (!(bytes instanceof Uint8Array) || bytes.byteLength > 1_048_576) throw new Error('predecessor capsule exceeds local cap');
      input.push(Uint8Array.from(bytes));
    }
    // Freeze the actual selected bytes across the recovery and resharing passes.
    await authenticateSet({ capsules: input, recoveryIntent, provider, signal });
    const { digestProvider } = provider;
    for (const bytes of input) verified.push(await verifyExploratoryV3Qvic({ bytes: bytes.subarray(16), carrierKind: 'qvct', digestProvider, signal }));
    const first = verified[0];
    const record = (kind) => first.closure.records.find((item) => item.reference.objectType === kind);
    const state = record('archive-state'), cohort = record('custody-cohort'), route = record('recovery-route'), envelope = record('envelope');
    const original = cohort.value;
    if (original.shareEpoch !== 0 || original.shareCount > V3_PERSONAL_MAXIMUM_CAPSULES
      || (threshold === original.shareThreshold && count === original.shareCount)
      || new Set(verified.map((v) => v.capsule.descriptor.capsuleIndex)).size !== verified.length
      || verified.some((v) => v.capsule.fragment.originalLength > MAX_QVPL)) throw new Error('unsupported predecessor or unchanged geometry');
    const copy = ({ reference }) => {
      const bytes = copyExploratoryV3QvclRecordBytes({ qvcl: first.capsule.closureCarrier, reference, signal });
      borrowed.push(bytes);
      return bytes;
    };
    let recoverySecret;
    withExploratoryV3ReconstructedSecret({ authenticatedShares: verified.map((v) => v.capsule.share),
      threshold: original.shareThreshold, shareCount: original.shareCount, signal,
      consume: (secret) => { recoverySecret = Uint8Array.from(secret); borrowed.push(recoverySecret); } });
    const frame = new Uint8Array(first.capsule.fragment.originalLength);
    borrowed.push(frame);
    await withExploratoryV3ReconstructedQvpl({ authenticatedFragments: verified.map((v) => v.capsule.fragment), signal,
      consume: (chunks) => {
        let offset = 0;
        for (const chunk of chunks) { frame.set(chunk, offset); offset += chunk.length; }
        if (offset !== frame.length) throw new Error('incomplete ciphertext');
      } });
    archive = await emitResharedPersonalCohort({ stateBytes: copy(state), routeBytes: copy(route), envelopeBytes: copy(envelope),
      payloadFrameBytes: frame, recoverySecret, provider, threshold, capsules: count, signal });
    const subsets = selectExploratoryV3SelfCheckSubsets(geometry.capsules, geometry.threshold).subsets;
    for (const subset of [...subsets, archive.capsules.map((_, i) => i)]) {
      await authenticateSet({ capsules: subset.map((i) => archive.capsules[i]), recoveryIntent: archive.recoveryIntent, provider, signal });
    }
    const statement = { profile: RESHARE_QSIG_RECORD_PROFILE, envelopeRef: envelope.reference, stateRef: state.reference, payloadRef: state.value.payloadRef,
      recoveryRouteRef: route.reference, predecessor: { cohortRef: cohort.reference, shareEpoch: 0, threshold: original.shareThreshold, capsules: original.shareCount },
      successor: { cohortRef: archive.expectedCohortRef, shareEpoch: 1, threshold, capsules: count } };
    const receiptBytes = await signPersonalReshareQsig({ record: statement, digestProvider, ownerPublicKey, privateKey,
      suiteId: receiptSuiteId, ownerSlhPublicKey, slhPrivateKey });
    verifyPersonalReshareReceipt({ receiptBytes, digestProvider, receiptSuiteId, ownerSlhPublicKey, ownerPublicKey, predecessorIntent: recoveryIntent, successorIntent: archive.recoveryIntent });
    check(signal);
    complete = true;
    return { ...archive, receiptBytes, subsets };
  } finally {
    for (const bytes of [...borrowed, ...input]) bytes.fill(0);
    for (const v of verified) disposeExploratoryV3VerifiedQvic({ verifiedCapsule: v });
    if (!complete) for (const b of archive?.capsules ?? []) b.fill(0);
  }
}

export async function publishPersonalReshare({ adapter, provider, preservedReader, config, recoveryIntent, ownerPublicKey, privateKey, signal }) {
  assertExploratoryV3PreservedReader(preservedReader);
  if (exploratoryV3AdapterEnvironment(adapter) !== 'qualified' || preservedReader.profile !== 'transparent'
    || !Array.isArray(config.capsules) || config.capsules.length < 2 || config.capsules.length > V3_PERSONAL_MAXIMUM_CAPSULES
    || config.acknowledgeIndependentRetention !== true || config.pinOutputs.length !== 2) throw new Error('qualified transparent reader and independent retention required');
  reshareGeometry(config.threshold, config.capsuleDirectories.length);
  const directories = [...config.capsuleDirectories, ...config.pinOutputs.map((p) => path.dirname(p)), path.dirname(config.receiptOutput)];
  const parents = captureRetentionDirectories({ adapter, directories });
  const inputs = [], outputs = [];
  let archive;
  try {
    for (const filePath of config.capsules) inputs.push(readExploratoryV3File({ adapter, filePath, maximum: 1_048_576 }));
    archive = await preparePersonalReshare({ capsules: inputs, recoveryIntent, provider, threshold: config.threshold,
      count: config.capsuleDirectories.length, ownerPublicKey, privateKey, signal });
    const publish = createKitPublisher({ adapter, parents, outputs, signal, testOnlyFault: () => {} });
    const delivered = [];
    try {
      for (const [i, capsule] of archive.capsules.entries()) {
        const outputPath = path.join(config.capsuleDirectories[i], randomUUID() + '.qvct');
        publish('capsule', outputPath, capsule);
        const bytes = readExploratoryV3File({ adapter, filePath: outputPath, maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES });
        delivered.push(bytes);
        if (!equal(bytes, capsule)) throw new Error('capsule readback differs');
      }
      for (const subset of [...archive.subsets, delivered.map((_, i) => i)]) {
        await authenticateSet({ capsules: subset.map((i) => delivered[i]), recoveryIntent: archive.recoveryIntent, provider, signal });
      }
    } finally { for (const bytes of delivered) bytes.fill(0); }
    publish('continuity-receipt', config.receiptOutput, archive.receiptBytes);
    const readback = readExploratoryV3File({ adapter, filePath: config.receiptOutput, maximum: RESHARE_RECEIPT_MAXIMUM_BYTES });
    verifyPersonalReshareReceipt({ receiptBytes: readback, digestProvider: provider.digestProvider, ownerPublicKey, predecessorIntent: recoveryIntent, successorIntent: archive.recoveryIntent });
    publishPins({ publish, adapter, pins: config.pinOutputs, intentBytes: exportExploratoryV3RecoveryIntent(archive.recoveryIntent), signal });
    return { reshared: true, subsetsChecked: archive.subsets.length, outputs };
  } catch {
    return { reshared: false, outputs, error: signal?.aborted ? 'cancelled' : 'reshare-incomplete' };
  } finally {
    for (const bytes of [...inputs, ...(archive?.capsules ?? [])]) bytes.fill(0);
  }
}
