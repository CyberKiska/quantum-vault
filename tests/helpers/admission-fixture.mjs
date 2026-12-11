import { canonicalizeJsonToBytes as jcs } from '../../src/core/crypto/manifest/jcs.js';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import { verifyQvic } from '../../src/core/crypto/qvic.js';
import { writeQvsh } from '../../src/core/crypto/qvsh.js';
import { buildCohortMerkleTree } from '../../src/core/crypto/qcont/cohort-merkle.js';
import { readCustodyCohort } from '../../src/core/crypto/archive-objects/custody-cohort.js';
import { readQvcl } from '../../src/core/crypto/qvcl.js';

const text = new TextEncoder();
const u = (width, value) => {
  const bytes = new Uint8Array(width);
  const view = new DataView(bytes.buffer);
  if (width === 2) view.setUint16(0, value);
  else if (width === 4) view.setUint32(0, value);
  else view.setBigUint64(0, BigInt(value));
  return bytes;
};
const key = ref => `${ref.objectType}\0${ref.digestAlgorithm}\0${ref.digestValue}`;
export async function substituteOneRecoveryCapsule({ bytes, digestProvider }) {
  const verified = await verifyQvic({
    bytes, digestProvider,
  });
  const source = verified.capsule;
  const oldCohort = verified.closure.records.find(record =>
    record.reference.objectType === 'custody-cohort');

  const replacement = writeQvsh({
    coordinate: 1,
    evaluations: new Uint8Array(32).fill(0x7b),
    digestProvider: digestProvider,
  });
  const leaves = Array.from({ length: oldCohort.value.shareCount }, (_, index) => ({
    ...source.descriptor.merkleLeaf,
    capsuleIndex: index,
    fragmentIndex: index,
    shareCoordinate: index + 1,
    shareDigest: replacement.shareCommitment,
  }));
  const tree = buildCohortMerkleTree({
    canonicalLeafEntries: leaves.map(jcs), digestProvider: digestProvider,
  });
  const cohortBytes = jcs({ ...oldCohort.value, rootDescriptor: tree.descriptor });
  const cohort = readCustodyCohort({
    bytes: cohortBytes, digestProvider: digestProvider,
  });

  const records = source.closureCarrier.records.map(record =>
    record.reference.objectType === 'custody-cohort'
      ? { reference: cohort.reference, bytes: cohortBytes } : record
  ).sort((left, right) => key(left.reference) < key(right.reference) ? -1 : 1);
  const replaceRoot = roots => roots.map(root =>
    root.role === 'cohort' ? { ...root, reference: cohort.reference } : root);
  const closureBytes = jcs({
    ...source.closureCarrier.closure.value,
    dependencies: records.map(record => record.reference),
    requiredRoots: replaceRoot(source.closureCarrier.closure.value.requiredRoots),
  });
  const snapshotBytes = jcs({
    ...source.closureCarrier.snapshot.value,
    inventory: records.map(record => record.reference),
    criticalRoots: replaceRoot(source.closureCarrier.snapshot.value.criticalRoots),
  });
  const area = concatBytes(records.flatMap(record => [u(8, record.bytes.length), record.bytes]));
  const closure = concatBytes([
    text.encode('QVCL'), u(2, 3), u(2, 0),
    u(4, closureBytes.length), u(4, snapshotBytes.length),
    u(4, records.length), u(8, area.length), closureBytes, snapshotBytes, area,
  ]);
  const parsed = readQvcl({ bytes: closure, digestProvider: digestProvider });
  const descriptor = jcs({
    ...source.descriptor,
    closureRef: parsed.closure.reference,
    cohortRef: cohort.reference,
    merkleLeaf: leaves[0],
    merkleProofHex: Buffer.from(tree.proofs[0]).toString('hex'),
    packageSnapshotRef: parsed.snapshot.reference,
  });
  const fragment = concatBytes(source.fragment.frameChunks);
  return concatBytes([
    text.encode('QVIC'), u(2, 3), u(2, 0), u(4, descriptor.length), u(2, 41), u(2, 0),
    u(8, closure.length), u(8, fragment.length), descriptor, replacement.bytes, closure, fragment,
  ]);
}
