import {
  createCipheriv,
  createDecipheriv,
  createHash,
} from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  V3_QENC_CONTEXTS,
  encodeExploratoryV3LocalRollbackSpoolRecordAad,
} from '../src/core/crypto/v3/qenc/contexts.js';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(scriptDir, '..');
const outputPath = resolve(rootDir, 'docs/schema/corpus/v3/m2/local-spool-contexts.kat.json');
function sha3_512(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function encrypt(key, nonce, aad, plaintext) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { ciphertext, tag: cipher.getAuthTag() };
}

function authenticationFails(key, nonce, aad, ciphertext, tag) {
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    decipher.update(ciphertext);
    decipher.final();
    return false;
  } catch {
    return true;
  }
}

function locateFieldValue(frame, fieldId) {
  let offset = 6;
  for (let index = 0; index < 3; index += 1) {
    const length = frame.readUInt16BE(offset);
    offset += 2 + length;
  }
  const fieldCount = frame.readUInt16BE(offset);
  offset += 2;
  for (let index = 0; index < fieldCount; index += 1) {
    const id = frame.readUInt16BE(offset);
    const length = Number(frame.readBigUInt64BE(offset + 4));
    const valueOffset = offset + 12;
    if (id === fieldId) return { length, offset: valueOffset };
    offset = valueOffset + length;
  }
  throw new Error(`QVHF field ${fieldId} is absent`);
}

function mutateUint64(frame, fieldId, value) {
  const output = Buffer.from(frame);
  const field = locateFieldValue(output, fieldId);
  if (field.length !== 8) throw new Error(`QVHF field ${fieldId} is not UINT64`);
  output.writeBigUInt64BE(BigInt(value), field.offset);
  return output;
}

function negative(id, aad, key, nonce, ciphertext, tag) {
  if (!authenticationFails(key, nonce, aad, ciphertext, tag)) {
    throw new Error(`local spool substitution ${id} did not fail authentication`);
  }
  return {
    id,
    substitutedAadHex: aad.toString('hex'),
    substitutedAadSha3_512: sha3_512(aad),
    expectedResult: 'authentication-failed',
    expectedAesGcmDecryptCalls: 1,
    plaintextCallbackForbidden: true,
  };
}

export function buildV3M2LocalSpoolKats() {
  const purpose = 'reconstructed-qvpl-before-payload-authentication';
  const sourceBindingSha3_512 = createHash('sha3-512')
    .update('QV-v3 fixed public expected payloadRef KAT', 'ascii')
    .digest();
  const plaintext = Buffer.from('51562d76332d6c6f63616c2d73706f6f6c2d4b41542d7265636f72642d30303031', 'hex');
  const recordIndex = 0;
  const recordCount = 1;
  const currentRecordPlaintextLength = plaintext.byteLength;
  const totalPlaintextLength = plaintext.byteLength;
  const aad = Buffer.from(encodeExploratoryV3LocalRollbackSpoolRecordAad([
    purpose,
    sourceBindingSha3_512,
    recordIndex,
    recordCount,
    currentRecordPlaintextLength,
    totalPlaintextLength,
  ]));
  const key = Buffer.from(Array.from({ length: 32 }, (_, index) => index));
  const noncePrefix = Buffer.from('a0a1a2a3a4a5a6a7', 'hex');
  const nonce = Buffer.alloc(12);
  noncePrefix.copy(nonce);
  nonce.writeUInt32BE(recordIndex, 8);
  const { ciphertext, tag } = encrypt(key, nonce, aad, plaintext);

  const spoolPurposes = [
    'authenticated-qvfr-from-qvct-source',
    'authenticated-qvfr-from-qvcs-pass2',
    'validated-qvrp-before-stage12-release',
    'reconstructed-qvpl-before-payload-authentication',
  ];
  const purposeContextFrames = spoolPurposes.map((spoolPurpose) => {
    const frame = Buffer.from(encodeExploratoryV3LocalRollbackSpoolRecordAad([
      spoolPurpose,
      sourceBindingSha3_512,
      recordIndex,
      recordCount,
      currentRecordPlaintextLength,
      totalPlaintextLength,
    ]));
    return {
      spoolPurpose,
      expectedFrameBytes: frame.byteLength,
      expectedFrameHex: frame.toString('hex'),
      expectedFrameSha3_512: sha3_512(frame),
    };
  });
  const purposeAad = Buffer.from(encodeExploratoryV3LocalRollbackSpoolRecordAad([
    'authenticated-qvfr-from-qvcs-pass2',
    sourceBindingSha3_512,
    recordIndex,
    recordCount,
    currentRecordPlaintextLength,
    totalPlaintextLength,
  ]));
  const changedSource = Buffer.from(sourceBindingSha3_512);
  changedSource[0] ^= 0x80;
  const sourceAad = Buffer.from(encodeExploratoryV3LocalRollbackSpoolRecordAad([
    purpose,
    changedSource,
    recordIndex,
    recordCount,
    currentRecordPlaintextLength,
    totalPlaintextLength,
  ]));
  const indexAad = mutateUint64(aad, 3, 1);

  const substitutionNegatives = [
    negative('purpose-substitution', purposeAad, key, nonce, ciphertext, tag),
    negative('source-identity-substitution', sourceAad, key, nonce, ciphertext, tag),
    negative('record-index-substitution', indexAad, key, nonce, ciphertext, tag),
    negative('record-count-substitution', mutateUint64(aad, 4, 2), key, nonce, ciphertext, tag),
    negative('current-record-length-substitution', mutateUint64(aad, 5, plaintext.byteLength - 1), key, nonce, ciphertext, tag),
    negative('total-length-substitution', mutateUint64(aad, 6, plaintext.byteLength - 1), key, nonce, ciphertext, tag),
  ];

  return {
    format: 'quantum-vault-v3-m2-local-spool-context-kat/v1',
    status: 'proposed-disabled-public-test-constants-not-independent-evidence',
    wireProfilePath: 'docs/schema/v3/m2/wire-profiles.json',
    providerRegistryPath: 'docs/schema/v3/registry/provider-operations.json',
    context: {
      id: 'localRollbackSpoolRecordAad',
      purposeId: V3_QENC_CONTEXTS.localRollbackSpoolRecordAad.purpose,
      expectedFrameBytes: aad.byteLength,
      expectedFrameHex: aad.toString('hex'),
      expectedFrameSha3_512: sha3_512(aad),
      purposeContextFrames,
    },
    publicInputs: {
      spoolPurpose: purpose,
      sourceBindingSha3_512Hex: sourceBindingSha3_512.toString('hex'),
      recordIndex,
      recordCount,
      currentRecordPlaintextLength,
      totalPlaintextLength,
      spoolKeyHex: key.toString('hex'),
      noncePrefixHex: noncePrefix.toString('hex'),
      nonceHex: nonce.toString('hex'),
      plaintextHex: plaintext.toString('hex'),
    },
    aes256Gcm: {
      aadHex: aad.toString('hex'),
      ciphertextHex: ciphertext.toString('hex'),
      tagHex: tag.toString('hex'),
      decryptedPlaintextHex: plaintext.toString('hex'),
    },
    substitutionNegatives,
    semanticConstructionNegatives: [
      { id: 'source-hash-63-bytes', expectedResult: 'format-invalid', expectedProviderCallCount: 0 },
      { id: 'record-count-zero', expectedResult: 'format-invalid', expectedProviderCallCount: 0 },
      { id: 'record-count-geometry-mismatch', expectedResult: 'format-invalid', expectedProviderCallCount: 0 },
      { id: 'record-index-equals-count', expectedResult: 'format-invalid', expectedProviderCallCount: 0 },
      { id: 'current-length-zero', expectedResult: 'format-invalid', expectedProviderCallCount: 0 },
      { id: 'total-length-one-over', expectedResult: 'resource-limit', expectedProviderCallCount: 0 },
    ],
    claims: {
      fixedValuesArePublicNonsecretTestConstants: true,
      providerOrReleaseEnabled: false,
      independentImplementationEvidence: false,
    },
  };
}

async function main() {
  const expected = `${JSON.stringify(buildV3M2LocalSpoolKats(), null, 2)}\n`;
  if (process.argv.includes('--verify')) {
    const actual = await readFile(outputPath, 'utf8');
    if (actual !== expected) throw new Error('V3 M2 local-spool KAT corpus is stale');
    console.log(`V3 M2 local-spool KATs: VERIFIED PROPOSED-DISABLED (${sha3_512(actual)})`);
    return;
  }
  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, expected, { encoding: 'utf8', flag: 'w' });
  console.log(`V3 M2 local-spool KATs: GENERATED ${outputPath}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 M2 local-spool KATs: FAIL: ${error.message}`);
    process.exit(1);
  });
}
