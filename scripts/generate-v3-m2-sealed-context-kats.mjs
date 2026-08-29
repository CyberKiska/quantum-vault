import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import {
  V3_SEALED_CARRIER_CONTEXTS,
  encodeExploratoryV3SealedCarrierContext,
} from '../src/core/crypto/v3/qenc/contexts.js';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(scriptDir, '..');
const outputPath = resolve(
  rootDir,
  'docs/schema/corpus/v3/m2/sealed-carrier-contexts.kat.json',
);
const SUITE_ID = 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1';
const SEALING_CONTEXT_ID = 'QV-SEALED-CAPSULE-CONTEXT-v1';

function sha3_512(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function buildOuterCore() {
  const bytes = Buffer.alloc(1_636);
  bytes.write('QVCS', 0, 'ascii');
  bytes.writeUInt16BE(3, 4);
  bytes.writeUInt16BE(0, 6);
  bytes.writeUInt16BE(1, 8);
  bytes.writeUInt16BE(1, 10);
  bytes.writeUInt32BE(1, 12);
  bytes.writeUInt32BE(1_048_576, 16);
  bytes.writeBigUInt64BE(65_536n, 20);
  bytes.writeBigUInt64BE(65_560n, 28);
  for (let index = 0; index < 1_568; index += 1) {
    bytes[36 + index] = ((index * 29) + 7) & 0xff;
  }
  for (let index = 0; index < 32; index += 1) bytes[1_604 + index] = 0xa0 + index;
  return bytes;
}

export function buildV3M2SealedCarrierContextKats() {
  const outerCore = buildOuterCore();
  const keyCheck = Buffer.from(Array.from({ length: 32 }, (_, index) => 0xc0 + index));
  const completeHeader = Buffer.concat([outerCore, keyCheck]);
  const recipientPublicKeyReference = {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: '11'.repeat(64),
    objectType: 'public-key',
  };
  const values = {
    sealedCarrierKeyContext: [
      3,
      SUITE_ID,
      SEALING_CONTEXT_ID,
      outerCore,
      recipientPublicKeyReference,
    ],
    sealedCarrierRecordKeyContext: [completeHeader, 0, 65_536, 65_536, 1],
    sealedCarrierRecordAad: [completeHeader, 0, 65_536, 65_536, 1],
  };
  const contextIds = [
    'sealedCarrierKeyContext',
    'sealedCarrierRecordKeyContext',
    'sealedCarrierRecordAad',
  ];
  const contexts = contextIds.map((id) => {
    const frame = Buffer.from(encodeExploratoryV3SealedCarrierContext(id, values[id]));
    return {
      id,
      purposeId: V3_SEALED_CARRIER_CONTEXTS[id].purpose,
      expectedFrameBytes: frame.byteLength,
      expectedFrameHex: frame.toString('hex'),
      expectedSha3_512: sha3_512(frame),
    };
  });
  return {
    format: 'quantum-vault-v3-m2-sealed-carrier-context-kat/v1',
    status: 'proposed-disabled-reference-vectors-not-independent-evidence',
    registryPath: 'docs/schema/v3/m2/sealed-carrier-registry.json',
    preimageProfile: 'qv-hash-frame-v1',
    suiteId: SUITE_ID,
    inputs: {
      outerCoreHex: outerCore.toString('hex'),
      outerCoreSha3_512: sha3_512(outerCore),
      keyCheckHex: keyCheck.toString('hex'),
      recipientPublicKeyReference,
      recipientPublicKeyReferenceJcsHex: Buffer.from(
        canonicalizeJsonToBytes(recipientPublicKeyReference),
      ).toString('hex'),
      record: {
        recordIndex: 0,
        plaintextLength: 65_536,
        ciphertextLength: 65_536,
        recordCount: 1,
      },
    },
    contexts,
    purposeSubstitutionNegatives: [
      {
        id: 'record-aad-as-record-key',
        requiredContextId: 'sealedCarrierRecordKeyContext',
        suppliedContextId: 'sealedCarrierRecordAad',
        expectedError: 'sealed-context-purpose-mismatch',
        expectedProviderCallCount: 0,
        plaintextCallbackForbidden: true,
      },
      {
        id: 'record-key-as-record-aad',
        requiredContextId: 'sealedCarrierRecordAad',
        suppliedContextId: 'sealedCarrierRecordKeyContext',
        expectedError: 'sealed-context-purpose-mismatch',
        expectedProviderCallCount: 0,
        plaintextCallbackForbidden: true,
      },
    ],
  };
}

async function main() {
  const expected = `${JSON.stringify(buildV3M2SealedCarrierContextKats(), null, 2)}\n`;
  if (process.argv.includes('--verify')) {
    const actual = await readFile(outputPath, 'utf8');
    if (actual !== expected) throw new Error('V3 M2 sealed-carrier context KAT corpus is stale');
    console.log(`V3 M2 sealed-carrier context KATs: VERIFIED PROPOSED-DISABLED (${sha3_512(canonicalizeJsonToBytes(JSON.parse(actual)))})`);
    return;
  }
  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, expected, { encoding: 'utf8', flag: 'w' });
  console.log(`V3 M2 sealed-carrier context KATs: GENERATED ${outputPath}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 M2 sealed-carrier context KATs: FAIL: ${error.message}`);
    process.exit(1);
  });
}
