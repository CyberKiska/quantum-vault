import * as nodeCrypto from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { fromHex, toHex } from '../src/core/crypto/bytes.js';
import { createBrowserBundledExploratoryDigestProvider } from '../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../src/core/crypto/v3/providers/browser-v3-plan.js';
import {
  defineExploratoryV3PayloadOperations,
  encryptExploratoryV3Payload,
} from '../src/core/crypto/v3/qenc/payload.js';

const OUTPUT_DIRECTORY = new URL('../docs/schema/corpus/v3/m2/qenc-records/', import.meta.url);
const METADATA_URL = new URL('index.json', OUTPUT_DIRECTORY);
const RECORD_MAXIMUM_BYTES = 1024 * 1024;
const te = new TextEncoder();

function sha3(bytes) {
  return nodeCrypto.createHash('sha3-512').update(bytes).digest('hex');
}

function plaintext(length) {
  return Uint8Array.from({ length }, (_, index) => (
    (197 * index + 29 * Math.floor(index / 256) + 0x53) & 0xff
  ));
}

function recordTagOffsets(frame) {
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const headerLength = view.getUint32(8, false);
  const recordCount = view.getUint32(12, false);
  const offsets = [];
  let offset = 24 + headerLength;
  for (let index = 0; index < recordCount; index += 1) {
    const ciphertextLength = view.getUint32(offset + 4, false);
    offset += 8 + ciphertextLength;
    offsets.push(offset);
    offset += 16;
  }
  if (offset !== frame.byteLength) throw new Error('generated QVPL geometry mismatch');
  return offsets;
}

const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
const capturedAad = [];
const operations = defineExploratoryV3PayloadOperations({
  decryptRecord: async () => { throw new Error('generator never decrypts'); },
  encryptRecord: async ({ aad, key, nonce, plaintext: cleartext }) => {
    capturedAad.push(Uint8Array.from(aad));
    const cryptoKey = await nodeCrypto.webcrypto.subtle.importKey(
      'raw', key, 'AES-GCM', false, ['encrypt'],
    );
    const encrypted = new Uint8Array(await nodeCrypto.webcrypto.subtle.encrypt({
      additionalData: aad,
      iv: nonce,
      name: 'AES-GCM',
      tagLength: 128,
    }, cryptoKey, cleartext));
    return {
      ciphertext: encrypted.slice(0, -16),
      tag: encrypted.slice(-16),
    };
  },
  kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(kmac256(key, input, {
    dkLen: outputBytes,
    personalization: te.encode(customization),
  })),
});

const inputs = Object.freeze({
  archiveId: '101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
  dekHex: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  payloadDomainHex: 'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
  representationRootRef: Object.freeze({
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: '33'.repeat(64),
    objectType: 'representation-manifest',
  }),
});

await mkdir(OUTPUT_DIRECTORY, { recursive: true });
const cases = [];
const negatives = [];
for (const definition of [
  { id: 'zero-plaintext', length: 0 },
  { id: 'two-record-short-final', length: RECORD_MAXIMUM_BYTES + 17 },
]) {
  capturedAad.length = 0;
  const cleartext = plaintext(definition.length);
  const encrypted = await encryptExploratoryV3Payload({
    archiveId: inputs.archiveId,
    dek: fromHex(inputs.dekHex),
    digestProvider,
    operations,
    payloadDomain: fromHex(inputs.payloadDomainHex),
    plaintext: cleartext,
    representationRootRef: inputs.representationRootRef,
  });
  const file = `${definition.id}.qvpl`;
  await writeFile(new URL(file, OUTPUT_DIRECTORY), encrypted.frameBytes);
  const tagOffsets = recordTagOffsets(encrypted.frameBytes);
  cases.push({
    aadHex: capturedAad.map(toHex),
    file,
    frameBytes: encrypted.frameBytes.byteLength,
    frameSha3_512: sha3(encrypted.frameBytes),
    header: encrypted.header,
    id: definition.id,
    payloadId: encrypted.reference.digestValue,
    plaintextLength: definition.length,
    plaintextSha3_512: sha3(cleartext),
    recordLengths: definition.length === 0 ? [0] : [RECORD_MAXIMUM_BYTES, 17],
  });

  const tampered = Uint8Array.from(encrypted.frameBytes);
  tampered[tagOffsets.at(-1)] ^= 0x80;
  const tamperedFile = `${definition.id}.tampered-final-tag.qvpl`;
  await writeFile(new URL(tamperedFile, OUTPUT_DIRECTORY), tampered);
  negatives.push({
    allocationCeilingBytes: RECORD_MAXIMUM_BYTES,
    expectedGcmDecryptCalls: tagOffsets.length,
    expectedPlaintextCallbackCount: 0,
    expectedProviderCallCount: tagOffsets.length,
    family: 'QVPL-payload-records',
    file: tamperedFile,
    firstFailingStage: 11,
    firstFailingSuborder: '8.1',
    frameSha3_512: sha3(tampered),
    id: `${definition.id}-tampered-final-tag`,
    internalErrorClass: 'payload-authentication-failed',
    plaintextCallbackForbidden: true,
    publicErrorClass: 'payload-authentication-failed',
    treatment: 'terminal-wipe-and-rollback',
  });
}

const metadata = {
  cases,
  format: 'quantum-vault-v3-qenc-record-kat/v1',
  inputs,
  negatives,
  status: 'proposed-disabled-reference-vectors-not-independent-evidence',
};
await writeFile(METADATA_URL, `${JSON.stringify(metadata, null, 2)}\n`);
