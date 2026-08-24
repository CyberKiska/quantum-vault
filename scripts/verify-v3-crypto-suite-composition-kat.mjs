import { timingSafeEqual, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { encodeV3PreimageKatFrame } from './lib/v3-preimage-kat.mjs';
import {
  deriveV3CandidateFramedReference,
  encodeV3CandidateEnvelopeFrame,
  encodeV3CandidatePayloadFrame,
  encodeV3PayloadRecordAad,
  parseV3CandidateEnvelopeFrame,
  parseV3CandidatePayloadFrame,
  verifyV3CryptoSuiteCompositionContract,
} from './lib/v3-crypto-suite-composition.mjs';
import { readJsonStrict } from './lib/strict-json.mjs';

const KAT_PATH = 'docs/schema/corpus/v3/crypto-suite/composition.kat.json';
const HEX = /^(?:[0-9a-f]{2})*$/;
const te = new TextEncoder();

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function octets(value, label) {
  assert(typeof value === 'string' && HEX.test(value), `${label} must be lowercase hexadecimal octets`);
  return Buffer.from(value, 'hex');
}

function uint64(value) {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

function frame(purpose, fields) {
  return encodeV3PreimageKatFrame({
    purpose,
    fields: fields.map(([id, type, bytes]) => ({
      encodedValueHex: Buffer.from(bytes).toString('hex'), id, type,
    })),
  });
}

function kmac(key, input, length, customization) {
  return Buffer.from(kmac256(key, input, {
    dkLen: length,
    personalization: te.encode(customization),
  }));
}

function equalBytes(actual, expectedHex, label) {
  const expected = octets(expectedHex, label);
  assert(actual.byteLength === expected.byteLength && timingSafeEqual(actual, expected), `${label} mismatch`);
}

async function loadContract(rootDir) {
  const directory = resolve(rootDir, 'docs/schema/v3/crypto-suite');
  const [composition, commonSchema, envelopeSchema, limits, payloadSchema] = await Promise.all([
    readJsonStrict(resolve(directory, 'composition.json')),
    readJsonStrict(resolve(rootDir, 'docs/schema/v3/common-types.schema.json')),
    readJsonStrict(resolve(directory, 'envelope.schema.json')),
    readJsonStrict(resolve(rootDir, 'docs/schema/v3/resource-measurements/limits.json')),
    readJsonStrict(resolve(directory, 'payload-header.schema.json')),
  ]);
  return verifyV3CryptoSuiteCompositionContract({ composition, commonSchema, envelopeSchema, limits, payloadSchema });
}

export async function verifyV3CryptoSuiteCompositionKat({ kat, contract, cryptoProvider = webcrypto }) {
  assert(kat?.format === 'quantum-vault-v3-crypto-suite-composition-kat/v1', 'composition KAT format mismatch');
  assert(kat.status === 'proposed-disabled-public-test-data', 'composition KAT must remain proposed-disabled public test data');
  assert(Array.isArray(kat.claimLimits) && kat.claimLimits.length === 3, 'composition KAT claim limits mismatch');
  const { inputs, source, expected } = kat;
  const archiveId = octets(inputs.archiveId, 'archiveId');
  const dek = octets(inputs.dek, 'DEK');
  const payloadDomain = octets(inputs.payloadDomain, 'payloadDomain');
  const plaintext = octets(inputs.plaintextHex, 'plaintext');
  const recoveryRouteDigest = octets(inputs.recoveryRouteDigest, 'recoveryRouteDigest');
  const recoverySecret = octets(inputs.recoverySecret, 'recoverySecret');
  const slotId = octets(inputs.slotId, 'slotId');
  assert(archiveId.byteLength === 32 && dek.byteLength === 32 && payloadDomain.byteLength === 32
    && recoveryRouteDigest.byteLength === 64 && recoverySecret.byteLength === 32 && slotId.byteLength === 32,
  'composition KAT fixed input width mismatch');
  const headerBytes = Buffer.from(canonicalizeJsonToBytes(source.header));
  const payloadContext = frame('payload-key-context/v1', [
    [1, 'ASCII_ID', te.encode(source.header.cryptoSuiteId)],
    [2, 'ASCII_ID', te.encode(source.header.payloadSuiteId)],
    [3, 'OCTETS', archiveId],
    [4, 'OCTETS', payloadDomain],
    [5, 'CANONICAL_JCS', headerBytes],
  ]);
  equalBytes(payloadContext, expected.payloadContextHex, 'payload context');
  const kenc = kmac(dek, payloadContext, 32, 'QV-v3 payload encryption key');
  const kiv = kmac(dek, payloadContext, 32, 'QV-v3 payload IV key');
  equalBytes(kenc, expected.kencHex, 'Kenc');
  equalBytes(kiv, expected.kivHex, 'Kiv');
  const noncePrefix = kmac(kiv, payloadDomain, 8, 'QV-v3 payload nonce prefix');
  const nonce = Buffer.concat([noncePrefix, Buffer.alloc(4)]);
  equalBytes(noncePrefix, expected.noncePrefixHex, 'nonce prefix');
  equalBytes(nonce, expected.nonceHex, 'nonce');
  const aad = encodeV3PayloadRecordAad({
    header: source.header,
    recordIndex: 0,
    plaintextLength: plaintext.byteLength,
    ciphertextLength: plaintext.byteLength,
    recordCount: 1,
  });
  equalBytes(aad, expected.aadHex, 'payload AAD');
  const gcmKey = await cryptoProvider.subtle.importKey('raw', kenc, { name: 'AES-GCM' }, false, ['encrypt']);
  const encrypted = Buffer.from(await cryptoProvider.subtle.encrypt({
    name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128,
  }, gcmKey, plaintext));
  const ciphertext = encrypted.subarray(0, -16);
  const gcmTag = encrypted.subarray(-16);
  equalBytes(ciphertext, expected.ciphertextHex, 'GCM ciphertext');
  equalBytes(gcmTag, expected.gcmTagHex, 'GCM tag');
  const payloadFrame = encodeV3CandidatePayloadFrame({
    header: source.header,
    payloadSchema: contract.payloadSchema,
    records: [{ ciphertext, tag: gcmTag }],
    schemaRegistry: contract.schemaRegistry,
  });
  equalBytes(payloadFrame, expected.payloadFrameHex, 'payload frame');
  const payloadRef = deriveV3CandidateFramedReference({
    frameBytes: payloadFrame,
    objectType: 'immutable-payload',
    profileId: 'QV-PAYLOAD-FRAME-v1',
    purpose: 'payload-id/v1',
  });
  assert(payloadRef.digestValue === expected.payloadId, 'payloadId mismatch');
  parseV3CandidatePayloadFrame({ bytes: payloadFrame, payloadSchema: contract.payloadSchema, schemaRegistry: contract.schemaRegistry });

  const slotContext = frame('slot-kek-context/v1', [
    [1, 'UINT64', uint64(3)],
    [2, 'ASCII_ID', te.encode(source.header.cryptoSuiteId)],
    [3, 'ASCII_ID', te.encode(source.slot.slotSuiteId)],
    [4, 'ASCII_ID', te.encode(source.slot.slotKind)],
    [5, 'OCTETS', archiveId],
    [6, 'OCTETS', octets(payloadRef.digestValue, 'payloadId')],
    [7, 'OCTETS', slotId],
    [8, 'OCTETS', recoveryRouteDigest],
    [9, 'ASCII_ID', te.encode('wrap-dek')],
  ]);
  equalBytes(slotContext, expected.slotContextHex, 'slot context');
  const kek = kmac(recoverySecret, slotContext, 32, 'QV-v3 slot KEK');
  equalBytes(kek, expected.kekHex, 'slot KEK');
  const kwKey = await cryptoProvider.subtle.importKey('raw', kek, { name: 'AES-KW' }, false, ['wrapKey']);
  const dekCarrier = await cryptoProvider.subtle.importKey('raw', dek, { name: 'AES-GCM' }, true, ['encrypt']);
  const wrappedDek = Buffer.from(await cryptoProvider.subtle.wrapKey('raw', dekCarrier, kwKey, 'AES-KW'));
  equalBytes(wrappedDek, expected.wrappedDekHex, 'wrapped DEK');
  assert(source.slot.wrappedDEK === expected.wrappedDekHex, 'slot does not carry the expected wrapped DEK');

  const manifest = {
    archiveId: inputs.archiveId,
    cryptoSuiteId: source.header.cryptoSuiteId,
    payloadRef,
    schema: 'quantum-vault-envelope-manifest/v3',
    slotSetProfileId: 'QV-SLOT-SET-KMAC256-v1',
    slots: [source.slot],
    version: 3,
  };
  const tagKeyContext = frame('slot-set-tag-key-context/v1', [
    [1, 'UINT64', uint64(3)],
    [2, 'ASCII_ID', te.encode(source.header.cryptoSuiteId)],
    [3, 'ASCII_ID', te.encode(manifest.slotSetProfileId)],
    [4, 'OCTETS', archiveId],
    [5, 'OCTETS', octets(payloadRef.digestValue, 'payloadId')],
  ]);
  equalBytes(tagKeyContext, expected.slotTagKeyContextHex, 'slot-tag key context');
  const kslotTag = kmac(dek, tagKeyContext, 32, 'QV-v3 slot-set tag key');
  equalBytes(kslotTag, expected.kslotTagHex, 'slot-tag key');
  const tagInput = frame('slot-set-tag/v1', [
    [1, 'UINT64', uint64(3)],
    [2, 'ASCII_ID', te.encode(source.header.cryptoSuiteId)],
    [3, 'ASCII_ID', te.encode(manifest.slotSetProfileId)],
    [4, 'OCTETS', archiveId],
    [5, 'OCTETS', octets(payloadRef.digestValue, 'payloadId')],
    [6, 'CANONICAL_JCS', canonicalizeJsonToBytes(manifest)],
  ]);
  equalBytes(tagInput, expected.slotTagInputHex, 'slot-tag input');
  const slotSetTag = kmac(kslotTag, tagInput, 32, 'QV-v3 slot-set tag');
  equalBytes(slotSetTag, expected.slotSetTagHex, 'slot-set tag');
  const envelope = { envelopeProfileId: 'QV-CRYPTO-AGILE-ENVELOPE-v1', manifest, slotSetTag: expected.slotSetTagHex };
  const envelopeFrame = encodeV3CandidateEnvelopeFrame({
    envelope, envelopeSchema: contract.envelopeSchema, schemaRegistry: contract.schemaRegistry,
  });
  equalBytes(envelopeFrame, expected.envelopeFrameHex, 'envelope frame');
  const envelopeRef = deriveV3CandidateFramedReference({
    frameBytes: envelopeFrame,
    objectType: 'envelope',
    profileId: 'QV-ENVELOPE-FRAME-v1',
    purpose: 'envelope-id/v1',
  });
  assert(envelopeRef.digestValue === expected.envelopeId, 'envelopeId mismatch');
  parseV3CandidateEnvelopeFrame({ bytes: envelopeFrame, envelopeSchema: contract.envelopeSchema, schemaRegistry: contract.schemaRegistry });
  return { envelopeId: envelopeRef.digestValue, payloadId: payloadRef.digestValue };
}

export async function runV3CryptoSuiteCompositionKatCheck({ rootDir = process.cwd() } = {}) {
  const [kat, contract] = await Promise.all([
    readJsonStrict(resolve(rootDir, KAT_PATH)),
    loadContract(rootDir),
  ]);
  return verifyV3CryptoSuiteCompositionKat({ kat, contract });
}

async function main() {
  const report = await runV3CryptoSuiteCompositionKatCheck();
  console.log(`V3 crypto-suite composition KAT: VALID PROPOSED-DISABLED (payload ${report.payloadId}, envelope ${report.envelopeId})`);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) main().catch((error) => {
  console.error(`V3 crypto-suite composition KAT: FAIL: ${error?.message || error}`);
  process.exit(1);
});
