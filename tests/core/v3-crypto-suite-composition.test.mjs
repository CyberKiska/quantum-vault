import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  deriveV3CandidateFramedReference,
  encodeV3CandidateEnvelopeFrame,
  encodeV3CandidatePayloadFrame,
  encodeV3PayloadRecordAad,
  parseV3CandidateEnvelopeFrame,
  parseV3CandidatePayloadFrame,
  verifyV3CryptoSuiteCompositionContract,
} from '../../scripts/lib/v3-crypto-suite-composition.mjs';
import { runV3CryptoSuiteCompositionCheck } from '../../scripts/verify-v3-crypto-suite-composition.mjs';
import {
  runV3CryptoSuiteCompositionKatCheck,
  verifyV3CryptoSuiteCompositionKat,
} from '../../scripts/verify-v3-crypto-suite-composition-kat.mjs';

function ref(objectType, fill) {
  return { digestAlgorithm: 'QV-DIGEST-SHA3-512-v1', digestValue: fill.repeat(64), objectType };
}

async function loadContract() {
  const [composition, commonSchema, envelopeSchema, limits, payloadSchema] = await Promise.all([
    readFile('docs/schema/v3/crypto-suite/composition.json', 'utf8').then(JSON.parse),
    readFile('docs/schema/v3/common-types.schema.json', 'utf8').then(JSON.parse),
    readFile('docs/schema/v3/crypto-suite/envelope.schema.json', 'utf8').then(JSON.parse),
    readFile('docs/schema/v3/resource-measurements/limits.json', 'utf8').then(JSON.parse),
    readFile('docs/schema/v3/crypto-suite/payload-header.schema.json', 'utf8').then(JSON.parse),
  ]);
  return verifyV3CryptoSuiteCompositionContract({ composition, commonSchema, envelopeSchema, limits, payloadSchema });
}

function payloadHeader(plaintextLength = 17) {
  return {
    archiveId: '11'.repeat(32),
    chunkCount: plaintextLength === 0 ? 1 : Math.ceil(plaintextLength / 1048576),
    chunkPlaintextMaximumBytes: 1048576,
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    payloadDomain: '22'.repeat(32),
    payloadHeaderProfileId: 'QV-PAYLOAD-HEADER-v1',
    payloadSuiteId: 'QV-PAYLOAD-AES-256-GCM-CHUNKED-v1',
    plaintextLength,
    representationRootRef: ref('representation-manifest', '33'),
    schema: 'quantum-vault-immutable-payload-header/v3',
    version: 3,
  };
}

function thresholdSlot(slotFill = '10', routeFill = '40') {
  return {
    recoveryRouteRef: ref('recovery-route', routeFill),
    schema: 'quantum-vault-envelope-slot/v3',
    slotId: slotFill.repeat(32),
    slotKind: 'threshold-recovery',
    slotSuiteId: 'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1',
    version: 3,
    wrappedDEK: '55'.repeat(40),
  };
}

function mlKemSlot(slotFill = '20', recipientFill = '60') {
  return {
    kemCiphertext: '44'.repeat(1568),
    recipientAcceptanceKeyRef: ref('public-key', '70'),
    recipientKeyRef: ref('public-key', recipientFill),
    schema: 'quantum-vault-envelope-slot/v3',
    slotId: slotFill.repeat(32),
    slotKind: 'ml-kem-recipient',
    slotSuiteId: 'QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1',
    version: 3,
    wrappedDEK: '66'.repeat(40),
  };
}

function envelope(payloadRef, slots = [thresholdSlot(), mlKemSlot()]) {
  return {
    envelopeProfileId: 'QV-CRYPTO-AGILE-ENVELOPE-v1',
    manifest: {
      archiveId: '11'.repeat(32),
      cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
      payloadRef,
      schema: 'quantum-vault-envelope-manifest/v3',
      slotSetProfileId: 'QV-SLOT-SET-KMAC256-v1',
      slots,
      version: 3,
    },
    slotSetTag: '77'.repeat(32),
  };
}

test('ADR 009 composition is exact, proposed-disabled, and bound to ADR 008', async () => {
  const report = await runV3CryptoSuiteCompositionCheck();
  assert.deepEqual(report, {
    envelopePrefixBytes: 12,
    payloadPrefixBytes: 24,
    slotsMaximum: 255,
    status: 'proposed-disabled',
  });
});

test('composition KAT fixes KMAC, AES-GCM, AES-KW, payload, slot-tag, and envelope outputs', async () => {
  const report = await runV3CryptoSuiteCompositionKatCheck();
  assert.match(report.payloadId, /^[0-9a-f]{128}$/);
  assert.match(report.envelopeId, /^[0-9a-f]{128}$/);
  assert.notEqual(report.payloadId, report.envelopeId);
});

test('composition KAT rejects payload, slot-context, wrapped-DEK, tag, and approval-context substitution', async () => {
  const contract = await loadContract();
  const original = JSON.parse(await readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8'));
  const mutations = [
    (kat) => { kat.inputs.payloadDomain = `23${kat.inputs.payloadDomain.slice(2)}`; },
    (kat) => { kat.inputs.recoveryRouteDigest = `54${kat.inputs.recoveryRouteDigest.slice(2)}`; },
    (kat) => { kat.expected.wrappedDekHex = `00${kat.expected.wrappedDekHex.slice(2)}`; kat.source.slot.wrappedDEK = kat.expected.wrappedDekHex; },
    (kat) => { kat.expected.slotSetTagHex = `00${kat.expected.slotSetTagHex.slice(2)}`; },
    (kat) => { kat.source.slot.slotId = '45'.repeat(32); },
  ];
  for (const mutate of mutations) {
    const kat = structuredClone(original);
    mutate(kat);
    await assert.rejects(() => verifyV3CryptoSuiteCompositionKat({ kat, contract }));
  }
});

test('candidate payload and envelope frames round-trip exact canonical bytes and identities', async () => {
  const contract = await loadContract();
  const header = payloadHeader();
  const payloadBytes = encodeV3CandidatePayloadFrame({
    header,
    payloadSchema: contract.payloadSchema,
    records: [{ ciphertext: Buffer.from('candidate-payload', 'ascii'), tag: Buffer.alloc(16, 0xaa) }],
    schemaRegistry: contract.schemaRegistry,
  });
  const parsedPayload = parseV3CandidatePayloadFrame({ bytes: payloadBytes, payloadSchema: contract.payloadSchema, schemaRegistry: contract.schemaRegistry });
  assert.equal(JSON.stringify(parsedPayload.header), JSON.stringify(header));
  const payloadRef = deriveV3CandidateFramedReference({
    frameBytes: payloadBytes,
    objectType: 'immutable-payload',
    profileId: 'QV-PAYLOAD-FRAME-v1',
    purpose: 'payload-id/v1',
  });
  const envelopeDocument = envelope(payloadRef);
  const envelopeBytes = encodeV3CandidateEnvelopeFrame({ envelope: envelopeDocument, envelopeSchema: contract.envelopeSchema, schemaRegistry: contract.schemaRegistry });
  assert.equal(
    JSON.stringify(parseV3CandidateEnvelopeFrame({ bytes: envelopeBytes, envelopeSchema: contract.envelopeSchema, schemaRegistry: contract.schemaRegistry })),
    JSON.stringify(envelopeDocument),
  );
  const envelopeRef = deriveV3CandidateFramedReference({
    frameBytes: envelopeBytes,
    objectType: 'envelope',
    profileId: 'QV-ENVELOPE-FRAME-v1',
    purpose: 'envelope-id/v1',
  });
  assert.match(payloadRef.digestValue, /^[0-9a-f]{128}$/);
  assert.match(envelopeRef.digestValue, /^[0-9a-f]{128}$/);
  assert.notEqual(payloadRef.digestValue, envelopeRef.digestValue);
  const aad = encodeV3PayloadRecordAad({ header, recordIndex: 0, plaintextLength: 17, ciphertextLength: 17, recordCount: 1 });
  assert(aad.byteLength <= 4096);
});

test('payload framing rejects count, length, index, truncation, trailing-byte, and noncanonical substitution', async () => {
  const contract = await loadContract();
  const header = payloadHeader();
  const original = encodeV3CandidatePayloadFrame({
    header,
    payloadSchema: contract.payloadSchema,
    records: [{ ciphertext: Buffer.from('candidate-payload', 'ascii'), tag: Buffer.alloc(16, 0xaa) }],
    schemaRegistry: contract.schemaRegistry,
  });
  const mutations = [
    (bytes) => { bytes.writeUInt32BE(2, 12); },
    (bytes) => { bytes.writeBigUInt64BE(18n, 16); },
    (bytes) => { const headerLength = bytes.readUInt32BE(8); bytes.writeUInt32BE(1, 24 + headerLength); },
    (bytes) => bytes.subarray(0, bytes.byteLength - 1),
    (bytes) => Buffer.concat([bytes, Buffer.from([0])]),
  ];
  for (const mutate of mutations) {
    const bytes = Buffer.from(original);
    const result = mutate(bytes) || bytes;
    assert.throws(() => parseV3CandidatePayloadFrame({ bytes: result, payloadSchema: contract.payloadSchema, schemaRegistry: contract.schemaRegistry }));
  }
  const headerLength = original.readUInt32BE(8);
  const noncanonicalHeader = Buffer.from(`${JSON.stringify(header, null, 2)}\n`);
  const rewritten = Buffer.concat([
    Buffer.from(original.subarray(0, 8)),
    Buffer.alloc(4),
    original.subarray(12, 24),
    noncanonicalHeader,
    original.subarray(24 + headerLength),
  ]);
  rewritten.writeUInt32BE(noncanonicalHeader.byteLength, 8);
  assert.throws(() => parseV3CandidatePayloadFrame({ bytes: rewritten, payloadSchema: contract.payloadSchema, schemaRegistry: contract.schemaRegistry }), /RFC 8785/);
});

test('envelope semantics reject slot reordering, duplicate recipients/routes, role aliasing, and trailing bytes', async () => {
  const contract = await loadContract();
  const payloadRef = ref('immutable-payload', '80');
  const invalidDocuments = [
    envelope(payloadRef, [mlKemSlot(), thresholdSlot()]),
    envelope(payloadRef, [thresholdSlot('10', '40'), thresholdSlot('20', '40')]),
    envelope(payloadRef, [mlKemSlot('10', '60'), mlKemSlot('20', '60')]),
    envelope(payloadRef, [{ ...mlKemSlot('10'), recipientAcceptanceKeyRef: ref('public-key', '60') }]),
  ];
  for (const document of invalidDocuments) {
    assert.throws(() => encodeV3CandidateEnvelopeFrame({ envelope: document, envelopeSchema: contract.envelopeSchema, schemaRegistry: contract.schemaRegistry }));
  }
  const validBytes = encodeV3CandidateEnvelopeFrame({ envelope: envelope(payloadRef), envelopeSchema: contract.envelopeSchema, schemaRegistry: contract.schemaRegistry });
  assert.throws(() => parseV3CandidateEnvelopeFrame({ bytes: Buffer.concat([validBytes, Buffer.from([0])]), envelopeSchema: contract.envelopeSchema, schemaRegistry: contract.schemaRegistry }));
});

test('composition pin rejects approval inheritance, AES-KWP, provider authority, and status promotion', async () => {
  const base = await loadContract();
  const [commonSchema, limits] = await Promise.all([
    readFile('docs/schema/v3/common-types.schema.json', 'utf8').then(JSON.parse),
    readFile('docs/schema/v3/resource-measurements/limits.json', 'utf8').then(JSON.parse),
  ]);
  const mutations = [
    (composition) => { composition.status = 'accepted'; },
    (composition) => { composition.keyWrap.aesKwpAllowed = true; },
    (composition) => { composition.rewrap.approvalInheritance = 'implicit'; },
    (composition) => { composition.claimLimits[5] = 'provider API is format authority'; },
  ];
  for (const mutate of mutations) {
    const composition = structuredClone(base.composition);
    mutate(composition);
    assert.throws(() => verifyV3CryptoSuiteCompositionContract({
      composition,
      commonSchema,
      envelopeSchema: base.envelopeSchema,
      limits,
      payloadSchema: base.payloadSchema,
    }));
  }
  assert.equal(Buffer.from(canonicalizeJsonToBytes(base.composition)).byteLength < 1048576, true);
});
