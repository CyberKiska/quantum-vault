import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

import {
  V3_M2_RECOVERY_PROVIDER_PREFLIGHT_VECTOR_SNAPSHOT,
} from '../../src/core/crypto/v3/m2/recovery-provider-preflight.js';

async function load(path) {
  return JSON.parse(await readFile(path, 'utf8'));
}

function sha3Hex(hex) {
  return createHash('sha3-512').update(Buffer.from(hex, 'hex')).digest('hex');
}

test('the browser-safe provider-preflight mirror exactly matches the shared JS/Rust corpus', async () => {
  const [authority, composition, mlKem, spool] = await Promise.all([
    load('docs/schema/corpus/v3/m2/provider-preflight.kat.json'),
    load('docs/schema/corpus/v3/crypto-suite/composition.kat.json'),
    load('docs/schema/corpus/v3/key-objects/ml-kem-1024.kat.json'),
    load('docs/schema/corpus/v3/m2/local-spool-contexts.kat.json'),
  ]);
  const expected = composition.expected;
  assert.deepEqual(V3_M2_RECOVERY_PROVIDER_PREFLIGHT_VECTOR_SNAPSHOT, {
    composition: {
      aadSha3_512: sha3Hex(expected.aadHex),
      archiveId: composition.inputs.archiveId,
      ciphertext: expected.ciphertextHex,
      dek: composition.inputs.dek,
      gcmTag: expected.gcmTagHex,
      kek: expected.kekHex,
      kenc: expected.kencHex,
      kiv: expected.kivHex,
      kslotTag: expected.kslotTagHex,
      noncePrefix: expected.noncePrefixHex,
      payloadContextSha3_512: sha3Hex(expected.payloadContextHex),
      payloadDomain: composition.inputs.payloadDomain,
      payloadId: expected.payloadId,
      plaintext: composition.inputs.plaintextHex,
      recoveryRouteDigest: composition.inputs.recoveryRouteDigest,
      recoverySecret: composition.inputs.recoverySecret,
      slotContextSha3_512: sha3Hex(expected.slotContextHex),
      slotId: composition.inputs.slotId,
      slotSetTag: expected.slotSetTagHex,
      slotTagInputSha3_512: sha3Hex(expected.slotTagInputHex),
      slotTagKeyContextSha3_512: sha3Hex(expected.slotTagKeyContextHex),
      wrappedDek: expected.wrappedDekHex,
    },
    mlKem: {
      ciphertextBase64: authority.mlKemDummyContinuation.ciphertextBase64,
      ciphertextSha3_512: authority.mlKemDummyContinuation.ciphertextSha3_512,
      privateKeySha3_512: mlKem.expected.expandedDecapsulationKeySha3_512,
      publicKeySha3_512: mlKem.expected.rawEncapsulationKeySha3_512,
      sharedSecret: authority.mlKemDummyContinuation.sharedSecretHex,
    },
    qvcsCallCounts: authority.callCounts.qvcs,
    qvcsTrace: authority.orderedTraces.qvcs,
    qvctCallCounts: authority.callCounts.qvct,
    qvctTrace: authority.orderedTraces.qvct,
    randomProbeBytes: authority.randomProbe.requestBytes,
    sealed: {
      aadSha3_512: authority.sealedCarrier.recordAadSha3_512,
      ivKey: authority.sealedCarrier.ivKeyHex,
      keyCheck: authority.sealedCarrier.keyCheckHex,
      keyContextSha3_512: authority.sealedCarrier.keyContextSha3_512,
      noncePrefix: authority.sealedCarrier.noncePrefixHex,
      plaintextSha3_512: authority.sealedCarrier.plaintextSha3_512,
      recordKey: authority.sealedCarrier.recordKeyHex,
      recordKeyContextSha3_512: authority.sealedCarrier.recordKeyContextSha3_512,
      recordRoot: authority.sealedCarrier.recordRootHex,
      sharedSecret: authority.sealedCarrier.sharedSecretHex,
      tag: authority.sealedCarrier.tagHex,
    },
    spool: {
      aadSha3_512: spool.context.expectedFrameSha3_512,
      ciphertext: spool.aes256Gcm.ciphertextHex,
      key: spool.publicInputs.spoolKeyHex,
      nonce: spool.publicInputs.nonceHex,
      plaintext: spool.aes256Gcm.decryptedPlaintextHex,
      sourceBinding: spool.publicInputs.sourceBindingSha3_512Hex,
      tag: spool.aes256Gcm.tagHex,
    },
  });
});
