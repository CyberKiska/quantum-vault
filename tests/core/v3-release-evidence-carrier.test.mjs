import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  encodeV3ReleaseEvidenceCarrier,
  parseV3ReleaseEvidenceCarrier,
  verifyV3ReleaseEvidenceCarrier,
} from '../../scripts/lib/v3-release-evidence-carrier.mjs';
import { V3ReleaseEvidenceGraphError } from '../../scripts/lib/v3-release-evidence-graph.mjs';
import {
  verifyV3ReleaseEvidenceInstanceBundle,
  verifyV3ReleaseEvidenceInstances,
} from '../../scripts/verify-v3-release-evidence-instances.mjs';
import { loadSchemas } from './v3-release-evidence-graph.test.mjs';

async function loadCarrierInputs() {
  const schemas = structuredClone(await loadSchemas());
  schemas['carrier-manifest.schema.json'] = JSON.parse(await readFile(
    'docs/schema/v3/release-evidence/carrier-manifest.schema.json',
    'utf8',
  ));
  const carrier = await readFile('docs/schema/corpus/v3/release-evidence/positive.qvre');
  return { carrier, schemas };
}

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert(error instanceof V3ReleaseEvidenceGraphError, error?.stack || error);
    assert.equal(error.code, code, error?.stack || error);
    return true;
  });
}

test('bundled release-evidence carrier closes its positive graph and adversarial corpus', async () => {
  const report = await verifyV3ReleaseEvidenceInstances();
  assert.deepEqual({
    adversarialCases: report.adversarialCases,
    entries: report.entries,
    status: report.status,
  }, {
    adversarialCases: 4,
    entries: 24,
    status: 'verified-bundled-positive-adversarial-instance-contract',
  });
});

test('carrier parse and encode are byte-exact and preserve manifest entry semantics', async () => {
  const { carrier, schemas } = await loadCarrierInputs();
  const parsed = parseV3ReleaseEvidenceCarrier({ bytes: carrier, schemas });
  const encoded = encodeV3ReleaseEvidenceCarrier({ ...parsed, schemas });
  assert.deepEqual(encoded, carrier);
  assert.equal(verifyV3ReleaseEvidenceCarrier({ bytes: encoded, schemas }).graph.relationshipsValid, true);
});

test('carrier rejects shared mutable input, trailing bytes, and reserved-field changes', async () => {
  const { carrier, schemas } = await loadCarrierInputs();
  if (typeof SharedArrayBuffer !== 'undefined') {
    const shared = new Uint8Array(new SharedArrayBuffer(carrier.byteLength));
    shared.set(carrier);
    expectCode(
      () => parseV3ReleaseEvidenceCarrier({ bytes: shared, schemas }),
      'SHARED_RELEASE_BYTES_FORBIDDEN',
    );
  }
  expectCode(
    () => parseV3ReleaseEvidenceCarrier({ bytes: Buffer.concat([carrier, Buffer.from([0])]), schemas }),
    'TRUNCATED_RELEASE_CARRIER',
  );
  const reserved = Buffer.from(carrier);
  reserved.writeUInt16BE(1, 6);
  expectCode(
    () => parseV3ReleaseEvidenceCarrier({ bytes: reserved, schemas }),
    'INVALID_RELEASE_CARRIER_VERSION',
  );

  const malformedManifest = Buffer.from(carrier);
  malformedManifest[24] = 0xff;
  expectCode(
    () => parseV3ReleaseEvidenceCarrier({ bytes: malformedManifest, schemas }),
    'INVALID_RELEASE_CARRIER_MANIFEST',
  );

  const oneOverManifestLimit = Buffer.alloc(24);
  Buffer.from('QVRE', 'ascii').copy(oneOverManifestLimit);
  oneOverManifestLimit.writeUInt16BE(1, 4);
  oneOverManifestLimit.writeUInt32BE((1024 * 1024) + 1, 8);
  oneOverManifestLimit.writeUInt32BE(1, 12);
  expectCode(
    () => parseV3ReleaseEvidenceCarrier({ bytes: oneOverManifestLimit, schemas }),
    'RELEASE_GRAPH_RESOURCE_LIMIT',
  );
});

test('carrier rejects kind/media mismatches, path aliases, and schema substitution', async () => {
  const { carrier, schemas } = await loadCarrierInputs();
  const parsed = parseV3ReleaseEvidenceCarrier({ bytes: carrier, schemas });
  parsed.resourceRecords[0].mediaType = 'application/json';
  expectCode(
    () => encodeV3ReleaseEvidenceCarrier({ ...parsed, schemas }),
    'RELEASE_CARRIER_MEDIA_TYPE_MISMATCH',
  );

  const aliasing = parseV3ReleaseEvidenceCarrier({ bytes: carrier, schemas });
  aliasing.objectRecords[0].path = 'objects/A.json';
  aliasing.objectRecords[1].path = 'objects/a.json';
  expectCode(
    () => encodeV3ReleaseEvidenceCarrier({ ...aliasing, schemas }),
    'RELEASE_CARRIER_PATH_ALIAS',
  );

  const substitutedSchemas = structuredClone(schemas);
  substitutedSchemas['carrier-manifest.schema.json'].properties.generation.const = 4;
  expectCode(
    () => parseV3ReleaseEvidenceCarrier({ bytes: carrier, schemas: substitutedSchemas }),
    'RELEASE_CARRIER_SCHEMA_DIGEST_MISMATCH',
  );
});

test('instance success cannot be obtained by deleting or relabeling adversarial cases', async () => {
  const { carrier, schemas } = await loadCarrierInputs();
  const index = JSON.parse(await readFile('docs/schema/corpus/v3/release-evidence/index.json', 'utf8'));
  index.adversarialCases = [];
  assert.throws(
    () => verifyV3ReleaseEvidenceInstanceBundle({ carrierBytes: carrier, indexBytes: Buffer.from(JSON.stringify(index)), schemas }),
    /adversarial case contract mismatch/,
  );

  const relabeled = JSON.parse(await readFile('docs/schema/corpus/v3/release-evidence/index.json', 'utf8'));
  relabeled.adversarialCases[0].expectedCode = 'INVALID_RELEASE_CARRIER_VERSION';
  assert.throws(
    () => verifyV3ReleaseEvidenceInstanceBundle({ carrierBytes: carrier, indexBytes: Buffer.from(JSON.stringify(relabeled)), schemas }),
    /adversarial case contract mismatch/,
  );
});
