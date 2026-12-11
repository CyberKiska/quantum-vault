import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  ArchiveObjectError,
} from '../../src/core/crypto/archive-objects/common.js';
import {
  PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS,
  PUBLIC_DESCRIPTION_TITLE_MAXIMUM_CHARACTERS,
  readPublicDescription,
} from '../../src/core/crypto/archive-objects/public-description.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/publicDescriptionRef.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/publicDescriptionRef.kat.json';

let kat;
let provider;
let source;

before(async () => {
  [source, kat] = await Promise.all([
    readFile(SOURCE_PATH, 'utf8').then(JSON.parse),
    readFile(KAT_PATH, 'utf8').then(JSON.parse),
  ]);
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  provider = createBrowserBundledDigestProvider({ resolved });
});

function cloneDescription() {
  return structuredClone(source.source);
}

function read(value = source.source) {
  return readPublicDescription({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof ArchiveObjectError
    && error.code === code
    && !error.message.includes('Public test description')
    && !error.message.includes('secret');
}

test('PublicDescription reader matches the source-derived SHA3-512 identity KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'public-description',
  });
});

test('PublicDescription parsing does not confirm export, rendering, or source inference', () => {
  const result = read();
  assert.deepEqual({
    conformingBytesEnabled: result.conformingBytesEnabled,
    exportConfirmed: result.exportConfirmed,
    renderingSafetyEstablished: result.renderingSafetyEstablished,
    sourceMetadataInferred: result.sourceMetadataInferred,
    status: result.status,
  }, {
    conformingBytesEnabled: false,
    exportConfirmed: false,
    renderingSafetyEstablished: false,
    sourceMetadataInferred: false,
    status: 'exploratory-disabled',
  });
});

test('PublicDescription requires explicit acknowledgement and exact closed fields', () => {
  const unacknowledged = cloneDescription();
  unacknowledged.disclosureAcknowledged = false;
  assert.throws(
    () => read(unacknowledged),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const extra = cloneDescription();
  extra.sourceFilename = 'excluded';
  assert.throws(
    () => read(extra),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('PublicDescription enforces Unicode character bounds and media-type grammar', () => {
  const boundary = cloneDescription();
  boundary.title = '🔐'.repeat(PUBLIC_DESCRIPTION_TITLE_MAXIMUM_CHARACTERS);
  boundary.description = 'x'.repeat(PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS);
  boundary.mediaTypeHint = 'application/vnd.quantum-vault+json';
  assert.equal(read(boundary).value.mediaTypeHint, boundary.mediaTypeHint);

  for (const mutate of [
    (value) => { value.title = ''; },
    (value) => { value.title = 'x'.repeat(PUBLIC_DESCRIPTION_TITLE_MAXIMUM_CHARACTERS + 1); },
    (value) => { value.description = ''; },
    (value) => { value.description = 'x'.repeat(PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS + 1); },
    (value) => { value.mediaTypeHint = 'Text/Plain'; },
    (value) => { value.mediaTypeHint = 'text/plain; charset=utf-8'; },
  ]) {
    const candidate = cloneDescription();
    mutate(candidate);
    assert.throws(() => read(candidate));
  }
});

test('PublicDescription accepts explicit nulls but never omission', () => {
  const nullable = cloneDescription();
  nullable.description = null;
  nullable.mediaTypeHint = null;
  assert.equal(read(nullable).value.description, null);

  delete nullable.description;
  assert.throws(
    () => read(nullable),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );
});
