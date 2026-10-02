import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { readJsonStrict } from './lib/strict-json.mjs';

// Checks the private self-contained V3 format specification against the sources
// that own its constants. Every block below is rendered from a registry, a module
// export or a fact derived from the committed vectors, and the specification must
// embed that exact rendering between its markers. A constant that changes in its
// source, or is edited in the specification, fails here; nothing is written back.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const V3_FORMAT_SPECIFICATION_PATH = 'docs/internal/rework-v3/spec/v3-format-specification.md';

const WIRE = 'docs/schema/v3/m2/wire-profiles.json';
const SEALED = 'docs/schema/v3/m2/sealed-carrier-registry.json';
const COMPOSITION = 'docs/schema/v3/crypto-suite/composition.json';
const json = (id, file, extra = {}) => Object.freeze({ id, kind: 'json', file, ...extra });
const text = (id, file) => Object.freeze({ id, kind: 'json-text', file });

export const V3_FORMAT_SPECIFICATION_BLOCKS = Object.freeze([
  json('wire-conventions', WIRE, { pick: ['format', 'status', 'formatGeneration', 'integerEncoding',
    'unknownFlagsPolicy', 'trailingBytesPolicy'] }),
  json('wire-standards', WIRE, { path: 'standards' }),
  json('wire-non-claims', WIRE, { path: 'nonClaims' }),
  json('qvrp-representation', WIRE, { path: 'representation' }),
  json('qvsh-share', WIRE, { path: 'shamir' }),
  json('qvfr-fragment', WIRE, { path: 'erasure' }),
  json('qvcl-closure-carrier', WIRE, { path: 'closureCarrier' }),
  json('qvic-inner-capsule', WIRE, { path: 'innerCapsule' }),
  json('qvct-transparent-carrier', WIRE, { path: 'transparentCarrier' }),
  json('qvcs-sealed-carrier', WIRE, { path: 'sealedCarrier' }),
  json('recovery-execution', WIRE, { path: 'recoveryExecution' }),
  json('recovery-failure-order', WIRE, { path: 'failureOrder' }),
  json('recovery-result-taxonomy', WIRE, { path: 'resultTaxonomy' }),
  json('sealed-registry-suite', SEALED, { path: 'suite' }),
  json('sealed-registry-qvhf', SEALED, { path: 'qvhf' }),
  json('sealed-registry-contexts', SEALED, { path: 'contexts' }),
  json('sealed-registry-semantic-validation', SEALED, { path: 'semanticValidation' }),
  json('composition-suites', COMPOSITION, { pick: ['format', 'status', 'ownerAdr', 'standards', 'resourceProfile',
    'suiteIds'] }),
  json('composition-dek', COMPOSITION, { path: 'dek' }),
  json('qvpl-payload-frame', COMPOSITION, { path: 'payloadFrame' }),
  json('qvpl-payload-crypto', COMPOSITION, { path: 'payloadCrypto' }),
  json('qven-envelope-frame', COMPOSITION, { path: 'envelopeFrame' }),
  json('composition-key-wrap', COMPOSITION, { path: 'keyWrap' }),
  json('composition-slots', COMPOSITION, { path: 'slots' }),
  json('composition-slot-set-authentication', COMPOSITION, { path: 'slotSetAuthentication' }),
  json('composition-opening', COMPOSITION, { path: 'opening' }),
  json('composition-rewrap', COMPOSITION, { path: 'rewrap' }),
  json('composition-claim-limits', COMPOSITION, { path: 'claimLimits' }),
  json('ml-kem-1024-key-profile', 'docs/schema/v3/key-objects/ml-kem-1024-profile.json'),
  json('registry-algorithms', 'docs/schema/v3/registry/algorithms.json'),
  json('registry-preimages', 'docs/schema/v3/registry/preimages.json'),
  json('registry-error-codes', 'docs/schema/v3/registry/error-codes.json'),
  json('registry-object-types', 'docs/schema/v3/registry/object-types.json'),
  text('schema-recovery-intent', 'docs/schema/v3/m2/recovery-intent.schema.json'),
  text('schema-inner-capsule-descriptor', 'docs/schema/v3/m2/inner-capsule-descriptor.schema.json'),
  Object.freeze({ id: 'decoder-limits', kind: 'exports', module: 'src/core/crypto/v3/format/limits.js',
    names: ['V3_DECODER_PROFILE', 'V3_DECODER_LIMITS'] }),
  Object.freeze({ id: 'merkle-constants', kind: 'exports', module: 'src/core/crypto/v3/qcont/cohort-merkle.js',
    names: ['V3_COHORT_MERKLE_TREE_PROFILE_ID', 'V3_COHORT_MERKLE_HASH_ALGORITHM_ID',
      'V3_COHORT_MERKLE_MAXIMUM_LEAVES', 'V3_COHORT_MERKLE_MAXIMUM_SIBLINGS', 'V3_COHORT_MERKLE_HASH_BYTES',
      'V3_COHORT_MERKLE_PROOF_MAXIMUM_BYTES', 'V3_COHORT_MERKLE_ERROR_CODES'] }),
  Object.freeze({ id: 'hash-frame-constants', kind: 'exports', module: 'src/core/crypto/v3/digest-profile.js',
    names: ['V3_HASH_FRAME_MAGIC', 'V3_HASH_FRAME_VERSION', 'V3_DIGEST_ERROR_CODES'] }),
  Object.freeze({ id: 'hash-frame-grammar', kind: 'derived', name: 'hash-frame-grammar' }),
  Object.freeze({ id: 'kit-key-backup-profile', kind: 'derived', name: 'key-backup-profile' }),
  json('vector-index', 'docs/schema/corpus/v3/index.json', { exclude: ['invariants', 'criticalCases',
    'expectationProfiles', 'liveExecution'] }),
]);

const isScalar = (value) => value === null || typeof value !== 'object';
const isFlatObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length > 0 && Object.values(value).every(isScalar);

function tick(value) {
  const body = String(value).replace(/\r?\n/gu, ' ');
  const longest = Math.max(0, ...(body.match(/`+/gu) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longest + 1);
  const pad = body.startsWith('`') || body.endsWith('`') ? ' ' : '';
  return `${fence}${pad}${body}${pad}${fence}`;
}
const scalar = (value) => (typeof value === 'string' ? tick(value) : value === null ? 'null' : String(value));
const cell = (value) => (isScalar(value) ? scalar(value) : tick(JSON.stringify(value))).replaceAll('|', '\\|');

function tableLines(rows, indent) {
  const columns = [];
  for (const row of rows) for (const key of Object.keys(row)) if (!columns.includes(key)) columns.push(key);
  return ['', `${indent}| ${columns.join(' | ')} |`, `${indent}| ${columns.map(() => '---').join(' | ')} |`,
    ...rows.map((row) => `${indent}| ${columns.map((key) => (Object.hasOwn(row, key) ? cell(row[key]) : '')).join(' | ')} |`),
    ''];
}

function renderLines(value, indent = '') {
  if (isScalar(value)) return [`${indent}- ${scalar(value)}`];
  if (Array.isArray(value)) {
    if (value.length === 0) return [`${indent}- (empty)`];
    if (value.every(isScalar)) return value.map((item, index) => `${indent}${index + 1}. ${scalar(item)}`);
    if (value.every(isFlatObject)) return tableLines(value, indent);
    return value.flatMap((item, index) => [`${indent}- [${index}]`, ...renderLines(item, `${indent}  `)]);
  }
  const keys = Object.keys(value);
  if (keys.length === 0) return [`${indent}- (empty)`];
  return keys.flatMap((key) => (isScalar(value[key])
    ? [`${indent}- ${tick(key)}: ${scalar(value[key])}`]
    : [`${indent}- ${tick(key)}`, ...renderLines(value[key], `${indent}  `)]));
}

const sha3 = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
const hex = (bytes) => Buffer.from(bytes).toString('hex');

function atPath(value, dotted) {
  let current = value;
  for (const key of dotted.split('.')) {
    if (current === null || typeof current !== 'object' || !Object.hasOwn(current, key)) {
      throw new Error(`specification source path is missing: ${dotted}`);
    }
    current = current[key];
  }
  return current;
}

function exportedValue(value) {
  if (typeof value === 'bigint') return value.toString();
  if (value instanceof Uint8Array) return `hex:${hex(value)}`;
  return value;
}

// ---- derived facts -------------------------------------------------------------

// Parses every committed typed-digest frame with the grammar the specification
// states and returns only what all of them agree on.
async function deriveHashFrameGrammar(repository) {
  const index = await readJsonStrict(path.join(repository, 'docs/schema/corpus/v3/preimages/index.json'));
  const typeCodes = new Map();
  let generation; let profile;
  for (const { katPath } of index.vectors) {
    const kat = await readJsonStrict(path.join(repository, katPath));
    const frame = Buffer.from(kat.expectedFrameHex, 'hex');
    let offset = 0;
    const take = (length) => {
      if (offset + length > frame.length) throw new Error(`frame of ${kat.preimageId} is truncated`);
      const slice = frame.subarray(offset, offset + length);
      offset += length;
      return slice;
    };
    const ascii = () => take(take(2).readUInt16BE(0)).toString('ascii');
    if (hex(take(4)) !== '51564846' || take(2).readUInt16BE(0) !== 1) throw new Error('hash frame magic or version differs');
    const thisGeneration = ascii(); const thisProfile = ascii(); const purpose = ascii();
    generation ??= thisGeneration; profile ??= thisProfile;
    if (generation !== thisGeneration || profile !== thisProfile || purpose !== kat.purpose) {
      throw new Error(`frame header of ${kat.preimageId} disagrees`);
    }
    const count = take(2).readUInt16BE(0);
    if (count !== kat.fields.length) throw new Error(`field count of ${kat.preimageId} disagrees`);
    let previous = 0;
    for (const expected of kat.fields) {
      const id = take(2).readUInt16BE(0); const code = take(1)[0]; const zero = take(1)[0];
      const length = Number(take(8).readBigUInt64BE(0));
      const value = take(length);
      if (id <= previous || id !== expected.id || zero !== 0 || hex(value) !== expected.encodedValueHex) {
        throw new Error(`field ${expected.id} of ${kat.preimageId} disagrees`);
      }
      previous = id;
      if (typeCodes.has(expected.type) && typeCodes.get(expected.type) !== code) throw new Error('a type code is not unique');
      typeCodes.set(expected.type, code);
    }
    if (offset !== frame.length || sha3(frame) !== kat.expectedDigestValue) throw new Error(`frame of ${kat.preimageId} does not close`);
  }
  // The two base types no committed vector uses are learned from the reference
  // encoder's closed self-test purpose, which exercises all six.
  const { encodeExploratoryV3HashFrame, V3_DIGEST_PROFILE_SELF_TEST_PURPOSE } = await import(
    pathToFileURL(path.join(repository, 'src/core/crypto/v3/digest-profile.js')).href);
  const selfTest = Buffer.from(encodeExploratoryV3HashFrame({ purpose: V3_DIGEST_PROFILE_SELF_TEST_PURPOSE, fields: [
    { id: 1, type: 'OCTETS', value: new Uint8Array([1]) }, { id: 2, type: 'ASCII_ID', value: 'x' },
    { id: 3, type: 'UINT64', value: 1 }, { id: 4, type: 'BOOLEAN', value: true }, { id: 5, type: 'NULL', value: null },
    { id: 6, type: 'OCTETS', value: new Uint8Array([2]) }] }));
  let cursor = 4 + 2;
  for (let part = 0; part < 3; part += 1) cursor += 2 + selfTest.readUInt16BE(cursor);
  cursor += 2;
  for (const type of ['OCTETS', 'ASCII_ID', 'UINT64', 'BOOLEAN', 'NULL', 'OCTETS']) {
    const code = selfTest[cursor + 2];
    if (typeCodes.has(type) && typeCodes.get(type) !== code) throw new Error('the self-test frame disagrees with a vector');
    typeCodes.set(type, code);
    cursor += 12 + Number(selfTest.readBigUInt64BE(cursor + 4));
  }
  if (cursor !== selfTest.length) throw new Error('the self-test frame does not close');
  return {
    frame: 'magic[4]="QVHF" || UINT16_BE(version=1) || LP16(formatGeneration) || LP16(frameProfileId) || LP16(purposeId) || UINT16_BE(fieldCount) || fields',
    lp16: 'UINT16_BE(length) || ASCII bytes',
    field: 'UINT16_BE(fieldId) || UINT8(typeCode) || UINT8(0) || UINT64_BE(valueLength) || valueBytes',
    fieldIds: 'strictly ascending',
    formatGeneration: generation,
    frameProfileId: profile,
    typeCodes: Object.fromEntries([...typeCodes].sort((a, b) => a[1] - b[1])),
    digest: 'SHA3-512 over the complete frame',
    committedVectorsParsedAndClosed: index.vectors.length,
    selfTestFrameAgrees: true,
  };
}

// The closed 198-byte key-backup profile, taken from the committed public vector and
// the validator that admits it. Salt and IV are the only free header bytes.
const BACKUP_REGIONS = Object.freeze([
  { name: 'prefix', offset: 0, bytes: 35, fixed: true },
  { name: 'salt', offset: 35, bytes: 16, fixed: false },
  { name: 'pbkdf2-prf-iteration-and-cipher', offset: 51, bytes: 33, fixed: true },
  { name: 'iv', offset: 84, bytes: 16, fixed: false },
  { name: 'ciphertext-tag', offset: 100, bytes: 2, fixed: true },
  { name: 'ciphertext', offset: 102, bytes: 96, fixed: false },
]);

async function deriveKeyBackupProfile(repository) {
  const load = (file) => import(pathToFileURL(path.join(repository, file)).href);
  const { V3_M3_BACKUP_VECTOR } = await load('tests/helpers/v3-m3-backup-vector.mjs');
  const { V3_EXTERNAL_BACKUP_BYTES, validateExploratoryV3ExternalBackup } = await load(
    'src/core/crypto/v3/recipient-keys/external-backup.js');
  const vector = Uint8Array.from(Buffer.from(V3_M3_BACKUP_VECTOR.backupHex, 'hex'));
  validateExploratoryV3ExternalBackup(vector);
  const accepted = (bytes) => { try { validateExploratoryV3ExternalBackup(bytes); return true; } catch { return false; } };
  for (const region of BACKUP_REGIONS) {
    for (let offset = region.offset; offset < region.offset + region.bytes; offset += 1) {
      const flipped = vector.slice(); flipped[offset] ^= 1;
      if (accepted(flipped) !== !region.fixed) throw new Error(`key-backup region ${region.name} is not ${region.fixed ? 'fixed' : 'free'}`);
    }
  }
  const total = BACKUP_REGIONS.reduce((sum, region) => sum + region.bytes, 0);
  if (total !== V3_EXTERNAL_BACKUP_BYTES || vector.length !== total) throw new Error('key-backup profile length differs');
  return {
    container: 'RFC 5958 EncryptedPrivateKeyInfo with RFC 8018 PBES2: PBKDF2-HMAC-SHA256, AES-256-CBC',
    totalBytes: total,
    plaintext: 'the 86-byte seed-only RFC 9935 ML-KEM-1024 private key (22-byte fixed prefix, 64-byte seed)',
    secret: 'exactly 64 lowercase hexadecimal characters, generated by a CSPRNG',
    regions: BACKUP_REGIONS.map((region) => ({ name: region.name, offset: region.offset, bytes: region.bytes,
      content: region.fixed ? `fixed: ${hex(vector.subarray(region.offset, region.offset + region.bytes))}` : 'free' })),
    everyFixedOctetFlippedIsRefusedAndEveryFreeOctetFlippedIsAccepted: true,
  };
}

const DERIVED = Object.freeze({
  'hash-frame-grammar': deriveHashFrameGrammar,
  'key-backup-profile': deriveKeyBackupProfile,
});

// ---- rendering -------------------------------------------------------------------

export async function renderV3FormatSpecificationBlock(definition, repository = root) {
  let lines;
  if (definition.kind === 'json' || definition.kind === 'json-text') {
    let value = await readJsonStrict(path.join(repository, definition.file));
    if (definition.path) value = atPath(value, definition.path);
    if (definition.pick) value = Object.fromEntries(definition.pick.map((key) => [key, atPath(value, key)]));
    if (definition.exclude) value = Object.fromEntries(Object.entries(value).filter(([key]) => !definition.exclude.includes(key)));
    lines = definition.kind === 'json-text' ? ['```json', JSON.stringify(value, null, 2), '```'] : renderLines(value);
  } else if (definition.kind === 'exports') {
    const module = await import(pathToFileURL(path.join(repository, definition.module)).href);
    lines = tableLines(definition.names.map((name) => {
      if (!Object.hasOwn(module, name)) throw new Error(`specification source export is missing: ${name}`);
      return { name, value: exportedValue(module[name]) };
    }), '');
  } else if (definition.kind === 'derived') {
    lines = renderLines(await DERIVED[definition.name](repository));
  } else {
    throw new Error(`unknown specification block kind: ${definition.kind}`);
  }
  return `\n${lines.join('\n')}\n`;
}

const marker = /<!-- qv-block id=([a-z0-9-]+) -->([\s\S]*?)<!-- \/qv-block -->/gu;

export function embedV3FormatSpecificationBlock(id, rendered) {
  return `<!-- qv-block id=${id} -->${rendered}<!-- /qv-block -->`;
}

const VECTOR_INDEX = 'docs/schema/corpus/v3/index.json';

// The vector index records a SHA3-512 per corpus file; the specification quotes it, so it is checked
// against the file itself rather than trusted.
export async function verifyV3RecordedVectorDigests(repository = root) {
  const entries = [];
  const walk = (value) => {
    if (value === null || typeof value !== 'object') return;
    if (typeof value.path === 'string' && typeof value.sha3_512 === 'string') entries.push(value);
    for (const child of Object.values(value)) walk(child);
  };
  walk(await readJsonStrict(path.join(repository, VECTOR_INDEX)));
  if (entries.length === 0) throw new Error('the vector index records no digests');
  for (const { path: file, sha3_512: recorded } of entries) {
    if (sha3(await readFile(path.join(repository, file))) !== recorded) {
      throw new Error(`recorded vector digest differs from the file: ${file}`);
    }
  }
  return entries.length;
}

export async function verifyV3FormatSpecification({ specificationText, repository = root,
  definitions = V3_FORMAT_SPECIFICATION_BLOCKS } = {}) {
  if (typeof specificationText !== 'string' || specificationText.length === 0) {
    throw new Error('the format specification is empty');
  }
  const found = new Map();
  for (const match of specificationText.matchAll(marker)) {
    if (found.has(match[1])) throw new Error(`specification block appears twice: ${match[1]}`);
    found.set(match[1], match[2]);
  }
  const known = new Set(definitions.map(({ id }) => id));
  for (const id of found.keys()) if (!known.has(id)) throw new Error(`specification block is unknown: ${id}`);
  const opens = [...specificationText.matchAll(/<!-- qv-block /gu)].length;
  if (opens !== found.size) throw new Error('a specification block marker is malformed or unclosed');
  for (const definition of definitions) {
    if (!found.has(definition.id)) throw new Error(`specification block is missing: ${definition.id}`);
    const rendered = await renderV3FormatSpecificationBlock(definition, repository);
    if (found.get(definition.id) !== rendered) {
      throw new Error(`specification block differs from its source: ${definition.id}`);
    }
  }
  const vectors = definitions.some(({ id }) => id === 'vector-index')
    ? await verifyV3RecordedVectorDigests(repository) : 0;
  return Object.freeze({ blocks: definitions.length, bytes: Buffer.byteLength(specificationText), vectors });
}

async function main() {
  const args = process.argv.slice(2);
  const render = args.find((arg) => arg.startsWith('--render'));
  if (render !== undefined) {
    const only = render.includes('=') ? render.split('=')[1] : undefined;
    for (const definition of V3_FORMAT_SPECIFICATION_BLOCKS.filter(({ id }) => only === undefined || id === only)) {
      process.stdout.write(`${embedV3FormatSpecificationBlock(definition.id,
        await renderV3FormatSpecificationBlock(definition))}\n\n`);
    }
    return;
  }
  const specArgument = args.find((arg) => arg.startsWith('--spec='));
  const file = path.resolve(root, specArgument ? specArgument.slice('--spec='.length) : V3_FORMAT_SPECIFICATION_PATH);
  let specificationText;
  try { specificationText = await readFile(file, 'utf8'); } catch {
    throw new Error('the private format specification is absent');
  }
  const result = await verifyV3FormatSpecification({ specificationText });
  console.log(`V3 format specification: VALID (${result.blocks} source-bound blocks, ${result.vectors} vector digests, ${result.bytes} bytes)`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  main().catch((error) => {
    console.error(`V3 format specification: FAIL: ${error.message}`);
    process.exitCode = 1;
  });
}
