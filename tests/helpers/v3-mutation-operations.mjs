// The seeded, contract-derived mutation operations over the committed structural-reader corpus (contract 9.4).
// Both readers apply the same committed operations file; each operation carries the result classes the contract
// allows for it. Every expectation comes from the field tables and the result taxonomy of
// docs/schema/v3/m2/wire-profiles.json, never from either reader.
//
//
//   node tests/helpers/v3-mutation-operations.mjs <output file>             writes the canonical operations file
//   node tests/helpers/v3-mutation-operations.mjs --outcomes <output file>  writes the parity record of what the reader
//                                                                           does with each committed operation
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { readExploratoryV3Qvcl } from '../../src/core/crypto/v3/m2/qvcl.js';
import { readExploratoryV3Qvct } from '../../src/core/crypto/v3/m2/qvct.js';
import { readExploratoryV3QvcsStructure } from '../../src/core/crypto/v3/m2/qvcs.js';
import { readExploratoryV3Qvfr } from '../../src/core/crypto/v3/m2/qvfr.js';
import { readExploratoryV3Qvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { readExploratoryV3Qvrp } from '../../src/core/crypto/v3/m2/qvrp.js';
import { readExploratoryV3Qvsh } from '../../src/core/crypto/v3/m2/qvsh.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

export const V3_MUTATION_OPERATIONS_FORMAT = 'quantum-vault-v3-mutation-operations/v1';
export const V3_MUTATION_OUTCOMES_FORMAT = 'quantum-vault-v3-mutation-outcomes/v1';
export const V3_MUTATION_SEED = 0x9e3779b9;

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const corpusRoot = path.join(repository, 'docs/schema/corpus/v3/m2/structural-readers');
const operationsFile = path.join(repository, 'tests/data/v3-mutation-operations.json');

// Contract: the standalone family (magic, version, flags, reserved, fields, counts, lengths, truncation, extension,
// exact EOF) is `format-invalid`; a checked bound exceeded is `resource-limit`; an unsupported generation and an
// unsupported suite or codec code have their own classes. No other class may come from a standalone parse.
const STANDALONE = Object.freeze(['format-invalid', 'resource-limit', 'unsupported-generation', 'unsupported-suite']);
const FORMAT = Object.freeze(['format-invalid']);
const LENGTHS = Object.freeze(['format-invalid', 'resource-limit']);

// The structures of the corpus and the source files that each operation names.
export const V3_MUTATION_SOURCES = Object.freeze([
  { name: 'QVSH', file: 'qvsh-positive.qvsh' },
  { name: 'QVFR', file: 'qvfr-positive.qvfr' },
  { name: 'QVRP', file: 'qvrp-positive.qvrp' },
  { name: 'QVRP multi-record', file: 'qvrp-stream-multi-positive.qvrp' },
  { name: 'QVCL', file: 'qvcl-positive.qvcl' },
  { name: 'QVIC', file: 'qvic-positive.qvic' },
  { name: 'QVCT', file: 'qvct-positive.qvct' },
  { name: 'QVCS', file: 'qvcs-positive.qvcs' },
]);

function structures(wire) {
  const tables = {
    QVSH: wire.shamir.wire.fields,
    QVFR: wire.erasure.wire.fields,
    QVRP: wire.representation.header.fields,
    'QVRP multi-record': wire.representation.header.fields,
    QVCL: wire.closureCarrier.header.fields,
    QVIC: wire.innerCapsule.header.fields,
    QVCT: wire.transparentCarrier.header.fields,
    QVCS: wire.sealedCarrier.outerHeader.fields,
  };
  return V3_MUTATION_SOURCES.map((source) => ({
    ...source,
    extra: source.name.startsWith('QVRP') ? ['fixity-failed'] : [],
    table: tables[source.name],
  }));
}

// Roles are read off the contract's field tables: a table row with a fixed `value` is a fixed field.
// Fields that determine the exact byte layout: a stored value that disagrees with the bytes is never accepted.
const MUST_MATCH = new Set(['descriptorLength', 'closureCarrierLength', 'fragmentLength', 'closureLength', 'snapshotLength',
  'recordAreaLength', 'innerCapsuleLength', 'manifestLength', 'aggregateEntryBytes', 'blockCount', 'paddedPlaintextLength',
  'paddedSizeClassId', 'recordCount', 'entryCount']);
function role(field, structureName) {
  const name = field.name;
  if (name === 'magic') return { kind: 'fixed', allowed: FORMAT };
  // An outer carrier's generation after exact magic and zero flags is the global unsupported-generation rule; an
  // inner object's version stays in the standalone family.
  if (name === 'formatGeneration' && (structureName === 'QVCT' || structureName === 'QVCS')) return { kind: 'fixed', allowed: ['unsupported-generation'] };
  if (name === 'version' || name === 'preludeVersion') return { kind: 'fixed', allowed: ['format-invalid', 'unsupported-generation'] };
  if (name === 'suiteCode' || name === 'codecCode') return { kind: 'fixed', allowed: ['format-invalid', 'unsupported-suite'] };
  if (Object.hasOwn(field, 'value')) return { kind: 'fixed', allowed: FORMAT };
  if (MUST_MATCH.has(name)) return { kind: 'length', allowed: LENGTHS };
  return { kind: 'free', allowed: STANDALONE };
}

// A small seeded generator: the same mutants on every run, on every machine.
function generator(seedText) {
  let state = V3_MUTATION_SEED;
  for (const character of seedText) state = Math.imul(state ^ character.charCodeAt(0), 0x01000193) >>> 0;
  return () => {
    state ^= state << 13; state >>>= 0; state ^= state >>> 17; state ^= state << 5; state >>>= 0;
    return state;
  };
}

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));

// One operation applied to the original bytes: `flip` xors `mask` into the byte at `offset`; `set` overwrites bytes at
// `offset` with `hex`; `truncate` keeps the first `length` bytes; `append` adds `hex`.
export function applyV3MutationOperation(operation, originalBytes) {
  const original = Uint8Array.from(originalBytes);
  switch (operation.op) {
    case 'flip': original[operation.offset] ^= operation.mask; return original;
    case 'set': original.set(fromHex(operation.hex), operation.offset); return original;
    case 'truncate': return original.slice(0, operation.length);
    case 'append': return Uint8Array.from([...original, ...fromHex(operation.hex)]);
    default: throw new Error(`unknown mutation operation ${operation.op}`);
  }
}

// The operations of one structure, in generation order, with the classes the contract allows (`accepted` only where
// the contract leaves the bytes free).
function operationsOf(structure, original) {
  const next = generator(structure.name);
  const out = [];
  const add = (operation, allowed, mustReject = false) => out.push({ ...operation,
    allowed: mustReject ? [...allowed] : [...allowed, 'accepted'] });
  const view = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (const field of structure.table) {
    const { kind, allowed } = role(field, structure.name);
    const width = field.bytes;
    // Single-bit flips in every byte of a small field, and in eight seeded bytes of a large one.
    const offsets = width <= 8 ? Array.from({ length: width }, (_, i) => field.offset + i)
      : Array.from({ length: 8 }, () => field.offset + (next() % width));
    for (const offset of offsets) {
      for (const mask of [0x01, 0x80]) {
        add({ op: 'flip', offset, mask }, [...allowed, ...structure.extra], kind === 'fixed' || kind === 'length');
      }
    }
    // A declared length or count that does not match the bytes is never accepted.
    if (kind === 'length' && width <= 8) {
      if (![1, 2, 4, 8].includes(width)) throw new Error(`${structure.name}.${field.name}: unsupported length width ${width}`);
      const current = width === 8 ? view(original).getBigUint64(field.offset, false)
        : BigInt(width === 4 ? view(original).getUint32(field.offset, false) : width === 2 ? view(original).getUint16(field.offset, false) : original[field.offset]);
      const limit = (1n << BigInt(width * 8)) - 1n;
      for (const value of new Set([0n, 1n, current + 1n, current > 0n ? current - 1n : 0n, limit, limit >> 1n, 1n << BigInt(Math.min(53, width * 8 - 1))])) {
        if (value === current || value > limit) continue;
        // Contract: a declared length or count above every wire maximum is a checked bound, `resource-limit`, reported
        // before any other judgement of the object. All ones in a field of four or more bytes is such a value.
        const oversize = value === limit && width >= 4;
        add({ op: 'set', offset: field.offset, hex: value.toString(16).padStart(width * 2, '0') },
          oversize ? ['resource-limit'] : [...LENGTHS, ...structure.extra], true);
      }
    }
  }
  // Truncation and extension of a well-formed object are format failures, whatever the cut.
  const cuts = new Set([0, 1, 3, 4, 7, 8, original.length - 1, original.length >> 1]);
  for (const field of structure.table) { cuts.add(field.offset); cuts.add(field.offset + 1); }
  for (let i = 0; i < 24; i += 1) cuts.add(next() % original.length);
  for (const cut of cuts) if (cut >= 0 && cut < original.length) add({ op: 'truncate', length: cut }, FORMAT, true);
  for (const extra of [1, 2, 3]) {
    for (const fill of [0x00, 0xff]) add({ op: 'append', hex: toHex(new Array(extra).fill(fill)) }, FORMAT, true);
  }
  // Seeded single-bit flips anywhere: either accepted (a byte the structural reader does not constrain) or a contract class.
  for (let i = 0; i < 96; i += 1) {
    const offset = next() % original.length;
    add({ op: 'flip', offset, mask: 1 << (next() % 8) }, [...STANDALONE, ...structure.extra]);
  }
  return out;
}

export function buildV3MutationOperations() {
  const wire = JSON.parse(readFileSync(path.join(repository, 'docs/schema/v3/m2/wire-profiles.json'), 'utf8'));
  const operations = [];
  for (const structure of structures(wire)) {
    const original = Uint8Array.from(readFileSync(path.join(corpusRoot, structure.file)));
    const slug = structure.name.toLowerCase().replaceAll(' ', '-');
    let number = 0;
    for (const operation of operationsOf(structure, original)) {
      // A mutation that leaves the bytes as they were tests nothing.
      if (Buffer.from(applyV3MutationOperation(operation, original)).equals(Buffer.from(original))) continue;
      number += 1;
      operations.push({ id: `${slug}-${number}`, source: structure.file, ...operation });
    }
  }
  return { format: V3_MUTATION_OPERATIONS_FORMAT, seed: V3_MUTATION_SEED, operations };
}

// The reader of each source file of the corpus.
export function createV3MutationReaders(digestProvider) {
  return {
    'qvsh-positive.qvsh': (bytes) => readExploratoryV3Qvsh({ bytes, digestProvider }),
    'qvfr-positive.qvfr': (bytes) => readExploratoryV3Qvfr({ bytes, digestProvider }),
    'qvrp-positive.qvrp': (bytes) => readExploratoryV3Qvrp({ bytes, digestProvider }),
    'qvrp-stream-multi-positive.qvrp': (bytes) => readExploratoryV3Qvrp({ bytes, digestProvider }),
    'qvcl-positive.qvcl': (bytes) => readExploratoryV3Qvcl({ bytes, digestProvider }),
    'qvic-positive.qvic': (bytes) => readExploratoryV3Qvic({ bytes, digestProvider }),
    'qvct-positive.qvct': (bytes) => readExploratoryV3Qvct({ bytes, digestProvider }),
    'qvcs-positive.qvcs': (bytes) => readExploratoryV3QvcsStructure({ bytes }),
  };
}

// What the reader of `operation.source` does with the mutant: 'accepted' or the error's result class. A failure
// without a class is not a contract result and escapes.
export async function outcomeOfV3Mutation(readers, operation, originalBytes) {
  const mutant = applyV3MutationOperation(operation, originalBytes);
  try { await readers[operation.source](mutant); return 'accepted'; } catch (error) {
    if (typeof error?.code !== 'string') throw error;
    return error.code;
  }
}

const sha3 = (bytes) => createHash('sha3-512').update(bytes).digest('hex');

// A parity record, not the correctness check (that is each operation's `allowed`): the readers of both repositories
// must give every committed operation exactly this outcome, so neither can drift from the other.
export async function buildV3MutationOutcomes(readers) {
  const operationsBytes = readFileSync(operationsFile);
  const { operations } = JSON.parse(operationsBytes.toString('utf8'));
  const originals = {}, sources = {}, outcomes = {};
  for (const { file } of V3_MUTATION_SOURCES) {
    originals[file] = Uint8Array.from(readFileSync(path.join(corpusRoot, file)));
    sources[file] = sha3(originals[file]);
  }
  for (const operation of operations) outcomes[operation.id] = await outcomeOfV3Mutation(readers, operation, originals[operation.source]);
  return { format: V3_MUTATION_OUTCOMES_FORMAT, operations: sha3(operationsBytes), sources, outcomes };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const outcomesForm = process.argv[2] === '--outcomes';
  if (process.argv.length !== (outcomesForm ? 4 : 3)) {
    throw new Error('usage: node tests/helpers/v3-mutation-operations.mjs [--outcomes] <output file>');
  }
  if (outcomesForm) {
    const digestProvider = createBrowserBundledExploratoryDigestProvider({
      resolved: await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto }) });
    writeFileSync(process.argv[3], canonicalizeJsonToBytes(await buildV3MutationOutcomes(createV3MutationReaders(digestProvider))));
  } else writeFileSync(process.argv[2], canonicalizeJsonToBytes(buildV3MutationOperations()));
}
