import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';

import { decodeV3CanonicalJson } from '../../src/core/crypto/v3/format/canonical-json.js';
import { readExploratoryV3Qvcl } from '../../src/core/crypto/v3/m2/qvcl.js';
import { readExploratoryV3Qvct } from '../../src/core/crypto/v3/m2/qvct.js';
import { readExploratoryV3QvcsStructure } from '../../src/core/crypto/v3/m2/qvcs.js';
import { readExploratoryV3Qvfr } from '../../src/core/crypto/v3/m2/qvfr.js';
import { readExploratoryV3Qvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { readExploratoryV3Qvrp } from '../../src/core/crypto/v3/m2/qvrp.js';
import { readExploratoryV3Qvsh } from '../../src/core/crypto/v3/m2/qvsh.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

// R3-HARD-02, JavaScript half: a deterministic, seeded mutation of the committed structural-reader corpus.
// Every expectation below comes from the contract (docs/schema/v3/m2/wire-profiles.json: the header field
// tables and the result taxonomy), never from either reader. The Rust companion has no fuzzing tool available
// offline and no differential run is made here.
const root = 'docs/schema/corpus/v3/m2/structural-readers';
const wire = JSON.parse(await readFile('docs/schema/v3/m2/wire-profiles.json', 'utf8'));
const registered = new Set(wire.resultTaxonomy.registeredResults);
let digestProvider;
before(async () => {
  digestProvider = createBrowserBundledExploratoryDigestProvider({
    resolved: await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto }) });
});

// Contract: the standalone family (magic, version, flags, reserved, fields, counts, lengths, truncation, extension,
// exact EOF) is `format-invalid`; a checked bound exceeded is `resource-limit`; an unsupported generation and an
// unsupported suite or codec code have their own classes. No other class may come from a standalone parse.
const STANDALONE = Object.freeze(['format-invalid', 'resource-limit', 'unsupported-generation', 'unsupported-suite']);
const FORMAT = Object.freeze(['format-invalid']);
const LENGTHS = Object.freeze(['format-invalid', 'resource-limit']);

const STRUCTURES = [
  { name: 'QVSH', file: 'qvsh-positive.qvsh', table: wire.shamir.wire.fields, read: (bytes) => readExploratoryV3Qvsh({ bytes, digestProvider }) },
  { name: 'QVFR', file: 'qvfr-positive.qvfr', table: wire.erasure.wire.fields, read: (bytes) => readExploratoryV3Qvfr({ bytes, digestProvider }) },
  { name: 'QVRP', extra: ['fixity-failed'], file: 'qvrp-positive.qvrp', table: wire.representation.header.fields, read: (bytes) => readExploratoryV3Qvrp({ bytes, digestProvider }) },
  { name: 'QVRP multi-record', extra: ['fixity-failed'], file: 'qvrp-stream-multi-positive.qvrp', table: wire.representation.header.fields, read: (bytes) => readExploratoryV3Qvrp({ bytes, digestProvider }) },
  { name: 'QVCL', file: 'qvcl-positive.qvcl', table: wire.closureCarrier.header.fields, read: (bytes) => readExploratoryV3Qvcl({ bytes, digestProvider }) },
  { name: 'QVIC', file: 'qvic-positive.qvic', table: wire.innerCapsule.header.fields, read: (bytes) => readExploratoryV3Qvic({ bytes, digestProvider }) },
  { name: 'QVCT', file: 'qvct-positive.qvct', table: wire.transparentCarrier.header.fields, read: (bytes) => readExploratoryV3Qvct({ bytes, digestProvider }) },
  { name: 'QVCS', file: 'qvcs-positive.qvcs', table: wire.sealedCarrier.outerHeader.fields, read: (bytes) => readExploratoryV3QvcsStructure({ bytes }) },
];

// Roles are read off the contract's field tables: a table row with a fixed `value` is a fixed field.
// Fields that determine the exact byte layout: a stored value that disagrees with the bytes is never accepted.
const MUST_MATCH = new Set(['descriptorLength', 'closureCarrierLength', 'fragmentLength', 'closureLength', 'snapshotLength',
  'recordAreaLength', 'innerCapsuleLength', 'manifestLength', 'aggregateEntryBytes', 'blockCount', 'paddedPlaintextLength',
  'paddedSizeClassId', 'recordCount', 'entryCount']);
function role(field) {
  const name = field.name;
  if (name === 'magic') return { kind: 'fixed', allowed: FORMAT };
  if (name === 'version' || name === 'formatGeneration' || name === 'preludeVersion') return { kind: 'fixed', allowed: ['format-invalid', 'unsupported-generation'] };
  if (name === 'suiteCode' || name === 'codecCode') return { kind: 'fixed', allowed: ['format-invalid', 'unsupported-suite'] };
  if (Object.hasOwn(field, 'value')) return { kind: 'fixed', allowed: FORMAT };
  if (MUST_MATCH.has(name)) return { kind: 'length', allowed: LENGTHS };
  return { kind: 'free', allowed: STANDALONE };
}

// A small seeded generator: the same mutants on every run, on every machine.
function generator(seedText) {
  let state = 0x9e3779b9;
  for (const character of seedText) state = Math.imul(state ^ character.charCodeAt(0), 0x01000193) >>> 0;
  return () => {
    state ^= state << 13; state >>>= 0; state ^= state >>> 17; state ^= state << 5; state >>>= 0;
    return state;
  };
}

async function outcome(structure, bytes) {
  try { await structure.read(Uint8Array.from(bytes)); return { accepted: true }; } catch (error) {
    assert.ok(typeof error?.code === 'string' && registered.has(error.code),
      `${structure.name}: a non-contract failure escaped: ${error?.name}: ${error?.message}`);
    return { code: error.code };
  }
}

function mutants(structure, original) {
  const next = generator(structure.name);
  const out = [];
  const add = (label, bytes, allowed, mustReject = false) => out.push({ label, bytes, allowed, mustReject });
  const view = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (const field of structure.table) {
    const { kind, allowed } = role(field);
    const width = field.bytes;
    // Single-bit flips in every byte of a small field, and in eight seeded bytes of a large one.
    const offsets = width <= 8 ? Array.from({ length: width }, (_, i) => field.offset + i)
      : Array.from({ length: 8 }, () => field.offset + (next() % width));
    for (const offset of offsets) {
      for (const bit of [0x01, 0x80]) {
        const copy = Uint8Array.from(original); copy[offset] ^= bit;
        add(`${field.name} bit ${bit} at ${offset}`, copy, [...allowed, ...(structure.extra ?? [])], kind === 'fixed' || kind === 'length');
      }
    }
    // A declared length or count that does not match the bytes is never accepted.
    if (kind === 'length' && width <= 8) {
      const current = width === 8 ? view(original).getBigUint64(field.offset, false)
        : BigInt(width === 4 ? view(original).getUint32(field.offset, false) : width === 2 ? view(original).getUint16(field.offset, false) : original[field.offset]);
      const limit = (1n << BigInt(width * 8)) - 1n;
      for (const value of new Set([0n, 1n, current + 1n, current > 0n ? current - 1n : 0n, limit, limit >> 1n, 1n << BigInt(Math.min(53, width * 8 - 1))])) {
        if (value === current || value > limit) continue;
        const copy = Uint8Array.from(original);
        const target = view(copy);
        if (width === 8) target.setBigUint64(field.offset, value, false);
        else if (width === 4) target.setUint32(field.offset, Number(value), false);
        else if (width === 2) target.setUint16(field.offset, Number(value), false);
        else copy[field.offset] = Number(value);
        // Contract: a declared length or count above every wire maximum is a checked bound, `resource-limit`, reported
        // before any other judgement of the object. All ones in a field of four or more bytes is such a value.
        const oversize = value === limit && width >= 4;
        add(`${field.name} := ${value}`, copy, oversize ? ['resource-limit'] : [...LENGTHS, ...(structure.extra ?? [])], true);
      }
    }
  }
  // Truncation and extension of a well-formed object are format failures, whatever the cut.
  const cuts = new Set([0, 1, 3, 4, 7, 8, original.length - 1, original.length >> 1]);
  for (const field of structure.table) { cuts.add(field.offset); cuts.add(field.offset + 1); }
  for (let i = 0; i < 24; i += 1) cuts.add(next() % original.length);
  for (const cut of cuts) if (cut >= 0 && cut < original.length) add(`truncated to ${cut}`, original.subarray(0, cut), FORMAT, true);
  for (const extra of [1, 2, 3]) {
    for (const fill of [0x00, 0xff]) add(`extended by ${extra} x ${fill}`, Uint8Array.from([...original, ...new Array(extra).fill(fill)]), FORMAT, true);
  }
  // Seeded single-bit flips anywhere: either accepted (a byte the structural reader does not constrain) or a contract class.
  for (let i = 0; i < 96; i += 1) {
    const copy = Uint8Array.from(original); copy[next() % original.length] ^= 1 << (next() % 8);
    add(`random bit flip ${i}`, copy, [...STANDALONE, ...(structure.extra ?? [])]);
  }
  return out;
}

for (const structure of STRUCTURES) {
  test(`${structure.name}: every seeded mutant is accepted only where the contract leaves bytes free, and rejected with a contract class`, async (t) => {
    const original = Uint8Array.from(await readFile(`${root}/${structure.file}`));
    const control = await outcome(structure, original);
    assert.deepEqual(control, { accepted: true }, 'the committed positive vector must parse');
    const seen = { rejected: 0, accepted: 0 };
    for (const mutant of mutants(structure, original)) {
      if (Buffer.compare(Buffer.from(mutant.bytes), Buffer.from(original)) === 0) continue;
      const result = await outcome(structure, mutant.bytes);
      if (result.accepted) {
        assert.equal(mutant.mustReject, false, `${structure.name}: ${mutant.label} was accepted`);
        seen.accepted += 1;
      } else {
        assert.ok(mutant.allowed.includes(result.code), `${structure.name}: ${mutant.label} gave ${result.code}, contract allows ${mutant.allowed.join(' or ')}`);
        seen.rejected += 1;
      }
    }
    t.diagnostic(`${structure.name}: ${seen.rejected} mutants rejected, ${seen.accepted} accepted`);
    assert.ok(seen.rejected > 40, `${structure.name}: the mutation exercised too little (${seen.rejected} rejections)`);
  });
}

// The members of the outermost object of a canonical text, by scanning for depth outside strings.
function topLevelMembers(text) {
  const members = [];
  let depth = 0, start = 1, inString = false;
  for (let i = 0; i < text.length; i += 1) {
    const character = text[i];
    if (inString) { if (character === '\\') i += 1; else if (character === '"') inString = false; continue; }
    if (character === '"') inString = true;
    else if (character === '{' || character === '[') depth += 1;
    else if (character === '}' || character === ']') { depth -= 1; if (depth === 0) members.push(text.slice(start, i)); }
    else if (character === ',' && depth === 1) { members.push(text.slice(start, i)); start = i + 1; }
  }
  return members;
}

// Canonical JSON is the one grammar every control object shares. Each surgery below has exactly one contract class.
async function jsonSources() {
  const descriptorBytes = (qvic) => {
    const view = new DataView(qvic.buffer, qvic.byteOffset, qvic.byteLength);
    return qvic.subarray(32, 32 + view.getUint32(8, false));
  };
  return [
    ['QVIC descriptor', descriptorBytes(Uint8Array.from(await readFile(`${root}/qvic-positive.qvic`)))],
    ['recovery intent', Uint8Array.from(await readFile('docs/schema/corpus/v3/m2/recovery-intent/original-pin.json'))],
  ];
}

test('canonical JSON: whitespace, a BOM, duplicate or unsorted members, number forms, bad UTF-8 and depth are each one contract class', async () => {
  for (const [name, bytes] of await jsonSources()) {
    const text = Buffer.from(bytes).toString('utf8');
    assert.doesNotThrow(() => decodeV3CanonicalJson(bytes, { maximumBytes: bytes.length }), `${name}: the committed value is canonical`);
    const encode = (value) => Uint8Array.from(Buffer.from(value, 'utf8'));
    const cases = [
      ['leading space', encode(` ${text}`), 'format-invalid'],
      ['trailing newline', encode(`${text}\n`), 'format-invalid'],
      ['space after a colon', encode(text.replace(':', ': ')), 'format-invalid'],
      ['byte-order mark', Uint8Array.from([0xef, 0xbb, 0xbf, ...bytes]), 'format-invalid'],
      ['NUL byte', Uint8Array.from([...bytes.subarray(0, 3), 0, ...bytes.subarray(3)]), 'format-invalid'],
      ['overlong UTF-8', Uint8Array.from([...bytes.subarray(0, 5), 0xc0, 0x80, ...bytes.subarray(5)]), 'format-invalid'],
      ['lone continuation byte', Uint8Array.from([...bytes.subarray(0, 5), 0x80, ...bytes.subarray(5)]), 'format-invalid'],
      ['truncated', bytes.subarray(0, bytes.length - 1), 'format-invalid'],
      ['trailing comma', encode(text.replace(/\}$/u, ',}')), 'format-invalid'],
      ['unquoted key', encode(text.replace(/"([A-Za-z0-9]+)":/u, '$1:')), 'format-invalid'],
      ['bare word', encode('hello'), 'format-invalid'],
      ['empty input', new Uint8Array(0), 'format-invalid'],
      ['nesting beyond the depth limit', encode(`${'['.repeat(40)}${']'.repeat(40)}`), 'resource-limit'],
      ['array beyond the item limit', encode(`[${new Array(5000).fill('0').join(',')}]`), 'resource-limit'],
      ['string beyond the length limit', encode(`"${'a'.repeat(70_000)}"`), 'resource-limit'],
    ];
    if (/:\d+/u.test(text)) {
      cases.push(['number with a fraction', encode(text.replace(/:(\d+)/u, ':$1.0')), 'format-invalid'],
        ['number with an exponent', encode(text.replace(/:(\d+)/u, ':$1e0')), 'format-invalid'],
        ['negative number', encode(text.replace(/:(\d+)/u, ':-$1')), 'format-invalid'],
        ['leading zero', encode(text.replace(/:(\d+)/u, ':0$1')), 'format-invalid'],
        ['integer above 2^53 - 1', encode(text.replace(/:(\d+)/u, ':9007199254740993')), 'format-invalid']);
    }
    const parts = topLevelMembers(text);
    cases.push(['duplicate member', encode(`{${[parts[0], ...parts].join(',')}}`), 'format-invalid']);
    if (parts.length >= 2) cases.push(['unsorted members', encode(`{${[parts[1], parts[0], ...parts.slice(2)].join(',')}}`), 'format-invalid']);
    for (const [label, mutant, expected] of cases) {
      assert.throws(() => decodeV3CanonicalJson(mutant, { maximumBytes: Math.max(mutant.length, 1) }),
        (error) => error?.code === expected, `${name}: ${label}`);
    }
  }
});

test('the contract rule the oracle encodes is in the contract, not only in this test', () => {
  const family = wire.resultTaxonomy.familyRules.find((rule) => rule.family === 'QVCT-QVEN-QVRP-QVSH-QVFR-QVCL-QVIC');
  assert.match(family.result, /^format-invalid/u);
  assert.match(family.condition, /truncation extension or exact-EOF/u);
  for (const code of STANDALONE) assert.ok(registered.has(code), code);
});
