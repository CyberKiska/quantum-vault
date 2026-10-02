import assert from 'node:assert/strict';
import { cp, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  V3_FORMAT_SPECIFICATION_BLOCKS,
  V3_FORMAT_SPECIFICATION_PATH,
  embedV3FormatSpecificationBlock,
  renderV3FormatSpecificationBlock,
  verifyV3FormatSpecification,
  verifyV3RecordedVectorDigests,
} from '../../scripts/verify-v3-format-specification.mjs';
import { privateHandoff } from '../helpers/private-handoff.mjs';

const repository = path.resolve(import.meta.dirname, '..', '..');
const blockOf = (id) => V3_FORMAT_SPECIFICATION_BLOCKS.find((definition) => definition.id === id);

async function assembled(definitions = V3_FORMAT_SPECIFICATION_BLOCKS, root = repository) {
  const parts = ['# synthetic specification', ''];
  for (const definition of definitions) {
    parts.push(embedV3FormatSpecificationBlock(definition.id, await renderV3FormatSpecificationBlock(definition, root)), '');
  }
  return parts.join('\n');
}

// A throwaway repository holding what the checker reads (dependencies linked), so a source constant can be mutated.
async function scratchRepository(t) {
  const directory = await mkdtemp(path.join(tmpdir(), 'qv-format-spec-'));
  t.after(() => rm(directory, { force: true, recursive: true }));
  for (const entry of ['src', 'docs/schema', 'tests/helpers']) {
    await mkdir(path.dirname(path.join(directory, entry)), { recursive: true });
    await cp(path.join(repository, entry), path.join(directory, entry), { recursive: true });
  }
  await symlink(path.join(repository, 'node_modules'), path.join(directory, 'node_modules'));
  return directory;
}

async function mutate(root, file, edit) {
  const target = path.join(root, file);
  const before = await readFile(target, 'utf8');
  const after = edit(before);
  assert.notEqual(after, before, `the mutation of ${file} changed nothing`);
  await writeFile(target, after);
}

test('every block is defined once, renders non-empty and renders identically twice', async () => {
  const ids = V3_FORMAT_SPECIFICATION_BLOCKS.map(({ id }) => id);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(ids.length, 41);
  for (const definition of V3_FORMAT_SPECIFICATION_BLOCKS) {
    const first = await renderV3FormatSpecificationBlock(definition);
    assert.ok(first.length > 40, definition.id);
    assert.equal(first, await renderV3FormatSpecificationBlock(definition), definition.id);
  }
});

test('a specification assembled from the sources verifies and every committed vector digest matches its file', async () => {
  const result = await verifyV3FormatSpecification({ specificationText: await assembled() });
  assert.equal(result.blocks, 41);
  assert.equal(result.vectors, 18);
  assert.equal(await verifyV3RecordedVectorDigests(), 18);
});

test('the derived blocks state facts the committed vectors and validators prove', async () => {
  const grammar = await renderV3FormatSpecificationBlock(blockOf('hash-frame-grammar'));
  assert.match(grammar, /`formatGeneration`/u);
  assert.match(grammar, /`typeCodes`/u);
  assert.match(grammar, /committedVectorsParsedAndClosed`: 21/u);
  assert.match(grammar, /selfTestFrameAgrees`: true/u);
  const backup = await renderV3FormatSpecificationBlock(blockOf('kit-key-backup-profile'));
  assert.match(backup, /totalBytes`: 198/u);
  assert.match(backup, /everyFixedOctetFlippedIsRefusedAndEveryFreeOctetFlippedIsAccepted`: true/u);
});

test('an empty, edited, missing, unknown, duplicated or unclosed block is refused', async () => {
  const text = await assembled();
  const fails = (specificationText, pattern) => assert.rejects(verifyV3FormatSpecification({ specificationText }), pattern);
  await fails('', /empty/u);
  await fails(undefined, /empty/u);
  await fails(text.replace('`maximumShareCount`: 255', '`maximumShareCount`: 254'), /differs from its source: qvsh-share/u);
  await fails(text.replace('<!-- qv-block id=qvsh-share -->', '<!-- qv-block id=qvsh-share-copy -->'), /unknown: qvsh-share-copy/u);
  const marker = /<!-- qv-block id=qven-envelope-frame -->[\s\S]*?<!-- \/qv-block -->\n/u;
  await fails(text.replace(marker, ''), /missing: qven-envelope-frame/u);
  await fails(`${text}${text.match(marker)[0]}`, /appears twice: qven-envelope-frame/u);
  await fails(text.replace('<!-- /qv-block -->', ''), /malformed or unclosed|differs/u);
  await fails(`${text}\n<!-- qv-block id=-->`, /malformed or unclosed/u);
});

test('a mutated source constant fails the specification that quotes it', async (t) => {
  const text = await assembled();
  const fails = async (root, pattern) => assert.rejects(
    verifyV3FormatSpecification({ specificationText: text, repository: root }), pattern);
  const shamir = await scratchRepository(t);
  await verifyV3FormatSpecification({ specificationText: text, repository: shamir });
  await mutate(shamir, 'docs/schema/v3/m2/wire-profiles.json',
    (source) => source.replace('"minimumShareCount": 3', '"minimumShareCount": 2'));
  await fails(shamir, /differs from its source: qvsh-share/u);

  const schema = await scratchRepository(t);
  await mutate(schema, 'docs/schema/v3/m2/recovery-intent.schema.json',
    (source) => source.replace('"additionalProperties": false', '"additionalProperties": true'));
  await fails(schema, /differs from its source: schema-recovery-intent/u);

  const limits = await scratchRepository(t);
  await mutate(limits, 'src/core/crypto/v3/qcont/cohort-merkle.js',
    (source) => source.replace('V3_COHORT_MERKLE_MAXIMUM_LEAVES = 255', 'V3_COHORT_MERKLE_MAXIMUM_LEAVES = 254'));
  await fails(limits, /differs from its source: merkle-constants/u);

  const frames = await scratchRepository(t);
  const kat = path.join(frames, 'docs/schema/corpus/v3/preimages/payloadId.kat.json');
  await mutate(frames, path.relative(frames, kat), (source) => source.replace('"expectedFrameHex":"5156', '"expectedFrameHex":"0056'));
  await fails(frames, /hash frame magic|disagrees|does not close/u);

  const backup = await scratchRepository(t);
  await mutate(backup, 'tests/helpers/v3-m3-backup-vector.mjs',
    (source) => source.replace("'3081c3305f", "'3081c4305f"));
  await fails(backup, /unsupported external PKCS#8 profile/u);

  const vector = await scratchRepository(t);
  await mutate(vector, 'docs/schema/corpus/v3/m2/mathematics.kat.json', (source) => `${source} `);
  await assert.rejects(verifyV3RecordedVectorDigests(vector), /recorded vector digest differs from the file/u);
  await fails(vector, /recorded vector digest differs from the file/u);
});

test('a block definition naming a missing export or path is an error, not an empty block', async (t) => {
  const root = await scratchRepository(t);
  await assert.rejects(renderV3FormatSpecificationBlock({ id: 'x', kind: 'exports', module: 'src/core/crypto/v3/format/limits.js',
    names: ['V3_NO_SUCH_EXPORT'] }, root), /export is missing/u);
  await assert.rejects(renderV3FormatSpecificationBlock({ id: 'x', kind: 'json', file: 'docs/schema/v3/m2/wire-profiles.json',
    path: 'shamir.noSuchMember' }, root), /path is missing/u);
  await assert.rejects(renderV3FormatSpecificationBlock({ id: 'x', kind: 'nonsense' }, root), /unknown specification block kind/u);
});

// The private draft is ignored by Git and absent from a clean clone and from CI.
test('the private specification verifies, names every format and states the algorithm-failure property', privateHandoff, async () => {
  const specificationText = await readFile(path.join(repository, V3_FORMAT_SPECIFICATION_PATH), 'utf8');
  const result = await verifyV3FormatSpecification({ specificationText });
  assert.equal(result.blocks, V3_FORMAT_SPECIFICATION_BLOCKS.length);
  for (const name of ['QVRP', 'QVSH', 'QVFR', 'QVCL', 'QVIC', 'QVCT', 'QVCS', 'QVPL', 'QVEN']) {
    assert.match(specificationText, new RegExp(`^### 4\\.\\d+ ${name}: `, 'mu'), name);
  }
  assert.match(specificationText, /^## 8\. What a single algorithm failure does$/mu);
  assert.match(specificationText, /^### 7\.1 The protected key backup$/mu);
});

test('an edit of any constant inside the private specification is caught', privateHandoff, async () => {
  const specificationText = await readFile(path.join(repository, V3_FORMAT_SPECIFICATION_PATH), 'utf8');
  for (const [from, to] of [
    ['`fixedBytes`: 41', '`fixedBytes`: 40'],
    ['`fixedBytes`: 1668', '`fixedBytes`: 1667'],
    ['`recordPlaintextMaximum` | `UINT32_BE` | 1048576', '`recordPlaintextMaximum` | `UINT32_BE` | 1048575'],
    ['QV-v3 slot KEK)', 'QV-v3 slot KEKS)'],
    ['`totalBytes`: 198', '`totalBytes`: 199'],
  ]) {
    assert.ok(specificationText.includes(from), from);
    await assert.rejects(verifyV3FormatSpecification({ specificationText: specificationText.replace(from, to) }),
      /differs from its source/u, from);
  }
});
