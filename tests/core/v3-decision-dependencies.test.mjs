import assert from 'node:assert/strict';
import test from 'node:test';
import {
  parseAcceptanceDependencyHeader,
  runDecisionDependencyCheck,
  verifyDecisionDependencyModel,
} from '../../scripts/verify-v3-decision-dependencies.mjs';

test('v3 ADR headers, manifest, and documented layers agree', async () => {
  const report = await runDecisionDependencyCheck();
  assert.equal(report.ok, true, report.issues.join('\n'));
  assert.equal(report.recordCount, 16);
  assert.equal(report.layers.length, 10);
});

test('acceptance dependency headers use one canonical machine-readable form', () => {
  assert.deepEqual(parseAcceptanceDependencyHeader([
    '# ADR 123 — Example',
    '',
    'Status: proposed',
    'Acceptance dependencies: ADR 001, ADR 008',
    '',
    '## Summary',
  ].join('\n')), ['001', '008']);

  assert.deepEqual(parseAcceptanceDependencyHeader([
    '# ADR 000 — Root',
    'Acceptance dependencies: None',
    '',
    '## Summary',
  ].join('\n')), []);

  assert.throws(
    () => parseAcceptanceDependencyHeader('Acceptance dependencies: ADR 001 through ADR 008\n\n## Summary'),
    /noncanonical/,
  );
});

test('dependency verification reports cycles and semantic header conflicts', () => {
  const report = verifyDecisionDependencyModel({
    records: {
      '000': ['001'],
      '001': ['000'],
    },
    layers: [['000'], ['001']],
    headerRecords: {
      '000': [],
      '001': ['000'],
    },
    documentedLayers: [['000'], ['001']],
  });

  assert.equal(report.ok, false);
  assert.match(report.issues.join('\n'), /ADR 000 header mismatch/);
  assert.match(report.issues.join('\n'), /acceptance dependency cycle: 000 -> 001 -> 000/);
});

test('dependency verification rejects a prose layer that differs from the manifest', () => {
  const report = verifyDecisionDependencyModel({
    records: {
      '000': [],
      '001': ['000'],
    },
    layers: [['000'], ['001']],
    headerRecords: {
      '000': [],
      '001': ['000'],
    },
    documentedLayers: [['000', '001']],
  });

  assert.equal(report.ok, false);
  assert.match(report.issues.join('\n'), /README layer table mismatch/);
});

test('ADR 015 cannot accept package-object identities without its owning ADR 006', () => {
  const records = {
    '000': [],
    '001': ['000'],
    '006': ['001'],
    '015': ['001'],
  };
  const report = verifyDecisionDependencyModel({
    records,
    layers: [['000'], ['001'], ['006'], ['015']],
    headerRecords: structuredClone(records),
    documentedLayers: [['000'], ['001'], ['006'], ['015']],
  });
  assert.equal(report.ok, false);
  assert.match(report.issues.join('\n'), /ADR 015 must explicitly depend on ADR 006/);
});
