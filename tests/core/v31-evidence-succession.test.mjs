import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { canonicalizeJsonToBytes as jcs } from '../../src/core/crypto/manifest/jcs.js';
import {
  EVIDENCE_PROFILE,
  openEvidenceSuccessionAuditor,
} from '../../scripts/lib/v31-evidence-succession.mjs';
import { isV3M2QualifiedFixtureRuntime } from '../../scripts/lib/v3-m2-qualified-runtime.mjs';
import { createSchemaRegistry } from '../../scripts/lib/json-schema-lite.mjs';
const skip = !isV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const fixture = JSON.parse(
  await readFile(new URL('../fixtures/archive-agility/renewal/vectors.json', import.meta.url)),
);
function localPin(record) {
  const b = jcs(record), size = Buffer.alloc(4);
  size.writeUInt32BE(b.length);
  return crypto.createHash('sha3-512').update(EVIDENCE_PROFILE + '\0checkpoint\0').update(size).update(b)
    .digest('hex');
}
const b64 = (s) => Buffer.from(s, 'base64');
function evidence(changes = {}) {
  const cp = { ...fixture.evidence, ...changes };
  return {
    subject: b64(fixture.subject),
    observations: fixture.proofs.map((p) => ({ ...p, signature: b64(p.signature) })),
    currentEpoch: cp.epoch,
    checkpointBytes: jcs(cp),
    currentCheckpointDigest: localPin(cp),
  };
}
function roots(changes = {}) {
  const cp = { ...fixture.policy, ...changes };
  return {
    predecessorBytes: jcs(fixture.old),
    successorBytes: jcs(fixture.next),
    rotationResponse: b64(fixture.responses[0]),
    issuanceResponse: b64(fixture.responses[1]),
    checkpointBytes: jcs(cp),
    currentEpoch: cp.epoch,
    currentCheckpointDigest: localPin(cp),
  };
}
test('renewal preserves exact prior evidence without granting historical authorship or current permission', {
  skip,
}, async () => {
  const audit = await openEvidenceSuccessionAuditor(EVIDENCE_PROFILE);
  const args = evidence();
  assert.equal(args.currentCheckpointDigest, fixture.evidenceDigest);
  for (
    const [changes, expected] of [
      [{}, 'witnessed-before-cutoff'],
      [{ ineligibleFrom: 100 }, 'indeterminate-at-or-after-cutoff'],
      [{ ineligibleFrom: 102 }, 'indeterminate-at-or-after-cutoff'],
      [{ ineligibleFrom: 101 }, 'indeterminate-at-or-after-cutoff'],
      [{ witnessUntil: 210 }, 'indeterminate-witness-trust'],
      [{ witnessFrom: 101 }, 'indeterminate-witness-trust'],
    ]
  ) {
    const report = await audit.auditEvidence(evidence(changes));
    assert.deepEqual(report, {
      historicalExistence: expected,
      verifiedWitnessSignatures: 2,
      historicalAuthorship: 'not-established',
      archiveApprovalGranted: false,
      currentAuthorizationGranted: false,
    });
  }
  const missing = await audit.auditEvidence({ ...args, observations: [] });
  assert.equal(missing.historicalExistence, 'indeterminate-missing-chain');
  const swapped = [...args.observations].reverse();
  const alternate = { ...args.observations[0], signature: b64(fixture.alternateFirst) };
  assert.notDeepEqual(alternate.signature, args.observations[0].signature);
  for (
    const wrong of [
      { currentEpoch: 18 },
      { currentCheckpointDigest: '0'.repeat(128) },
      { subject: Buffer.from('other') },
      { observations: swapped },
      { observations: [alternate, args.observations[1]] },
      { observations: args.observations.slice(1) },
      { observations: [{ ...args.observations[0], latest: 103 }, args.observations[1]] },
    ]
  ) {
    await assert.rejects(audit.auditEvidence({ ...args, ...wrong }));
  }
  await assert.rejects(audit.auditEvidence(evidence({ tip: '0'.repeat(128) })));
});
test(
  'only the nominated successor with both exact role signatures passes the transition audit',
  { skip },
  async () => {
    const api = await openEvidenceSuccessionAuditor(EVIDENCE_PROFILE);
    const args = roots();
    assert.equal(args.currentCheckpointDigest, fixture.policyDigest);
    assert.deepEqual(await api.auditSuccession(args), {
      authorizedCandidate: true,
      successorEpoch: 2,
      successorDigest: fixture.policy.newRoot,
      installed: false,
    });
    for (
      const change of [
        { currentEpoch: 23 },
        { predecessorBytes: args.successorBytes },
        { issuanceResponse: args.rotationResponse },
        { rotationResponse: args.issuanceResponse },
        { rotationResponse: new Uint8Array() },
        { currentCheckpointDigest: '0'.repeat(128) },
        { successorBytes: jcs({ ...fixture.next, epoch: 3 }) },
      ]
    ) {
      await assert.rejects(api.auditSuccession({ ...args, ...change }));
    }
    await assert.rejects(api.auditSuccession(roots({ allowRotation: false })));
  },
);
test('both local checkpoints use closed records at the independently verified epoch', { skip }, async () => {
  const api = await openEvidenceSuccessionAuditor(EVIDENCE_PROFILE);
  const schema = JSON.parse(
    await readFile(
      new URL('../../docs/schema/v3/auth/experimental-evidence-succession.schema.json', import.meta.url),
    ),
  );
  const uri = 'https://local.invalid/record';
  const registry = createSchemaRegistry([{ uri, schema }]);
  for (const record of [fixture.old, fixture.next, fixture.policy, fixture.evidence]) {
    registry.validate(uri, record);
  }
  for (
    const [sample, args, run] of [[fixture.evidence, evidence(), api.auditEvidence], [
      fixture.policy,
      roots(),
      api.auditSuccession,
    ]]
  ) {
    for (const field of Object.keys(sample)) {
      const cp = { ...sample };
      delete cp[field];
      const currentCheckpointDigest = localPin(cp);
      await assert.rejects(run({ ...args, checkpointBytes: jcs(cp), currentCheckpointDigest }));
    }
    for (
      const cp of [{ ...sample, extra: true }, { ...sample, epoch: 0 }, { ...sample, realm: '1' }, {
        ...sample,
        action: 'other',
      }]
    ) {
      await assert.rejects(run({ ...args, checkpointBytes: jcs(cp), currentCheckpointDigest: localPin(cp) }));
    }
  }
});
