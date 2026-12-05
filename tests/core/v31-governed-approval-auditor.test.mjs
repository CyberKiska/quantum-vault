import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  APPROVAL_AUDIT_PROFILE,
  openGovernedApprovalAuditor,
} from '../../scripts/lib/v31-governed-approval-auditor.mjs';
import { isV3M2QualifiedFixtureRuntime } from '../../scripts/lib/v3-m2-qualified-runtime.mjs';
const skip = !isV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const cases = JSON.parse(
  await readFile(new URL('../fixtures/archive-agility/governed-approval/vectors.json', import.meta.url)),
);
function inputs(v) {
  return {
    stateBytes: canonicalizeJsonToBytes(v.state),
    expectedStateDigest: v.stateDigest,
    checkpointBytes: canonicalizeJsonToBytes(v.checkpoint),
    currentCheckpointDigest: v.checkpointDigest,
    currentEpoch: v.checkpoint.epoch,
    responses: v.responses.map((b) => Buffer.from(b, 'base64')),
  };
}
test(
  'pinned archive approvals distinguish integrity, math, eligibility, trust and authority',
  { skip },
  async () => {
    const audit = await openGovernedApprovalAuditor(APPROVAL_AUDIT_PROFILE);
    for (const v of cases) {
      const args = inputs(v);
      const obs = await audit(args);
      assert.equal(
        obs.signatureRuleSatisfied,
        { dual: true, any: true, unauthorized: false, integrity: null }[v.name],
      );
      assert.equal(obs.stateIntegrity, 'matches-independent-state-pin');
      assert.equal(obs.plaintextReleaseAuthorized, false);
      assert.equal(obs.evidenceTime, 'not-evaluated');
      assert.deepEqual(
        obs.observations,
        v.checkpoint.signers.map((s) => ({
          family: s.family,
          signatureValid: true,
          signerPinned: true,
          algorithmEligible: s.eligible,
          signerAuthorized: s.authorized,
        })),
      );
      for (let i = 0; i < args.responses.length; i++) {
        const partial = await audit({ ...args, responses: [args.responses[i]] });
        assert.equal(partial.signatureRuleSatisfied, v.name === 'any' && i === 1);
      }
      if (args.responses.length) {
        const absent = await audit({ ...args, responses: [] });
        assert.equal(absent.signatureRuleSatisfied, false);
        const bad = Buffer.from(args.responses[0]);
        bad[bad.length - 1] ^= 1;
        assert.equal(
          (await audit({ ...args, responses: [bad, ...args.responses.slice(1)] })).signatureRuleSatisfied,
          false,
        );
      }
    }
  },
);
test(
  'the local audit refuses rollback, downgrade, mixed requests, duplicate and untrusted keys',
  { skip },
  async () => {
    const audit = await openGovernedApprovalAuditor(APPROVAL_AUDIT_PROFILE);
    await assert.rejects(openGovernedApprovalAuditor(''));
    const dual = inputs(cases[0]), other = inputs(cases[1]);
    const foreign = Buffer.from(cases[0].foreignResponse, 'base64');
    const untrusted = await audit({ ...dual, responses: [foreign, dual.responses[1]] });
    assert.equal(untrusted.signatureRuleSatisfied, false);
    assert.deepEqual(untrusted.observations[0], {
      family: 'ML-DSA',
      signatureValid: null,
      signerPinned: false,
      algorithmEligible: true,
      signerAuthorized: false,
    });
    await assert.rejects(
      audit({ ...dual, responses: [Buffer.from(cases[0].embeddedForeignResponse, 'base64')] }),
    );
    for (
      const change of [
        { currentEpoch: 18 },
        { currentEpoch: 16 },
        { currentCheckpointDigest: '1'.repeat(128) },
        { expectedStateDigest: '2'.repeat(128) },
        { responses: [dual.responses[0], dual.responses[0]] },
        { responses: [dual.responses[0], other.responses[1]] },
        { responses: [new Uint8Array(1000000)] },
        { stateBytes: other.stateBytes, expectedStateDigest: other.expectedStateDigest },
      ]
    ) {
      await assert.rejects(audit({ ...dual, ...change }));
    }
    for (
      const bytes of [
        Buffer.from('{"epoch":17,"epoch":17}'),
        Buffer.alloc(8193),
        Buffer.from('{}\n'),
        canonicalizeJsonToBytes({ ...cases[0].checkpoint, signers: [] }),
        canonicalizeJsonToBytes({ ...cases[0].checkpoint, epoch: 18 }),
        canonicalizeJsonToBytes({ ...cases[0].checkpoint, requiredFamilies: ['SLH-DSA', 'ML-DSA'] }),
      ]
    ) {
      const digest = crypto.createHash('sha3-512').update(APPROVAL_AUDIT_PROFILE).update(Buffer.from([0]))
        .update(bytes).digest('hex');
      await assert.rejects(audit({ ...dual, checkpointBytes: bytes, currentCheckpointDigest: digest }));
    }
  },
);

test('canonical checkpoint grammar rejects each required-field deletion and closed-field substitution', {
  skip,
}, async () => {
  const { createSchemaRegistry } = await import('../../scripts/lib/json-schema-lite.mjs');
  const { createDigestProvider } = await import('../fixtures/archive-agility/generate.mjs');
  const { readExploratoryV3ArchiveState } = await import(
    '../../src/core/crypto/v3/archive-objects/archive-state.js'
  );
  const schema = JSON.parse(
    await readFile(
      new URL(
        '../../docs/schema/v3/auth/experimental-local-approval-checkpoint.schema.json',
        import.meta.url,
      ),
    ),
  );
  const uri = 'https://local.invalid/approval-checkpoint.schema.json';
  const registry = createSchemaRegistry([{ uri, schema }]);
  for (const v of cases) registry.validate(uri, v.checkpoint);
  const audit = await openGovernedApprovalAuditor(APPROVAL_AUDIT_PROFILE);
  const digestProvider = await createDigestProvider();
  const invalid = [];
  const original = cases[0].checkpoint;
  for (const key of Object.keys(original)) {
    const cp = structuredClone(original);
    delete cp[key];
    invalid.push(cp);
  }
  for (const key of Object.keys(original.signers[0])) {
    const cp = structuredClone(original);
    delete cp.signers[0][key];
    invalid.push(cp);
  }
  invalid.push(
    { ...original, extra: true },
    { ...original, signers: [original.signers[0], original.signers[0]] },
    { ...original, signers: [...original.signers].reverse() },
    { ...original, requiredFamilies: ['ML-DSA', 'ML-DSA'] },
    { ...original, signers: [{ ...original.signers[0], publicKeyHex: '00' }] },
  );
  for (const cp of invalid) {
    const bytes = canonicalizeJsonToBytes(cp);
    const digest = crypto.createHash('sha3-512').update(APPROVAL_AUDIT_PROFILE).update(Buffer.from([0]))
      .update(bytes).digest('hex');
    const state = {
      ...cases[0].state,
      archiveApprovalPolicyRef: { ...cases[0].state.archiveApprovalPolicyRef, digestValue: digest },
    };
    const stateBytes = canonicalizeJsonToBytes(state);
    const expectedStateDigest =
      readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider }).reference.digestValue;
    await assert.rejects(
      audit({
        stateBytes,
        expectedStateDigest,
        checkpointBytes: bytes,
        currentCheckpointDigest: digest,
        currentEpoch: 17,
        responses: [],
      }),
    );
  }
});
