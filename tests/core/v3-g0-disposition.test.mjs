import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  V3_G0_DISPOSITION_CLAIM_LIMITS,
  V3_G0_DISPOSITION_SNAPSHOT_FORMAT,
  V3_G0_DISPOSITION_SNAPSHOT_PROFILE,
  buildV3G0DispositionSnapshot,
  computeV3G0DispositionDigest,
} from '../../scripts/lib/v3-g0-disposition.mjs';

const REGISTRY_PATH = new URL('../../docs/schema/v3/registry/review-dispositions.json', import.meta.url);

function registry() {
  return JSON.parse(readFileSync(REGISTRY_PATH, 'utf8'));
}

test('G0 disposition v3 snapshot binds the exact non-circular review ledger', () => {
  const source = registry();
  const snapshot = buildV3G0DispositionSnapshot(source);
  assert.equal(snapshot.format, V3_G0_DISPOSITION_SNAPSHOT_FORMAT);
  assert.equal(V3_G0_DISPOSITION_SNAPSHOT_PROFILE, 'QV-G0-DISPOSITION-SNAPSHOT-JCS-v3');
  assert.deepEqual(snapshot.ledger.claimLimits, V3_G0_DISPOSITION_CLAIM_LIMITS);
  assert.deepEqual(snapshot.ledger.findings, source.findings);
  assert.equal(snapshot.ledger.decisionDispositions[0].implementationPrincipal, null);
  assert.deepEqual(snapshot.ledger.gateSignoffs[0], {
    conformingBytesEnabled: false,
    corpusBuildEvidenceAvailable: false,
    decisionOwner: null,
    findingsClosed: false,
    gate: 'G0',
    independentReviewers: [],
    status: 'blocked',
  });
  assert.notEqual(snapshot.ledger, source);
  assert.notEqual(snapshot.ledger.findings, source.findings);
});

test('disposition digest changes for top-level, later-finding, and later-gate semantics', () => {
  const source = registry();
  const baselineDigest = computeV3G0DispositionDigest(source);
  for (const mutate of [
    (value) => { value.status = 'g0-accepted-later-gates-blocked'; },
    (value) => { value.decisionDispositions[0].implementationPrincipal = 'principal:fixture-implementer'; },
    (value) => { value.findings.find((entry) => entry.id === 'F-M1-001').status = 'verified-fixed'; },
    (value) => { value.gateSignoffs.find((entry) => entry.gate === 'G3').status = 'research-blocked'; },
  ]) {
    const changed = structuredClone(source);
    mutate(changed);
    assert.notEqual(computeV3G0DispositionDigest(changed), baselineDigest);
  }
});

test('disposition digest excludes only independently verified gate authorization fields', () => {
  const source = registry();
  const changed = structuredClone(source);
  const g0 = changed.gateSignoffs[0];
  g0.approvalEvidence = [{
    decision: 'accept-g0-disabled',
    dispositionDigest: '1'.repeat(128),
    principal: 'principal:technical-reviewer',
    role: 'independent-reviewer',
    signatureEnvelopePath: 'docs/internal/v3/evidence/reviewer.json',
    signatureEnvelopeSha3_512: '2'.repeat(128),
    subjectReviewRevisionDigest: '3'.repeat(128),
  }];
  g0.dispositionDigest = '4'.repeat(128);
  g0.subjectReviewRevisionDigest = '5'.repeat(128);
  assert.equal(computeV3G0DispositionDigest(changed), computeV3G0DispositionDigest(source));
});

test('disposition snapshot exact-closes claim limits, nested records, and top-level members', () => {
  const weakened = registry();
  weakened.claimLimits[0] = 'this ledger is accepted without independent review';
  assert.throws(
    () => buildV3G0DispositionSnapshot(weakened),
    /claim limits differ from the fixed nonclaim contract/,
  );

  const unknown = registry();
  unknown.unreviewedClaim = true;
  assert.throws(() => buildV3G0DispositionSnapshot(unknown), /member set mismatch/);

  const nestedUnknown = registry();
  nestedUnknown.gateSignoffs[1].comment = 'hidden later-gate semantics';
  assert.throws(() => buildV3G0DispositionSnapshot(nestedUnknown), /member set mismatch/);

  const missingImplementationPrincipal = registry();
  delete missingImplementationPrincipal.decisionDispositions[0].implementationPrincipal;
  assert.throws(() => buildV3G0DispositionSnapshot(missingImplementationPrincipal), /member set mismatch/);

  const duplicate = registry();
  duplicate.decisionDispositions.push(structuredClone(duplicate.decisionDispositions[0]));
  assert.throws(() => buildV3G0DispositionSnapshot(duplicate), /sorted and unique/);
});

test('disposition snapshot canonicalizes every principal lane and enforces local independence', () => {
  const approvalEvidence = {
    decision: 'accept-g0-disabled',
    dispositionDigest: '1'.repeat(128),
    principal: 'not-a-principal',
    role: 'independent-reviewer',
    signatureEnvelopePath: 'fixture-envelope.json',
    signatureEnvelopeSha3_512: '2'.repeat(128),
    subjectReviewRevisionDigest: '3'.repeat(128),
  };
  for (const [mutate, expected] of [
    [(value) => { value.decisionDispositions[0].accountableOwner = 'alice'; }, /accountable decision principal is not a canonical principal/],
    [(value) => { value.decisionDispositions[0].implementationPrincipal = 'module\/team'; }, /implementation principal is not a canonical principal/],
    [(value) => {
      value.decisionDispositions[0].implementationPrincipal = 'principal:fixture-implementer';
      value.decisionDispositions[0].independentReviewers = ['principal:fixture-implementer'];
    }, /independent reviewers is not independent/],
    [(value) => { value.findings[0].assignedOwner = 'fixture-owner'; }, /assigned accountable principal is not a canonical principal/],
    [(value) => { value.gateSignoffs[0].decisionOwner = 'fixture-owner'; }, /decision owner is not a canonical principal/],
    [(value) => {
      value.gateSignoffs[0].decisionOwner = 'principal:fixture-owner';
      value.gateSignoffs[0].independentReviewers = ['principal:fixture-owner'];
    }, /independent reviewers is not independent/],
    [(value) => { value.gateSignoffs[0].approvalEvidence = [approvalEvidence]; }, /approval evidence 0 principal is not a canonical principal/],
  ]) {
    const changed = registry();
    mutate(changed);
    assert.throws(() => buildV3G0DispositionSnapshot(changed), expected);
  }
});

test('disposition snapshot rejects Proxy inputs instead of authorizing changing reads', () => {
  const source = registry();
  const hostile = new Proxy(source, {});
  assert.throws(
    () => buildV3G0DispositionSnapshot(hostile),
    /structured-cloneable plain data/,
  );
});
