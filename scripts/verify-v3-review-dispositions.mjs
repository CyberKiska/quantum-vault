import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const EXPECTED_FINDINGS = ['F-M0-001', 'F-M0-002', 'F-M0-003', 'F-M0-004', 'F-M0-005', 'F-M1-001'];
const EXPECTED_GATES = ['G0', 'G1', 'G2', 'G3', 'G4', 'G5', 'G6'];
const ALLOWED_FINDING_STATUSES = new Set([
  'fix-required',
  'not-applicable-with-rationale',
  'open',
  'risk-accepted-with-narrowed-claim',
  'superseded',
  'verified-fixed',
]);
const ALLOWED_SCOPES = new Set([
  'adr-ledger-001-through-015',
  'all-adr-owned-invariants',
  'all-corpus-invariants',
  'explicit',
]);

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function assertSortedUnique(values, label) {
  assert(Array.isArray(values), `${label} must be an array`);
  assert(new Set(values).size === values.length, `${label} contains duplicates`);
  assert(sameJson(values, [...values].sort(compareText)), `${label} must be sorted`);
}

export function verifyV3ReviewDispositions({ ledger, dependencies, reviewInvariants, corpusIndex }) {
  assert(ledger.format === 'quantum-vault-v3-review-disposition-registry/v1', 'review disposition format mismatch');
  assert(ledger.status === 'blocked-open-findings', 'candidate review ledger must remain blocked');
  const expectedAdrs = Object.keys(dependencies.records).sort(compareText);
  const decisionAdrs = ledger.decisionDispositions.map((entry) => entry.adr);
  assert(sameJson(decisionAdrs, expectedAdrs), 'decision disposition set must match the ADR dependency registry');
  for (const decision of ledger.decisionDispositions) {
    assert(decision.status === 'proposed', `ADR ${decision.adr} must remain proposed`);
    assert(decision.accountableOwner === null, `ADR ${decision.adr} must not invent an accountable owner`);
    assertSortedUnique(decision.independentReviewers, `ADR ${decision.adr}.independentReviewers`);
    assert(decision.independentReviewers.length === 0, `ADR ${decision.adr} must not invent independent reviewers`);
    assert(decision.findingsDispositioned === false, `ADR ${decision.adr} cannot claim findings are dispositioned`);
    assert(decision.conformingBytesEnabled === false, `ADR ${decision.adr} must not enable conforming bytes`);
  }

  const findingIds = ledger.findings.map((entry) => entry.id);
  assert(sameJson(findingIds, EXPECTED_FINDINGS), 'review finding set mismatch');
  const registeredInvariants = new Set(reviewInvariants.invariants);
  const corpusInvariants = new Set(corpusIndex.invariants.map((entry) => entry.id));
  const unknownReferences = new Map();
  for (const finding of ledger.findings) {
    assertSortedUnique(finding.invariantIds, `${finding.id}.invariantIds`);
    assert(ALLOWED_SCOPES.has(finding.invariantScope), `${finding.id} has an unknown invariant scope`);
    assertSortedUnique(finding.gates, `${finding.id}.gates`);
    assert(finding.gates.every((gate) => EXPECTED_GATES.includes(gate)), `${finding.id} cites an unknown gate`);
    assert(finding.severity === 'blocking', `${finding.id} severity must remain blocking`);
    assert(typeof finding.ownerRole === 'string' && finding.ownerRole.length > 0, `${finding.id} must name an accountable owner role`);
    assert(finding.assignedOwner === null && finding.ownerAssignmentStatus === 'unassigned', `${finding.id} must not invent an assigned owner`);
    assert(ALLOWED_FINDING_STATUSES.has(finding.status), `${finding.id} has an invalid status`);
    assert(finding.status === 'open', `${finding.id} must remain open until independently dispositioned`);
    assert(finding.riskAcceptanceAllowed === false, `${finding.id} cannot be risk-accepted in the unassigned candidate ledger`);
    assertSortedUnique(finding.affectedAdrs, `${finding.id}.affectedAdrs`);
    assert(finding.affectedAdrs.every((adr) => expectedAdrs.includes(adr)), `${finding.id} cites an unknown ADR`);
    assertSortedUnique(finding.requiredDispositionEvidence, `${finding.id}.requiredDispositionEvidence`);
    assert(finding.requiredDispositionEvidence.length > 0, `${finding.id} must name disposition evidence`);
    if (finding.invariantScope === 'explicit') {
      assert(finding.invariantIds.length > 0, `${finding.id} explicit scope needs invariant IDs`);
    } else {
      assert(finding.invariantIds.length === 0, `${finding.id} non-explicit scope cannot mix explicit invariant IDs`);
    }
    for (const invariant of finding.invariantIds) {
      if (!registeredInvariants.has(invariant) || !corpusInvariants.has(invariant)) {
        const findingSet = unknownReferences.get(invariant) || new Set();
        findingSet.add(finding.id);
        unknownReferences.set(invariant, findingSet);
      }
    }
  }

  const declaredUnknownIds = ledger.unregisteredInvariantReferences.map((entry) => entry.id);
  assertSortedUnique(declaredUnknownIds, 'unregisteredInvariantReferences IDs');
  assert(sameJson(declaredUnknownIds, [...unknownReferences.keys()].sort(compareText)), 'unregistered invariant references must exactly report finding/registry conflicts');
  for (const entry of ledger.unregisteredInvariantReferences) {
    assertSortedUnique(entry.findingIds, `${entry.id}.findingIds`);
    assert(sameJson(entry.findingIds, [...unknownReferences.get(entry.id)].sort(compareText)), `${entry.id} finding references mismatch`);
    assert(entry.status === 'blocking-registry-conflict', `${entry.id} must remain a blocking registry conflict`);
    assert(typeof entry.resolution === 'string' && entry.resolution.length > 0, `${entry.id} needs an explicit resolution path`);
  }

  const providerAudit = ledger.findings.find((entry) => entry.id === 'F-M0-003');
  assert(providerAudit.invariantIds.includes('INV-PROVIDER-AUDIT-001'), 'hard provider-audit finding must retain its invariant reference');
  assert(providerAudit.riskAcceptanceAllowed === false, 'provider audit finding cannot be risk accepted');

  const gateIds = ledger.gateSignoffs.map((entry) => entry.gate);
  assert(sameJson(gateIds, EXPECTED_GATES), 'gate sign-off set mismatch');
  for (const gate of ledger.gateSignoffs) {
    assert(gate.decisionOwner === null, `${gate.gate} must not invent a decision owner`);
    assertSortedUnique(gate.independentReviewers, `${gate.gate}.independentReviewers`);
    assert(gate.independentReviewers.length === 0, `${gate.gate} must not invent reviewers`);
    assert(gate.corpusBuildEvidenceAvailable === false, `${gate.gate} cannot claim corpus/build evidence`);
    assert(gate.findingsClosed === false, `${gate.gate} cannot claim findings are closed`);
    assert(['blocked', 'research-blocked'].includes(gate.status), `${gate.gate} cannot be signed off`);
    assert(gate.conformingBytesEnabled === false, `${gate.gate} must not enable conforming bytes`);
  }
  assert(ledger.completionPredicate.met === false, 'review completion predicate cannot be met with open blocking findings');
  assert(Object.entries(ledger.completionPredicate).filter(([key]) => key !== 'met').every(([, value]) => value === true), 'review completion requirements must stay explicit');

  return {
    decisions: decisionAdrs.length,
    findings: findingIds.length,
    openBlocking: ledger.findings.filter((entry) => entry.status === 'open' && entry.severity === 'blocking').length,
    unassignedFindings: ledger.findings.filter((entry) => entry.assignedOwner === null).length,
    unregisteredInvariantReferences: unknownReferences.size,
    signedOffGates: ledger.gateSignoffs.filter((entry) => !['blocked', 'research-blocked'].includes(entry.status)).length,
    enabledBytes: ledger.decisionDispositions.filter((entry) => entry.conformingBytesEnabled).length,
  };
}

export async function runV3ReviewDispositionCheck({ registryDir, corpusPath } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRegistryDir = registryDir || resolve(scriptDir, '../docs/schema/v3/registry');
  const resolvedCorpusPath = corpusPath || resolve(scriptDir, '../docs/schema/corpus/v3/index.json');
  const readRegistry = async (name) => JSON.parse(await readFile(resolve(resolvedRegistryDir, name), 'utf8'));
  return verifyV3ReviewDispositions({
    ledger: await readRegistry('review-dispositions.json'),
    dependencies: await readRegistry('adr-dependencies.json'),
    reviewInvariants: await readRegistry('review-invariants.json'),
    corpusIndex: JSON.parse(await readFile(resolvedCorpusPath, 'utf8')),
  });
}

async function main() {
  const report = await runV3ReviewDispositionCheck();
  console.log(`V3 review dispositions: PASS (${report.decisions} proposed ADRs, ${report.findings} open findings/${report.unassignedFindings} unassigned, ${report.unregisteredInvariantReferences} invariant registry conflict, ${report.signedOffGates} gates signed off, ${report.enabledBytes} byte paths enabled)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 review dispositions: FAIL: ${error.message}`);
    process.exit(1);
  });
}
