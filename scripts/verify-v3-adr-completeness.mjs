import { readFile, readdir } from 'node:fs/promises';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const EXPECTED_ADRS = Array.from({ length: 16 }, (_, index) => String(index).padStart(3, '0'));
const REQUIRED_HEADERS = [
  'acceptanceDependencies',
  'blocks',
  'decisionOwner',
  'generation',
  'implementationOwner',
  'independentReviewers',
  'lastUpdated',
  'status',
  'supersededBy',
  'supersedes',
];
const REQUIRED_AREAS = [
  'claimsNonclaims',
  'grammarPreimage',
  'limits',
  'openBlockers',
  'primarySources',
  'vectors',
];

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

function normalizeHeading(value) {
  return value
    .toLowerCase()
    .replace(/`/g, '')
    .replace(/^\d+(?:\.\d+)*\.\s*/, '')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function parseHeaderLines(markdown) {
  const header = {};
  const lines = markdown.split(/\r?\n/);
  for (const line of lines.slice(1)) {
    if (line.startsWith('## ')) break;
    const match = /^([^:]+):\s*(.*)$/.exec(line);
    if (match) header[match[1].trim().toLowerCase()] = match[2].trim();
  }
  return header;
}

function headingMatches(headings, expression) {
  return headings.some((heading) => expression.test(heading));
}

function ownerState(value) {
  if (value === null) return 'missing';
  return /\bunassigned\b/i.test(value) ? 'unassigned' : 'named';
}

export function inspectAdrMarkdown(markdown, { adr, grammarPreimageApplicable }) {
  const header = parseHeaderLines(markdown);
  const headings = markdown
    .split(/\r?\n/)
    .filter((line) => /^#{2,3}\s+/.test(line))
    .map((line) => normalizeHeading(line.replace(/^#{2,3}\s+/, '')));
  const statusValue = header.status || null;
  const decisionOwner = header['decision owner'] || null;
  const implementationOwner = header['implementation owner'] || null;
  const independentReviewers = header['independent reviewers'] || null;
  const headerPresence = {
    acceptanceDependencies: Boolean(header['acceptance dependencies'] || header['depends on']),
    blocks: Boolean(header.blocks),
    decisionOwner: Boolean(decisionOwner),
    generation: Boolean(header['format/profile generation'] || header['format generation']),
    implementationOwner: Boolean(implementationOwner),
    independentReviewers: Boolean(independentReviewers),
    lastUpdated: Boolean(header['last updated']),
    status: Boolean(statusValue),
    supersededBy: Boolean(header['superseded by']),
    supersedes: Boolean(header.supersedes),
  };
  const claimsPresent = headingMatches(headings, /(^| )claims?( |$)/);
  const nonclaimsPresent = headingMatches(headings, /(^| )non ?claims?( |$)/);
  const areaPresence = {
    claimsNonclaims: claimsPresent && nonclaimsPresent,
    grammarPreimage: grammarPreimageApplicable
      ? headingMatches(headings, /(grammar|preimage|canonical|manifest|object|state machine|stream|carrier)/)
      : true,
    limits: headingMatches(headings, /(limit|resource|ceiling|bound|cardinality|padding and length|parser|cancellation)/),
    openBlockers: headingMatches(headings, /(open blocker|deferred question|acceptance checklist)/),
    primarySources: headingMatches(headings, /(primary source|references)/),
    vectors: headingMatches(headings, /(vector|conformance evidence|adversarial|test case|executable gate)/),
  };
  const missingHeaders = REQUIRED_HEADERS.filter((field) => !headerPresence[field]);
  const missingAreas = REQUIRED_AREAS.filter((field) => !areaPresence[field]);
  const decisionOwnerState = ownerState(decisionOwner);
  const implementationOwnerState = ownerState(implementationOwner);
  const reviewerState = ownerState(independentReviewers);
  return {
    adr,
    sourceStatus: statusValue ? statusValue.replace(/`/g, '').trim().toLowerCase() : null,
    ownerStates: {
      decisionOwner: decisionOwnerState,
      implementationOwner: implementationOwnerState,
      independentReviewers: reviewerState,
    },
    grammarPreimageApplicable,
    missingHeaders,
    missingAreas,
    semanticCompleteness: 'not-independently-reviewed',
    acceptanceEligible: false,
  };
}

export async function scanInternalAdrDirectory(internalDecisionDir, applicabilityByAdr) {
  const names = (await readdir(internalDecisionDir))
    .filter((name) => /^\d{3}-.*\.md$/.test(name))
    .sort(compareText);
  const records = [];
  for (const name of names) {
    const adr = name.slice(0, 3);
    assert(Object.hasOwn(applicabilityByAdr, adr), `missing grammar/preimage applicability for ADR ${adr}`);
    const markdown = await readFile(resolve(internalDecisionDir, name), 'utf8');
    records.push(inspectAdrMarkdown(markdown, {
      adr,
      grammarPreimageApplicable: applicabilityByAdr[adr],
    }));
  }
  return records;
}

export function verifyV3AdrCompleteness({ ledger, dependencies, reviewDispositions, internalRecords = null }) {
  assert(ledger.format === 'quantum-vault-v3-adr-completeness-registry/v1', 'ADR completeness registry format mismatch');
  assert(ledger.status === 'proposed-incomplete', 'ADR completeness registry must remain incomplete');
  assert(sameJson(ledger.requiredHeaders, REQUIRED_HEADERS), 'required ADR header set mismatch');
  assert(sameJson(ledger.requiredAreas, REQUIRED_AREAS), 'required ADR completeness area set mismatch');
  const dependencyAdrs = Object.keys(dependencies.records).sort(compareText);
  assert(sameJson(dependencyAdrs, EXPECTED_ADRS), 'dependency registry ADR set mismatch');
  const recordAdrs = ledger.records.map((record) => record.adr);
  assert(sameJson(recordAdrs, EXPECTED_ADRS), 'ADR completeness record set mismatch');
  const notApplicableAdrs = ledger.records
    .filter((record) => !record.grammarPreimageApplicable)
    .map((record) => record.adr);
  const rationaleAdrs = Object.keys(ledger.grammarPreimageNotApplicableRationales || {}).sort(compareText);
  assert(sameJson(rationaleAdrs, notApplicableAdrs), 'grammar/preimage not-applicable rationales must exactly cover non-applicable ADRs');
  for (const [adr, rationale] of Object.entries(ledger.grammarPreimageNotApplicableRationales)) {
    assert(typeof rationale === 'string' && rationale.length > 0, `ADR ${adr} grammar/preimage rationale is empty`);
  }

  for (const record of ledger.records) {
    const disposition = reviewDispositions.decisionDispositions.find((entry) => entry.adr === record.adr);
    assert(disposition, `ADR ${record.adr} has no review disposition`);
    assert(disposition.status === record.sourceStatus, `ADR ${record.adr} source and disposition statuses differ`);
    assert(disposition.accountableOwner === null, `ADR ${record.adr} review ledger unexpectedly names an owner`);
    assert(disposition.independentReviewers.length === 0, `ADR ${record.adr} review ledger unexpectedly names reviewers`);
    assert(record.ownerStates.decisionOwner !== 'named', `ADR ${record.adr} completeness ledger contradicts unassigned review ownership`);
    assert(record.ownerStates.independentReviewers !== 'named', `ADR ${record.adr} completeness ledger contradicts unassigned review reviewers`);
    assert(disposition.conformingBytesEnabled === false, `ADR ${record.adr} review disposition must not enable bytes`);
    assert(record.sourceStatus === 'proposed', `ADR ${record.adr} must remain proposed`);
    assert(typeof record.grammarPreimageApplicable === 'boolean', `ADR ${record.adr} grammar/preimage applicability must be explicit`);
    assertSortedUnique(record.missingHeaders, `ADR ${record.adr}.missingHeaders`);
    assert(record.missingHeaders.every((field) => REQUIRED_HEADERS.includes(field)), `ADR ${record.adr} cites an unknown missing header`);
    assertSortedUnique(record.missingAreas, `ADR ${record.adr}.missingAreas`);
    assert(record.missingAreas.every((field) => REQUIRED_AREAS.includes(field)), `ADR ${record.adr} cites an unknown missing area`);
    assert(['missing', 'named', 'unassigned'].includes(record.ownerStates.decisionOwner), `ADR ${record.adr} decision owner state invalid`);
    assert(['missing', 'named', 'unassigned'].includes(record.ownerStates.implementationOwner), `ADR ${record.adr} implementation owner state invalid`);
    assert(['missing', 'named', 'unassigned'].includes(record.ownerStates.independentReviewers), `ADR ${record.adr} reviewer state invalid`);
    assert(record.semanticCompleteness === 'not-independently-reviewed', `ADR ${record.adr} cannot claim semantic completeness`);
    assert(record.acceptanceEligible === false, `ADR ${record.adr} cannot become acceptance-eligible through a mechanical audit`);
  }

  if (internalRecords) {
    assert(sameJson(internalRecords, ledger.records), 'private ADR sources differ from the checked-in completeness snapshot');
  }

  const recordsWithMissingHeaders = ledger.records.filter((record) => record.missingHeaders.length > 0);
  const recordsWithMissingAreas = ledger.records.filter((record) => record.missingAreas.length > 0);
  const unassignedOrMissingDecisionOwners = ledger.records.filter((record) => record.ownerStates.decisionOwner !== 'named');
  const unassignedOrMissingReviewers = ledger.records.filter((record) => record.ownerStates.independentReviewers !== 'named');
  return {
    adrs: ledger.records.length,
    recordsWithMissingHeaders: recordsWithMissingHeaders.length,
    recordsWithMissingAreas: recordsWithMissingAreas.length,
    unassignedOrMissingDecisionOwners: unassignedOrMissingDecisionOwners.length,
    unassignedOrMissingReviewers: unassignedOrMissingReviewers.length,
    acceptanceEligible: ledger.records.filter((record) => record.acceptanceEligible).length,
    internalVerified: Boolean(internalRecords),
  };
}

export async function runV3AdrCompletenessCheck({ registryDir, internalDecisionDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const resolvedRegistryDir = registryDir || resolve(rootDir, 'docs/schema/v3/registry');
  const ledger = JSON.parse(await readFile(resolve(resolvedRegistryDir, 'adr-completeness.json'), 'utf8'));
  const dependencies = JSON.parse(await readFile(resolve(resolvedRegistryDir, 'adr-dependencies.json'), 'utf8'));
  const reviewDispositions = JSON.parse(await readFile(resolve(resolvedRegistryDir, 'review-dispositions.json'), 'utf8'));
  let internalRecords = null;
  if (internalDecisionDir) {
    const applicabilityByAdr = Object.fromEntries(ledger.records.map((record) => [record.adr, record.grammarPreimageApplicable]));
    internalRecords = await scanInternalAdrDirectory(internalDecisionDir, applicabilityByAdr);
  }
  return verifyV3AdrCompleteness({ ledger, dependencies, reviewDispositions, internalRecords });
}

async function main() {
  const args = process.argv.slice(2);
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  if (args.includes('--scan-internal')) {
    const applicabilityByAdr = JSON.parse(args[args.indexOf('--scan-internal') + 1]);
    const records = await scanInternalAdrDirectory(resolve(rootDir, 'docs/internal/rework-v3/decisions'), applicabilityByAdr);
    console.log(JSON.stringify(records, null, 2));
    return;
  }
  const verifyInternal = args.includes('--internal');
  const report = await runV3AdrCompletenessCheck(verifyInternal ? {
    internalDecisionDir: resolve(rootDir, 'docs/internal/rework-v3/decisions'),
  } : undefined);
  console.log(`V3 ADR completeness: PASS (${report.adrs} proposed ADRs, ${report.recordsWithMissingHeaders} with missing headers, ${report.recordsWithMissingAreas} with missing areas, ${report.unassignedOrMissingDecisionOwners} without assigned decision owners, ${report.unassignedOrMissingReviewers} without assigned reviewers, ${report.acceptanceEligible} acceptance-eligible; internal=${report.internalVerified ? 'verified' : 'not-requested'})`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 ADR completeness: FAIL: ${error.message}`);
    process.exit(1);
  });
}
