import { readFile, readdir } from 'node:fs/promises';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJsonStrict } from './lib/strict-json.mjs';

const EXPECTED_ADRS = Array.from({ length: 16 }, (_, index) => String(index).padStart(3, '0'));
const ADR_COMPLETENESS_FORMAT = 'quantum-vault-v3-adr-completeness-registry/v2';
const CANONICAL_PRINCIPAL_ID = /^principal:[a-z0-9][a-z0-9._-]{2,63}$/;
const ADR_COMPLETENESS_KEYS = Object.freeze([
  'claimLimits',
  'format',
  'grammarPreimageNotApplicableRationales',
  'records',
  'requiredAreas',
  'requiredHeaders',
  'status',
]);
const ADR_COMPLETENESS_RECORD_KEYS = Object.freeze([
  'acceptanceEligible',
  'adr',
  'grammarPreimageApplicable',
  'missingAreas',
  'missingHeaders',
  'ownerStates',
  'semanticCompleteness',
  'sourceStatus',
]);
const ADR_PRINCIPAL_STATE_KEYS = Object.freeze([
  'decisionOwner',
  'implementationPrincipal',
  'independentReviewers',
]);
const ADR_COMPLETENESS_CLAIM_LIMITS = Object.freeze([
  'this is a mechanical heading and header audit not an independent semantic review',
  'present sections do not prove correct or complete claims grammar limits vectors sources or blockers',
  'an implementation scope does not replace an assigned accountable implementation principal or decision principal',
  'unassigned or absent reviewers block acceptance',
  'no proposed record or mechanical pass authorizes conforming V3 bytes',
]);
const REQUIRED_HEADERS = [
  'acceptanceDependencies',
  'blocks',
  'decisionOwner',
  'generation',
  'grammarPreimageApplicability',
  'implementationPrincipal',
  'implementationScope',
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
const GRAMMAR_PREIMAGE_RATIONALE_BY_ADR = new Map(EXPECTED_ADRS.map((adr) => [adr, null]));
GRAMMAR_PREIMAGE_RATIONALE_BY_ADR.set('000', 'this ADR defines threat, trust, result, and release-boundary semantics; it owns no artifact grammar or identity preimage');
GRAMMAR_PREIMAGE_RATIONALE_BY_ADR.set('003', 'this ADR defines disclosure threats, policy results, and nonclaims; ADRs 004 and 006 own the carrier grammar and identity preimages');
GRAMMAR_PREIMAGE_RATIONALE_BY_ADR.set('008', 'this ADR defines parser and operational ceilings consumed by other grammars; it owns no artifact grammar or identity preimage');
GRAMMAR_PREIMAGE_RATIONALE_BY_ADR.set('012', 'this ADR defines transaction, result, failure, and secret-release semantics; it owns no artifact grammar or identity preimage, and any future journal/export object requires a separate decision before enablement');
GRAMMAR_PREIMAGE_RATIONALE_BY_ADR.set('014', 'this ADR defines provider, runtime, and qualification behavior outside normative artifact bytes; ADR 015 owns release-evidence object grammars');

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

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(
    sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)),
    `${label} member set mismatch`,
  );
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
    if (match) {
      const name = match[1].trim().toLowerCase();
      assert(!Object.hasOwn(header, name), `duplicate ADR metadata header ${JSON.stringify(name)}`);
      header[name] = match[2].trim();
    }
  }
  return header;
}

function headingMatches(headings, expression) {
  return headings.some((heading) => expression.test(heading));
}

function principalState(value) {
  if (value === null || value.trim().length === 0) return 'missing';
  const normalized = value.trim();
  return /^(?:missing\b|none\b|null\b|tbd\b|to be assigned\b|unassigned\b)/i.test(normalized)
    || /\bnamed owner required\b/i.test(normalized)
    ? 'unassigned'
    : 'named';
}

export function parseAdrPrincipalList(value, label = 'ADR principal list') {
  if (value === null || principalState(value) !== 'named') return [];
  const principals = value.split(',').map((entry) => entry.trim());
  assert(principals.every((entry) => entry.length > 0), `${label} contains an empty principal`);
  assert(value === principals.join(', '), `${label} must use canonical comma-space separation`);
  assertSortedUnique(principals, label);
  return principals;
}

function isCanonicalPrincipal(value) {
  return typeof value === 'string' && CANONICAL_PRINCIPAL_ID.test(value);
}

function normalizedIdentity(value) {
  return typeof value === 'string' ? value.trim().toLocaleLowerCase('en-US') : '';
}

function parseGrammarPreimageApplicability(value, adr) {
  assert(typeof value === 'string' && value.length > 0, `ADR ${adr} grammar/preimage applicability header is missing`);
  const parsed = value === 'applicable'
    ? { applicable: true, rationale: null }
    : (() => {
      const match = /^not-applicable — (.{20,1024})$/.exec(value);
      assert(match, `ADR ${adr} grammar/preimage applicability must be "applicable" or "not-applicable — <specific rationale>"`);
      return { applicable: false, rationale: match[1] };
    })();
  if (GRAMMAR_PREIMAGE_RATIONALE_BY_ADR.has(adr)) {
    const expectedRationale = GRAMMAR_PREIMAGE_RATIONALE_BY_ADR.get(adr);
    assert(parsed.applicable === (expectedRationale === null)
      && parsed.rationale === expectedRationale, `ADR ${adr} grammar/preimage applicability differs from the verifier-owned G0 classification`);
  }
  return parsed;
}

export function inspectAdrMarkdown(markdown, { adr }) {
  const header = parseHeaderLines(markdown);
  const headings = markdown
    .split(/\r?\n/)
    .filter((line) => /^#{2,3}\s+/.test(line))
    .map((line) => normalizeHeading(line.replace(/^#{2,3}\s+/, '')));
  const statusValue = header.status || null;
  const decisionOwner = header['decision owner'] || null;
  const implementationScope = header['implementation scope'] || null;
  const implementationPrincipal = header['implementation principal'] || null;
  const independentReviewers = header['independent reviewers'] || null;
  const grammarPreimage = parseGrammarPreimageApplicability(header['grammar/preimage applicability'], adr);
  const headerPresence = {
    acceptanceDependencies: Boolean(header['acceptance dependencies'] || header['depends on']),
    blocks: Boolean(header.blocks),
    decisionOwner: Boolean(decisionOwner),
    generation: Boolean(header['format/profile generation'] || header['format generation']),
    grammarPreimageApplicability: Boolean(header['grammar/preimage applicability']),
    implementationPrincipal: Boolean(implementationPrincipal),
    implementationScope: Boolean(implementationScope),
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
    grammarPreimage: grammarPreimage.applicable
      ? headingMatches(headings, /(grammar|preimage|canonical|manifest|object|state machine|stream|carrier)/)
      : true,
    limits: headingMatches(headings, /(limit|resource|ceiling|bound|cardinality|padding and length|parser|cancellation)/),
    openBlockers: headingMatches(headings, /(open blocker|(^| )blockers?( |$)|deferred question|acceptance checklist)/),
    primarySources: headingMatches(headings, /(primary source|references)/),
    vectors: headingMatches(headings, /(vector|conformance evidence|adversarial|test case|executable gate)/),
  };
  const missingHeaders = REQUIRED_HEADERS.filter((field) => !headerPresence[field]);
  const missingAreas = REQUIRED_AREAS.filter((field) => !areaPresence[field]);
  const decisionOwnerState = principalState(decisionOwner);
  const implementationPrincipalState = principalState(implementationPrincipal);
  const reviewerState = principalState(independentReviewers);
  return {
    adr,
    sourceStatus: statusValue ? statusValue.replace(/`/g, '').trim().toLowerCase() : null,
    ownerStates: {
      decisionOwner: decisionOwnerState,
      implementationPrincipal: implementationPrincipalState,
      independentReviewers: reviewerState,
    },
    sourceHeaders: {
      acceptanceDependencies: header['acceptance dependencies'] || header['depends on'] || null,
      decisionOwner,
      implementationPrincipal,
      implementationScope,
      independentReviewers,
    },
    grammarPreimageApplicable: grammarPreimage.applicable,
    grammarPreimageNotApplicableRationale: grammarPreimage.rationale,
    missingHeaders,
    missingAreas,
    semanticCompleteness: 'not-independently-reviewed',
    acceptanceEligible: false,
  };
}

export function scanInternalAdrMarkdownRecords(entries) {
  assert(Array.isArray(entries), 'internal ADR markdown entries must be an array');
  const records = [];
  for (const entry of [...entries].sort((left, right) => compareText(left.name, right.name))) {
    const match = /^(\d{3})-.*\.md$/.exec(entry.name);
    if (!match) continue;
    const adr = match[1];
    records.push(inspectAdrMarkdown(entry.markdown, { adr }));
  }
  return records;
}

export async function scanInternalAdrDirectory(internalDecisionDir) {
  const names = (await readdir(internalDecisionDir))
    .filter((name) => /^\d{3}-.*\.md$/.test(name))
    .sort(compareText);
  const entries = [];
  for (const name of names) {
    const markdown = await readFile(resolve(internalDecisionDir, name), 'utf8');
    entries.push({ name, markdown });
  }
  return scanInternalAdrMarkdownRecords(entries);
}

export function verifyV3AdrCompleteness({ ledger, dependencies, reviewDispositions, internalRecords = null }) {
  exactKeys(ledger, ADR_COMPLETENESS_KEYS, 'ADR completeness registry');
  assert(ledger.format === ADR_COMPLETENESS_FORMAT, 'ADR completeness registry format mismatch');
  assert(ledger.status === 'proposed-incomplete', 'ADR completeness registry must remain incomplete');
  assert(sameJson(ledger.requiredHeaders, REQUIRED_HEADERS), 'required ADR header set mismatch');
  assert(sameJson(ledger.requiredAreas, REQUIRED_AREAS), 'required ADR completeness area set mismatch');
  assert(sameJson(ledger.claimLimits, ADR_COMPLETENESS_CLAIM_LIMITS), 'ADR completeness claim limits mismatch');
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
    exactKeys(record, ADR_COMPLETENESS_RECORD_KEYS, `ADR ${record?.adr || '<unknown>'} completeness record`);
    exactKeys(record.ownerStates, ADR_PRINCIPAL_STATE_KEYS, `ADR ${record?.adr || '<unknown>'} principal states`);
    const disposition = reviewDispositions.decisionDispositions.find((entry) => entry.adr === record.adr);
    assert(disposition, `ADR ${record.adr} has no review disposition`);
    assert(disposition.status === record.sourceStatus, `ADR ${record.adr} source and disposition statuses differ`);
    assert(disposition.accountableOwner === null, `ADR ${record.adr} review ledger unexpectedly names an owner`);
    assert(disposition.implementationPrincipal === null, `ADR ${record.adr} review ledger unexpectedly names an implementation principal`);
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
    assert(['missing', 'named', 'unassigned'].includes(record.ownerStates.implementationPrincipal), `ADR ${record.adr} implementation principal state invalid`);
    assert(record.ownerStates.implementationPrincipal !== 'named', `ADR ${record.adr} completeness ledger contradicts an unassigned implementation principal`);
    assert(['missing', 'named', 'unassigned'].includes(record.ownerStates.independentReviewers), `ADR ${record.adr} reviewer state invalid`);
    assert(record.semanticCompleteness === 'not-independently-reviewed', `ADR ${record.adr} cannot claim semantic completeness`);
    assert(record.acceptanceEligible === false, `ADR ${record.adr} cannot become acceptance-eligible through a mechanical audit`);
  }

  if (internalRecords) {
    assert(sameJson(internalRecords.map(mechanicalAdrFacts), ledger.records.map(mechanicalAdrFacts)), 'private ADR sources differ from the checked-in completeness snapshot');
    const sourceRationales = Object.fromEntries(internalRecords
      .filter((record) => !record.grammarPreimageApplicable)
      .map((record) => [record.adr, record.grammarPreimageNotApplicableRationale]));
    assert(sameJson(sourceRationales, ledger.grammarPreimageNotApplicableRationales), 'private ADR applicability rationales differ from the checked-in completeness snapshot');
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

function mechanicalAdrFacts(record) {
  return {
    adr: record.adr,
    sourceStatus: record.sourceStatus,
    ownerStates: record.ownerStates,
    grammarPreimageApplicable: record.grammarPreimageApplicable,
    missingHeaders: record.missingHeaders,
    missingAreas: record.missingAreas,
  };
}

/** Validate a truthful, partially completed G0 review without granting readiness. */
export function verifyV3AdrProgress({ ledger, dependencies, reviewDispositions, internalRecords }) {
  exactKeys(ledger, ADR_COMPLETENESS_KEYS, 'ADR completeness registry');
  assert(ledger.format === ADR_COMPLETENESS_FORMAT, 'ADR completeness registry format mismatch');
  assert(['proposed-incomplete', 'g0-review-in-progress', 'g0-accepted'].includes(ledger.status), 'ADR completeness progress status is invalid');
  assert(sameJson(ledger.requiredHeaders, REQUIRED_HEADERS), 'required ADR header set mismatch');
  assert(sameJson(ledger.requiredAreas, REQUIRED_AREAS), 'required ADR completeness area set mismatch');
  assert(sameJson(ledger.claimLimits, ADR_COMPLETENESS_CLAIM_LIMITS), 'ADR completeness claim limits mismatch');
  assert(sameJson(Object.keys(dependencies.records).sort(compareText), EXPECTED_ADRS), 'dependency registry ADR set mismatch');
  assert(sameJson(ledger.records.map((record) => record.adr), EXPECTED_ADRS), 'ADR completeness record set mismatch');
  assert(Array.isArray(internalRecords), 'G0 progress validation requires private ADR sources');
  assert(sameJson(internalRecords.map((record) => record.adr), EXPECTED_ADRS), 'private ADR source set mismatch');
  const sourcesByAdr = new Map(internalRecords.map((record) => [record.adr, record]));
  const dispositionsByAdr = new Map(reviewDispositions.decisionDispositions.map((entry) => [entry.adr, entry]));
  assert(dispositionsByAdr.size === EXPECTED_ADRS.length, 'ADR disposition set mismatch');
  const sourceRationales = Object.fromEntries(internalRecords
    .filter((record) => !record.grammarPreimageApplicable)
    .map((record) => [record.adr, record.grammarPreimageNotApplicableRationale]));
  assert(sameJson(sourceRationales, ledger.grammarPreimageNotApplicableRationales), 'private ADR applicability rationales differ from the checked-in completeness snapshot');

  for (const record of ledger.records) {
    exactKeys(record, ADR_COMPLETENESS_RECORD_KEYS, `ADR ${record?.adr || '<unknown>'} completeness record`);
    exactKeys(record.ownerStates, ADR_PRINCIPAL_STATE_KEYS, `ADR ${record?.adr || '<unknown>'} principal states`);
    const disposition = dispositionsByAdr.get(record.adr);
    assert(disposition, `ADR ${record.adr} has no review disposition`);
    assert(['proposed', 'accepted', 'frozen'].includes(record.sourceStatus), `ADR ${record.adr} source status is invalid during G0 review`);
    assert(disposition.status === record.sourceStatus, `ADR ${record.adr} source and disposition statuses differ`);
    assert(disposition.conformingBytesEnabled === false, `ADR ${record.adr} cannot enable conforming bytes during G0 review`);
    assert(typeof disposition.g0DecisionFindingsDispositioned === 'boolean', `ADR ${record.adr} G0 disposition flag must be explicit`);
    assert(typeof record.grammarPreimageApplicable === 'boolean', `ADR ${record.adr} grammar/preimage applicability must be explicit`);
    assertSortedUnique(record.missingHeaders, `ADR ${record.adr}.missingHeaders`);
    assertSortedUnique(record.missingAreas, `ADR ${record.adr}.missingAreas`);
    assert(record.missingHeaders.every((field) => REQUIRED_HEADERS.includes(field)), `ADR ${record.adr} cites an unknown missing header`);
    assert(record.missingAreas.every((field) => REQUIRED_AREAS.includes(field)), `ADR ${record.adr} cites an unknown missing area`);
    assert(['not-independently-reviewed', 'independently-reviewed'].includes(record.semanticCompleteness), `ADR ${record.adr} semantic completeness state is invalid`);
    assert(typeof record.acceptanceEligible === 'boolean', `ADR ${record.adr} acceptance eligibility must be explicit`);
    assert((disposition.accountableOwner === null) === (record.ownerStates.decisionOwner !== 'named'), `ADR ${record.adr} owner state differs from its disposition`);
    assert((disposition.implementationPrincipal === null) === (record.ownerStates.implementationPrincipal !== 'named'), `ADR ${record.adr} implementation-principal state differs from its disposition`);
    assert((disposition.independentReviewers.length === 0) === (record.ownerStates.independentReviewers !== 'named'), `ADR ${record.adr} reviewer state differs from its disposition`);
    if (record.acceptanceEligible || ['accepted', 'frozen'].includes(record.sourceStatus)) {
      assert(record.missingHeaders.length === 0 && record.missingAreas.length === 0, `ADR ${record.adr} cannot be eligible or accepted with missing structure`);
      assert(record.ownerStates.decisionOwner === 'named' && record.ownerStates.implementationPrincipal === 'named', `ADR ${record.adr} cannot be eligible or accepted without named accountable principals`);
      assert(record.ownerStates.independentReviewers === 'named', `ADR ${record.adr} cannot be eligible or accepted without independent reviewers`);
      assert(record.semanticCompleteness === 'independently-reviewed', `ADR ${record.adr} cannot be eligible or accepted without independent semantic review`);
      const source = sourcesByAdr.get(record.adr);
      assert(source.sourceHeaders.decisionOwner === disposition.accountableOwner, `ADR ${record.adr} decision-owner header differs from its disposition principal`);
      assert(isCanonicalPrincipal(disposition.implementationPrincipal), `ADR ${record.adr} accepted status requires a canonical implementation principal`);
      assert(source.sourceHeaders.implementationPrincipal === disposition.implementationPrincipal, `ADR ${record.adr} implementation-principal header differs from its disposition principal`);
      const sourceReviewers = parseAdrPrincipalList(source.sourceHeaders.independentReviewers, `ADR ${record.adr} independent-reviewer header`);
      assert(sameJson(
        sourceReviewers,
        disposition.independentReviewers,
      ), `ADR ${record.adr} independent-reviewer header differs from its disposition principals`);
      const disallowedReviewIdentities = new Set([
        disposition.accountableOwner,
        disposition.implementationPrincipal,
      ].map(normalizedIdentity));
      assert(sourceReviewers.every((reviewer) => !disallowedReviewIdentities.has(normalizedIdentity(reviewer))), `ADR ${record.adr} independent reviewers must differ from the decision owner and implementation principal`);
    }
    if (['accepted', 'frozen'].includes(record.sourceStatus)) {
      assert(record.acceptanceEligible === true, `ADR ${record.adr} accepted status requires acceptanceEligible=true`);
      assert(disposition.g0DecisionFindingsDispositioned === true, `ADR ${record.adr} accepted status requires its G0 decision findings dispositioned`);
    }
    assert(sameJson(mechanicalAdrFacts(sourcesByAdr.get(record.adr)), mechanicalAdrFacts(record)), `private ADR ${record.adr} differs from its mechanical completeness facts`);
  }

  return {
    adrs: ledger.records.length,
    accepted: ledger.records.filter((record) => ['accepted', 'frozen'].includes(record.sourceStatus)).length,
    acceptanceEligible: ledger.records.filter((record) => record.acceptanceEligible).length,
  };
}

export async function runV3AdrCompletenessCheck({ registryDir, internalDecisionDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const resolvedRegistryDir = registryDir || resolve(rootDir, 'docs/schema/v3/registry');
  const ledger = await readJsonStrict(resolve(resolvedRegistryDir, 'adr-completeness.json'));
  const dependencies = await readJsonStrict(resolve(resolvedRegistryDir, 'adr-dependencies.json'));
  const reviewDispositions = await readJsonStrict(resolve(resolvedRegistryDir, 'review-dispositions.json'));
  let internalRecords = null;
  if (internalDecisionDir) {
    internalRecords = await scanInternalAdrDirectory(internalDecisionDir);
  }
  return verifyV3AdrCompleteness({ ledger, dependencies, reviewDispositions, internalRecords });
}

export async function runV3AdrProgressCheck({ registryDir, internalDecisionDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const resolvedRegistryDir = registryDir || resolve(rootDir, 'docs/schema/v3/registry');
  const resolvedInternalDecisionDir = internalDecisionDir || resolve(rootDir, 'docs/internal/rework-v3/decisions');
  const ledger = await readJsonStrict(resolve(resolvedRegistryDir, 'adr-completeness.json'));
  return verifyV3AdrProgress({
    ledger,
    dependencies: await readJsonStrict(resolve(resolvedRegistryDir, 'adr-dependencies.json')),
    reviewDispositions: await readJsonStrict(resolve(resolvedRegistryDir, 'review-dispositions.json')),
    internalRecords: await scanInternalAdrDirectory(resolvedInternalDecisionDir),
  });
}

async function main() {
  const args = process.argv.slice(2);
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  if (args.includes('--scan-internal')) {
    const records = await scanInternalAdrDirectory(resolve(rootDir, 'docs/internal/rework-v3/decisions'));
    console.log(JSON.stringify(records, null, 2));
    return;
  }
  const verifyInternal = args.includes('--internal');
  const report = await runV3AdrCompletenessCheck(verifyInternal ? {
    internalDecisionDir: resolve(rootDir, 'docs/internal/rework-v3/decisions'),
  } : undefined);
  console.log(`V3 ADR completeness: VALID BLOCKED SNAPSHOT (${report.adrs} proposed ADRs, ${report.recordsWithMissingHeaders} with missing headers, ${report.recordsWithMissingAreas} with missing areas, ${report.unassignedOrMissingDecisionOwners} without assigned decision owners, ${report.unassignedOrMissingReviewers} without assigned reviewers, ${report.acceptanceEligible} acceptance-eligible; internal=${report.internalVerified ? 'verified' : 'not-requested'})`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 ADR completeness: FAIL: ${error.message}`);
    process.exit(1);
  });
}
