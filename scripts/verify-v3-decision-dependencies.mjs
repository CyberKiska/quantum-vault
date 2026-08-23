import { readFile, readdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJsonStrict } from './lib/strict-json.mjs';
import { readV3ReviewPhase, validationModeForV3Phase } from './lib/v3-phase.mjs';

const ADR_ID = /^\d{3}$/;
const ADR_FILE = /^(\d{3})-[a-z0-9-]+\.md$/;
const HEADER_PREFIX = 'Acceptance dependencies:';

function compareIds(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameIds(left, right) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function formatIds(ids) {
  return ids.length === 0 ? 'None' : ids.map((id) => `ADR ${id}`).join(', ');
}

function validateIdList(ids, label, issues) {
  if (!Array.isArray(ids)) {
    issues.push(`${label} must be an array`);
    return [];
  }

  const normalized = [];
  for (const id of ids) {
    if (typeof id !== 'string' || !ADR_ID.test(id)) {
      issues.push(`${label} contains invalid ADR id ${JSON.stringify(id)}`);
      continue;
    }
    normalized.push(id);
  }

  const sorted = [...normalized].sort(compareIds);
  if (!sameIds(normalized, sorted)) {
    issues.push(`${label} must be sorted numerically`);
  }
  if (new Set(normalized).size !== normalized.length) {
    issues.push(`${label} contains duplicate ADR ids`);
  }
  return normalized;
}

function findCycle(records) {
  const state = new Map();
  const stack = [];

  function visit(id) {
    state.set(id, 'visiting');
    stack.push(id);
    for (const dependency of records[id] || []) {
      if (!(dependency in records)) continue;
      if (state.get(dependency) === 'visiting') {
        const start = stack.indexOf(dependency);
        return [...stack.slice(start), dependency];
      }
      if (state.get(dependency) !== 'visited') {
        const cycle = visit(dependency);
        if (cycle) return cycle;
      }
    }
    stack.pop();
    state.set(id, 'visited');
    return null;
  }

  for (const id of Object.keys(records).sort(compareIds)) {
    if (!state.has(id)) {
      const cycle = visit(id);
      if (cycle) return cycle;
    }
  }
  return null;
}

function deriveLayers(records) {
  const memo = new Map();

  function layerFor(id) {
    if (memo.has(id)) return memo.get(id);
    const dependencies = records[id] || [];
    const layer = dependencies.length === 0
      ? 0
      : Math.max(...dependencies.map((dependency) => layerFor(dependency))) + 1;
    memo.set(id, layer);
    return layer;
  }

  const layers = [];
  for (const id of Object.keys(records).sort(compareIds)) {
    const layer = layerFor(id);
    layers[layer] ||= [];
    layers[layer].push(id);
  }
  return layers;
}

export function parseAcceptanceDependencyHeader(markdown, label = 'ADR') {
  const metadata = markdown.split(/^##\s/m, 1)[0];
  const matches = metadata
    .split(/\r?\n/)
    .filter((line) => line.startsWith(HEADER_PREFIX));
  if (matches.length !== 1) {
    throw new Error(`${label} must contain exactly one metadata header named "${HEADER_PREFIX}"`);
  }

  const value = matches[0].slice(HEADER_PREFIX.length).trim();
  if (value === 'None') return [];
  if (!/^ADR \d{3}(?:, ADR \d{3})*$/.test(value)) {
    throw new Error(`${label} has noncanonical acceptance dependencies: ${value || '(empty)'}`);
  }
  return value.split(', ').map((entry) => entry.slice(4));
}

export function parseDocumentedLayers(markdown) {
  const section = markdown.match(/### 4\.1 Acceptance dependency order\n([\s\S]*?)(?=\n##\s)/);
  if (!section) {
    throw new Error('decisions/README.md is missing section 4.1 Acceptance dependency order');
  }

  const layers = [];
  for (const line of section[1].split(/\r?\n/)) {
    const row = line.match(/^\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|/);
    if (!row) continue;
    const layer = Number(row[1]);
    const ids = [...row[2].matchAll(/\b\d{3}\b/g)].map((match) => match[0]);
    if (ids.length === 0) {
      throw new Error(`documented layer ${layer} contains no ADR ids`);
    }
    if (layers[layer]) {
      throw new Error(`documented layer ${layer} is duplicated`);
    }
    layers[layer] = ids;
  }
  if (layers.length === 0 || layers.some((layer) => !layer)) {
    throw new Error('documented acceptance layers must be contiguous from layer 0');
  }
  return layers;
}

export function verifyDecisionDependencyModel({ records, layers, headerRecords, documentedLayers }) {
  const issues = [];
  if (!records || typeof records !== 'object' || Array.isArray(records)) {
    return { ok: false, issues: ['records must be an object'] };
  }

  const recordIds = Object.keys(records).sort(compareIds);
  for (const id of recordIds) {
    if (!ADR_ID.test(id)) issues.push(`records contains invalid ADR id ${JSON.stringify(id)}`);
    const dependencies = validateIdList(records[id], `records.${id}`, issues);
    for (const dependency of dependencies) {
      if (!(dependency in records)) issues.push(`ADR ${id} depends on missing ADR ${dependency}`);
      if (dependency === id) issues.push(`ADR ${id} depends on itself`);
    }
  }
  if (records['015'] && !records['015'].includes('006')) {
    issues.push('ADR 015 must explicitly depend on ADR 006, which owns package-object-id/v1');
  }

  const headerIds = Object.keys(headerRecords || {}).sort(compareIds);
  if (!sameIds(recordIds, headerIds)) {
    issues.push(`ADR files differ from dependency records: manifest=[${recordIds.join(', ')}], headers=[${headerIds.join(', ')}]`);
  }
  for (const id of recordIds) {
    const expected = records[id] || [];
    const actual = validateIdList(headerRecords?.[id], `ADR ${id} header`, issues);
    if (!sameIds(expected, actual)) {
      issues.push(`ADR ${id} header mismatch: expected ${formatIds(expected)}, found ${formatIds(actual)}`);
    }
  }

  const cycle = findCycle(records);
  if (cycle) issues.push(`acceptance dependency cycle: ${cycle.join(' -> ')}`);

  const manifestLayers = Array.isArray(layers)
    ? layers.map((layer, index) => validateIdList(layer, `layers.${index}`, issues))
    : [];
  if (!Array.isArray(layers)) issues.push('layers must be an array');

  const flattened = manifestLayers.flat();
  if (!sameIds([...flattened].sort(compareIds), recordIds)) {
    issues.push(`layers must contain every ADR exactly once: layers=[${flattened.join(', ')}], records=[${recordIds.join(', ')}]`);
  }
  if (new Set(flattened).size !== flattened.length) {
    issues.push('layers contain duplicate ADR ids');
  }

  if (!cycle) {
    const derivedLayers = deriveLayers(records);
    if (JSON.stringify(manifestLayers) !== JSON.stringify(derivedLayers)) {
      issues.push(`manifest layers are not the deterministic dependency layers: expected ${JSON.stringify(derivedLayers)}, found ${JSON.stringify(manifestLayers)}`);
    }
  }

  if (JSON.stringify(manifestLayers) !== JSON.stringify(documentedLayers)) {
    issues.push(`README layer table mismatch: manifest=${JSON.stringify(manifestLayers)}, README=${JSON.stringify(documentedLayers)}`);
  }

  return {
    ok: issues.length === 0,
    issues,
    recordCount: recordIds.length,
    edgeCount: recordIds.reduce((count, id) => count + (records[id]?.length || 0), 0),
    layers: manifestLayers,
  };
}

export async function runDecisionDependencyCheck({
  rootDir,
  phase,
  registryPath,
  internalDecisionsDir,
  internalReadmePath,
} = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const resolvedPhase = await readV3ReviewPhase({ rootDir: resolvedRoot, phase });
  const validationMode = validationModeForV3Phase(resolvedPhase);
  const resolvedRegistryPath = registryPath || resolve(resolvedRoot, 'docs/schema/v3/registry/adr-dependencies.json');
  const registry = await readJsonStrict(resolvedRegistryPath);
  if (registry.format !== 'quantum-vault-v3-adr-dependency-registry/v1') {
    throw new Error(`unsupported dependency registry format ${JSON.stringify(registry.format)}`);
  }
  const allowedStatuses = validationMode === 'groundwork'
    ? ['proposed']
    : validationMode === 'progress'
      ? ['accepted', 'proposed']
      : ['accepted'];
  if (!allowedStatuses.includes(registry.status)) {
    throw new Error(`dependency registry status ${JSON.stringify(registry.status)} is invalid for ${resolvedPhase}`);
  }

  const report = verifyDecisionDependencyModel({
    records: registry.records,
    layers: registry.layers,
    headerRecords: registry.headerRecords,
    documentedLayers: registry.documentedLayers,
  });
  report.internalVerified = false;

  if (internalDecisionsDir) {
    const manifest = await readJsonStrict(resolve(internalDecisionsDir, 'dependencies.json'));
    if (manifest.format !== 'quantum-vault-v3-adr-dependencies/v1') {
      throw new Error(`unsupported internal dependency manifest format ${JSON.stringify(manifest.format)}`);
    }
    if (manifest.status !== registry.status) {
      throw new Error('internal ADR dependency status differs from the checked-in registry');
    }
    const liveHeaderRecords = {};
    const entries = await readdir(internalDecisionsDir, { withFileTypes: true });
    for (const entry of entries.sort((left, right) => compareIds(left.name, right.name))) {
      const match = entry.isFile() && entry.name.match(ADR_FILE);
      if (!match) continue;
      const markdown = await readFile(resolve(internalDecisionsDir, entry.name), 'utf8');
      liveHeaderRecords[match[1]] = parseAcceptanceDependencyHeader(markdown, entry.name);
    }
    const readme = await readFile(internalReadmePath || resolve(internalDecisionsDir, 'README.md'), 'utf8');
    const liveDocumentedLayers = parseDocumentedLayers(readme);
    if (JSON.stringify(manifest.records) !== JSON.stringify(registry.records)) {
      throw new Error('internal ADR dependency records differ from the checked-in registry');
    }
    if (JSON.stringify(manifest.layers) !== JSON.stringify(registry.layers)) {
      throw new Error('internal ADR dependency layers differ from the checked-in registry');
    }
    if (JSON.stringify(liveHeaderRecords) !== JSON.stringify(registry.headerRecords)) {
      throw new Error('internal ADR headers differ from the checked-in registry');
    }
    if (JSON.stringify(liveDocumentedLayers) !== JSON.stringify(registry.documentedLayers)) {
      throw new Error('internal ADR README layers differ from the checked-in registry');
    }
    report.internalVerified = true;
  }

  return report;
}

async function main() {
  const verifyInternal = process.argv.slice(2).includes('--internal');
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const report = await runDecisionDependencyCheck(verifyInternal ? {
    internalDecisionsDir: resolve(rootDir, 'docs/internal/rework-v3/decisions'),
  } : undefined);
  if (!report.ok) {
    console.error('V3 ADR dependencies: FAIL');
    for (const issue of report.issues) console.error(`  - ${issue}`);
    process.exitCode = 1;
    return;
  }

  console.log(`V3 ADR dependencies: VALID PHASE STATE (${report.recordCount} ADRs, ${report.edgeCount} edges, ${report.layers.length} layers; internal=${report.internalVerified ? 'verified' : 'not-requested'})`);
  report.layers.forEach((ids, index) => console.log(`  layer ${index}: ${ids.join(', ')}`));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(error);
    process.exit(1);
  });
}
