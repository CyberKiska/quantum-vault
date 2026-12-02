import { lstat, readFile, readdir } from 'node:fs/promises';
import { extname, isAbsolute, relative, resolve, sep } from 'node:path';
import process from 'node:process';
import { readJsonStrict } from './lib/strict-json.mjs';

const REGISTRY_PATH = 'docs/schema/v3/registry/digest-boundaries.json';
const REGISTRY_FORMAT = 'quantum-vault-v3-digest-boundary-registry/v1';
const RETIRED_DIGEST_PATHS = [
  'scripts/build.mjs', 'scripts/verify-build.mjs',
  'src/core/crypto/auth/opentimestamps.js', 'src/core/crypto/auth/stellar-sig.js',
];
const EXPECTED_CLASS_STATUS = Object.freeze({
  'evidence-renewal-digest': 'reserved-disabled',
  'external-ots-sha256': 'verification-only',
  'external-rfc3161-message-imprint': 'reserved-disabled',
  'external-stellar-protocol': 'verification-only',
  'nonsecurity-checksum': 'nonsecurity-only',
  'qv-core-creation-digest': 'proposed-disabled',
  'qv-keyed-kmac256': 'proposed-disabled',
  'standardized-aes-internal': 'provider-boundary-only',
  'standardized-pqc-internal': 'proposed-disabled',
  'supplementary-preservation-digest': 'separately-typed-only',
  'supply-chain-vendor-sha256': 'build-only',
  'web-sri-sha384': 'build-only',
});
const CRYPTO_HELPER_BINDINGS = new Set(['digestSha256']);
const PORTABLE_PATH = /^[A-Za-z0-9._/-]+$/;
const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)), `${label} has an invalid member set`);
}

function validatePortablePath(path, label) {
  assert(typeof path === 'string' && path.length > 0 && path.length <= 512, `${label} is invalid`);
  assert(PORTABLE_PATH.test(path) && !path.startsWith('/') && !path.endsWith('/'), `${label} is not a portable relative path`);
  assert(!path.includes('//') && !path.split('/').some((part) => part === '.' || part === '..'), `${label} is not canonical`);
  assert(!/[?*\[\]{}]/.test(path), `${label} must not contain a wildcard`);
  return path;
}

function isCryptoImplementationSpecifier(specifier) {
  return specifier === 'node:crypto'
    || specifier === 'crypto'
    || specifier.startsWith('@noble/hashes/')
    || specifier.startsWith('@noble/post-quantum/');
}

function ruleKey(rule) {
  if (rule.detector === 'esm-import') {
    return [rule.path, rule.detector, rule.specifier, rule.binding, rule.localBinding].join('\0');
  }
  if (rule.detector === 'injected-create-hash') {
    return [rule.path, rule.detector, rule.receiver, rule.algorithm].join('\0');
  }
  return [rule.path, rule.detector, rule.binding].join('\0');
}

export function validateV3DigestBoundaryRegistry(registry) {
  exactKeys(registry, ['classes', 'format', 'ownerAdr', 'rules', 'scan', 'status'], 'digest boundary registry');
  assert(registry.format === REGISTRY_FORMAT, 'digest boundary registry format mismatch');
  assert(registry.ownerAdr === '001', 'digest boundary registry owner mismatch');
  assert(registry.status === 'proposed-disabled', 'digest boundary registry must remain proposed-disabled');
  exactKeys(registry.scan, [
    'extensions', 'maximumFileBytes', 'maximumFiles', 'maximumTotalBytes', 'roots',
  ], 'digest boundary scan contract');
  assert(sameJson(registry.scan.extensions, ['.js', '.mjs']), 'digest boundary extensions mismatch');
  assert(Number.isSafeInteger(registry.scan.maximumFileBytes)
    && registry.scan.maximumFileBytes >= 1024
    && registry.scan.maximumFileBytes <= 4 * 1024 * 1024, 'digest boundary per-file limit is invalid');
  assert(Number.isSafeInteger(registry.scan.maximumFiles)
    && registry.scan.maximumFiles >= 1
    && registry.scan.maximumFiles <= 4096, 'digest boundary file-count limit is invalid');
  assert(Number.isSafeInteger(registry.scan.maximumTotalBytes)
    && registry.scan.maximumTotalBytes >= registry.scan.maximumFileBytes
    && registry.scan.maximumTotalBytes <= 64 * 1024 * 1024, 'digest boundary total-byte limit is invalid');
  assert(Array.isArray(registry.scan.roots) && registry.scan.roots.length > 0, 'digest boundary scan roots are missing');
  registry.scan.roots.forEach((path, index) => validatePortablePath(path, `digest boundary scan root ${index}`));
  assert(sameJson(registry.scan.roots, [...registry.scan.roots].sort(compareText)), 'digest boundary scan roots must be sorted');

  assert(Array.isArray(registry.classes), 'digest boundary classes must be an array');
  const expectedClasses = Object.keys(EXPECTED_CLASS_STATUS).sort(compareText);
  const actualClasses = registry.classes.map((entry, index) => {
    exactKeys(entry, ['id', 'status'], `digest boundary class ${index}`);
    assert(EXPECTED_CLASS_STATUS[entry.id] === entry.status, `digest boundary class ${entry.id} has an invalid status`);
    return entry.id;
  });
  assert(sameJson(actualClasses, expectedClasses), 'digest boundary classes differ from the closed class registry');

  assert(Array.isArray(registry.rules) && registry.rules.length > 0, 'digest boundary rules must be a nonempty array');
  const classIds = new Set(actualClasses);
  const keys = [];
  for (const [index, rule] of registry.rules.entries()) {
    const common = ['class', 'detector', 'expectedOccurrences', 'path', 'primitive', 'purpose'];
    if (rule.detector === 'esm-import') {
      exactKeys(rule, [...common, 'binding', 'localBinding', 'specifier'], `digest boundary rule ${index}`);
      assert(typeof rule.specifier === 'string' && rule.specifier.length > 0 && rule.specifier.length <= 256, `digest boundary rule ${index} specifier is invalid`);
      assert(IDENTIFIER.test(rule.binding) && IDENTIFIER.test(rule.localBinding), `digest boundary rule ${index} import binding is invalid`);
    } else if (rule.detector === 'injected-create-hash') {
      exactKeys(rule, [...common, 'algorithm', 'receiver'], `digest boundary rule ${index}`);
      assert(IDENTIFIER.test(rule.receiver), `digest boundary rule ${index} receiver is invalid`);
      assert(/^[a-z0-9-]+$/.test(rule.algorithm), `digest boundary rule ${index} algorithm is invalid`);
    } else if (rule.detector === 'named-function') {
      exactKeys(rule, [...common, 'binding'], `digest boundary rule ${index}`);
      assert(IDENTIFIER.test(rule.binding), `digest boundary rule ${index} function binding is invalid`);
    } else {
      throw new Error(`digest boundary rule ${index} detector is invalid`);
    }
    validatePortablePath(rule.path, `digest boundary rule ${index} path`);
    assert(classIds.has(rule.class), `digest boundary rule ${index} class is unknown`);
    assert(Number.isSafeInteger(rule.expectedOccurrences)
      && rule.expectedOccurrences >= 1
      && rule.expectedOccurrences <= 64, `digest boundary rule ${index} occurrence count is invalid`);
    assert(typeof rule.primitive === 'string' && rule.primitive.length >= 3 && rule.primitive.length <= 256, `digest boundary rule ${index} primitive is invalid`);
    assert(typeof rule.purpose === 'string' && rule.purpose.length >= 12 && rule.purpose.length <= 512, `digest boundary rule ${index} purpose is invalid`);
    keys.push(ruleKey(rule));
  }
  assert(new Set(keys).size === keys.length, 'digest boundary rules contain duplicate surfaces');
  assert(sameJson(keys, [...keys].sort(compareText)), 'digest boundary rules must be sorted by exact surface');
  return registry;
}

function containedPath(root, portablePath) {
  const absolute = resolve(root, ...portablePath.split('/'));
  const rel = relative(resolve(root), absolute);
  assert(rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel), `digest boundary path escapes root: ${portablePath}`);
  return absolute;
}

async function collectRootFiles(root, registry, paths, state, relativeDirectory) {
  const directory = containedPath(root, relativeDirectory);
  const info = await lstat(directory);
  assert(info.isDirectory() && !info.isSymbolicLink(), `digest boundary scan root is not a real directory: ${relativeDirectory}`);
  const entries = await readdir(directory, { withFileTypes: true });
  state.visitedEntries += entries.length;
  assert(state.visitedEntries <= registry.scan.maximumFiles * 8, 'digest boundary traversal exceeds its entry limit');
  for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
    const path = `${relativeDirectory}/${entry.name}`;
    if (entry.isSymbolicLink()) throw new Error(`digest boundary forbids symbolic links: ${path}`);
    if (entry.isDirectory()) {
      await collectRootFiles(root, registry, paths, state, path);
    } else if (entry.isFile() && registry.scan.extensions.includes(extname(entry.name))) {
      paths.add(path);
    } else if (!entry.isFile()) {
      throw new Error(`digest boundary encountered an unsupported filesystem entry: ${path}`);
    }
  }
}

async function readBoundedSource(root, registry, path, state) {
  const absolute = containedPath(root, path);
  const before = await lstat(absolute, { bigint: true });
  assert(before.isFile() && !before.isSymbolicLink(), `digest boundary source is not a regular file: ${path}`);
  assert(before.size <= BigInt(registry.scan.maximumFileBytes), `digest boundary source exceeds its byte limit: ${path}`);
  const bytes = await readFile(absolute);
  const after = await lstat(absolute, { bigint: true });
  for (const field of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']) {
    assert(before[field] === after[field], `digest boundary source changed while being read: ${path}`);
  }
  state.totalBytes += bytes.byteLength;
  assert(state.totalBytes <= registry.scan.maximumTotalBytes, 'digest boundary sources exceed their total byte limit');
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error(`digest boundary source is not valid UTF-8: ${path}`);
  }
}

function parseImportBindings(clause) {
  const bindings = [];
  const block = /\{([\s\S]*?)\}/.exec(clause);
  if (block) {
    bindings.push(...block[1].split(',').map((part) => part.trim()).filter(Boolean).map((part) => {
      const pieces = part.split(/\s+as\s+/);
      return { binding: pieces[0].trim(), localBinding: (pieces[1] || pieces[0]).trim() };
    }));
  }
  const namespace = /\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(clause);
  if (namespace) bindings.push({ binding: 'namespace', localBinding: namespace[1] });
  const beforeNamed = clause.split(/[,{*]/, 1)[0].trim();
  if (beforeNamed && IDENTIFIER.test(beforeNamed)) {
    bindings.push({ binding: 'default', localBinding: beforeNamed });
  }
  return bindings;
}

function addSurface(surfaces, surface) {
  const key = ruleKey(surface);
  const current = surfaces.get(key);
  if (current) current.occurrences += 1;
  else surfaces.set(key, { ...surface, occurrences: 1 });
}

function discoverSourceSurfaces(path, source, registry, surfaces, creationPath) {
  const importPattern = /\bimport\s+([\s\S]*?)\s+from\s+(['"])([^'"]+)\2\s*;?/g;
  for (const match of source.matchAll(importPattern)) {
    const specifier = match[3];
    for (const imported of parseImportBindings(match[1])) {
      if (isCryptoImplementationSpecifier(specifier) || CRYPTO_HELPER_BINDINGS.has(imported.binding)) {
        addSurface(surfaces, {
          binding: imported.binding,
          detector: 'esm-import',
          localBinding: imported.localBinding,
          path,
          specifier,
        });
      }
    }
  }
  if (/\bimport\s*['"](?:node:crypto|crypto|@noble\/)/.test(source)) {
    throw new Error(`digest boundary forbids side-effect crypto loading: ${path}`);
  }
  if (/\b(?:import\s*\(|require\s*\()\s*['"](?:node:crypto|crypto|@noble\/)/.test(source)) {
    throw new Error(`digest boundary forbids dynamic or CommonJS crypto loading: ${path}`);
  }
  if (creationPath) {
    const createHashPattern = /\b([A-Za-z_$][A-Za-z0-9_$]*)\.createHash\s*\(\s*(?:(['"])([^'"]+)\2|([^\s,)]+))/g;
    for (const match of source.matchAll(createHashPattern)) {
      addSurface(surfaces, {
        algorithm: match[3] || '<dynamic>',
        detector: 'injected-create-hash',
        path,
        receiver: match[1],
      });
    }
    if (/\b(?:[A-Za-z_$][A-Za-z0-9_$]*\.)?subtle\.digest\s*\(/.test(source)) {
      throw new Error(`digest boundary found an unregistered WebCrypto digest call: ${path}`);
    }
  }
  const registeredNames = registry.rules
    .filter((rule) => rule.detector === 'named-function' && rule.path === path)
    .map((rule) => rule.binding);
  const suspiciousName = /^(?:sha3?_?(?:224|256|384|512)|keccak[0-9A-Za-z_]*|blake[0-9A-Za-z_]*|crc(?:16|32)[0-9A-Za-z_]*|sri[A-Z][0-9A-Za-z_]*)$/;
  const functionPattern = /\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
  for (const match of source.matchAll(functionPattern)) {
    if (suspiciousName.test(match[1]) || registeredNames.includes(match[1])) {
      addSurface(surfaces, { binding: match[1], detector: 'named-function', path });
    }
  }
  const assignedFunctionPattern = /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/g;
  for (const match of source.matchAll(assignedFunctionPattern)) {
    if (suspiciousName.test(match[1]) || registeredNames.includes(match[1])) {
      addSurface(surfaces, { binding: match[1], detector: 'named-function', path });
    }
  }
}

export async function runV3DigestBoundaryCheck({ root = process.cwd() } = {}) {
  for (const path of RETIRED_DIGEST_PATHS) {
    try { await lstat(resolve(root, path)); }
    catch (error) { if (error.code === 'ENOENT') continue; throw error; }
    throw new Error(`retired digest surface is present: ${path}`);
  }
  const registry = validateV3DigestBoundaryRegistry(await readJsonStrict(
    containedPath(root, REGISTRY_PATH),
    { maxBytes: 1024 * 1024 },
  ));
  const paths = new Set(registry.rules.map((rule) => rule.path));
  const traversalState = { visitedEntries: 0 };
  for (const scanRoot of registry.scan.roots) {
    await collectRootFiles(root, registry, paths, traversalState, scanRoot);
  }
  assert(paths.size <= registry.scan.maximumFiles, 'digest boundary source inventory exceeds its file limit');
  const sortedPaths = [...paths].sort(compareText);
  const readState = { totalBytes: 0 };
  const surfaces = new Map();
  for (const path of sortedPaths) {
    const source = await readBoundedSource(root, registry, path, readState);
    const creationPath = registry.scan.roots.some((scanRoot) => path === scanRoot || path.startsWith(`${scanRoot}/`));
    discoverSourceSurfaces(path, source, registry, surfaces, creationPath);
  }
  const expected = new Map(registry.rules.map((rule) => [ruleKey(rule), rule]));
  for (const [key, surface] of surfaces) {
    const rule = expected.get(key);
    assert(rule, `digest boundary found an unregistered implementation surface: ${surface.path} (${surface.detector})`);
    assert(surface.occurrences === rule.expectedOccurrences, `digest boundary occurrence count changed: ${surface.path} (${surface.detector})`);
  }
  for (const [key, rule] of expected) {
    assert(surfaces.has(key), `digest boundary registered surface is missing: ${rule.path} (${rule.detector})`);
  }
  return Object.freeze({
    enabledCreationDigests: 0,
    fileCount: sortedPaths.length,
    format: registry.format,
    registeredClasses: registry.classes.length,
    registeredSurfaces: registry.rules.length,
    status: 'valid-proposed-disabled',
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runV3DigestBoundaryCheck().then((report) => {
    console.log(`V3 digest boundary: VALID PROPOSED-DISABLED (${report.registeredClasses} classes, ${report.registeredSurfaces} exact surfaces, ${report.fileCount} source files, ${report.enabledCreationDigests} enabled creation digests)`);
  }).catch((error) => {
    console.error(`V3 digest boundary: FAIL: ${error.message}`);
    process.exit(1);
  });
}
