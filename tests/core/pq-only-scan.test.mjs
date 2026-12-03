import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

// Product code (src/, scripts/) must not use classical public-key cryptography. Tests are not scanned, so
// negative cases live there. A product file that must name a classical algorithm needs an entry here:
// { 'path/to/file.mjs': ['rule-id'] }. Keep it empty unless a reviewed negative case requires it.
const ALLOWED = Object.freeze({});

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const WEBCRYPTO_CLASSICAL = 'ECDSA|ECDH|Ed25519|Ed448|X25519|X448|RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5';
const RULES = [
  ['generate-key-pair', /\bgenerateKeyPair(?:Sync)?\s*\((?!\s*['"`](?:ml-kem|ml-dsa|slh-dsa)-)/],
  ['dh-ecdh-api', /\b(?:createECDH|createDiffieHellman|createDiffieHellmanGroup|getDiffieHellman|diffieHellman)\b/],
  ['classical-algorithm-name', new RegExp(`['"\`](?:${WEBCRYPTO_CLASSICAL}|rsa|dsa|dh|ec|secp256k1|prime256v1)['"\`]`, 'i')],
];
// Bare (package) specifiers product code may import; anything else, including @noble/curves, the
// @noble/post-quantum root and its hybrid module, fails closed. node: builtins and relative paths are fine.
const ALLOWED_PACKAGES = [
  /^@noble\/hashes\/[a-z0-9-]+\.js$/,
  /^@noble\/post-quantum\/(?:ml-kem|ml-dsa|slh-dsa)\.js$/,
  /^@playwright\/test$/,
  /^esbuild$/,
];
const IMPORT = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^\s*import\s+)(['"])([@\w./:-][^'"]*)\1/gm;

export function scanSource(path, text) {
  const findings = RULES.filter(([, re]) => re.test(text)).map(([id]) => id);
  for (const [, , specifier] of text.matchAll(IMPORT)) {
    if (specifier.startsWith('node:') || specifier.startsWith('.') || specifier.startsWith('/')) continue;
    if (!ALLOWED_PACKAGES.some((re) => re.test(specifier))) findings.push(`import:${specifier}`);
  }
  const allowed = ALLOWED[path] ?? [];
  return findings.filter((id) => !allowed.includes(id)).map((id) => `${path}: ${id}`);
}

function* productFiles(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* productFiles(path);
    else if (/\.(?:js|mjs|py)$/.test(entry.name)) yield path;
  }
}

test('product code uses no classical public-key cryptography', () => {
  const findings = [];
  let count = 0;
  for (const top of ['src', 'scripts']) {
    for (const file of productFiles(join(ROOT, top))) {
      count += 1;
      findings.push(...scanSource(relative(ROOT, file), readFileSync(file, 'utf8')));
    }
  }
  assert.ok(count > 100, 'the scan must cover the product tree');
  assert.ok(readFileSync(join(ROOT, 'scripts/v3-offline-reader.mjs')).length > 0);
  assert.deepEqual(findings, []);
});

test('the scanner fails on planted classical public-key use and passes post-quantum use', () => {
  const planted = {
    "generateKeyPairSync('ed25519')": 'generate-key-pair',
    "crypto.generateKeyPair('rsa', {}, cb)": 'generate-key-pair',
    'generateKeyPairSync(kind)': 'generate-key-pair',
    "crypto.createECDH('secp256k1')": 'dh-ecdh-api',
    'createDiffieHellmanGroup("modp14")': 'dh-ecdh-api',
    'crypto.diffieHellman({ privateKey, publicKey })': 'dh-ecdh-api',
    "subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])": 'classical-algorithm-name',
    'subtle.importKey("raw", k, "X25519", false, [])': 'classical-algorithm-name',
    "{ name: 'RSASSA-PKCS1-v1_5' }": 'classical-algorithm-name',
    "{ name: 'rsa-oaep' }": 'classical-algorithm-name',
    "import { ed25519 } from '@noble/curves/ed25519.js';": 'import:@noble/curves/ed25519.js',
    "import { x25519 } from '@noble/post-quantum/hybrid.js';": 'import:@noble/post-quantum/hybrid.js',
    "const forge = require('node-forge');": 'import:node-forge',
    "const m = await import('tweetnacl');": 'import:tweetnacl',
  };
  for (const [source, id] of Object.entries(planted)) {
    assert.ok(scanSource('planted.mjs', source).includes(`planted.mjs: ${id}`), source);
  }
  const clean = [
    "generateKeyPairSync('ml-dsa-87')", "generateKeyPair(`ml-kem-1024`, cb)", "generateKeyPairSync('slh-dsa-sha2-256s')",
    "import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';", "import { sha3_512 } from '@noble/hashes/sha3.js';",
    "import { createHash } from 'node:crypto';", "import x from './local.js';", "subtle.importKey('raw', k, 'AES-GCM', false, [])",
  ];
  for (const source of clean) assert.deepEqual(scanSource('clean.mjs', source), [], source);
});
