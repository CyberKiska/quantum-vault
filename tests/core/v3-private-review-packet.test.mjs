import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { createHash } from 'node:crypto';
import { renameSync, symlinkSync, writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import {
  buildV3PrivateReviewBundle,
  readBoundedV3ReviewFile,
  verifyRecordedV3PrivateReviewBundle,
} from '../../scripts/build-v3-private-review-bundle.mjs';
import {
  createV3PrivateReviewPacket,
  loadV3PrivateReviewPacketFile,
  summarizeV3PrivateReviewPacket,
  V3_PRIVATE_REVIEW_BUNDLED_SCRIPT_PATHS,
  V3_PRIVATE_REVIEW_BUNDLED_SOURCE_PATHS,
  V3_PRIVATE_REVIEW_MAX_FILE_BYTES,
  V3_PRIVATE_REVIEW_MAX_FILES,
  V3_PRIVATE_REVIEW_MAX_MANIFEST_BYTES,
  verifyV3PrivateReviewPacketBytes,
} from '../../scripts/lib/v3-private-review-packet.mjs';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { hasV3PrivateHandoff, privateHandoff } from '../helpers/private-handoff.mjs';

const MAGIC = Buffer.from('QV3PRP01', 'ascii');
const HEADER_BYTES = 16;
const execFile = promisify(execFileCallback);

function digest(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function splitPacket(packetBytes) {
  const bytes = Buffer.from(packetBytes);
  const manifestLength = bytes.readUInt32BE(8);
  const payloadOffset = HEADER_BYTES + manifestLength;
  return {
    manifest: JSON.parse(bytes.subarray(HEADER_BYTES, payloadOffset).toString('utf8')),
    manifestBytes: bytes.subarray(HEADER_BYTES, payloadOffset),
    payload: bytes.subarray(payloadOffset),
  };
}

function assemblePacket(manifest, payload, explicitManifestBytes = null) {
  const manifestBytes = explicitManifestBytes || Buffer.from(canonicalizeJsonToBytes(manifest));
  const header = Buffer.alloc(HEADER_BYTES);
  MAGIC.copy(header);
  header.writeUInt32BE(manifestBytes.byteLength, 8);
  return Buffer.concat([header, manifestBytes, payload]);
}

function bundleManifestFromPacketManifest(manifest) {
  return {
    canonicalization: manifest.reviewBundle.canonicalization,
    digestAlgorithm: manifest.reviewBundle.digestAlgorithm,
    excludedMutableOutputs: manifest.reviewBundle.excludedMutableOutputs,
    files: manifest.entries.map(({ byteLength, path, sha3_512 }) => ({ byteLength, path, sha3_512 })),
    format: manifest.reviewBundle.format,
    preimageProfile: manifest.reviewBundle.preimageProfile,
  };
}

function rebindReviewRevision(manifest) {
  manifest.payloadByteLength = manifest.entries.reduce((total, entry) => total + entry.byteLength, 0);
  manifest.reviewRevision.digestValue = digest(canonicalizeJsonToBytes(bundleManifestFromPacketManifest(manifest)));
}

function payloadWithoutEntry(manifest, payload, omittedIndex) {
  let offset = 0;
  const parts = [];
  for (const [index, entry] of manifest.entries.entries()) {
    const end = offset + entry.byteLength;
    if (index !== omittedIndex) parts.push(payload.subarray(offset, end));
    offset = end;
  }
  return Buffer.concat(parts);
}

async function materializeSourceBundle(root) {
  for (const entry of sourceBundle.manifest.files) {
    const path = join(root, entry.path);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, sourceBundle.fileBytesByPath[entry.path]);
  }
}

function buildPayloadSubstitution() {
  const { manifest, payload } = splitPacket(packet.bytes);
  const entryIndex = manifest.entries.findIndex((entry) => entry.byteLength > 0);
  assert.notEqual(entryIndex, -1);
  const entryOffset = manifest.entries
    .slice(0, entryIndex)
    .reduce((total, entry) => total + entry.byteLength, 0);
  const substitutedPayload = Buffer.from(payload);
  substitutedPayload[entryOffset] ^= 0x01;
  const entry = manifest.entries[entryIndex];
  entry.sha3_512 = digest(substitutedPayload.subarray(entryOffset, entryOffset + entry.byteLength));
  rebindReviewRevision(manifest);
  return assemblePacket(manifest, substitutedPayload);
}

let sourceBundle;
let packet;

test.before(async () => {
  if (!hasV3PrivateHandoff()) return;
  sourceBundle = await buildV3PrivateReviewBundle({ includeFileBytes: true });
  packet = createV3PrivateReviewPacket(sourceBundle);
});

test('closed review bundle inventory includes live and M2 corpus executors', privateHandoff, () => {
  for (const path of [
    'scripts/verify-v3-live-corpus.mjs',
    'scripts/generate-v3-m2-local-spool-kats.mjs',
    'scripts/generate-v3-m2-qvcs-open-corpus.mjs',
    'scripts/generate-v3-m2-recovery-corpus.mjs',
    'scripts/generate-v3-m2-sealed-context-kats.mjs',
    'scripts/generate-v3-m2-structural-corpus.mjs',
    'scripts/generate-v3-qenc-record-kats.mjs',
    'scripts/benchmark-v3-m2-stage12-qvrp.mjs',
    'scripts/verify-v3-m2-sealed-carrier-registry.mjs',
  ]) assert.equal(V3_PRIVATE_REVIEW_BUNDLED_SCRIPT_PATHS.includes(path), true);
  assert.equal(
    V3_PRIVATE_REVIEW_BUNDLED_SOURCE_PATHS.includes('src/core/crypto/v3/qenc/contexts.js'),
    true,
  );
});

test('private review packet is deterministic, content-addressed, and round-trips every verified byte', privateHandoff, async () => {
  const second = createV3PrivateReviewPacket(sourceBundle);
  assert.deepEqual(second.bytes, packet.bytes);
  assert.deepEqual(second.packetIdentity, packet.packetIdentity);
  const verified = verifyV3PrivateReviewPacketBytes(packet.bytes, {
    expectedPacketDigestValue: packet.packetIdentity.digestValue,
    expectedReviewRevision: sourceBundle.reviewRevision,
  });
  assert.deepEqual(verified.manifest, sourceBundle.manifest);
  assert.deepEqual(verified.reviewRevision, sourceBundle.reviewRevision);
  for (const entry of sourceBundle.manifest.files) {
    assert.deepEqual(verified.fileBytesByPath[entry.path], sourceBundle.fileBytesByPath[entry.path]);
  }
  const summary = summarizeV3PrivateReviewPacket(verified, { status: 'whole-packet-identity-verified' });
  assert.equal(summary.status, 'whole-packet-identity-verified');
  assert.equal(summary.packetDigestValue, packet.packetIdentity.digestValue);
  assert.equal(JSON.stringify(summary).includes('docs/internal/'), false);
});

test('authoritative packet verification requires and enforces an external content identity', privateHandoff, () => {
  assert.throws(
    () => verifyV3PrivateReviewPacketBytes(packet.bytes),
    /requires an externally supplied packet digest or review revision/,
  );
  assert.throws(
    () => verifyV3PrivateReviewPacketBytes(packet.bytes, { expectedPacketDigestValue: '0'.repeat(128) }),
    /whole-packet digest mismatch/,
  );
});

test('whole-packet identity is checked against one private snapshot of caller-owned bytes', privateHandoff, () => {
  const substituted = buildPayloadSubstitution();
  assert.equal(substituted.byteLength, packet.bytes.byteLength);
  verifyV3PrivateReviewPacketBytes(substituted, { expectedPacketDigestValue: digest(substituted) });

  const sharedBytes = new Uint8Array(new SharedArrayBuffer(packet.bytes.byteLength));
  sharedBytes.set(packet.bytes);
  const originalFrom = Buffer.from;
  let injected = false;
  Buffer.from = function replaceSharedBytesAtFirstSnapshot(value, ...args) {
    if (!injected && (value === sharedBytes || value === sharedBytes.buffer)) {
      injected = true;
      sharedBytes.set(substituted);
    }
    return Reflect.apply(originalFrom, Buffer, [value, ...args]);
  };
  try {
    assert.throws(
      () => verifyV3PrivateReviewPacketBytes(sharedBytes, {
        expectedPacketDigestValue: packet.packetIdentity.digestValue,
      }),
      /whole-packet digest mismatch/,
    );
    assert.equal(injected, true);
  } finally {
    Buffer.from = originalFrom;
  }
});

test('file loader consumes one regular offline packet and rejects a symlink transport path', privateHandoff, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-v3-private-packet-'));
  try {
    const packetPath = join(directory, 'review.packet');
    const linkPath = join(directory, 'review-link.packet');
    await writeFile(packetPath, packet.bytes, { mode: 0o600 });
    const loaded = await loadV3PrivateReviewPacketFile({
      expectedPacketDigestValue: packet.packetIdentity.digestValue,
      packetPath,
    });
    assert.deepEqual(loaded.reviewRevision, sourceBundle.reviewRevision);
    await symlink(packetPath, linkPath);
    await assert.rejects(
      () => loadV3PrivateReviewPacketFile({ expectedPacketDigestValue: packet.packetIdentity.digestValue, packetPath: linkPath }),
      /must be a regular file/,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('live collection rejects escaping and symbolic-link path components', privateHandoff, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-v3-live-containment-'));
  try {
    const root = join(directory, 'root');
    const outside = join(directory, 'outside');
    await mkdir(root);
    await mkdir(outside);
    await writeFile(join(outside, 'subject.json'), '{}');
    await symlink(outside, join(root, 'alias'));
    await assert.rejects(
      () => readBoundedV3ReviewFile(join(root, 'alias', 'subject.json'), 1024, 'alias/subject.json', { rootDir: root }),
      /symbolic-link path components/,
    );
    await assert.rejects(
      () => readBoundedV3ReviewFile(join(outside, 'subject.json'), 1024, '../outside/subject.json', { rootDir: root }),
      /escapes repository root/,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('live collection revalidates traversed directories after every file has been read', privateHandoff, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-v3-live-directory-snapshot-'));
  const root = join(directory, 'root');
  await materializeSourceBundle(root);
  const latePath = join(root, 'docs/internal/rework-v3/late-added.md');
  const originalAlloc = Buffer.alloc;
  let injected = false;
  Buffer.alloc = function injectLateDirectoryEntry(...args) {
    if (!injected) {
      injected = true;
      writeFileSync(latePath, 'late mutation');
    }
    return Reflect.apply(originalAlloc, Buffer, args);
  };
  try {
    await assert.rejects(
      () => buildV3PrivateReviewBundle({ rootDir: root }),
      /(?:directory snapshot docs\/internal\/rework-v3 changed|path changed while being collected: docs\/internal\/rework-v3\/)/,
    );
    assert.equal(injected, true);
  } finally {
    Buffer.alloc = originalAlloc;
    await rm(directory, { force: true, recursive: true });
  }
});

test('live collection revalidates the closed script inventory after every file has been read', privateHandoff, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-v3-live-script-snapshot-'));
  const root = join(directory, 'root');
  await materializeSourceBundle(root);
  const latePath = join(root, 'scripts/late-added.mjs');
  const originalAlloc = Buffer.alloc;
  let injected = false;
  Buffer.alloc = function injectLateScript(...args) {
    if (!injected) {
      injected = true;
      writeFileSync(latePath, 'export {};\n');
    }
    return Reflect.apply(originalAlloc, Buffer, args);
  };
  try {
    await assert.rejects(
      () => buildV3PrivateReviewBundle({ rootDir: root }),
      /review bundle script directory snapshot scripts changed while being collected/,
    );
    assert.equal(injected, true);
  } finally {
    Buffer.alloc = originalAlloc;
    await rm(directory, { force: true, recursive: true });
  }
});

test('script inventory rejects over-limit directories through its bounded traversal lane', privateHandoff, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-v3-script-inventory-bound-'));
  try {
    const scripts = join(directory, 'scripts');
    await mkdir(scripts);
    await Promise.all(Array.from(
      { length: V3_PRIVATE_REVIEW_BUNDLED_SCRIPT_PATHS.length + 6 },
      (_, index) => writeFile(join(scripts, `entry-${String(index).padStart(3, '0')}.mjs`), 'export {};\n'),
    ));
    await assert.rejects(
      () => buildV3PrivateReviewBundle({ rootDir: directory }),
      /script inventory exceeds its closed limit/,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('recorded-ledger read remains root-contained after bundle generation', {
  skip: process.platform === 'win32'
    ? 'renaming an open directory is not portable to Windows'
    : (privateHandoff.skip ?? false),
}, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-v3-ledger-containment-'));
  const root = join(directory, 'root');
  const outside = join(directory, 'outside');
  await materializeSourceBundle(root);
  await mkdir(outside);
  const registry = join(root, 'docs/schema/v3/registry');
  const displacedRegistry = join(root, 'docs/schema/v3/registry-original');
  await writeFile(
    join(registry, 'review-dispositions.json'),
    JSON.stringify({ reviewRevision: sourceBundle.reviewRevision }),
  );
  const originalAlloc = Buffer.alloc;
  let allocations = 0;
  let injected = false;
  Buffer.alloc = function redirectLedgerParent(...args) {
    allocations += 1;
    if (!injected && allocations === sourceBundle.manifest.files.length + 1) {
      injected = true;
      renameSync(registry, displacedRegistry);
      symlinkSync(outside, registry, 'dir');
    }
    return Reflect.apply(originalAlloc, Buffer, args);
  };
  try {
    await assert.rejects(
      () => verifyRecordedV3PrivateReviewBundle({ rootDir: root }),
      /symbolic-link path components|path changed while being collected/,
    );
    assert.equal(injected, true);
  } finally {
    Buffer.alloc = originalAlloc;
    await rm(directory, { force: true, recursive: true });
  }
});

test('packet CLI writes exclusively and reports only aggregate identities', privateHandoff, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-v3-private-packet-cli-'));
  try {
    const packetPath = join(directory, 'review.packet');
    const toolPath = resolve('scripts/build-v3-private-review-packet.mjs');
    const created = await execFile(process.execPath, [toolPath, '--output', packetPath], { cwd: resolve('.') });
    const creationSummary = JSON.parse(created.stdout);
    assert.equal(JSON.stringify(creationSummary).includes('docs/internal/'), false);
    assert.match(creationSummary.packetDigestValue, /^[0-9a-f]{128}$/);
    await assert.rejects(
      () => execFile(process.execPath, [toolPath, '--output', packetPath], { cwd: resolve('.') }),
      /V3 private review packet: FAIL/,
    );
    const checked = await execFile(process.execPath, [
      toolPath,
      '--verify', packetPath,
      '--expected-packet-sha3-512', creationSummary.packetDigestValue,
    ], { cwd: resolve('.') });
    const verificationSummary = JSON.parse(checked.stdout);
    assert.equal(verificationSummary.status, 'whole-packet-identity-verified');
    assert.deepEqual(verificationSummary.packetDigestValue, creationSummary.packetDigestValue);
    assert.equal(JSON.stringify(verificationSummary).includes(packetPath), false);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('packet rejects payload substitution, tampering, truncation, and trailing bytes', privateHandoff, () => {
  const { manifest, payload } = splitPacket(packet.bytes);
  const substitutedPayload = Buffer.from(payload);
  substitutedPayload[0] ^= 0x01;
  const substituted = assemblePacket(manifest, substitutedPayload);
  assert.throws(
    () => verifyV3PrivateReviewPacketBytes(substituted, { expectedPacketDigestValue: digest(substituted) }),
    /payload digest mismatch/,
  );
  const trailing = Buffer.concat([packet.bytes, Buffer.from([0])]);
  assert.throws(
    () => verifyV3PrivateReviewPacketBytes(trailing, { expectedPacketDigestValue: digest(trailing) }),
    /truncated payload or trailing bytes/,
  );
  const truncated = packet.bytes.subarray(0, packet.bytes.byteLength - 1);
  assert.throws(
    () => verifyV3PrivateReviewPacketBytes(truncated, { expectedPacketDigestValue: digest(truncated) }),
    /truncated payload or trailing bytes/,
  );
});

test('packet rejects strict-JSON duplicate members and noncanonical manifest representations', privateHandoff, () => {
  const { manifest, manifestBytes, payload } = splitPacket(packet.bytes);
  const duplicateManifest = Buffer.from(
    manifestBytes.toString('utf8').replace('{"canonicalization":', '{"format":"duplicate","canonicalization":'),
    'utf8',
  );
  const duplicatePacket = assemblePacket(manifest, payload, duplicateManifest);
  assert.throws(
    () => verifyV3PrivateReviewPacketBytes(duplicatePacket, { expectedPacketDigestValue: digest(duplicatePacket) }),
    /[Dd]uplicate object (?:member name|key)/,
  );
  const noncanonicalManifest = Buffer.from(`\n${manifestBytes.toString('utf8')}`, 'utf8');
  const noncanonicalPacket = assemblePacket(manifest, payload, noncanonicalManifest);
  assert.throws(
    () => verifyV3PrivateReviewPacketBytes(noncanonicalPacket, { expectedPacketDigestValue: digest(noncanonicalPacket) }),
    /not exact RFC8785 canonical JSON/,
  );
});

test('packet rejects an omitted required file even if all attacker-controlled digests are recomputed', privateHandoff, () => {
  const { manifest, payload } = splitPacket(packet.bytes);
  const omittedIndex = manifest.entries.findIndex((entry) => entry.path === '.gitattributes');
  assert.notEqual(omittedIndex, -1);
  const shortenedPayload = payloadWithoutEntry(manifest, payload, omittedIndex);
  manifest.entries.splice(omittedIndex, 1);
  rebindReviewRevision(manifest);
  const omitted = assemblePacket(manifest, shortenedPayload);
  assert.throws(
    () => verifyV3PrivateReviewPacketBytes(omitted, { expectedPacketDigestValue: digest(omitted) }),
    /omits required path: \.gitattributes/,
  );
});

test('packet rejects path escape, case-fold alias, Unicode, and non-file entry semantics', privateHandoff, () => {
  const mutations = [
    {
      error: /forbidden segment|not canonical/,
      mutate(manifest) {
        manifest.entries.find((entry) => entry.path.startsWith('docs/internal/rework-v3/')).path = 'docs/internal/rework-v3/../escape.md';
      },
    },
    {
      error: /case-fold alias paths/,
      mutate(manifest) {
        const readme = manifest.entries.find((entry) => entry.path === 'docs/internal/rework-v3/README.md');
        const next = manifest.entries[manifest.entries.indexOf(readme) + 1];
        next.path = 'docs/internal/rework-v3/readme.md';
      },
    },
    {
      error: /not portable ASCII/,
      mutate(manifest) {
        manifest.entries.find((entry) => entry.path.startsWith('docs/internal/rework-v3/')).path = 'docs/internal/rework-v3/cafe\u0301.md';
      },
    },
    {
      error: /exceeds directory depth/,
      mutate(manifest) {
        manifest.entries.find((entry) => entry.path.startsWith('docs/internal/rework-v3/')).path = `docs/internal/rework-v3/${'d/'.repeat(33)}subject.md`;
      },
    },
    {
      error: /is not regular file bytes/,
      mutate(manifest) {
        manifest.entries[0].type = 'symbolic-link';
      },
    },
  ];
  for (const mutation of mutations) {
    const { manifest, payload } = splitPacket(packet.bytes);
    mutation.mutate(manifest);
    const malformed = assemblePacket(manifest, payload);
    assert.throws(
      () => verifyV3PrivateReviewPacketBytes(malformed, { expectedPacketDigestValue: digest(malformed) }),
      mutation.error,
    );
  }
});

test('packet applies count, per-entry, total, and manifest resource bounds before payload use', privateHandoff, () => {
  {
    const { manifest, payload } = splitPacket(packet.bytes);
    manifest.entries = Array.from({ length: V3_PRIVATE_REVIEW_MAX_FILES + 1 }, (_, index) => ({
      byteLength: 0,
      path: `docs/internal/rework-v3/resource-${String(index).padStart(5, '0')}.md`,
      sha3_512: digest(Buffer.alloc(0)),
      type: 'regular-file-bytes',
    }));
    manifest.payloadByteLength = 0;
    const oversizedCount = assemblePacket(manifest, payload.subarray(0, 0));
    assert.throws(
      () => verifyV3PrivateReviewPacketBytes(oversizedCount, { expectedPacketDigestValue: digest(oversizedCount) }),
      new RegExp(`exceeds ${V3_PRIVATE_REVIEW_MAX_FILES} entries`),
    );
  }
  {
    const { manifest, payload } = splitPacket(packet.bytes);
    manifest.entries[0].byteLength = V3_PRIVATE_REVIEW_MAX_FILE_BYTES + 1;
    manifest.payloadByteLength += V3_PRIVATE_REVIEW_MAX_FILE_BYTES + 1 - sourceBundle.manifest.files[0].byteLength;
    const oversizedEntry = assemblePacket(manifest, payload);
    assert.throws(
      () => verifyV3PrivateReviewPacketBytes(oversizedEntry, { expectedPacketDigestValue: digest(oversizedEntry) }),
      /invalid byteLength/,
    );
  }
  {
    const corruptedHeader = Buffer.from(packet.bytes);
    corruptedHeader.writeUInt32BE(V3_PRIVATE_REVIEW_MAX_MANIFEST_BYTES + 1, 8);
    assert.throws(
      () => verifyV3PrivateReviewPacketBytes(corruptedHeader, { expectedPacketDigestValue: digest(corruptedHeader) }),
      /manifest length is invalid/,
    );
  }
});
