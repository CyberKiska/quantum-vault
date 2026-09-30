import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  webcrypto,
} from 'node:crypto';
import { access, mkdtemp, open, rmdir, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import process from 'node:process';

import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrameStreaming,
} from '../src/core/crypto/v3/digest-profile.js';
import {
  V3_QVRP_HEADER_BYTES,
  V3_QVRP_LOCAL_MAXIMUM_BYTES,
  readExploratoryV3RepresentationManifest,
} from '../src/core/crypto/v3/m2/qvrp.js';
import {
  V3_TRANSACTIONAL_SPOOL_RECORD_BYTES,
  createExploratoryV3EncryptedTransactionalSpool,
  defineExploratoryV3Stage12QvrpPublicationOperations,
  defineExploratoryV3TransactionalSpoolOperations,
  publishExploratoryV3ValidatedQvrpSpool,
} from '../src/core/crypto/v3/m2/transactional-spool.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../src/core/crypto/v3/providers/browser-bundled.js';
import { bindV3M2TestRecoveryProvider, buildV3M2RecoveryFixture } from '../tests/helpers/v3-m2-recovery-fixture.mjs';
import { verifyExploratoryV3Qvic, disposeExploratoryV3VerifiedQvic } from '../src/core/crypto/v3/m2/qvic.js';
import { aggregateExploratoryV3RecoveryCapsules, reconstructExploratoryV3ArchiveToTransactionalPublication } from '../src/core/crypto/v3/m2/recovery.js';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';
import { buildBrowserV3ExploratoryPlan } from '../src/core/crypto/v3/providers/browser-v3-plan.js';

const DEFAULT_ENTRY_BYTES = 16 * 1_048_576;
const OBSERVATIONAL_MINIMUM_ENTRY_BYTES = V3_QVRP_LOCAL_MAXIMUM_BYTES;
const OBSERVATIONAL_MAXIMUM_ENTRY_BYTES = 64 * 1_048_576;
const PURPOSE = 'validated-qvrp-before-stage12-release';

function parseEntryBytes(arguments_) {
  let bytes = DEFAULT_ENTRY_BYTES;
  let qualifyAdvertisedMaximum = false;
  for (const argument of arguments_) {
    if (argument === '--qualify-advertised-maximum') {
      qualifyAdvertisedMaximum = true;
      continue;
    }
    if (argument.startsWith('--bytes=')) {
      bytes = Number(argument.slice('--bytes='.length));
      continue;
    }
    throw new Error(`unknown argument ${argument}`);
  }
  if (!Number.isSafeInteger(bytes)
    || bytes < OBSERVATIONAL_MINIMUM_ENTRY_BYTES
    || bytes > OBSERVATIONAL_MAXIMUM_ENTRY_BYTES) {
    throw new Error('--bytes must be an integer in '
      + `${OBSERVATIONAL_MINIMUM_ENTRY_BYTES}..${OBSERVATIONAL_MAXIMUM_ENTRY_BYTES}`);
  }
  if (qualifyAdvertisedMaximum && bytes !== V3_QVRP_LOCAL_MAXIMUM_BYTES) {
    throw new Error('--qualify-advertised-maximum requires --bytes='
      + V3_QVRP_LOCAL_MAXIMUM_BYTES);
  }
  return { bytes, qualifyAdvertisedMaximum };
}

function memory() {
  const value = process.memoryUsage();
  return {
    arrayBuffersBytes: value.arrayBuffers,
    externalBytes: value.external,
    heapUsedBytes: value.heapUsed,
    rssBytes: value.rss,
  };
}

function rate(bytes, milliseconds) {
  return Math.round(bytes / (milliseconds / 1_000));
}

function deterministicChunk(offset, length) {
  const output = new Uint8Array(length);
  let value = ((offset % 256) * 131 + 17) & 0xff;
  for (let index = 0; index < length; index += 1) {
    output[index] = value;
    value = (value + 131) & 0xff;
  }
  return output;
}

function entryChunks(entryBytes, rawDigest) {
  return {
    async *[Symbol.asyncIterator]() {
      for (let offset = 0; offset < entryBytes; offset += V3_TRANSACTIONAL_SPOOL_RECORD_BYTES) {
        const chunk = deterministicChunk(
          offset,
          Math.min(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES, entryBytes - offset),
        );
        rawDigest?.update(chunk);
        try { yield chunk; } finally { chunk.fill(0); }
      }
    },
  };
}

async function prepareFixture(entryBytes, digestProvider) {
  const expectedRawDigest = createHash('sha3-512');
  const entryDigest = await digestExploratoryV3HashFrameStreaming({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
      Object.freeze({ id: 2, type: 'UINT64', value: entryBytes }),
      Object.freeze({
        byteLength: entryBytes,
        chunks: entryChunks(entryBytes, expectedRawDigest),
        id: 3,
        type: 'OCTETS',
      }),
    ]),
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
  const entryReference = createExploratoryV3TypedReference({
    digest: entryDigest,
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
  const manifest = {
    entries: [{
      digest: entryReference,
      length: entryBytes,
      logicalName: 'observational/entry.bin',
      mediaType: 'application/octet-stream',
    }],
    profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt: 'a5'.repeat(32),
    schema: 'quantum-vault-private-representation-manifest/v3',
    version: 3,
  };
  const manifestBytes = canonicalizeJsonToBytes(manifest);
  const parsedManifest = readExploratoryV3RepresentationManifest({
    bytes: manifestBytes,
    digestProvider,
  });
  const totalPlaintextLength = V3_QVRP_HEADER_BYTES + manifestBytes.byteLength + 8 + entryBytes;
  return {
    entryReference,
    expectedRawSha3_512: expectedRawDigest.digest('hex'),
    manifestBytes,
    representationReference: parsedManifest.reference,
    totalPlaintextLength,
  };
}

function qvrpSource(entryBytes, manifestBytes) {
  return {
    async *[Symbol.asyncIterator]() {
      const control = new Uint8Array(V3_QVRP_HEADER_BYTES + manifestBytes.byteLength + 8);
      control.set([0x51, 0x56, 0x52, 0x50]);
      const view = new DataView(control.buffer);
      view.setUint16(4, 1, false);
      view.setUint16(6, 0, false);
      view.setUint32(8, manifestBytes.byteLength, false);
      view.setUint32(12, 1, false);
      view.setBigUint64(16, BigInt(entryBytes), false);
      control.set(manifestBytes, V3_QVRP_HEADER_BYTES);
      view.setBigUint64(V3_QVRP_HEADER_BYTES + manifestBytes.byteLength, BigInt(entryBytes), false);
      try { yield control; } finally { control.fill(0); }
      yield* entryChunks(entryBytes);
    },
  };
}

function aesEncrypt({ aad, key, nonce, plaintext }) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  return {
    ciphertext: Uint8Array.from(Buffer.concat([cipher.update(plaintext), cipher.final()])),
    tag: Uint8Array.from(cipher.getAuthTag()),
  };
}

function aesDecrypt({ aad, ciphertext, key, nonce, tag }) {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Uint8Array.from(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
}

async function destroyStore(store) {
  let clean = true;
  if (!store.closed) {
    try { await store.handle.close(); store.closed = true; } catch { clean = false; }
  }
  try { await unlink(store.path); } catch (error) {
    if (error?.code !== 'ENOENT') clean = false;
  }
  try { await rmdir(store.directory); } catch (error) {
    if (error?.code !== 'ENOENT') clean = false;
  }
  store.removed = clean;
  return clean;
}

function spoolOperations({ counters, keyInputs, sample, stores }) {
  return defineExploratoryV3TransactionalSpoolOperations({
    createStore: async () => {
      const directory = await mkdtemp(join(tmpdir(), 'qv-v3-m2-stage12-'));
      const path = join(directory, 'ciphertext.spool');
      const handle = await open(path, 'wx+', 0o600);
      const store = { closed: false, directory, handle, offset: 0, path, removed: false };
      stores.push(store);
      return store;
    },
    decryptRecord: (input) => {
      counters.decryptCalls += 1;
      keyInputs.push(input.key);
      const output = aesDecrypt(input);
      sample();
      return output;
    },
    encryptRecord: (input) => {
      counters.encryptCalls += 1;
      keyInputs.push(input.key);
      const output = aesEncrypt(input);
      sample();
      return output;
    },
    finishStore: async ({ expectedByteLength, store }) => {
      await store.handle.sync();
      const stat = await store.handle.stat();
      sample();
      return BigInt(store.offset) === expectedByteLength
        && BigInt(stat.size) === expectedByteLength;
    },
    quarantineStore: ({ store }) => destroyStore(store),
    randomBytes: ({ bytes }) => {
      const output = Uint8Array.from(randomBytes(bytes));
      keyInputs.push(output);
      return output;
    },
    readStore: async ({ length, offset, store }) => {
      counters.readCalls += 1;
      const output = new Uint8Array(length);
      let received = 0;
      while (received < length) {
        const result = await store.handle.read(
          output,
          received,
          length - received,
          Number(offset) + received,
        );
        if (result.bytesRead === 0) break;
        received += result.bytesRead;
      }
      sample();
      return received === output.byteLength ? output : output.slice(0, received);
    },
    removeStore: async ({ store }) => {
      counters.cleanupCalls += 1;
      return destroyStore(store);
    },
    writeStore: async ({ bytes, store }) => {
      counters.writeCalls += 1;
      let written = 0;
      while (written < bytes.byteLength) {
        const result = await store.handle.write(
          bytes,
          written,
          bytes.byteLength - written,
          store.offset + written,
        );
        if (result.bytesWritten < 1) return false;
        written += result.bytesWritten;
      }
      store.offset += written;
      sample();
      return true;
    },
  });
}

async function pathMissing(path) {
  try { await access(path); return false; } catch (error) {
    if (error?.code === 'ENOENT') return true;
    throw error;
  }
}

function publicationOperations({ expectedRawSha3_512, keyInputs, sample, stores, verification }) {
  let published;
  const operations = defineExploratoryV3Stage12QvrpPublicationOperations({
    begin: ({ aggregateEntryBytes, entryCount }) => ({
      aggregateEntryBytes,
      entries: [],
      entryCount,
      finished: false,
    }),
    beginEntry: ({ expectedByteLength, index, logicalName, transaction }) => {
      if (published !== undefined || index !== transaction.entries.length) return null;
      verification.privateVisibilityChecks += 1;
      const entry = {
        digest: createHash('sha3-512'),
        expectedByteLength,
        index,
        logicalName,
        offset: 0n,
      };
      transaction.entries.push(entry);
      return entry;
    },
    writeEntry: ({ bytes, entryTransaction, offset }) => {
      if (published !== undefined || offset !== entryTransaction.offset) return false;
      verification.privateVisibilityChecks += 1;
      entryTransaction.digest.update(bytes);
      entryTransaction.offset += BigInt(bytes.byteLength);
      sample();
      return true;
    },
    finishEntry: ({ entryTransaction }) => {
      if (published !== undefined
        || entryTransaction.offset !== entryTransaction.expectedByteLength) return false;
      verification.privateVisibilityChecks += 1;
      entryTransaction.rawSha3_512 = entryTransaction.digest.digest('hex');
      entryTransaction.digest = undefined;
      return true;
    },
    finish: ({ aggregateEntryBytes, entryCount, transaction }) => {
      if (published !== undefined
        || aggregateEntryBytes !== transaction.aggregateEntryBytes
        || entryCount !== transaction.entryCount
        || transaction.entries.length !== transaction.entryCount) return false;
      verification.privateVisibilityChecks += 1;
      transaction.finished = true;
      return true;
    },
    commit: async ({ transaction }) => {
      const store = stores[0];
      verification.sourceCleanupBeforeCommit = store.removed
        && await pathMissing(store.path)
        && await pathMissing(store.directory);
      verification.keyInputsWipedBeforeCommit = keyInputs.length > 0
        && keyInputs.every((key) => key.every((byte) => byte === 0));
      if (!transaction.finished
        || published !== undefined
        || transaction.entries.length !== 1
        || transaction.entries[0].rawSha3_512 !== expectedRawSha3_512
        || !verification.sourceCleanupBeforeCommit
        || !verification.keyInputsWipedBeforeCommit) return false;
      published = Object.freeze({
        entryBytes: Number(transaction.entries[0].offset),
        rawSha3_512: transaction.entries[0].rawSha3_512,
      });
      verification.commitMadeVisible = true;
      return true;
    },
    rollback: ({ transaction }) => {
      for (const entry of transaction.entries) entry.digest = undefined;
      published = undefined;
      return true;
    },
  });
  return { get published() { return published; }, operations };
}

async function main() {
  const {
    bytes: entryBytes,
    qualifyAdvertisedMaximum,
  } = parseEntryBytes(process.argv.slice(2));
  if (qualifyAdvertisedMaximum) {
    assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  }
  const runtimePlan = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto });
  const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved: runtimePlan });
  const before = memory();
  let peakRssBytes = before.rssBytes;
  let peakArrayBuffersBytes = before.arrayBuffersBytes;
  const sample = () => {
    const current = memory();
    peakRssBytes = Math.max(peakRssBytes, current.rssBytes);
    peakArrayBuffersBytes = Math.max(peakArrayBuffersBytes, current.arrayBuffersBytes);
  };
  const sampler = setInterval(sample, 10);
  sampler.unref();
  const counters = {
    cleanupCalls: 0,
    decryptCalls: 0,
    encryptCalls: 0,
    readCalls: 0,
    writeCalls: 0,
  };
  const stores = [];
  const keyInputs = [];
  const sourceBinding = Uint8Array.from(createHash('sha3-512')
    .update('QV V3 M2 observational Stage-12 QVRP source', 'ascii').digest());
  const verification = {
    commitMadeVisible: false,
    keyInputsWipedBeforeCommit: false,
    privateVisibilityChecks: 0,
    sourceCleanupBeforeCommit: false,
  };
  try {
    if (qualifyAdvertisedMaximum) {
      // At the exact encoded cap the real recovery facade selects bounded memory.
      // The spool-only publisher deliberately rejects that size; do not relax it.
      const fixture = await buildV3M2RecoveryFixture({ qvrpByteLength: entryBytes });
      const capsules = [];
      try {
        for (const bytes of fixture.capsules) {
          capsules.push(await verifyExploratoryV3Qvic({ bytes, digestProvider: fixture.digestProvider }));
        }
        const expectedRawSha3_512 = createHash('sha3-512').update(fixture.expectedEntry).digest('hex');
        const spoolOps = spoolOperations({ counters, keyInputs, sample, stores });
        const publication = publicationOperations({ expectedRawSha3_512, keyInputs, sample, stores, verification });
        await bindV3M2TestRecoveryProvider({
          digestProvider: fixture.digestProvider,
          payloadOperations: fixture.payloadOperations,
          slotOperations: fixture.slotOperations,
          transactionalSpoolOperations: spoolOps,
          verifiedCapsules: capsules,
        });
        const work = { payload: {}, rs: {}, shamir: {} };
        const started = performance.now();
        const result = await reconstructExploratoryV3ArchiveToTransactionalPublication({
          authorizePlaintextRelease: () => true,
          authorizeSecretWork: () => true,
          digestProvider: fixture.digestProvider,
          payloadOperations: fixture.payloadOperations,
          slotOperations: fixture.slotOperations,
          stage10: aggregateExploratoryV3RecoveryCapsules({
            capsules, recoveryIntent: { expectedCohortRef: fixture.expectedCohortRef },
          }),
          stage12PublicationOperations: publication.operations,
          testOnlyPayloadWorkCounter: work.payload,
          testOnlyRsWorkCounter: work.rs,
          testOnlyShamirWorkCounter: work.shamir,
          transactionalSpoolOperations: spoolOps,
        });
        const accounting = work.payload.privateBufferAccounting;
        if (!result.committed || !result.cleanupCompletedBeforeCommit
          || fixture.qvrpByteLength !== V3_QVRP_LOCAL_MAXIMUM_BYTES
          || publication.published?.entryBytes !== fixture.expectedEntry.byteLength
          || publication.published?.rawSha3_512 !== expectedRawSha3_512
          || accounting?.liveBytes !== 0 || accounting.peakLiveBytes > 9 * 1_048_576
          || !verification.commitMadeVisible || !verification.sourceCleanupBeforeCommit
          || !verification.keyInputsWipedBeforeCommit) {
          throw new Error('maximum recovery did not preserve its release or resource invariants');
        }
        process.stdout.write(`${JSON.stringify({
          format: 'quantum-vault-v3-m2-stage12-qvrp-observation/v1',
          status: 'technical-advertised-maximum-measurement-exploratory-disabled',
          runtime: { node: process.version, openssl: process.versions.openssl, platform: process.platform, architecture: process.arch },
          fixture: { entryBytes: fixture.expectedEntry.byteLength, qvrpBytes: fixture.qvrpByteLength },
          recoveryMilliseconds: performance.now() - started,
          counters, work,
          memory: { before, after: memory(), peakObservedRssBytes: peakRssBytes, peakObservedArrayBuffersBytes: peakArrayBuffersBytes },
          verification: { ...verification, advertisedMaximumPhysicallyExercised: true, rawEntrySha3_512: expectedRawSha3_512 },
          claimLimits: [
            'Complete encoded QVRP is exactly 8 MiB; all three synthetic capsules are reconstructed and authenticated through the real recovery facade.',
            'The private staged destination is a digest-only benchmark capability; destination durability and filesystem atomicity are not measured.',
            'Fixture providers remain exploratory; process memory samples and best-effort wiping are not hard RSS or physical-erasure proofs.',
          ],
        }, (_, value) => typeof value === 'bigint' ? value.toString() : value, 2)}\n`);
      } finally {
        for (const verifiedCapsule of capsules) disposeExploratoryV3VerifiedQvic({ verifiedCapsule });
        fixture.expectedEntry.fill(0);
        for (const bytes of fixture.capsules) bytes.fill(0);
      }
      return;
    }
    const preparationStarted = performance.now();
    const fixture = await prepareFixture(entryBytes, digestProvider);
    const preparationMilliseconds = performance.now() - preparationStarted;
    sample();
    const spoolOps = spoolOperations({ counters, keyInputs, sample, stores });
    const stageStarted = performance.now();
    const spool = await createExploratoryV3EncryptedTransactionalSpool({
      digestProvider,
      operations: spoolOps,
      source: qvrpSource(entryBytes, fixture.manifestBytes),
      sourceBindingSha3_512: sourceBinding,
      spoolPurpose: PURPOSE,
      totalPlaintextLength: fixture.totalPlaintextLength,
    });
    const stageMilliseconds = performance.now() - stageStarted;
    const publication = publicationOperations({
      expectedRawSha3_512: fixture.expectedRawSha3_512,
      keyInputs,
      sample,
      stores,
      verification,
    });
    const publicationStarted = performance.now();
    const result = await publishExploratoryV3ValidatedQvrpSpool({
      authorizePublication: () => true,
      digestProvider,
      expectedManifestBytes: fixture.manifestBytes,
      expectedRepresentationReference: fixture.representationReference,
      expectedSourceBindingSha3_512: sourceBinding,
      expectedSpoolPurpose: PURPOSE,
      operations: publication.operations,
      spool,
    });
    const publicationMilliseconds = performance.now() - publicationStarted;
    sample();
    if (!result.committed
      || !result.cleanupCompletedBeforeCommit
      || publication.published?.entryBytes !== entryBytes
      || publication.published?.rawSha3_512 !== fixture.expectedRawSha3_512
      || verification.privateVisibilityChecks < 3
      || !verification.commitMadeVisible
      || !verification.keyInputsWipedBeforeCommit
      || !verification.sourceCleanupBeforeCommit) {
      throw new Error('Stage-12 observation did not preserve its release invariants');
    }
    process.stdout.write(`${JSON.stringify({
      format: 'quantum-vault-v3-m2-stage12-qvrp-observation/v1',
      status: qualifyAdvertisedMaximum
        ? 'technical-advertised-maximum-measurement-exploratory-disabled'
        : 'observational-nonqualifying-exploratory-disabled',
      runtime: {
        architecture: process.arch,
        node: process.version,
        openssl: process.versions.openssl,
        platform: process.platform,
      },
      fixture: {
        entryBytes,
        qvrpBytes: fixture.totalPlaintextLength,
        recordBytes: V3_TRANSACTIONAL_SPOOL_RECORD_BYTES,
        recordCount: Math.ceil(
          fixture.totalPlaintextLength / V3_TRANSACTIONAL_SPOOL_RECORD_BYTES,
        ),
      },
      preparation: {
        entryBytesPerSecond: rate(entryBytes, preparationMilliseconds),
        milliseconds: preparationMilliseconds,
      },
      encryptedStaging: {
        milliseconds: stageMilliseconds,
        qvrpBytesPerSecond: rate(fixture.totalPlaintextLength, stageMilliseconds),
      },
      privateTransactionalPublication: {
        milliseconds: publicationMilliseconds,
        qvrpBytesPerSecond: rate(fixture.totalPlaintextLength, publicationMilliseconds),
      },
      counters,
      memory: {
        before,
        after: memory(),
        peakObservedArrayBuffersBytes: peakArrayBuffersBytes,
        peakObservedRssBytes: peakRssBytes,
      },
      verification: {
        ...verification,
        advertisedMaximumPhysicallyExercised: qualifyAdvertisedMaximum,
        exactEntryLength: true,
        noVisibilityBeforeCommit: true,
        qvhfEntryDigestValue: fixture.entryReference.digestValue,
        rawEntrySha3_512: publication.published.rawSha3_512,
      },
      claimLimits: [
        qualifyAdvertisedMaximum
          ? 'This run physically exercises the frozen 8 MiB encoded-QVRP implementation maximum; it does not qualify larger wire geometry.'
          : 'This is an observational temporary-file ciphertext-spool measurement, not an advertised-maximum qualification run.',
        'The private staged destination is a digest-only benchmark capability; destination durability and filesystem atomicity are not measured.',
        'The runtime is not qualified merely because it matches the recorded Node/OpenSSL tuple.',
        'Process memory samples are observational and do not prove a hard peak allocation bound.',
        'JavaScript buffer wiping is best-effort and does not prove physical memory erasure.',
        'The operation remains exploratory-disabled and produces no conforming-v3 claim.',
      ],
    }, null, 2)}\n`);
  } finally {
    clearInterval(sampler);
    sourceBinding.fill(0);
    await Promise.all(stores.filter((store) => !store.removed).map(destroyStore));
  }
}

main().catch((error) => {
  console.error(`V3 M2 Stage-12 QVRP measurement: FAIL: ${error.message}`);
  process.exitCode = 1;
});
