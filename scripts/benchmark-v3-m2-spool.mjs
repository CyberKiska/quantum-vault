import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  webcrypto,
} from 'node:crypto';
import process from 'node:process';
import { performance } from 'node:perf_hooks';
import {
  createExploratoryV3EncryptedTransactionalSpool,
  defineExploratoryV3StagedPublicationFromOutputSink,
  defineExploratoryV3TransactionalSpoolOperations,
  publishExploratoryV3EncryptedTransactionalSpool,
} from '../src/core/crypto/v3/m2/transactional-spool.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../src/core/crypto/v3/providers/browser-v3-plan.js';

const RECORD_BYTES = 1_048_576;
const DEFAULT_BYTES = 16 * RECORD_BYTES;
const OBSERVATIONAL_MAXIMUM_BYTES = 64 * RECORD_BYTES;
const PURPOSE = 'reconstructed-qvpl-before-payload-authentication';

function parseBytes(arguments_) {
  let bytes = DEFAULT_BYTES;
  for (const argument of arguments_) {
    if (!argument.startsWith('--bytes=')) throw new Error(`unknown argument ${argument}`);
    bytes = Number(argument.slice('--bytes='.length));
  }
  if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > OBSERVATIONAL_MAXIMUM_BYTES) {
    throw new Error(`--bytes must be an integer in 1..${OBSERVATIONAL_MAXIMUM_BYTES}`);
  }
  return bytes;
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
  for (let index = 0; index < length; index += 1) {
    output[index] = (Number(offset + BigInt(index)) * 131 + 17) & 0xff;
  }
  return output;
}

function plaintextSource(totalBytes, digest) {
  return {
    async *[Symbol.asyncIterator]() {
      for (let offset = 0n; offset < BigInt(totalBytes); offset += BigInt(RECORD_BYTES)) {
        const length = Number(BigInt(totalBytes) - offset > BigInt(RECORD_BYTES)
          ? BigInt(RECORD_BYTES) : BigInt(totalBytes) - offset);
        const chunk = deterministicChunk(offset, length);
        digest.update(chunk);
        try { yield chunk; } finally { chunk.fill(0); }
      }
    },
  };
}

function aesEncrypt({ aad, key, nonce, plaintext }) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    ciphertext: Uint8Array.from(ciphertext),
    tag: Uint8Array.from(cipher.getAuthTag()),
  };
}

function aesDecrypt({ aad, ciphertext, key, nonce, tag }) {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Uint8Array.from(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
}

function measurementOperations(counters, sample) {
  return defineExploratoryV3TransactionalSpoolOperations({
    createStore: () => ({ chunks: [], data: null, offset: 0, removed: false }),
    decryptRecord: (input) => {
      counters.decryptCalls += 1;
      const output = aesDecrypt(input);
      sample();
      return output;
    },
    encryptRecord: (input) => {
      counters.encryptCalls += 1;
      const output = aesEncrypt(input);
      sample();
      return output;
    },
    finishStore: ({ expectedByteLength, store }) => {
      store.data = Uint8Array.from(Buffer.concat(store.chunks));
      for (const chunk of store.chunks) chunk.fill(0);
      store.chunks = [];
      sample();
      return BigInt(store.data.byteLength) === expectedByteLength;
    },
    quarantineStore: ({ store }) => {
      store.data?.fill(0);
      store.removed = true;
      return true;
    },
    randomBytes: ({ bytes }) => Uint8Array.from(randomBytes(bytes)),
    readStore: ({ length, offset, store }) => {
      counters.readCalls += 1;
      const start = Number(offset);
      return store.data.slice(start, Math.min(store.data.byteLength, start + length));
    },
    removeStore: ({ store }) => {
      counters.cleanupCalls += 1;
      store.data?.fill(0);
      store.removed = true;
      return true;
    },
    writeStore: ({ bytes, store }) => {
      counters.writeCalls += 1;
      store.chunks.push(Uint8Array.from(bytes));
      store.offset += bytes.byteLength;
      sample();
      return true;
    },
  });
}

async function main() {
  const totalBytes = parseBytes(process.argv.slice(2));
  const runtimePlan = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto });
  const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved: runtimePlan });
  const counters = {
    cleanupCalls: 0,
    decryptCalls: 0,
    encryptCalls: 0,
    readCalls: 0,
    writeCalls: 0,
  };
  const before = memory();
  let peakRssBytes = before.rssBytes;
  let peakArrayBuffersBytes = before.arrayBuffersBytes;
  const sample = () => {
    const current = memory();
    peakRssBytes = Math.max(peakRssBytes, current.rssBytes);
    peakArrayBuffersBytes = Math.max(peakArrayBuffersBytes, current.arrayBuffersBytes);
  };
  const operations = measurementOperations(counters, sample);
  const sourceDigest = createHash('sha3-512');
  const sourceBinding = Uint8Array.from(createHash('sha3-512')
    .update('QV V3 M2 observational spool measurement', 'ascii').digest());

  const stageStarted = performance.now();
  const spool = await createExploratoryV3EncryptedTransactionalSpool({
    digestProvider,
    maximumTotalPlaintextBytes: OBSERVATIONAL_MAXIMUM_BYTES,
    operations,
    source: plaintextSource(totalBytes, sourceDigest),
    sourceBindingSha3_512: sourceBinding,
    spoolPurpose: PURPOSE,
    totalPlaintextLength: totalBytes,
  });
  const stageMilliseconds = performance.now() - stageStarted;
  const expectedPlaintextSha3_512 = sourceDigest.digest('hex');

  const outputDigest = createHash('sha3-512');
  let expectedOffset = 0;
  let committed = false;
  let rolledBack = false;
  const publicationOperations = defineExploratoryV3StagedPublicationFromOutputSink({
    createSink: () => ({
      commit: () => { committed = true; return true; },
      rollback: () => { rolledBack = true; return true; },
      write: ({ bytes, offset }) => {
        if (offset !== expectedOffset) return false;
        outputDigest.update(bytes);
        expectedOffset += bytes.byteLength;
        sample();
        return true;
      },
    }),
  });
  const publishStarted = performance.now();
  const publication = await publishExploratoryV3EncryptedTransactionalSpool({
    authorizePublication: () => true,
    expectedSourceBindingSha3_512: sourceBinding,
    expectedSpoolPurpose: PURPOSE,
    operations: publicationOperations,
    spool,
  });
  const publishMilliseconds = performance.now() - publishStarted;
  const actualPlaintextSha3_512 = outputDigest.digest('hex');
  sourceBinding.fill(0);
  sample();
  if (actualPlaintextSha3_512 !== expectedPlaintextSha3_512
    || expectedOffset !== totalBytes
    || committed !== true
    || rolledBack !== false
    || publication.cleanupCompletedBeforeCommit !== true) {
    throw new Error('transactional spool measurement did not preserve authenticated bytes');
  }

  process.stdout.write(`${JSON.stringify({
    format: 'quantum-vault-v3-m2-spool-observation/v1',
    status: 'observational-nonqualifying-exploratory-disabled',
    runtime: {
      architecture: process.arch,
      node: process.version,
      openssl: process.versions.openssl,
      platform: process.platform,
    },
    fixture: {
      plaintextBytes: totalBytes,
      recordBytes: RECORD_BYTES,
      recordCount: Math.ceil(totalBytes / RECORD_BYTES),
    },
    stage: {
      milliseconds: stageMilliseconds,
      plaintextBytesPerSecond: rate(totalBytes, stageMilliseconds),
    },
    authenticatedPublication: {
      milliseconds: publishMilliseconds,
      plaintextBytesPerSecond: rate(totalBytes, publishMilliseconds),
    },
    counters,
    memory: {
      before,
      after: memory(),
      peakObservedArrayBuffersBytes: peakArrayBuffersBytes,
      peakObservedRssBytes: peakRssBytes,
    },
    verification: {
      cleanupBeforeCommit: true,
      digestMatched: true,
      exactOutputLength: true,
      plaintextSha3_512: actualPlaintextSha3_512,
    },
    claimLimits: [
      'This is an observational in-memory ciphertext-store measurement, not a supported maximum.',
      'The current runtime is not qualified unless it exactly matches an accepted provider tuple.',
      'Process memory samples are observational and do not prove a hard peak allocation bound.',
      'The operation remains exploratory-disabled and produces no conforming-v3 claim.',
    ],
  }, null, 2)}\n`);
}

main().catch((error) => {
  console.error(`V3 M2 spool measurement: FAIL: ${error.message}`);
  process.exitCode = 1;
});
