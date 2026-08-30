import assert from 'node:assert/strict';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  webcrypto,
} from 'node:crypto';
import { constants, promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, before, test } from 'node:test';

import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import {
  V3_NODE_POSIX_TRANSACTIONAL_ADAPTER_STATUS,
  V3_NODE_POSIX_TRANSACTIONAL_ADAPTER_PROFILE,
  createExploratoryV3NodePosixSingleFilePublicationOperations,
  createExploratoryV3NodePosixTransactionalSpoolOperations,
} from '../../src/core/crypto/v3/m2/node-posix-transactional-spool.js';
import {
  createExploratoryV3EncryptedTransactionalSpool,
  publishExploratoryV3ReconstructedQvplSpool,
  rollbackExploratoryV3EncryptedTransactionalSpool,
} from '../../src/core/crypto/v3/m2/transactional-spool.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const PURPOSE = 'reconstructed-qvpl-before-payload-authentication';
const BINDING = Uint8Array.from(createHash('sha3-512').update('node-posix-adapter').digest());
const roots = [];
let digestProvider;

function cancelled(signal) {
  if (signal?.aborted === true) {
    const error = new Error('cancelled test provider operation');
    error.name = 'AbortError';
    throw error;
  }
}

const cryptographicOperations = Object.freeze({
  decryptRecord: async ({ aad, ciphertext, key, nonce, signal, tag }) => {
    cancelled(signal);
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Uint8Array.from(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
  },
  encryptRecord: async ({ aad, key, nonce, plaintext, signal }) => {
    cancelled(signal);
    const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const ciphertext = Uint8Array.from(Buffer.concat([
      cipher.update(plaintext), cipher.final(),
    ]));
    return { ciphertext, tag: Uint8Array.from(cipher.getAuthTag()) };
  },
  randomBytes: async ({ bytes, signal }) => {
    cancelled(signal);
    return Uint8Array.from(randomBytes(bytes));
  },
});

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => fs.rm(root, { force: true, recursive: true })));
});

async function temporaryRoot() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'qv-v3-node-posix-test-'));
  roots.push(root);
  return root;
}

async function entries(root) {
  return fs.readdir(root);
}

async function createSpool(root, plaintext) {
  const operations = await createExploratoryV3NodePosixTransactionalSpoolOperations({
    cryptographicOperations,
    parentDirectory: root,
  });
  const spool = await createExploratoryV3EncryptedTransactionalSpool({
    digestProvider,
    operations,
    source: (async function* source() { yield Uint8Array.from(plaintext); }()),
    sourceBindingSha3_512: BINDING,
    spoolPurpose: PURPOSE,
    totalPlaintextLength: plaintext.byteLength,
  });
  return { operations, spool };
}

function stagingFailure(error) {
  return error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.STAGING_FAILED;
}

test('Node/POSIX adapter is disabled and publishes through private 0700/0600 storage', async () => {
  const root = await temporaryRoot();
  const plaintext = Uint8Array.from(Buffer.from('authenticated plaintext publication'));
  const { spool } = await createSpool(root, plaintext);
  assert.equal(V3_NODE_POSIX_TRANSACTIONAL_ADAPTER_STATUS, 'exploratory-disabled');
  assert.deepEqual(V3_NODE_POSIX_TRANSACTIONAL_ADAPTER_PROFILE, {
    atomicCommitPoint: 'successful-hard-link',
    conformingBytesEnabled: false,
    crashRecovery: 'inspect-destination-after-uncertain-commit',
    cryptographicBackend: 'injected-exploratory-provider',
    persistenceBackend: 'Node.js/POSIX-path-apis',
    postCommitCleanup: 'best-effort-after-visible-commit',
    productionEligible: false,
    providerQualification: 'nonqualified-provider-surface',
    qualificationBlocker: 'descriptor-relative-no-replace-link-and-orphan-recovery-required',
    releaseEligible: false,
    status: 'exploratory-disabled',
    threatModelExclusion: 'concurrent-same-uid-path-replacement',
  });

  const [namespaceName] = await entries(root);
  const namespacePath = path.join(root, namespaceName);
  const [spoolName] = await entries(namespacePath);
  const spoolPath = path.join(namespacePath, spoolName);
  assert.equal((await fs.stat(namespacePath)).mode & 0o777, 0o700);
  assert.equal((await fs.stat(spoolPath)).mode & 0o777, 0o600);
  assert.equal((await fs.readFile(spoolPath)).includes(Buffer.from(plaintext)), false);

  const outputPath = path.join(root, 'released.bin');
  const publication = await createExploratoryV3NodePosixSingleFilePublicationOperations({
    outputPath,
  });
  const result = await publishExploratoryV3ReconstructedQvplSpool({
    authorizePublication: async () => true,
    expectedSourceBindingSha3_512: BINDING,
    expectedSpoolPurpose: PURPOSE,
    operations: publication,
    spool,
  });
  assert.equal(result.cleanupCompletedBeforeCommit, true);
  assert.deepEqual(Uint8Array.from(await fs.readFile(outputPath)), plaintext);
  assert.equal((await fs.stat(outputPath)).mode & 0o777, 0o600);
  assert.deepEqual(await entries(root), ['released.bin']);
});

test('ciphertext tamper fails closed and publishes no plaintext', async () => {
  const root = await temporaryRoot();
  const plaintext = Uint8Array.from(Buffer.from('must remain unreleased'));
  const { spool } = await createSpool(root, plaintext);
  const [namespaceName] = await entries(root);
  const spoolPath = path.join(root, namespaceName, 'encrypted-spool');
  const handle = await fs.open(spoolPath, constants.O_RDWR | constants.O_NOFOLLOW);
  try {
    const byte = new Uint8Array(1);
    await handle.read(byte, 0, 1, 8);
    byte[0] ^= 1;
    await handle.write(byte, 0, 1, 8);
    await handle.sync();
  } finally { await handle.close(); }
  const outputPath = path.join(root, 'released.bin');
  const publication = await createExploratoryV3NodePosixSingleFilePublicationOperations({
    outputPath,
  });
  await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
    authorizePublication: async () => true,
    expectedSourceBindingSha3_512: BINDING,
    expectedSpoolPurpose: PURPOSE,
    operations: publication,
    spool,
  }), stagingFailure);
  await assert.rejects(fs.stat(outputPath), { code: 'ENOENT' });
});

test('symlink replacement is never followed or removed', async () => {
  const root = await temporaryRoot();
  const { spool } = await createSpool(root, Uint8Array.of(1, 2, 3));
  const [namespaceName] = await entries(root);
  const namespacePath = path.join(root, namespaceName);
  const spoolPath = path.join(namespacePath, 'encrypted-spool');
  const displaced = path.join(namespacePath, 'displaced');
  const target = path.join(root, 'target');
  await fs.writeFile(target, 'sentinel', { mode: 0o600 });
  await fs.rename(spoolPath, displaced);
  await fs.symlink(target, spoolPath);
  await assert.rejects(rollbackExploratoryV3EncryptedTransactionalSpool({ spool }), stagingFailure);
  assert.equal(await fs.readFile(target, 'utf8'), 'sentinel');
  assert.equal((await fs.lstat(spoolPath)).isSymbolicLink(), true);
});

test('publication is atomic no-overwrite and rolls back staging', async () => {
  const root = await temporaryRoot();
  const outputPath = path.join(root, 'released.bin');
  await fs.writeFile(outputPath, 'existing', { mode: 0o600 });
  const { spool } = await createSpool(root, Uint8Array.of(7, 8, 9));
  const publication = await createExploratoryV3NodePosixSingleFilePublicationOperations({
    outputPath,
  });
  await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
    authorizePublication: async () => true,
    expectedSourceBindingSha3_512: BINDING,
    expectedSpoolPurpose: PURPOSE,
    operations: publication,
    spool,
  }), stagingFailure);
  assert.equal(await fs.readFile(outputPath, 'utf8'), 'existing');
  assert.deepEqual(await entries(root), ['released.bin']);
});

test('successful hard link remains committed when post-link cleanup faults', async () => {
  const root = await temporaryRoot();
  const outputPath = path.join(root, 'released.bin');
  const publication = await createExploratoryV3NodePosixSingleFilePublicationOperations({
    outputPath,
  });
  const transaction = await publication.begin({ expectedByteLength: 3n });
  assert.equal(await publication.write({
    bytes: Uint8Array.of(1, 2, 3),
    transaction,
  }), true);

  const originalRmdir = fs.rmdir;
  const originalUnlink = fs.unlink;
  fs.rmdir = async () => {
    const error = new Error('injected post-link namespace cleanup failure');
    error.code = 'EIO';
    throw error;
  };
  fs.unlink = async (candidate, ...args) => {
    if (candidate === outputPath) {
      const error = new Error('injected final-path unlink failure');
      error.code = 'EIO';
      throw error;
    }
    return originalUnlink(candidate, ...args);
  };
  try {
    assert.equal(await publication.commit({ transaction }), true);
    assert.equal(await publication.rollback({ transaction }), true);
  } finally {
    fs.rmdir = originalRmdir;
    fs.unlink = originalUnlink;
  }
  assert.deepEqual(Uint8Array.from(await fs.readFile(outputPath)), Uint8Array.of(1, 2, 3));
});

test('parent fsync failure retains the durable private recovery link', async () => {
  const root = await temporaryRoot();
  const outputPath = path.join(root, 'released.bin');
  const publication = await createExploratoryV3NodePosixSingleFilePublicationOperations({
    outputPath,
  });
  const transaction = await publication.begin({ expectedByteLength: 3n });
  assert.equal(await publication.write({
    bytes: Uint8Array.of(9, 8, 7),
    transaction,
  }), true);

  const originalOpen = fs.open;
  fs.open = async (candidate, flags, ...args) => {
    const handle = await originalOpen(candidate, flags, ...args);
    if (candidate === root) {
      handle.sync = async () => {
        const error = new Error('injected final-parent fsync failure');
        error.code = 'EIO';
        throw error;
      };
    }
    return handle;
  };
  try { assert.equal(await publication.commit({ transaction }), true); }
  finally { fs.open = originalOpen; }

  assert.deepEqual(Uint8Array.from(await fs.readFile(outputPath)), Uint8Array.of(9, 8, 7));
  const namespaceName = (await entries(root)).find((name) => name.startsWith('.qv-v3-'));
  assert.equal(typeof namespaceName, 'string');
  const stagedPath = path.join(root, namespaceName, 'staged-output');
  assert.deepEqual(Uint8Array.from(await fs.readFile(stagedPath)), Uint8Array.of(9, 8, 7));
  assert.equal((await fs.stat(stagedPath)).nlink, 2);
});

test('explicit publication rollback removes its private staged namespace', async () => {
  const root = await temporaryRoot();
  const publication = await createExploratoryV3NodePosixSingleFilePublicationOperations({
    outputPath: path.join(root, 'never-published'),
  });
  const transaction = await publication.begin({ expectedByteLength: 3n });
  assert.equal(await publication.write({ bytes: Uint8Array.of(1, 2, 3), transaction }), true);
  assert.equal(await publication.rollback({ transaction }), true);
  assert.deepEqual(await entries(root), []);
});

test('direct cleanup removes storage and direct quarantine preserves ciphertext only', async () => {
  const root = await temporaryRoot();
  const operations = await createExploratoryV3NodePosixTransactionalSpoolOperations({
    cryptographicOperations,
    parentDirectory: root,
  });
  const store = await operations.createStore({});
  const encrypted = Uint8Array.from({ length: 32 }, (_, index) => 255 - index);
  await operations.writeStore({ bytes: encrypted, store });
  await operations.finishStore({ expectedByteLength: 32n, store });
  assert.equal(await operations.quarantineStore({ store }), true);
  const [namespaceName] = await entries(root);
  const quarantinePath = path.join(root, namespaceName, 'encrypted-quarantine');
  assert.deepEqual(Uint8Array.from(await fs.readFile(quarantinePath)), encrypted);
  assert.equal((await fs.stat(quarantinePath)).mode & 0o777, 0o600);

  const second = await operations.createStore({});
  await operations.writeStore({ bytes: Uint8Array.of(1), store: second });
  await operations.finishStore({ expectedByteLength: 1n, store: second });
  assert.equal(await operations.removeStore({ store: second }), true);
  assert.equal((await entries(root)).length, 1);
});

test('read-only reopen failure still permits deterministic ciphertext cleanup', async () => {
  const root = await temporaryRoot();
  const operations = await createExploratoryV3NodePosixTransactionalSpoolOperations({
    cryptographicOperations,
    parentDirectory: root,
  });
  const store = await operations.createStore({});
  await operations.writeStore({ bytes: Uint8Array.of(4, 5, 6), store });
  const originalOpen = fs.open;
  fs.open = async (candidate, flags, ...args) => {
    if (candidate.endsWith('/encrypted-spool')
      && flags === (constants.O_RDONLY | constants.O_NOFOLLOW)) {
      const error = new Error('injected read-only reopen failure');
      error.code = 'EIO';
      throw error;
    }
    return originalOpen(candidate, flags, ...args);
  };
  try {
    await assert.rejects(operations.finishStore({ expectedByteLength: 3n, store }));
  } finally { fs.open = originalOpen; }
  assert.equal(await operations.removeStore({ store }), true);
  assert.deepEqual(await entries(root), []);
});

test('reopen validation faults close the untransferred descriptor before cleanup', async () => {
  const root = await temporaryRoot();
  const operations = await createExploratoryV3NodePosixTransactionalSpoolOperations({
    cryptographicOperations,
    parentDirectory: root,
  });
  const store = await operations.createStore({});
  await operations.writeStore({ bytes: Uint8Array.of(7, 8, 9), store });
  const originalLstat = fs.lstat;
  const originalOpen = fs.open;
  let reopened;
  fs.open = async (candidate, flags, ...args) => {
    const handle = await originalOpen(candidate, flags, ...args);
    if (candidate.endsWith('/encrypted-spool')
      && flags === (constants.O_RDONLY | constants.O_NOFOLLOW)) reopened = handle;
    return handle;
  };
  fs.lstat = async (candidate, ...args) => {
    if (reopened !== undefined && candidate.endsWith('/encrypted-spool')) {
      const error = new Error('injected reopened-path validation failure');
      error.code = 'EIO';
      throw error;
    }
    return originalLstat(candidate, ...args);
  };
  try {
    await assert.rejects(operations.finishStore({ expectedByteLength: 3n, store }));
  } finally {
    fs.lstat = originalLstat;
    fs.open = originalOpen;
  }
  await assert.rejects(reopened.stat(), { code: 'EBADF' });
  assert.equal(await operations.removeStore({ store }), true);
  assert.deepEqual(await entries(root), []);
});

test('quarantine validation faults close the descriptor and retain ciphertext links', async () => {
  const root = await temporaryRoot();
  const operations = await createExploratoryV3NodePosixTransactionalSpoolOperations({
    cryptographicOperations,
    parentDirectory: root,
  });
  const store = await operations.createStore({});
  await operations.writeStore({ bytes: Uint8Array.of(10, 11, 12), store });
  assert.equal(await operations.finishStore({ expectedByteLength: 3n, store }), true);
  const originalLstat = fs.lstat;
  fs.lstat = async (candidate, ...args) => {
    if (candidate.endsWith('/encrypted-quarantine')) {
      const error = new Error('injected quarantine validation failure');
      error.code = 'EIO';
      throw error;
    }
    return originalLstat(candidate, ...args);
  };
  try { await assert.rejects(operations.quarantineStore({ store })); }
  finally { fs.lstat = originalLstat; }
  await assert.rejects(store.file.handle.stat(), { code: 'EBADF' });
  const namespacePath = path.dirname(store.file.path);
  assert.deepEqual((await fs.readdir(namespacePath)).sort(), [
    'encrypted-quarantine',
    'encrypted-spool',
  ]);
  assert.equal((await fs.stat(store.file.path)).nlink, 2);
});

test('pre-aborted work creates no namespace and symlink parents are rejected', async () => {
  const root = await temporaryRoot();
  const operations = await createExploratoryV3NodePosixTransactionalSpoolOperations({
    cryptographicOperations,
    parentDirectory: root,
  });
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(operations.createStore({ signal: controller.signal }), { name: 'AbortError' });
  assert.deepEqual(await entries(root), []);

  const real = path.join(root, 'real');
  const alias = path.join(root, 'alias');
  await fs.mkdir(real, { mode: 0o700 });
  await fs.symlink(real, alias);
  await assert.rejects(createExploratoryV3NodePosixTransactionalSpoolOperations({
    cryptographicOperations,
    parentDirectory: alias,
  }));
});
