// Dedicated disabled V3 lane. This does not dispatch from, migrate, or enable V2.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createExploratoryV3NodeRecoveryProvider } from '../src/core/cli/lib/v3-node-recovery-provider.js';
import { loadExploratoryV3PosixAdapter, readExploratoryV3File, createExploratoryV3SingleEntryPublication,
  publishExploratoryV3File } from '../src/core/cli/lib/v3-node-file-transaction.js';
import { createExploratoryV3ArchiveKit, createExploratoryV3CustodianKit,
  createExploratoryV3TransparentKit } from '../src/core/cli/lib/v3-node-kit-transaction.js';
import { exploratoryV3AdapterEnvironment } from '../src/core/cli/lib/v3-platform-tuples.js';
import { createExploratoryV3DiscardPublication, recoverExploratoryV3Kit,
  V3_KIT_CAPSULE_MAXIMUM_BYTES } from '../src/core/cli/lib/v3-node-kit-recovery.js';
import { rotateExploratoryV3Capsule } from '../src/core/cli/lib/v3-node-kit-rotation.js';
import { checkExploratoryV3PreservedReader } from '../src/core/cli/lib/v3-offline-reader.js';
import { assertExploratoryV3BackupSecret, encryptExploratoryV3SeedKeyForBackup,
  provisionExploratoryV3ExternalRecipientKey, selectExploratoryV3Pkcs8BackupPlan,
  V3_EXTERNAL_RECIPIENT_KEY_MAXIMUM_COUNT, withExploratoryV3ExternalRecipientKey,
  withExploratoryV3ExternalRecipientKeys } from '../src/core/cli/lib/v3-pkcs8-backup.js';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { classifyExploratoryV3Artifact } from '../src/core/crypto/v3/artifact-classification.js';
import { compareV3TypedReferences, validateV3TypedReference } from '../src/core/crypto/v3/digest-profile.js';
import { decodeV3CanonicalJson } from '../src/core/crypto/v3/format/canonical-json.js';
import { V3_M2_ERROR_CODES } from '../src/core/crypto/v3/m2/common.js';
import { deriveExploratoryV3RecipientPublicKeyReference, V3_QVCS_LOCAL_MAXIMUM_BYTES } from '../src/core/crypto/v3/m2/qvcs.js';
import { importExploratoryV3RecoveryIntent } from '../src/core/crypto/v3/m2/recovery-intent.js';
import { assertExploratoryV3PrivateEntryMetadata } from '../src/core/crypto/v3/m2/qvrp.js';
import { fingerprintExploratoryV3PublicKeyReference } from '../src/core/cli/lib/v3-key-fingerprint.js';
import { V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES } from '../src/core/crypto/v3/create-archive.js';
import { V3_EXTERNAL_BACKUP_BYTES, validateExploratoryV3ExternalBackup } from '../src/core/crypto/v3/recipient-keys/external-backup.js';
import { decodeExploratoryV3RecipientPublicKeySpki, V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES } from '../src/core/crypto/v3/recipient-keys/public-key-wrapper.js';

const self = fileURLToPath(import.meta.url);
const root = path.dirname(self);
const controller = new AbortController();
process.on('SIGINT', () => controller.abort());
process.on('SIGTERM', () => controller.abort());
const signal = controller.signal;
const DISABLED = { status: 'exploratory-disabled', conformingBytesEnabled: false, productionEligible: false };
const FIELDS = {
  create: ['acknowledgeIndependentRetention', 'capsuleDirectory', 'keyBackup', 'keyBackupOutput', 'keyRef', 'pinOutputs', 'source'],
  'create-custodian': ['acknowledgeIndependentRetention', 'capsuleDirectory', 'pinOutputs', 'publicKeys', 'source'],
  'create-transparent': ['acknowledgeIndependentRetention', 'capsuleDirectory', 'pinOutputs', 'source'],
  inspect: ['artifacts'],
  'provision-key': ['keyBackupOutput'],
  recover: ['capsules', 'intent', 'keyBackup', 'keyRef', 'output'],
  rotate: ['capsule', 'intent', 'keyBackup', 'keyRef', 'newPublicKey', 'output'],
  verify: ['capsules', 'intent', 'keyBackup', 'keyRef'],
};
// Named failures state only facts about this machine, the operator's own
// configuration and the explicit inputs by role or position. Whatever depends on
// a key, a capsule's content or authentication stays one coarse class.
const stage = async (error, detail, work) => {
  try { return await work(); } catch { throw Object.assign(new Error(error), { reader: { error, ...detail } }); }
};
const readFd = async (fd, length) => {
  const stream = fs.createReadStream(null, { fd, autoClose: true, highWaterMark: length + 1, signal });
  const chunks = [];
  let count = 0;
  const timer = setTimeout(() => stream.destroy(new Error('input timeout')), 30_000);
  try {
    for await (const chunk of stream) {
      chunks.push(chunk); count += chunk.length;
      if (count > length) throw new Error('input bound exceeded');
    }
    const bytes = Buffer.concat(chunks);
    if (count !== length) { bytes.fill(0); throw new Error('exact input length required'); }
    return bytes;
  } finally { clearTimeout(timer); stream.destroy(); for (const bytes of chunks) bytes.fill(0); }
};
// One secret per key, each 64 lowercase hexadecimal characters and one LF, in the order of the keys.
const readSecrets = async (count) => {
  const bytes = await readFd(3, 65 * count);
  const secrets = [];
  try {
    for (let index = 0; index < count; index += 1) {
      const line = bytes.subarray(index * 65, (index + 1) * 65);
      if (line[64] !== 10) throw new Error('64 hexadecimal characters and LF required on fd 3 for every key');
      const secret = Uint8Array.from(line.subarray(0, 64));
      secrets.push(secret);
      assertExploratoryV3BackupSecret(secret);
    }
    return secrets;
  } catch (error) { for (const secret of secrets) secret.fill(0); throw error; } finally { bytes.fill(0); }
};
const readSecret = async () => (await readSecrets(1))[0];
const complete = (o) => o.visibility === 'committed' && o.pathConfirmed
  && o.durability === 'full-sync-confirmed' && o.cleanup === 'complete';
let passphrase, passphrases = [], publication, capsuleStatus, environment;
const keyContainers = [];
try {
  const command = process.argv[2];
  // `internal-export` is the child of a protected-key export: it needs neither the
  // provider nor the file adapter, and runs under the seed-only configuration.
  const child = command === 'internal-export';
  const provider = child ? undefined : await stage('unsupported-environment', { component: 'runtime' },
    () => createExploratoryV3NodeRecoveryProvider({ signal }));
  const adapter = child ? undefined : await stage('unsupported-environment', { component: 'file-adapter' }, () => {
    const loaded = loadExploratoryV3PosixAdapter(path.join(root, 'v3-posix.node'));
    environment = exploratoryV3AdapterEnvironment(loaded);
    return loaded;
  });
  // The OS build is a fact about this machine. Only recovery commands may run on an
  // unqualified one, and only when the invocation's own configuration acknowledges it.
  const refuseBuild = () => { throw Object.assign(new Error('os-build'), { reader: {
    error: 'unsupported-environment', component: 'os-build', osBuild: adapter.osBuild } }); };
  if (environment === 'unqualified' && ['probe', 'provision-key', 'create', 'create-custodian', 'create-transparent', 'rotate'].includes(command)) refuseBuild();
  const backupPlan = child ? undefined : await stage('unsupported-environment', { component: 'runtime-config' },
    () => selectExploratoryV3Pkcs8BackupPlan({ script: self, config: path.join(root, 'qv-openssl.cnf'), signal }));
  if (command === 'probe' && process.argv.length === 3) {
    console.log('qv-exploratory-offline-reader-ready');
  } else if (child && process.argv.length === 3) {
    // Seed wrapper on stdin, secret on fd 3, protected key on stdout.
    passphrase = await readSecret();
    const wrapper = await readFd(0, 86);
    try { process.stdout.write(encryptExploratoryV3SeedKeyForBackup({ privateKeyDer: wrapper, secret: passphrase })); }
    finally { wrapper.fill(0); }
  } else {
    const config = await stage('invalid-configuration', {}, () => {
      if (!Object.hasOwn(FIELDS, command) || process.argv.length !== 4) throw new Error();
      const { value } = decodeV3CanonicalJson(readExploratoryV3File({ adapter,
        filePath: process.argv[3], maximum: 16384 }), { maximumBytes: 16384 });
      // verify may take one capsule: a custodian confirming that their own key opens it.
      const bounds = { inspect: [1, 16], recover: [2, 6], verify: [1, 6] }[command];
      const list = value.artifacts ?? value.capsules;
      if (command === 'create-custodian' && (!Array.isArray(value.publicKeys) || value.publicKeys.length !== 3)) throw new Error();
      // Optional members, never defaulted: recovery commands may carry the per-invocation acknowledgement, and creation
      // may carry the private entry name and media type, which must then be given together.
      const creating = ['create', 'create-custodian', 'create-transparent'].includes(command);
      const optional = new Set(bounds ? ['acknowledgeUnqualifiedEnvironment'] : creating ? ['logicalName', 'mediaType'] : []);
      const present = Object.keys(value).filter((key) => optional.has(key));
      if (Object.hasOwn(value, 'acknowledgeUnqualifiedEnvironment') && optional.has('acknowledgeUnqualifiedEnvironment')
        && typeof value.acknowledgeUnqualifiedEnvironment !== 'boolean') throw new Error();
      if (creating && present.length > 0) {
        if (present.length !== 2) throw new Error();
        assertExploratoryV3PrivateEntryMetadata({ logicalName: value.logicalName, mediaType: value.mediaType });
      }
      if (Object.keys(value).filter((key) => !optional.has(key)).sort().join() !== FIELDS[command].join() || (bounds
        && (!Array.isArray(list) || list.length < bounds[0] || list.length > bounds[1]))) throw new Error();
      return value;
    });
    if (environment === 'unqualified' && config.acknowledgeUnqualifiedEnvironment !== true) refuseBuild();
    const readInput = (filePath, name, maximum, parse = (bytes) => bytes) => stage('input-unusable', { input: name },
      () => parse(readExploratoryV3File({ adapter, filePath, maximum })));
    const input = (name, maximum, parse) => readInput(config[name], name, maximum, parse);
    const reference = (bytes) => {
      const value = validateV3TypedReference(decodeV3CanonicalJson(bytes, { maximumBytes: 4096 }).value);
      if (value.objectType !== 'public-key') throw new Error();
      return value;
    };
    const publish = (kind, outputPath, bytes) => {
      try { return { kind, ...publishExploratoryV3File({ adapter, outputPath, bytes, signal }) }; } catch (error) {
        return { kind, ...(error.publication ?? { outputPath, visibility: 'not-committed',
          durability: 'not-requested', cleanup: 'not-needed', pathConfirmed: false }) };
      }
    };
    let result, ok = true;
    const privateMetadata = Object.hasOwn(config, 'logicalName')
      ? { logicalName: config.logicalName, mediaType: config.mediaType } : undefined;
    if (command === 'inspect') {
      // Outer grammar only, by the operator's own positions: no key, no opening.
      result = { ...DISABLED, environment, artifacts: config.artifacts.map((filePath) => {
        try {
          const { conformingBytesEnabled, operationallyEnabled, plaintextReleaseEnabled, productionEligible,
            releaseEligible, status, ...facts } = classifyExploratoryV3Artifact({ signal,
            bytes: readExploratoryV3File({ adapter, filePath, maximum: V3_QVCS_LOCAL_MAXIMUM_BYTES }) });
          return facts;
        } catch { return { kind: 'unreadable' }; }
      }) };
    } else if (command === 'provision-key') {
      passphrase = await stage('secret-input-invalid', {}, readSecret);
      const { backup, publicKeyRef, publicKeySpki } = await provisionExploratoryV3ExternalRecipientKey({ plan: backupPlan,
        passphrase, provider, signal });
      const referencePath = `${config.keyBackupOutput}.public-ref.json`, publicKeyPath = `${config.keyBackupOutput}.public-key.der`;
      const outputs = [publish('protected-key', config.keyBackupOutput, backup)];
      backup.fill(0);
      // The public key is what a creator needs to seal a capsule to this custodian; it is not secret.
      for (const [kind, filePath, bytes] of [['public-key-reference', referencePath, canonicalizeJsonToBytes(publicKeyRef)],
        ['public-key', publicKeyPath, publicKeySpki]]) {
        if (complete(outputs.at(-1))) outputs.push(publish(kind, filePath, bytes));
      }
      // Provisioned only when the bytes actually written reopen under the secret and the public key is the
      // one the reference names. Visible files stay reported as committed even when this readback fails.
      ok = false;
      if (outputs.length === 3 && complete(outputs[2])) {
        try {
          const claimedPublicKeyRef = reference(readExploratoryV3File({ adapter, filePath: referencePath, maximum: 4096 }));
          const derived = deriveExploratoryV3RecipientPublicKeyReference({ digestProvider: provider.digestProvider, signal,
            publicKey: decodeExploratoryV3RecipientPublicKeySpki(readExploratoryV3File({ adapter, filePath: publicKeyPath,
              maximum: V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES })) });
          ok = compareV3TypedReferences(derived, claimedPublicKeyRef)
            && await withExploratoryV3ExternalRecipientKey({ plan: backupPlan, provider, passphrase, signal,
              backup: readExploratoryV3File({ adapter, filePath: config.keyBackupOutput, maximum: V3_EXTERNAL_BACKUP_BYTES }),
              claimedPublicKeyRef, consume: () => true }) === true;
        } catch { ok = false; }
      }
      result = { ...DISABLED, environment, keyProvisioned: ok,
        ...(ok ? { fingerprint: fingerprintExploratoryV3PublicKeyReference(publicKeyRef) } : {}), outputs };
    } else if (command === 'rotate') {
      // The capsule's own custodian reseals it to a new key. The pin anchors the capsule first; the old carrier is
      // only read, and the new one is a no-replace file.
      const intent = await input('intent', 4096, (bytes) => importExploratoryV3RecoveryIntent(bytes, { signal }));
      const backup = await input('keyBackup', V3_EXTERNAL_BACKUP_BYTES, (bytes) => { validateExploratoryV3ExternalBackup(bytes); return bytes; });
      keyContainers.push(backup);
      const keyRef = await input('keyRef', 4096, reference);
      const newRecipient = await input('newPublicKey', V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES, (spki) => {
        const publicKey = decodeExploratoryV3RecipientPublicKeySpki(spki);
        const ref = deriveExploratoryV3RecipientPublicKeyReference({ publicKey, digestProvider: provider.digestProvider, signal });
        if (ref.digestValue === keyRef.digestValue) throw new Error('rotation to the same key');
        return { publicKey };
      });
      (await input('capsule', V3_KIT_CAPSULE_MAXIMUM_BYTES)).fill(0);
      passphrase = await stage('secret-input-invalid', {}, readSecret);
      result = { ...DISABLED, environment, ...await rotateExploratoryV3Capsule({ adapter, provider, backupPlan, capsulePath: config.capsule,
        backup, passphrase, claimedPublicKeyRef: keyRef, expectedCohortRef: intent.expectedCohortRef, newRecipient,
        outputPath: config.output, signal }) };
      ok = result.rotated === true;
    } else if (command === 'create-transparent') {
      // The explicit second choice: no key, no secret; custody of the capsule files is the only protection.
      const source = await input('source', V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES);
      try {
        result = await createExploratoryV3TransparentKit({ sourceBytes: source, provider, adapter, signal, privateMetadata,
          capsuleDirectory: config.capsuleDirectory, pinPaths: config.pinOutputs,
          acknowledgeIndependentRetention: config.acknowledgeIndependentRetention,
          preservedReader: await checkExploratoryV3PreservedReader(root) });
      } finally { source.fill(0); }
      result = { ...result, environment };
      ok = result.kitComplete === true;
    } else if (command === 'create-custodian') {
      // The creator holds no opening key: it takes each custodian's public key and no secret.
      const source = await input('source', V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES);
      try {
        const recipients = [];
        for (const filePath of config.publicKeys) {
          recipients.push(await readInput(filePath, 'publicKeys', V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES, (spki) => {
            const publicKey = decodeExploratoryV3RecipientPublicKeySpki(spki);
            return { publicKey, publicKeyRef: deriveExploratoryV3RecipientPublicKeyReference({ publicKey,
              digestProvider: provider.digestProvider, signal }) };
          }));
        }
        await stage('input-unusable', { input: 'publicKeys' }, () => {
          if (new Set(recipients.map(({ publicKeyRef }) => publicKeyRef.digestValue)).size !== recipients.length) throw new Error();
        });
        result = await createExploratoryV3CustodianKit({ sourceBytes: source, recipients, provider, adapter, signal, privateMetadata,
          capsuleDirectory: config.capsuleDirectory, pinPaths: config.pinOutputs,
          acknowledgeIndependentRetention: config.acknowledgeIndependentRetention,
          preservedReader: await checkExploratoryV3PreservedReader(root) });
      } finally { source.fill(0); }
      result = { ...result, environment };
      ok = result.kitDelivered === true;
    } else {
      // The pin is selected and snapshotted before any carrier or key is opened.
      const intent = command === 'create' ? undefined
        : await input('intent', 4096, (bytes) => importExploratoryV3RecoveryIntent(bytes, { signal }));
      // recover and verify take one key per custodian present, each with its own secret, in this order.
      const asList = (value) => (Array.isArray(value) ? value : [value]);
      const keyPaths = command === 'create' ? [config.keyBackup] : asList(config.keyBackup);
      const refPaths = command === 'create' ? [config.keyRef] : asList(config.keyRef);
      await stage('invalid-configuration', {}, () => {
        if (keyPaths.length < (command === 'create' ? 1 : 0) || keyPaths.length > V3_EXTERNAL_RECIPIENT_KEY_MAXIMUM_COUNT
          || keyPaths.length !== refPaths.length || (command === 'create' && keyPaths.length !== 1)) throw new Error();
      });
      const backups = [], keyRefs = [];
      for (const filePath of keyPaths) {
        const backup = await readInput(filePath, 'keyBackup', V3_EXTERNAL_BACKUP_BYTES, (bytes) => { validateExploratoryV3ExternalBackup(bytes); return bytes; });
        backups.push(backup); keyContainers.push(backup);
      }
      for (const filePath of refPaths) keyRefs.push(await readInput(filePath, 'keyRef', 4096, reference));
      await stage('input-unusable', { input: 'keyRef' }, () => {
        if (new Set(keyRefs.map((ref) => ref.digestValue)).size !== keyRefs.length) throw new Error();
      });
      if (command === 'create') {
        const source = await input('source', V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES);
        passphrase = await stage('secret-input-invalid', {}, readSecret);
        try {
          result = await createExploratoryV3ArchiveKit({ sourceBytes: source, recipientBackup: backups[0],
            recipientRef: keyRefs[0], passphrase, provider, backupPlan, adapter, signal, privateMetadata,
            capsuleDirectory: config.capsuleDirectory, pinPaths: config.pinOutputs, keyBackupPath: config.keyBackupOutput,
            acknowledgeIndependentRetention: config.acknowledgeIndependentRetention,
            preservedReader: await checkExploratoryV3PreservedReader(root) });
        } finally { source.fill(0); }
        result = { ...result, environment };
        ok = result.kitComplete === true;
      } else {
        const files = config.capsules.map((filePath) => {
          try { return readExploratoryV3File({ adapter, filePath, maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES }); } catch { return null; }
        });
        const capsules = files.filter((bytes) => bytes !== null), report = {};
        capsuleStatus = () => { let next = 0; return files.map((bytes) => bytes === null ? 'unreadable'
          : report.inputs?.[next++] ?? 'not-evaluated'); };
        await stage('input-unusable', { input: 'capsules' }, () => {
          if (capsules.length < (command === 'recover' ? 2 : 1)) throw new Error();
          // A sealed and a transparent capsule are never recovered together.
          if (new Set(capsules.map((bytes) => classifyExploratoryV3Artifact({ bytes, signal }).carrier).filter(Boolean)).size > 1) throw new Error();
        });
        publication = command === 'recover'
          ? createExploratoryV3SingleEntryPublication({ adapter, outputPath: config.output })
          : createExploratoryV3DiscardPublication();
        // No keys is the transparent case: nothing to read on fd 3, and sealed capsules then simply report locked.
        passphrases = backups.length === 0 ? [] : await stage('secret-input-invalid', {}, () => readSecrets(backups.length));
        const attempt = (candidates) => recoverExploratoryV3Kit({ provider, candidates, capsules, recoveryIntent: intent,
          publication: publication.operations, excludeUnopened: true, report, signal });
        try {
          if (backups.length === 0) await attempt([]);
          else {
            await withExploratoryV3ExternalRecipientKeys({ plan: backupPlan, provider, signal, consume: attempt,
              keys: backups.map((backup, index) => ({ backup, passphrase: passphrases[index], claimedPublicKeyRef: keyRefs[index] })) });
          }
        } finally { for (const bytes of capsules) bytes.fill(0); }
        result = command === 'recover'
          ? { ...DISABLED, environment, publication: publication.outcome(), inputs: capsuleStatus(), kitComplete: null }
          : { ...DISABLED, environment, recoverable: publication.complete, inputs: capsuleStatus() };
        ok = command === 'recover' ? result.publication.visibility === 'committed' : result.recoverable;
      }
    }
    console.log(JSON.stringify(result));
    if (!ok) process.exitCode = 1;
  }
} catch (error) {
  // Hidden per-key, capsule-content, filename and authentication failures are not diagnostics.
  console.log(JSON.stringify({ status: 'exploratory-disabled', environment, ...(signal.aborted ? { error: 'cancelled' }
    : error?.reader ?? { error: error?.code === V3_M2_ERROR_CODES.UNANCHORED ? 'unanchored' : 'locked-or-incomplete' }),
  inputs: capsuleStatus?.(), kitComplete: false, recoverable: false,
  publication: publication?.outcome?.() ?? { visibility: 'not-committed' } }));
  process.exitCode = 1;
} finally { passphrase?.fill(0); for (const secret of passphrases) secret.fill(0); for (const container of keyContainers) container.fill(0); }
