// V3 product commands run from the self-contained launcher.
import { auditExploratoryV3Kit, auditExploratoryV3LargeKit, V3_KIT_AUDIT_MAXIMUM_INPUTS } from '../src/core/cli/lib/v3-node-kit-audit.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertExploratoryV3NodeRuntime, createExploratoryV3NodeAuditDigestProvider, createExploratoryV3NodeRecoveryProvider } from '../src/core/cli/lib/v3-node-recovery-provider.js';
import { loadExploratoryV3PosixAdapter, readExploratoryV3File, createExploratoryV3SingleEntryPublication,
  V3_FILE_NAMESPACE, publishExploratoryV3File, inspectExploratoryV3FileOrphan, createExploratoryV3FileSpoolOperations,
  preflightLargeRecoveryDisk } from '../src/core/cli/lib/v3-node-file-transaction.js';
import { createExploratoryV3ArchiveKit, createExploratoryV3CustodianKit,
  createExploratoryV3TransparentKit } from '../src/core/cli/lib/v3-node-kit-transaction.js';
import { exploratoryV3AdapterEnvironment } from '../src/core/cli/lib/v3-platform-tuples.js';
import { createExploratoryV3DiscardPublication, recoverExploratoryV3Kit,
  V3_KIT_CAPSULE_MAXIMUM_BYTES, V3_KIT_PADDING_FLOOR_MAXIMUM_CLASS, V3_KIT_RECOVERY_MAXIMUM_INPUTS, v3KitNeedsFileSpool } from '../src/core/cli/lib/v3-node-kit-recovery.js';
import { withV3KitRecoveryFiles } from '../src/core/cli/lib/v3-node-kit-inputs.js';
import { rotateExploratoryV3Capsule } from '../src/core/cli/lib/v3-node-kit-rotation.js';
import { checkExploratoryV3PreservedReader, verifyV3ReaderInventory } from '../src/core/cli/lib/v3-offline-reader.js';
import { protectedBackupSha3_512, provisionExploratoryV3ExternalRecipientKey,
  V3_EXTERNAL_RECIPIENT_KEY_MAXIMUM_COUNT, V3_LARGE_EXTERNAL_RECIPIENT_KEY_MAXIMUM_COUNT, withExploratoryV3ExternalRecipientKey,
  withExploratoryV3ExternalRecipientKeys } from '../src/core/cli/lib/v3-pkcs8-backup.js';
import { readV3BackupSecrets } from '../src/core/cli/lib/v3-secret-input.js';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { classifyExploratoryV3Artifact } from '../src/core/crypto/v3/artifact-classification.js';
import { compareV3TypedReferences, validateV3TypedReference } from '../src/core/crypto/v3/digest-profile.js';
import { decodeV3CanonicalJson } from '../src/core/crypto/v3/format/canonical-json.js';
import { V3_M2_ERROR_CODES } from '../src/core/crypto/v3/m2/common.js';
import { deriveExploratoryV3RecipientPublicKeyReference, V3_QVCS_LOCAL_MAXIMUM_BYTES } from '../src/core/crypto/v3/m2/qvcs.js';
import { importExploratoryV3RecoveryIntent } from '../src/core/crypto/v3/m2/recovery-intent.js';
import { assertExploratoryV3PrivateEntryMetadata } from '../src/core/crypto/v3/m2/qvrp.js';
import { fingerprintExploratoryV3PublicKeyReference } from '../src/core/cli/lib/v3-key-fingerprint.js';
import { createV3StreamedKit, createV3StreamedTransparentKit } from '../src/core/cli/lib/v3-node-streamed-transparent-kit.js';
import { V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES } from '../src/core/crypto/v3/m2/qvrp.js';
import { captureV3KitCreationSource, captureV3KitCreationSources, openV3CreatorSourceFile } from '../src/core/cli/lib/v3-node-creator-source.js';
import { V3_PINNED_TRANSPARENT_PROFILES, V3_PERSONAL_INVENTORY_PROFILE_ID, V3_PERSONAL_MULTI_ENTRY_PROFILE_ID, V3_PERSONAL_THRESHOLD_PROFILE_ID } from '../src/core/crypto/v3/archive-objects/archive-state.js';
import { publishPersonalReshare, verifyPersonalReshareReceipt, RESHARE_RECEIPT_MAXIMUM_BYTES, readPersonalReshareSigningKey } from '../src/core/cli/lib/v3-node-kit-reshare.js';
import { assertV3PaddingFloorClass, exploratoryV3PersonalGeometry, personalThresholdGeometry, reshareGeometry } from '../src/core/crypto/v3/create-archive.js';
import { planV3PrivateDirectory, createV3DirectoryPublication, inspectV3DirectoryOrphan, V3_TREE_NAMESPACE } from '../src/core/cli/lib/v3-node-directory-publication.js';
import { V3_EXTERNAL_BACKUP_BYTES, validateExploratoryV3ExternalBackup } from '../src/core/crypto/v3/recipient-keys/external-backup.js';
import { decodeExploratoryV3RecipientPublicKeySpki, V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES } from '../src/core/crypto/v3/recipient-keys/public-key-wrapper.js';

const self = fileURLToPath(import.meta.url);
const root = path.dirname(self);
const controller = new AbortController();
for (const name of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT', 'SIGTSTP']) process.on(name, () => controller.abort());
const signal = controller.signal;
const DISABLED = { status: 'exploratory-disabled', conformingBytesEnabled: false, productionEligible: false };
const FIELDS = {
  audit: ['capsules'],
  'clean-orphan': ['directory', 'namespace'],
  create: ['acknowledgeIndependentRetention', 'capsuleDirectory', 'keyBackup', 'keyBackupOutput', 'keyRef', 'pinOutputs', 'source'],
  'create-custodian': ['acknowledgeIndependentRetention', 'capsuleDirectories', 'pinOutputs', 'publicKeys', 'source'],
  'create-threshold': ['acknowledgeIndependentRetention', 'capsuleDirectories', 'pinOutputs', 'source', 'threshold'],
  'create-transparent': ['acknowledgeIndependentRetention', 'capsuleDirectory', 'pinOutputs', 'source'],
  inspect: ['artifacts'],
  reshare: ['acknowledgeIndependentRetention', 'capsuleDirectories', 'capsules', 'intent', 'ownerPublicKey', 'pinOutputs', 'receiptOutput', 'threshold'],
  'check-reshare': ['intent', 'ownerPublicKey', 'receipt', 'successorIntent'],
  'provision-key': ['keyBackupOutput'],
  restore: ['capsules', 'intent', 'keyBackup', 'keyRef', 'output'],
  rotate: ['capsule', 'intent', 'keyBackup', 'keyRef', 'newPublicKey', 'output'],
  verify: ['capsules', 'intent', 'keyBackup', 'keyRef'],
};
// Named failures state only facts about this machine, the operator's own
// configuration and the explicit inputs by role or position. Whatever depends on
// a key, a capsule's content or authentication stays one coarse class.
const stage = async (error, detail, work) => {
  try { return await work(); } catch { throw Object.assign(new Error(error), { reader: { error, ...detail } }); }
};
const custodyModes = { 'owner-key': 'create', 'distinct-custodian': 'create-custodian', transparent: 'create-transparent' };
const verbs = ['provision-key', 'create', 'inspect', 'audit', 'verify', 'restore', 'rotate', 'reshare', 'check-reshare', 'clean-orphan'];
function invocation(args) {
  const [verb, option, mode, config] = args;
  if ((args.length === 1 && verb === '--help')
      || (args.length === 2 && [...verbs, 'version', 'probe'].includes(verb) && option === '--help')) {
    return { command: 'help' };
  }
  if (args.length === 1 && ['version', 'probe'].includes(verb)) return { command: verb };
  if (args.length === 3 && verb === 'probe' && option === '--profile' && mode === 'transparent') {
    return { command: 'probe', profile: 'transparent' };
  }
  if (!verbs.includes(verb)) throw new Error();
  if (args.length === 2 && path.isAbsolute(option)) return { command: verb, configPath: option };
  if (verb === 'create' && option === '--profile' && mode === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID) {
    if (args.length === 4 && path.isAbsolute(config)) return { command: 'create', profile: mode, configPath: config };
    if (args.length === 6 && config === '--custody' && Object.hasOwn(custodyModes, args[4]) && path.isAbsolute(args[5])) {
      return { command: custodyModes[args[4]], profile: mode, configPath: args[5] };
    }
    throw new Error();
  }
  if (verb === 'create' && args.length === 4 && option === '--profile'
    && [V3_PERSONAL_THRESHOLD_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID].includes(mode) && path.isAbsolute(config)) return { command: 'create-threshold', profile: mode, configPath: config };
  if (verb === 'create' && args.length === 4 && option === '--custody' && Object.hasOwn(custodyModes, mode)
      && path.isAbsolute(config)) return { command: custodyModes[mode], configPath: config };
  throw new Error();
}
const complete = (o) => o.visibility === 'committed' && o.pathConfirmed
  && o.durability === 'full-sync-confirmed' && o.cleanup === 'complete';
let passphrase, passphrases = [], publication, capsuleStatus, environment;
const keyContainers = [];
async function run() {
  const { command, configPath, profile } = await stage('invalid-configuration', {}, () => invocation(process.argv.slice(2)));
  if (command === 'help') {
    console.log(JSON.stringify({ ...DISABLED, commands: [...verbs, 'version', 'probe'], usage: [
      'qv provision-key|inspect|audit|verify|restore|rotate|reshare|check-reshare|clean-orphan /absolute/config.json',
      'qv create [--custody owner-key|distinct-custodian|transparent] /absolute/config.json',
      `qv create --profile ${V3_PERSONAL_THRESHOLD_PROFILE_ID}|${V3_PERSONAL_INVENTORY_PROFILE_ID} /absolute/config.json`,
      `qv create --profile ${V3_PERSONAL_MULTI_ENTRY_PROFILE_ID} [--custody MODE] /absolute/config.json`,
      'qv version', 'qv probe [--profile transparent]',
    ], requiredFields: Object.fromEntries(verbs.map((verb) => [verb, verb === 'create'
      ? Object.fromEntries(Object.entries(custodyModes).map(([mode, id]) => [mode, FIELDS[id]])) : FIELDS[verb]])),
    custodyDefault: 'owner-key', secretInput: 'pipe on fd 3 or a hidden prompt on the controlling terminal' }));
    return;
  }
  // A runtime other than the exact Node/OpenSSL pair is named as such, before configuration, inputs or secret.
  await stage('unsupported-environment', { component: 'runtime' }, assertExploratoryV3NodeRuntime);
  const adapter = await stage('unsupported-environment', { component: 'file-adapter' }, () => {
    const loaded = loadExploratoryV3PosixAdapter(path.join(root, 'v3-posix.node'));
    environment = exploratoryV3AdapterEnvironment(loaded);
    return loaded;
  });
  const readSecrets = (count, admission) => readV3BackupSecrets(count, { admission, terminal: process.env.QV_SECRET_SOURCE === 'tty', signal, adapter });
  const readSecret = async () => (await readSecrets(1))[0];
  if (command === 'version') {
    const inventory = await stage('unsupported-environment', { component: 'reader-manifest' },
      () => verifyV3ReaderInventory(root));
    console.log(JSON.stringify({ ...DISABLED, version: QV_PRODUCT_VERSION, environment,
      readerManifestSha3_512: inventory.identity, node: process.version, openssl: process.versions.openssl,
      platform: process.platform, arch: process.arch, osBuild: adapter.osBuild, releaseEligible: false }));
    return;
  }
  // The OS build is a fact about this machine. Only recovery commands may run on an
  // unqualified one, and only when the invocation's own configuration acknowledges it.
  const refuseBuild = () => { throw Object.assign(new Error('os-build'), { reader: {
    error: 'unsupported-environment', component: 'os-build', osBuild: adapter.osBuild } }); };
  if (environment === 'unqualified' && !['inspect', 'audit', 'restore', 'verify', 'clean-orphan'].includes(command)) refuseBuild();
  if (command === 'probe') {
    await stage('unsupported-environment', { component: 'runtime' },
      () => createExploratoryV3NodeRecoveryProvider({ profile, signal }));
    console.log('qv-exploratory-offline-reader-ready');
  } else {
    const config = await stage('invalid-configuration', {}, () => {
      const { value } = decodeV3CanonicalJson(readExploratoryV3File({ adapter,
        filePath: configPath, maximum: 16384 }), { maximumBytes: 16384 });
      // verify may take one capsule: a custodian confirming that their own key opens it.
      const bounds = { inspect: [1, 16], audit: [1, V3_KIT_AUDIT_MAXIMUM_INPUTS], restore: [2, V3_KIT_RECOVERY_MAXIMUM_INPUTS], verify: [1, V3_KIT_RECOVERY_MAXIMUM_INPUTS] }[command];
      const list = value.artifacts ?? value.capsules;
      // A sealed creation takes `threshold` of n capsules: n custodian keys, or `capsuleCount` for the owner key.
      // Without a threshold the kit is 2-of-3.
      const custodians = value.publicKeys?.length;
      if (command === 'create-custodian' && (!Array.isArray(value.publicKeys) || !Array.isArray(value.capsuleDirectories)
        || value.capsuleDirectories.length !== custodians || (!Object.hasOwn(value, 'threshold') && custodians !== 3))) throw new Error();
      if (command === 'create' && Object.hasOwn(value, 'threshold') !== Object.hasOwn(value, 'capsuleCount')) throw new Error();
      if (['create', 'create-custodian'].includes(command) && Object.hasOwn(value, 'threshold')) {
        exploratoryV3PersonalGeometry({ threshold: value.threshold, capsules: value.capsuleCount ?? custodians });
      }
      // Optional members, never defaulted: recovery commands may carry the per-invocation acknowledgement, and creation
      // may carry the private entry name and media type, which must then be given together.
      const creating = ['create', 'create-custodian', 'create-transparent', 'create-threshold'].includes(command);
      const multiple = profile === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID;
      const fields = multiple ? FIELDS[command].map((name) => name === 'source' ? 'sources' : name) : FIELDS[command];
      const optional = new Set(bounds || command === 'clean-orphan' ? ['acknowledgeUnqualifiedEnvironment'] : creating && !multiple ? ['logicalName', 'mediaType'] : []);
      if (command === 'check-reshare') {
        optional.add('receiptSuiteId'); optional.add('ownerSlhPublicKey');
        if (Object.hasOwn(value, 'receiptSuiteId') || Object.hasOwn(value, 'ownerSlhPublicKey')) {
          if (value.receiptSuiteId !== 'QV-QSIG-ML-DSA-87-SLH-DSA-SHA2-256s-PURE-v1'
            || typeof value.ownerSlhPublicKey !== 'string' || !path.isAbsolute(value.ownerSlhPublicKey)
            || path.normalize(value.ownerSlhPublicKey) !== value.ownerSlhPublicKey || value.ownerSlhPublicKey.includes('\0')) throw new Error();
        }
      }
      if (command === 'restore') optional.add('outputMode');
      if (command === 'audit' || command === 'restore' || command === 'verify' || (creating && !multiple)) {
        optional.add('resourceProfile');
        if (Object.hasOwn(value, 'resourceProfile')) {
          if (value.resourceProfile !== 'large') throw new Error();
          if (creating) exploratoryV3PersonalGeometry({ threshold: value.threshold ?? 2, capsules: value.capsuleCount ?? value.capsuleDirectories?.length ?? 3 });
        }
      }
      // audit may compare the capsules with an independently retained pin.
      if (command === 'audit') optional.add('intent');
      if (command === 'audit' && Object.hasOwn(value, 'intent') && !(typeof value.intent === 'string'
        && path.isAbsolute(value.intent) && path.normalize(value.intent) === value.intent && !value.intent.includes('\0'))) throw new Error();
      if (Object.hasOwn(value, 'outputMode') && value.outputMode !== 'directory') throw new Error();
      // A sealed creation may raise every carrier to a padding class, so that archives of different sizes look alike.
      if (command === 'create' || command === 'create-custodian') { optional.add('paddingFloorClassId'); optional.add('threshold'); }
      if (command === 'create') optional.add('capsuleCount');
      if (Object.hasOwn(value, 'paddingFloorClassId') && optional.has('paddingFloorClassId')) {
        assertV3PaddingFloorClass(value.paddingFloorClassId);
        if (value.paddingFloorClassId > V3_KIT_PADDING_FLOOR_MAXIMUM_CLASS) throw new Error();
      }
      const present = ['logicalName', 'mediaType'].filter((key) => Object.hasOwn(value, key) && optional.has(key));
      if (Object.hasOwn(value, 'acknowledgeUnqualifiedEnvironment') && optional.has('acknowledgeUnqualifiedEnvironment')
        && typeof value.acknowledgeUnqualifiedEnvironment !== 'boolean') throw new Error();
      if (creating && present.length > 0) {
        if (present.length !== 2) throw new Error();
        assertExploratoryV3PrivateEntryMetadata({ logicalName: value.logicalName, mediaType: value.mediaType });
      }
      if (Object.keys(value).filter((key) => !optional.has(key)).length !== fields.length
        || !fields.every((key) => Object.hasOwn(value, key)) || (bounds
        && (!Array.isArray(list) || list.length < bounds[0] || list.length > bounds[1]))) throw new Error();
      const isPath = (value) => typeof value === 'string' && path.isAbsolute(value) && path.normalize(value) === value
        && !value.includes('\0');
      const paths = (value) => Array.isArray(value) && value.every(isPath);
      if (command === 'reshare') {
        if (!Array.isArray(value.capsules) || value.capsules.length < 2 || value.capsules.length > V3_KIT_RECOVERY_MAXIMUM_INPUTS
          || !Array.isArray(value.pinOutputs) || value.pinOutputs.length !== 2) throw new Error();
        reshareGeometry(value.threshold, value.capsuleDirectories?.length);
      }
      if (command === 'create-threshold') {
        personalThresholdGeometry({ profileId: profile, threshold: value.threshold, capsules: value.capsuleDirectories?.length });
      }
      for (const key of fields) {
        if (key === 'sources') {
          if (!Array.isArray(value.sources) || value.sources.length < 2 || value.sources.length > 16) throw new Error();
          for (const entry of value.sources) {
            if (!entry || Object.keys(entry).sort().join(',') !== 'logicalName,mediaType,source' || !isPath(entry.source)) throw new Error();
            assertExploratoryV3PrivateEntryMetadata({ logicalName: entry.logicalName, mediaType: entry.mediaType });
          }
        } else if (key === 'acknowledgeIndependentRetention') {
          if (value[key] !== true) throw new Error();
        } else if (['reshare', 'create-threshold'].includes(command) && key === 'threshold') {
          continue;
        } else if (key === 'namespace') {
          if (typeof value[key] !== 'string' || !(V3_FILE_NAMESPACE.test(value[key]) || V3_TREE_NAMESPACE.test(value[key]))) throw new Error();
        } else if (['artifacts', 'capsules', 'capsuleDirectories', 'pinOutputs', 'publicKeys'].includes(key)) {
          if (!paths(value[key])) throw new Error();
        } else if (['keyBackup', 'keyRef'].includes(key) && (command === 'verify' || command === 'restore')) {
          if (!isPath(value[key]) && !paths(value[key])) throw new Error();
        } else if (!isPath(value[key])) throw new Error();
      }
      if (creating && (value.pinOutputs.length !== 2 || new Set(value.pinOutputs).size !== 2)) throw new Error();
      if (command === 'verify' || command === 'restore') {
        const count = (item) => Array.isArray(item) ? item.length : 1;
        const maximum = value.resourceProfile === 'large' ? V3_LARGE_EXTERNAL_RECIPIENT_KEY_MAXIMUM_COUNT : V3_EXTERNAL_RECIPIENT_KEY_MAXIMUM_COUNT;
        if (count(value.keyBackup) !== count(value.keyRef) || count(value.keyBackup) > maximum) throw new Error();
      }
      return value;
    });
    const transparent = ['reshare', 'check-reshare', 'audit'].includes(command) || command === 'create-transparent' || command === 'create-threshold'
      || (['restore', 'verify'].includes(command)
        && Array.isArray(config.keyBackup) && config.keyBackup.length === 0);
    if (environment === 'unqualified' && config.acknowledgeUnqualifiedEnvironment !== true) refuseBuild();
    const recovery = command === 'restore' || command === 'verify';
    const recoveryPin = (recovery || ['rotate', 'reshare', 'check-reshare'].includes(command)
      || (command === 'audit' && Object.hasOwn(config, 'intent'))) ? await stage('input-unusable', { input: 'intent' }, () =>
      importExploratoryV3RecoveryIntent(readExploratoryV3File({ adapter, filePath: config.intent, maximum: 4096 }), { signal })) : null;
    const pinnedProfile = recoveryPin?.expectedArchiveStateProfileId !== undefined;
    if (command !== 'audit' && config.resourceProfile === 'large' && (config.outputMode === 'directory'
      || recoveryPin?.expectedArchiveStateProfileId === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID)) {
      throw Object.assign(new Error(), { reader: { error: 'invalid-configuration' } });
    }
    if (command === 'restore' && recoveryPin.expectedArchiveStateProfileId === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID
      && config.outputMode !== 'directory') throw new Error('multi-entry recovery requires directory output');
    if (pinnedProfile && (command === 'rotate' || (V3_PINNED_TRANSPARENT_PROFILES.includes(recoveryPin.expectedArchiveStateProfileId) && !transparent))) {
      throw new Error('unsupported command or custody for pinned profile');
    }
    const makeProvider = () => stage('unsupported-environment', { component: 'runtime' },
      () => createExploratoryV3NodeRecoveryProvider({ profile: transparent ? 'transparent' : 'sealed', signal }));
    let provider = recovery || ['inspect', 'check-reshare', 'clean-orphan'].includes(command) || config.resourceProfile === 'large'
      ? null : await makeProvider();
    const readInput = (filePath, name, maximum, parse = (bytes) => bytes) => stage('input-unusable', { input: name },
      () => parse(readExploratoryV3File({ adapter, filePath, maximum })));
    const input = (name, maximum, parse) => readInput(config[name], name, maximum, parse);
    const captureSource = () => stage('input-unusable', { input: 'source' },
      () => profile === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID ? captureV3KitCreationSources({ adapter, sources: config.sources, signal })
        : captureV3KitCreationSource({ adapter, filePath: config.source, signal }));
    const captureCreationSource = () => config.resourceProfile === 'large'
      ? stage('input-unusable', { input: 'source' }, () =>
        openV3CreatorSourceFile({ adapter, filePath: config.source, maximum: V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES, signal }))
      : captureSource();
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
    if (command === 'reshare' || command === 'check-reshare') {
      if (recoveryPin.expectedArchiveStateProfileId !== V3_PERSONAL_THRESHOLD_PROFILE_ID) throw new Error('unsupported predecessor');
      const ownerPublicKey = await input('ownerPublicKey', 4096);
      if (command === 'check-reshare') {
        const successorIntent = await input('successorIntent', 4096, importExploratoryV3RecoveryIntent);
        const receiptBytes = await input('receipt', RESHARE_RECEIPT_MAXIMUM_BYTES);
        const digestProvider = receiptBytes[0] === 0x7b ? undefined : (await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent', signal })).digestProvider;
        const ownerSlhPublicKey = config.ownerSlhPublicKey ? await input('ownerSlhPublicKey', 82) : null;
        result = { ...DISABLED, environment, continuityVerified: verifyPersonalReshareReceipt({ receiptBytes, digestProvider,
          receiptSuiteId: config.receiptSuiteId, ownerSlhPublicKey,
          ownerPublicKey, predecessorIntent: recoveryPin, successorIntent }) };
      } else {
        const preservedReader = await checkExploratoryV3PreservedReader(root, { profile: 'transparent' });
        const privateKey = await stage('secret-input-invalid', {}, () => readPersonalReshareSigningKey({ adapter, signal }));
        result = { ...DISABLED, environment, ...await publishPersonalReshare({ adapter, provider, preservedReader, config,
          recoveryIntent: recoveryPin, ownerPublicKey, privateKey, signal }) };
        ok = result.reshared === true;
      }
    } else if (command === 'audit') {
      // Keyless: transparent capsules are authenticated, never opened. Inputs are reported by position, cohorts by ordinal.
      const audit = config.resourceProfile === 'large'
        ? await auditExploratoryV3LargeKit({ adapter, paths: config.capsules, signal, recoveryIntent: recoveryPin,
          makeDigestProvider: () => stage('unsupported-environment', { component: 'runtime' }, () => createExploratoryV3NodeAuditDigestProvider({ signal })) })
          .catch(error => {
            if (error.code === V3_M2_ERROR_CODES.RESOURCE_LIMIT) throw Object.assign(error, { reader: { error: 'resource-limit' } });
            throw error;
          })
        : await auditExploratoryV3Kit({ count: config.capsules.length, signal,
          read: index => readExploratoryV3File({ adapter, filePath: config.capsules[index], maximum: V3_QVCS_LOCAL_MAXIMUM_BYTES }),
          recoveryIntent: recoveryPin, digestProvider: provider.digestProvider });
      result = { ...DISABLED, environment, ...audit };
    } else if (command === 'inspect') {
      // Outer grammar only, by the operator's own positions: no key, no opening.
      result = { ...DISABLED, environment, artifacts: config.artifacts.map((filePath) => {
        try {
          const { conformingBytesEnabled, operationallyEnabled, plaintextReleaseEnabled, productionEligible,
            releaseEligible, status, ...facts } = classifyExploratoryV3Artifact({ signal,
            bytes: readExploratoryV3File({ adapter, filePath, maximum: V3_QVCS_LOCAL_MAXIMUM_BYTES }) });
          return facts;
        } catch { return { kind: 'unreadable' }; }
      }) };
    } else if (command === 'clean-orphan') {
      // Removes the staging namespace a crashed publication left behind, which may hold recovered plaintext. It never
      // resumes or publishes, and refuses a locked (active) transaction, a symbolic link and any other name.
      const clean = V3_TREE_NAMESPACE.test(config.namespace) ? inspectV3DirectoryOrphan : inspectExploratoryV3FileOrphan;
      result = { ...DISABLED, environment, ...await stage('orphan-refused', {}, () => clean({
        adapter, directoryPath: config.directory, namespace: config.namespace })) };
    } else if (command === 'provision-key') {
      passphrase = await stage('secret-input-invalid', {}, readSecret);
      const { backup, publicKeyRef, publicKeySpki } = await provisionExploratoryV3ExternalRecipientKey({
        passphrase, provider, signal });
      const referencePath = `${config.keyBackupOutput}.public-ref.json`, publicKeyPath = `${config.keyBackupOutput}.public-key.der`;
      const keyBackupSha3_512 = protectedBackupSha3_512(backup);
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
          const writtenBackup = readExploratoryV3File({ adapter, filePath: config.keyBackupOutput, maximum: V3_EXTERNAL_BACKUP_BYTES });
          ok = protectedBackupSha3_512(writtenBackup) === keyBackupSha3_512
            && compareV3TypedReferences(publicKeyRef, claimedPublicKeyRef) && compareV3TypedReferences(derived, claimedPublicKeyRef)
            && await withExploratoryV3ExternalRecipientKey({ provider, passphrase, signal,
              backup: writtenBackup,
              claimedPublicKeyRef, consume: () => true }) === true;
        } catch { ok = false; }
      }
      result = { ...DISABLED, environment, keyProvisioned: ok,
        ...(ok ? { keyBackupSha3_512, fingerprint: fingerprintExploratoryV3PublicKeyReference(publicKeyRef) } : {}), outputs };
    } else if (command === 'rotate') {
      // The capsule's own custodian reseals it to a new key. The pin anchors the capsule first; the old carrier is
      // only read, and the new one is a no-replace file.
      const intent = recoveryPin;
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
      result = { ...DISABLED, environment, ...await rotateExploratoryV3Capsule({ adapter, provider, capsulePath: config.capsule,
        backup, passphrase, claimedPublicKeyRef: keyRef, expectedCohortRef: intent.expectedCohortRef, newRecipient,
        outputPath: config.output, signal }) };
      ok = result.rotated === true;
    } else if (command === 'create-transparent' || command === 'create-threshold') {
      // No recipient opening key; custody of the public capsule files protects the recovery secret and DEK.
      const large = config.resourceProfile === 'large';
      const source = await captureCreationSource();
      try {
        const options = { adapter, signal, privateMetadata, capsuleDirectory: config.capsuleDirectory, pinPaths: config.pinOutputs,
          personalThreshold: command === 'create-threshold' ? { profileId: profile, threshold: config.threshold,
            capsuleDirectories: config.capsuleDirectories } : undefined,
          acknowledgeIndependentRetention: config.acknowledgeIndependentRetention,
          preservedReader: await checkExploratoryV3PreservedReader(root, { profile: 'transparent' }) };
        result = large ? await createV3StreamedTransparentKit({ ...options, heldSource: source, makeProvider })
          : await createExploratoryV3TransparentKit({ ...options, sourceBytes: source.bytes, revalidateSource: source.revalidate,
            entryLayout: source.entryLayout, profileId: source.entryLayout ? profile : undefined, provider });
      } finally { source.close(); }
      result = { ...result, environment };
      ok = result.kitComplete === true;
    } else if (command === 'create-custodian') {
      // The creator holds no opening key: it takes each custodian's public key and no secret.
      const source = await captureCreationSource();
      async function loadRecipients(provider) {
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
        return recipients;
      }
      try {
        const options = { adapter, signal, privateMetadata, paddingFloorClassId: config.paddingFloorClassId,
          pinPaths: config.pinOutputs, acknowledgeIndependentRetention: config.acknowledgeIndependentRetention,
          preservedReader: await checkExploratoryV3PreservedReader(root) };
        result = config.resourceProfile === 'large' ? await createV3StreamedKit({ ...options, custody: 'distinct-custodian',
          heldSource: source, makeProvider, geometry: { threshold: config.threshold ?? 2, capsules: config.publicKeys.length },
          custodianKeys: { directories: config.capsuleDirectories, load: loadRecipients } })
          : await createExploratoryV3CustodianKit({ ...options, sourceBytes: source.bytes, revalidateSource: source.revalidate,
            entryLayout: source.entryLayout, profileId: source.entryLayout ? profile : undefined, recipients: await loadRecipients(provider), provider,
            geometry: config.threshold === undefined ? undefined : { threshold: config.threshold, capsules: config.publicKeys.length },
            capsuleDirectories: config.capsuleDirectories });
      } finally { source.close(); }
      result = { ...result, environment };
      ok = result.kitDelivered === true;
    } else {
      // The pin is selected and snapshotted before any carrier or key is opened.
      const intent = recoveryPin;
      // Restore and verify take one key per custodian present, each with its own secret, in this order.
      const asList = (value) => (Array.isArray(value) ? value : [value]);
      const keyPaths = command === 'create' ? [config.keyBackup] : asList(config.keyBackup);
      const refPaths = command === 'create' ? [config.keyRef] : asList(config.keyRef);
      const backups = [], keyRefs = [];
      async function loadKeyInputs() {
        for (const filePath of keyPaths) {
          const backup = await readInput(filePath, 'keyBackup', V3_EXTERNAL_BACKUP_BYTES, (bytes) => { validateExploratoryV3ExternalBackup(bytes); return bytes; });
          backups.push(backup); keyContainers.push(backup);
        }
        for (const filePath of refPaths) keyRefs.push(await readInput(filePath, 'keyRef', 4096, reference));
        await stage('input-unusable', { input: 'keyRef' }, () => {
          if (new Set(keyRefs.map((ref) => ref.digestValue)).size !== keyRefs.length) throw new Error();
        });
      }
      if (!recovery && config.resourceProfile !== 'large') await loadKeyInputs();
      if (command === 'create') {
        const source = await captureCreationSource();
        try {
          const options = { adapter, signal, privateMetadata, capsuleDirectory: config.capsuleDirectory,
            paddingFloorClassId: config.paddingFloorClassId, pinPaths: config.pinOutputs,
            acknowledgeIndependentRetention: config.acknowledgeIndependentRetention,
            preservedReader: await checkExploratoryV3PreservedReader(root) };
          if (config.resourceProfile === 'large') {
            result = await createV3StreamedKit({ ...options, custody: 'owner-key', heldSource: source, makeProvider,
              geometry: { threshold: config.threshold ?? 2, capsules: config.capsuleCount ?? 3 },
              ownerKey: { outputPath: config.keyBackupOutput, async load() {
                await loadKeyInputs();
                passphrase = await stage('secret-input-invalid', {}, readSecret);
                return { backup: backups[0], claimedPublicKeyRef: keyRefs[0], passphrase };
              } } });
          } else {
            passphrase = await stage('secret-input-invalid', {}, readSecret);
            result = await createExploratoryV3ArchiveKit({ ...options, sourceBytes: source.bytes, revalidateSource: source.revalidate,
              entryLayout: source.entryLayout, profileId: source.entryLayout ? profile : undefined,
              geometry: config.threshold === undefined ? undefined : { threshold: config.threshold, capsules: config.capsuleCount },
              recipientBackup: backups[0], recipientRef: keyRefs[0], passphrase, provider, keyBackupPath: config.keyBackupOutput });
          }
        } finally { source.close(); }
        result = { ...result, environment };
        ok = result.kitComplete === true;
      } else {
        let scratchDirectory, expectedParentIdentity;
        await withV3KitRecoveryFiles({ adapter, paths: config.capsules, digestProvider: provider?.digestProvider,
          resourceProfile: config.resourceProfile, signal, prepareRecovery: async (admission, readable) => {
            await stage('input-unusable', { input: 'capsules' }, () => {
              if (readable.filter(Boolean).length < (command === 'restore' ? 2 : 1)
                || (pinnedProfile && readable.includes(false))) throw new Error();
            });
            if (admission) {
              scratchDirectory = command === 'restore' ? path.dirname(config.output) : adapter.userTemporaryDirectory();
              expectedParentIdentity = await stage('resource-limit', {}, () => preflightLargeRecoveryDisk({
                adapter, directoryPath: scratchDirectory, admission, restore: command === 'restore' }));
            }
            provider = await makeProvider();
            return provider.digestProvider;
          } },
          async (selection, readable) => {
          const report = {};
          capsuleStatus = () => {
            let next = 0;
            return readable.map((read) => read === true ? report.inputs?.[next++] ?? 'not-evaluated' : read);
          };
          await stage('input-unusable', { input: 'capsules' }, () => {
            if (pinnedProfile && readable.some((read) => read !== true)) throw new Error();
            if ((selection.sourceCapsules ?? selection.capsules).length < (command === 'restore' ? 2 : 1)) throw new Error();
            // A sealed and a transparent capsule are never recovered together.
            const carriers = selection.sourceCapsules?.map(({ facts }) => facts.carrier)
              ?? selection.capsules.map((bytes) => classifyExploratoryV3Artifact({ bytes, signal }).carrier);
            if (new Set(carriers.filter(Boolean)).size > 1) throw new Error();
          });
          await loadKeyInputs();
          publication = command === 'restore'
            ? (config.outputMode === 'directory' ? createV3DirectoryPublication : createExploratoryV3SingleEntryPublication)({
              adapter, outputPath: config.output, admission: selection.admission, expectedParentIdentity })
            : createExploratoryV3DiscardPublication(recoveryPin.expectedArchiveStateProfileId === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID ? planV3PrivateDirectory : undefined);
          // No keys is the transparent case: nothing to read on fd 3, and sealed capsules then simply report locked.
          passphrases = backups.length === 0 ? [] : await stage('secret-input-invalid', {}, () => readSecrets(backups.length, selection.admission));
          const transactionalSpoolOperations = v3KitNeedsFileSpool(selection) ? createExploratoryV3FileSpoolOperations({
            adapter, cryptographicOperations: provider.spoolCryptography,
            admission: selection.admission, expectedParentIdentity,
            directoryPath: scratchDirectory ?? (command === 'restore' ? path.dirname(config.output) : undefined),
          }) : undefined;
          const attempt = (candidates) => recoverExploratoryV3Kit({ provider, candidates, ...selection, recoveryIntent: intent,
            transactionalSpoolOperations,
            publication: publication.operations, excludeUnopened: true, report, signal });
          if (backups.length === 0) await attempt([]);
          else {
            await withExploratoryV3ExternalRecipientKeys({ provider, signal, admission: selection.admission, consume: attempt,
              keys: backups.map((backup, index) => ({ backup, passphrase: passphrases[index], claimedPublicKeyRef: keyRefs[index] })) });
          }
          result = command === 'restore'
            ? { ...DISABLED, environment, publication: publication.outcome(), inputs: capsuleStatus(), kitComplete: null }
            : { ...DISABLED, environment, recoverable: publication.complete, inputs: capsuleStatus() };
          ok = command === 'restore'
            ? result.publication.visibility === 'committed' && result.publication.cleanup === 'complete'
            : result.recoverable;
        });
      }
    }
    console.log(JSON.stringify(result));
    if (!ok) process.exitCode = 1;
  }
}
try { await run(); } catch (error) {
  // Hidden per-key, capsule-content, filename and authentication failures are not diagnostics.
  console.log(JSON.stringify({ status: 'exploratory-disabled', environment, ...(signal.aborted ? { error: 'cancelled' }
    : error?.reader ?? { error: error?.code === V3_M2_ERROR_CODES.UNANCHORED ? 'unanchored' : 'locked-or-incomplete' }),
  inputs: capsuleStatus?.(), kitComplete: false, recoverable: false,
  publication: publication?.outcome?.() ?? { visibility: 'not-committed' } }));
  process.exitCode = 1;
} finally { passphrase?.fill(0); for (const secret of passphrases) secret.fill(0); for (const container of keyContainers) container.fill(0); }
