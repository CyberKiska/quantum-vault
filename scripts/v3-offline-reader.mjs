// Dedicated disabled V3 lane. This does not dispatch from, migrate, or enable V2.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createExploratoryV3NodeRecoveryProvider } from '../src/core/cli/lib/v3-node-recovery-provider.js';
import { loadExploratoryV3PosixAdapter, readExploratoryV3File, createExploratoryV3SingleEntryPublication } from '../src/core/cli/lib/v3-node-file-transaction.js';
import { createExploratoryV3ArchiveKit } from '../src/core/cli/lib/v3-node-kit-transaction.js';
import { recoverExploratoryV3Kit } from '../src/core/cli/lib/v3-node-kit-recovery.js';
import { checkExploratoryV3PreservedReader } from '../src/core/cli/lib/v3-offline-reader.js';
import { selectExploratoryV3OpenSslBackupPlan, withExploratoryV3ExternalRecipientKey } from '../src/core/cli/lib/v3-openssl-pkcs8.js';
import { importExploratoryV3RecoveryIntent } from '../src/core/crypto/v3/m2/recovery-intent.js';
import { decodeV3CanonicalJson } from '../src/core/crypto/v3/format/canonical-json.js';

const root = path.dirname(fileURLToPath(import.meta.url));
const controller = new AbortController();
process.on('SIGINT', () => controller.abort());
process.on('SIGTERM', () => controller.abort());
const signal = controller.signal;
let passphrase, publication;
const readPassword = async () => {
  const stream = fs.createReadStream(null, { fd: 3, autoClose: true, highWaterMark: 1026, signal });
  const chunks = [];
  let count = 0;
  const timer = setTimeout(() => stream.destroy(new Error('password input timeout')), 30_000);
  try {
    for await (const chunk of stream) {
      chunks.push(chunk); count += chunk.length;
      if (count > 1025) throw new Error('password input bound exceeded');
    }
    const bytes = Buffer.concat(chunks);
    try {
      if (count < 17 || bytes[count - 1] !== 10) throw new Error('newline-terminated password required on fd 3');
      return Uint8Array.from(bytes.subarray(0, count - 1));
    } finally { bytes.fill(0); }
  } finally { clearTimeout(timer); stream.destroy(); for (const bytes of chunks) bytes.fill(0); }
};
try {
  const provider = await createExploratoryV3NodeRecoveryProvider({ signal });
  const adapter = loadExploratoryV3PosixAdapter(path.join(root, 'v3-posix.node'));
  const backupPlan = await selectExploratoryV3OpenSslBackupPlan({ executable: path.join(root, 'openssl'), signal });
  const command = process.argv[2];
  if (command === 'probe' && process.argv.length === 3) {
    console.log('qv-exploratory-offline-reader-ready');
  } else {
    if (!['create', 'recover'].includes(command) || process.argv.length !== 4) throw new Error('explicit command and config required');
    const { value: config } = decodeV3CanonicalJson(readExploratoryV3File({ adapter,
      filePath: process.argv[3], maximum: 16384 }), { maximumBytes: 16384 });
    const fields = command === 'create'
      ? ['acknowledgeIndependentRetention', 'capsuleDirectory', 'keyBackup', 'keyBackupOutput', 'keyRef', 'pinOutputs', 'source']
      : ['capsules', 'intent', 'keyBackup', 'keyRef', 'output'];
    if (Object.keys(config).sort().join() !== fields.sort().join()) throw new Error('unknown or missing config field');
    // Pin is selected and snapshotted before opening any carrier or key.
    const intent = command === 'recover' ? importExploratoryV3RecoveryIntent(readExploratoryV3File({ adapter,
      filePath: config.intent, maximum: 4096 }), { signal }) : undefined;
    const backup = readExploratoryV3File({ adapter, filePath: config.keyBackup, maximum: 199 });
    const { value: keyRef } = decodeV3CanonicalJson(readExploratoryV3File({ adapter, filePath: config.keyRef, maximum: 4096 }), { maximumBytes: 4096 });
    passphrase = await readPassword();
    let result;
    if (command === 'create') {
      const source = readExploratoryV3File({ adapter, filePath: config.source, maximum: 65536 });
      try {
        result = await createExploratoryV3ArchiveKit({ sourceBytes: source, recipientBackup: backup,
          recipientRef: keyRef, passphrase, provider, backupPlan, adapter, signal,
          capsuleDirectory: config.capsuleDirectory, pinPaths: config.pinOutputs, keyBackupPath: config.keyBackupOutput,
          acknowledgeIndependentRetention: config.acknowledgeIndependentRetention,
          preservedReader: await checkExploratoryV3PreservedReader(root) });
      } finally { source.fill(0); }
    } else {
      if (!Array.isArray(config.capsules) || config.capsules.length < 2 || config.capsules.length > 3) throw new Error('capsule count bound');
      const capsules = config.capsules.map((filePath) => readExploratoryV3File({ adapter, filePath, maximum: 262500 }));
      publication = createExploratoryV3SingleEntryPublication({ adapter, outputPath: config.output });
      try {
        await withExploratoryV3ExternalRecipientKey({ plan: backupPlan, provider, backup, passphrase,
          claimedPublicKeyRef: keyRef, signal, consume: (candidates) => recoverExploratoryV3Kit({
            provider, candidates, capsules, recoveryIntent: intent, publication: publication.operations, signal }) });
        result = { status: 'exploratory-disabled', conformingBytesEnabled: false, productionEligible: false,
          publication: publication.outcome(), kitComplete: null };
      } finally { for (const bytes of capsules) bytes.fill(0); }
    }
    console.log(JSON.stringify(result));
    if (command === 'create' ? !result.kitComplete : result.publication.visibility !== 'committed') process.exitCode = 1;
  }
} catch {
  // Hidden per-key, capsule, filename and authentication failures are not diagnostics.
  console.log(JSON.stringify({ status: 'exploratory-disabled', error: signal.aborted ? 'cancelled' : 'locked-or-incomplete',
    kitComplete: false, publication: publication?.outcome() ?? { visibility: 'not-committed' } }));
  process.exitCode = 1;
} finally { passphrase?.fill(0); }
