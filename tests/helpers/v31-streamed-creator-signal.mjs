// Test child only. Stop the real writer at a measured filesystem boundary;
// the parent sends an OS signal and the normal cancellation handler runs.
import fs from 'node:fs';
import path from 'node:path';
import { decodeExploratoryV3RecipientPublicKeySpki } from '../../src/core/crypto/v3/recipient-keys/public-key-wrapper.js';
import { createV3StreamedKit } from '../../src/core/cli/lib/v3-node-streamed-transparent-kit.js';
import { openV3CreatorSourceFile } from '../../src/core/cli/lib/v3-node-creator-source.js';
import { loadExploratoryV3PosixAdapter } from '../../src/core/cli/lib/v3-node-file-transaction.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { checkExploratoryV3PreservedReader } from '../../src/core/cli/lib/v3-offline-reader.js';

const [root, reader, phase, custody] = process.argv.slice(2);
const profile = custody === 'transparent' ? 'transparent' : 'sealed';
const adapter = loadExploratoryV3PosixAdapter(path.join(reader, 'v3-posix.node'));
const controller = new AbortController(), signal = controller.signal;
process.on('SIGTERM', () => controller.abort());
const seen = new Set(), originalWrite = fs.writeSync;
let delivered = 0, pin = false, protectedKey = false, sealedInode, stopped = false;
function stop(point) {
  if (stopped || phase !== point) return;
  stopped = true;
  originalWrite(1, 'checkpoint\n');
  // The parent sends the signal before releasing the pipe.
  fs.readSync(3, Buffer.alloc(1), 0, 1, null);
}
fs.writeSync = function(fd, ...args) {
  const wrote = originalWrite(fd, ...args);
  const stat = fs.fstatSync(fd, { bigint: true });
  if (stat.isFile() && stat.nlink === 0n) {
    const inode = `${stat.dev}:${stat.ino}`;
    seen.add(inode);
    if (protectedKey) stop('protected-key-write');
    if (args[0] instanceof Uint8Array && args[0].length >= 4) {
      if (Buffer.from(args[0].subarray(0, 4)).toString('ascii') === 'QVCS') sealedInode = inode;
      else if (sealedInode === inode && args[0].length > 24) stop('sealed-ciphertext-write');
    }
    if (pin) stop('pin-write');
    if (seen.size === 1) stop('payload-write');
    if (seen.size === 2) stop('fragment-write');
  }
  return wrote;
};
const heldSource = openV3CreatorSourceFile({ adapter, filePath: path.join(root, 'source'), maximum: 1_000_000_000, signal });
try {
  const keyBase = i => path.join(path.dirname(root), 'provisioned-' + i, 'key.p8');
  const keyRef = i => JSON.parse(fs.readFileSync(keyBase(i) + '.public-ref.json', 'utf8'));
  const options = custody === 'distinct-custodian'
    ? { custodianKeys: { directories: ['caps','caps-1','caps-2'].map(n => path.join(root, n)), load: () => [0,1,2].map(i => ({
      publicKey: decodeExploratoryV3RecipientPublicKeySpki(fs.readFileSync(keyBase(i) + '.public-key.der')), publicKeyRef: keyRef(i) })) } }
    : { capsuleDirectory: path.join(root, 'caps'), ...(custody === 'owner-key' ? {
      ownerKey: { outputPath: path.join(root, 'retained', 'key.p8'), load: () => ({ backup: fs.readFileSync(keyBase(0)),
        claimedPublicKeyRef: keyRef(0), passphrase: Buffer.from('1'.repeat(64)) }) } } : {}) };
  const result = await createV3StreamedKit({ ...options, custody, adapter, signal, heldSource,
    makeProvider: () => createExploratoryV3NodeRecoveryProvider({ profile, signal }),
    pinPaths: ['pin-a','pin-b'].map(name => path.join(root, name, 'pin')),
    preservedReader: await checkExploratoryV3PreservedReader(reader, { profile }), acknowledgeIndependentRetention: true,
    testOnlyFault(point) {
      if (point === 'after-capsule' && ++delivered === 2) stop('two-capsules');
      if (point === 'before-cohort-pin') pin = true;
      if (point === 'before-protected-key') protectedKey = true;
    } });
  if (!stopped || result.errorCode !== 'cancelled' || result.kitComplete) process.exitCode = 1;
} finally { fs.writeSync = originalWrite; heldSource.close(); }
