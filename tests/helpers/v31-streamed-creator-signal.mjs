// Test child only. Stop the real writer at a measured filesystem boundary;
// the parent sends an OS signal and the normal cancellation handler runs.
import fs from 'node:fs';
import path from 'node:path';
import { createV3StreamedTransparentKit } from '../../src/core/cli/lib/v3-node-streamed-transparent-kit.js';
import { openV3CreatorSourceFile } from '../../src/core/cli/lib/v3-node-creator-source.js';
import { loadExploratoryV3PosixAdapter } from '../../src/core/cli/lib/v3-node-file-transaction.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { checkExploratoryV3PreservedReader } from '../../src/core/cli/lib/v3-offline-reader.js';

const [root, reader, phase] = process.argv.slice(2);
const adapter = loadExploratoryV3PosixAdapter(path.join(reader, 'v3-posix.node'));
const controller = new AbortController(), signal = controller.signal;
process.on('SIGTERM', () => controller.abort());
const seen = new Set(), originalWrite = fs.writeSync;
let delivered = 0, pin = false, stopped = false;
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
    seen.add(`${stat.dev}:${stat.ino}`);
    if (pin) stop('pin-write');
    if (seen.size === 1) stop('payload-write');
    if (seen.size === 2) stop('fragment-write');
  }
  return wrote;
};
const heldSource = openV3CreatorSourceFile({ adapter, filePath: path.join(root, 'source'), maximum: 1_000_000_000, signal });
try {
  const result = await createV3StreamedTransparentKit({ adapter, signal, heldSource,
    makeProvider: () => createExploratoryV3NodeRecoveryProvider({ profile: 'transparent', signal }),
    capsuleDirectory: path.join(root, 'caps'), pinPaths: ['pin-a','pin-b'].map(name => path.join(root, name, 'pin')),
    preservedReader: await checkExploratoryV3PreservedReader(reader, { profile: 'transparent' }), acknowledgeIndependentRetention: true,
    testOnlyFault(point) {
      if (point === 'after-capsule' && ++delivered === 2) stop('two-capsules');
      if (point === 'before-cohort-pin') pin = true;
    } });
  if (!stopped || result.errorCode !== 'cancelled' || result.kitComplete) process.exitCode = 1;
} finally { fs.writeSync = originalWrite; heldSource.close(); }
