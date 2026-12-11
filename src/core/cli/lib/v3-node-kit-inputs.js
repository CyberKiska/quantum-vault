import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { checkV3M2Cancellation as check, V3M2Error, V3_M2_ERROR_CODES } from '../../crypto/v3/m2/common.js';
import { admitLargeRecovery, sourceRecoveryLimits } from '../../crypto/v3/m2/recovery-resource-limits.js';
import { createExploratoryV3VerifiedSnapshotByteSource, defineExploratoryV3ImmutableByteSource,
  V3_BYTE_SOURCE_READ_MAXIMUM_BYTES } from '../../crypto/v3/m2/byte-source.js';
import { classifyExploratoryV3Artifact, classifyExploratoryV3ArtifactSource } from '../../crypto/v3/artifact-classification.js';
import { V3_KIT_CAPSULE_MAXIMUM_BYTES, V3_KIT_RECOVERY_MAXIMUM_INPUTS, withV3KitCapsuleSnapshots } from './v3-node-kit-recovery.js';

const read = promisify(fs.read);

// Input sizes and free space are visible to whoever holds the inputs, so these
// refusals name the limit; content-dependent limits keep the coarse error.
export function publicResourceLimit(error = new V3M2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT)) {
  return error?.code === V3_M2_ERROR_CODES.RESOURCE_LIMIT ? Object.assign(error, { reader: { error: 'resource-limit' } }) : error;
}

function openCapsule(adapter, filePath, maximum) {
  if (!path.isAbsolute(filePath) || path.normalize(filePath) !== filePath) throw new Error('invalid capsule path');
  const dir = adapter.openDirectory(path.dirname(filePath));
  let fd;
  try {
    fd = adapter.openAt(dir, path.basename(filePath), 1);
    const initial = fs.fstatSync(fd, { bigint: true });
    if (!initial.isFile()) throw new Error('regular capsule file required');
    if (initial.size > BigInt(maximum)) throw Object.assign(new Error('capsule exceeds local maximum'), { status: 'resource-limit' });
    const size = Number(initial.size);
    function unchanged() {
      const current = fs.fstatSync(fd, { bigint: true });
      if (current.size !== initial.size || current.ctimeNs !== initial.ctimeNs || current.mtimeNs !== initial.mtimeNs) {
        throw new Error('capsule changed during recovery');
      }
    }
    async function range({ offset, length, signal }) {
      check(signal);
      unchanged();
      const bytes = new Uint8Array(length);
      try {
        let n = 0;
        while (n < length) {
          const count = Math.min(length - n, V3_BYTE_SOURCE_READ_MAXIMUM_BYTES);
          const { bytesRead } = await read(fd, bytes, n, count, Number(offset) + n);
          check(signal);
          if (bytesRead < 1) throw new Error('short capsule read');
          n += bytesRead;
        }
        unchanged();
        return bytes;
      } catch (error) { bytes.fill(0); throw error; }
    }
    return { size, range, close: () => fs.closeSync(fd) };
  } catch (error) {
    if (fd !== undefined) fs.closeSync(fd);
    throw error;
  } finally { fs.closeSync(dir); }
}

// Only a refusal from the clear outer grammar reaches the public CLI.
async function recoveryFacts(classify, options) {
  try { return await classify({ ...options, requireSupportedSealedSuite: true }); }
  catch (error) {
    if (error.code !== V3_M2_ERROR_CODES.UNSUPPORTED_SUITE) throw error;
    throw Object.assign(new Error('unsupported sealed suite'), { reader: { error: error.code, detail: error.detail } });
  }
}

export async function withV3HeldCapsuleFiles({ adapter, paths, resourceProfile, maximumInputs, signal }, consume) {
  const limits = sourceRecoveryLimits(resourceProfile);
  if (!Array.isArray(paths) || !paths.length || paths.length > maximumInputs) {
    throw new Error('invalid capsule count');
  }
  const files = [], unused = [];
  function closeInputs() {
    let failure;
    for (const file of files.splice(0)) {
      try { file?.close(); } catch (error) { failure ??= error; }
    }
    if (failure) throw failure;
  }
  try {
    for (const path of paths) {
      check(signal);
      try { files.push(openCapsule(adapter, path, limits.carrier)); unused.push('unreadable'); } catch (error) {
        if (resourceProfile === 'large' && error?.status === 'resource-limit') throw publicResourceLimit();
        files.push(null);
        unused.push(error?.status === 'resource-limit' ? 'resource-limit' : 'unreadable');
      }
    }
    if (files.reduce((sum, f) => sum + (f?.size ?? 0), 0) > limits.batch) {
      if (resourceProfile === 'large') throw publicResourceLimit();
      throw new Error('capsule batch exceeds local maximum');
    }
    return await consume(files, unused, closeInputs);
  } finally { closeInputs(); }
}

// A successful open retains the descriptor until verification or explicit close.
export async function withV3KitRecoveryFiles({ adapter, paths, digestProvider, resourceProfile, preflightLarge, prepareRecovery, signal }, consume) {
  return withV3HeldCapsuleFiles({ adapter, paths, resourceProfile, maximumInputs: V3_KIT_RECOVERY_MAXIMUM_INPUTS, signal }, async (files, unused, closeInputs) => {
    if (resourceProfile !== 'large' && !files.some(file => file && file.size > V3_KIT_CAPSULE_MAXIMUM_BYTES)) {
      return await withV3KitCapsuleSnapshots(files,
        file => file.range({ offset: 0n, length: file.size, signal }),
        async (capsules, readable) => {
          closeInputs(); check(signal);
          if (prepareRecovery) {
            for (const bytes of capsules) await recoveryFacts(classifyExploratoryV3Artifact, { bytes, signal });
            await prepareRecovery(undefined, readable);
          }
          return consume({ capsules }, readable.map((read, index) => read || unused[index]));
        });
    }
    const inputs = [];
    // All clear suite selectors must be admitted before initializing a recovery
    // provider. Each source keeps the same descriptor and checks its metadata
    // on every read until its verified snapshot is released.
    for (const [index, file] of files.entries()) {
      if (!file) { inputs.push(null); continue; }
      const source = defineExploratoryV3ImmutableByteSource({ byteLength: file.size, read: file.range });
      if (prepareRecovery) {
        try { await recoveryFacts(classifyExploratoryV3ArtifactSource, { source, signal }); }
        catch (error) {
          if (error.code !== V3_M2_ERROR_CODES.STAGING_FAILED) throw error;
          file.close(); files[index] = null; inputs.push(null); continue;
        }
      }
      inputs.push(source);
    }
    let admission;
    try { admission = resourceProfile === 'large' ? admitLargeRecovery(files.filter(Boolean).map(file => file.size)) : undefined; }
    catch (error) { throw publicResourceLimit(error); }
    if (prepareRecovery) digestProvider = await prepareRecovery(admission, files.map(Boolean));
    else if (admission) digestProvider = await preflightLarge(admission, files.map(Boolean));
    const sourceCapsules = [], readable = [];
    for (const [index, file] of files.entries()) {
      if (!file) { readable.push(unused[index]); continue; }
      const { source, sha3_512 } = await createExploratoryV3VerifiedSnapshotByteSource({ source: inputs[index], digestProvider, resourceProfile, signal });
      const facts = prepareRecovery ? await recoveryFacts(classifyExploratoryV3ArtifactSource, { source, signal })
        : await classifyExploratoryV3ArtifactSource({ source, signal });
      sourceCapsules.push({ source, sha3_512, facts });
      readable.push(true);
    }
    return await consume({ sourceCapsules, closeInputs, resourceProfile, admission }, readable);
  });
}
