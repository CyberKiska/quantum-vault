import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { buildV3PrivateReviewBundle, readBoundedV3ReviewFile } from './build-v3-private-review-bundle.mjs';
import { captureV3CandidateGitRevision, captureV3ExploratoryIntakeTree } from './capture-v3-groundwork-baseline.mjs';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';
import { V3_PRIVATE_REVIEW_MAX_PACKET_BYTES } from './lib/v3-private-review-packet.mjs';
import { captureV3G0ReadinessEvidenceFromRawOptions } from './verify-v3-g0-readiness.mjs';

const JS_BASE = '45236e8847c0f4c882ac64227950c7bccf972dc7';
const RUST_BASE = '1c8b702600ff0b13dbd0f721522322640da6ddce';
const MANIFEST_MAX_BYTES = 64 * 1024;

function fileIdentity(bytes) {
  return { byteLength: bytes.byteLength, sha3_512: createHash('sha3-512').update(bytes).digest('hex') };
}

async function captureCommitPair(jsRoot, rustRoot) {
  const [quantumVault, qvRs] = await Promise.all([
    captureV3CandidateGitRevision(jsRoot, JS_BASE),
    captureV3CandidateGitRevision(rustRoot, RUST_BASE),
  ]);
  return { quantumVault, qvRs };
}

export function assertExploratoryIntakePhase(phase, result) {
  if (phase.status !== 'verified-packet-live-non-review-phase'
    || phase.phaseRecord?.phase !== 'm1-exploratory' || result !== 'blocked') {
    throw new Error('intake requires a verified blocked exploratory candidate');
  }
}

async function describeCandidate(rustRoot, reviewPacketPath) {
  const jsRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const commits = await captureCommitPair(jsRoot, rustRoot);
  const packet = fileIdentity(await readBoundedV3ReviewFile(
    reviewPacketPath, V3_PRIVATE_REVIEW_MAX_PACKET_BYTES, 'intake review packet',
  ));
  // The gate opens the same packet with its whole-file digest and compares
  // the bundled verifier runtime with the local checkout.
  const { inputs, recomputed } = await captureV3G0ReadinessEvidenceFromRawOptions({
    rootDir: jsRoot, reviewPacketPath, reviewPacketSha3_512: packet.sha3_512,
  });
  const liveBundle = await buildV3PrivateReviewBundle({ rootDir: jsRoot });
  if (liveBundle.reviewRevision.digestValue !== inputs.computedReviewRevision.digestValue) {
    throw new Error('the intake packet differs from the locally collected sources');
  }
  assertExploratoryIntakePhase(inputs.reviewPhaseVerification, recomputed.finalReport.result);
  const protectedTree = await captureV3ExploratoryIntakeTree(
    jsRoot, commits.quantumVault.gitTree, liveBundle.manifest.files, inputs.reviewDispositionsFile,
  );
  if (JSON.stringify(await captureCommitPair(jsRoot, rustRoot)) !== JSON.stringify(commits)) {
    throw new Error('candidate Git revisions changed during capture');
  }
  return Buffer.from(canonicalizeJsonToBytes({
    commits,
    format: 'quantum-vault-v3.1-g0-candidate-intake/v1',
    packetDiagnostic: {
      blockerCodes: recomputed.finalReport.blockers.map(({ code }) => code),
      result: recomputed.finalReport.result,
    },
    exploratoryProtectedTree: fileIdentity(canonicalizeJsonToBytes(protectedTree)),
    reviewPacket: packet,
    reviewRevision: liveBundle.reviewRevision.digestValue,
  }));
}

// The supplied manifest never controls paths, revisions, flags or gate inputs.
// Only a byte-for-byte match with a newly computed record is meaningful.
export async function readPinnedIntakeManifest(manifestPath, expectedDigest) {
  if (typeof expectedDigest !== 'string' || !/^[0-9a-f]{128}$/.test(expectedDigest)) throw new Error('invalid intake manifest digest');
  const bytes = await readBoundedV3ReviewFile(manifestPath, MANIFEST_MAX_BYTES, 'intake manifest');
  if (fileIdentity(bytes).sha3_512 !== expectedDigest) throw new Error('intake manifest digest mismatch');
  return bytes;
}

async function main(args) {
  assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  const [action, rustRoot, packet, manifest, digest] = args;
  if (action === 'describe' && args.length === 3) {
    process.stdout.write(await describeCandidate(rustRoot, packet));
  } else if (action === 'verify' && args.length === 5) {
    const expected = await readPinnedIntakeManifest(manifest, digest);
    if (!expected.equals(await describeCandidate(rustRoot, packet))) throw new Error('intake manifest differs from the recomputed candidate');
    console.log('V3 candidate intake verified for local review');
  } else {
    throw new Error('invalid candidate intake arguments');
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2)).catch(() => {
    // Lower-level diagnostics may contain private paths or dispositions.
    console.error('V3 candidate intake verification failed');
    process.exitCode = 1;
  });
}
