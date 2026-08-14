/**
 * QCONT restore: successor lifecycle shards only (QVqcont-7).
 *
 * Restore remains fail-closed: ambiguous archive/state/cohort or embedded
 * lifecycle-bundle selection requires explicit operator input, and this module
 * will not auto-select a winner by timestamps, attachment counts, or lexical order.
 */
import { sha3_512 } from '@noble/hashes/sha3.js';
import { hashBytes } from '../index.js';
import { base64ToBytes, bytesEqual, digestSha256, toHex } from '../bytes.js';
import {
  dedupeTimestampEvidenceForPresentation,
  resolveOpenTimestampTarget,
} from '../auth/opentimestamps.js';
import { computeDetachedSignatureIdentityDigestHex } from '../auth/signature-identity.js';
import { verifyStellarSigAgainstBytes } from '../auth/stellar-sig.js';
import { normalizePqPublicKeyPins, packPqpk } from '../auth/qsig.js';
import {
  canonicalizeArchiveStateDescriptor,
  decodeLifecycleSignatureBytes,
  deriveCohortId,
  LIFECYCLE_SIGNATURE_FAMILY_DESCRIPTORS,
  parseArchiveStateDescriptorBytes,
  parseLifecycleBundleBytes,
  verifyLifecycleSignatureEntry,
} from '../lifecycle/artifacts.js';
import { validateContainerPolicyMetadata } from '../policy.js';
import { resolveErasureRuntime } from '../erasure-runtime.js';
import {
  assertArchiveStateMatchesQencMetadata,
  normalizeHexString,
  reconstructLifecycleCohortMaterial,
} from './lifecycle-cohort-shared.js';
import { evaluateSuccessorArchivePolicy } from './restore-policy.js';
import { resolveSuccessorArchiveContext } from './restore-context.js';
import {
  buildLifecycleVerificationFailureResult,
  buildSelfSignedIgnoredWarning,
  detectExternalLifecycleSignatureType,
  verifySuccessorQsigWithPinnedKeys,
} from './restore-signatures.js';
import {
  buildEmptySuccessorSourceEvidenceReport,
  buildEmptySuccessorTransitionReport,
  buildSuccessorSourceEvidenceReport,
  buildSuccessorTransitionReport,
  finalizeSuccessorAuthenticityReport,
} from './restore-authenticity.js';

const KEY_COMMITMENT_MAX_LEN = 32;

function dedupeWarnings(warnings) {
  return [...new Set((Array.isArray(warnings) ? warnings : []).filter(Boolean))];
}

function findLifecycleSignatureFamilyDescriptor(family) {
  return LIFECYCLE_SIGNATURE_FAMILY_DESCRIPTORS.find((descriptor) => descriptor.family === family) || null;
}

function isSuccessorParsedShard(shard) {
  return (
    shard?.archiveStateBytes instanceof Uint8Array &&
    shard?.cohortBindingBytes instanceof Uint8Array &&
    shard?.lifecycleBundleBytes instanceof Uint8Array
  );
}

function collectSortedUniqueLifecycleBundleDigests(shards) {
  return [...new Set(
    (Array.isArray(shards) ? shards : [])
      .map((item) => normalizeHexString(item?.lifecycleBundleDigestHex))
      .filter(Boolean)
  )].sort();
}

function buildMixedLifecycleBundleVariantWarning(embeddedLifecycleBundleDigestsUsed, selectedLifecycleBundleDigestHex) {
  if (!Array.isArray(embeddedLifecycleBundleDigestsUsed) || embeddedLifecycleBundleDigestsUsed.length <= 1) {
    return '';
  }
  return `Payload reconstruction used shards carrying multiple embedded lifecycle-bundle digests (${embeddedLifecycleBundleDigestsUsed.join(', ')}); authenticity and policy were evaluated against selected lifecycle bundle ${selectedLifecycleBundleDigestHex}.`;
}

function buildLifecycleBundleVerifierInputs(publicKey) {
  if (!publicKey) {
    return {
      bundlePqPublicKeyFileBytes: null,
      bundleSigner: '',
      requireBundledPqKeyMatch: false,
    };
  }
  if (publicKey.encoding === 'base64') {
    return {
      bundlePqPublicKeyFileBytes: packPqpk({
        suite: publicKey.suite,
        publicKeyBytes: base64ToBytes(publicKey.value),
      }),
      bundleSigner: '',
      requireBundledPqKeyMatch: true,
    };
  }
  if (publicKey.encoding === 'stellar-address') {
    return {
      bundlePqPublicKeyFileBytes: null,
      bundleSigner: String(publicKey.value || '').trim(),
      requireBundledPqKeyMatch: false,
    };
  }
  throw new Error(`Unsupported lifecycle bundled key encoding: ${publicKey.encoding}`);
}

async function attachLifecycleSignatureDigests(result) {
  if (!(result?.signatureBytes instanceof Uint8Array)) {
    return result;
  }
  return {
    ...result,
    signatureContentDigestAlg: 'SHA3-512',
    signatureContentDigestHex: toHex(sha3_512(result.signatureBytes)),
    proofIdentityDigestAlg: 'SHA3-512',
    proofIdentityDigestHex: computeDetachedSignatureIdentityDigestHex({
      format: result.format,
      signatureBytes: result.signatureBytes,
    }),
    otsStampedDigestAlg: 'SHA-256',
    otsStampedDigestHex: toHex(await digestSha256(result.signatureBytes)),
  };
}

function verifiedSignerIdentity(result) {
  if (result?.format === 'qsig') {
    const fingerprint = normalizeHexString(result.signerFingerprintHex);
    return /^[0-9a-f]{64}$/.test(fingerprint) ? `pq-sha3-256:${fingerprint}` : '';
  }
  if (result?.format === 'stellar-sig') {
    const signer = String(result.signer || '').trim().toUpperCase();
    return signer ? `stellar-ed25519:${signer}` : '';
  }
  return '';
}

function buildLifecycleVerificationCounts(results) {
  const counts = {
    validTotal: 0,
    validStrongPq: 0,
    bundledKeyVerifiedTotal: 0,
    externallyPinnedValidTotal: 0,
    // Deprecated compatibility counters.
    pinnedValidTotal: 0,
    bundlePinnedValidTotal: 0,
    userPinnedValidTotal: 0,
    cryptographicallyValidArchiveApproval: 0,
    cryptographicallyValidArchiveApprovalStrongPq: 0,
    // Legacy policy-adjacent counters now fail closed and include only
    // externally authorized signatures.
    validArchiveApproval: 0,
    validArchiveApprovalStrongPq: 0,
    archiveApprovalBundledKeyVerifiedTotal: 0,
    archiveApprovalExternallyPinnedValidTotal: 0,
    policyEligibleArchiveApproval: 0,
    policyEligibleArchiveApprovalStrongPq: 0,
    // Deprecated compatibility counters.
    archiveApprovalPinnedValidTotal: 0,
    archiveApprovalBundlePinnedValidTotal: 0,
    archiveApprovalUserPinnedValidTotal: 0,
    validMaintenance: 0,
    validSourceEvidence: 0,
  };
  const duplicateWarnings = [];
  const selfSignedWarnings = [];
  const unidentifiableSignerWarnings = [];
  const unanchoredArchiveApprovalWarnings = [];
  const uniqueValid = new Map();

  for (const result of results) {
    result.countedForPolicy = false;
    result.policyAuthorization = 'none';
    if (result?.selfSigned === true) {
      selfSignedWarnings.push(buildSelfSignedIgnoredWarning(result));
      continue;
    }
    if (!result?.ok || typeof result.proofIdentityDigestHex !== 'string') continue;
    const family = String(result.family || 'archive-approval');
    const signerIdentity = verifiedSignerIdentity(result);
    if (!signerIdentity) {
      unidentifiableSignerWarnings.push(
        `Verified detached ${family} signature was not counted because no stable verified signer identity was available: ${result.name || result.artifactId || 'unnamed signature'}`
      );
      continue;
    }
    result.signerIdentity = signerIdentity;
    const dedupeKey = `${family}:${signerIdentity}`;
    const bundledKeyVerified = result.bundledKeyVerified === true;
    const externallyPinned = result.externallyPinned === true;
    const authorizedForPolicy = result.authorizedForPolicy === true && externallyPinned;
    const current = uniqueValid.get(dedupeKey);
    if (!current) {
      uniqueValid.set(dedupeKey, {
        family,
        strongPq: result.strongPq === true,
        bundledKeyVerified,
        externallyPinned,
        authorizedForPolicy,
        authorizedStrongPq: authorizedForPolicy && result.strongPq === true,
        names: [result.name || result.artifactId || dedupeKey],
        proofIdentities: new Set([result.proofIdentityDigestHex]),
        results: [result],
      });
      continue;
    }

    current.strongPq = current.strongPq || result.strongPq === true;
    current.bundledKeyVerified = current.bundledKeyVerified || bundledKeyVerified;
    current.externallyPinned = current.externallyPinned || externallyPinned;
    current.authorizedForPolicy = current.authorizedForPolicy || authorizedForPolicy;
    current.authorizedStrongPq = (
      current.authorizedStrongPq ||
      (authorizedForPolicy && result.strongPq === true)
    );
    current.names.push(result.name || result.artifactId || dedupeKey);
    current.proofIdentities.add(result.proofIdentityDigestHex);
    current.results.push(result);
  }

  for (const entry of uniqueValid.values()) {
    counts.validTotal += 1;
    if (entry.strongPq) counts.validStrongPq += 1;
    if (entry.bundledKeyVerified) counts.bundledKeyVerifiedTotal += 1;
    if (entry.externallyPinned) counts.externallyPinnedValidTotal += 1;
    if (entry.family === 'archive-approval') {
      counts.cryptographicallyValidArchiveApproval += 1;
      if (entry.strongPq) counts.cryptographicallyValidArchiveApprovalStrongPq += 1;
      if (entry.bundledKeyVerified) counts.archiveApprovalBundledKeyVerifiedTotal += 1;
      if (entry.externallyPinned) counts.archiveApprovalExternallyPinnedValidTotal += 1;
      if (entry.authorizedForPolicy) {
        counts.validArchiveApproval += 1;
        if (entry.authorizedStrongPq) counts.validArchiveApprovalStrongPq += 1;
        counts.policyEligibleArchiveApproval += 1;
        if (entry.authorizedStrongPq) counts.policyEligibleArchiveApprovalStrongPq += 1;
        const countedResult = entry.results.find((result) => (
          result.externallyPinned === true && result.authorizedForPolicy === true
        ));
        if (countedResult) {
          countedResult.countedForPolicy = true;
          countedResult.policyAuthorization = 'external-pin';
        }
      } else {
        unanchoredArchiveApprovalWarnings.push(
          `${entry.names[0]}: signature verified cryptographically but no externally supplied signer pin matched; ignored for archive policy.`
        );
      }
    } else if (entry.family === 'maintenance') {
      counts.validMaintenance += 1;
    } else if (entry.family === 'source-evidence') {
      counts.validSourceEvidence += 1;
    }
    if (entry.names.length > 1) {
      const detail = entry.proofIdentities.size === 1
        ? 'Duplicate detached signature proof'
        : 'Additional detached signature from the same verified signer';
      duplicateWarnings.push(`${detail} ignored for ${entry.family} policy/state counting: ${entry.names.join(', ')}`);
    }
  }

  // Deprecated aliases retained for report consumers during migration. They
  // are never used to evaluate policy.
  counts.pinnedValidTotal = counts.externallyPinnedValidTotal;
  counts.bundlePinnedValidTotal = 0;
  counts.userPinnedValidTotal = counts.externallyPinnedValidTotal;
  counts.archiveApprovalPinnedValidTotal = counts.archiveApprovalExternallyPinnedValidTotal;
  counts.archiveApprovalBundlePinnedValidTotal = 0;
  counts.archiveApprovalUserPinnedValidTotal = counts.archiveApprovalExternallyPinnedValidTotal;

  return {
    counts,
    duplicateWarnings,
    selfSignedWarnings,
    unidentifiableSignerWarnings,
    unanchoredArchiveApprovalWarnings,
  };
}

async function verifySuccessorBundledSignature({
  bundle,
  signature,
  family,
  normalizedPinnedPqPins,
  expectedEd25519Signer,
}) {
  const name = signature?.id || `${family}-signature`;
  const descriptor = findLifecycleSignatureFamilyDescriptor(family);
  let decodedSignatureBytes = null;
  try {
    const baseline = await verifyLifecycleSignatureEntry(bundle, signature, {
      expectedEd25519Signer,
      expectedFamily: descriptor?.family || family,
      expectedField: descriptor?.field || '',
    });
    const verifierInputs = buildLifecycleBundleVerifierInputs(baseline.publicKey);
    const verification = signature.format === 'qsig'
      ? verifySuccessorQsigWithPinnedKeys({
          messageBytes: baseline.targetBytes,
          qsigBytes: baseline.signatureBytes,
          bundlePqPublicKeyFileBytes: verifierInputs.bundlePqPublicKeyFileBytes,
          normalizedPinnedPqPins,
          requireBundledPqKeyMatch: verifierInputs.requireBundledPqKeyMatch,
        })
      : await verifyStellarSigAgainstBytes({
          messageBytes: baseline.targetBytes,
          sigJsonBytes: baseline.signatureBytes,
          bundleSigner: verifierInputs.bundleSigner,
          expectedSigner: expectedEd25519Signer,
        });

    return attachLifecycleSignatureDigests({
      ...verification,
      family,
      source: 'bundle',
      name,
      artifactId: signature?.id || name,
      targetType: baseline.targetType,
      targetRef: baseline.targetRef,
      targetDigest: baseline.targetDigest,
      transitionIndex: Number.isInteger(baseline.transitionIndex) ? baseline.transitionIndex : null,
      maintenancePurposeLabels: Array.isArray(baseline.maintenancePurposeLabels)
        ? [...baseline.maintenancePurposeLabels]
        : [],
      signatureBytes: baseline.signatureBytes,
      publicKeyRef: signature?.publicKeyRef || '',
    });
  } catch (error) {
    try {
      decodedSignatureBytes = decodeLifecycleSignatureBytes(signature, 'detached signature');
    } catch {
      decodedSignatureBytes = null;
    }
    return attachLifecycleSignatureDigests({
      ...buildLifecycleVerificationFailureResult({
        family,
        source: 'bundle',
        format: signature?.format || 'unknown',
        suite: signature?.suite || 'unknown',
        name,
        artifactId: signature?.id || name,
        error: error?.message || String(error),
        targetType: signature?.targetType || '',
        targetRef: signature?.targetRef || '',
      }),
      signatureBytes: decodedSignatureBytes,
      maintenancePurposeLabels: [],
      publicKeyRef: signature?.publicKeyRef || '',
    });
  }
}

async function verifySuccessorExternalSignature({
  archiveStateBytes,
  stateId,
  signature,
  normalizedPinnedPqPins,
  expectedEd25519Signer,
}) {
  const format = detectExternalLifecycleSignatureType(signature);
  const name = signature?.name || 'external-signature';
  if (format === 'unknown') {
    return buildLifecycleVerificationFailureResult({
      family: 'archive-approval',
      source: 'external',
      format: 'unknown',
      suite: 'unknown',
      name,
      artifactId: name,
      error: 'Unsupported signature format',
      targetType: 'archive-state',
      targetRef: `state:${stateId}`,
    });
  }

  const verification = format === 'qsig'
    ? verifySuccessorQsigWithPinnedKeys({
        messageBytes: archiveStateBytes,
        qsigBytes: signature.bytes,
        normalizedPinnedPqPins,
      })
    : await verifyStellarSigAgainstBytes({
        messageBytes: archiveStateBytes,
        sigJsonBytes: signature.bytes,
        expectedSigner: expectedEd25519Signer,
      });

  return attachLifecycleSignatureDigests({
    ...verification,
    family: 'archive-approval',
    source: 'external',
    name,
    artifactId: name,
    targetType: 'archive-state',
    targetRef: `state:${stateId}`,
    targetDigest: { alg: 'SHA3-512', value: stateId },
    maintenancePurposeLabels: [],
    signatureBytes: signature.bytes,
  });
}

async function inspectSuccessorTimestampEvidence({
  bundle,
  externalTimestamps = [],
  signatureResults = [],
}) {
  const signatureById = new Map(signatureResults
    .filter((entry) => entry?.source === 'bundle')
    .map((entry) => [entry.artifactId || entry.name, entry]));
  const warnings = [];
  const signatureArtifacts = signatureResults
    .filter((entry) => entry?.signatureBytes instanceof Uint8Array)
    .map((entry) => ({
      id: entry.artifactId || entry.name,
      name: entry.name,
      source: entry.source,
      ok: entry.ok === true,
      bytes: entry.signatureBytes,
      otsStampedDigestHex: entry.otsStampedDigestHex,
      targetRef: entry.targetRef,
    }));

  const embeddedEvidence = [];
  for (const timestamp of bundle?.attachments?.timestamps || []) {
    try {
      if (timestamp?.proofEncoding !== 'base64') {
        throw new Error(`Unsupported OpenTimestamps proof encoding: ${timestamp?.proofEncoding ?? 'unknown'}`);
      }
      const signature = signatureById.get(timestamp.targetRef);
      if (!signature) {
        throw new Error(`OpenTimestamps targetRef is unknown: ${timestamp?.targetRef ?? 'unknown'}`);
      }
      const resolved = await resolveOpenTimestampTarget({
        timestampBytes: base64ToBytes(timestamp.proof),
        timestampName: timestamp.id,
        declaredTargetDigest: timestamp.targetDigest,
        signatures: [{
          id: signature.artifactId || signature.name,
          name: signature.name,
          source: signature.source,
          ok: signature.ok === true,
          bytes: signature.signatureBytes,
          otsStampedDigestHex: signature.otsStampedDigestHex,
        }],
      });
      embeddedEvidence.push({
        id: timestamp.id,
        targetRef: signature.targetRef || timestamp.targetRef,
        targetName: signature.name || signature.artifactId || timestamp.targetRef,
        targetSource: resolved.targetSource,
        targetVerified: resolved.targetVerified,
        linked: true,
        apparentlyComplete: resolved.apparentlyComplete,
        completeProof: resolved.completeProof,
        stampedDigestHex: resolved.stampedDigestHex,
        linkLabel: 'OTS evidence linked to signature',
        completionLabel: resolved.apparentlyComplete ? 'OTS proof appears complete' : 'OTS proof appears incomplete',
      });
    } catch (error) {
      warnings.push(`OpenTimestamps evidence ${timestamp?.id || 'unknown'} did not link cleanly and was ignored: ${error?.message || error}`);
    }
  }

  const externalEvidence = [];
  for (let index = 0; index < (Array.isArray(externalTimestamps) ? externalTimestamps.length : 0); index += 1) {
    const timestamp = externalTimestamps[index];
    const timestampName = timestamp?.name || `timestamp-${index + 1}`;
    try {
      if (!(timestamp?.bytes instanceof Uint8Array) || timestamp.bytes.length === 0) {
        throw new Error(`Invalid OpenTimestamps proof: ${timestampName}`);
      }
      const resolved = await resolveOpenTimestampTarget({
        timestampBytes: timestamp.bytes,
        timestampName,
        signatures: signatureArtifacts,
      });
      const matchingSignature = signatureResults.find((entry) => (
        (entry.artifactId || entry.name) === resolved.targetRef
      )) || null;
      externalEvidence.push({
        id: timestampName,
        targetRef: matchingSignature?.targetRef || resolved.targetRef,
        targetName: resolved.targetName,
        targetSource: resolved.targetSource,
        targetVerified: resolved.targetVerified,
        linked: true,
        apparentlyComplete: resolved.apparentlyComplete,
        completeProof: resolved.completeProof,
        stampedDigestHex: resolved.stampedDigestHex,
        linkLabel: 'External OTS evidence linked to signature',
        completionLabel: resolved.apparentlyComplete ? 'OTS proof appears complete' : 'OTS proof appears incomplete',
      });
    } catch (error) {
      warnings.push(`OpenTimestamps evidence ${timestampName} did not link cleanly and was ignored: ${error?.message || error}`);
    }
  }

  return {
    evidence: dedupeTimestampEvidenceForPresentation([...embeddedEvidence, ...externalEvidence]),
    warnings: dedupeWarnings(warnings),
  };
}

async function evaluateSuccessorAuthenticity(candidate, lifecycleBundle, verificationOptions = {}) {
  const {
    pins: normalizedPinnedPqPins,
    warnings: pinNormalizationWarnings,
  } = normalizePqPublicKeyPins({
    pinnedPqPublicKeyFileBytes: verificationOptions.pinnedPqPublicKeyFileBytes ?? verificationOptions.pqPublicKeyFileBytes,
    pinnedPqPublicKeyFileBytesList: verificationOptions.pinnedPqPublicKeyFileBytesList,
    invalidBehavior: 'warn',
    invalidLabel: 'Pinned PQ signer key',
  });
  const expectedEd25519Signer = String(verificationOptions.expectedEd25519Signer || '').trim();
  const results = [];
  const familyEntries = LIFECYCLE_SIGNATURE_FAMILY_DESCRIPTORS.map((descriptor) => [
    descriptor.family,
    lifecycleBundle?.attachments?.[descriptor.field] || [],
  ]);

  for (const [family, signatures] of familyEntries) {
    for (const signature of signatures) {
      results.push(await verifySuccessorBundledSignature({
        bundle: lifecycleBundle,
        signature,
        family,
        normalizedPinnedPqPins,
        expectedEd25519Signer,
      }));
    }
  }

  const externalSignatures = Array.isArray(verificationOptions.signatures) ? verificationOptions.signatures : [];
  for (const signature of externalSignatures) {
    results.push(await verifySuccessorExternalSignature({
      archiveStateBytes: candidate.archiveStateBytes,
      stateId: candidate.stateId,
      signature,
      normalizedPinnedPqPins,
      expectedEd25519Signer,
    }));
  }

  const {
    counts,
    duplicateWarnings,
    selfSignedWarnings,
    unidentifiableSignerWarnings,
    unanchoredArchiveApprovalWarnings,
  } = buildLifecycleVerificationCounts(results);
  const warnings = [];
  for (const result of results) {
    for (const warning of result.warnings || []) warnings.push(warning);
  }
  warnings.push(...pinNormalizationWarnings);
  warnings.push(...selfSignedWarnings);
  warnings.push(...duplicateWarnings);
  warnings.push(...unidentifiableSignerWarnings);
  warnings.push(...unanchoredArchiveApprovalWarnings);

  const policy = evaluateSuccessorArchivePolicy(lifecycleBundle.authPolicy, { counts });
  const timestampInspection = await inspectSuccessorTimestampEvidence({
    bundle: lifecycleBundle,
    externalTimestamps: Array.isArray(verificationOptions.timestamps) ? verificationOptions.timestamps : [],
    signatureResults: results.filter((item) => item.signatureBytes instanceof Uint8Array),
  });
  warnings.push(...(timestampInspection.warnings || []));
  const transitionReport = buildSuccessorTransitionReport(lifecycleBundle, results);
  const sourceEvidenceReport = buildSuccessorSourceEvidenceReport(lifecycleBundle, results);

  const userPinProvided = (
    normalizedPinnedPqPins.length > 0 ||
    expectedEd25519Signer.length > 0
  );
  if (policy.level === 'integrity-only' && counts.cryptographicallyValidArchiveApproval === 0) {
    warnings.push('Archive policy is integrity-only; archive approval is not bound to a verified signer.');
  }
  const invalidSignatureCount = results.filter((item) => item.ok !== true).length;
  if (invalidSignatureCount > 0) {
    warnings.push(`${invalidSignatureCount} detached signature(s) did not verify and were ignored for archive policy evaluation.`);
  }

  return finalizeSuccessorAuthenticityReport({
    verification: {
      provided: results.length > 0,
      results,
      warnings: dedupeWarnings(warnings),
      counts,
      signatureArtifacts: results
        .filter((result) => result.signatureBytes instanceof Uint8Array)
        .map((result) => ({
          id: result.artifactId || result.name,
          name: result.name,
          source: result.source,
          family: result.family,
          format: result.format,
          ok: result.ok === true,
          signatureBytes: result.signatureBytes,
          signatureContentDigestHex: result.signatureContentDigestHex,
          proofIdentityDigestHex: result.proofIdentityDigestHex,
          otsStampedDigestHex: result.otsStampedDigestHex,
          targetRef: result.targetRef,
          targetType: result.targetType,
          transitionIndex: Number.isInteger(result.transitionIndex) ? result.transitionIndex : null,
          maintenancePurposeLabels: Array.isArray(result.maintenancePurposeLabels)
            ? [...result.maintenancePurposeLabels]
            : [],
        })),
      status: {
        archiveApprovalSignatureVerified: counts.validArchiveApproval > 0,
        strongPqSignatureVerified: counts.validArchiveApprovalStrongPq > 0,
        archiveApprovalCryptographicallyVerified: counts.cryptographicallyValidArchiveApproval > 0,
        strongPqArchiveApprovalCryptographicallyVerified: counts.cryptographicallyValidArchiveApprovalStrongPq > 0,
        bundledKeyVerified: counts.archiveApprovalBundledKeyVerifiedTotal > 0,
        externallyPinned: counts.archiveApprovalExternallyPinnedValidTotal > 0,
        authorizedForPolicy: counts.policyEligibleArchiveApproval > 0,
        // Deprecated compatibility aliases.
        signerPinned: counts.archiveApprovalExternallyPinnedValidTotal > 0,
        bundlePinned: false,
        userPinned: counts.archiveApprovalExternallyPinnedValidTotal > 0,
        userPinProvided,
        transitionRecordPresent: transitionReport.present,
        transitionChainValid: transitionReport.chainValid,
        sourceEvidencePresent: sourceEvidenceReport.present,
        maintenanceSignatureVerified: counts.validMaintenance > 0,
        sourceEvidenceSignatureVerified: counts.validSourceEvidence > 0,
        otsEvidenceLinked: timestampInspection.evidence.length > 0,
      },
    },
    policy,
    timestampEvidence: timestampInspection.evidence,
    transitionReport,
    sourceEvidenceReport,
    warnings: dedupeWarnings(warnings),
  });
}

async function evaluateBundlelessSuccessorAuthenticity(candidate, verificationOptions = {}) {
  const {
    pins: normalizedPinnedPqPins,
    warnings: pinNormalizationWarnings,
  } = normalizePqPublicKeyPins({
    pinnedPqPublicKeyFileBytes: verificationOptions.pinnedPqPublicKeyFileBytes ?? verificationOptions.pqPublicKeyFileBytes,
    pinnedPqPublicKeyFileBytesList: verificationOptions.pinnedPqPublicKeyFileBytesList,
    invalidBehavior: 'warn',
    invalidLabel: 'Pinned PQ signer key',
  });
  const expectedEd25519Signer = String(verificationOptions.expectedEd25519Signer || '').trim();
  const results = [];
  const externalSignatures = Array.isArray(verificationOptions.signatures) ? verificationOptions.signatures : [];

  for (const signature of externalSignatures) {
    results.push(await verifySuccessorExternalSignature({
      archiveStateBytes: candidate.archiveStateBytes,
      stateId: candidate.stateId,
      signature,
      normalizedPinnedPqPins,
      expectedEd25519Signer,
    }));
  }

  const {
    counts,
    duplicateWarnings,
    selfSignedWarnings,
    unidentifiableSignerWarnings,
    unanchoredArchiveApprovalWarnings,
  } = buildLifecycleVerificationCounts(results);
  const warnings = [];
  for (const result of results) {
    for (const warning of result.warnings || []) warnings.push(warning);
  }
  warnings.push(...pinNormalizationWarnings);
  warnings.push(...selfSignedWarnings);
  warnings.push(...duplicateWarnings);
  warnings.push(...unidentifiableSignerWarnings);
  warnings.push(...unanchoredArchiveApprovalWarnings);

  const timestampInspection = await inspectSuccessorTimestampEvidence({
    bundle: null,
    externalTimestamps: Array.isArray(verificationOptions.timestamps) ? verificationOptions.timestamps : [],
    signatureResults: results.filter((item) => item.signatureBytes instanceof Uint8Array),
  });
  warnings.push(...(timestampInspection.warnings || []));

  const transitionReport = buildEmptySuccessorTransitionReport({
    archiveId: candidate.archiveId,
    stateId: candidate.stateId,
  });
  const sourceEvidenceReport = buildEmptySuccessorSourceEvidenceReport();
  const userPinProvided = (
    normalizedPinnedPqPins.length > 0 ||
    expectedEd25519Signer.length > 0
  );
  const invalidSignatureCount = results.filter((item) => item.ok !== true).length;
  if (invalidSignatureCount > 0) {
    warnings.push(`${invalidSignatureCount} detached signature(s) did not verify and were ignored for archive policy evaluation.`);
  }
  warnings.push('Lifecycle bundle not provided; archive authenticity policy could not be evaluated.');

  return finalizeSuccessorAuthenticityReport({
    verification: {
      provided: results.length > 0,
      results,
      warnings: dedupeWarnings(warnings),
      counts,
      signatureArtifacts: results
        .filter((result) => result.signatureBytes instanceof Uint8Array)
        .map((result) => ({
          id: result.artifactId || result.name,
          name: result.name,
          source: result.source,
          family: result.family,
          format: result.format,
          ok: result.ok === true,
          signatureBytes: result.signatureBytes,
          signatureContentDigestHex: result.signatureContentDigestHex,
          proofIdentityDigestHex: result.proofIdentityDigestHex,
          otsStampedDigestHex: result.otsStampedDigestHex,
          targetRef: result.targetRef,
          targetType: result.targetType,
          transitionIndex: Number.isInteger(result.transitionIndex) ? result.transitionIndex : null,
          maintenancePurposeLabels: Array.isArray(result.maintenancePurposeLabels)
            ? [...result.maintenancePurposeLabels]
            : [],
        })),
      status: {
        archiveApprovalSignatureVerified: counts.validArchiveApproval > 0,
        strongPqSignatureVerified: counts.validArchiveApprovalStrongPq > 0,
        archiveApprovalCryptographicallyVerified: counts.cryptographicallyValidArchiveApproval > 0,
        strongPqArchiveApprovalCryptographicallyVerified: counts.cryptographicallyValidArchiveApprovalStrongPq > 0,
        bundledKeyVerified: counts.archiveApprovalBundledKeyVerifiedTotal > 0,
        externallyPinned: counts.archiveApprovalExternallyPinnedValidTotal > 0,
        authorizedForPolicy: counts.policyEligibleArchiveApproval > 0,
        // Deprecated compatibility aliases.
        signerPinned: counts.archiveApprovalExternallyPinnedValidTotal > 0,
        bundlePinned: false,
        userPinned: counts.archiveApprovalExternallyPinnedValidTotal > 0,
        userPinProvided,
        transitionRecordPresent: false,
        transitionChainValid: false,
        sourceEvidencePresent: false,
        maintenanceSignatureVerified: false,
        sourceEvidenceSignatureVerified: false,
        otsEvidenceLinked: timestampInspection.evidence.length > 0,
      },
    },
    policy: {
      level: 'unresolved',
      minValidSignatures: 0,
      satisfied: false,
      reason: 'Lifecycle bundle is required to evaluate archive authenticity policy',
    },
    timestampEvidence: timestampInspection.evidence,
    transitionReport,
    sourceEvidenceReport,
    warnings: dedupeWarnings(warnings),
  });
}

export async function verifyArchiveAuthenticity({
  archiveStateBytes,
  lifecycleBundleBytes = null,
  verification = {},
} = {}) {
  if (!(archiveStateBytes instanceof Uint8Array)) {
    throw new Error('verifyArchiveAuthenticity requires archiveStateBytes');
  }

  const parsedArchiveState = parseArchiveStateDescriptorBytes(archiveStateBytes);
  const candidate = {
    archiveId: parsedArchiveState.archiveState.archiveId,
    stateId: parsedArchiveState.stateId,
    archiveStateBytes: parsedArchiveState.bytes,
    archiveState: parsedArchiveState.archiveState,
  };

  if (!(lifecycleBundleBytes instanceof Uint8Array)) {
    return evaluateBundlelessSuccessorAuthenticity(candidate, verification);
  }

  const parsedBundle = await parseLifecycleBundleBytes(lifecycleBundleBytes);
  const canonicalBundleArchiveState = canonicalizeArchiveStateDescriptor(parsedBundle.lifecycleBundle.archiveState);
  if (!bytesEqual(parsedArchiveState.bytes, canonicalBundleArchiveState.bytes)) {
    throw new Error('Provided archive-state descriptor does not match provided lifecycle bundle');
  }
  if (parsedBundle.lifecycleBundle.archiveStateDigest.value !== parsedArchiveState.stateId) {
    throw new Error('Provided lifecycle bundle archiveStateDigest does not match archive-state descriptor');
  }

  return evaluateSuccessorAuthenticity({
    ...candidate,
    cohortId: deriveCohortId({
      archiveId: parsedArchiveState.archiveState.archiveId,
      stateId: parsedArchiveState.stateId,
      cohortBindingDigest: parsedBundle.lifecycleBundle.currentCohortBindingDigest,
    }),
  }, parsedBundle.lifecycleBundle, verification);
}

async function restoreSuccessorFromShards(shards, options = {}) {
  const onLog = options.onLog || (() => {});
  const onWarn = options.onWarn || options.onError || (() => {});
  const erasureRuntime = resolveErasureRuntime(options.erasureRuntime ?? options.erasure);
  const verificationOptions = options.verification || {};
  const keyValidationHooks = options.keyValidationHooks || null;

  const archiveContext = await resolveSuccessorArchiveContext(
    shards,
    verificationOptions,
    evaluateSuccessorAuthenticity,
  );
  const candidate = archiveContext.candidate;
  const group = candidate.shards.slice();
  const embeddedLifecycleBundleDigestsUsed = collectSortedUniqueLifecycleBundleDigests(group);
  const bundleCohortMixed = embeddedLifecycleBundleDigestsUsed.length > 1;
  const prePolicyMixedBundleWarning = buildMixedLifecycleBundleVariantWarning(
    embeddedLifecycleBundleDigestsUsed,
    archiveContext.lifecycleBundleDigestHex,
  );
  if (prePolicyMixedBundleWarning) {
    archiveContext.authenticity.warnings = dedupeWarnings([
      ...(archiveContext.authenticity.warnings || []),
      prePolicyMixedBundleWarning,
    ]);
    archiveContext.authenticity.status = {
      ...(archiveContext.authenticity.status || {}),
      bundleCohortMixed: true,
      mixedLifecycleBundleVariantsWithinCohort: true,
    };
  }
  if (options.enforcePolicy !== false && !archiveContext.authenticity.policy.satisfied) {
    for (const warning of archiveContext.authenticity.warnings || []) {
      onWarn(warning);
    }
    const error = new Error(archiveContext.authenticity.policy.reason);
    error.authenticity = archiveContext.authenticity;
    throw error;
  }
  const archiveState = candidate.archiveState;
  const cohortBinding = candidate.cohortBinding;
  const lifecycleBundle = archiveContext.lifecycleBundle;
  const lifecycleBundleDigestHex = archiveContext.lifecycleBundleDigestHex;

  const rejectedShardIndices = shards
    .filter((shard) => (
      normalizeHexString(shard?.metaJSON?.archiveId) !== candidate.archiveId ||
      normalizeHexString(shard?.metaJSON?.stateId) !== candidate.stateId ||
      normalizeHexString(shard?.metaJSON?.cohortId) !== candidate.cohortId
    ))
    .map((shard) => shard.inputShardIndex);
  const qenc = archiveState.qenc || {};
  const containerId = String(qenc.containerId || '');
  const reconstructed = await reconstructLifecycleCohortMaterial(candidate, {
    erasureRuntime,
    onLog,
    onWarn,
    keyCommitmentLength: KEY_COMMITMENT_MAX_LEN,
    digestHex: async (bytes) => hashBytes(bytes),
    validateQencMeta: (currentArchiveState, qencMetaJSON) => {
      validateContainerPolicyMetadata(qencMetaJSON, { allowLegacyWithoutProfile: false });
      assertArchiveStateMatchesQencMetadata(currentArchiveState, qencMetaJSON);
    },
    keyValidationHooks,
    messages: {
      needThreshold: (threshold, count) => `Need at least ${threshold} matching shards for selected archive/state/cohort, got ${count}`,
      missingKeyCommitment: 'Successor shard is missing required key commitment',
      archiveStateMismatch: 'Exact archive-state byte mismatch inside selected successor cohort',
      cohortBindingMismatch: 'Exact cohort-binding byte mismatch inside selected successor cohort',
      qencHeaderIgnored: (index) => `Shard ${index} carries QENC header fields that do not match the committed archive state; those header fields were ignored.`,
      redundantMetadataMismatch: (index) => `Shard ${index} has inconsistent unauthenticated redundant metadata; committed archive-state/QENC geometry was used instead.`,
      shareLayoutFailure: (index) => `Shard ${index} has an invalid Shamir share length. Share will be skipped.`,
      shareCommitmentFailure: (index) => `Share commitment verification failed for shard ${index}. Share will be skipped.`,
      notEnoughValidShares: (threshold, count) => `Not enough valid shards for Shamir reconstruction: need ${threshold}, have ${count}`,
      shareCommitmentSummary: (count) => `Share commitment failures: ${count} shard(s) rejected.`,
      shareCommitmentVerified: 'Share commitments verified.',
      shardBodyFailure: (index) => `Fragment integrity check failed for shard ${index}. Treating as erasure.`,
      fragmentLayoutFailure: (index) => `Fragment layout validation failed for shard ${index}. Treating as erasure.`,
      shardBodyVerified: 'Shard body hashes verified.',
      tooManyMissingCorrupted: (allowed, total) => `Too many missing/corrupted shards for RS reconstruction: allowed ${allowed}, got ${total}`,
      recoveredPrivateKeyCommitmentFailure: 'Recovered ML-KEM private key does not satisfy the embedded .qenc key commitment.',
      qencHashMismatch: 'Reconstructed .qenc hash does not match archive-state descriptor',
      privateKeyHashMismatch: 'Recovered private key hash does not match shard metadata.',
    },
  });

  const qencBytes = reconstructed.qencBytes;
  const privKey = reconstructed.privKey;
  let materialReturned = false;
  try {
    const recoveredQencHash = normalizeHexString(await hashBytes(qencBytes));
    const expectedQencHash = normalizeHexString(qenc.qencHash);
    const qkeyOk = reconstructed.recoveredKeyCommitmentValidated === true;

    const authenticityWarnings = [...(archiveContext.authenticity.warnings || [])];
    const mixedBundleWarning = buildMixedLifecycleBundleVariantWarning(
      embeddedLifecycleBundleDigestsUsed,
      lifecycleBundleDigestHex
    );
    if (mixedBundleWarning) {
      authenticityWarnings.push(mixedBundleWarning);
    }

    const transitionReport = archiveContext.authenticity.transitionReport;
    const sourceEvidenceReport = archiveContext.authenticity.sourceEvidenceReport;
    const result = {
      qencBytes,
      privKey,
      archiveId: candidate.archiveId,
      stateId: candidate.stateId,
      cohortId: candidate.cohortId,
      containerId,
      containerHash: expectedQencHash,
      privateKeyHashMatchesMetadata: reconstructed.privateKeyHashMatchesMetadata,
      recoveredQencHash,
      rejectedShardIndices,
      ignoredQencHeaderIndices: [...reconstructed.ignoredQencHeaderIndices],
      invalidShareIndices: [...reconstructed.invalidShareIndices],
      corruptedShardIndices: [...reconstructed.corruptedShardIndices],
      missingShardIndices: [...reconstructed.missingShardIndices],
      qencOk: true,
      qkeyOk,
      archiveState,
      archiveStateBytes: candidate.archiveStateBytes,
      archiveStateDigestHex: candidate.archiveStateDigestHex,
      cohortBinding,
      cohortBindingBytes: candidate.cohortBindingBytes,
      cohortBindingDigestHex: candidate.cohortBindingDigestHex,
      lifecycleBundle,
      lifecycleBundleBytes: archiveContext.lifecycleBundleBytes,
      lifecycleBundleDigestHex,
      bundleDigestHex: lifecycleBundleDigestHex,
      embeddedLifecycleBundleDigestsUsed,
      manifestSource: archiveContext.selectionSource,
      selectionSource: archiveContext.selectionSource,
      lifecycleBundleSource: archiveContext.lifecycleBundleSource,
      lifecycleVerification: {
        transitions: transitionReport,
        sourceEvidence: sourceEvidenceReport,
        cohorts: {
          forkDetected: archiveContext.cohortSelection.sameStateForkDetected === true,
          knownCohortIdsForState: [...archiveContext.cohortSelection.knownCohortIdsForState],
          mixedLifecycleBundleVariantsWithinSelectedCohort: bundleCohortMixed,
          mixedLifecycleBundleVariantCohorts: [...archiveContext.cohortSelection.mixedLifecycleBundleVariantCohorts],
          availableLifecycleBundleDigests: [...archiveContext.availableLifecycleBundleDigests],
        },
      },
      authenticity: finalizeSuccessorAuthenticityReport({
        ...archiveContext.authenticity,
        transitionReport,
        sourceEvidenceReport,
        warnings: authenticityWarnings,
      }, {
        integrityVerified: true,
        cohortForkDetected: archiveContext.cohortSelection.sameStateForkDetected === true,
        bundleCohortMixed,
        mixedLifecycleBundleVariantsWithinCohort: bundleCohortMixed,
      }),
    };
    materialReturned = true;
    return result;
  } finally {
    if (!materialReturned) {
      qencBytes.fill(0);
      privKey.fill(0);
    }
  }
}

function prepareRestoreShardInputs(shards, options = {}) {
  const onLog = options.onLog || (() => {});
  const onWarn = options.onWarn || options.onError || (() => {});
  const strict = options.strict ?? true;
  const verificationOptions = options.verification || {};

  if (!Array.isArray(shards) || shards.length === 0) {
    throw new Error('No shards provided');
  }

  if (
    verificationOptions.manifestBytes instanceof Uint8Array ||
    verificationOptions.bundleBytes instanceof Uint8Array
  ) {
    throw new Error('Successor restore does not accept legacy manifest or legacy bundle artifacts.');
  }

  const prepared = [];
  for (let i = 0; i < shards.length; i += 1) {
    const shard = shards[i];
    if (shard?.diagnostics?.errors?.length) {
      if (strict) {
        throw new Error(`Shard parse failed at input index ${i}: ${shard.diagnostics.errors.join('; ')}`);
      }
      continue;
    }
    prepared.push({
      ...shard,
      inputOrder: i,
      inputShardIndex: Number.isInteger(shard?.shardIndex) ? shard.shardIndex : i,
    });
  }
  if (prepared.length === 0) {
    throw new Error('No valid shards after parsing');
  }

  const nonSuccessorIndices = prepared
    .map((shard, index) => (isSuccessorParsedShard(shard) ? null : index))
    .filter((index) => Number.isInteger(index));
  if (nonSuccessorIndices.length > 0) {
    throw new Error(
      `Restore requires prepared successor lifecycle shards only. Non-successor parsed input indices: ${nonSuccessorIndices.join(', ')}.`
    );
  }

  return {
    onLog,
    onWarn,
    prepared,
  };
}

export async function assessRestoreFromShards(shards, options = {}) {
  const erasureRuntime = resolveErasureRuntime(options.erasureRuntime ?? options.erasure);
  const { onLog, onWarn, prepared } = prepareRestoreShardInputs(shards, options);

  return restoreSuccessorFromShards(prepared, {
    ...options,
    onLog,
    onWarn,
    erasureRuntime,
    enforcePolicy: false,
  });
}

export async function restoreFromShards(shards, options = {}) {
  const erasureRuntime = resolveErasureRuntime(options.erasureRuntime ?? options.erasure);
  const { onLog, onWarn, prepared } = prepareRestoreShardInputs(shards, options);

  return restoreSuccessorFromShards(prepared, {
    ...options,
    onLog,
    onWarn,
    erasureRuntime,
  });
}
