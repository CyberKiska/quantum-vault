import {
  canonicalizeSourceEvidence,
  inspectLifecycleTransitions,
} from '../lifecycle/artifacts.js';
import { normalizeHexString } from './lifecycle-cohort-shared.js';

function dedupeWarnings(warnings) {
  return [...new Set((Array.isArray(warnings) ? warnings : []).filter(Boolean))];
}

export function buildSuccessorTransitionReport(lifecycleBundle, signatureResults = []) {
  const inspection = inspectLifecycleTransitions(lifecycleBundle);
  const maintenanceByDigest = new Map();
  for (const result of Array.isArray(signatureResults) ? signatureResults : []) {
    if (String(result?.family || '') !== 'maintenance') continue;
    const digestHex = normalizeHexString(result?.targetDigest?.value);
    if (!digestHex) continue;
    if (!maintenanceByDigest.has(digestHex)) {
      maintenanceByDigest.set(digestHex, { signatureIds: [], verifiedSignatureIds: [], purposeLabels: [] });
    }
    const entry = maintenanceByDigest.get(digestHex);
    const signatureId = result?.artifactId || result?.name || '';
    if (signatureId) {
      entry.signatureIds.push(signatureId);
      if (result?.ok === true) entry.verifiedSignatureIds.push(signatureId);
    }
    entry.purposeLabels.push(...(Array.isArray(result?.maintenancePurposeLabels) ? result.maintenancePurposeLabels : []));
  }

  const records = inspection.records.map((record) => {
    const maintenance = maintenanceByDigest.get(record.digest.value) || {
      signatureIds: [], verifiedSignatureIds: [], purposeLabels: [],
    };
    return {
      index: record.index,
      digestHex: record.digest.value,
      transitionType: record.transitionRecord.transitionType,
      archiveId: record.transitionRecord.archiveId,
      fromStateId: record.transitionRecord.fromStateId,
      toStateId: record.transitionRecord.toStateId,
      fromCohortId: record.transitionRecord.fromCohortId,
      toCohortId: record.transitionRecord.toCohortId,
      fromCohortBindingDigest: record.transitionRecord.fromCohortBindingDigest,
      toCohortBindingDigest: record.transitionRecord.toCohortBindingDigest,
      maintenanceSignatureIds: [...new Set(maintenance.signatureIds)].sort(),
      verifiedMaintenanceSignatureIds: [...new Set(maintenance.verifiedSignatureIds)].sort(),
      maintenanceSignatureCount: [...new Set(maintenance.signatureIds)].length,
      verifiedMaintenanceSignatureCount: [...new Set(maintenance.verifiedSignatureIds)].length,
      maintenancePurposeLabels: [...new Set([
        ...(Array.isArray(record.maintenancePurposeLabels) ? record.maintenancePurposeLabels : []),
        ...maintenance.purposeLabels,
      ])].sort(),
    };
  });

  return {
    present: inspection.present,
    chainValid: inspection.chainValid,
    validationScope: inspection.validationScope,
    count: records.length,
    signed: records.some((record) => record.maintenanceSignatureCount > 0),
    maintenanceSignatureVerified: records.some((record) => record.verifiedMaintenanceSignatureCount > 0),
    maintenancePurposeLabels: [...new Set(records.flatMap((record) => record.maintenancePurposeLabels))].sort(),
    currentArchiveId: inspection.archiveId,
    currentStateId: inspection.stateId,
    currentCohortId: inspection.currentCohortId,
    currentCohortBindingDigestHex: inspection.currentCohortBindingDigest.value,
    records,
  };
}

export function buildSuccessorSourceEvidenceReport(lifecycleBundle, signatureResults = []) {
  const sourceEvidenceByDigest = new Map();
  for (const result of Array.isArray(signatureResults) ? signatureResults : []) {
    if (String(result?.family || '') !== 'source-evidence') continue;
    const digestHex = normalizeHexString(result?.targetDigest?.value);
    if (!digestHex) continue;
    if (!sourceEvidenceByDigest.has(digestHex)) {
      sourceEvidenceByDigest.set(digestHex, { signatureIds: [], verifiedSignatureIds: [] });
    }
    const entry = sourceEvidenceByDigest.get(digestHex);
    const signatureId = result?.artifactId || result?.name || '';
    if (signatureId) {
      entry.signatureIds.push(signatureId);
      if (result?.ok === true) entry.verifiedSignatureIds.push(signatureId);
    }
  }

  const records = (Array.isArray(lifecycleBundle?.sourceEvidence) ? lifecycleBundle.sourceEvidence : []).map((sourceEvidence, index) => {
    const digestHex = canonicalizeSourceEvidence(sourceEvidence).digest.value;
    const signatures = sourceEvidenceByDigest.get(digestHex) || {
      signatureIds: [], verifiedSignatureIds: [],
    };
    const signatureIds = [...new Set(signatures.signatureIds)].sort();
    const verifiedSignatureIds = [...new Set(signatures.verifiedSignatureIds)].sort();
    const externalSourceSignatureRefs = Array.isArray(sourceEvidence.externalSourceSignatureRefs)
      ? [...sourceEvidence.externalSourceSignatureRefs]
      : [];
    const descriptiveFieldNames = typeof sourceEvidence.mediaType === 'string' && sourceEvidence.mediaType.length > 0
      ? ['mediaType']
      : [];
    return {
      index,
      digestHex,
      targetRef: `source-evidence:sha3-512:${digestHex}`,
      relationType: sourceEvidence.relationType,
      sourceObjectType: sourceEvidence.sourceObjectType,
      sourceDigests: sourceEvidence.sourceDigests.map((digest) => ({ ...digest })),
      externalSourceSignatureRefs,
      externalSourceSignatureRefCount: externalSourceSignatureRefs.length,
      descriptiveFieldNames,
      mediaType: sourceEvidence.mediaType || null,
      sourceEvidenceSignatureIds: signatureIds,
      verifiedSourceEvidenceSignatureIds: verifiedSignatureIds,
      sourceEvidenceSignatureCount: signatureIds.length,
      verifiedSourceEvidenceSignatureCount: verifiedSignatureIds.length,
    };
  });

  return {
    present: records.length > 0,
    count: records.length,
    signed: records.some((record) => record.sourceEvidenceSignatureCount > 0),
    signatureVerified: records.some((record) => record.verifiedSourceEvidenceSignatureCount > 0),
    sourceEvidenceSignatureCount: records.reduce((sum, record) => sum + record.sourceEvidenceSignatureCount, 0),
    verifiedSourceEvidenceSignatureCount: records.reduce((sum, record) => sum + record.verifiedSourceEvidenceSignatureCount, 0),
    externalSourceSignatureRefCount: records.reduce((sum, record) => sum + record.externalSourceSignatureRefCount, 0),
    externalSourceSignatureRefsPresent: records.some((record) => record.externalSourceSignatureRefCount > 0),
    descriptiveFieldNames: [...new Set(records.flatMap((record) => record.descriptiveFieldNames))].sort(),
    records,
  };
}

export function buildEmptySuccessorTransitionReport({ archiveId = '', stateId = '' } = {}) {
  return {
    present: false,
    chainValid: false,
    validationScope: 'unavailable',
    count: 0,
    signed: false,
    maintenanceSignatureVerified: false,
    maintenancePurposeLabels: [],
    currentArchiveId: archiveId,
    currentStateId: stateId,
    currentCohortId: '',
    currentCohortBindingDigestHex: '',
    records: [],
  };
}

export function buildEmptySuccessorSourceEvidenceReport() {
  return {
    present: false,
    count: 0,
    signed: false,
    signatureVerified: false,
    sourceEvidenceSignatureCount: 0,
    verifiedSourceEvidenceSignatureCount: 0,
    externalSourceSignatureRefCount: 0,
    externalSourceSignatureRefsPresent: false,
    descriptiveFieldNames: [],
    records: [],
  };
}

function buildSuccessorAuthenticityStatus(report, {
  integrityVerified = true,
  cohortForkDetected = false,
  bundleCohortMixed = false,
  mixedLifecycleBundleVariantsWithinCohort = bundleCohortMixed,
} = {}) {
  const verificationStatus = report?.verification?.status || {};
  const policySatisfied = report?.policy?.satisfied === true;
  const bundledKeyVerified = verificationStatus.bundledKeyVerified === true;
  const externallyPinned = verificationStatus.externallyPinned === true;
  return {
    integrityVerified,
    archiveApprovalSignatureVerified: verificationStatus.archiveApprovalSignatureVerified === true,
    strongPqSignatureVerified: verificationStatus.strongPqSignatureVerified === true,
    archiveApprovalCryptographicallyVerified: verificationStatus.archiveApprovalCryptographicallyVerified === true,
    strongPqArchiveApprovalCryptographicallyVerified: verificationStatus.strongPqArchiveApprovalCryptographicallyVerified === true,
    bundledKeyVerified,
    externallyPinned,
    authorizedForPolicy: verificationStatus.authorizedForPolicy === true,
    signerPinned: externallyPinned,
    bundlePinned: false,
    userPinned: externallyPinned,
    userPinProvided: verificationStatus.userPinProvided === true,
    transitionRecordPresent: verificationStatus.transitionRecordPresent === true,
    transitionChainValid: verificationStatus.transitionChainValid === true,
    sourceEvidencePresent: verificationStatus.sourceEvidencePresent === true,
    cohortForkDetected,
    bundleCohortMixed,
    mixedLifecycleBundleVariantsWithinCohort,
    maintenanceSignatureVerified: verificationStatus.maintenanceSignatureVerified === true,
    sourceEvidenceSignatureVerified: verificationStatus.sourceEvidenceSignatureVerified === true,
    otsEvidenceLinked: verificationStatus.otsEvidenceLinked === true,
    policySatisfied,
    archivePolicySatisfied: policySatisfied,
  };
}

export function finalizeSuccessorAuthenticityReport(report, statusOptions = {}) {
  return {
    ...report,
    warnings: dedupeWarnings(report?.warnings || []),
    status: buildSuccessorAuthenticityStatus(report, statusOptions),
  };
}
