import { bytesEqual } from '../bytes.js';
import {
  canonicalizeArchiveStateDescriptor,
  canonicalizeCohortBinding,
  parseArchiveStateDescriptorBytes,
  parseLifecycleBundleBytes,
} from '../lifecycle/artifacts.js';
import {
  mergeLifecycleShardIntoCohortGroups,
  normalizeHexString,
  rehydrateLifecycleBundleForCohort,
} from './lifecycle-cohort-shared.js';

function dedupeWarnings(warnings) {
  return [...new Set((Array.isArray(warnings) ? warnings : []).filter(Boolean))];
}

function collectSuccessorCandidateCohorts(shards) {
  const byIdentity = new Map();
  for (const shard of shards) {
    mergeLifecycleShardIntoCohortGroups(byIdentity, shard, {
      groupLabel: 'candidate set',
      missingIdentityMessage: 'Successor shard is missing archive/state/cohort identity',
    });
  }
  return [...byIdentity.values()];
}

function analyzeSameStateSuccessorCohorts(candidates) {
  const byState = new Map();
  for (const candidate of candidates) {
    const key = `${candidate.archiveId}:${candidate.stateId}`;
    if (!byState.has(key)) {
      byState.set(key, { archiveId: candidate.archiveId, stateId: candidate.stateId, candidates: [] });
    }
    byState.get(key).candidates.push(candidate);
  }

  const states = [...byState.values()].map((entry) => ({
    archiveId: entry.archiveId,
    stateId: entry.stateId,
    candidates: entry.candidates,
    cohortIds: [...new Set(entry.candidates.map((candidate) => candidate.cohortId))].sort(),
    mixedLifecycleBundleVariantCohorts: entry.candidates
      .filter((candidate) => candidate.embeddedLifecycleBundles.size > 1)
      .map((candidate) => candidate.cohortId)
      .sort(),
  })).map((entry) => ({ ...entry, forkDetected: entry.cohortIds.length > 1 }));

  return {
    states,
    byState: new Map(states.map((entry) => [`${entry.archiveId}:${entry.stateId}`, entry])),
  };
}

function buildSameStateForkRejectionMessage(stateAnalysis) {
  return [
    `Multiple valid cohorts were detected for archive ${stateAnalysis.archiveId} state ${stateAnalysis.stateId}.`,
    `Cohort IDs: ${stateAnalysis.cohortIds.join(', ')}.`,
    'Restore rejects mixed same-state cohorts; provide shards from exactly one internally consistent cohort.',
    'Quantum Vault will not auto-select a winner by timestamp, attachment count, or lexical identifier order.',
  ].join(' ');
}

export async function resolveSuccessorArchiveContext(
  shards,
  verificationOptions = {},
  evaluateAuthenticity,
) {
  if (typeof evaluateAuthenticity !== 'function') {
    throw new Error('Successor context resolution requires authenticity evaluation');
  }
  const rawCandidates = collectSuccessorCandidateCohorts(shards);
  if (rawCandidates.length === 0) {
    throw new Error('No valid successor archive/state/cohort candidate sets found');
  }

  let candidates = rawCandidates;
  let selectionSource = 'embedded';
  let uploadedArchiveState = null;
  let stateScopedAnalysis = analyzeSameStateSuccessorCohorts(candidates);
  const selectedArchiveId = normalizeHexString(verificationOptions.selectedArchiveId);
  const selectedStateId = normalizeHexString(verificationOptions.selectedStateId);
  const selectedCohortId = normalizeHexString(verificationOptions.selectedCohortId);

  const applyExplicitCandidateFilter = (field, selectedValue, label, sourceLabel) => {
    if (!selectedValue) return;
    candidates = candidates.filter((candidate) => normalizeHexString(candidate?.[field]) === selectedValue);
    if (candidates.length === 0) {
      throw new Error(`Selected ${label} ${selectedValue} does not match any successor shard candidate.`);
    }
    selectionSource = sourceLabel;
  };

  applyExplicitCandidateFilter('archiveId', selectedArchiveId, 'archiveId', 'selected-archive-id');
  if (verificationOptions.archiveStateBytes instanceof Uint8Array) {
    uploadedArchiveState = parseArchiveStateDescriptorBytes(verificationOptions.archiveStateBytes);
    candidates = candidates.filter((candidate) => bytesEqual(candidate.archiveStateBytes, uploadedArchiveState.bytes));
    if (candidates.length === 0) {
      throw new Error('Provided archive-state descriptor does not match any shard archive/state candidate');
    }
    selectionSource = 'uploaded-archive-state';
  }
  applyExplicitCandidateFilter('stateId', selectedStateId, 'stateId', 'selected-state-id');
  stateScopedAnalysis = analyzeSameStateSuccessorCohorts(candidates);
  applyExplicitCandidateFilter('cohortId', selectedCohortId, 'cohortId', 'selected-cohort-id');

  let lifecycleBundle;
  let lifecycleBundleBytes;
  let lifecycleBundleDigestHex;
  let lifecycleBundleSource = 'embedded';
  let candidate = null;
  const requestedLifecycleBundleDigestHex = normalizeHexString(
    verificationOptions.selectedLifecycleBundleDigestHex,
  );

  if (verificationOptions.lifecycleBundleBytes instanceof Uint8Array) {
    const parsedBundle = await parseLifecycleBundleBytes(verificationOptions.lifecycleBundleBytes);
    if (
      requestedLifecycleBundleDigestHex &&
      requestedLifecycleBundleDigestHex !== normalizeHexString(parsedBundle.digest.value)
    ) {
      throw new Error('Provided lifecycle-bundle bytes do not match selectedLifecycleBundleDigestHex');
    }
    const canonicalBundleArchiveState = canonicalizeArchiveStateDescriptor(parsedBundle.lifecycleBundle.archiveState);
    const canonicalBundleCohortBinding = canonicalizeCohortBinding(parsedBundle.lifecycleBundle.currentCohortBinding);
    if (uploadedArchiveState && !bytesEqual(uploadedArchiveState.bytes, canonicalBundleArchiveState.bytes)) {
      throw new Error('Provided archive-state descriptor does not match provided lifecycle bundle');
    }
    const matching = candidates.filter((item) => (
      item.archiveStateDigestHex === parsedBundle.lifecycleBundle.archiveStateDigest.value &&
      item.cohortBindingDigestHex === parsedBundle.lifecycleBundle.currentCohortBindingDigest.value &&
      bytesEqual(item.archiveStateBytes, canonicalBundleArchiveState.bytes) &&
      bytesEqual(item.cohortBindingBytes, canonicalBundleCohortBinding.bytes)
    ));
    if (matching.length === 0) {
      throw new Error('Provided lifecycle bundle does not match the selected archive/state/cohort candidate');
    }
    if (matching.length > 1) {
      throw new Error('Provided lifecycle bundle matches multiple successor shard candidates unexpectedly');
    }
    candidate = matching[0];
    lifecycleBundle = parsedBundle.lifecycleBundle;
    lifecycleBundleBytes = parsedBundle.bytes;
    lifecycleBundleDigestHex = parsedBundle.digest.value;
    lifecycleBundleSource = 'uploaded-lifecycle-bundle';
    selectionSource = 'uploaded-lifecycle-bundle';
  } else {
    if (candidates.length > 1) {
      if (stateScopedAnalysis.states.length === 1 && stateScopedAnalysis.states[0].forkDetected) {
        throw new Error(buildSameStateForkRejectionMessage(stateScopedAnalysis.states[0]));
      }
      if (uploadedArchiveState || selectedArchiveId || selectedStateId) {
        throw new Error(
          'Selected successor archive/state still matches multiple shard cohorts. Provide the lifecycle bundle or explicitly select one cohort.',
        );
      }
      throw new Error(
        'Multiple successor archive/state/cohort candidate sets were found. Provide the archive-state descriptor, lifecycle bundle, or explicit archive/state/cohort selection to disambiguate.',
      );
    }
    candidate = candidates[0];
    const embeddedDigests = [...candidate.embeddedLifecycleBundles.keys()].sort();
    if (requestedLifecycleBundleDigestHex) {
      const selected = candidate.embeddedLifecycleBundles.get(requestedLifecycleBundleDigestHex);
      if (!selected) {
        throw new Error(`Selected lifecycle-bundle digest ${requestedLifecycleBundleDigestHex} is not present in the chosen archive/state/cohort candidate`);
      }
      ({ lifecycleBundle, lifecycleBundleBytes, lifecycleBundleDigestHex } =
        await rehydrateLifecycleBundleForCohort(candidate, selected, 'Selected embedded lifecycle bundle'));
      lifecycleBundleSource = 'embedded-selected-lifecycle-bundle-digest';
    } else if (embeddedDigests.length === 1) {
      const selected = candidate.embeddedLifecycleBundles.get(embeddedDigests[0]);
      ({ lifecycleBundle, lifecycleBundleBytes, lifecycleBundleDigestHex } =
        await rehydrateLifecycleBundleForCohort(candidate, selected, 'Embedded lifecycle bundle'));
    } else {
      throw new Error(
        'Selected archive/state/cohort carries multiple embedded lifecycle-bundle digests. Provide lifecycle-bundle bytes or explicit operator selection of one embedded bundle digest.',
      );
    }
  }

  const selectedStateAnalysis = stateScopedAnalysis.byState.get(`${candidate.archiveId}:${candidate.stateId}`) || {
    archiveId: candidate.archiveId,
    stateId: candidate.stateId,
    cohortIds: [candidate.cohortId],
    forkDetected: false,
    mixedLifecycleBundleVariantCohorts: candidate.embeddedLifecycleBundles.size > 1 ? [candidate.cohortId] : [],
  };
  const explicitlySelectedLifecycleBundle = (
    lifecycleBundleSource === 'uploaded-lifecycle-bundle' ||
    lifecycleBundleSource === 'embedded-selected-lifecycle-bundle-digest'
  );
  const explicitlySelectedCohort = selectedCohortId === candidate.cohortId;
  if (selectedStateAnalysis.forkDetected && !explicitlySelectedLifecycleBundle && !explicitlySelectedCohort) {
    throw new Error(buildSameStateForkRejectionMessage(selectedStateAnalysis));
  }

  const authenticity = await evaluateAuthenticity(candidate, lifecycleBundle, verificationOptions);
  if (selectedStateAnalysis.forkDetected && (explicitlySelectedLifecycleBundle || explicitlySelectedCohort)) {
    authenticity.warnings = dedupeWarnings([
      ...(authenticity.warnings || []),
      `Multiple valid cohorts remain known for archive ${candidate.archiveId} state ${candidate.stateId}. Proceeding with explicitly selected cohort ${candidate.cohortId}; known cohort IDs: ${selectedStateAnalysis.cohortIds.join(', ')}. Quantum Vault did not auto-select a winner.`,
    ]);
  } else {
    authenticity.warnings = dedupeWarnings(authenticity.warnings || []);
  }

  return {
    candidate,
    lifecycleBundle,
    lifecycleBundleBytes,
    lifecycleBundleDigestHex,
    selectionSource,
    lifecycleBundleSource,
    availableLifecycleBundleDigests: [...candidate.embeddedLifecycleBundles.keys()].sort(),
    cohortSelection: {
      sameStateForkDetected: selectedStateAnalysis.forkDetected,
      knownCohortIdsForState: [...selectedStateAnalysis.cohortIds],
      mixedLifecycleBundleVariantCohorts: [...selectedStateAnalysis.mixedLifecycleBundleVariantCohorts],
      explicitlySelectedCohort,
      explicitlySelectedLifecycleBundle,
    },
    authenticity,
  };
}
