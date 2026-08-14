function ensurePositiveInteger(value, field, min = 1) {
  if (!Number.isInteger(value) || value < min) throw new Error(`Invalid ${field}`);
  return value;
}

export function evaluateSuccessorArchivePolicy(authPolicy, verification) {
  const counts = verification?.counts || {
    cryptographicallyValidArchiveApproval: 0,
    cryptographicallyValidArchiveApprovalStrongPq: 0,
    policyEligibleArchiveApproval: 0,
    policyEligibleArchiveApprovalStrongPq: 0,
  };
  const cryptographicallyValid = counts.cryptographicallyValidArchiveApproval || 0;
  const policyEligible = counts.policyEligibleArchiveApproval || 0;
  const policyEligibleStrongPq = counts.policyEligibleArchiveApprovalStrongPq || 0;
  const minValidSignatures = ensurePositiveInteger(
    Number(authPolicy.minValidSignatures),
    'authPolicy.minValidSignatures',
  );
  const level = String(authPolicy.level || '');

  if (level === 'integrity-only') {
    return {
      level,
      minValidSignatures,
      satisfied: true,
      validArchiveApprovals: policyEligible,
      cryptographicallyValidArchiveApprovals: cryptographicallyValid,
      externallyPinnedArchiveApprovals: policyEligible,
      deficits: { missingArchiveApprovals: 0, missingStrongPqApprovals: 0 },
      reason: 'integrity-only policy does not require signatures',
    };
  }

  if (level === 'any-signature') {
    const satisfied = policyEligible >= minValidSignatures;
    return {
      level,
      minValidSignatures,
      satisfied,
      validArchiveApprovals: policyEligible,
      cryptographicallyValidArchiveApprovals: cryptographicallyValid,
      externallyPinnedArchiveApprovals: policyEligible,
      deficits: {
        missingArchiveApprovals: Math.max(0, minValidSignatures - policyEligible),
        missingStrongPqApprovals: 0,
      },
      reason: satisfied
        ? 'required externally pinned archive-approval signature count satisfied'
        : policyEligible === 0 && cryptographicallyValid > 0
          ? 'verified archive-approval signatures lack an external signer pin'
          : policyEligible === 0
            ? 'no verified archive-approval signature satisfies archive policy'
            : `externally pinned archive-approval signature threshold not satisfied (${policyEligible}/${minValidSignatures})`,
    };
  }

  if (level === 'strong-pq-signature') {
    const satisfied = policyEligible >= minValidSignatures && policyEligibleStrongPq >= 1;
    return {
      level,
      minValidSignatures,
      satisfied,
      validArchiveApprovals: policyEligible,
      validStrongPqArchiveApprovals: policyEligibleStrongPq,
      cryptographicallyValidArchiveApprovals: cryptographicallyValid,
      cryptographicallyValidStrongPqArchiveApprovals: counts.cryptographicallyValidArchiveApprovalStrongPq || 0,
      externallyPinnedArchiveApprovals: policyEligible,
      deficits: {
        missingArchiveApprovals: Math.max(0, minValidSignatures - policyEligible),
        missingStrongPqApprovals: policyEligibleStrongPq >= 1 ? 0 : 1,
      },
      reason: satisfied
        ? 'required externally pinned strong PQ archive-approval signature present'
        : policyEligible < minValidSignatures
          ? cryptographicallyValid > 0 && policyEligible === 0
            ? 'verified archive-approval signatures lack an external signer pin'
            : `externally pinned archive-approval signature threshold not satisfied (${policyEligible}/${minValidSignatures})`
          : 'no externally pinned strong PQ archive-approval signature satisfies archive policy',
    };
  }

  throw new Error(`Unsupported authPolicy.level: ${authPolicy.level}`);
}
