import { asciiBytes, bytesEqual } from '../bytes.js';
import { isSupportedStellarSignatureDocumentBytes } from '../auth/stellar-sig.js';
import { verifyQsigAgainstBytes } from '../auth/qsig.js';

const MAGIC_QSIG = asciiBytes('PQSG');
const PIN_MISMATCH_WARNING_PREFIX = 'Pinned PQ signer key did not match';

function dedupeWarnings(warnings) {
  return [...new Set((Array.isArray(warnings) ? warnings : []).filter(Boolean))];
}

export function detectExternalLifecycleSignatureType(signature) {
  const bytes = signature?.bytes;
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) return 'unknown';
  if (bytes.length >= MAGIC_QSIG.length && bytesEqual(bytes.subarray(0, MAGIC_QSIG.length), MAGIC_QSIG)) {
    return 'qsig';
  }
  return isSupportedStellarSignatureDocumentBytes(bytes) ? 'stellar-sig' : 'unknown';
}

export function buildLifecycleVerificationFailureResult({
  family = 'archive-approval',
  source = 'bundle',
  format = 'unknown',
  suite = format === 'qsig' ? 'unknown' : 'ed25519',
  name = 'signature',
  artifactId = name,
  error = 'Verification failed',
  warnings = [],
  targetType = '',
  targetRef = '',
}) {
  return {
    ok: false,
    selfSigned: false,
    family,
    source,
    format,
    suite,
    type: format === 'stellar-sig' ? 'sig' : format,
    embeddedKeyVerified: false,
    bundledKeyVerified: false,
    externallyPinned: false,
    authorizedForPolicy: false,
    bundlePinned: false,
    userPinned: false,
    signerPinned: false,
    strongPq: false,
    name,
    artifactId,
    error,
    warnings: dedupeWarnings(warnings),
    targetType,
    targetRef,
  };
}

export function buildSelfSignedIgnoredWarning(result) {
  const name = String(result?.name || result?.artifactId || 'detached PQ signature').trim();
  return `${name}: detached PQ signature verified only with the embedded signer key and was ignored for archive policy because no external signer pin verified.`;
}

function buildPinnedPqSignerMismatchFailure(verified, mismatchWarning) {
  return {
    ...(verified || {}),
    ok: false,
    selfSigned: false,
    bundledKeyVerified: false,
    externallyPinned: false,
    authorizedForPolicy: false,
    bundlePinned: false,
    userPinned: false,
    signerPinned: false,
    type: 'qsig',
    format: 'qsig',
    error: mismatchWarning,
    warnings: dedupeWarnings([
      ...((verified?.warnings || []).filter((warning) => !String(warning).startsWith(PIN_MISMATCH_WARNING_PREFIX))),
    ]),
  };
}

function safeVerifySuccessorQsigAgainstBytes(options) {
  try {
    return verifyQsigAgainstBytes(options);
  } catch (error) {
    return buildLifecycleVerificationFailureResult({
      format: 'qsig',
      suite: 'unknown',
      error: error?.message || String(error),
    });
  }
}

export function verifySuccessorQsigWithPinnedKeys({
  messageBytes,
  qsigBytes,
  bundlePqPublicKeyFileBytes = null,
  normalizedPinnedPqPins = [],
  requireBundledPqKeyMatch = false,
}) {
  if (normalizedPinnedPqPins.length === 0) {
    return safeVerifySuccessorQsigAgainstBytes({
      messageBytes,
      qsigBytes,
      bundlePqPublicKeyFileBytes,
      pinnedPqPublicKeyFileBytes: null,
      requireBundledPqKeyMatch,
    });
  }

  if (normalizedPinnedPqPins.length === 1) {
    const verified = safeVerifySuccessorQsigAgainstBytes({
      messageBytes,
      qsigBytes,
      bundlePqPublicKeyFileBytes,
      pinnedPqPublicKeyFileBytes: normalizedPinnedPqPins[0].bytes,
      requireBundledPqKeyMatch,
    });
    if (!verified.ok || verified.externallyPinned === true) return verified;
    const mismatchWarning = bundlePqPublicKeyFileBytes instanceof Uint8Array
      ? 'Provided PQ signer keys did not match the bundled signer key.'
      : 'Provided PQ signer keys did not match this verified signature.';
    return buildPinnedPqSignerMismatchFailure({
      ...verified,
      warnings: dedupeWarnings([
        ...(verified.warnings || []).filter((warning) => !String(warning).startsWith(PIN_MISMATCH_WARNING_PREFIX)),
      ]),
    }, mismatchWarning);
  }

  let firstOk = null;
  const matches = [];
  const retainedWarnings = [];
  for (const candidatePin of normalizedPinnedPqPins) {
    const result = safeVerifySuccessorQsigAgainstBytes({
      messageBytes,
      qsigBytes,
      bundlePqPublicKeyFileBytes,
      pinnedPqPublicKeyFileBytes: candidatePin.bytes,
      requireBundledPqKeyMatch,
    });
    if (!firstOk && result.ok) firstOk = result;
    for (const warning of result.warnings || []) {
      if (!String(warning).startsWith(PIN_MISMATCH_WARNING_PREFIX)) retainedWarnings.push(warning);
    }
    if (result.ok && result.externallyPinned === true) matches.push(result);
  }

  if (matches.length > 1) {
    return buildLifecycleVerificationFailureResult({
      format: 'qsig',
      suite: 'unknown',
      error: 'Multiple provided .pqpk files match this detached PQ signature. Keep only one exact PQ pin per signer.',
      warnings: dedupeWarnings(retainedWarnings),
    });
  }
  if (matches.length === 1) {
    return { ...matches[0], warnings: dedupeWarnings(matches[0].warnings || []) };
  }

  const verified = firstOk || safeVerifySuccessorQsigAgainstBytes({
    messageBytes,
    qsigBytes,
    bundlePqPublicKeyFileBytes,
    pinnedPqPublicKeyFileBytes: null,
    requireBundledPqKeyMatch,
  });
  if (!verified.ok) {
    return { ...verified, warnings: dedupeWarnings([...retainedWarnings, ...(verified.warnings || [])]) };
  }
  const mismatchWarning = bundlePqPublicKeyFileBytes instanceof Uint8Array
    ? 'Provided PQ signer keys did not match the bundled signer key.'
    : 'Provided PQ signer keys did not match this verified signature.';
  return buildPinnedPqSignerMismatchFailure({
    ...verified,
    warnings: dedupeWarnings([
      ...retainedWarnings,
      ...(verified.warnings || []).filter((warning) => !String(warning).startsWith(PIN_MISMATCH_WARNING_PREFIX)),
    ]),
  }, mismatchWarning);
}
