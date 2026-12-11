import { SUITES } from '../suite-registry.js';
import {
  DIGEST_PURPOSES,
  createTypedReference,
  digestHashFrame,
  encodeHashFrame,
} from '../digest-profile.js';
import { DECODER_LIMITS } from '../format/limits.js';
import { RECOVERY_SECRET_PROFILE_ID } from './custody-cohort.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  createDisabledArchiveObjectResult,
  decodeArchiveObject,
  requireExactValue,
  requireHex32,
} from './common.js';

export const RECOVERY_ROUTE_SCHEMA = 'quantum-vault-recovery-route/v3';
export const RECOVERY_ROUTE_VERSION = 3;
export const THRESHOLD_SLOT_SUITE_ID =
  SUITES.thresholdSlot.id;

const REQUIRED_FIELDS = Object.freeze([
  'archiveId',
  'recoverySecretProfileId',
  'routeNonce',
  'schema',
  'thresholdSlotSuiteId',
  'version',
]);

export function readRecoveryRoute({ bytes, digestProvider }) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 1,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const route = decoded.value;

  requireExactValue(
    route.schema,
    RECOVERY_ROUTE_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    route.version,
    RECOVERY_ROUTE_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    route.recoverySecretProfileId,
    RECOVERY_SECRET_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    route.thresholdSlotSuiteId,
    THRESHOLD_SLOT_SUITE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE,
  );
  requireHex32(route.archiveId);
  requireHex32(route.routeNonce);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.recoveryRouteId,
  });
  const identityDigest = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.recoveryRouteId,
  });
  const reference = createTypedReference({
    digest: identityDigest,
    purpose: DIGEST_PURPOSES.recoveryRouteId,
  });

  return createDisabledArchiveObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      nonceFreshnessEstablished: false,
      secretPresent: false,
      universalEnvelopeJoinEstablished: false,
    },
    identityDigest,
    identityFrame,
    metrics: decoded.metrics,
    reference,
    value: route,
  });
}
