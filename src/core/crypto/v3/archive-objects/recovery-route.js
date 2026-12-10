import { V3_SUITES } from '../suite-registry.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  encodeExploratoryV3HashFrame,
} from '../digest-profile.js';
import { V3_DECODER_LIMITS } from '../format/limits.js';
import { V3_RECOVERY_SECRET_PROFILE_ID } from './custody-cohort.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  createV3DisabledArchiveObjectResult,
  decodeV3ArchiveObject,
  requireV3ExactValue,
  requireV3Hex32,
} from './common.js';

export const V3_RECOVERY_ROUTE_SCHEMA = 'quantum-vault-recovery-route/v3';
export const V3_RECOVERY_ROUTE_VERSION = 3;
export const V3_THRESHOLD_SLOT_SUITE_ID =
  V3_SUITES.thresholdSlot.id;

const REQUIRED_FIELDS = Object.freeze([
  'archiveId',
  'recoverySecretProfileId',
  'routeNonce',
  'schema',
  'thresholdSlotSuiteId',
  'version',
]);

export function readExploratoryV3RecoveryRoute({ bytes, digestProvider }) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: V3_DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 1,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const route = decoded.value;

  requireV3ExactValue(
    route.schema,
    V3_RECOVERY_ROUTE_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    route.version,
    V3_RECOVERY_ROUTE_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    route.recoverySecretProfileId,
    V3_RECOVERY_SECRET_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    route.thresholdSlotSuiteId,
    V3_THRESHOLD_SLOT_SUITE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE,
  );
  requireV3Hex32(route.archiveId);
  requireV3Hex32(route.routeNonce);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.recoveryRouteId,
  });
  const identityDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.recoveryRouteId,
  });
  const reference = createExploratoryV3TypedReference({
    digest: identityDigest,
    purpose: V3_DIGEST_PURPOSES.recoveryRouteId,
  });

  return createV3DisabledArchiveObjectResult({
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
