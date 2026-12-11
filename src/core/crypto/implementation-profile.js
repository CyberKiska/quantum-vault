import { BYTE_SOURCE_READ_MAXIMUM_BYTES } from './byte-source.js';
import { IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES } from './common.js';
import {
  QVFR_DEFAULT_MAXIMUM_RS_WORK_UNITS,
  QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES,
  QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES,
  QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES,
  QVFR_ORIGINAL_MAXIMUM_BYTES,
  QVFR_TRACKED_SECRET_MAXIMUM_BYTES,
  QVFR_WIRE_MAXIMUM_BYTES,
} from './qvfr.js';
import { QVCS_LOCAL_MAXIMUM_BYTES, QVCS_WIRE_MAXIMUM_BYTES } from './qvcs.js';
import { QVCT_LOCAL_MAXIMUM_BYTES, QVCT_WIRE_MAXIMUM_BYTES } from './qvct.js';
import { QVIC_LOCAL_MAXIMUM_BYTES, QVIC_WIRE_MAXIMUM_BYTES } from './qvic.js';
import { QVRP_LOCAL_MAXIMUM_BYTES, QVRP_WIRE_MAXIMUM_BYTES } from './qvrp.js';

export const STABLE_FACADE_ID = 'QV-M2-PERSONAL-BACKUP-FACADE-v1';

const implementation = Object.freeze({
  advertisedMaximumRepresentationBytes: 8 * 1_048_576,
  byteSourceReadMaximumBytes: BYTE_SOURCE_READ_MAXIMUM_BYTES,
  inMemoryRecoveryBatchMaximumBytes: IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES,
  qvctWholeBufferMaximumBytes: QVCT_LOCAL_MAXIMUM_BYTES,
  qvcsWholeBufferMaximumBytes: QVCS_LOCAL_MAXIMUM_BYTES,
  qvicWholeBufferMaximumBytes: QVIC_LOCAL_MAXIMUM_BYTES,
  qvfrOriginalMaximumBytes: QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES,
  qvfrFragmentMaximumBytes: QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES,
  qvrpRetainedPlaintextMaximumBytes: QVRP_LOCAL_MAXIMUM_BYTES,
  rsWorkUnitMaximum: QVFR_DEFAULT_MAXIMUM_RS_WORK_UNITS.toString(10),
  singleSecretAllocationMaximumBytes: QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES,
  trackedLiveSecretMaximumBytes: QVFR_TRACKED_SECRET_MAXIMUM_BYTES,
});

const wire = Object.freeze({
  qvctMaximumBytes: QVCT_WIRE_MAXIMUM_BYTES.toString(10),
  qvcsMaximumBytes: QVCS_WIRE_MAXIMUM_BYTES.toString(10),
  qvicMaximumBytes: QVIC_WIRE_MAXIMUM_BYTES.toString(10),
  qvfrMaximumBytes: QVFR_WIRE_MAXIMUM_BYTES.toString(10),
  qvfrOriginalMaximumBytes: QVFR_ORIGINAL_MAXIMUM_BYTES.toString(10),
  qvrpMaximumBytes: QVRP_WIRE_MAXIMUM_BYTES.toString(10),
});

export const IMPLEMENTATION_PROFILE = Object.freeze({
  conformingBytesEnabled: false,
  facadeId: STABLE_FACADE_ID,
  formatGeneration: 3,
  implementation,
  networkRequired: false,
  participantModeGateRequired: false,
  plaintextReleaseEnabledByDefault: false,
  productionEligible: false,
  providerOperationsEnabledByDefault: false,
  status: 'exploratory-disabled',
  wire,
});
