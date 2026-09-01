import { V3_BYTE_SOURCE_READ_MAXIMUM_BYTES } from './byte-source.js';
import { V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES } from './common.js';
import {
  V3_QVFR_DEFAULT_MAXIMUM_RS_WORK_UNITS,
  V3_QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES,
  V3_QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES,
  V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES,
  V3_QVFR_ORIGINAL_MAXIMUM_BYTES,
  V3_QVFR_TRACKED_SECRET_MAXIMUM_BYTES,
  V3_QVFR_WIRE_MAXIMUM_BYTES,
} from './qvfr.js';
import { V3_QVCS_LOCAL_MAXIMUM_BYTES, V3_QVCS_WIRE_MAXIMUM_BYTES } from './qvcs.js';
import { V3_QVCT_LOCAL_MAXIMUM_BYTES, V3_QVCT_WIRE_MAXIMUM_BYTES } from './qvct.js';
import { V3_QVIC_LOCAL_MAXIMUM_BYTES, V3_QVIC_WIRE_MAXIMUM_BYTES } from './qvic.js';
import { V3_QVRP_LOCAL_MAXIMUM_BYTES, V3_QVRP_WIRE_MAXIMUM_BYTES } from './qvrp.js';

export const V3_M2_TECHNICAL_GATE_ID = 'v3:m2-complete/v1';
export const V3_M2_STABLE_FACADE_ID = 'QV-M2-PERSONAL-BACKUP-FACADE-v1';

const implementation = Object.freeze({
  advertisedMaximumRepresentationBytes: 8 * 1_048_576,
  byteSourceReadMaximumBytes: V3_BYTE_SOURCE_READ_MAXIMUM_BYTES,
  inMemoryRecoveryBatchMaximumBytes: V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES,
  qvctWholeBufferMaximumBytes: V3_QVCT_LOCAL_MAXIMUM_BYTES,
  qvcsWholeBufferMaximumBytes: V3_QVCS_LOCAL_MAXIMUM_BYTES,
  qvicWholeBufferMaximumBytes: V3_QVIC_LOCAL_MAXIMUM_BYTES,
  qvfrOriginalMaximumBytes: V3_QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES,
  qvfrFragmentMaximumBytes: V3_QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES,
  qvrpRetainedPlaintextMaximumBytes: V3_QVRP_LOCAL_MAXIMUM_BYTES,
  rsWorkUnitMaximum: V3_QVFR_DEFAULT_MAXIMUM_RS_WORK_UNITS.toString(10),
  singleSecretAllocationMaximumBytes: V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES,
  trackedLiveSecretMaximumBytes: V3_QVFR_TRACKED_SECRET_MAXIMUM_BYTES,
});

const wire = Object.freeze({
  qvctMaximumBytes: V3_QVCT_WIRE_MAXIMUM_BYTES.toString(10),
  qvcsMaximumBytes: V3_QVCS_WIRE_MAXIMUM_BYTES.toString(10),
  qvicMaximumBytes: V3_QVIC_WIRE_MAXIMUM_BYTES.toString(10),
  qvfrMaximumBytes: V3_QVFR_WIRE_MAXIMUM_BYTES.toString(10),
  qvfrOriginalMaximumBytes: V3_QVFR_ORIGINAL_MAXIMUM_BYTES.toString(10),
  qvrpMaximumBytes: V3_QVRP_WIRE_MAXIMUM_BYTES.toString(10),
});

export const V3_M2_IMPLEMENTATION_PROFILE = Object.freeze({
  conformingBytesEnabled: false,
  facadeId: V3_M2_STABLE_FACADE_ID,
  formatGeneration: 3,
  implementation,
  networkRequired: false,
  participantModeGateRequired: false,
  plaintextReleaseEnabledByDefault: false,
  productionEligible: false,
  providerOperationsEnabledByDefault: false,
  status: 'exploratory-disabled',
  technicalGateId: V3_M2_TECHNICAL_GATE_ID,
  wire,
});
