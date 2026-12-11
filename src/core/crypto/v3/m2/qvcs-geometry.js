import { V3_SUITES } from '../suite-registry.js';

export const V3_QVCS_HEADER_BYTES = V3_SUITES.sealed1.headerBytes;
export const V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES = 1_048_576;
export const V3_QVCS_PADDING_CAPACITIES = Object.freeze([
  65_536n, 262_144n, 1_048_576n, 4_194_304n, 16_777_216n, 67_108_864n,
  268_435_456n, 536_870_912n, 1_073_741_824n, 2_147_483_648n,
  4_294_967_296n, 8_589_934_592n, 12_884_901_888n,
]);
