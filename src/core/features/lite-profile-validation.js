import {
  LITE_MAX_SHARDS,
  LITE_MAX_THRESHOLD_PERCENT,
  LITE_MIN_SHARDS,
  LITE_MIN_THRESHOLD_PERCENT,
} from './lite-threshold-params.js';

export const LITE_MAX_INPUT_FILES = 256;
export const LITE_MAX_INPUT_AGGREGATE_BYTES = 8 * 1024 * 1024;

function boundedIntegerValue(value, minimum, maximum) {
  const number = Number(value);
  return Number.isInteger(number) && number >= minimum && number <= maximum
    ? number
    : null;
}

export function readLiteCreateProfile(nValue, thresholdValue) {
  const n = boundedIntegerValue(nValue, LITE_MIN_SHARDS, LITE_MAX_SHARDS);
  const thresholdPercent = boundedIntegerValue(
    thresholdValue,
    LITE_MIN_THRESHOLD_PERCENT,
    LITE_MAX_THRESHOLD_PERCENT,
  );
  return n === null || thresholdPercent === null ? null : { n, thresholdPercent };
}

export function liteInputSelectionWithinProfile(fileList) {
  const count = Number(fileList?.length || 0);
  if (!Number.isSafeInteger(count) || count === 0 || count > LITE_MAX_INPUT_FILES) return false;
  let aggregate = 0;
  for (let index = 0; index < count; index += 1) {
    const size = Number(fileList[index]?.size);
    if (!Number.isSafeInteger(size) || size < 0) return false;
    if (aggregate > LITE_MAX_INPUT_AGGREGATE_BYTES - size) return false;
    aggregate += size;
  }
  return true;
}
