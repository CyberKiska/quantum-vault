import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import { parseJsonBytesStrict } from '../../manifest/strict-json.js';
import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
} from './errors.js';
import { V3_EXPLORATORY_CAPABILITY_OBSERVATION_FORMAT } from './capability-probe.js';

export const V3_LOCAL_CAPABILITY_REPORT_PROFILE = 'QV-LOCAL-CAPABILITY-REPORT-CANDIDATE-v1';

const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;

function isRfc3339DateTime(value) {
  if (typeof value !== 'string' || value.length < 20 || value.length > 64) return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/.exec(value);
  if (!match) return false;
  const [, yearText, monthText, dayText, hourText, minuteText, secondText, offsetSign, offsetHourText, offsetMinuteText] = match;
  const year = Number(yearText);
  const month = Number(monthText);
  const day = Number(dayText);
  const hour = Number(hourText);
  const minute = Number(minuteText);
  const second = Number(secondText);
  const offsetHour = offsetHourText === undefined ? 0 : Number(offsetHourText);
  const offsetMinute = offsetMinuteText === undefined ? 0 : Number(offsetMinuteText);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60
    || offsetHour > 23 || offsetMinute > 59) return false;
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const monthDays = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day < 1 || day > monthDays[month - 1]) return false;
  if (second !== 60) return true;
  const signedOffsetMinutes = (offsetSign === '-' ? -1 : 1) * ((offsetHour * 60) + offsetMinute);
  const utcMinutesUnbounded = (hour * 60) + minute - signedOffsetMinutes;
  const dayDelta = Math.floor(utcMinutesUnbounded / (24 * 60));
  const utcMinuteOfDay = ((utcMinutesUnbounded % (24 * 60)) + (24 * 60)) % (24 * 60);
  let utcYear = year;
  let utcMonth = month;
  let utcDay = day + dayDelta;
  if (utcDay === 0) {
    utcMonth -= 1;
    if (utcMonth === 0) {
      utcYear -= 1;
      utcMonth = 12;
    }
    const priorLeap = utcYear % 4 === 0 && (utcYear % 100 !== 0 || utcYear % 400 === 0);
    utcDay = [31, priorLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][utcMonth - 1];
  } else if (utcDay > monthDays[month - 1]) {
    utcDay = 1;
    utcMonth += 1;
    if (utcMonth === 13) {
      utcYear += 1;
      utcMonth = 1;
    }
  }
  const utcLeap = utcYear % 4 === 0 && (utcYear % 100 !== 0 || utcYear % 400 === 0);
  const utcMonthDays = [31, utcLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return utcMinuteOfDay === 1439 && utcDay === utcMonthDays[utcMonth - 1];
}

function failContract() {
  throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) failContract();
  if (JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...expected].sort())) failContract();
}

function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const member of Object.values(value)) deepFreeze(member);
  return Object.freeze(value);
}

export function validateV3LocalCapabilityReport(report) {
  exactKeys(report, [
    'generatedAt',
    'localCapabilityProfile',
    'objectType',
    'operationResults',
    'persistencePolicy',
    'runtime',
    'status',
  ]);
  if (report.localCapabilityProfile !== V3_LOCAL_CAPABILITY_REPORT_PROFILE
    || report.objectType !== 'local-capability-report'
    || !isRfc3339DateTime(report.generatedAt)
    || !['complete', 'incomplete'].includes(report.status)) failContract();
  exactKeys(report.runtime, ['kind', 'name', 'version']);
  if (!['browser', 'node'].includes(report.runtime.kind)
    || typeof report.runtime.name !== 'string' || report.runtime.name.length < 1 || report.runtime.name.length > 128
    || typeof report.runtime.version !== 'string' || report.runtime.version.length < 1 || report.runtime.version.length > 128) failContract();
  exactKeys(report.persistencePolicy, ['contentAddressed', 'exportedByDefault', 'persistedByDefault']);
  if (report.persistencePolicy.contentAddressed !== false
    || report.persistencePolicy.exportedByDefault !== false
    || report.persistencePolicy.persistedByDefault !== false) failContract();
  if (!Array.isArray(report.operationResults) || report.operationResults.length > 255
    || (report.status === 'complete' && report.operationResults.length === 0)) failContract();
  const keys = new Set();
  for (const result of report.operationResults) {
    exactKeys(result, ['operationId', 'providerId', 'result', 'selfTestResult']);
    if (!ASCII_ID.test(result.operationId) || !ASCII_ID.test(result.providerId)
      || !['supported', 'unsupported'].includes(result.result)
      || !['failed', 'incomplete', 'passed'].includes(result.selfTestResult)
      || (result.result === 'supported' && result.selfTestResult !== 'passed')
      || (report.status === 'complete' && result.selfTestResult === 'incomplete')) failContract();
    const key = `${result.operationId}\u0000${result.providerId}`;
    if (keys.has(key)) failContract();
    keys.add(key);
  }
  return deepFreeze(report);
}

export function createV3LocalCapabilityReport({
  capabilityObservations,
  generatedAt = new Date().toISOString(),
  runtime,
}) {
  if (!Array.isArray(capabilityObservations) || capabilityObservations.length === 0) failContract();
  const operationResults = [];
  for (const observation of capabilityObservations) {
    if (observation?.format !== V3_EXPLORATORY_CAPABILITY_OBSERVATION_FORMAT) failContract();
    for (const result of observation.operationResults) {
      operationResults.push({
        operationId: result.operationId,
        providerId: observation.providerId,
        result: result.result,
        selfTestResult: result.selfTestResult,
      });
    }
  }
  operationResults.sort((left, right) => {
    const leftKey = `${left.operationId}\u0000${left.providerId}`;
    const rightKey = `${right.operationId}\u0000${right.providerId}`;
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
  return validateV3LocalCapabilityReport({
    generatedAt,
    localCapabilityProfile: V3_LOCAL_CAPABILITY_REPORT_PROFILE,
    objectType: 'local-capability-report',
    operationResults,
    persistencePolicy: {
      contentAddressed: false,
      exportedByDefault: false,
      persistedByDefault: false,
    },
    runtime: { ...runtime },
    status: 'complete',
  });
}

export function parseV3LocalCapabilityReport(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > 1024 * 1024) failContract();
  return validateV3LocalCapabilityReport(parseJsonBytesStrict(bytes, { maxDepth: 16 }));
}

export function serializeV3LocalCapabilityReport(report) {
  return canonicalizeJsonToBytes(validateV3LocalCapabilityReport(report));
}
