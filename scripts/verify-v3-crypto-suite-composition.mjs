import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJsonStrict } from './lib/strict-json.mjs';
import { verifyV3CryptoSuiteCompositionContract } from './lib/v3-crypto-suite-composition.mjs';

export async function runV3CryptoSuiteCompositionCheck({ rootDir = process.cwd() } = {}) {
  const directory = resolve(rootDir, 'docs/schema/v3/crypto-suite');
  const [composition, commonSchema, envelopeSchema, limits, payloadSchema] = await Promise.all([
    readJsonStrict(resolve(directory, 'composition.json')),
    readJsonStrict(resolve(rootDir, 'docs/schema/v3/common-types.schema.json')),
    readJsonStrict(resolve(directory, 'envelope.schema.json')),
    readJsonStrict(resolve(rootDir, 'docs/schema/v3/resource-measurements/limits.json')),
    readJsonStrict(resolve(directory, 'payload-header.schema.json')),
  ]);
  const verified = verifyV3CryptoSuiteCompositionContract({
    composition,
    commonSchema,
    envelopeSchema,
    limits,
    payloadSchema,
  });
  return {
    envelopePrefixBytes: verified.composition.envelopeFrame.prefixBytes,
    payloadPrefixBytes: verified.composition.payloadFrame.prefixBytes,
    slotsMaximum: verified.composition.slots.maximumCount,
    status: verified.composition.status,
  };
}

async function main() {
  const report = await runV3CryptoSuiteCompositionCheck();
  console.log(`V3 crypto-suite composition: VALID PROPOSED-DISABLED (${report.payloadPrefixBytes}-byte payload prefix, ${report.envelopePrefixBytes}-byte envelope prefix, ${report.slotsMaximum} slots maximum)`);
}

const isMain = process.argv[1]
  && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((error) => {
    console.error(`V3 crypto-suite composition: FAIL: ${error?.message || error}`);
    process.exit(1);
  });
}
