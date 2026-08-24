import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJsonStrict } from './lib/strict-json.mjs';
import { verifyV3MlKem1024KeyProfile } from './lib/v3-ml-kem-key-profile.mjs';

export async function runV3MlKemKeyProfileCheck({ rootDir = process.cwd() } = {}) {
  const profile = await readJsonStrict(resolve(rootDir, 'docs/schema/v3/key-objects/ml-kem-1024-profile.json'));
  verifyV3MlKem1024KeyProfile(profile);
  return {
    privateWrapperBytes: profile.portablePrivateInterchange.totalBytes,
    publicKeyBytes: profile.algorithm.encapsulationKeyBytes,
    publicWrapperBytes: profile.publicImportWrapper.totalBytes,
    status: profile.status,
  };
}

async function main() {
  const report = await runV3MlKemKeyProfileCheck();
  console.log(`V3 ML-KEM key profile: VALID PROPOSED-DISABLED (${report.publicKeyBytes}-byte raw ek, ${report.publicWrapperBytes}-byte SPKI, ${report.privateWrapperBytes}-byte seed wrapper)`);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) main().catch((error) => {
  console.error(`V3 ML-KEM key profile: FAIL: ${error?.message || error}`);
  process.exit(1);
});
