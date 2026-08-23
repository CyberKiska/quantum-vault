import {
  loadV3PreimageSourceContract,
  summarizeV3PreimageSourceContract,
} from './lib/v3-preimage-source-extractor.mjs';

export async function runV3PreimageSourceCheck({ rootDir = process.cwd() } = {}) {
  const contract = await loadV3PreimageSourceContract({ rootDir });
  return summarizeV3PreimageSourceContract(contract);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const report = await runV3PreimageSourceCheck();
    console.log(`V3 preimage sources: VALID GROUNDWORK (${report.extractablePreimages.length} extractable, ${report.residuals.length} exact residuals; conforming creation remains disabled)`);
  } catch (error) {
    console.error(`V3 preimage sources: INVALID (${error?.message || error})`);
    process.exitCode = 1;
  }
}
