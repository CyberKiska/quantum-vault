import {
  loadPreimageSourceContract,
  summarizePreimageSourceContract,
} from './lib/preimage-source-extractor.mjs';

export async function runPreimageSourceCheck({ rootDir = process.cwd() } = {}) {
  const contract = await loadPreimageSourceContract({ rootDir });
  return summarizePreimageSourceContract(contract);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const report = await runPreimageSourceCheck();
    console.log(`V3 preimage sources: VALID GROUNDWORK (${report.extractablePreimages.length} extractable, ${report.residuals.length} exact residuals; conforming creation remains disabled)`);
  } catch (error) {
    console.error(`V3 preimage sources: INVALID (${error?.message || error})`);
    process.exitCode = 1;
  }
}
