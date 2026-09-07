import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { buildV3M2RecoveryFixture } from '../tests/helpers/v3-m2-recovery-fixture.mjs';

const OUTPUT = 'docs/schema/corpus/v3/m2/recovery-pipeline';

function digest(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

async function writeFamily(id, options) {
  const fixture = await buildV3M2RecoveryFixture(options);
  const files = [];
  for (let index = 0; index < fixture.capsules.length; index += 1) {
    const file = `${id}-capsule-${index}.qvic`;
    await writeFile(`${OUTPUT}/${file}`, fixture.capsules[index]);
    files.push({ file, sha3_512: digest(fixture.capsules[index]) });
  }
  return { files, fixture };
}

await mkdir(OUTPUT, { recursive: true });
const positive = await writeFamily('positive', {});
const slotTag = await writeFamily('slot-tag-tamper', { slotTagTamper: true });
const payloadTag = await writeFamily('payload-tag-tamper', { payloadTagTamper: true });
const qvrpEntry = await writeFamily('qvrp-entry-tamper', { qvrpEntryTamper: true });
const commitmentCases = [];
for (const manifestCommitmentTamper of ['payload', 'state', 'both']) {
  const { files, fixture } = await writeFamily(`manifest-${manifestCommitmentTamper}`, {
    manifestCommitmentTamper,
  });
  commitmentCases.push({
    capsules: files,
    expectedPlaintextCallbackCount: 0,
    expectedProviderWorkCount: manifestCommitmentTamper === 'both' ? 8 : 0,
    expectedWorkCount: manifestCommitmentTamper === 'both' ? 24_592 : 24_576,
    expectedCohortRef: fixture.expectedCohortRef,
    firstFailingStage: 11,
    firstFailingSuborder: manifestCommitmentTamper === 'both' ? 9 : 4,
    id: `manifest-${manifestCommitmentTamper}-commitment-substitution`,
    outcome: 'negative',
    publicErrorClass: 'fixity-failed',
  });
}
const index = {
  allocationCeilingBytes: 1_048_576,
  corpus: 'quantum-vault-v3-m2-recovery-pipeline/v1',
  expectedEntryHex: Buffer.from(positive.fixture.expectedEntry).toString('hex'),
  expectedCohortRef: positive.fixture.expectedCohortRef,
  fragmentRecoveryCount: 2,
  networkResolutionCount: 0,
  shareThreshold: 2,
  status: 'exploratory-disabled',
  vectors: [
    ...commitmentCases,
    {
      capsules: positive.files,
      expectedPlaintextCallbackCount: 1,
      expectedProviderWorkCount: 8,
      expectedWorkCount: 24_592,
      expectedCohortRef: positive.fixture.expectedCohortRef,
      firstFailingStage: null,
      id: 'positive-all-extras',
      outcome: 'positive',
      publicErrorClass: null,
    },
    {
      capsules: positive.files.slice(0, 2),
      expectedPlaintextCallbackCount: 1,
      expectedProviderWorkCount: 8,
      expectedWorkCount: 16_400,
      expectedCohortRef: positive.fixture.expectedCohortRef,
      firstFailingStage: null,
      id: 'positive-threshold',
      outcome: 'positive',
      publicErrorClass: null,
    },
    {
      capsules: positive.files.slice(0, 1),
      expectedPlaintextCallbackCount: 0,
      expectedProviderWorkCount: 0,
      expectedWorkCount: 0,
      expectedCohortRef: positive.fixture.expectedCohortRef,
      firstFailingStage: 11,
      firstFailingSuborder: 2,
      id: 'fragment-and-share-loss',
      outcome: 'negative',
      publicErrorClass: 'insufficient-fragment-coverage',
    },
    {
      capsules: slotTag.files,
      expectedPlaintextCallbackCount: 0,
      expectedProviderWorkCount: 4,
      expectedWorkCount: 24_592,
      expectedCohortRef: slotTag.fixture.expectedCohortRef,
      firstFailingStage: 11,
      firstFailingSuborder: 7,
      id: 'slot-set-tag-tamper',
      outcome: 'negative',
      publicErrorClass: 'slot-authentication-failed',
    },
    {
      capsules: payloadTag.files,
      expectedPlaintextCallbackCount: 0,
      expectedProviderWorkCount: 8,
      expectedWorkCount: 24_592,
      expectedCohortRef: payloadTag.fixture.expectedCohortRef,
      firstFailingStage: 11,
      firstFailingSuborder: 8,
      id: 'payload-final-tag-tamper',
      outcome: 'negative',
      publicErrorClass: 'payload-authentication-failed',
    },
    {
      capsules: qvrpEntry.files,
      expectedPlaintextCallbackCount: 0,
      expectedProviderWorkCount: 8,
      expectedWorkCount: 24_592,
      expectedCohortRef: qvrpEntry.fixture.expectedCohortRef,
      firstFailingStage: 11,
      firstFailingSuborder: 9,
      id: 'qvrp-entry-fixity-tamper',
      outcome: 'negative',
      publicErrorClass: 'fixity-failed',
    },
  ],
};
index.vectors = index.vectors.map((vector) => ({
  allocationCeilingBytes: 1_048_576,
  cancellationInjectionPoint: null,
  quarantineTreatment: vector.outcome === 'negative' ? 'terminal-no-release' : 'not-applicable',
  ...vector,
}));
await writeFile(`${OUTPUT}/index.json`, `${JSON.stringify(index, null, 2)}\n`);
