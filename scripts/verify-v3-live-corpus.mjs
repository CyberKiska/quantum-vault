import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import * as nodeCrypto from 'node:crypto';
import { runBrowserV3ExploratoryPublicSelfTest } from '../src/core/crypto/v3/providers/browser-v3-plan.js';
import { runNodeV3ApiPublicSelfTest } from '../src/core/crypto/v3/providers/node-v3-plan.js';
import { readJsonStrict } from './lib/strict-json.mjs';
import { runV3CorpusManifestCheck } from './verify-v3-corpus-manifest.mjs';
import { runV3CryptoSuiteCompositionKatCheck } from './verify-v3-crypto-suite-composition-kat.mjs';
import { runV3MlKemKeyKatCheck } from './verify-v3-ml-kem-key-kat.mjs';
import { verifyV3PreimageKats } from './verify-v3-preimage-kats.mjs';
import { verifyV3ReleaseEvidenceInstances } from './verify-v3-release-evidence-instances.mjs';

const execFileAsync = promisify(execFile);
const INDEX_PATH = 'docs/schema/corpus/v3/index.json';
const FORMAT_TEST_PATH = 'tests/core/v3-format-corpus.test.mjs';
const MERKLE_TEST_PATH = 'tests/core/v3-merkle-corpus.test.mjs';
const M2_QENC_RECORD_TEST_PATH = 'tests/core/v3-qenc-record-corpus.test.mjs';
const M2_QVCL_GRAPH_TEST_PATH = 'tests/core/v3-m2-qvcl-graph.test.mjs';
const M2_QVIC_JOIN_TEST_PATH = 'tests/core/v3-m2-qvic-joins.test.mjs';
const M2_QVCS_OPEN_TEST_PATH = 'tests/core/v3-m2-qvcs-open.test.mjs';
const M2_RECOVERY_PIPELINE_TEST_PATH = 'tests/core/v3-m2-recovery-stage11.test.mjs';
const M2_STRUCTURAL_READER_TEST_PATH = 'tests/core/v3-m2-qvcl-qvic-qvct.test.mjs';
const QSIG_TEST_PATH = 'tests/core/qsig-v3.test.mjs';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function formatError(error) {
  if (error instanceof Error) return error.message;
  return String(error);
}

async function runNodeTestFile(rootDir, path) {
  await readFile(resolve(rootDir, path));
  await execFileAsync(process.execPath, ['--test', path], {
    cwd: rootDir,
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
    timeout: 120_000,
  });
}

async function verifyMerkleDeterministicRegeneration(rootDir) {
  const directory = await mkdtemp(resolve(tmpdir(), 'qv-v3-merkle-regeneration-'));
  const generatedPath = resolve(directory, 'cohort-merkle.json');
  const generatorPath = resolve(rootDir, 'scripts/generate-v3-merkle-reference.py');
  const committedPath = resolve(
    rootDir,
    'docs/schema/corpus/v3/vectors/merkle/cohort-merkle.json',
  );
  try {
    await execFileAsync('python3', [generatorPath, generatedPath], {
      cwd: rootDir,
      encoding: 'utf8',
      maxBuffer: 1024 * 1024,
      timeout: 120_000,
    });
    const [generated, committed] = await Promise.all([
      readFile(generatedPath),
      readFile(committedPath),
    ]);
    assert(generated.equals(committed),
      'v3 Merkle corpus differs from deterministic standard-library regeneration');
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
}

function createLiveHandlerRegistry(rootDir) {
  return new Map([
    ['crypto-suite-composition', async () => {
      const report = await runV3CryptoSuiteCompositionKatCheck({ rootDir });
      return { cases: 1, envelopeId: report.envelopeId, payloadId: report.payloadId };
    }],
    ['format-decoder', async () => {
      const corpus = await readJsonStrict(resolve(
        rootDir,
        'docs/schema/corpus/v3/vectors/format-decoder.json',
      ));
      await runNodeTestFile(rootDir, FORMAT_TEST_PATH);
      return { cases: corpus.cases.length };
    }],
    ['merkle', async () => {
      const corpus = await readJsonStrict(resolve(
        rootDir,
        'docs/schema/corpus/v3/vectors/merkle/cohort-merkle.json',
      ));
      await verifyMerkleDeterministicRegeneration(rootDir);
      await runNodeTestFile(rootDir, MERKLE_TEST_PATH);
      return {
        negativeCases: corpus.negativeCases.length,
        proofs: corpus.trees.reduce((total, entry) => total + entry.proofs.length, 0),
        regeneration: 'exact-byte-match',
        trees: corpus.trees.length,
      };
    }],
    ['m2-qenc-records', async () => {
      await runNodeTestFile(rootDir, M2_QENC_RECORD_TEST_PATH);
      return { cases: 4, plaintextCallbacksOnFailure: 0 };
    }],
    ['m2-qvcl-graph', async () => {
      await runNodeTestFile(rootDir, M2_QVCL_GRAPH_TEST_PATH);
      return { cases: 4, networkResolutions: 0 };
    }],
    ['m2-qvic-joins', async () => {
      await runNodeTestFile(rootDir, M2_QVIC_JOIN_TEST_PATH);
      return { cases: 3, plaintextCallbacksOnFailure: 0 };
    }],
    ['m2-qvcs-open', async () => {
      await runNodeTestFile(rootDir, M2_QVCS_OPEN_TEST_PATH);
      return { cases: 3, innerCapsuleCallbacksOnFailure: 0, networkResolutions: 0 };
    }],
    ['m2-sealed-recovery', async () => {
      await runNodeTestFile(rootDir, M2_QVCS_OPEN_TEST_PATH);
      return { cases: 1, networkResolutions: 0, plaintextCallbacksOnFailure: 0 };
    }],
    ['m2-recovery-pipeline', async () => {
      await runNodeTestFile(rootDir, M2_RECOVERY_PIPELINE_TEST_PATH);
      return { cases: 6, networkResolutions: 0, plaintextCallbacksOnFailure: 0 };
    }],
    ['m2-structural-readers', async () => {
      await runNodeTestFile(rootDir, M2_STRUCTURAL_READER_TEST_PATH);
      return { cases: 17, laterPhasesEvaluated: false };
    }],
    ['ml-kem-key-object', async () => {
      const report = await runV3MlKemKeyKatCheck({ rootDir });
      return { cases: 1, publicKeyReference: report.publicKeyReference };
    }],
    ['preimage-identities', async () => {
      const report = await verifyV3PreimageKats({ rootDir });
      return { cases: report.vectors };
    }],
    ['provider-public-kats', async () => {
      const nodeReport = await runNodeV3ApiPublicSelfTest({
        cryptoModule: nodeCrypto,
        runtimeCrypto: nodeCrypto.webcrypto,
      });
      assert(nodeReport.status === 'passed-nonqualifying'
        && nodeReport.results.length === 13,
      'exact Node v26.13.0 API public KAT plan is required');
      const browserReport = await runBrowserV3ExploratoryPublicSelfTest({
        runtimeCrypto: nodeCrypto.webcrypto,
      });
      assert(browserReport.status === 'passed-nonqualifying'
        && browserReport.results.length === 13,
      'browser/bundled provider public KAT plan did not pass in disabled mode');
      return {
        browserTests: browserReport.results.length,
        cases: nodeReport.results.length + browserReport.results.length,
        enabledOperations: 0,
        nodeTests: nodeReport.results.length,
        runtime: process.version,
      };
    }],
    ['qsig', async () => {
      await runNodeTestFile(rootDir, QSIG_TEST_PATH);
      return { cases: 1, conformingBytesEnabled: false, validSignatureCanAuthorize: false };
    }],
    ['release-evidence-instances', async () => {
      const report = await verifyV3ReleaseEvidenceInstances({ rootDir });
      return {
        adversarialCases: report.adversarialCases,
        entries: report.entries,
        releaseEvidenceEstablished: false,
      };
    }],
  ]);
}

export async function runV3LiveCorpus({
  rootDir,
  handlerRegistry,
} = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = resolve(rootDir || resolve(scriptDir, '..'));
  await runV3CorpusManifestCheck({ rootDir: resolvedRoot });
  const index = await readJsonStrict(resolve(resolvedRoot, INDEX_PATH));
  const handlers = handlerRegistry || createLiveHandlerRegistry(resolvedRoot);
  assert(handlers instanceof Map, 'v3 live corpus handler registry must be a Map');
  const declaredIds = index.liveExecution.handlers.map((entry) => entry.id);
  const registeredIds = [...handlers.keys()].sort(compareText);
  assert(JSON.stringify(registeredIds) === JSON.stringify([...declaredIds].sort(compareText)),
    `v3 live corpus handler mismatch: declared=${declaredIds.join(',')}; registered=${registeredIds.join(',')}`);

  const results = [];
  for (const declaration of index.liveExecution.handlers) {
    try {
      await readFile(resolve(resolvedRoot, declaration.path));
      const report = await handlers.get(declaration.id)();
      results.push(Object.freeze({
        id: declaration.id,
        ok: true,
        report,
        resultLanes: Object.freeze([...declaration.resultLanes]),
      }));
    } catch (error) {
      results.push(Object.freeze({
        error: formatError(error),
        id: declaration.id,
        ok: false,
        resultLanes: Object.freeze([...declaration.resultLanes]),
      }));
    }
  }
  const passed = results.filter((entry) => entry.ok).length;
  return Object.freeze({
    enabledOperations: 0,
    networkPolicy: index.liveExecution.networkPolicy,
    ok: passed === results.length,
    passed,
    results: Object.freeze(results),
    status: index.liveExecution.status,
    total: results.length,
  });
}

async function main() {
  const report = await runV3LiveCorpus();
  console.log(`V3 live corpus: ${report.ok ? 'PASS' : 'FAIL'} (${report.passed}/${report.total}; ${report.status}; network=${report.networkPolicy}; enabled=${report.enabledOperations})`);
  for (const result of report.results) {
    console.log(`  ${result.ok ? 'OK  ' : 'FAIL'} ${result.id}${result.ok ? '' : `: ${result.error}`}`);
  }
  if (!report.ok) process.exit(1);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) main().catch((error) => {
  console.error(`V3 live corpus: FAIL: ${formatError(error)}`);
  process.exit(1);
});
