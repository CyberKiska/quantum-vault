import { execFile as execFileCallback } from 'node:child_process';
import { constants as fsConstants } from 'node:fs';
import { access, mkdir, open, readFile } from 'node:fs/promises';
import { promisify } from 'node:util';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildV3GroundworkBaselineRecord,
  buildV3GroundworkProtectedTree,
  verifyV3GroundworkBaselineRecord,
} from './lib/v3-groundwork-baseline.mjs';
import { readJsonStrict } from './lib/strict-json.mjs';

const execFile = promisify(execFileCallback);
const MAX_GIT_OUTPUT_BYTES = 4 * 1024 * 1024;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function gitText(rootDir, args) {
  const { stdout, stderr } = await execFile('git', args, {
    cwd: rootDir,
    encoding: 'utf8',
    maxBuffer: MAX_GIT_OUTPUT_BYTES,
    windowsHide: true,
  });
  assert(stderr === '', `git ${args[0]} emitted stderr`);
  return stdout;
}

export async function captureV3GroundworkBaseline({ rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const phaseRecord = await readJsonStrict(
    resolve(resolvedRoot, 'docs/schema/v3/registry/review-phase.json'),
    { maxBytes: 1024 * 1024 },
  );
  assert(phaseRecord?.format === 'quantum-vault-v3-review-phase/v1', 'review phase format mismatch');
  const protectedPaths = phaseRecord.groundworkProtectedPaths;
  const status = await gitText(resolvedRoot, [
    'status', '--porcelain=v1', '--untracked-files=all', '--', ...protectedPaths,
  ]);
  assert(status === '', `protected groundwork paths are not clean:\n${status.slice(0, 4096)}`);
  const [gitCommit, gitTree] = await Promise.all([
    gitText(resolvedRoot, ['rev-parse', '--verify', 'HEAD']).then((value) => value.trim()),
    gitText(resolvedRoot, ['rev-parse', '--verify', 'HEAD^{tree}']).then((value) => value.trim()),
  ]);
  const manifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: protectedPaths,
  });
  return buildV3GroundworkBaselineRecord({
    manifest,
    source: {
      captureMode: 'clean-git-protected-tree',
      gitCommit,
      gitStatusPorcelainSha3_512: 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
      gitTree,
      protectedPathsClean: true,
    },
  });
}

async function writeRecord(rootDir, record) {
  verifyV3GroundworkBaselineRecord(record);
  const directory = resolve(rootDir, 'docs/schema/v3/registry/groundwork-baselines');
  await mkdir(directory, { recursive: true });
  const path = resolve(directory, `${record.digestValue}.json`);
  const bytes = Buffer.from(`${JSON.stringify(record, null, 2)}\n`, 'utf8');
  let handle;
  try {
    handle = await open(path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error;
    const existing = await readFile(path);
    assert(existing.equals(bytes), `existing groundwork baseline record differs: ${path}`);
  } finally {
    await handle?.close();
  }
  await access(path);
  return path;
}

async function main() {
  const allowed = new Set(['--emit-record', '--write']);
  for (const argument of process.argv.slice(2)) assert(allowed.has(argument), `unknown argument ${argument}`);
  assert(!(process.argv.includes('--emit-record') && process.argv.includes('--write')), '--emit-record and --write are mutually exclusive');
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const record = await captureV3GroundworkBaseline({ rootDir });
  if (process.argv.includes('--emit-record')) {
    console.log(JSON.stringify(record, null, 2));
    return;
  }
  const summary = {
    digestAlgorithm: record.digestAlgorithm,
    digestValue: record.digestValue,
    fileCount: record.subject.manifest.files.length,
    gitCommit: record.subject.source.gitCommit,
    preimageProfile: record.preimageProfile,
    protectedPathsClean: record.subject.source.protectedPathsClean,
    totalBytes: record.subject.manifest.totalBytes,
  };
  if (process.argv.includes('--write')) summary.path = await writeRecord(rootDir, record);
  console.log(JSON.stringify(summary, null, 2));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 groundwork baseline capture: FAIL: ${error.message}`);
    process.exit(1);
  });
}
