import { createHash } from 'node:crypto';
import { execFile as execFileCallback, spawn } from 'node:child_process';
import { constants as fsConstants } from 'node:fs';
import { lstat, mkdir, open, realpath } from 'node:fs/promises';
import { isDeepStrictEqual, promisify } from 'node:util';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES,
  V3_GROUNDWORK_BASELINE_MAX_FILES,
  V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES,
  V3_GROUNDWORK_BASELINE_MAX_TOTAL_BYTES,
  assertV3PortableBaselinePath,
  buildV3GroundworkBaselineRecord,
  buildV3GroundworkProtectedTree,
  buildV3ReviewProtectedTree,
  compareV3ProtectedTrees,
  serializeV3GroundworkBaselineRecord,
  verifyV3GroundworkBaselineRecord,
} from './lib/v3-groundwork-baseline.mjs';
import {
  V3_GROUNDWORK_PROTECTED_PATHS,
  V3_M1_IMPLEMENTATION_ROOTS,
  V3_REVIEW_PHASE_MAX_BYTES,
  V3_REVIEW_PHASE_PATH,
  assertV3ReviewPhaseRecord,
} from './lib/v3-phase.mjs';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';

const execFile = promisify(execFileCallback);
const MAX_GIT_OUTPUT_BYTES = 4 * 1024 * 1024;
const MAX_GIT_TREE_OUTPUT_BYTES = V3_GROUNDWORK_BASELINE_MAX_FILES * (4096 + 256) + 1;
const GIT_TIMEOUT_MS = 60_000;
const GIT_OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const EMPTY_SHA3_512 = 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26';

const CONTROLLED_GIT_ENV = (() => {
  const environment = {
    ...process.env,
    GIT_NO_REPLACE_OBJECTS: '1',
  };
  for (const name of [
    'GIT_ALTERNATE_OBJECT_DIRECTORIES',
    'GIT_CEILING_DIRECTORIES',
    'GIT_COMMON_DIR',
    'GIT_CONFIG_COUNT',
    'GIT_CONFIG_PARAMETERS',
    'GIT_DIR',
    'GIT_DISCOVERY_ACROSS_FILESYSTEM',
    'GIT_GLOB_PATHSPECS',
    'GIT_ICASE_PATHSPECS',
    'GIT_INDEX_FILE',
    'GIT_LITERAL_PATHSPECS',
    'GIT_NAMESPACE',
    'GIT_NOGLOB_PATHSPECS',
    'GIT_OBJECT_DIRECTORY',
    'GIT_PREFIX',
    'GIT_REPLACE_REF_BASE',
    'GIT_WORK_TREE',
  ]) delete environment[name];
  for (const name of Object.keys(environment)) {
    if (/^GIT_CONFIG_(?:KEY|VALUE)_\d+$/.test(name)) delete environment[name];
  }
  return Object.freeze(environment);
})();

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function snapshotGroundworkBaselineRecord(record, label) {
  let snapshot;
  try {
    snapshot = structuredClone(record);
  } catch {
    throw new Error(`${label} must be structured-cloneable data`);
  }
  verifyV3GroundworkBaselineRecord(snapshot);
  return snapshot;
}

async function gitText(rootDir, args) {
  const { stdout, stderr } = await execFile('git', args, {
    cwd: rootDir,
    encoding: 'utf8',
    env: CONTROLLED_GIT_ENV,
    killSignal: 'SIGKILL',
    maxBuffer: MAX_GIT_OUTPUT_BYTES,
    timeout: GIT_TIMEOUT_MS,
    windowsHide: true,
  });
  assert(stderr === '', `git ${args[0]} emitted stderr`);
  return stdout;
}

async function gitBytes(rootDir, args, maxBuffer) {
  const { stdout, stderr } = await execFile('git', args, {
    cwd: rootDir,
    encoding: 'buffer',
    env: CONTROLLED_GIT_ENV,
    killSignal: 'SIGKILL',
    maxBuffer,
    timeout: GIT_TIMEOUT_MS,
    windowsHide: true,
  });
  assert(stderr.byteLength === 0, `git ${args[0]} emitted stderr`);
  return stdout;
}

function digestHex(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function assertProtectedPathsForGit(paths) {
  assert(Array.isArray(paths) && paths.length > 0, 'groundwork protected paths must be a nonempty array');
  assert(paths.length <= V3_GROUNDWORK_BASELINE_MAX_FILES, 'groundwork protected paths exceed the file limit');
  for (const path of paths) assertV3PortableBaselinePath(path, 'groundwork protected path');
  assert(JSON.stringify(paths) === JSON.stringify([...paths].sort(compareText)), 'groundwork protected paths must be sorted');
  assert(new Set(paths).size === paths.length, 'groundwork protected paths contain duplicates');
  const aliases = new Set();
  for (const path of paths) {
    const alias = path.normalize('NFC').toLocaleLowerCase('en-US');
    assert(!aliases.has(alias), 'groundwork protected paths contain a case-fold or Unicode alias');
    aliases.add(alias);
  }
}

function parseGitObjectId(value, label) {
  const objectId = value.trim();
  assert(GIT_OBJECT_ID.test(objectId), `${label} is not a Git object ID`);
  return objectId;
}

async function assertExpectedGitRepository(rootDir) {
  const topLevel = (await gitText(rootDir, ['rev-parse', '--show-toplevel'])).trim();
  assert(topLevel.length > 0, 'Git repository top level is missing');
  const [canonicalRoot, canonicalTopLevel] = await Promise.all([
    realpath(rootDir),
    realpath(topLevel),
  ]);
  assert(canonicalTopLevel === canonicalRoot, 'groundwork capture root must be the Git repository top level');
  const objectFormat = (await gitText(rootDir, ['rev-parse', '--show-object-format'])).trim();
  assert(objectFormat === 'sha1' || objectFormat === 'sha256', 'Git repository object format is unsupported');
}

async function readGitRevisionAndTree(rootDir, revision, stage) {
  const replacements = await gitText(rootDir, ['replace', '--list']);
  assert(replacements === '', `Git replacement refs are forbidden ${stage}`);
  const gitCommit = parseGitObjectId(
    await gitText(rootDir, ['rev-parse', '--verify', `${revision}^{commit}`]),
    `Git commit ${stage}`,
  );
  const gitTree = parseGitObjectId(
    await gitText(rootDir, ['rev-parse', '--verify', `${gitCommit}^{tree}`]),
    `Git tree ${stage}`,
  );
  return { gitCommit, gitTree };
}

async function readGitHeadAndTree(rootDir, stage) {
  return readGitRevisionAndTree(rootDir, 'HEAD', stage);
}

async function assertGitAncestor(rootDir, ancestor, descendant) {
  try {
    const { stdout, stderr } = await execFile('git', [
      'merge-base', '--is-ancestor', ancestor, descendant,
    ], {
      cwd: rootDir,
      encoding: 'utf8',
      env: CONTROLLED_GIT_ENV,
      killSignal: 'SIGKILL',
      maxBuffer: MAX_GIT_OUTPUT_BYTES,
      timeout: GIT_TIMEOUT_MS,
      windowsHide: true,
    });
    assert(stdout === '' && stderr === '', 'git merge-base emitted output');
  } catch (error) {
    if (error?.code === 1 && (error?.stdout ?? '') === '' && (error?.stderr ?? '') === '') {
      throw new Error('groundwork baseline source commit is not an ancestor of the current Git HEAD');
    }
    throw error;
  }
}

// The intake identifies Git objects, not a runtime or release qualification.
export async function captureV3CandidateGitRevision(rootDir, requiredBase) {
  assert(GIT_OBJECT_ID.test(requiredBase), 'candidate base must be a full Git object ID');
  await assertExpectedGitRepository(rootDir);
  const revision = await readGitHeadAndTree(rootDir, 'during candidate intake');
  await assertGitAncestor(rootDir, requiredBase, revision.gitCommit);
  const status = await gitText(rootDir, ['status', '--porcelain=v1', '--untracked-files=all', '--ignore-submodules=none']);
  assert(status === '', 'candidate checkout has pending changes');
  return revision;
}

export async function captureV3ExploratoryIntakeTree(rootDir, gitTree, reviewFiles, reviewDispositionsFile) {
  const paths = V3_GROUNDWORK_PROTECTED_PATHS;
  const live = await buildV3ReviewProtectedTree({ rootDir, paths }, 'm1-exploratory');
  const pinned = await buildPinnedGitManifest(rootDir, gitTree, paths);
  assert(isDeepStrictEqual(live.files, pinned.files),
    'exploratory protected files differ from the pinned Git tree');
  // The live collector supplies the closed inventory, including the private
  // handoff. Anchor all public packet bytes in the selected Git commit too.
  const publicFiles = reviewFiles.filter(({ path }) => !path.startsWith('docs/internal/'));
  // G0 reads the dispositions outside the packet. Bind the exact observation
  // used by the diagnostic even if the live file has since been restored.
  publicFiles.push(reviewDispositionsFile);
  publicFiles.sort((left, right) => compareText(left.path, right.path));
  const bundled = await buildPinnedGitManifest(rootDir, gitTree, publicFiles.map(({ path }) => path));
  const publicGitFiles = bundled.files.map(({ byteLength, path, sha3_512 }) => ({ byteLength, path, sha3_512 }));
  assert(isDeepStrictEqual(publicGitFiles, publicFiles),
    'public review inputs differ from the pinned Git tree');
  return live;
}

async function assertProtectedGitStatus(rootDir, protectedPaths, stage) {
  const statusPaths = [V3_REVIEW_PHASE_PATH, ...protectedPaths];
  const status = await gitText(rootDir, [
    '--literal-pathspecs', 'status', '--porcelain=v1', '--untracked-files=all', '--', ...statusPaths,
  ]);
  assert(status === '', `protected groundwork paths or review-phase control are not clean ${stage}:\n${status.slice(0, 4096)}`);
}

async function finishProtectedGitState(rootDir, protectedPaths, stage, before) {
  await assertProtectedGitStatus(rootDir, protectedPaths, stage);
  const after = await readGitHeadAndTree(rootDir, `recheck ${stage}`);
  assert(after.gitCommit === before.gitCommit, `Git HEAD changed while checking protected groundwork paths ${stage}`);
  assert(after.gitTree === before.gitTree, `Git tree changed while checking protected groundwork paths ${stage}`);
  return before;
}

async function readProtectedGitState(rootDir, protectedPaths, stage) {
  const before = await readGitHeadAndTree(rootDir, stage);
  return finishProtectedGitState(rootDir, protectedPaths, stage, before);
}

async function readPinnedReviewPhase(rootDir, gitTree) {
  const bytes = await gitBytes(
    rootDir,
    ['cat-file', 'blob', `${gitTree}:${V3_REVIEW_PHASE_PATH}`],
    V3_REVIEW_PHASE_MAX_BYTES + 1,
  );
  const phaseRecord = parseJsonBytesStrict(bytes, {
    maxBytes: V3_REVIEW_PHASE_MAX_BYTES,
    maxDepth: 16,
    source: `${gitTree}:${V3_REVIEW_PHASE_PATH}`,
  });
  assertV3ReviewPhaseRecord(phaseRecord);
  assertProtectedPathsForGit(phaseRecord.groundworkProtectedPaths);
  return [...phaseRecord.groundworkProtectedPaths];
}

function parseGitTreeEntries(bytes, protectedPaths) {
  if (bytes.byteLength === 0) return [];
  assert(bytes.at(-1) === 0, 'pinned Git tree output is not NUL-terminated');
  const text = bytes.toString('utf8');
  assert(Buffer.from(text, 'utf8').equals(bytes), 'pinned Git tree contains a non-UTF-8 path');
  const records = text.slice(0, -1).split('\0');
  assert(records.length <= V3_GROUNDWORK_BASELINE_MAX_FILES, 'pinned Git tree exceeds the file limit');
  const entries = [];
  for (const record of records) {
    const tab = record.indexOf('\t');
    assert(tab > 0, 'pinned Git tree entry is malformed');
    const header = record.slice(0, tab).split(' ');
    const path = record.slice(tab + 1);
    assert(header.length === 4, `pinned Git tree entry header is malformed: ${path}`);
    const [mode, type, objectId, sizeText] = header;
    assert((mode === '100644' || mode === '100755') && type === 'blob', `pinned Git tree contains a non-regular file: ${path}`);
    assert(GIT_OBJECT_ID.test(objectId), `pinned Git tree object ID is invalid: ${path}`);
    assertV3PortableBaselinePath(path, 'pinned Git tree path');
    assert(protectedPaths.some((protectedPath) => path === protectedPath || path.startsWith(`${protectedPath}/`)), `pinned Git tree path is outside protected roots: ${path}`);
    const size = Number(sizeText);
    assert(Number.isSafeInteger(size) && size >= 0 && size <= V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES, `pinned Git blob has an invalid size: ${path}`);
    entries.push({ mode, objectId, path, size });
  }
  entries.sort((left, right) => compareText(left.path, right.path));
  return entries;
}

function parseGitBatchBlobs(bytes, entries) {
  const blobs = [];
  let offset = 0;
  for (const entry of entries) {
    const newline = bytes.indexOf(0x0a, offset);
    assert(newline > offset, `pinned Git batch header is malformed: ${entry.path}`);
    const header = bytes.toString('ascii', offset, newline).split(' ');
    assert(header.length === 3, `pinned Git batch header is malformed: ${entry.path}`);
    const [objectId, type, sizeText] = header;
    assert(objectId === entry.objectId && type === 'blob', `pinned Git batch object mismatch: ${entry.path}`);
    const size = Number(sizeText);
    assert(size === entry.size, `pinned Git batch size mismatch: ${entry.path}`);
    const contentStart = newline + 1;
    const contentEnd = contentStart + size;
    assert(contentEnd < bytes.byteLength && bytes[contentEnd] === 0x0a, `pinned Git batch content is truncated: ${entry.path}`);
    blobs.push(bytes.subarray(contentStart, contentEnd));
    offset = contentEnd + 1;
  }
  assert(offset === bytes.byteLength, 'pinned Git batch emitted trailing output');
  return blobs;
}

async function readGitBlobsBatch(rootDir, entries) {
  const blobBytes = entries.reduce((total, entry) => total + entry.size, 0);
  const maxOutputBytes = blobBytes + entries.length * 160 + 1;
  const input = Buffer.from(`${entries.map((entry) => entry.objectId).join('\n')}\n`, 'ascii');
  const output = await new Promise((resolvePromise, rejectPromise) => {
    const child = spawn('git', ['cat-file', '--batch'], {
      cwd: rootDir,
      env: CONTROLLED_GIT_ENV,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const stdoutChunks = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;
    let timeout;
    const reject = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      child.kill('SIGKILL');
      rejectPromise(error);
    };
    timeout = setTimeout(() => {
      reject(new Error(`git cat-file --batch exceeded its ${GIT_TIMEOUT_MS}ms time limit`));
    }, GIT_TIMEOUT_MS);
    timeout.unref();
    child.on('error', reject);
    child.stdin.on('error', reject);
    child.stdout.on('data', (chunk) => {
      if (settled) return;
      stdoutBytes += chunk.byteLength;
      if (stdoutBytes > maxOutputBytes) {
        reject(new Error('git cat-file --batch exceeded its bounded output limit'));
        return;
      }
      stdoutChunks.push(chunk);
    });
    child.stderr.on('data', (chunk) => {
      if (settled) return;
      stderrBytes += chunk.byteLength;
      if (stderrBytes > MAX_GIT_OUTPUT_BYTES) {
        reject(new Error('git cat-file --batch exceeded its bounded stderr limit'));
        return;
      }
    });
    child.on('close', (code, signal) => {
      if (settled) return;
      try {
        assert(code === 0 && signal === null, `git cat-file --batch failed with code=${code} signal=${signal || '-'}`);
        assert(stderrBytes === 0, 'git cat-file --batch emitted stderr');
        settled = true;
        clearTimeout(timeout);
        resolvePromise(Buffer.concat(stdoutChunks, stdoutBytes));
      } catch (error) {
        settled = true;
        clearTimeout(timeout);
        rejectPromise(error);
      }
    });
    child.stdin.end(input);
  });
  return parseGitBatchBlobs(output, entries);
}

async function buildPinnedGitManifest(rootDir, gitTree, protectedPaths) {
  const treeBytes = await gitBytes(rootDir, [
    '--literal-pathspecs',
    'ls-tree',
    '-r',
    '-z',
    '--full-tree',
    '--format=%(objectmode) %(objecttype) %(objectname) %(objectsize)%x09%(path)',
    gitTree,
    '--',
    ...protectedPaths,
  ], MAX_GIT_TREE_OUTPUT_BYTES);
  const entries = parseGitTreeEntries(treeBytes, protectedPaths);
  assert(entries.length > 0, 'pinned Git tree has no protected files');
  let totalBytes = 0;
  for (const entry of entries) {
    totalBytes += entry.size;
    assert(totalBytes <= V3_GROUNDWORK_BASELINE_MAX_TOTAL_BYTES, 'pinned Git tree exceeds the total byte limit');
  }
  const blobs = await readGitBlobsBatch(rootDir, entries);
  const files = [];
  for (const [index, entry] of entries.entries()) {
    const bytes = blobs[index];
    files.push({
      byteLength: bytes.byteLength,
      executable: entry.mode === '100755',
      path: entry.path,
      sha3_512: digestHex(bytes),
    });
  }
  return {
    files,
    format: 'quantum-vault-v3-protected-tree-manifest/v2',
    paths: [...protectedPaths],
    totalBytes,
  };
}

// Use the same bounded mode- and content-aware Git reader as G0. Each side is
// independently resolved from a full commit ID in the same local repository.
export async function captureV3SuccessorGitTrees(rootDir, predecessor, successor) {
  assert(GIT_OBJECT_ID.test(predecessor) && GIT_OBJECT_ID.test(successor) && predecessor !== successor,
    'two distinct full commit IDs are required');
  await assertExpectedGitRepository(rootDir);
  await assertGitAncestor(rootDir, predecessor, successor);
  const captures = [];
  for (const revision of [predecessor, successor]) {
    const { gitTree, gitCommit } = await readGitRevisionAndTree(rootDir, revision, 'for change set');
    assert(gitCommit === revision, 'change set must name a commit directly');
    const bytes = await gitBytes(rootDir, ['ls-tree', '-z', '--name-only', gitTree], MAX_GIT_TREE_OUTPUT_BYTES);
    assert(bytes.length && bytes.at(-1) === 0, 'invalid Git root listing');
    const names = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, -1)).split('\0').sort(compareText);
    assertProtectedPathsForGit(names);
    const manifest = await buildPinnedGitManifest(rootDir, gitTree, names);
    assertProtectedPathsForGit(manifest.files.map(({ path }) => path));
    captures.push(manifest);
  }
  return captures;
}

export async function verifyV3SuccessorWorkingTree(root, revision) {
  const { gitTree, gitCommit } = revision;
  const rootListing = await gitBytes(root, ['ls-tree', '-z', '--name-only', gitTree], MAX_GIT_TREE_OUTPUT_BYTES);
  const roots = new TextDecoder('utf-8', { fatal: true }).decode(rootListing.subarray(0, -1)).split('\0').sort(compareText);
  assertProtectedPathsForGit(roots);
  const tracked = await buildPinnedGitManifest(root, gitTree, roots);
  // Some local directories deliberately contain private ignored evidence.
  // Compare every tracked file, and also enumerate the complete code surface
  // so ignored implementation files cannot be smuggled into protected roots.
  const live = await buildV3GroundworkProtectedTree({ rootDir: root, paths: tracked.files.map(f => f.path) });
  assert(isDeepStrictEqual(tracked.files, live.files), 'live files differ from the signed successor tree');
  const protectedPaths = [];
  for (const path of new Set([...V3_GROUNDWORK_PROTECTED_PATHS, ...V3_M1_IMPLEMENTATION_ROOTS])) {
    if (tracked.files.some(f => f.path === path || f.path.startsWith(path + '/'))) {
      if (!protectedPaths.some(parent => path.startsWith(parent + '/'))) protectedPaths.push(path);
    } else {
      const unexpected = await lstat(resolve(root, path)).catch(err => {
        if (err.code !== 'ENOENT') throw err;
        return null;
      });
      assert(!unexpected, 'unregistered protected root exists in the live checkout');
    }
  }
  protectedPaths.sort(compareText);
  const code = await buildV3GroundworkProtectedTree({ rootDir: root, paths: protectedPaths });
  const expected = await buildPinnedGitManifest(root, gitTree, protectedPaths);
  assert(isDeepStrictEqual(expected.files, code.files), 'unregistered live successor code');
  const groundwork = await buildV3ReviewProtectedTree({ rootDir: root, paths: [...V3_GROUNDWORK_PROTECTED_PATHS] }, 'm1-exploratory');
  const pinned = await buildPinnedGitManifest(root, gitTree, V3_GROUNDWORK_PROTECTED_PATHS);
  assert(isDeepStrictEqual(pinned.files, groundwork.files), 'successor groundwork files differ from the signed tree');
  const current = await captureV3CandidateGitRevision(root, gitCommit);
  assert(current.gitCommit === gitCommit && current.gitTree === gitTree, 'successor revision changed');
  return groundwork;
}

export async function verifyV3GroundworkBaselineSourceAgainstRepository({ rootDir, record } = {}) {
  assert(typeof rootDir === 'string' && rootDir.length > 0, 'groundwork baseline verification rootDir must be a nonempty string');
  const recordSnapshot = snapshotGroundworkBaselineRecord(record, 'groundwork baseline verification record');
  const resolvedRoot = resolve(rootDir);
  await assertExpectedGitRepository(resolvedRoot);
  const beforeHead = await readGitHeadAndTree(resolvedRoot, 'before baseline-source verification');
  await assertProtectedGitStatus(
    resolvedRoot,
    recordSnapshot.subject.manifest.paths,
    'before baseline-source verification',
  );
  const currentHeadControlManifest = await buildPinnedGitManifest(
    resolvedRoot,
    beforeHead.gitTree,
    [V3_REVIEW_PHASE_PATH],
  );
  const initialLiveControlManifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: [V3_REVIEW_PHASE_PATH],
  });
  assertMatchesPinnedGitTree(
    currentHeadControlManifest,
    initialLiveControlManifest,
    'current live review-phase control',
  );
  const source = await readGitRevisionAndTree(
    resolvedRoot,
    recordSnapshot.subject.source.gitCommit,
    'for the groundwork baseline source',
  );
  assert(source.gitCommit === recordSnapshot.subject.source.gitCommit, 'groundwork baseline source commit does not resolve exactly');
  assert(source.gitTree === recordSnapshot.subject.source.gitTree, 'groundwork baseline source Git tree mismatch');
  await assertGitAncestor(resolvedRoot, source.gitCommit, beforeHead.gitCommit);
  const pinnedManifest = await buildPinnedGitManifest(
    resolvedRoot,
    source.gitTree,
    recordSnapshot.subject.manifest.paths,
  );
  assertMatchesPinnedGitTree(recordSnapshot.subject.manifest, pinnedManifest, 'groundwork baseline source manifest');
  const currentHeadManifest = await buildPinnedGitManifest(
    resolvedRoot,
    beforeHead.gitTree,
    recordSnapshot.subject.manifest.paths,
  );
  assertMatchesPinnedGitTree(recordSnapshot.subject.manifest, currentHeadManifest, 'current Git HEAD protected manifest');
  const afterHead = await readGitHeadAndTree(resolvedRoot, 'after baseline-source verification');
  assert(afterHead.gitCommit === beforeHead.gitCommit, 'Git HEAD changed during groundwork baseline-source verification');
  assert(afterHead.gitTree === beforeHead.gitTree, 'Git tree changed during groundwork baseline-source verification');
  await assertProtectedGitStatus(
    resolvedRoot,
    recordSnapshot.subject.manifest.paths,
    'after baseline-source verification',
  );
  const finalLiveControlManifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: [V3_REVIEW_PHASE_PATH],
  });
  assertMatchesPinnedGitTree(
    currentHeadControlManifest,
    finalLiveControlManifest,
    'final live review-phase control',
  );
  return {
    currentGitCommit: afterHead.gitCommit,
    currentGitTree: afterHead.gitTree,
    sourceGitCommit: source.gitCommit,
    sourceGitTree: source.gitTree,
  };
}

// Exploratory development keeps the groundwork baseline as immutable historical
// evidence without claiming that an evolving implementation tree still equals
// that predecessor. The committed phase control remains pinned and the baseline
// source must still resolve exactly, be an ancestor, and reproduce its manifest.
export async function verifyV3GroundworkBaselineHistoryAgainstRepository({ rootDir, record } = {}) {
  assert(typeof rootDir === 'string' && rootDir.length > 0, 'groundwork baseline verification rootDir must be a nonempty string');
  const recordSnapshot = snapshotGroundworkBaselineRecord(record, 'groundwork baseline verification record');
  const resolvedRoot = resolve(rootDir);
  await assertExpectedGitRepository(resolvedRoot);
  const beforeHead = await readGitHeadAndTree(resolvedRoot, 'before historical baseline verification');
  const currentHeadControlManifest = await buildPinnedGitManifest(
    resolvedRoot,
    beforeHead.gitTree,
    [V3_REVIEW_PHASE_PATH],
  );
  const initialLiveControlManifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: [V3_REVIEW_PHASE_PATH],
  });
  assertMatchesPinnedGitTree(
    currentHeadControlManifest,
    initialLiveControlManifest,
    'current live review-phase control',
  );
  const source = await readGitRevisionAndTree(
    resolvedRoot,
    recordSnapshot.subject.source.gitCommit,
    'for the historical groundwork baseline source',
  );
  assert(source.gitCommit === recordSnapshot.subject.source.gitCommit, 'groundwork baseline source commit does not resolve exactly');
  assert(source.gitTree === recordSnapshot.subject.source.gitTree, 'groundwork baseline source Git tree mismatch');
  await assertGitAncestor(resolvedRoot, source.gitCommit, beforeHead.gitCommit);
  const pinnedManifest = await buildPinnedGitManifest(
    resolvedRoot,
    source.gitTree,
    recordSnapshot.subject.manifest.paths,
  );
  assertMatchesPinnedGitTree(recordSnapshot.subject.manifest, pinnedManifest, 'groundwork baseline source manifest');
  const afterHead = await readGitHeadAndTree(resolvedRoot, 'after historical baseline verification');
  assert(afterHead.gitCommit === beforeHead.gitCommit, 'Git HEAD changed during historical groundwork baseline verification');
  assert(afterHead.gitTree === beforeHead.gitTree, 'Git tree changed during historical groundwork baseline verification');
  const finalLiveControlManifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: [V3_REVIEW_PHASE_PATH],
  });
  assertMatchesPinnedGitTree(
    currentHeadControlManifest,
    finalLiveControlManifest,
    'final live review-phase control',
  );
  return {
    currentGitCommit: afterHead.gitCommit,
    currentGitTree: afterHead.gitTree,
    sourceGitCommit: source.gitCommit,
    sourceGitTree: source.gitTree,
  };
}

function assertMatchesPinnedGitTree(pinned, live, label) {
  const comparison = compareV3ProtectedTrees(pinned, live);
  assert(comparison.matchesExactly, `${label} differs from pinned Git tree: removed=${comparison.removed.join(',') || '-'} changed=${comparison.changed.join(',') || '-'} added=${comparison.added.join(',') || '-'}`);
}

function captureTestingControls(testing) {
  assert(testing === undefined || (testing && typeof testing === 'object' && !Array.isArray(testing)), 'groundwork capture testing controls must be an object');
  assert(testing?.afterProtectedTreeCapture === undefined
    || typeof testing.afterProtectedTreeCapture === 'function', 'groundwork capture testing hook is invalid');
  return testing;
}

export async function captureV3GroundworkBaseline({ rootDir, testing } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  assert(rootDir === undefined || (typeof rootDir === 'string' && rootDir.length > 0), 'groundwork capture rootDir must be a nonempty string');
  const controls = captureTestingControls(testing);
  const resolvedRoot = rootDir === undefined ? resolve(scriptDir, '..') : resolve(rootDir);
  await assertExpectedGitRepository(resolvedRoot);
  const beforeHead = await readGitHeadAndTree(resolvedRoot, 'before capture');
  const protectedPaths = await readPinnedReviewPhase(resolvedRoot, beforeHead.gitTree);
  const beforeGit = await finishProtectedGitState(
    resolvedRoot,
    protectedPaths,
    'before capture',
    beforeHead,
  );
  const initialControlManifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: [V3_REVIEW_PHASE_PATH],
  });
  const initialManifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: protectedPaths,
  });
  const [pinnedControlManifest, pinnedManifest] = await Promise.all([
    buildPinnedGitManifest(resolvedRoot, beforeGit.gitTree, [V3_REVIEW_PHASE_PATH]),
    buildPinnedGitManifest(resolvedRoot, beforeGit.gitTree, protectedPaths),
  ]);
  assertMatchesPinnedGitTree(pinnedControlManifest, initialControlManifest, 'initial live review-phase control');
  assertMatchesPinnedGitTree(pinnedManifest, initialManifest, 'initial live protected groundwork tree');
  await controls?.afterProtectedTreeCapture?.();

  // The pinned-tree comparison catches ignored, untracked, assume-unchanged,
  // and skip-worktree content present during the walk. These finite userspace
  // observations still cannot form an atomic snapshot against a hostile OS
  // that changes and restores namespace or Git state between checks.
  const afterGit = await readProtectedGitState(resolvedRoot, protectedPaths, 'after capture');
  assert(afterGit.gitCommit === beforeGit.gitCommit, 'Git HEAD changed during groundwork baseline capture');
  assert(afterGit.gitTree === beforeGit.gitTree, 'Git tree changed during groundwork baseline capture');
  const finalControlManifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: [V3_REVIEW_PHASE_PATH],
  });
  const manifest = await buildV3GroundworkProtectedTree({
    rootDir: resolvedRoot,
    paths: protectedPaths,
  });
  assertMatchesPinnedGitTree(pinnedControlManifest, finalControlManifest, 'final live review-phase control');
  assertMatchesPinnedGitTree(pinnedManifest, manifest, 'final live protected groundwork tree');
  const finalGit = await readProtectedGitState(resolvedRoot, protectedPaths, 'after final filesystem recheck');
  assert(finalGit.gitCommit === beforeGit.gitCommit, 'Git HEAD changed during final groundwork baseline recheck');
  assert(finalGit.gitTree === beforeGit.gitTree, 'Git tree changed during final groundwork baseline recheck');
  return buildV3GroundworkBaselineRecord({
    manifest,
    source: {
      captureMode: 'clean-git-protected-tree',
      gitCommit: beforeGit.gitCommit,
      gitStatusPorcelainSha3_512: EMPTY_SHA3_512,
      gitTree: beforeGit.gitTree,
      protectedPathsClean: true,
    },
  });
}

function pathEscapesRoot(rootDir, path) {
  const relativePath = relative(rootDir, path);
  return relativePath === '..' || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath);
}

function directoryIdentity(info) {
  return {
    dev: info.dev,
    ino: info.ino,
    mode: info.mode,
  };
}

function sameDirectoryIdentity(left, right) {
  return ['dev', 'ino', 'mode'].every((field) => left[field] === right[field]);
}

function stableFileSnapshot(info) {
  return {
    ctimeNs: info.ctimeNs,
    dev: info.dev,
    ino: info.ino,
    mode: info.mode,
    mtimeNs: info.mtimeNs,
    nlink: info.nlink,
    size: info.size,
  };
}

function sameStableFileSnapshot(left, right) {
  return ['ctimeNs', 'dev', 'ino', 'mode', 'mtimeNs', 'nlink', 'size']
    .every((field) => left[field] === right[field]);
}

async function snapshotContainedDirectoryPath(rootDir, directory, label) {
  const resolvedRoot = resolve(rootDir);
  const resolvedDirectory = resolve(directory);
  assert(!pathEscapesRoot(resolvedRoot, resolvedDirectory), `${label} escapes the repository root`);
  const canonicalRoot = await realpath(resolvedRoot);
  const lexicalRelative = relative(resolvedRoot, resolvedDirectory);
  const segments = lexicalRelative === '' ? [] : lexicalRelative.split(sep);
  const components = [];
  let componentPath = resolvedRoot;
  for (let index = 0; index <= segments.length; index += 1) {
    if (index > 0) componentPath = resolve(componentPath, segments[index - 1]);
    const info = await lstat(componentPath, { bigint: true });
    assert(!info.isSymbolicLink() && info.isDirectory(), `${label} components must be real directories`);
    components.push({
      identity: directoryIdentity(info),
      path: componentPath,
    });
  }
  const canonicalDirectory = await realpath(resolvedDirectory);
  assert(!pathEscapesRoot(canonicalRoot, canonicalDirectory), `${label} real path escapes the repository root`);
  return {
    canonicalDirectory,
    canonicalRoot,
    components,
    directory: resolvedDirectory,
  };
}

async function assertDirectoryPathUnchanged(rootDir, before, label) {
  const after = await snapshotContainedDirectoryPath(rootDir, before.directory, label);
  assert(after.canonicalRoot === before.canonicalRoot
    && after.canonicalDirectory === before.canonicalDirectory
    && after.components.length === before.components.length, `${label} changed while writing the record`);
  for (let index = 0; index < before.components.length; index += 1) {
    assert(after.components[index].path === before.components[index].path
      && sameDirectoryIdentity(after.components[index].identity, before.components[index].identity), `${label} changed while writing the record`);
  }
}

async function openPinnedDirectory(rootDir, directory, label) {
  assert(Number.isInteger(fsConstants.O_NOFOLLOW)
    && Number.isInteger(fsConstants.O_DIRECTORY), 'groundwork baseline record writing requires O_NOFOLLOW and O_DIRECTORY support');
  const before = await snapshotContainedDirectoryPath(rootDir, directory, label);
  const handle = await open(
    before.directory,
    fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
  );
  try {
    const opened = await handle.stat({ bigint: true });
    const expected = before.components.at(-1).identity;
    assert(opened.isDirectory()
      && sameDirectoryIdentity(directoryIdentity(opened), expected), `${label} changed before open`);
    return { before, handle };
  } catch (error) {
    await handle.close();
    throw error;
  }
}

async function readStableExistingRecord(path, expectedBytes) {
  const before = await lstat(path, { bigint: true });
  assert(!before.isSymbolicLink() && before.isFile(), `existing groundwork baseline record must be a regular non-symlink file: ${path}`);
  assert(before.size === BigInt(expectedBytes), `existing groundwork baseline record differs: ${path}`);
  assert(Number.isInteger(fsConstants.O_NOFOLLOW), 'groundwork baseline record reading requires O_NOFOLLOW support');
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const opened = await handle.stat({ bigint: true });
    assert(opened.isFile()
      && sameStableFileSnapshot(stableFileSnapshot(opened), stableFileSnapshot(before)), `existing groundwork baseline record changed before open: ${path}`);
    const bytes = Buffer.alloc(expectedBytes + 1);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    assert(offset === expectedBytes
      && sameStableFileSnapshot(stableFileSnapshot(after), stableFileSnapshot(opened)), `existing groundwork baseline record changed while being read: ${path}`);
    const pathAfter = await lstat(path, { bigint: true });
    assert(!pathAfter.isSymbolicLink() && pathAfter.isFile()
      && sameStableFileSnapshot(stableFileSnapshot(pathAfter), stableFileSnapshot(before)), `existing groundwork baseline record path changed while being read: ${path}`);
    return {
      bytes: bytes.subarray(0, offset),
      snapshot: stableFileSnapshot(before),
    };
  } finally {
    await handle.close();
  }
}

export async function writeV3GroundworkBaselineRecord(rootDir, record) {
  assert(typeof rootDir === 'string' && rootDir.length > 0, 'groundwork baseline record rootDir must be a nonempty string');
  const recordSnapshot = snapshotGroundworkBaselineRecord(record, 'groundwork baseline record');
  const bytes = Buffer.from(serializeV3GroundworkBaselineRecord(recordSnapshot));
  const digestValue = recordSnapshot.digestValue;
  const resolvedRoot = resolve(rootDir);
  const registryDirectory = resolve(resolvedRoot, 'docs/schema/v3/registry');
  const directory = resolve(registryDirectory, 'groundwork-baselines');
  const registry = await openPinnedDirectory(resolvedRoot, registryDirectory, 'groundwork baseline registry directory');
  let baselineDirectory;
  let retainedFileSnapshot;
  let createdFile = false;
  try {
    try {
      await mkdir(directory, { mode: 0o700 });
      await registry.handle.sync();
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
    }
    await assertDirectoryPathUnchanged(resolvedRoot, registry.before, 'groundwork baseline registry directory');
    baselineDirectory = await openPinnedDirectory(resolvedRoot, directory, 'groundwork baseline record directory');
    const path = resolve(directory, `${digestValue}.json`);
    assert(!pathEscapesRoot(directory, path), 'groundwork baseline record path escapes its directory');
    let handle;
    try {
      try {
        handle = await open(
          path,
          fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
          0o600,
        );
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
      }
      if (handle) {
        createdFile = true;
        await handle.writeFile(bytes);
        await handle.sync();
        const written = await handle.stat({ bigint: true });
        assert(written.isFile() && written.size === BigInt(bytes.byteLength), `new groundwork baseline record was not written completely: ${path}`);
        retainedFileSnapshot = stableFileSnapshot(written);
      } else {
        const existing = await readStableExistingRecord(path, bytes.byteLength);
        assert(existing.bytes.equals(bytes), `existing groundwork baseline record differs: ${path}`);
        retainedFileSnapshot = existing.snapshot;
      }
    } finally {
      await handle?.close();
    }
    if (createdFile) await baselineDirectory.handle.sync();
    await assertDirectoryPathUnchanged(resolvedRoot, registry.before, 'groundwork baseline registry directory');
    await assertDirectoryPathUnchanged(resolvedRoot, baselineDirectory.before, 'groundwork baseline record directory');
    const finalInfo = await lstat(path, { bigint: true });
    assert(!finalInfo.isSymbolicLink() && finalInfo.isFile()
      && sameStableFileSnapshot(stableFileSnapshot(finalInfo), retainedFileSnapshot), `groundwork baseline record path changed after write: ${path}`);
    return path;
  } finally {
    await baselineDirectory?.handle.close();
    await registry.handle.close();
  }
}

async function main() {
  const allowed = new Set(['--emit-record', '--write']);
  for (const argument of process.argv.slice(2)) assert(allowed.has(argument), `unknown argument ${argument}`);
  assert(!(process.argv.includes('--emit-record') && process.argv.includes('--write')), '--emit-record and --write are mutually exclusive');
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const record = await captureV3GroundworkBaseline({ rootDir });
  if (process.argv.includes('--emit-record')) {
    process.stdout.write(Buffer.from(serializeV3GroundworkBaselineRecord(record)));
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
  if (process.argv.includes('--write')) summary.path = await writeV3GroundworkBaselineRecord(rootDir, record);
  console.log(JSON.stringify(summary, null, 2));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 groundwork baseline capture: FAIL: ${error.message}`);
    process.exit(1);
  });
}
