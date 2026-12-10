import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readBoundedV3ReviewFile } from './build-v3-private-review-bundle.mjs';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';
import { assertV3PortableBaselinePath } from './lib/v3-groundwork-baseline.mjs';
import { verifyV3M1AcceptanceCheckpoint } from './verify-v3-review-state.mjs';

const digest = bytes => createHash('sha3-512').update(bytes).digest('hex');
function check(ok, label) { if (!ok) throw new Error(label); }
function members(obj, names) {
  check(obj && typeof obj === 'object' && !Array.isArray(obj) &&
    JSON.stringify(Object.keys(obj).sort()) === JSON.stringify(names.sort()), 'evidence member mismatch');
}
export async function verifyFindingEvidence(root, file, expectedDigest) {
  const raw = await readBoundedV3ReviewFile(resolve(file), 1024 * 1024, 'finding evidence manifest');
  check(digest(raw) === expectedDigest, 'wrong finding evidence manifest digest');
  const value = parseJsonBytesStrict(raw, { maxBytes: 1024 * 1024, maxDepth: 16 });
  members(value, ['format','commits','findings']);
  check(value.format === 'quantum-vault-v3-engineering-finding-evidence/v1', 'unknown evidence format');
  members(value.commits, ['quantum-vault','qv-rs']);
  check(Object.values(value.commits).every(v => typeof v === 'string' && /^[a-f0-9]{40}$/.test(v)), 'invalid candidate commit');
  check(Array.isArray(value.findings) && value.findings.length === 3, 'three finding observations required');
  let total = 0;
  for (const [i, finding] of value.findings.entries()) {
    members(finding, ['id','files']);
    check(finding.id === ['F-M0-002','F-M0-003','F-M0-004'][i], 'unsupported or missing finding');
    check(Array.isArray(finding.files) && finding.files.length >= 1 && finding.files.length <= 64, 'invalid evidence file count');
    let previous = '';
    for (const entry of finding.files) {
      members(entry, ['path','bytes','sha3_512']);
      assertV3PortableBaselinePath(entry.path);
      check(entry.path > previous, 'evidence paths must be sorted and unique');
      previous = entry.path;
      check(Number.isSafeInteger(entry.bytes) && entry.bytes > 0 && entry.bytes <= 64*1024*1024 &&
        typeof entry.sha3_512 === 'string' && /^[a-f0-9]{128}$/.test(entry.sha3_512), 'invalid evidence file descriptor');
      total += entry.bytes;
      check(total <= 256*1024*1024, 'excessive finding evidence');
      const data = await readBoundedV3ReviewFile(resolve(root, entry.path), entry.bytes, 'engineering evidence', { rootDir: resolve(root) });
      check(data.length === entry.bytes && digest(data) === entry.sha3_512, 'finding evidence bytes mismatch');
    }
  }
  return { verifiedFindings: value.findings.map(f => f.id), commits: value.commits, assessed: false };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [mode, root, file, checkpointDigest, policyDigest, expectedTip, ...extra] = process.argv.slice(2);
  let result;
  if (mode === 'findings' && process.argv.length === 6) result = await verifyFindingEvidence(root, file, checkpointDigest);
  else if (mode === 'checkpoint' && expectedTip && !extra.length) {
    const raw = await readBoundedV3ReviewFile(resolve(file), 16*1024*1024, 'M1 evidence');
    result = await verifyV3M1AcceptanceCheckpoint(resolve(root), parseJsonBytesStrict(raw, { maxBytes: 16*1024*1024, maxDepth: 64 }),
      { checkpointDigest, policyDigest, expectedTip });
  } else throw new Error('expected findings ROOT MANIFEST SHA3 or checkpoint ROOT BUNDLE CHECKPOINT_DIGEST POLICY_DIGEST TIP_DIGEST');
  console.log(JSON.stringify(result));
}
