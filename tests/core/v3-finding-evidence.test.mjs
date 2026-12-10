import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { verifyFindingEvidence } from '../../scripts/verify-v3-m1-authorization.mjs';
const hash = data => createHash('sha3-512').update(data).digest('hex');
test('finding evidence verifies only pinned bytes under the declared root', async t => {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'qv-observation-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const file = join(root, 'manifest'), log = join(root, 'result.log');
  fs.writeFileSync(log, 'pass');
  const entry = { path: 'result.log', bytes: 4, sha3_512: hash('pass') };
  const manifest = { format: 'quantum-vault-v3-engineering-finding-evidence/v1',
    commits: { 'quantum-vault': '1'.repeat(40), 'qv-rs': '2'.repeat(40) },
    findings: ['F-M0-002', 'F-M0-003', 'F-M0-004'].map(id => ({ id, files: [entry] })) };
  const write = () => { const raw = JSON.stringify(manifest); fs.writeFileSync(file, raw); return hash(raw); };
  const pin = write();
  assert.equal((await verifyFindingEvidence(root, file, pin)).assessed, false);
  await assert.rejects(verifyFindingEvidence(root, file, hash('other')));
  fs.writeFileSync(log, 'fail');
  await assert.rejects(verifyFindingEvidence(root, file, pin));
  entry.path = '../result.log';
  await assert.rejects(verifyFindingEvidence(root, file, write()));
});
