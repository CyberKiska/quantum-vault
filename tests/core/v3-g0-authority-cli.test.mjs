import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { V3_M1_DELTA_POLICY_DIGEST } from '../../scripts/lib/v3-g0-transition.mjs';

const script = path.resolve(import.meta.dirname, '../../scripts/v3-g0-authority.mjs');
const digest = data => createHash('sha3-512').update(data).digest('hex');
async function call(args, secret) {
  const child = spawn(process.execPath, [script, ...args], { stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
  const out = [];
  child.stdout.on('data', b => out.push(b));
  child.stderr.resume();
  child.stdio[3].on('error', () => {});
  child.stdio[3].end(secret);
  const status = await new Promise((resolve, reject) => { child.once('close', resolve); child.once('error', reject); });
  return { status, value: Buffer.concat(out) };
}
test('disposable owner and reviewer use independent input pins and role-bound signatures', async t => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'qv-g0-fixture-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = name => path.join(dir, name);
  const save = (name, obj) => { fs.writeFileSync(file(name), canonical(obj), { mode: 0o600 }); return file(name); };
  const ok = async (args, secret) => {
    const result = await call(args, secret);
    assert.equal(result.status, 0, args[0]);
    return JSON.parse(result.value);
  };
  const principals = [];
  for (const [id, role] of [['owner', 'decision-owner'], ['reviewer', 'independent-reviewer']]) {
    const secret = Buffer.from(randomBytes(32).toString('hex') + '\n');
    t.after(() => secret.fill(0));
    const pem = file(id + '.pem');
    const generated = await ok(['keygen', pem], secret);
    assert.equal(fs.statSync(pem).mode & 0o777, 0o600);
    assert.equal((await call(['keygen', pem], secret)).status, 1);
    principals.push({ id: 'principal:' + id, role, secret, pem, ...generated });
  }
  const policy = await ok(['policy', save('roster', { policySequence: 0, quorum: { decisionOwners: 1, independentReviewers: 1 },
    principals: principals.map(({ id, role, key }) => ({ id, roles: [role], keys: [key] })) })]);
  const policyFile = save('policy', policy), pin = digest(canonical(policy));
  const subject = { subjectReviewRevisionDigest: '1'.repeat(128), dispositionDigest: '2'.repeat(128),
    transitionContext: { acceptanceSnapshotDigest: '3'.repeat(128), groundworkBaselineDigest: '4'.repeat(128),
      m1DeltaPolicyDigest: V3_M1_DELTA_POLICY_DIGEST, preauthorizationReadinessDigest: '5'.repeat(128),
      privateReviewPacketDigest: '6'.repeat(128), successorPhase: 'm1-implementation' } };
  const envelopes = [];
  for (const { id, role, pem, encryptedKeySha3_512, secret } of principals) {
    const claims = await ok(['request', policyFile, pin, save('subject', subject), id, role]);
    const request = save('request', claims), requestPin = digest(canonical(claims));
    assert.equal((await call(['sign', request, pin, pem, encryptedKeySha3_512], secret)).status, 1);
    assert.equal((await call(['sign', request, requestPin, pem, pin], secret)).status, 1);
    envelopes.push(await ok(['sign', request, requestPin, pem, encryptedKeySha3_512], secret));
  }
  const options = { dispositionDigest: subject.dispositionDigest, expectedTransitionContext: subject.transitionContext,
    subjectReviewRevisionDigest: subject.subjectReviewRevisionDigest, envelopes, policy };
  const report = await ok(['verify', save('options', options), pin]);
  assert.equal(report.verifiedReceipts.length, 2);
  assert.equal((await call(['verify', save('missing', { ...options, envelopes: envelopes.slice(0, 1) }), pin])).status, 1);
  assert.equal((await call(['verify', file('options'), '0'.repeat(128)])).status, 1);
});
