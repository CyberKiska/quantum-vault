import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { V3_DEEP_ARCHIVE_PROFILE_ID as deep } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { drillSealedToDeepMigration as drill } from '../../scripts/lib/v31-deep-migration-drill.mjs';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';
import { rustBinarySkip, rustCompanionBinary } from '../helpers/rust-companion.mjs';

const sha = b => createHash('sha3-512').update(b).digest('hex');
const root = new URL('../../docs/schema/corpus/v3/m2/sealed-recovery/', import.meta.url);
const read = name => fs.readFileSync(new URL(name, root));
const indexBytes = read('index.json');
// Separately retained public synthetic source, key, content commitment and cohort pin.
assert.equal(sha(indexBytes), 'ef8110ee8953cb5e2120499d6c5b0e0c8292c392aa44f8f04a2273e412e2f4bfce818f33c553f59e2e288bfac25bf6370bd3769ff5fbd872c9010bd064aa0837');
const index = JSON.parse(indexBytes);
const source = index.vectors[0].capsules;
const contentSha3_512 = sha(Buffer.from(index.expectedEntryHex, 'hex'));
const place = (i, role) => ({ medium: 'drive-' + i + role, site: 'site-' + i + role,
  administrator: 'holder-' + i, additionalDomains: [] });
const custodyPlan = { threshold: 3, coordinates: Array.from({ length: 4 }, (_, i) =>
  ({ primary: place(i, 'a'), backups: [place(i, 'b')] })) };
const custodyPlanSha3_512 = sha(canonical(custodyPlan));
const predecessorPin = canonical({ expectedCohortRef: index.expectedCohortRef });
const predecessorPinSha3_512 = sha(predecessorPin);
const predecessorCapsulesSha3_512 = source.map(item => item.sha3_512);
const scope = { custodyPlanSha3_512, predecessorCapsulesSha3_512, predecessorPinSha3_512, successorProfile: deep };
const auth = sha(canonical({ action: 'salvage-to-deep-authentication-drill/v1', ...scope }));
const pinned = process.version === 'v26.14.0' && process.versions.openssl === '3.5.9';

function options() {
  const { privateKeyDerHex, ...identity } = index.candidate;
  return { capsules: source.map(item => read(item.file)), predecessorPin, custodyPlan, salvageAuthorizationSha3_512: auth,
    candidates: [{ ...identity, privateKeyDer: Uint8Array.from(Buffer.from(privateKeyDerHex, 'hex')) }] };
}
function verifySourceRetention(input) {
  assert.deepEqual(input.capsules.map(sha), predecessorCapsulesSha3_512);
  assert.deepEqual(source.map(item => sha(read(item.file))), predecessorCapsulesSha3_512);
}
test('failed authorization, cancellation and verifier disagreement preserve the sealed predecessor and wipe candidates', { skip: !pinned }, async () => {
  for (const fault of ['source pin', 'source bytes', 'target plan', 'refused', 'content mismatch', 'Rust mismatch', 'cancel', 'continuity pin']) {
    const input = options(), controller = new AbortController(), borrowed = [];
    if (fault === 'source pin') input.salvageAuthorizationSha3_512 = '0'.repeat(128);
    if (fault === 'source bytes') input.capsules = input.capsules.toReversed();
    if (fault === 'target plan') {
      input.custodyPlan = structuredClone(custodyPlan);
      input.custodyPlan.coordinates[0].primary.medium = 'new-medium';
    }
    let calls = 0, approvals = 0;
    await assert.rejects(drill({ ...input, signal: controller.signal,
      verifySubset: async ({ capsules, pin, reader }) => {
        calls++; borrowed.push(...capsules);
        if (fault === 'refused') throw Error('reader lost');
        if (fault === 'content mismatch' || (fault === 'Rust mismatch' && reader === 'rust')) return '0'.repeat(128);
        if (fault === 'cancel') controller.abort();
        return capsules.length === 3 && sha(pin) !== predecessorPinSha3_512 ? contentSha3_512 : null;
      }, authorizeContinuity: () => { approvals++; return '0'.repeat(128); } }));
    assert.equal(calls, ['source pin', 'source bytes', 'target plan'].includes(fault) ? 0 : fault === 'continuity pin' ? 12 : fault === 'Rust mismatch' ? 7 : 1);
    assert.equal(approvals, fault === 'continuity pin' ? 1 : 0);
    assert.ok(borrowed.every(bytes => bytes.every(x => x === 0)));
    if (fault === 'source bytes') input.capsules.reverse();
    verifySourceRetention(input);
  }
});

test('cold sealed-to-Deep migration verifies every successor quorum with JS and Rust before separate continuity pinning', {
  skip: (process.env.QV_M3_QUALIFY !== '1' && 'requires offline packaged JS and Rust readers') || rustBinarySkip(),
}, async t => {
  const temp = fs.mkdtempSync('/private/tmp/qv-migration-');
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  const dir = name => { const value = path.join(temp, name); fs.mkdirSync(value, { mode: 0o700 }); return value; };
  const reader = path.join(temp, 'reader'), rust = path.join(temp, 'qvault-cli'), home = dir('home');
  fs.cpSync(process.env.QV_M3_READER, reader, { recursive: true });
  fs.copyFileSync(rustCompanionBinary, rust);
  const outputDir = dir('output'), media = [dir('medium-a'), dir('medium-b'), dir('medium-c')], controls = dir('authority');
  const pinFile = path.join(controls, 'pin'), cfg = path.join(controls, 'config');
  const output = path.join(outputDir, 'restored');
  const coldPolicy = '(version 1)(allow default)(deny network*)(deny file-read* (subpath "/Users") (subpath "/opt"))';
  const cli = createReaderCli({ reader, cwd: temp, home, coldPolicy });
  const input = options(), observedCapsules = new Set(), observedPins = new Set();
  let positives = 0, refusals = 0;
  const verified = await drill({ ...input, verifySubset: async ({ capsules, pin, reader: language }) => {
    const files = capsules.map((b, i) => {
      const f = path.join(media[i], 'capsule');
      fs.writeFileSync(f, b, { flag: 'wx', mode: 0o600 }); return f;
    });
    fs.writeFileSync(pinFile, pin, { flag: 'wx', mode: 0o600 });
    try {
      let status, diagnostic;
      if (language === 'js') {
        fs.writeFileSync(cfg, canonical({ capsules: files, intent: pinFile, keyBackup: [], keyRef: [], output }), { mode: 0o600 });
        const result = await cli('restore', cfg, { cold: true });
        status = result.code; diagnostic = JSON.stringify(result.result) + result.stderr;
      } else {
        const run = spawnSync('/usr/bin/sandbox-exec', ['-p', coldPolicy, rust, '--json', 'v3', 'restore',
          '--capsule', ...files, '--intent', pinFile, '--output', output],
        { cwd: temp, encoding: 'utf8', env: { HOME: home, PATH: '/usr/bin:/bin', OPENSSL_CONF: '/dev/null' } });
        status = run.status; diagnostic = run.stdout + run.stderr;
      }
      if (status !== 0) {
        assert.match(diagnostic, /unanchored|locked-or-incomplete|expected at least 2|policy-ineligible|input-unusable|two capsules/iu);
        assert.deepEqual(fs.readdirSync(outputDir), []);
        refusals++; return null;
      }
      assert.deepEqual(fs.readdirSync(outputDir), ['restored']);
      const digest = sha(fs.readFileSync(output)); fs.unlinkSync(output);
      assert.equal(digest, contentSha3_512);
      assert.equal(JSON.parse(fs.readFileSync(pinFile)).expectedArchiveStateProfileId, deep);
      for (const file of files) observedCapsules.add(sha(fs.readFileSync(file)));
      observedPins.add(sha(fs.readFileSync(pinFile))); positives++;
      return digest;
    } finally {
      for (const f of files) fs.unlinkSync(f);
      fs.unlinkSync(pinFile);
    }
  }, authorizeContinuity: () => {
    // Model an external authority using only the source grant and observations
    // from actual restored files and media, independent of the proposed record.
    assert.equal(positives, 8); assert.equal(refusals, 4);
    assert.equal(observedPins.size, 1); assert.equal(observedCapsules.size, 4);
    return sha(canonical({ action: 'verify-deep-continuity-drill/v1', ...scope, contentSha3_512,
      provenance: 'historical-authorship-unresolved', successorCapsulesSha3_512: [...observedCapsules],
      successorPinSha3_512: [...observedPins][0] }));
  } });
  assert.equal(verified.verifiedSubsetsPerReader, 4); assert.equal(verified.productionActivated, false);
  verifySourceRetention(input);
  assert.ok([...media, outputDir].every(d => fs.readdirSync(d).length === 0));
});
