import assert from 'node:assert/strict';
import { test } from 'node:test';
import { V3_DEEP_ARCHIVE_PROFILE_ID as deep, V3_PERSONAL_THRESHOLD_PROFILE_ID as personal } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { validateDeepArchiveCustodyPlan } from '../../src/core/crypto/v3/deep-archive-custody.js';
import { prepareExploratoryV3DeepArchive } from '../../src/core/crypto/v3/create-archive.js';
import { createExploratoryV3SelfCheckPublication, recoverExploratoryV3Kit } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { selectExploratoryV3SelfCheckSubsets as sets } from '../../src/core/cli/lib/v3-node-kit-transaction.js';

function plan(n, t) {
  const copy = (i, role) => ({
    medium: `drive-${i}-${role}`, site: `site-${i}-${role}`, administrator: `custodian-${i}`, additionalDomains: [],
  });
  return { threshold: t, coordinates: Array.from({ length: n }, (_, i) => ({ primary: copy(i, 'primary'), backups: [copy(i, 'backup')] })) };
}

test('custody plan checks every primary and backup as one coordinate against disclosure and loss', () => {
  for (let n = 3; n <= 6; n++) for (let t = 2; t < n; t++) {
    const base = plan(n, t);
    assert.equal(validateDeepArchiveCustodyPlan(base).threshold, t);
    for (let exposed = 1; exposed <= n; exposed++) {
      const x = structuredClone(base);
      for (const c of x.coordinates.slice(0, exposed)) c.backups[0].additionalDomains.push('shared-service');
      if (exposed >= t) assert.throws(() => validateDeepArchiveCustodyPlan(x), /custody plan/u);
      else assert.equal(validateDeepArchiveCustodyPlan(x).capsules, n);
    }
  }
  for (const mutate of [
    (p) => { p.coordinates[0].backups = []; },
    (p) => { p.coordinates[0].backups[0].medium = p.coordinates[0].primary.medium; },
    (p) => { delete p.coordinates[1]; },
    (p) => { p.coordinates[0].primary.additionalDomains = ['domain with spaces']; },
    (p) => { p.coordinates[0].primary.extra = true; },
    (p) => { Object.defineProperty(p.coordinates[0].primary, 'medium', { get() { assert.fail('getter called'); } }); },
    (p) => { p.threshold = '2'; },
    (p) => { p.threshold = 4; },
    (p) => { for (const c of p.coordinates.slice(0, 2)) { c.primary.site = c.backups[0].site = 'lost-site'; } },
  ]) {
    const p = plan(4, 3); mutate(p);
    assert.throws(() => validateDeepArchiveCustodyPlan(p), /custody plan/u);
  }
});

const pinned = process.version === 'v26.14.0' && process.versions.openssl === '3.5.9';
test('fresh Deep Archive requires its exact profile, a valid arrangement and symmetric-only operations', { skip: !pinned }, async () => {
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  assert.deepEqual(Object.keys(provider.carrierOperations), ['randomBytes']);
  const source = Buffer.from('independently retained test source');
  for (const [n, t] of [[3, 2], [4, 3], [6, 5]]) {
    const options = { profileId: deep, custodyPlan: plan(n, t), sourceBytes: source, provider };
    const archive = await prepareExploratoryV3DeepArchive(options);
    try {
      assert.equal(archive.recoveryIntent.expectedArchiveStateProfileId, deep);
      const check = async (indices, intent) => {
        const sink = createExploratoryV3SelfCheckPublication(source);
        await recoverExploratoryV3Kit({ provider, candidates: [], capsules: indices.map((i) => archive.capsules[i]),
          recoveryIntent: intent, publication: sink.operations, excludeUnopened: true });
        assert.equal(sink.complete, true);
      };
      for (const subset of sets(n, t).subsets) await check(subset, archive.recoveryIntent);
      const quorum = sets(n, t).subsets[0];
      await assert.rejects(check(quorum.slice(1), archive.recoveryIntent));
      await assert.rejects(check(quorum, { expectedCohortRef: archive.expectedCohortRef }));
      await assert.rejects(check(quorum, { ...archive.recoveryIntent, expectedArchiveStateProfileId: personal }));
      for (const extra of [{ profileId: personal }, { recipients: [] }, { provider: { profile: 'sealed' } },
        { custodyPlan: plan(n, n) }]) await assert.rejects(prepareExploratoryV3DeepArchive({ ...options, ...extra }));
    } finally { for (const capsule of archive.capsules) capsule.fill(0); }
  }
});
