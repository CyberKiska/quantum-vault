import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { V3_PERSONAL_MULTI_ENTRY_PROFILE_ID, V3_DEEP_ARCHIVE_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID, V3_PERSONAL_THRESHOLD_PROFILE_ID } from '../src/core/crypto/v3/archive-objects/archive-state.js';
import { verifyExploratoryV3Qvic } from '../src/core/crypto/v3/m2/qvic.js';
import { exportExploratoryV3RecoveryIntent } from '../src/core/crypto/v3/m2/recovery-intent.js';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';
import { buildV3M2RecoveryFixture } from '../tests/helpers/v3-m2-recovery-fixture.mjs';

assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const root = 'docs/schema/corpus/v3';
const mode = process.argv[2];
if (process.argv.length > 3 || ![undefined, '--personal-threshold', '--multi-entry', '--inventory', '--creation'].includes(mode)) throw new Error('unknown corpus option');
const personal = mode === '--personal-threshold', multi = mode === '--multi-entry', inventory = mode === '--inventory';
if (inventory) {
  await generateInventory();
  process.exit(0);
}
if (mode === '--creation') {
  await generateCreation();
  process.exit(0);
}
const directory = root + '/m2/' + (multi ? 'multi-entry' : personal ? 'personal-threshold' : 'deep-archive');
const profileId = multi ? V3_PERSONAL_MULTI_ENTRY_PROFILE_ID : personal ? V3_PERSONAL_THRESHOLD_PROFILE_ID : V3_DEEP_ARCHIVE_PROFILE_ID;
const vectors = [];
const digest = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
async function save(name, bytes) {
  await writeFile(directory + '/' + name, bytes);
  const negative = (name.startsWith('extra-slot-') || name.startsWith('unequal-')) && name.endsWith('.qvct');
  vectors.push({ file: name, sha3_512: digest(bytes), outcome: negative ? 'negative' : 'positive',
    ...(negative ? { firstFailingStage: 9, publicErrorClass: 'policy-ineligible', expectedSecretProviderCallCount: 0,
      expectedWorkCount: 17, workCountUnit: 'stage-9-join-attempts-through-first-refusal', allocationCeilingBytes: 1_050_268, expectedPlaintextCallbackCount: 0 } : {}) });
}
await mkdir(directory, { recursive: true });
for (const kind of personal || multi ? ['positive', 'unequal', 'extra-slot'] : ['positive', 'extra-slot']) {
  const fixture = await buildV3M2RecoveryFixture({ archiveStateProfileId: profileId,
    ...(personal ? { shareCount: 4, shareThreshold: 3, fragmentRecoveryCount: kind === 'unequal' ? 2 : 3 } : {}),
    ...(multi ? { multiEntry: true, shareCount: 4, shareThreshold: 3, fragmentRecoveryCount: kind === 'unequal' ? 2 : 3 } : {}),
    extraThresholdRoute: kind === 'extra-slot' });
  await save(kind + '-pin.json', exportExploratoryV3RecoveryIntent({
    expectedArchiveStateProfileId: profileId, expectedCohortRef: fixture.expectedCohortRef }));
  for (const [index, inner] of fixture.capsules.entries()) {
    // Frame both cases identically. The product writer must refuse the negative fixture.
    const prefix = Buffer.alloc(16);
    prefix.write('QVCT'); prefix.writeUInt16BE(3, 4); prefix.writeBigUInt64BE(BigInt(inner.length), 8);
    await save(kind + '-' + index + '.qvct', Buffer.concat([prefix, inner]));
  }
}
const format = multi ? 'quantum-vault-v31-multi-entry-corpus/v1' : personal ? 'quantum-vault-v31-personal-threshold-corpus/v1' : 'quantum-vault-v31-deep-archive-corpus/v1';
const status = 'exploratory-disabled';
const index = JSON.stringify({ format, status, vectors }, null, 2) + '\n';
await writeFile(directory + '/index.json', index);

// The auditable inventory: an intact 3-of-4 cohort, two corrupted lists, both one-sided profile pairings
// and two descriptors whose list and profile disagree.
async function generateInventory() {
  const directory = root + '/m2/inventory';
  const digest = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
  const vectors = [];
  const kinds = {
    positive: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true },
    altered: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true, inventoryTamper: 'altered', failure: ['fixity-failed', '20.4'] },
    reordered: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true, inventoryTamper: 'reordered', failure: ['fixity-failed', '20.4'] },
    unlisted: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: false, failure: ['context-mismatch', '14.3'] },
    foreign: { state: V3_PERSONAL_THRESHOLD_PROFILE_ID, inventory: true, failure: ['context-mismatch', '14.3'] },
    unprofiled: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true, inventoryTamper: 'unprofiled', failure: ['format-invalid', null] },
    missing: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true, inventoryTamper: 'missing', failure: ['format-invalid', null] },
  };
  await mkdir(directory, { recursive: true });
  let positiveTrace;
  for (const [kind, { state, inventory: listed, inventoryTamper, failure }] of Object.entries(kinds)) {
    const fixture = await buildV3M2RecoveryFixture({ archiveStateProfileId: state, listInventory: listed, inventoryTamper,
      shareCount: 4, shareThreshold: 3, fragmentRecoveryCount: 3 });
    if (kind === 'positive') {
      const verified = await verifyExploratoryV3Qvic({ bytes: fixture.capsules[0], digestProvider: fixture.digestProvider });
      positiveTrace = [...verified.orderedJoinTrace];
    }
    const pin = exportExploratoryV3RecoveryIntent({ expectedArchiveStateProfileId: state, expectedCohortRef: fixture.expectedCohortRef });
    await writeFile(directory + '/' + kind + '-pin.json', pin);
    vectors.push({ file: kind + '-pin.json', sha3_512: digest(pin), outcome: 'positive' });
    for (const [index, inner] of fixture.capsules.entries()) {
      const prefix = Buffer.alloc(16);
      prefix.write('QVCT'); prefix.writeUInt16BE(3, 4); prefix.writeBigUInt64BE(BigInt(inner.length), 8);
      const bytes = Buffer.concat([prefix, inner]);
      const file = kind + '-' + index + '.qvct';
      await writeFile(directory + '/' + file, bytes);
      vectors.push({ file, sha3_512: digest(bytes), outcome: failure ? 'negative' : 'positive',
        ...(failure ? { firstFailingStage: 9, ...(failure[1] ? { failingSubcheck: failure[1] } : {}), publicErrorClass: failure[0],
          expectedSecretProviderCallCount: 0, expectedWorkCount: failure[1] ? positiveTrace.indexOf(failure[1]) + 1 : 0, workCountUnit: 'stage-9-join-attempts-through-first-refusal',
          allocationCeilingBytes: 1_050_268, expectedPlaintextCallbackCount: 0 } : {}) });
    }
  }
  if (positiveTrace.at(-1) !== '20.4') throw new Error('inventory subcheck did not run');
  const index = JSON.stringify({ format: 'quantum-vault-v31-inventory-corpus/v1', status: 'exploratory-disabled', vectors }, null, 2) + '\n';
  await writeFile(directory + '/index.json', index);
}

// Seeded creation: the product creator draws every random byte, in order, from one test stream of the case seed
// (SHA3-512 of seed || 64-bit big-endian counter, blocks concatenated), so a transparent kit is fixed by the seed and
// the source. A sealed carrier also depends on its ML-KEM encapsulation, which draws its own randomness inside the
// provider; for sealed kits the vectors fix the QVSP plaintext of every carrier, captured as its records are encrypted.
async function generateCreation() {
  const { createExploratoryV3NodeRecoveryProvider } = await import('../src/core/cli/lib/v3-node-recovery-provider.js');
  const { prepareExploratoryV3Archive, prepareExploratoryV3PersonalThresholdArchive } = await import('../src/core/crypto/v3/create-archive.js');
  const { V3_ARCHIVE_STATE_PROFILE_ID } = await import('../src/core/crypto/v3/archive-objects/archive-state.js');
  const { defineExploratoryV3QvcsOperations, deriveExploratoryV3RecipientPublicKeyReference } = await import('../src/core/crypto/v3/m2/qvcs.js');
  const sealedBase = await createExploratoryV3NodeRecoveryProvider();
  const hex = (bytes) => Buffer.from(bytes).toString('hex');
  const digest = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
  const base = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  // byte i of a case's source is (197 i + 29 floor(i / 256) + salt) mod 256.
  const source = (length, salt) => Uint8Array.from({ length }, (_, i) => (197 * i + 29 * Math.floor(i / 256) + salt) & 255);
  const single = [{ logicalName: 'recovered.bin', mediaType: 'application/octet-stream' }];
  const cases = [
    { caseId: 'default-2-of-3', archiveStateProfileId: V3_ARCHIVE_STATE_PROFILE_ID, threshold: 2, capsules: 3, entries: single, lengths: [5000] },
    { caseId: 'default-4-of-7-two-records', archiveStateProfileId: V3_ARCHIVE_STATE_PROFILE_ID, threshold: 4, capsules: 7, entries: single, lengths: [1_500_000] },
    { caseId: 'personal-threshold-3-of-5', archiveStateProfileId: V3_PERSONAL_THRESHOLD_PROFILE_ID, threshold: 3, capsules: 5, entries: single, lengths: [20_000] },
    { caseId: 'inventory-3-of-5', archiveStateProfileId: V3_PERSONAL_INVENTORY_PROFILE_ID, threshold: 3, capsules: 5, entries: single, lengths: [20_000] },
    { caseId: 'multi-entry-2-of-4', archiveStateProfileId: V3_PERSONAL_MULTI_ENTRY_PROFILE_ID, threshold: 2, capsules: 4,
      entries: [{ logicalName: 'a/empty.txt', mediaType: 'text/plain' }, { logicalName: 'a/notes.txt', mediaType: 'text/plain' },
        { logicalName: 'z.bin', mediaType: 'application/octet-stream' }], lengths: [0, 1234, 9000] },
  ];
  const sealedCases = [
    { caseId: 'sealed-default-2-of-3-self-check', archiveStateProfileId: V3_ARCHIVE_STATE_PROFILE_ID, threshold: 2, capsules: 3,
      entries: single, lengths: [5000], recipientKeys: 3, selfCheck: true, paddingFloorClassId: 1 },
    { caseId: 'sealed-multi-entry-3-of-5-owner-floor-3', archiveStateProfileId: V3_PERSONAL_MULTI_ENTRY_PROFILE_ID, threshold: 3, capsules: 5,
      entries: [{ logicalName: 'docs/a.txt', mediaType: 'text/plain' }, { logicalName: 'docs/b.bin', mediaType: 'application/octet-stream' }],
      lengths: [100, 7000], recipientKeys: 1, selfCheck: false, paddingFloorClassId: 3 },
  ];
  const output = [], sealedOutput = [];
  for (const [salt, kat] of [...cases, ...sealedCases].entries()) {
    const sealed = kat.recipientKeys !== undefined;
    const seed = createHash('sha3-256').update('QV-v3.1 creation KAT ' + kat.caseId).digest();
    let counter = 0n, pool = Buffer.alloc(0);
    const take = (bytes) => {
      while (pool.length < bytes) {
        const block = Buffer.alloc(8);
        block.writeBigUInt64BE(counter++);
        pool = Buffer.concat([pool, createHash('sha3-512').update(seed).update(block).digest()]);
      }
      const output = Uint8Array.from(pool.subarray(0, bytes));
      pool = pool.subarray(bytes);
      return output;
    };
    const draws = [], carriers = [];
    const randomBytes = async ({ bytes }) => { draws.push(bytes); return take(bytes); };
    const sealedOperations = sealedBase.carrierOperations;
    const provider = !sealed ? { ...base, carrierOperations: { ...base.carrierOperations, randomBytes } }
      : { ...sealedBase, carrierOperations: defineExploratoryV3QvcsOperations({ ...sealedOperations, randomBytes,
        encapsulate: (args) => { carriers.push([]); return sealedOperations.encapsulate(args); },
        encryptRecord: (args) => { carriers.at(-1).push(Uint8Array.from(args.plaintext)); return sealedOperations.encryptRecord(args); } }) };
    // Recipient i has the ML-KEM-1024 seed (d || z) SHA3-512("QV-v3.1 creation KAT recipient <caseId> <i>").
    const recipientSeed = (index) => createHash('sha3-512').update(`QV-v3.1 creation KAT recipient ${kat.caseId} ${index}`).digest();
    const recipient = (index) => {
      const { publicKey } = sealedOperations.seedExpand({ seed: recipientSeed(index) });
      return { publicKey, publicKeyRef: deriveExploratoryV3RecipientPublicKeyReference({ publicKey, digestProvider: sealedBase.digestProvider }) };
    };
    const keys = sealed ? Array.from({ length: kat.recipientKeys + (kat.selfCheck ? 1 : 0) }, (_, index) => recipient(index)) : [];
    const sealing = !sealed ? {} : { recipients: Array.from({ length: kat.capsules }, (_, index) => keys[index % kat.recipientKeys]),
      paddingFloorClassId: kat.paddingFloorClassId, ...(kat.selfCheck ? { selfCheckRecipient: keys.at(-1) } : {}) };
    const sourceBytes = source(kat.lengths.reduce((a, b) => a + b, 0), salt);
    const entryLayout = kat.entries.map((entry, index) => ({ ...entry, length: kat.lengths[index] }));
    const geometry = { threshold: kat.threshold, capsules: kat.capsules };
    const archive = [V3_PERSONAL_THRESHOLD_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID].includes(kat.archiveStateProfileId)
      ? await prepareExploratoryV3PersonalThresholdArchive({ sourceBytes, provider, profileId: kat.archiveStateProfileId, ...geometry })
      : await prepareExploratoryV3Archive({ sourceBytes, provider, disclosure: sealed ? 'sealed' : 'transparent', geometry, ...sealing,
        ...(kat.archiveStateProfileId === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID ? { profileId: kat.archiveStateProfileId, entryLayout } : {}) });
    if (sealed) {
      const qvsp = (group) => digest(Buffer.concat(group));
      const capsuleCarriers = kat.selfCheck ? carriers.filter((_, index) => index % 2 === 0) : carriers;
      const selfCheckCarriers = kat.selfCheck ? carriers.filter((_, index) => index % 2 === 1) : [];
      if (carriers.length !== archive.capsules.length + archive.selfCheckCapsules.length) throw new Error('carrier capture mismatch');
      sealedOutput.push({ caseId: kat.caseId, archiveStateProfileId: kat.archiveStateProfileId, threshold: kat.threshold, capsules: kat.capsules,
        seedHex: hex(seed), sourceSalt: salt, entries: entryLayout, sourceSha3_512: digest(sourceBytes), drawBytes: draws,
        recipientSeedsHex: Array.from({ length: kat.recipientKeys }, (_, index) => hex(recipientSeed(index))),
        recipientOfCapsule: Array.from({ length: kat.capsules }, (_, index) => index % kat.recipientKeys),
        recipientPublicKeyDigests: keys.slice(0, kat.recipientKeys).map(({ publicKeyRef }) => publicKeyRef.digestValue),
        ...(kat.selfCheck ? { selfCheckSeedHex: hex(recipientSeed(kat.recipientKeys)), selfCheckPublicKeyDigest: keys.at(-1).publicKeyRef.digestValue } : {}),
        paddingFloorClassId: kat.paddingFloorClassId, paddedSizeClassId: Buffer.from(archive.capsules[0]).readUInt16BE(10),
        pin: new TextDecoder().decode(exportExploratoryV3RecoveryIntent(archive.recoveryIntent)),
        capsuleQvspSha3_512: capsuleCarriers.map(qvsp), selfCheckQvspSha3_512: selfCheckCarriers.map(qvsp),
        carrierBytes: archive.capsules.map((bytes) => bytes.length) });
      continue;
    }
    output.push({ caseId: kat.caseId, archiveStateProfileId: kat.archiveStateProfileId, threshold: kat.threshold, capsules: kat.capsules,
      seedHex: hex(seed), sourceSalt: salt, entries: entryLayout, sourceSha3_512: digest(sourceBytes), drawBytes: draws,
      pin: new TextDecoder().decode(exportExploratoryV3RecoveryIntent(archive.recoveryIntent)),
      capsuleSha3_512: archive.capsules.map(digest), capsuleBytes: archive.capsules.map((bytes) => bytes.length) });
  }
  const directory = root + '/m2/creation';
  await mkdir(directory, { recursive: true });
  await writeFile(directory + '/kits.kat.json', JSON.stringify({ format: 'quantum-vault-v31-creation-kat/v1',
    status: 'exploratory-disabled', randomness: 'SHA3-512(seed || uint64be(counter)) for counter 0, 1, ..., concatenated; draw i takes the next drawBytes[i] bytes',
    source: 'byte i of the concatenated entries is (197 i + 29 floor(i / 256) + sourceSalt) mod 256', cases: output,
    sealedCases: sealedOutput }, null, 2) + '\n');
}
