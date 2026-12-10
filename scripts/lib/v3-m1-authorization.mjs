import { createHash, createPublicKey, verify } from 'node:crypto';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { V3_G0_AUTHORITY_POLICY_FORMAT, V3_G0_AUTHORITY_POLICY_PROFILE, verifyV3G0PolicyRecord } from './v3-g0-approval.mjs';
import { describeChangeSet } from './v3-m1-change-set.mjs';

const hash = data => createHash('sha3-512').update(data).digest('hex');
const digest = obj => hash(canonical(obj));
const hex = s => typeof s === 'string' && /^[a-f0-9]{128}$/.test(s);
function requireValue(value, message) { if (!value) throw new Error(message); }
function closed(obj, keys) {
  requireValue(obj && typeof obj === 'object' && !Array.isArray(obj) &&
    JSON.stringify(Object.keys(obj).sort()) === JSON.stringify([...keys].sort()), 'invalid successor object members');
}

export function frameSuccessorClaims(claims) {
  closed(claims, ['checkpointDigest','previousDigest','proposalDigest','policyDigest','step','principal','role','keyId']);
  requireValue(['checkpointDigest','previousDigest','proposalDigest','policyDigest'].every(k => hex(claims[k])) &&
    Number.isSafeInteger(claims.step) && claims.step >= 1 && claims.step <= 64 &&
    /^principal:[a-z0-9][a-z0-9._-]{2,63}$/.test(claims.principal) &&
    ['independent-reviewer','decision-owner'].includes(claims.role) &&
    /^QV-KEYID-SHA3-512:[0-9a-f]{128}$/.test(claims.keyId), 'invalid successor signing claims');
  const bytes = Buffer.from(canonical(claims));
  const len = Buffer.alloc(8);
  len.writeBigUInt64BE(BigInt(bytes.length));
  return Buffer.concat([Buffer.from('QV-M1-EXACT-CHANGE-SET-ML-DSA-87-v1\0', 'ascii'), len, bytes]);
}

// The authority policy is independent of G0. Reuse its closed roster, key
// validation and disjoint-role rules without assigning a G0 key a new purpose.
function validatePolicy(policy, expectedDigest) {
  closed(policy, ['format','principals','policySequence','quorum']);
  requireValue(policy.format === 'quantum-vault-v3-m1-change-set-authority/v1' &&
    hex(expectedDigest) && digest(policy) === expectedDigest, 'independent successor authority policy mismatch');
  verifyV3G0PolicyRecord({ ...policy, format: V3_G0_AUTHORITY_POLICY_FORMAT,
    profile: V3_G0_AUTHORITY_POLICY_PROFILE, gate: 'G0', status: 'active' });
}

export function verifySuccessorDecision({ policy, policyDigest, checkpointDigest, previousDigest, step, proposal, envelopes }) {
  validatePolicy(policy, policyDigest);
  requireValue(hex(checkpointDigest) && hex(previousDigest) && Number.isSafeInteger(step) && step >= 1 && step <= 64,
    'invalid successor chain position');
  requireValue(Array.isArray(envelopes) && envelopes.length >= 2 && envelopes.length <= 64, 'invalid successor quorum input');
  const seen = new Set();
  const receipts = [];
  const proposalDigest = digest(proposal);
  const roles = { 'decision-owner': 0, 'independent-reviewer': 0 };
  for (const env of envelopes) {
    closed(env, ['principal','role','keyId','signature']);
    const principal = policy.principals.find(p => p.id === env.principal);
    requireValue(Object.hasOwn(roles, env.role) && principal?.roles.includes(env.role) && !seen.has(env.principal),
      'unauthorized or repeated successor principal');
    const key = principal.keys.find(k => k.keyId === env.keyId);
    requireValue(key?.status === 'active' && policy.policySequence >= key.validFromSequence &&
      (key.validThroughSequence === null || policy.policySequence <= key.validThroughSequence), 'inactive successor key');
    requireValue(typeof env.signature === 'string' && env.signature.length === 6172, 'invalid successor signature length');
    const sig = Buffer.from(env.signature, 'base64');
    requireValue(sig.length === 4627 && sig.toString('base64') === env.signature, 'invalid successor signature encoding');
    const pub = createPublicKey({ key: Buffer.from(key.publicKeyValue, 'base64'), type: 'spki', format: 'der' });
    const claims = { checkpointDigest, previousDigest, step, proposalDigest, policyDigest,
      principal: env.principal, role: env.role, keyId: env.keyId };
    requireValue(verify(null, frameSuccessorClaims(claims), pub, sig), 'invalid successor signature');
    seen.add(env.principal);
    roles[env.role]++;
    receipts.push(digest(env));
  }
  requireValue(roles['decision-owner'] >= policy.quorum.decisionOwners &&
    roles['independent-reviewer'] >= policy.quorum.independentReviewers, 'successor authority quorum missing');
  return digest({ format: 'quantum-vault-v3-m1-authorized-change-set/v1', checkpointDigest,
    previousDigest, step, policyDigest, proposalDigest, receipts: receipts.sort() });
}

export async function verifySuccessorChain({ root, repository, startingCommit, endingCommit, checkpointDigest,
  policy, policyDigest, decisions, expectedTip }) {
  requireValue(Array.isArray(decisions) && decisions.length >= 1 && decisions.length <= 64 &&
    hex(expectedTip), 'bounded successor decisions and independent chain tip required');
  let before = startingCommit;
  let previousDigest = checkpointDigest;
  const tasks = new Set();
  for (const [index, decision] of decisions.entries()) {
    closed(decision, ['taskId','successor','envelopes']);
    requireValue(!tasks.has(decision.taskId), 'duplicate successor task');
    tasks.add(decision.taskId);
    const proposal = await describeChangeSet(root, repository, decision.taskId, before, decision.successor);
    previousDigest = verifySuccessorDecision({ policy, policyDigest, checkpointDigest, previousDigest,
      step: index + 1, proposal, envelopes: decision.envelopes });
    before = decision.successor;
  }
  requireValue(before === endingCommit && previousDigest === expectedTip, 'authorized successor tip mismatch');
  return previousDigest;
}

// Binds the change chain to an independently authenticated G0 parent. The
// caller must supply the external checkpoint, policy and final decision pins.
export async function verifySuccessorCheckpoint(root, bundle, pins) {
  const { verifyV3G0AcceptanceCheckpoint } = await import('./v3-g0-checkpoint.mjs');
  const { captureV3CandidateGitRevision, verifyV3SuccessorWorkingTree } = await import('../capture-v3-groundwork-baseline.mjs');
  closed(pins, ['checkpointDigest', 'policyDigest', 'expectedTip']);
  requireValue(Object.values(pins).every(hex), 'independent M1 pins are required');
  const evidence = structuredClone(bundle);
  closed(evidence, ['checkpointInputs', 'policy', 'decisions']);
  const { checkpointInputs, policy, decisions } = evidence;
  requireValue(checkpointInputs.checkpoint?.digestValue === pins.checkpointDigest, 'unexpected G0 checkpoint');
  const result = await verifyV3G0AcceptanceCheckpoint(checkpointInputs);
  requireValue(result.result === 'verified-initial-g0-acceptance-root', 'predecessor checkpoint is not verified');
  const historical = checkpointInputs.readinessOptions.rootDir;
  const first = decisions?.[0];
  requireValue(first && typeof first === 'object', 'missing milestone proposals');
  const { readBoundedV3ReviewFile } = await import('../build-v3-private-review-bundle.mjs');
  const { parseJsonBytesStrict } = await import('./strict-json.mjs');
  const { verifyV3GroundworkBaselineRecord } = await import('./v3-groundwork-baseline.mjs');
  const baselineBytes = await readBoundedV3ReviewFile(checkpointInputs.readinessOptions.groundworkBaselinePath,
    128 * 1024 * 1024, 'checkpoint groundwork baseline');
  requireValue(hash(baselineBytes) === checkpointInputs.readinessOptions.groundworkBaselineSha3_512, 'baseline file pin mismatch');
  const baseline = parseJsonBytesStrict(baselineBytes, { maxBytes: 128 * 1024 * 1024, maxDepth: 64 });
  verifyV3GroundworkBaselineRecord(baseline);
  requireValue(baseline.digestValue === checkpointInputs.checkpoint.subject.groundworkBaselineRef.digestValue,
    'current baseline is unrelated to the G0 checkpoint');
  await captureV3CandidateGitRevision(historical, baseline.subject.source.gitCommit);
  const current = await captureV3CandidateGitRevision(root, baseline.subject.source.gitCommit);
  await verifySuccessorChain({ root, repository: 'quantum-vault', startingCommit: baseline.subject.source.gitCommit,
    endingCommit: current.gitCommit, policy, decisions, ...pins });
  const liveManifestDigest = digest(await verifyV3SuccessorWorkingTree(root, current));
  return Object.freeze({ liveManifestDigest, checkpointDigest: pins.checkpointDigest, baselineDigest: baseline.digestValue,
    expectedTip: pins.expectedTip, currentGitCommit: current.gitCommit, currentGitTree: current.gitTree });
}
