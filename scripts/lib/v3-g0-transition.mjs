import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

export const V3_G0_SUCCESSOR_PHASE = 'm1-implementation';
export const V3_M1_DELTA_POLICY_FORMAT = 'quantum-vault-v3-m1-delta-policy/v1';
export const V3_M1_DELTA_POLICY_PROFILE = 'QV-M1-DELTA-POLICY-JCS-v1';
export const V3_M1_PROTECTED_ROOTS = Object.freeze([
  'docs/schema/corpus/v3/vectors',
  'rust/qv-verify',
  'src/core/crypto/v3',
]);

// G0 preserves the predecessor as immutable, content-addressed evidence. It does
// not promise that a live worktree can never change and it grants no permission
// to change one. Every successor delta needs a later authorization over an exact
// task and exact before/after evidence.
export const V3_M1_DELTA_POLICY = deepFreeze({
  changeSetAuthorization: {
    defaultDecision: 'deny',
    g0GrantsMutationAuthority: false,
    requiredBindings: [
      'changedPaths',
      'predecessorProtectedTreeSha3_512',
      'successorProtectedTreeSha3_512',
      'taskId',
    ],
    requirement: 'later-task-scoped-exact-change-set-authorization',
  },
  format: V3_M1_DELTA_POLICY_FORMAT,
  predecessorEvidence: {
    immutabilityTarget: 'content-addressed-groundwork-baseline-evidence',
    liveTreeMutationSemantics: 'creates-a-successor-and-does-not-rewrite-predecessor-evidence',
  },
  profile: V3_M1_DELTA_POLICY_PROFILE,
  protectedRoots: V3_M1_PROTECTED_ROOTS,
});

export const V3_M1_DELTA_POLICY_DIGEST = digestJson(V3_M1_DELTA_POLICY);

const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const TRANSITION_CONTEXT_MEMBERS = Object.freeze([
  'acceptanceSnapshotDigest',
  'groundworkBaselineDigest',
  'm1DeltaPolicyDigest',
  'preauthorizationReadinessDigest',
  'privateReviewPacketDigest',
  'successorPhase',
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(
    sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)),
    `${label} member set mismatch`,
  );
}

function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const member of Object.values(value)) deepFreeze(member);
  return Object.freeze(value);
}

function digestJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

export function verifyV3G0TransitionContext(context, label = 'G0 transition context') {
  exactKeys(context, TRANSITION_CONTEXT_MEMBERS, label);
  for (const [member, description] of [
    ['acceptanceSnapshotDigest', 'verifier-owned acceptance snapshot'],
    ['groundworkBaselineDigest', 'groundwork baseline'],
    ['preauthorizationReadinessDigest', 'preauthorization-readiness report'],
    ['privateReviewPacketDigest', 'private review packet'],
  ]) {
    assert(SHA3_512_HEX.test(context[member]), `${label} ${description} SHA3-512 digest is invalid`);
  }
  assert(context.m1DeltaPolicyDigest === V3_M1_DELTA_POLICY_DIGEST, `${label} M1 delta-policy digest mismatch`);
  assert(context.successorPhase === V3_G0_SUCCESSOR_PHASE, `${label} successor phase mismatch`);
  return context;
}

export function assertV3G0TransitionContextEquals(actual, expected, label = 'G0 transition context') {
  verifyV3G0TransitionContext(actual, label);
  verifyV3G0TransitionContext(expected, `expected ${label}`);
  for (const [member, description] of [
    ['acceptanceSnapshotDigest', 'verifier-owned acceptance snapshot'],
    ['groundworkBaselineDigest', 'groundwork baseline'],
    ['m1DeltaPolicyDigest', 'M1 delta policy'],
    ['preauthorizationReadinessDigest', 'preauthorization-readiness report'],
    ['privateReviewPacketDigest', 'private review packet'],
    ['successorPhase', 'successor phase'],
  ]) {
    assert(actual[member] === expected[member], `${label} binds a different ${description}`);
  }
  return true;
}
