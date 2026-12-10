import {
  createHash,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  assertV3G0TransitionContextEquals,
  verifyV3G0TransitionContext,
} from './v3-g0-transition.mjs';

export const V3_G0_AUTHORITY_POLICY_FORMAT = 'quantum-vault-v3-g0-authority-policy/v3';
export const V3_G0_AUTHORITY_POLICY_PROFILE = 'QV-G0-LOCAL-AUTHORITY-POLICY-v3';
export const V3_G0_APPROVAL_CLAIMS_FORMAT = 'quantum-vault-v3-g0-approval-claims/v3';
export const V3_G0_APPROVAL_ENVELOPE_FORMAT = 'quantum-vault-v3-g0-approval-envelope/v3';
export const V3_G0_APPROVAL_SIGNATURE_PROFILE = 'QV-G0-APPROVAL-ML-DSA-87-v3';
export const V3_G0_APPROVAL_REPORT_FORMAT = 'quantum-vault-v3-g0-authorization-verification-report/v3';
export const V3_G0_APPROVAL_REPORT_PROFILE = 'QV-G0-AUTHORIZATION-REPORT-JCS-v3';

const APPROVAL_DOMAIN = new TextEncoder().encode('QuantumVault\0G0-approval\0ML-DSA-87\0v3\0');
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const PRINCIPAL_ID = /^principal:[a-z0-9][a-z0-9._-]{2,63}$/;
const KEY_ID = /^QV-KEYID-SHA3-512:[0-9a-f]{128}$/;
const MAX_PRINCIPALS = 64;
const MAX_KEYS_PER_PRINCIPAL = 8;
const MAX_RECEIPTS = 64;
const MAX_SPKI_BYTES = 16 * 1024;
const MAX_SIGNATURE_BYTES = 16 * 1024;
const CRYPTOGRAPHICALLY_VERIFIED_AUTHORIZATION_REPORTS = new WeakSet();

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
  assert(sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)), `${label} member set mismatch`);
}

function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const member of Object.values(value)) deepFreeze(member);
  return Object.freeze(value);
}

function snapshotCallerData(value, label) {
  try {
    return deepFreeze(structuredClone(value));
  } catch {
    throw new Error(`${label} must be structured-cloneable plain data`);
  }
}

function digestHex(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function digestJson(value) {
  return digestHex(canonicalizeJsonToBytes(value));
}

function encodeU64(value) {
  assert(Number.isSafeInteger(value) && value >= 0, 'approval frame length is invalid');
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value), false);
  return bytes;
}

function frameApprovalClaimsSnapshot(claims) {
  const claimsBytes = canonicalizeJsonToBytes(claims);
  const framed = new Uint8Array(APPROVAL_DOMAIN.length + 8 + claimsBytes.length);
  framed.set(APPROVAL_DOMAIN, 0);
  framed.set(encodeU64(claimsBytes.length), APPROVAL_DOMAIN.length);
  framed.set(claimsBytes, APPROVAL_DOMAIN.length + 8);
  return framed;
}

export function frameV3G0ApprovalClaims(claims) {
  return frameApprovalClaimsSnapshot(snapshotCallerData(claims, 'G0 approval claims'));
}

function decodeCanonicalBase64(value, maxBytes, label) {
  assert(typeof value === 'string' && value.length > 0 && value.length <= Math.ceil(maxBytes / 3) * 4 + 4, `${label} is not a bounded base64 string`);
  assert(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value), `${label} is not canonical base64`);
  const bytes = Buffer.from(value, 'base64');
  assert(bytes.length > 0 && bytes.length <= maxBytes && bytes.toString('base64') === value, `${label} is not canonical base64`);
  return bytes;
}

function keyIdForSpki(spkiBytes) {
  return `QV-KEYID-SHA3-512:${digestHex(spkiBytes)}`;
}

function verifyPolicy(policy) {
  exactKeys(policy, ['format', 'gate', 'policySequence', 'principals', 'profile', 'quorum', 'status'], 'G0 authority policy');
  assert(policy.format === V3_G0_AUTHORITY_POLICY_FORMAT && policy.profile === V3_G0_AUTHORITY_POLICY_PROFILE, 'G0 authority policy format/profile mismatch');
  assert(policy.gate === 'G0' && policy.status === 'active', 'G0 authority policy is not active for G0');
  assert(Number.isSafeInteger(policy.policySequence) && policy.policySequence >= 0, 'G0 authority policy sequence is invalid');
  exactKeys(policy.quorum, ['decisionOwners', 'independentReviewers'], 'G0 authority quorum');
  assert(Number.isSafeInteger(policy.quorum.decisionOwners) && policy.quorum.decisionOwners >= 1 && policy.quorum.decisionOwners <= 8, 'decision-owner quorum is invalid');
  assert(Number.isSafeInteger(policy.quorum.independentReviewers) && policy.quorum.independentReviewers >= 1 && policy.quorum.independentReviewers <= 16, 'independent-reviewer quorum is invalid');
  assert(Array.isArray(policy.principals) && policy.principals.length > 0 && policy.principals.length <= MAX_PRINCIPALS, 'G0 authority principals are missing or excessive');
  const principalIds = policy.principals.map((entry) => entry.id);
  assert(sameJson(principalIds, [...principalIds].sort(compareText)) && new Set(principalIds).size === principalIds.length, 'G0 authority principals must be sorted and unique');
  const keyIds = new Set();
  const principalIndex = new Map();
  for (const principal of policy.principals) {
    exactKeys(principal, ['id', 'keys', 'roles'], `authority principal ${principal.id || '<unknown>'}`);
    assert(PRINCIPAL_ID.test(principal.id), 'authority principal ID is invalid');
    assert(Array.isArray(principal.roles) && principal.roles.length > 0, `${principal.id} roles are missing`);
    assert(sameJson(principal.roles, [...principal.roles].sort(compareText)) && new Set(principal.roles).size === principal.roles.length, `${principal.id} roles must be sorted and unique`);
    assert(principal.roles.every((role) => ['decision-owner', 'independent-reviewer'].includes(role)), `${principal.id} has an invalid role`);
    assert(Array.isArray(principal.keys) && principal.keys.length > 0 && principal.keys.length <= MAX_KEYS_PER_PRINCIPAL, `${principal.id} keys are missing or excessive`);
    const keys = new Map();
    const principalKeyIds = [];
    for (const key of principal.keys) {
      exactKeys(key, [
        'algorithm', 'keyId', 'publicKeyEncoding', 'publicKeyValue', 'status', 'validFromSequence', 'validThroughSequence',
      ], `authority key ${key.keyId || '<unknown>'}`);
      assert(key.algorithm === 'ML-DSA-87' && key.publicKeyEncoding === 'spki-der-base64', `${principal.id} authority key algorithm/encoding mismatch`);
      assert(KEY_ID.test(key.keyId) && !keyIds.has(key.keyId), `${principal.id} authority key ID is invalid or duplicated`);
      const spki = decodeCanonicalBase64(key.publicKeyValue, MAX_SPKI_BYTES, `${key.keyId} public key`);
      assert(keyIdForSpki(spki) === key.keyId, `${key.keyId} does not bind its SPKI bytes`);
      const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
      assert(publicKey.asymmetricKeyType === 'ml-dsa-87', `${key.keyId} is not an ML-DSA-87 public key`);
      const canonicalSpki = publicKey.export({ format: 'der', type: 'spki' });
      assert(canonicalSpki.equals(spki), `${key.keyId} public key must be canonical DER SPKI`);
      assert(['active', 'revoked'].includes(key.status), `${key.keyId} status is invalid`);
      assert(Number.isSafeInteger(key.validFromSequence) && key.validFromSequence >= 0, `${key.keyId} validFromSequence is invalid`);
      assert(key.validThroughSequence === null || (Number.isSafeInteger(key.validThroughSequence) && key.validThroughSequence >= key.validFromSequence), `${key.keyId} validThroughSequence is invalid`);
      keyIds.add(key.keyId);
      principalKeyIds.push(key.keyId);
      keys.set(key.keyId, { key, publicKey, spki });
    }
    assert(sameJson(principalKeyIds, [...principalKeyIds].sort(compareText)), `${principal.id} keys must be sorted`);
    principalIndex.set(principal.id, { principal, keys });
  }
  const ownerCount = policy.principals.filter((entry) => entry.roles.includes('decision-owner')).length;
  const reviewerCount = policy.principals.filter((entry) => entry.roles.includes('independent-reviewer')).length;
  assert(ownerCount >= policy.quorum.decisionOwners && reviewerCount >= policy.quorum.independentReviewers, 'G0 authority policy cannot satisfy its quorum');
  return { digestValue: digestJson(policy), principalIndex };
}

export function verifyV3G0PolicyRecord(policy) {
  return verifyPolicy(snapshotCallerData(policy, 'G0 authority policy')).digestValue;
}

export function verifyClaimsShape(claims) {
  exactKeys(claims, [
    'authorityPolicySha3_512', 'decision', 'dispositionDigest', 'format', 'gate', 'principal',
    'policySequence', 'purpose', 'role', 'subjectReviewRevisionDigest', 'transitionContext',
  ], 'G0 approval claims');
  assert(claims.format === V3_G0_APPROVAL_CLAIMS_FORMAT, 'G0 approval claims format mismatch');
  assert(claims.gate === 'G0' && claims.decision === 'accept-g0-disabled', 'G0 approval decision mismatch');
  assert(claims.purpose === 'Quantum Vault v3 G0 technical authorization', 'G0 approval purpose mismatch');
  assert(PRINCIPAL_ID.test(claims.principal), 'G0 approval principal is invalid');
  assert(['decision-owner', 'independent-reviewer'].includes(claims.role), 'G0 approval role is invalid');
  assert(Number.isSafeInteger(claims.policySequence) && claims.policySequence >= 0, 'G0 approval policy sequence is invalid');
  for (const [value, label] of [
    [claims.authorityPolicySha3_512, 'authority policy digest'],
    [claims.dispositionDigest, 'disposition digest'],
    [claims.subjectReviewRevisionDigest, 'subject review revision digest'],
  ]) assert(SHA3_512_HEX.test(value), `G0 approval ${label} is invalid`);
  verifyV3G0TransitionContext(claims.transitionContext, 'G0 approval transition context');
}

export function assertV3G0AuthorizationReportStructure(report) {
  exactKeys(report, [
    'authorityPolicySha3_512', 'decision', 'dispositionDigest', 'format', 'gate',
    'policySequence', 'profile', 'result', 'subjectReviewRevisionDigest', 'transitionContext',
    'verifiedReceipts',
  ], 'G0 authorization report');
  assert(report.format === V3_G0_APPROVAL_REPORT_FORMAT && report.profile === V3_G0_APPROVAL_REPORT_PROFILE, 'G0 authorization report format/profile mismatch');
  assert(report.gate === 'G0' && report.decision === 'accept-g0-disabled', 'G0 authorization report decision mismatch');
  assert(report.result === 'verified-authorized', 'G0 authorization report is not verified-authorized');
  assert(Number.isSafeInteger(report.policySequence) && report.policySequence >= 0, 'G0 authorization report policy sequence is invalid');
  for (const [value, label] of [
    [report.authorityPolicySha3_512, 'authority policy digest'],
    [report.dispositionDigest, 'disposition digest'],
    [report.subjectReviewRevisionDigest, 'subject review revision digest'],
  ]) assert(SHA3_512_HEX.test(value), `G0 authorization report ${label} is invalid`);
  verifyV3G0TransitionContext(report.transitionContext, 'G0 authorization report transition context');
  assert(Array.isArray(report.verifiedReceipts)
    && report.verifiedReceipts.length > 0
    && report.verifiedReceipts.length <= MAX_RECEIPTS, 'G0 authorization report receipts are missing or excessive');
  const principalRoles = new Set();
  const authorityRecordDigests = new Set();
  const authorizationKeyIds = new Set();
  const envelopeDigests = new Set();
  const ownerPrincipals = new Set();
  const reviewerPrincipals = new Set();
  const order = [];
  for (const receipt of report.verifiedReceipts) {
    exactKeys(receipt, [
      'authorityRecordSha3_512', 'authorizationKeyId', 'envelopeSha3_512', 'principal', 'role',
    ], 'G0 authorization receipt');
    assert(SHA3_512_HEX.test(receipt.authorityRecordSha3_512), 'G0 authorization receipt authority-record digest is invalid');
    assert(KEY_ID.test(receipt.authorizationKeyId), 'G0 authorization receipt key ID is invalid');
    assert(SHA3_512_HEX.test(receipt.envelopeSha3_512), 'G0 authorization receipt envelope digest is invalid');
    assert(PRINCIPAL_ID.test(receipt.principal), 'G0 authorization receipt principal is invalid');
    assert(['decision-owner', 'independent-reviewer'].includes(receipt.role), 'G0 authorization receipt role is invalid');
    const principalRole = `${receipt.role}\u0000${receipt.principal}`;
    assert(!principalRoles.has(principalRole), `duplicate G0 authorization receipt for ${receipt.principal}/${receipt.role}`);
    assert(!authorityRecordDigests.has(receipt.authorityRecordSha3_512), 'duplicate G0 authorization receipt authority-record digest');
    assert(!authorizationKeyIds.has(receipt.authorizationKeyId), 'duplicate G0 authorization receipt key ID');
    assert(!envelopeDigests.has(receipt.envelopeSha3_512), 'duplicate G0 authorization receipt envelope digest');
    principalRoles.add(principalRole);
    authorityRecordDigests.add(receipt.authorityRecordSha3_512);
    authorizationKeyIds.add(receipt.authorizationKeyId);
    envelopeDigests.add(receipt.envelopeSha3_512);
    order.push(principalRole);
    if (receipt.role === 'decision-owner') ownerPrincipals.add(receipt.principal);
    else reviewerPrincipals.add(receipt.principal);
  }
  assert(sameJson(order, [...order].sort(compareText)), 'G0 authorization report receipts must be sorted');
  assert(ownerPrincipals.size > 0 && reviewerPrincipals.size > 0, 'G0 authorization report must contain owner and reviewer receipts');
  for (const principal of ownerPrincipals) assert(!reviewerPrincipals.has(principal), `${principal} cannot self-review G0 authorization report`);
  return {
    receipts: report.verifiedReceipts.length,
  };
}

export function assertV3G0CryptographicallyVerifiedAuthorizationReport(report) {
  assert(
    report && typeof report === 'object'
      && CRYPTOGRAPHICALLY_VERIFIED_AUTHORIZATION_REPORTS.has(report),
    'G0 authorization report was not produced by cryptographic policy/signature verification in this process',
  );
  assertV3G0AuthorizationReportStructure(report);
  return true;
}

export function createV3G0ApprovalEnvelope(options) {
  exactKeys(options, ['claims', 'keyId', 'privateKey'], 'G0 approval envelope creation input');
  const claimsInput = options.claims;
  const keyId = options.keyId;
  const privateKey = options.privateKey;
  const claimsSnapshot = snapshotCallerData(claimsInput, 'G0 approval claims');
  verifyClaimsShape(claimsSnapshot);
  assert(KEY_ID.test(keyId), 'G0 approval key ID is invalid');
  assert(privateKey?.type === 'private' && privateKey.asymmetricKeyType === 'ml-dsa-87', 'G0 approval requires an ML-DSA-87 private key');
  const publicSpki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  assert(keyIdForSpki(publicSpki) === keyId, 'G0 approval key ID does not match the supplied private key');
  const signature = cryptoSign(null, frameApprovalClaimsSnapshot(claimsSnapshot), privateKey);
  return {
    claims: structuredClone(claimsSnapshot),
    format: V3_G0_APPROVAL_ENVELOPE_FORMAT,
    signature: {
      algorithm: 'ML-DSA-87',
      encoding: 'base64',
      keyId,
      profile: V3_G0_APPROVAL_SIGNATURE_PROFILE,
      value: signature.toString('base64'),
    },
  };
}

export function verifyV3G0ApprovalSet(options) {
  const inputSnapshot = snapshotCallerData(options, 'G0 approval verification input');
  exactKeys(inputSnapshot, [
    'dispositionDigest',
    'envelopes',
    'expectedAuthorityPolicyDigest',
    'expectedTransitionContext',
    'policy',
    'subjectReviewRevisionDigest',
  ], 'G0 approval verification input');
  const {
    dispositionDigest,
    envelopes: envelopesSnapshot,
    expectedAuthorityPolicyDigest,
    expectedTransitionContext: transitionContextSnapshot,
    policy: policySnapshot,
    subjectReviewRevisionDigest,
  } = inputSnapshot;
  assert(SHA3_512_HEX.test(expectedAuthorityPolicyDigest), 'independently supplied authority policy digest is invalid');
  assert(SHA3_512_HEX.test(subjectReviewRevisionDigest), 'expected subject review revision digest is invalid');
  assert(SHA3_512_HEX.test(dispositionDigest), 'expected disposition digest is invalid');
  verifyV3G0TransitionContext(transitionContextSnapshot, 'expected G0 transition context');
  const { digestValue: policyDigest, principalIndex } = verifyPolicy(policySnapshot);
  assert(policyDigest === expectedAuthorityPolicyDigest, 'G0 authority policy differs from independently supplied digest');
  assert(Array.isArray(envelopesSnapshot) && envelopesSnapshot.length > 0 && envelopesSnapshot.length <= MAX_RECEIPTS, 'G0 approval envelopes are missing or excessive');
  const seenPrincipalRoles = new Set();
  const seenEnvelopeDigests = new Set();
  const ownerPrincipals = new Set();
  const reviewerPrincipals = new Set();
  const verifiedReceipts = [];
  for (const envelope of envelopesSnapshot) {
    exactKeys(envelope, ['claims', 'format', 'signature'], 'G0 approval envelope');
    assert(envelope.format === V3_G0_APPROVAL_ENVELOPE_FORMAT, 'G0 approval envelope format mismatch');
    verifyClaimsShape(envelope.claims);
    exactKeys(envelope.signature, ['algorithm', 'encoding', 'keyId', 'profile', 'value'], 'G0 approval signature');
    assert(envelope.signature.algorithm === 'ML-DSA-87'
      && envelope.signature.encoding === 'base64'
      && envelope.signature.profile === V3_G0_APPROVAL_SIGNATURE_PROFILE
      && KEY_ID.test(envelope.signature.keyId), 'G0 approval signature profile mismatch');
    const signature = decodeCanonicalBase64(envelope.signature.value, MAX_SIGNATURE_BYTES, 'G0 approval signature value');
    const claims = envelope.claims;
    assert(claims.authorityPolicySha3_512 === policyDigest, 'G0 approval binds a different authority policy');
    assert(claims.subjectReviewRevisionDigest === subjectReviewRevisionDigest, 'G0 approval binds a different review subject');
    assert(claims.dispositionDigest === dispositionDigest, 'G0 approval binds a different disposition');
    assert(claims.policySequence === policySnapshot.policySequence, 'G0 approval policy sequence differs from authority policy');
    assertV3G0TransitionContextEquals(claims.transitionContext, transitionContextSnapshot, 'G0 approval');
    const principalRecord = principalIndex.get(claims.principal);
    assert(principalRecord?.principal.roles.includes(claims.role), `${claims.principal} is not authorized for ${claims.role}`);
    const keyRecord = principalRecord.keys.get(envelope.signature.keyId);
    assert(keyRecord, `${claims.principal} did not authorize key ${envelope.signature.keyId}`);
    const { key } = keyRecord;
    assert(key.status === 'active'
      && claims.policySequence >= key.validFromSequence
      && (key.validThroughSequence === null || claims.policySequence <= key.validThroughSequence), `${key.keyId} is not active for approval sequence ${claims.policySequence}`);
    assert(cryptoVerify(null, frameApprovalClaimsSnapshot(claims), keyRecord.publicKey, signature), `invalid G0 approval signature for ${claims.principal}`);
    const principalRole = `${claims.role}\u0000${claims.principal}`;
    assert(!seenPrincipalRoles.has(principalRole), `duplicate G0 approval for ${claims.principal}/${claims.role}`);
    const envelopeDigest = digestJson(envelope);
    assert(!seenEnvelopeDigests.has(envelopeDigest), 'duplicate G0 approval envelope digest');
    seenPrincipalRoles.add(principalRole);
    seenEnvelopeDigests.add(envelopeDigest);
    if (claims.role === 'decision-owner') ownerPrincipals.add(claims.principal);
    else reviewerPrincipals.add(claims.principal);
    verifiedReceipts.push({
      authorityRecordSha3_512: digestJson({ key: keyRecord.key, principal: principalRecord.principal.id, roles: principalRecord.principal.roles }),
      authorizationKeyId: key.keyId,
      envelopeSha3_512: envelopeDigest,
      principal: claims.principal,
      role: claims.role,
    });
  }
  assert(ownerPrincipals.size >= policySnapshot.quorum.decisionOwners, 'G0 approval decision-owner quorum is not met');
  assert(reviewerPrincipals.size >= policySnapshot.quorum.independentReviewers, 'G0 approval independent-reviewer quorum is not met');
  for (const principal of ownerPrincipals) assert(!reviewerPrincipals.has(principal), `${principal} cannot self-review G0`);
  verifiedReceipts.sort((left, right) => compareText(`${left.role}\u0000${left.principal}`, `${right.role}\u0000${right.principal}`));
  const report = {
    authorityPolicySha3_512: policyDigest,
    decision: 'accept-g0-disabled',
    dispositionDigest,
    format: V3_G0_APPROVAL_REPORT_FORMAT,
    gate: 'G0',
    policySequence: policySnapshot.policySequence,
    profile: V3_G0_APPROVAL_REPORT_PROFILE,
    result: 'verified-authorized',
    subjectReviewRevisionDigest,
    transitionContext: structuredClone(transitionContextSnapshot),
    verifiedReceipts,
  };
  assertV3G0AuthorizationReportStructure(report);
  deepFreeze(report);
  CRYPTOGRAPHICALLY_VERIFIED_AUTHORIZATION_REPORTS.add(report);
  return report;
}

export function v3G0AuthorityKeyRecord(options) {
  exactKeys(options, [
    'publicKey', 'status', 'validFromSequence', 'validThroughSequence',
  ].filter((member) => Object.hasOwn(options, member)), 'G0 authority key-record input');
  const publicKey = options.publicKey;
  const statusInput = options.status;
  const validFromSequenceInput = options.validFromSequence;
  const validThroughSequenceInput = options.validThroughSequence;
  const status = statusInput === undefined ? 'active' : statusInput;
  const validFromSequence = validFromSequenceInput === undefined ? 0 : validFromSequenceInput;
  const validThroughSequence = validThroughSequenceInput === undefined ? null : validThroughSequenceInput;
  assert(publicKey?.type === 'public' && publicKey.asymmetricKeyType === 'ml-dsa-87', 'authority key record requires an ML-DSA-87 public key');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return {
    algorithm: 'ML-DSA-87',
    keyId: keyIdForSpki(spki),
    publicKeyEncoding: 'spki-der-base64',
    publicKeyValue: spki.toString('base64'),
    status,
    validFromSequence,
    validThroughSequence,
  };
}
