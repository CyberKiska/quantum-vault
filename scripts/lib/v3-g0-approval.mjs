import {
  createHash,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

export const V3_G0_AUTHORITY_POLICY_FORMAT = 'quantum-vault-v3-g0-authority-policy/v1';
export const V3_G0_AUTHORITY_POLICY_PROFILE = 'QV-G0-LOCAL-AUTHORITY-POLICY-v1';
export const V3_G0_APPROVAL_ENVELOPE_FORMAT = 'quantum-vault-v3-g0-approval-envelope/v1';
export const V3_G0_APPROVAL_SIGNATURE_PROFILE = 'QV-G0-APPROVAL-ML-DSA-87-v1';
export const V3_G0_APPROVAL_REPORT_PROFILE = 'QV-G0-AUTHORIZATION-REPORT-JCS-v1';

const APPROVAL_DOMAIN = new TextEncoder().encode('QuantumVault\0G0-approval\0ML-DSA-87\0v1\0');
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const PRINCIPAL_ID = /^principal:[a-z0-9][a-z0-9._-]{2,63}$/;
const KEY_ID = /^QV-KEYID-SHA3-512:[0-9a-f]{128}$/;
const MAX_PRINCIPALS = 64;
const MAX_KEYS_PER_PRINCIPAL = 8;
const MAX_RECEIPTS = 64;
const MAX_SPKI_BYTES = 16 * 1024;
const MAX_SIGNATURE_BYTES = 16 * 1024;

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

export function frameV3G0ApprovalClaims(claims) {
  const claimsBytes = canonicalizeJsonToBytes(claims);
  const framed = new Uint8Array(APPROVAL_DOMAIN.length + 8 + claimsBytes.length);
  framed.set(APPROVAL_DOMAIN, 0);
  framed.set(encodeU64(claimsBytes.length), APPROVAL_DOMAIN.length);
  framed.set(claimsBytes, APPROVAL_DOMAIN.length + 8);
  return framed;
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

function verifyClaimsShape(claims) {
  exactKeys(claims, [
    'authorityPolicySha3_512', 'decision', 'dispositionDigest', 'format', 'gate', 'principal',
    'purpose', 'role', 'sequence', 'subjectReviewRevisionDigest',
  ], 'G0 approval claims');
  assert(claims.format === 'quantum-vault-v3-g0-approval-claims/v1', 'G0 approval claims format mismatch');
  assert(claims.gate === 'G0' && claims.decision === 'accept-g0-disabled', 'G0 approval decision mismatch');
  assert(claims.purpose === 'Quantum Vault v3 G0 technical authorization', 'G0 approval purpose mismatch');
  assert(PRINCIPAL_ID.test(claims.principal), 'G0 approval principal is invalid');
  assert(['decision-owner', 'independent-reviewer'].includes(claims.role), 'G0 approval role is invalid');
  assert(Number.isSafeInteger(claims.sequence) && claims.sequence >= 0, 'G0 approval sequence is invalid');
  for (const [value, label] of [
    [claims.authorityPolicySha3_512, 'authority policy digest'],
    [claims.dispositionDigest, 'disposition digest'],
    [claims.subjectReviewRevisionDigest, 'subject review revision digest'],
  ]) assert(SHA3_512_HEX.test(value), `G0 approval ${label} is invalid`);
}

export function createV3G0ApprovalEnvelope({ claims, keyId, privateKey }) {
  verifyClaimsShape(claims);
  assert(KEY_ID.test(keyId), 'G0 approval key ID is invalid');
  assert(privateKey?.type === 'private' && privateKey.asymmetricKeyType === 'ml-dsa-87', 'G0 approval requires an ML-DSA-87 private key');
  const signature = cryptoSign(null, frameV3G0ApprovalClaims(claims), privateKey);
  return {
    claims: structuredClone(claims),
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

export function verifyV3G0ApprovalSet({ policy, envelopes, subjectReviewRevisionDigest, dispositionDigest }) {
  assert(SHA3_512_HEX.test(subjectReviewRevisionDigest), 'expected subject review revision digest is invalid');
  assert(SHA3_512_HEX.test(dispositionDigest), 'expected disposition digest is invalid');
  const { digestValue: policyDigest, principalIndex } = verifyPolicy(policy);
  assert(Array.isArray(envelopes) && envelopes.length > 0 && envelopes.length <= MAX_RECEIPTS, 'G0 approval envelopes are missing or excessive');
  const seenPrincipalRoles = new Set();
  const seenEnvelopeDigests = new Set();
  const ownerPrincipals = new Set();
  const reviewerPrincipals = new Set();
  const verifiedReceipts = [];
  for (const envelope of envelopes) {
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
    assert(claims.sequence === policy.policySequence, 'G0 approval sequence differs from authority policy');
    const principalRecord = principalIndex.get(claims.principal);
    assert(principalRecord?.principal.roles.includes(claims.role), `${claims.principal} is not authorized for ${claims.role}`);
    const keyRecord = principalRecord.keys.get(envelope.signature.keyId);
    assert(keyRecord, `${claims.principal} did not authorize key ${envelope.signature.keyId}`);
    const { key } = keyRecord;
    assert(key.status === 'active'
      && claims.sequence >= key.validFromSequence
      && (key.validThroughSequence === null || claims.sequence <= key.validThroughSequence), `${key.keyId} is not active for approval sequence ${claims.sequence}`);
    assert(cryptoVerify(null, frameV3G0ApprovalClaims(claims), keyRecord.publicKey, signature), `invalid G0 approval signature for ${claims.principal}`);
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
  assert(ownerPrincipals.size >= policy.quorum.decisionOwners, 'G0 approval decision-owner quorum is not met');
  assert(reviewerPrincipals.size >= policy.quorum.independentReviewers, 'G0 approval independent-reviewer quorum is not met');
  for (const principal of ownerPrincipals) assert(!reviewerPrincipals.has(principal), `${principal} cannot self-review G0`);
  verifiedReceipts.sort((left, right) => compareText(`${left.role}\u0000${left.principal}`, `${right.role}\u0000${right.principal}`));
  return {
    authorityPolicySha3_512: policyDigest,
    decision: 'accept-g0-disabled',
    dispositionDigest,
    format: 'quantum-vault-v3-g0-authorization-verification-report/v1',
    gate: 'G0',
    policySequence: policy.policySequence,
    profile: V3_G0_APPROVAL_REPORT_PROFILE,
    result: 'verified-authorized',
    subjectReviewRevisionDigest,
    verifiedReceipts,
  };
}

export function v3G0AuthorityKeyRecord({ publicKey, status = 'active', validFromSequence = 0, validThroughSequence = null }) {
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
