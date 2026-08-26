// --- Shared Crypto Constants ---

// Magic bytes for .qenc containers
// JS runtimes cannot Object.freeze() a non-empty Uint8Array directly, so keep the
// exported magic bytes sourced from a frozen numeric tuple.
export const MAGIC = Object.freeze([...new TextEncoder().encode('QVv1')]);

// Minimal valid container size sanity check (current format requires key commitment)
export const MINIMAL_CONTAINER_SIZE = 73; // MAGIC(4)+keyLen(4)+encap(1)+iv(12)+salt(16)+metaLen(2)+meta(1)+keyCommit(32)+ciphertext(1)

// AES/Chunking defaults
export const CHUNK_SIZE = 8 * 1024 * 1024; // 8 MiB
export const KDF_DOMAIN_V2 = 'quantum-vault:kdf:v2';
export const IV_DOMAIN_V2 = 'quantum-vault:chunk-iv:v2';
export const KENC_DOMAIN_V2 = 'quantum-vault:kenc:v2';
export const KIV_DOMAIN_V2 = 'quantum-vault:kiv:v2';

// Legacy/prototype key commitment (SHA3-256 of Kenc) size in bytes. This is
// not a V3 object identity or fixity width.
export const KEY_COMMITMENT_SIZE_V2 = 32;
export const KEY_COMMITMENT_SIZE = KEY_COMMITMENT_SIZE_V2;

// Current container format version
export const FORMAT_VERSION = 'QVv1-5-0';

// Archive authenticity policy defaults
export const LITE_DEFAULT_AUTH_POLICY_LEVEL = 'integrity-only';
export const PRO_DEFAULT_AUTH_POLICY_LEVEL = 'strong-pq-signature';
export const DEFAULT_ARCHIVE_AUTH_POLICY_LEVEL = PRO_DEFAULT_AUTH_POLICY_LEVEL;

// Maximum plaintext file size before allocation (1 GiB)
export const MAX_FILE_SIZE = 1024 * 1024 * 1024;

// V3 candidate digest/profile constants. These describe exploratory-disabled
// semantics only; they are not added to the legacy/default creation profile.
export const V3_FORMAT_GENERATION = 'qv-v3';
export const V3_HASH_FRAME_PROFILE_ID = 'qv-hash-frame-v1';
export const V3_CORE_DIGEST_ALGORITHM_ID = 'QV-DIGEST-SHA3-512-v1';
export const V3_CORE_DIGEST_BYTES = 64;
export const V3_HASH_FRAME_MAXIMUM_FIELDS = 64;
export const V3_HASH_FRAME_CONTROL_MAXIMUM_BYTES = 1024 * 1024;
export const V3_CRITICAL_ASCII_ID_MAXIMUM_BYTES = 128;
export const V3_PAYLOAD_MAXIMUM_BYTES = 16 * 1024 * 1024 * 1024;
