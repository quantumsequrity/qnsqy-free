//! File header structures
//!
//! # Security
//!
//! - Fixed header is unencrypted (contains salt, algorithm tags)
//! - Encrypted header contains sensitive metadata (Argon2 params, etc.)
//! - Header MAC covers both fixed and encrypted headers
//! - All reads are bounds-checked to prevent parsing attacks

use crate::crypto::sign::SignatureInfo;
use crate::error::{Error, Result};

/// Magic bytes identifying QNSQY v6 files
pub const MAGIC: [u8; 4] = *b"QNS6";

/// Format version (major)
pub const FORMAT_VERSION_MAJOR: u16 = 6;

/// Format version (minor)
pub const FORMAT_VERSION_MINOR: u16 = 0;

/// Minimum supported format version (major)
/// Files created with older versions are not compatible with current parser
pub const MIN_SUPPORTED_VERSION_MAJOR: u16 = 6;

/// Size of the fixed header in bytes
pub const FIXED_HEADER_SIZE: usize = 128;

/// Maximum size of the encrypted header in bytes
/// This is a security limit to prevent DoS attacks via oversized headers
///
/// Size calculation for ML-KEM-1024 + X25519 hybrid (largest supported config):
/// - Base fields: ~200 bytes (argon2, dek, commitment, chunk info, merkle root)
/// - KEM ciphertext: 1568 + 32 = 1600 bytes
/// - Wrapped KEM SK: 12 + (3168 + 32) + 16 = 3228 bytes
/// - Merkle nodes: up to ~500 bytes for large files
/// - Encryption overhead: 16 bytes (AEAD tag)
/// Total: ~5544 bytes → round up to 8192 for safety margin
pub const MAX_ENCRYPTED_HEADER_SIZE: usize = 8192;

/// Maximum size to read for encrypted header (safety limit)
/// Prevents DoS attacks via malformed header length field
///
/// SECURITY FIX (CRITICAL-001): Synchronized with crates/qnsqy-core/src/format/header.rs
/// SECURITY FIX (BB-M-005): Reduced from 10MB to 64KB.
/// SECURITY FIX (M-004): Further reduced from 64KB to 16KB.
/// The actual encrypted header is at most 8KB (MAX_ENCRYPTED_HEADER_SIZE).
/// 16KB provides 2x safety margin while minimizing DoS attack surface.
/// Any value claiming more than 16KB is certainly malicious/corrupted.
pub const MAX_ENCRYPTED_HEADER_READ: u64 = 16 * 1024; // 16 KB

/// Maximum total chunks allowed in a file (DoS protection)
/// SECURITY FIX (VULN-002): Prevent unbounded allocation attacks
/// 5-board adversarial audit (BB-C-002, BC-C-006, BE-005) found OOM via total_chunks=u64::MAX
/// With 64MB max chunk size, 1 million chunks = 64TB max file (more than practical)
pub const MAX_TOTAL_CHUNKS: u64 = 1_000_000;

/// Maximum Merkle tree intermediate nodes (DoS protection)
/// SECURITY FIX (VULN-002): Prevent OOM via unbounded merkle_nodes
/// A binary Merkle tree with N leaves has at most N-1 intermediate nodes
pub const MAX_MERKLE_INTERMEDIATE_NODES: usize = 10_000;

/// Data section marker
pub const DATA_MARKER: [u8; 4] = *b"QSDT";

// ============== Algorithm Tags ==============
// Organized by category to avoid collisions:
// 0x00: None/reserved
// 0x10-0x1F: KEM algorithms
// 0x20-0x2F: AEAD algorithms
// 0x30-0x3F: Signature algorithms
// 0x40-0x4F: Password hashing
// 0x50-0x5F: Key derivation
// 0x60-0x6F: Hashing
// 0x70-0x7F: Compression

/// Algorithm tag: no algorithm
pub const TAG_NONE: u8 = 0x00;

// KEM algorithms (0x10-0x1F)
/// Algorithm tag: ML-KEM-768 post-quantum KEM (legacy)
pub const TAG_ML_KEM_768: u8 = 0x10;
/// Algorithm tag: ML-KEM-1024 post-quantum KEM (legacy)
pub const TAG_ML_KEM_1024: u8 = 0x11;
/// Algorithm tag: ML-KEM-1024 + X25519 hybrid KEM (Enterprise)
pub const TAG_ML_KEM_1024_X25519: u8 = 0x12;
/// Algorithm tag: ML-KEM-512 + X25519 hybrid KEM (Free)
pub const TAG_ML_KEM_512_X25519: u8 = 0x13;
/// Algorithm tag: ML-KEM-768 + X25519 hybrid KEM (Pro)
pub const TAG_ML_KEM_768_X25519: u8 = 0x14;

// AEAD algorithms (0x20-0x2F)
/// Algorithm tag: AES-256-GCM AEAD
pub const TAG_AES_256_GCM: u8 = 0x20;
/// Algorithm tag: XChaCha20-Poly1305 AEAD
pub const TAG_XCHACHA20_POLY1305: u8 = 0x21;

// Signature algorithms (0x30-0x3F)
/// Algorithm tag: ML-DSA-44 post-quantum signature
pub const TAG_ML_DSA_44: u8 = 0x30;
/// Algorithm tag: ML-DSA-65 post-quantum signature
pub const TAG_ML_DSA_65: u8 = 0x31;
/// Algorithm tag: ML-DSA-87 post-quantum signature
pub const TAG_ML_DSA_87: u8 = 0x32;

// Password hashing (0x40-0x4F)
/// Algorithm tag: Argon2id password hashing
pub const TAG_ARGON2ID: u8 = 0x40;

// Key derivation (0x50-0x5F)
/// Algorithm tag: HKDF-SHA3-256 key derivation
pub const TAG_HKDF_SHA3_256: u8 = 0x50;

// Hashing (0x60-0x6F)
/// Algorithm tag: BLAKE3 hashing
pub const TAG_BLAKE3: u8 = 0x60;

// Compression (0x70-0x7F)
/// Algorithm tag: Zstandard compression
pub const TAG_ZSTD: u8 = 0x70;

// Header flags (bit field)
/// Flag: HSM-wrapped DEK is present
pub const FLAG_HSM_WRAPPED: u16 = 0x0001;
/// Flag: Recipient-only encryption (no password required for decryption)
pub const FLAG_RECIPIENT_MODE: u16 = 0x0002;
/// Flag: Hybrid encryption mode (BOTH private key AND password required)
/// Provides defense-in-depth: even if private key is stolen, password still protects data
pub const FLAG_HYBRID_MODE: u16 = 0x0004;

/// Tier value: Free tier
pub const TIER_FREE: u8 = 0;
/// Tier value: Pro tier
pub const TIER_PRO: u8 = 1;
/// Tier value: Enterprise tier
pub const TIER_ENTERPRISE: u8 = 2;

/// Fixed header (unencrypted)
///
/// This header is stored in plaintext at the start of the file.
/// It contains information needed to begin decryption.
///
/// # Argon2 Parameters
///
/// Argon2 parameters (memory, iterations, parallelism) are stored in
/// the fixed header because they're needed BEFORE we can decrypt the
/// encrypted header. This avoids a chicken-and-egg problem where we'd
/// need the KEK to decrypt the header containing the params needed to
/// derive the KEK.
#[derive(Debug, Clone)]
pub struct FixedHeader {
    /// Magic bytes (QNS6)
    pub magic: [u8; 4],
    /// Format version major
    pub version_major: u16,
    /// Format version minor
    pub version_minor: u16,
    /// Tier that created this file
    pub tier: u8,
    /// KEM algorithm tag
    pub kem_tag: u8,
    /// AEAD algorithm tag
    pub aead_tag: u8,
    /// KDF algorithm tag
    pub kdf_tag: u8,
    /// Hash algorithm tag
    pub hash_tag: u8,
    /// Compression algorithm tag
    pub compression_tag: u8,
    /// Flags (reserved)
    pub flags: u16,
    /// Salt for Argon2id
    pub salt: [u8; 32],
    /// Key commitment value
    pub key_commitment: [u8; 32],
    /// Length of encrypted header
    pub encrypted_header_len: u64,
    /// Original (unencrypted) file size
    pub original_file_size: u64,
    /// Argon2id memory in KB (needed before decryption)
    pub argon2_memory_kb: u32,
    /// Argon2id iterations (needed before decryption)
    pub argon2_iterations: u8,
    /// Argon2id parallelism (needed before decryption)
    pub argon2_parallelism: u8,
    /// Reserved for future use (reduced from 32 to 26 bytes)
    pub reserved: [u8; 26],
}

impl FixedHeader {
    /// Serialize to bytes
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FIXED_HEADER_SIZE] {
        let mut bytes = [0u8; FIXED_HEADER_SIZE];

        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4..6].copy_from_slice(&self.version_major.to_le_bytes());
        bytes[6..8].copy_from_slice(&self.version_minor.to_le_bytes());
        bytes[8] = self.tier;
        bytes[9] = self.kem_tag;
        bytes[10] = self.aead_tag;
        bytes[11] = self.kdf_tag;
        bytes[12] = self.hash_tag;
        bytes[13] = self.compression_tag;
        bytes[14..16].copy_from_slice(&self.flags.to_le_bytes());
        bytes[16..48].copy_from_slice(&self.salt);
        bytes[48..80].copy_from_slice(&self.key_commitment);
        bytes[80..88].copy_from_slice(&self.encrypted_header_len.to_le_bytes());
        bytes[88..96].copy_from_slice(&self.original_file_size.to_le_bytes());
        // Argon2 params at bytes 96-101
        bytes[96..100].copy_from_slice(&self.argon2_memory_kb.to_le_bytes());
        bytes[100] = self.argon2_iterations;
        bytes[101] = self.argon2_parallelism;
        // Reserved at bytes 102-127 (26 bytes)
        bytes[102..128].copy_from_slice(&self.reserved);

        bytes
    }

    /// Deserialize from bytes
    ///
    /// # Errors
    ///
    /// Returns error if:
    /// - Magic bytes don't match
    /// - Version is unsupported
    /// - Algorithm tags are invalid
    pub fn from_bytes(bytes: &[u8; FIXED_HEADER_SIZE]) -> Result<Self> {
        // Check magic
        let magic: [u8; 4] = bytes[0..4].try_into().map_err(|_| Error::CorruptedHeader)?;

        if magic != MAGIC {
            return Err(Error::InvalidMagic);
        }

        // Parse version
        let version_major =
            u16::from_le_bytes(bytes[4..6].try_into().map_err(|_| Error::CorruptedHeader)?);
        let version_minor =
            u16::from_le_bytes(bytes[6..8].try_into().map_err(|_| Error::CorruptedHeader)?);

        // Check for versions newer than we support
        if version_major > FORMAT_VERSION_MAJOR {
            return Err(Error::UnsupportedVersion {
                found: version_major,
                max_supported: FORMAT_VERSION_MAJOR,
            });
        }

        // Check for versions older than we support
        // SECURITY: Old format versions may have incompatible structures
        // that could lead to parsing errors or security issues
        if version_major < MIN_SUPPORTED_VERSION_MAJOR {
            return Err(Error::VersionTooOld {
                found: version_major,
                min_supported: MIN_SUPPORTED_VERSION_MAJOR,
            });
        }

        // Parse tier
        let tier = bytes[8];
        if tier > TIER_ENTERPRISE {
            return Err(Error::CorruptedHeader);
        }

        // Parse algorithm tags
        let kem_tag = bytes[9];
        let aead_tag = bytes[10];
        let kdf_tag = bytes[11];
        let hash_tag = bytes[12];
        let compression_tag = bytes[13];

        // Validate algorithm tags
        Self::validate_kem_tag(kem_tag)?;
        Self::validate_aead_tag(aead_tag)?;
        Self::validate_kdf_tag(kdf_tag)?;
        Self::validate_hash_tag(hash_tag)?;
        Self::validate_compression_tag(compression_tag)?;

        // Parse flags
        let flags = u16::from_le_bytes(
            bytes[14..16]
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        // Parse salt
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes[16..48]);

        // Parse key commitment
        let mut key_commitment = [0u8; 32];
        key_commitment.copy_from_slice(&bytes[48..80]);

        // Parse lengths
        let encrypted_header_len = u64::from_le_bytes(
            bytes[80..88]
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        // Validate encrypted header length (prevents DoS via malformed header)
        if encrypted_header_len > MAX_ENCRYPTED_HEADER_READ {
            return Err(Error::CorruptedHeader);
        }

        let original_file_size = u64::from_le_bytes(
            bytes[88..96]
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        // Parse Argon2 params (needed for key derivation before decrypting header)
        let argon2_memory_kb = u32::from_le_bytes(
            bytes[96..100]
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );
        let argon2_iterations = bytes[100];
        let argon2_parallelism = bytes[101];

        // Validate Argon2 params
        // SECURITY FIX (CRITICAL-001): Synchronized with crates/qnsqy-core/src/format/header.rs
        // SECURITY FIX (M-001): Reduced max from 2GB to 512MB to match Argon2Config::MAX_MEMORY_KB
        // This prevents DoS attacks via malformed files claiming excessive memory requirements.
        if argon2_memory_kb < 64 * 1024 || argon2_memory_kb > 512 * 1024 {
            return Err(Error::CorruptedHeader);
        }
        if argon2_iterations < 1 || argon2_iterations > 20 {
            return Err(Error::CorruptedHeader);
        }
        if argon2_parallelism < 1 || argon2_parallelism > 16 {
            return Err(Error::CorruptedHeader);
        }

        // Parse reserved (now 26 bytes at 102-127)
        let mut reserved = [0u8; 26];
        reserved.copy_from_slice(&bytes[102..128]);

        Ok(Self {
            magic,
            version_major,
            version_minor,
            tier,
            kem_tag,
            aead_tag,
            kdf_tag,
            hash_tag,
            compression_tag,
            flags,
            salt,
            key_commitment,
            encrypted_header_len,
            original_file_size,
            argon2_memory_kb,
            argon2_iterations,
            argon2_parallelism,
            reserved,
        })
    }

    fn validate_kem_tag(tag: u8) -> Result<()> {
        // Valid KEM tags:
        // 0x00: None
        // 0x10: MlKem768 (legacy)
        // 0x11: MlKem1024 (legacy)
        // 0x12: MlKem1024X25519Hybrid (Enterprise)
        // 0x13: MlKem512X25519Hybrid (Free)
        // 0x14: MlKem768X25519Hybrid (Pro)
        match tag {
            0x00 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 => Ok(()),
            _ => Err(Error::UnsupportedAlgorithm { tag }),
        }
    }

    fn validate_aead_tag(tag: u8) -> Result<()> {
        match tag {
            TAG_AES_256_GCM | TAG_XCHACHA20_POLY1305 => Ok(()),
            _ => Err(Error::UnsupportedAlgorithm { tag }),
        }
    }

    fn validate_kdf_tag(tag: u8) -> Result<()> {
        match tag {
            TAG_HKDF_SHA3_256 => Ok(()),
            _ => Err(Error::UnsupportedAlgorithm { tag }),
        }
    }

    fn validate_hash_tag(tag: u8) -> Result<()> {
        match tag {
            TAG_BLAKE3 => Ok(()),
            _ => Err(Error::UnsupportedAlgorithm { tag }),
        }
    }

    fn validate_compression_tag(tag: u8) -> Result<()> {
        match tag {
            TAG_NONE | TAG_ZSTD => Ok(()),
            _ => Err(Error::UnsupportedAlgorithm { tag }),
        }
    }
}

/// Encrypted header contents
///
/// This structure is encrypted with the header key and stored
/// after the fixed header.
///
/// # Key Wrapping Architecture
///
/// To support safe rekeying (password change without full file re-encryption),
/// data chunks are NOT encrypted with the password-derived key directly.
/// Instead:
/// 1. A random Data Encryption Key (DEK) is generated during encryption
/// 2. Chunks are encrypted with the DEK
/// 3. The DEK is "wrapped" (encrypted) with the Key Encryption Key (KEK)
///    derived from the password
/// 4. During rekey, only the wrapped_dek needs to be updated
///
/// # Chunk AAD Commitment
///
/// Chunks are encrypted with AAD that includes a key commitment value.
/// This commitment is stored in `chunk_aad_commitment` and MUST NOT
/// change during rekey operations, otherwise all chunks become undecryptable.
/// The fixed header's `key_commitment` is used for password verification
/// and can change during rekey.
#[derive(Debug, Clone)]
pub struct EncryptedHeaderContents {
    /// Argon2id version (0x13 for v1.3)
    pub argon2_version: u8,
    /// Argon2id memory in KB
    pub argon2_memory_kb: u32,
    /// Argon2id iterations
    pub argon2_iterations: u8,
    /// Argon2id parallelism
    pub argon2_parallelism: u8,
    /// Password confirmation block
    pub confirmation_block: [u8; 60],
    /// Wrapped Data Encryption Key (DEK encrypted with KEK)
    /// Format: 12-byte nonce + 32-byte encrypted DEK + 16-byte auth tag = 60 bytes
    /// This enables safe rekeying without re-encrypting all data chunks
    pub wrapped_dek: [u8; 60],
    /// Key commitment used for chunk AAD binding.
    /// CRITICAL: This MUST NOT change during rekey operations!
    /// Set during initial encryption and preserved forever.
    /// Different from fixed_header.key_commitment which changes on rekey.
    pub chunk_aad_commitment: [u8; 32],
    /// Nonce seed for chunk encryption/decryption.
    /// CRITICAL: This MUST NOT change during rekey operations!
    /// Set during initial encryption from keys.nonce and preserved forever.
    /// Used to derive per-chunk nonces, which must remain constant for chunk
    /// decryption to work after rekeying (since salt and password change).
    pub chunk_nonce_seed: [u8; 32],
    /// Chunk size in bytes (plaintext size before compression)
    pub chunk_size: u64,
    /// Total number of chunks
    pub total_chunks: u64,
    /// Per-chunk ciphertext sizes (only present when compression is enabled)
    /// Each entry is the actual size of the encrypted chunk (including 16-byte auth tag)
    /// This is needed because compression produces variable-size output
    pub chunk_ciphertext_sizes: Option<Vec<u32>>,
    /// Merkle root hash
    pub merkle_root: [u8; 32],
    /// Merkle tree depth
    pub merkle_depth: u8,
    /// Merkle intermediate nodes (for verification)
    pub merkle_nodes: Vec<[u8; 32]>,
    /// KEM ciphertext (if KEM is used)
    pub kem_ciphertext: Option<Vec<u8>>,
    /// X25519 ephemeral public key (for hybrid KEM)
    pub x25519_ephemeral: Option<[u8; 32]>,
    /// Wrapped KEM secret key (encrypted with password-derived key)
    /// Format: 12-byte nonce + encrypted_sk + 16-byte auth tag
    /// Enables hybrid KEM for quantum-safe encryption
    pub wrapped_kem_sk: Option<Vec<u8>>,
    /// Hash of original filename
    pub filename_hash: [u8; 32],
    /// Compression padding length
    pub compression_padding_len: u16,
    /// Signature information (if signed)
    pub signature_info: Option<SignatureInfo>,
    /// HSM-wrapped DEK (if HSM is used)
    /// Format: IV + encrypted DEK + auth tag (variable size depending on HSM algorithm)
    /// This allows decryption with HSM instead of password
    pub hsm_wrapped_dek: Option<Vec<u8>>,
    /// HSM key label used for wrapping
    pub hsm_key_label: Option<String>,
    /// HSM provider identifier (e.g., "pkcs11:/usr/lib/libsofthsm2.so")
    pub hsm_provider: Option<String>,
}

impl EncryptedHeaderContents {
    /// Serialize to bytes
    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(256);

        // Argon2 params (7 bytes)
        bytes.push(self.argon2_version);
        bytes.extend_from_slice(&self.argon2_memory_kb.to_le_bytes());
        bytes.push(self.argon2_iterations);
        bytes.push(self.argon2_parallelism);

        // Confirmation block (60 bytes)
        bytes.extend_from_slice(&self.confirmation_block);

        // Wrapped DEK (60 bytes) - enables safe rekeying
        bytes.extend_from_slice(&self.wrapped_dek);

        // Chunk AAD commitment (32 bytes) - MUST NOT change during rekey!
        bytes.extend_from_slice(&self.chunk_aad_commitment);

        // Chunk nonce seed (32 bytes) - MUST NOT change during rekey!
        bytes.extend_from_slice(&self.chunk_nonce_seed);

        // Chunk info (16 bytes)
        bytes.extend_from_slice(&self.chunk_size.to_le_bytes());
        bytes.extend_from_slice(&self.total_chunks.to_le_bytes());

        // Per-chunk ciphertext sizes (for compression support)
        // SECURITY: Saturate to max allowed count to prevent overflow
        if let Some(ref sizes) = self.chunk_ciphertext_sizes {
            let count = std::cmp::min(sizes.len(), 1_000_000) as u32;
            bytes.extend_from_slice(&count.to_le_bytes());
            for size in sizes.iter().take(count as usize) {
                bytes.extend_from_slice(&size.to_le_bytes());
            }
        } else {
            bytes.extend_from_slice(&0u32.to_le_bytes());
        }

        // Merkle tree (33 + variable bytes)
        bytes.extend_from_slice(&self.merkle_root);
        bytes.push(self.merkle_depth);

        // Number of merkle nodes (validated to fit in u16)
        // SECURITY: Saturate to prevent overflow - 10000 is max allowed in deserialize
        let node_count = std::cmp::min(self.merkle_nodes.len(), 10000) as u16;
        bytes.extend_from_slice(&node_count.to_le_bytes());
        for node in &self.merkle_nodes {
            bytes.extend_from_slice(node);
        }

        // KEM ciphertext (variable)
        if let Some(ref ct) = self.kem_ciphertext {
            let len = ct.len() as u32;
            bytes.extend_from_slice(&len.to_le_bytes());
            bytes.extend_from_slice(ct);
        } else {
            bytes.extend_from_slice(&0u32.to_le_bytes());
        }

        // X25519 ephemeral (0 or 32 bytes)
        if let Some(ref eph) = self.x25519_ephemeral {
            bytes.push(1);
            bytes.extend_from_slice(eph);
        } else {
            bytes.push(0);
        }

        // Wrapped KEM secret key (variable)
        if let Some(ref wrapped_sk) = self.wrapped_kem_sk {
            let len = wrapped_sk.len() as u32;
            bytes.extend_from_slice(&len.to_le_bytes());
            bytes.extend_from_slice(wrapped_sk);
        } else {
            bytes.extend_from_slice(&0u32.to_le_bytes());
        }

        // Filename hash (32 bytes)
        bytes.extend_from_slice(&self.filename_hash);

        // Compression padding (2 bytes)
        bytes.extend_from_slice(&self.compression_padding_len.to_le_bytes());

        // Signature info (variable)
        if let Some(ref sig_info) = self.signature_info {
            bytes.push(1);
            bytes.extend_from_slice(&sig_info.to_bytes());
        } else {
            bytes.push(0);
        }

        // HSM-wrapped DEK (variable)
        if let Some(ref hsm_dek) = self.hsm_wrapped_dek {
            let len = hsm_dek.len() as u32;
            bytes.extend_from_slice(&len.to_le_bytes());
            bytes.extend_from_slice(hsm_dek);
        } else {
            bytes.extend_from_slice(&0u32.to_le_bytes());
        }

        // HSM key label (variable)
        if let Some(ref label) = self.hsm_key_label {
            let label_bytes = label.as_bytes();
            let len = label_bytes.len() as u16;
            bytes.extend_from_slice(&len.to_le_bytes());
            bytes.extend_from_slice(label_bytes);
        } else {
            bytes.extend_from_slice(&0u16.to_le_bytes());
        }

        // HSM provider (variable)
        if let Some(ref provider) = self.hsm_provider {
            let provider_bytes = provider.as_bytes();
            let len = provider_bytes.len() as u16;
            bytes.extend_from_slice(&len.to_le_bytes());
            bytes.extend_from_slice(provider_bytes);
        } else {
            bytes.extend_from_slice(&0u16.to_le_bytes());
        }

        bytes
    }

    /// Deserialize from bytes
    #[allow(unused_assignments)]
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        // Minimum size check: 7 (argon2) + 60 (confirm) + 60 (wrapped_dek) + 32 (chunk_aad) + 32 (nonce_seed) + 16 (chunks) + 33 (merkle base) + 2 (node count) + 4 (kem len) + 1 (x25519 flag) + 32 (filename) + 2 (padding) + 1 (sig flag)
        let min_size = 7 + 60 + 60 + 32 + 32 + 16 + 33 + 2 + 4 + 1 + 32 + 2 + 1;
        if bytes.len() < min_size {
            return Err(Error::CorruptedHeader);
        }

        let mut offset = 0;

        // Helper to read with bounds checking
        macro_rules! read_bytes {
            ($len:expr) => {{
                if offset + $len > bytes.len() {
                    return Err(Error::CorruptedHeader);
                }
                let slice = &bytes[offset..offset + $len];
                offset += $len;
                slice
            }};
        }

        // Argon2 params
        let argon2_version = read_bytes!(1)[0];
        let argon2_memory_kb = u32::from_le_bytes(
            read_bytes!(4)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );
        let argon2_iterations = read_bytes!(1)[0];
        let argon2_parallelism = read_bytes!(1)[0];

        // Validate Argon2 params
        // SECURITY FIX (CONS-M-002): Cap at 2GB instead of 4GB to prevent OOM DoS
        const MAX_ARGON2_MEMORY_KB: u32 = 2 * 1024 * 1024;
        if argon2_memory_kb < 64 * 1024 || argon2_memory_kb > MAX_ARGON2_MEMORY_KB {
            return Err(Error::CorruptedHeader);
        }
        if argon2_iterations < 1 || argon2_iterations > 20 {
            return Err(Error::CorruptedHeader);
        }
        if argon2_parallelism < 1 || argon2_parallelism > 16 {
            return Err(Error::CorruptedHeader);
        }

        // Confirmation block
        let confirmation_block: [u8; 60] = read_bytes!(60)
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;

        // Wrapped DEK (enables safe rekeying)
        let wrapped_dek: [u8; 60] = read_bytes!(60)
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;

        // Chunk AAD commitment (MUST NOT change during rekey!)
        let chunk_aad_commitment: [u8; 32] = read_bytes!(32)
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;

        // Chunk nonce seed (MUST NOT change during rekey!)
        let chunk_nonce_seed: [u8; 32] = read_bytes!(32)
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;

        // SECURITY FIX (CRITICAL-001): Synchronized with crates/qnsqy-core/src/format/header.rs
        // SECURITY FIX (L-007): Validate nonce seed is not all-zeros
        // An all-zero nonce seed indicates corruption or attack, as it would
        // make all derived nonces predictable and break confidentiality.
        // This is a defense-in-depth check since the seed comes from CSPRNG.
        if chunk_nonce_seed.iter().all(|&b| b == 0) {
            return Err(Error::CorruptedHeader);
        }

        // Chunk info
        let chunk_size = u64::from_le_bytes(
            read_bytes!(8)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );
        let total_chunks = u64::from_le_bytes(
            read_bytes!(8)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        // Validate chunk size
        if chunk_size < 16 * 1024 || chunk_size > 64 * 1024 * 1024 {
            return Err(Error::InvalidChunkSize { size: chunk_size });
        }

        // SECURITY FIX (VULN-002): Validate total_chunks to prevent OOM
        // 5-board adversarial audit (BB-C-002, BC-C-006, BE-005) found allocation attacks
        if total_chunks > MAX_TOTAL_CHUNKS {
            return Err(Error::CorruptedHeader);
        }

        // Per-chunk ciphertext sizes (for compression support)
        let chunk_sizes_count = u32::from_le_bytes(
            read_bytes!(4)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        let chunk_ciphertext_sizes = if chunk_sizes_count > 0 {
            // Validate count matches total_chunks and prevent DoS
            // SECURITY: Check fits in usize to prevent truncation on 32-bit platforms
            if chunk_sizes_count as u64 != total_chunks
                || chunk_sizes_count > 1_000_000
                || (chunk_sizes_count as usize) as u32 != chunk_sizes_count
            {
                return Err(Error::CorruptedHeader);
            }
            let mut sizes = Vec::with_capacity(chunk_sizes_count as usize);
            for _ in 0..chunk_sizes_count {
                let size = u32::from_le_bytes(
                    read_bytes!(4)
                        .try_into()
                        .map_err(|_| Error::CorruptedHeader)?,
                );
                sizes.push(size);
            }
            Some(sizes)
        } else {
            None
        };

        // Merkle tree
        let merkle_root: [u8; 32] = read_bytes!(32)
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;
        let merkle_depth = read_bytes!(1)[0];

        let node_count = u16::from_le_bytes(
            read_bytes!(2)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        // SECURITY FIX (CRITICAL-001): Synchronized with crates/qnsqy-core/src/format/header.rs
        // SECURITY FIX (M-006): Validate Merkle depth is consistent with total_chunks
        // A Merkle tree with N leaves has depth ceil(log2(N)).
        // For 1M chunks (MAX_TOTAL_CHUNKS), max depth is 20.
        // Depth 0 is valid only for 0-1 chunks.
        if total_chunks > 0 {
            // Calculate minimum required depth for this chunk count
            // log2(n) rounded up = number of bits needed to represent n-1
            let min_depth = if total_chunks <= 1 {
                0
            } else {
                64 - (total_chunks - 1).leading_zeros()
            };
            // Allow some tolerance for different tree implementations
            // but reject obviously wrong values
            if merkle_depth > 32 || (total_chunks > 1 && merkle_depth == 0) {
                return Err(Error::CorruptedHeader);
            }
            // Depth should be at least min_depth (can be more for sparse trees)
            if (merkle_depth as u32) < min_depth.saturating_sub(1) {
                return Err(Error::CorruptedHeader);
            }
        }

        // SECURITY FIX (HIGH-5, VULN-002): Validate node count against total_chunks
        // 5-board adversarial audit found that 10000 limit alone is insufficient.
        // A binary Merkle tree with N leaves has at most N-1 intermediate nodes.
        // We allow 2*N to be generous with tree structure variations.
        // SECURITY FIX: Use checked_mul to reject overflow instead of saturating
        let max_expected_nodes = total_chunks.checked_mul(2).ok_or(Error::CorruptedHeader)?;
        if node_count as u64 > max_expected_nodes
            || node_count > MAX_MERKLE_INTERMEDIATE_NODES as u16
        {
            return Err(Error::CorruptedHeader);
        }

        let mut merkle_nodes = Vec::with_capacity(node_count as usize);
        for _ in 0..node_count {
            let node: [u8; 32] = read_bytes!(32)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?;
            merkle_nodes.push(node);
        }

        // KEM ciphertext
        let kem_ct_len = u32::from_le_bytes(
            read_bytes!(4)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        let kem_ciphertext = if kem_ct_len > 0 {
            // SECURITY FIX (CONS-H-001): Validate against actual KEM algorithm sizes
            // Previous limit of 100,000 was too permissive. Actual sizes are:
            // - ML-KEM-512: 768 bytes, ML-KEM-768: 1088 bytes, ML-KEM-1024: 1568 bytes
            // - With X25519 hybrid: add 32 bytes for ephemeral pubkey
            // Use 2500 as conservative max (1568 + 32 + margin for future algorithms)
            const MAX_KEM_CIPHERTEXT: u32 = 2500;
            if kem_ct_len > MAX_KEM_CIPHERTEXT {
                return Err(Error::CorruptedHeader);
            }
            let ct_len = kem_ct_len as usize;
            Some(read_bytes!(ct_len).to_vec())
        } else {
            None
        };

        // X25519 ephemeral
        let has_x25519 = read_bytes!(1)[0];
        let x25519_ephemeral = if has_x25519 == 1 {
            Some(
                read_bytes!(32)
                    .try_into()
                    .map_err(|_| Error::CorruptedHeader)?,
            )
        } else {
            None
        };

        // Wrapped KEM secret key
        let wrapped_kem_sk_len = u32::from_le_bytes(
            read_bytes!(4)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        let wrapped_kem_sk = if wrapped_kem_sk_len > 0 {
            // Validate length (prevent DoS) - max KEM sk is ~3200 bytes + 28 bytes overhead
            if wrapped_kem_sk_len > 10_000 {
                return Err(Error::CorruptedHeader);
            }
            let sk_len = wrapped_kem_sk_len as usize;
            Some(read_bytes!(sk_len).to_vec())
        } else {
            None
        };

        // Filename hash
        let filename_hash: [u8; 32] = read_bytes!(32)
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;

        // Compression padding
        let compression_padding_len = u16::from_le_bytes(
            read_bytes!(2)
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        );

        // Signature info
        let has_sig = read_bytes!(1)[0];
        let signature_info = if has_sig == 1 {
            Some(SignatureInfo::from_bytes(read_bytes!(33))?)
        } else {
            None
        };

        // HSM-wrapped DEK (optional, for backward compatibility)
        let hsm_wrapped_dek = if offset + 4 <= bytes.len() {
            let hsm_dek_len = u32::from_le_bytes(
                read_bytes!(4)
                    .try_into()
                    .map_err(|_| Error::CorruptedHeader)?,
            );
            if hsm_dek_len > 0 {
                if hsm_dek_len > 10_000 {
                    return Err(Error::CorruptedHeader);
                }
                Some(read_bytes!(hsm_dek_len as usize).to_vec())
            } else {
                None
            }
        } else {
            None
        };

        // HSM key label (optional)
        let hsm_key_label = if offset + 2 <= bytes.len() {
            let label_len = u16::from_le_bytes(
                read_bytes!(2)
                    .try_into()
                    .map_err(|_| Error::CorruptedHeader)?,
            );
            if label_len > 0 {
                if label_len > 256 {
                    return Err(Error::CorruptedHeader);
                }
                let label_bytes = read_bytes!(label_len as usize);
                Some(String::from_utf8_lossy(label_bytes).to_string())
            } else {
                None
            }
        } else {
            None
        };

        // HSM provider (optional)
        let hsm_provider = if offset + 2 <= bytes.len() {
            let provider_len = u16::from_le_bytes(
                read_bytes!(2)
                    .try_into()
                    .map_err(|_| Error::CorruptedHeader)?,
            );
            if provider_len > 0 {
                if provider_len > 512 {
                    return Err(Error::CorruptedHeader);
                }
                let provider_bytes = read_bytes!(provider_len as usize);
                Some(String::from_utf8_lossy(provider_bytes).to_string())
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self {
            argon2_version,
            argon2_memory_kb,
            argon2_iterations,
            argon2_parallelism,
            confirmation_block,
            wrapped_dek,
            chunk_aad_commitment,
            chunk_nonce_seed,
            chunk_size,
            total_chunks,
            chunk_ciphertext_sizes,
            merkle_root,
            merkle_depth,
            merkle_nodes,
            kem_ciphertext,
            x25519_ephemeral,
            wrapped_kem_sk,
            filename_hash,
            compression_padding_len,
            signature_info,
            hsm_wrapped_dek,
            hsm_key_label,
            hsm_provider,
        })
    }
}

/// Signature block (appended to encrypted file if signing)
#[derive(Debug, Clone)]
pub struct SignatureBlock {
    /// Signature algorithm tag
    pub algorithm_tag: u8,
    /// Digital signature
    pub signature: Vec<u8>,
}

impl SignatureBlock {
    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(1 + 4 + self.signature.len());

        bytes.push(self.algorithm_tag);
        let len = self.signature.len() as u32;
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&self.signature);

        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 {
            return Err(Error::CorruptedHeader);
        }

        let algorithm_tag = bytes[0];
        let sig_len_u32 =
            u32::from_le_bytes(bytes[1..5].try_into().map_err(|_| Error::CorruptedHeader)?);

        // SECURITY: Validate signature length to prevent DoS and ensure it fits in usize
        // Max ML-DSA-87 signature is 4627 bytes, use 10000 as reasonable limit
        if sig_len_u32 > 10_000 {
            return Err(Error::CorruptedHeader);
        }
        let sig_len = sig_len_u32 as usize;

        if bytes.len() < 5 + sig_len {
            return Err(Error::CorruptedHeader);
        }

        let signature = bytes[5..5 + sig_len].to_vec();

        Ok(Self {
            algorithm_tag,
            signature,
        })
    }
}

/// Hash a filename for storage in header
pub fn hash_filename(path: &std::path::Path) -> [u8; 32] {
    let filename = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    *blake3::hash(filename.as_bytes()).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fixed_header_roundtrip() {
        let header = FixedHeader {
            magic: MAGIC,
            version_major: FORMAT_VERSION_MAJOR,
            version_minor: FORMAT_VERSION_MINOR,
            tier: TIER_PRO,
            kem_tag: TAG_ML_KEM_768,
            aead_tag: TAG_AES_256_GCM,
            kdf_tag: TAG_HKDF_SHA3_256,
            hash_tag: TAG_BLAKE3,
            compression_tag: TAG_ZSTD,
            flags: 0,
            salt: [0x42; 32],
            key_commitment: [0x43; 32],
            encrypted_header_len: 256,
            original_file_size: 1024 * 1024,
            argon2_memory_kb: 128 * 1024,
            argon2_iterations: 3,
            argon2_parallelism: 4,
            reserved: [0; 26],
        };

        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), FIXED_HEADER_SIZE);

        let restored = FixedHeader::from_bytes(&bytes).unwrap();

        assert_eq!(header.magic, restored.magic);
        assert_eq!(header.version_major, restored.version_major);
        assert_eq!(header.tier, restored.tier);
        assert_eq!(header.kem_tag, restored.kem_tag);
        assert_eq!(header.aead_tag, restored.aead_tag);
        assert_eq!(header.salt, restored.salt);
        assert_eq!(header.key_commitment, restored.key_commitment);
        assert_eq!(header.encrypted_header_len, restored.encrypted_header_len);
        assert_eq!(header.original_file_size, restored.original_file_size);
        assert_eq!(header.argon2_memory_kb, restored.argon2_memory_kb);
        assert_eq!(header.argon2_iterations, restored.argon2_iterations);
        assert_eq!(header.argon2_parallelism, restored.argon2_parallelism);
    }

    #[test]
    fn test_fixed_header_invalid_magic() {
        let mut bytes = [0u8; FIXED_HEADER_SIZE];
        bytes[0..4].copy_from_slice(b"XXXX");

        assert!(matches!(
            FixedHeader::from_bytes(&bytes),
            Err(Error::InvalidMagic)
        ));
    }

    #[test]
    fn test_fixed_header_unsupported_version() {
        let header = FixedHeader {
            magic: MAGIC,
            version_major: FORMAT_VERSION_MAJOR + 1, // Future version
            version_minor: 0,
            tier: TIER_FREE,
            kem_tag: TAG_NONE,
            aead_tag: TAG_AES_256_GCM,
            kdf_tag: TAG_HKDF_SHA3_256,
            hash_tag: TAG_BLAKE3,
            compression_tag: TAG_NONE,
            flags: 0,
            salt: [0; 32],
            key_commitment: [0; 32],
            encrypted_header_len: 0,
            original_file_size: 0,
            argon2_memory_kb: 64 * 1024,
            argon2_iterations: 1,
            argon2_parallelism: 1,
            reserved: [0; 26],
        };

        let bytes = header.to_bytes();
        assert!(matches!(
            FixedHeader::from_bytes(&bytes),
            Err(Error::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn test_encrypted_header_roundtrip() {
        let header = EncryptedHeaderContents {
            argon2_version: 0x13,
            argon2_memory_kb: 128 * 1024,
            argon2_iterations: 3,
            argon2_parallelism: 4,
            confirmation_block: [0x42; 60],
            wrapped_dek: [0x41; 60],          // Wrapped DEK for safe rekeying
            chunk_aad_commitment: [0x49; 32], // Chunk AAD commitment (preserved during rekey)
            chunk_nonce_seed: [0x4A; 32],     // Chunk nonce seed (preserved during rekey)
            chunk_size: 64 * 1024,
            total_chunks: 100,
            chunk_ciphertext_sizes: None, // No compression
            merkle_root: [0x43; 32],
            merkle_depth: 7,
            merkle_nodes: vec![[0x44; 32], [0x45; 32]],
            kem_ciphertext: Some(vec![0x46; 1088]),
            x25519_ephemeral: Some([0x47; 32]),
            wrapped_kem_sk: Some(vec![0x50; 1660]), // Wrapped ML-KEM-512 secret key
            filename_hash: [0x48; 32],
            compression_padding_len: 128,
            signature_info: None,
            hsm_wrapped_dek: None,
            hsm_key_label: None,
            hsm_provider: None,
        };

        let bytes = header.serialize();
        let restored = EncryptedHeaderContents::deserialize(&bytes).unwrap();

        assert_eq!(header.argon2_version, restored.argon2_version);
        assert_eq!(header.argon2_memory_kb, restored.argon2_memory_kb);
        assert_eq!(header.wrapped_dek, restored.wrapped_dek);
        assert_eq!(header.chunk_aad_commitment, restored.chunk_aad_commitment);
        assert_eq!(header.chunk_nonce_seed, restored.chunk_nonce_seed);
        assert_eq!(header.chunk_size, restored.chunk_size);
        assert_eq!(header.total_chunks, restored.total_chunks);
        assert_eq!(
            header.chunk_ciphertext_sizes,
            restored.chunk_ciphertext_sizes
        );
        assert_eq!(header.merkle_root, restored.merkle_root);
        assert_eq!(header.merkle_nodes.len(), restored.merkle_nodes.len());
        assert_eq!(header.kem_ciphertext, restored.kem_ciphertext);
        assert_eq!(header.x25519_ephemeral, restored.x25519_ephemeral);
        assert_eq!(header.wrapped_kem_sk, restored.wrapped_kem_sk);
        assert_eq!(header.filename_hash, restored.filename_hash);
    }

    #[test]
    fn test_encrypted_header_with_compression_sizes() {
        let header = EncryptedHeaderContents {
            argon2_version: 0x13,
            argon2_memory_kb: 128 * 1024,
            argon2_iterations: 3,
            argon2_parallelism: 4,
            confirmation_block: [0x42; 60],
            wrapped_dek: [0x41; 60],
            chunk_aad_commitment: [0x49; 32],
            chunk_nonce_seed: [0x4A; 32],
            chunk_size: 64 * 1024,
            total_chunks: 3,
            chunk_ciphertext_sizes: Some(vec![32768, 45000, 12345]), // Variable sizes
            merkle_root: [0x43; 32],
            merkle_depth: 2,
            merkle_nodes: vec![],
            kem_ciphertext: None,
            x25519_ephemeral: None,
            wrapped_kem_sk: None,
            filename_hash: [0x48; 32],
            compression_padding_len: 0,
            signature_info: None,
            hsm_wrapped_dek: None,
            hsm_key_label: None,
            hsm_provider: None,
        };

        let bytes = header.serialize();
        let restored = EncryptedHeaderContents::deserialize(&bytes).unwrap();

        assert_eq!(
            header.chunk_ciphertext_sizes,
            restored.chunk_ciphertext_sizes
        );
        assert_eq!(
            restored.chunk_ciphertext_sizes.unwrap(),
            vec![32768, 45000, 12345]
        );
    }

    #[test]
    fn test_encrypted_header_invalid_argon2() {
        let header = EncryptedHeaderContents {
            argon2_version: 0x13,
            argon2_memory_kb: 1024, // Too small
            argon2_iterations: 3,
            argon2_parallelism: 4,
            confirmation_block: [0; 60],
            wrapped_dek: [0; 60],
            chunk_aad_commitment: [0; 32],
            chunk_nonce_seed: [0; 32],
            chunk_size: 64 * 1024,
            total_chunks: 1,
            chunk_ciphertext_sizes: None,
            merkle_root: [0; 32],
            merkle_depth: 0,
            merkle_nodes: vec![],
            kem_ciphertext: None,
            x25519_ephemeral: None,
            wrapped_kem_sk: None,
            filename_hash: [0; 32],
            compression_padding_len: 0,
            signature_info: None,
            hsm_wrapped_dek: None,
            hsm_key_label: None,
            hsm_provider: None,
        };

        let bytes = header.serialize();
        assert!(EncryptedHeaderContents::deserialize(&bytes).is_err());
    }

    #[test]
    fn test_signature_block_roundtrip() {
        let block = SignatureBlock {
            algorithm_tag: TAG_ML_DSA_65,
            signature: vec![0x42; 3293],
        };

        let bytes = block.to_bytes();
        let restored = SignatureBlock::from_bytes(&bytes).unwrap();

        assert_eq!(block.algorithm_tag, restored.algorithm_tag);
        assert_eq!(block.signature, restored.signature);
    }

    #[test]
    fn test_hash_filename() {
        let path = std::path::Path::new("/home/user/test.txt");
        let hash = hash_filename(path);

        // Should produce 32 bytes
        assert_eq!(hash.len(), 32);

        // Should be deterministic
        let hash2 = hash_filename(path);
        assert_eq!(hash, hash2);

        // Different filename should produce different hash
        let path2 = std::path::Path::new("/home/user/other.txt");
        let hash3 = hash_filename(path2);
        assert_ne!(hash, hash3);
    }
}
