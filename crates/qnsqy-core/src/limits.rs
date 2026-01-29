//! Centralized security-critical limits and constants
//!
//! # Security (L-001)
//!
//! This module consolidates all security-critical limits in one place for:
//! 1. Easy auditing - all limits visible in one file
//! 2. Consistency - prevents duplicate or conflicting definitions
//! 3. Documentation - each limit has security rationale
//!
//! # Categories
//!
//! - **Chunk limits**: File chunking bounds
//! - **Memory limits**: Argon2 and buffer allocations
//! - **Count limits**: Maximum shares, chunks, Merkle leaves
//! - **Size limits**: Header, ciphertext, and data structure bounds

// ============================================================================
// CHUNK LIMITS
// ============================================================================

/// Minimum chunk size in bytes (16 KB)
///
/// # Security Rationale
///
/// Smaller chunks increase overhead and metadata leakage.
/// 16 KB provides reasonable granularity without excessive overhead.
pub const MIN_CHUNK_SIZE: u64 = 16 * 1024;

/// Maximum chunk size in bytes (64 MB)
///
/// # Security Rationale
///
/// Larger chunks require more memory for encryption/decryption.
/// 64 MB balances memory usage with streaming efficiency.
pub const MAX_CHUNK_SIZE: u64 = 64 * 1024 * 1024;

/// Default chunk size in bytes (1 MB)
///
/// # Security Rationale
///
/// 1 MB provides good balance between memory usage and throughput.
pub const DEFAULT_CHUNK_SIZE: u64 = 1024 * 1024;

// ============================================================================
// COUNT LIMITS
// ============================================================================

/// Maximum number of chunks per file
///
/// # Security Rationale
///
/// Prevents DoS via header claiming billions of chunks.
/// 1M chunks × 64MB = 64 TB max file size (more than enough).
pub const MAX_CHUNK_COUNT: u64 = 1_000_000;

/// Maximum Merkle tree leaves
///
/// # Security Rationale
///
/// 1M leaves × 32 bytes = 32 MB for leaf storage.
/// Prevents memory exhaustion from malicious headers.
pub const MAX_MERKLE_LEAVES: usize = 1_000_000;

/// Maximum Shamir shares (GF(2^8) limit)
///
/// # Security Rationale
///
/// GF(2^8) can only represent 255 unique x-coordinates.
/// Index 0 is reserved for the secret evaluation point.
pub const MAX_SHAMIR_SHARES: u8 = 255;

/// Minimum Shamir threshold
///
/// # Security Rationale
///
/// Threshold of 1 would mean any single share reveals the secret.
/// Minimum of 2 ensures actual secret sharing.
pub const MIN_SHAMIR_THRESHOLD: u8 = 2;

// ============================================================================
// HEADER LIMITS
// ============================================================================

/// Maximum encrypted header size (8 KB)
///
/// # Security Rationale
///
/// Headers contain fixed metadata; larger sizes indicate corruption.
/// 8 KB is more than sufficient for all header fields.
pub const MAX_ENCRYPTED_HEADER_SIZE: usize = 8192;

/// Maximum header read size for parsing (64 KB)
///
/// # Security Rationale
///
/// Read buffer limit prevents memory exhaustion during header parsing.
/// Larger than MAX_ENCRYPTED_HEADER_SIZE to allow for future extensions.
pub const MAX_ENCRYPTED_HEADER_READ: u64 = 64 * 1024;

// ============================================================================
// ARGON2 LIMITS
// ============================================================================

/// Maximum Argon2 iterations
///
/// # Security Rationale
///
/// Prevents DoS via extremely slow key derivation.
/// 20 iterations with max memory provides excellent security.
pub const MAX_ARGON2_ITERATIONS: u32 = 20;

/// Maximum Argon2 parallelism
///
/// # Security Rationale
///
/// Limited to 16 to prevent excessive thread spawning.
/// Higher values provide diminishing returns.
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

/// Minimum Argon2 memory (64 MB)
///
/// # Security Rationale
///
/// Less memory makes Argon2 weaker against GPU/ASIC attacks.
/// 64 MB is the minimum for acceptable security.
pub const MIN_ARGON2_MEMORY_KB: u32 = 64 * 1024;

/// Maximum Argon2 memory (512 MB)
///
/// # Security Rationale
///
/// Prevents memory exhaustion on systems with limited RAM.
/// 512 MB provides excellent security margin.
pub const MAX_ARGON2_MEMORY_KB: u32 = 512 * 1024;

// ============================================================================
// CIPHERTEXT LIMITS
// ============================================================================

/// Maximum ML-KEM ciphertext size
///
/// # Security Rationale
///
/// ML-KEM-1024 produces 1568-byte ciphertexts.
/// 32-byte tolerance for future format extensions.
pub const MAX_ML_KEM_CIPHERTEXT_SIZE: usize = 1600;

/// Size tolerance for ciphertext validation
///
/// # Security Rationale
///
/// Small tolerance allows minor format extensions without breaking validation.
pub const CIPHERTEXT_SIZE_TOLERANCE: usize = 32;

// ============================================================================
// HKDF LIMITS
// ============================================================================

/// Maximum HKDF output length per RFC 5869
///
/// # Security Rationale
///
/// RFC 5869 specifies max output as 255 × HashLen.
/// For SHA3-256: 255 × 32 = 8160 bytes.
pub const MAX_HKDF_OUTPUT_LEN: usize = 255 * 32;

// ============================================================================
// AUDIT LIMITS
// ============================================================================

/// Maximum audit log entry details size (64 KB)
///
/// # Security Rationale
///
/// Prevents memory exhaustion from excessively large audit entries.
pub const MAX_AUDIT_DETAILS_SIZE: usize = 64 * 1024;

/// Maximum audit log file size (100 MB)
///
/// # Security Rationale
///
/// Triggers log rotation to prevent disk exhaustion.
pub const MAX_AUDIT_LOG_SIZE: u64 = 100 * 1024 * 1024;

/// Maximum rotated audit log files
///
/// # Security Rationale
///
/// Limits total disk usage for audit logs.
/// 5 × 100 MB = 500 MB maximum audit storage.
pub const MAX_ROTATED_AUDIT_LOGS: usize = 5;

// ============================================================================
// SHAMIR DATA LIMITS
// ============================================================================

/// Maximum Shamir share data size (1 MB)
///
/// # Security Rationale
///
/// Shamir shares contain secrets up to a few hundred bytes.
/// 1 MB cap prevents malicious allocation via crafted shares.
pub const MAX_SHAMIR_SHARE_SIZE: usize = 1_000_000;

// ============================================================================
// VERSION LIMITS
// ============================================================================

/// Minimum supported format major version
///
/// # Security Rationale
///
/// Older versions may have known vulnerabilities.
/// Only version 6+ is supported for security.
pub const MIN_SUPPORTED_VERSION_MAJOR: u16 = 6;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunk_limits_consistency() {
        assert!(MIN_CHUNK_SIZE <= DEFAULT_CHUNK_SIZE);
        assert!(DEFAULT_CHUNK_SIZE <= MAX_CHUNK_SIZE);
    }

    #[test]
    fn test_argon2_limits_consistency() {
        assert!(MIN_ARGON2_MEMORY_KB <= MAX_ARGON2_MEMORY_KB);
    }

    #[test]
    fn test_count_limits_reasonable() {
        // Max file size with max chunks and max chunk size
        // 1M chunks * 64MB = ~61 TB (reasonable for user files)
        let max_file_size = MAX_CHUNK_COUNT as u128 * MAX_CHUNK_SIZE as u128;
        // Should be at least 1 TB (practical limit for desktop encryption)
        let one_tb = 1024u128 * 1024 * 1024 * 1024;
        assert!(max_file_size >= one_tb); // >= 1 TB
                                          // Should be at least 50 TB to handle large datasets
        assert!(max_file_size >= 50 * one_tb);
    }

    #[test]
    fn test_hkdf_limit_matches_rfc() {
        // RFC 5869: 255 * HashLen for SHA-256
        assert_eq!(MAX_HKDF_OUTPUT_LEN, 255 * 32);
    }
}
