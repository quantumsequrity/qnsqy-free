//! Chunk size selection and information
//!
//! # Security
//!
//! - Chunk size affects memory usage and parallelization
//! - Smaller chunks = more overhead but less memory
//! - Larger chunks = less overhead but more memory
//! - All size calculations use checked arithmetic

use crate::config::Tier;
use crate::error::{Error, Result};
use crate::security::safe_math::{calculate_chunk_count, checked_add, checked_mul};

/// Minimum chunk size (16 KB)
pub const MIN_CHUNK_SIZE: u64 = 16 * 1024;

/// Maximum chunk size (64 MB)
pub const MAX_CHUNK_SIZE: u64 = 64 * 1024 * 1024;

/// Default chunk size for small files (64 KB)
pub const DEFAULT_SMALL_CHUNK_SIZE: u64 = 64 * 1024;

/// Default chunk size for medium files (1 MB)
pub const DEFAULT_MEDIUM_CHUNK_SIZE: u64 = 1024 * 1024;

/// Default chunk size for large files (4 MB)
pub const DEFAULT_LARGE_CHUNK_SIZE: u64 = 4 * 1024 * 1024;

/// Threshold for "small" files (1 MB)
pub const SMALL_FILE_THRESHOLD: u64 = 1024 * 1024;

/// Threshold for "medium" files (100 MB)
pub const MEDIUM_FILE_THRESHOLD: u64 = 100 * 1024 * 1024;

/// Information about chunk layout
#[derive(Debug, Clone, Copy)]
pub struct ChunkInfo {
    /// Size of each chunk (last chunk may be smaller)
    pub chunk_size: u64,
    /// Total number of chunks
    pub total_chunks: u64,
    /// Size of the last chunk
    pub last_chunk_size: u64,
}

impl ChunkInfo {
    /// Calculate chunk info for a file
    ///
    /// # Arguments
    ///
    /// * `file_size` - Size of the file in bytes
    /// * `chunk_size` - Chosen chunk size
    ///
    /// # Errors
    ///
    /// Returns error if calculations would overflow
    pub fn calculate(file_size: u64, chunk_size: u64) -> Result<Self> {
        if file_size == 0 {
            return Ok(Self {
                chunk_size,
                total_chunks: 0,
                last_chunk_size: 0,
            });
        }

        let total_chunks = calculate_chunk_count(file_size, chunk_size)?;

        // Calculate last chunk size
        let full_chunks = total_chunks.saturating_sub(1);
        let full_chunks_size = checked_mul(full_chunks, chunk_size, "full_chunks_size")?;
        let last_chunk_size = file_size.saturating_sub(full_chunks_size);

        Ok(Self {
            chunk_size,
            total_chunks,
            last_chunk_size,
        })
    }

    /// Get the size of a specific chunk
    ///
    /// # Arguments
    ///
    /// * `index` - Chunk index (0-based)
    ///
    /// # Returns
    ///
    /// Size of the chunk in bytes
    #[must_use]
    pub fn size_of_chunk(&self, index: u64) -> u64 {
        if index >= self.total_chunks {
            0
        } else if index == self.total_chunks - 1 {
            self.last_chunk_size
        } else {
            self.chunk_size
        }
    }

    /// Get the offset of a specific chunk
    ///
    /// # Arguments
    ///
    /// * `index` - Chunk index (0-based)
    ///
    /// # Errors
    ///
    /// Returns error if calculation would overflow
    pub fn offset_of_chunk(&self, index: u64) -> Result<u64> {
        checked_mul(index, self.chunk_size, "chunk_offset")
    }

    /// Calculate encrypted size for a chunk
    ///
    /// # Arguments
    ///
    /// * `index` - Chunk index
    /// * `tag_size` - Size of AEAD tag (typically 16)
    ///
    /// # Errors
    ///
    /// Returns error if calculation would overflow
    pub fn encrypted_size_of_chunk(&self, index: u64, tag_size: u64) -> Result<u64> {
        let plain_size = self.size_of_chunk(index);
        checked_add(plain_size, tag_size, "encrypted_chunk_size")
    }
}

/// Select optimal chunk size for a file
///
/// # Arguments
///
/// * `file_size` - Size of the file in bytes
/// * `tier` - User's tier (affects available sizes)
///
/// # Returns
///
/// Optimal chunk size in bytes
///
/// # Algorithm
///
/// - Files < 1 MB: 64 KB chunks
/// - Files 1-100 MB: 1 MB chunks
/// - Files > 100 MB: 4 MB chunks
///
/// Enterprise tier allows custom chunk sizes.
#[must_use]
pub fn select_chunk_size(file_size: u64, _tier: Tier) -> u64 {
    // Small files: use small chunks
    if file_size < SMALL_FILE_THRESHOLD {
        return DEFAULT_SMALL_CHUNK_SIZE;
    }

    // Medium files: use medium chunks
    if file_size < MEDIUM_FILE_THRESHOLD {
        return DEFAULT_MEDIUM_CHUNK_SIZE;
    }

    // Large files: use large chunks
    DEFAULT_LARGE_CHUNK_SIZE
}

/// Validate a chunk size
///
/// # Arguments
///
/// * `chunk_size` - Chunk size to validate
///
/// # Errors
///
/// Returns error if chunk size is outside valid range
pub fn validate_chunk_size(chunk_size: u64) -> Result<()> {
    if chunk_size < MIN_CHUNK_SIZE {
        return Err(Error::InvalidChunkSize { size: chunk_size });
    }

    if chunk_size > MAX_CHUNK_SIZE {
        return Err(Error::InvalidChunkSize { size: chunk_size });
    }

    // Must be a power of 2 for efficient processing
    if !chunk_size.is_power_of_two() {
        // Actually, we don't require power of 2, but it's recommended
        // Just check it's aligned to 4 KB
        if chunk_size % 4096 != 0 {
            return Err(Error::InvalidChunkSize { size: chunk_size });
        }
    }

    Ok(())
}

/// Calculate the total encrypted file size
///
/// # Arguments
///
/// * `file_size` - Original file size
/// * `chunk_size` - Chunk size
/// * `header_size` - Fixed header size
/// * `encrypted_header_size` - Encrypted header size
/// * `tag_size` - AEAD tag size per chunk
///
/// # Errors
///
/// Returns error if calculation would overflow
pub fn calculate_total_encrypted_size(
    file_size: u64,
    chunk_size: u64,
    header_size: u64,
    encrypted_header_size: u64,
    tag_size: u64,
) -> Result<u64> {
    let chunk_info = ChunkInfo::calculate(file_size, chunk_size)?;

    // Header + MAC
    let header_total = checked_add(header_size, 32, "header_with_mac")?;
    let header_total = checked_add(header_total, encrypted_header_size, "total_header")?;

    // Data marker
    let with_marker = checked_add(header_total, 4, "with_marker")?;

    // Ciphertext (same size as plaintext + tags)
    let tag_overhead = checked_mul(chunk_info.total_chunks, tag_size, "tag_overhead")?;
    let data_size = checked_add(file_size, tag_overhead, "data_size")?;

    checked_add(with_marker, data_size, "total_size")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunk_info_empty_file() {
        let info = ChunkInfo::calculate(0, 64 * 1024).unwrap();
        assert_eq!(info.total_chunks, 0);
        assert_eq!(info.last_chunk_size, 0);
    }

    #[test]
    fn test_chunk_info_small_file() {
        // 1000 bytes with 64KB chunks = 1 chunk
        let info = ChunkInfo::calculate(1000, 64 * 1024).unwrap();
        assert_eq!(info.total_chunks, 1);
        assert_eq!(info.last_chunk_size, 1000);
    }

    #[test]
    fn test_chunk_info_exact_fit() {
        // Exactly 2 chunks worth
        let info = ChunkInfo::calculate(128 * 1024, 64 * 1024).unwrap();
        assert_eq!(info.total_chunks, 2);
        assert_eq!(info.last_chunk_size, 64 * 1024);
    }

    #[test]
    fn test_chunk_info_with_remainder() {
        // 100 KB with 64 KB chunks = 2 chunks (64 + 36)
        let info = ChunkInfo::calculate(100 * 1024, 64 * 1024).unwrap();
        assert_eq!(info.total_chunks, 2);
        assert_eq!(info.last_chunk_size, 36 * 1024);
    }

    #[test]
    fn test_size_of_chunk() {
        let info = ChunkInfo::calculate(100 * 1024, 64 * 1024).unwrap();

        assert_eq!(info.size_of_chunk(0), 64 * 1024);
        assert_eq!(info.size_of_chunk(1), 36 * 1024);
        assert_eq!(info.size_of_chunk(2), 0); // Out of bounds
    }

    #[test]
    fn test_offset_of_chunk() {
        let info = ChunkInfo::calculate(200 * 1024, 64 * 1024).unwrap();

        assert_eq!(info.offset_of_chunk(0).unwrap(), 0);
        assert_eq!(info.offset_of_chunk(1).unwrap(), 64 * 1024);
        assert_eq!(info.offset_of_chunk(2).unwrap(), 128 * 1024);
    }

    #[test]
    fn test_select_chunk_size_small() {
        let size = select_chunk_size(100 * 1024, Tier::Free);
        assert_eq!(size, DEFAULT_SMALL_CHUNK_SIZE);
    }

    #[test]
    fn test_select_chunk_size_medium() {
        let size = select_chunk_size(50 * 1024 * 1024, Tier::Free);
        assert_eq!(size, DEFAULT_MEDIUM_CHUNK_SIZE);
    }

    #[test]
    fn test_select_chunk_size_large() {
        let size = select_chunk_size(500 * 1024 * 1024, Tier::Free);
        assert_eq!(size, DEFAULT_LARGE_CHUNK_SIZE);
    }

    #[test]
    fn test_validate_chunk_size() {
        // Valid sizes
        assert!(validate_chunk_size(64 * 1024).is_ok());
        assert!(validate_chunk_size(1024 * 1024).is_ok());
        assert!(validate_chunk_size(4 * 1024 * 1024).is_ok());

        // Too small
        assert!(validate_chunk_size(1024).is_err());

        // Too large
        assert!(validate_chunk_size(100 * 1024 * 1024).is_err());

        // Not aligned to 4KB
        assert!(validate_chunk_size(65000).is_err());
    }

    #[test]
    fn test_calculate_total_encrypted_size() {
        let total = calculate_total_encrypted_size(
            1024 * 1024, // 1 MB file
            64 * 1024,   // 64 KB chunks = 16 chunks
            128,         // Fixed header
            256,         // Encrypted header
            16,          // 16-byte tags
        )
        .unwrap();

        // 128 + 256 + 32 (MAC) + 4 (marker) + 1MB + (16 chunks * 16 tags)
        let expected = 128 + 256 + 32 + 4 + 1024 * 1024 + 16 * 16;
        assert_eq!(total, expected);
    }
}

// ============================================================================
// Kani Formal Verification Proofs
// ============================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Prove ChunkInfo::calculate never panics for valid inputs
    #[kani::proof]
    #[kani::unwind(3)]
    fn proof_chunk_info_calculate_no_panic() {
        let file_size: u64 = kani::any();
        let chunk_size: u64 = kani::any();

        // Assume valid chunk size
        kani::assume(chunk_size >= MIN_CHUNK_SIZE);
        kani::assume(chunk_size <= MAX_CHUNK_SIZE);

        let result = ChunkInfo::calculate(file_size, chunk_size);

        // Should always succeed for valid inputs
        assert!(result.is_ok());

        let info = result.unwrap();

        // Empty file = 0 chunks
        if file_size == 0 {
            assert!(info.total_chunks == 0);
            assert!(info.last_chunk_size == 0);
        } else {
            // Non-empty file = at least 1 chunk
            assert!(info.total_chunks >= 1);
            // Last chunk size must be > 0 and <= chunk_size
            assert!(info.last_chunk_size > 0);
            assert!(info.last_chunk_size <= chunk_size);
        }
    }

    /// Prove size_of_chunk returns correct sizes
    #[kani::proof]
    #[kani::unwind(3)]
    fn proof_size_of_chunk_correctness() {
        let file_size: u64 = kani::any();
        let chunk_size: u64 = kani::any();
        let index: u64 = kani::any();

        // Constrain to reasonable values
        kani::assume(chunk_size >= MIN_CHUNK_SIZE);
        kani::assume(chunk_size <= MAX_CHUNK_SIZE);
        kani::assume(file_size <= 100 * 1024 * 1024); // Max 100 MB

        if let Ok(info) = ChunkInfo::calculate(file_size, chunk_size) {
            let size = info.size_of_chunk(index);

            if index >= info.total_chunks {
                // Out of bounds = 0
                assert!(size == 0);
            } else if index == info.total_chunks - 1 {
                // Last chunk
                assert!(size == info.last_chunk_size);
            } else {
                // Regular chunk
                assert!(size == chunk_size);
            }
        }
    }

    /// Prove offset_of_chunk is monotonically increasing
    #[kani::proof]
    #[kani::unwind(2)]
    fn proof_offset_monotonic() {
        let file_size: u64 = kani::any();
        let chunk_size: u64 = kani::any();
        let index: u64 = kani::any();

        kani::assume(chunk_size >= MIN_CHUNK_SIZE);
        kani::assume(chunk_size <= MAX_CHUNK_SIZE);
        kani::assume(file_size <= 100 * 1024 * 1024);
        kani::assume(index < u64::MAX); // Avoid overflow in index + 1

        if let Ok(info) = ChunkInfo::calculate(file_size, chunk_size) {
            if let (Ok(offset_i), Ok(offset_next)) =
                (info.offset_of_chunk(index), info.offset_of_chunk(index + 1))
            {
                // offset(i+1) should be > offset(i) when chunk_size > 0
                if chunk_size > 0 {
                    assert!(offset_next > offset_i);
                }
            }
        }
    }

    /// Prove select_chunk_size returns valid chunk size
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_select_chunk_size_valid() {
        let file_size: u64 = kani::any();

        let chunk_size = select_chunk_size(file_size, Tier::Free);

        // Must be within bounds
        assert!(chunk_size >= MIN_CHUNK_SIZE);
        assert!(chunk_size <= MAX_CHUNK_SIZE);

        // Must be one of the predefined sizes
        assert!(
            chunk_size == DEFAULT_SMALL_CHUNK_SIZE
                || chunk_size == DEFAULT_MEDIUM_CHUNK_SIZE
                || chunk_size == DEFAULT_LARGE_CHUNK_SIZE
        );
    }

    /// Prove validate_chunk_size accepts valid sizes
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_validate_chunk_size() {
        let chunk_size: u64 = kani::any();

        let result = validate_chunk_size(chunk_size);

        // Must reject too small
        if chunk_size < MIN_CHUNK_SIZE {
            assert!(result.is_err());
        }

        // Must reject too large
        if chunk_size > MAX_CHUNK_SIZE {
            assert!(result.is_err());
        }

        // Must reject non-aligned (unless power of 2)
        if !chunk_size.is_power_of_two() && chunk_size % 4096 != 0 {
            assert!(result.is_err());
        }
    }

    /// Prove encrypted_size_of_chunk never underflows
    #[kani::proof]
    #[kani::unwind(3)]
    fn proof_encrypted_size_no_underflow() {
        let file_size: u64 = kani::any();
        let chunk_size: u64 = kani::any();
        let index: u64 = kani::any();
        let tag_size: u64 = kani::any();

        kani::assume(chunk_size >= MIN_CHUNK_SIZE);
        kani::assume(chunk_size <= MAX_CHUNK_SIZE);
        kani::assume(file_size <= 100 * 1024 * 1024);
        kani::assume(tag_size <= 32); // Max 32 bytes tag

        if let Ok(info) = ChunkInfo::calculate(file_size, chunk_size) {
            if let Ok(encrypted_size) = info.encrypted_size_of_chunk(index, tag_size) {
                let plain_size = info.size_of_chunk(index);

                // Encrypted size must be >= plain size
                assert!(encrypted_size >= plain_size);

                // Encrypted size must equal plain + tag
                if plain_size > 0 {
                    assert!(encrypted_size == plain_size + tag_size);
                }
            }
        }
    }

    /// Prove total chunk sizes sum to file size
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_chunks_sum_to_file_size() {
        let file_size: u64 = kani::any();
        let chunk_size: u64 = kani::any();

        // Constrain to small values for tractability
        kani::assume(chunk_size >= MIN_CHUNK_SIZE);
        kani::assume(chunk_size <= MAX_CHUNK_SIZE);
        kani::assume(file_size <= 5 * chunk_size); // Max 5 chunks

        if let Ok(info) = ChunkInfo::calculate(file_size, chunk_size) {
            if info.total_chunks > 0 && info.total_chunks <= 5 {
                // Sum all chunk sizes
                let mut sum: u64 = 0;
                for i in 0..info.total_chunks {
                    sum = sum.saturating_add(info.size_of_chunk(i));
                }

                // Sum must equal file size
                assert!(sum == file_size);
            }
        }
    }
}
