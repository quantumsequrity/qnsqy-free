//! File Size Padding for Privacy
//!
//! # Purpose
//!
//! Encrypted file sizes can reveal information about the original file:
//! - Small files (< 1KB) are likely notes or keys
//! - Specific sizes may identify known files
//! - Size changes between versions leak modification info
//!
//! # Padding Strategy
//!
//! We pad files to standard "buckets" to reduce distinguishability:
//! - Files < 1 KB → padded to 1 KB
//! - Files < 4 KB → padded to 4 KB
//! - Files < 16 KB → padded to 16 KB
//! - Files < 64 KB → padded to 64 KB
//! - Files < 256 KB → padded to 256 KB
//! - Files < 1 MB → padded to 1 MB
//! - Larger files → padded to next power of 2
//!
//! # Security
//!
//! - Padding is random data, indistinguishable from ciphertext
//! - Original size is stored in encrypted header
//! - Padding removed during decryption

use crate::error::Result;

/// Standard padding bucket sizes
const BUCKET_1KB: u64 = 1024;
const BUCKET_4KB: u64 = 4 * 1024;
const BUCKET_16KB: u64 = 16 * 1024;
const BUCKET_64KB: u64 = 64 * 1024;
const BUCKET_256KB: u64 = 256 * 1024;
const BUCKET_1MB: u64 = 1024 * 1024;

/// Maximum padding percentage for large files (1%)
const MAX_PADDING_RATIO: f64 = 0.01;

/// Calculate padded size for a file
///
/// # Arguments
///
/// * `original_size` - Original file size in bytes
///
/// # Returns
///
/// Padded size in bytes
#[must_use]
pub fn padded_size(original_size: u64) -> u64 {
    // Empty files get minimal padding
    if original_size == 0 {
        return BUCKET_1KB;
    }

    // Small file buckets
    if original_size <= BUCKET_1KB {
        return BUCKET_1KB;
    }
    if original_size <= BUCKET_4KB {
        return BUCKET_4KB;
    }
    if original_size <= BUCKET_16KB {
        return BUCKET_16KB;
    }
    if original_size <= BUCKET_64KB {
        return BUCKET_64KB;
    }
    if original_size <= BUCKET_256KB {
        return BUCKET_256KB;
    }
    if original_size <= BUCKET_1MB {
        return BUCKET_1MB;
    }

    // Large files: next power of 2, but cap padding at 1%
    let next_power = original_size.next_power_of_two();
    let padding = next_power.saturating_sub(original_size);

    if padding as f64 / original_size as f64 <= MAX_PADDING_RATIO {
        next_power
    } else {
        // Just add 1% padding rounded up to 4KB
        let one_percent = (original_size / 100).max(4096);
        let aligned = ((original_size + one_percent) / 4096) * 4096;
        aligned
    }
}

/// Calculate required padding bytes
///
/// # Arguments
///
/// * `original_size` - Original file size
///
/// # Returns
///
/// Number of padding bytes to add
#[must_use]
pub fn padding_bytes(original_size: u64) -> u64 {
    padded_size(original_size).saturating_sub(original_size)
}

/// Padding configuration
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingMode {
    /// No padding (not recommended)
    None,
    /// Standard bucket-based padding
    Standard,
    /// Pad to exact size (for specific privacy requirements)
    Exact(u64),
    /// Random extra padding within a range
    Random {
        /// Minimum random padding bytes
        min_bytes: u64,
        /// Maximum random padding bytes
        max_bytes: u64,
    },
}

impl Default for PaddingMode {
    fn default() -> Self {
        Self::Standard
    }
}

/// Generate random padding bytes
///
/// # Arguments
///
/// * `size` - Number of padding bytes
///
/// # Returns
///
/// Vec of random bytes for padding
pub fn generate_padding(size: u64) -> Result<Vec<u8>> {
    let mut padding = vec![0u8; size as usize];
    getrandom::getrandom(&mut padding).map_err(|_| crate::error::Error::EntropyUnavailable)?;
    Ok(padding)
}

/// Calculate padded size with mode
pub fn padded_size_with_mode(original_size: u64, mode: PaddingMode) -> u64 {
    match mode {
        PaddingMode::None => original_size,
        PaddingMode::Standard => padded_size(original_size),
        PaddingMode::Exact(target) => target.max(original_size),
        PaddingMode::Random {
            min_bytes,
            max_bytes,
        } => {
            // Add random amount between min and max
            let mut random_bytes = [0u8; 8];
            if getrandom::getrandom(&mut random_bytes).is_err() {
                // Fall back to min if entropy fails (shouldn't happen)
                return original_size.saturating_add(min_bytes);
            }
            let random = u64::from_le_bytes(random_bytes);
            let range = max_bytes.saturating_sub(min_bytes);
            let padding = if range > 0 {
                min_bytes + (random % (range + 1))
            } else {
                min_bytes
            };
            original_size.saturating_add(padding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_padded_size_empty() {
        assert_eq!(padded_size(0), BUCKET_1KB);
    }

    #[test]
    fn test_padded_size_small() {
        assert_eq!(padded_size(100), BUCKET_1KB);
        assert_eq!(padded_size(1024), BUCKET_1KB);
    }

    #[test]
    fn test_padded_size_medium() {
        assert_eq!(padded_size(1025), BUCKET_4KB);
        assert_eq!(padded_size(4000), BUCKET_4KB);
        assert_eq!(padded_size(4097), BUCKET_16KB);
    }

    #[test]
    fn test_padded_size_large() {
        // 2 MB file
        let size = 2 * 1024 * 1024;
        let padded = padded_size(size);
        assert!(padded >= size);
        assert!(padded <= size + (size / 100) + 4096);
    }

    #[test]
    fn test_padding_bytes() {
        assert_eq!(padding_bytes(500), 524); // 1024 - 500
        assert_eq!(padding_bytes(1024), 0); // Already at bucket
        assert_eq!(padding_bytes(1025), 4096 - 1025);
    }

    #[test]
    fn test_generate_padding() {
        let padding = generate_padding(32).unwrap();
        assert_eq!(padding.len(), 32);
        // Unlikely to be all zeros (random)
        assert!(!padding.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_padding_mode_none() {
        assert_eq!(padded_size_with_mode(500, PaddingMode::None), 500);
    }

    #[test]
    fn test_padding_mode_exact() {
        assert_eq!(padded_size_with_mode(500, PaddingMode::Exact(1000)), 1000);
        assert_eq!(padded_size_with_mode(500, PaddingMode::Exact(100)), 500); // Can't shrink
    }
}
