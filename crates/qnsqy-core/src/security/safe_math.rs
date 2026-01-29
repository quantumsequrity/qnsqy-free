//! Safe arithmetic operations with overflow checking
//!
//! # Security
//!
//! All arithmetic operations on file sizes, chunk counts, and offsets
//! MUST use these checked operations. Integer overflow can lead to:
//! - Buffer overflows
//! - Incorrect memory allocation sizes
//! - File corruption
//! - Security vulnerabilities

use crate::error::{Error, Result};

/// Checked addition that returns an error on overflow
///
/// # Arguments
///
/// * `a` - First operand
/// * `b` - Second operand
/// * `operation` - Description of the operation for error messages
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if the addition would overflow
///
/// # Example
///
/// ```
/// use qnsqy_core::security::safe_math::checked_add;
///
/// assert_eq!(checked_add(5, 3, "test").unwrap(), 8);
/// assert!(checked_add(u64::MAX, 1, "test").is_err());
/// ```
pub fn checked_add(a: u64, b: u64, operation: &'static str) -> Result<u64> {
    a.checked_add(b).ok_or(Error::IntegerOverflow { operation })
}

/// Checked subtraction that returns an error on underflow
///
/// # Arguments
///
/// * `a` - First operand
/// * `b` - Second operand
/// * `operation` - Description of the operation for error messages
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if the subtraction would underflow
pub fn checked_sub(a: u64, b: u64, operation: &'static str) -> Result<u64> {
    a.checked_sub(b).ok_or(Error::IntegerOverflow { operation })
}

/// Checked multiplication that returns an error on overflow
///
/// # Arguments
///
/// * `a` - First operand
/// * `b` - Second operand
/// * `operation` - Description of the operation for error messages
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if the multiplication would overflow
pub fn checked_mul(a: u64, b: u64, operation: &'static str) -> Result<u64> {
    a.checked_mul(b).ok_or(Error::IntegerOverflow { operation })
}

/// Checked division that returns an error on division by zero
///
/// # Arguments
///
/// * `a` - Dividend
/// * `b` - Divisor
/// * `operation` - Description of the operation for error messages
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if the divisor is zero
pub fn checked_div(a: u64, b: u64, operation: &'static str) -> Result<u64> {
    a.checked_div(b).ok_or(Error::IntegerOverflow { operation })
}

/// Calculate chunk count safely
///
/// Computes `ceil(file_size / chunk_size)` with overflow checking.
///
/// # Arguments
///
/// * `file_size` - Total size of the file in bytes
/// * `chunk_size` - Size of each chunk in bytes
///
/// # Errors
///
/// Returns `Error::InvalidChunkSize` if chunk_size is 0
/// Returns `Error::IntegerOverflow` if the calculation would overflow
///
/// # Example
///
/// ```
/// use qnsqy_core::security::safe_math::calculate_chunk_count;
///
/// // 100 bytes with 32-byte chunks = 4 chunks (ceil(100/32) = 4)
/// assert_eq!(calculate_chunk_count(100, 32).unwrap(), 4);
///
/// // 96 bytes with 32-byte chunks = 3 chunks
/// assert_eq!(calculate_chunk_count(96, 32).unwrap(), 3);
///
/// // Empty file = 0 chunks
/// assert_eq!(calculate_chunk_count(0, 32).unwrap(), 0);
/// ```
pub fn calculate_chunk_count(file_size: u64, chunk_size: u64) -> Result<u64> {
    if chunk_size == 0 {
        return Err(Error::InvalidChunkSize { size: 0 });
    }

    if file_size == 0 {
        return Ok(0);
    }

    // Use overflow-safe ceiling division formula:
    // ceil(a/b) = (a - 1) / b + 1  (for a > 0)
    // This avoids the overflow that (a + b - 1) / b can cause
    let quotient = checked_div(
        checked_sub(file_size, 1, "chunk_count_sub")?,
        chunk_size,
        "chunk_count_div",
    )?;

    checked_add(quotient, 1, "chunk_count_ceil")
}

/// Calculate chunk offset safely
///
/// Computes `index * chunk_size` with overflow checking.
///
/// # Arguments
///
/// * `index` - Chunk index (0-based)
/// * `chunk_size` - Size of each chunk in bytes
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if the calculation would overflow
pub fn calculate_chunk_offset(index: u64, chunk_size: u64) -> Result<u64> {
    checked_mul(index, chunk_size, "chunk_offset")
}

/// Calculate the size of a specific chunk
///
/// The last chunk may be smaller than chunk_size.
///
/// # Arguments
///
/// * `file_size` - Total size of the file in bytes
/// * `chunk_size` - Normal chunk size in bytes
/// * `chunk_index` - Index of the chunk (0-based)
/// * `total_chunks` - Total number of chunks
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if any calculation would overflow
/// Returns `Error::CorruptedChunk` if chunk_index >= total_chunks
pub fn calculate_chunk_size(
    file_size: u64,
    chunk_size: u64,
    chunk_index: u64,
    total_chunks: u64,
) -> Result<u64> {
    if chunk_index >= total_chunks {
        return Err(Error::CorruptedChunk { index: chunk_index });
    }

    if total_chunks == 0 {
        return Ok(0);
    }

    // Last chunk may be smaller
    if chunk_index == checked_sub(total_chunks, 1, "chunk_size_calc")? {
        let preceding_size = calculate_chunk_offset(chunk_index, chunk_size)?;
        checked_sub(file_size, preceding_size, "last_chunk_size")
    } else {
        Ok(chunk_size)
    }
}

/// Calculate total encrypted size
///
/// # Arguments
///
/// * `file_size` - Original file size
/// * `chunk_size` - Chunk size
/// * `header_size` - Fixed header size
/// * `tag_size` - AEAD tag size per chunk
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if the calculation would overflow
pub fn calculate_encrypted_size(
    file_size: u64,
    chunk_size: u64,
    header_size: u64,
    tag_size: u64,
) -> Result<u64> {
    let chunk_count = calculate_chunk_count(file_size, chunk_size)?;

    // Each chunk adds tag_size bytes
    let tag_overhead = checked_mul(chunk_count, tag_size, "tag_overhead")?;

    // Total = header + file_size + tag_overhead
    let with_file = checked_add(header_size, file_size, "encrypted_size_base")?;
    checked_add(with_file, tag_overhead, "encrypted_size_total")
}

/// Validate that a size is within bounds
///
/// # Arguments
///
/// * `size` - Size to validate
/// * `min` - Minimum allowed size
/// * `max` - Maximum allowed size
/// * `name` - Name for error messages
///
/// # Errors
///
/// Returns an error if size is outside [min, max]
pub fn validate_size(size: u64, min: u64, max: u64, _name: &'static str) -> Result<()> {
    if size < min || size > max {
        return Err(Error::InvalidChunkSize { size });
    }
    Ok(())
}

/// Convert usize to u64 safely
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if the conversion would overflow
/// (only possible on platforms where usize > u64, which is rare)
pub fn usize_to_u64(value: usize, operation: &'static str) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::IntegerOverflow { operation })
}

/// Convert u64 to usize safely
///
/// # Errors
///
/// Returns `Error::IntegerOverflow` if the value doesn't fit in usize
/// (possible on 32-bit platforms)
pub fn u64_to_usize(value: u64, operation: &'static str) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::IntegerOverflow { operation })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_checked_add() {
        assert_eq!(checked_add(5, 3, "test").unwrap(), 8);
        assert_eq!(checked_add(0, 0, "test").unwrap(), 0);
        assert_eq!(checked_add(u64::MAX - 1, 1, "test").unwrap(), u64::MAX);
        assert!(checked_add(u64::MAX, 1, "test").is_err());
    }

    #[test]
    fn test_checked_sub() {
        assert_eq!(checked_sub(5, 3, "test").unwrap(), 2);
        assert_eq!(checked_sub(5, 5, "test").unwrap(), 0);
        assert!(checked_sub(3, 5, "test").is_err());
    }

    #[test]
    fn test_checked_mul() {
        assert_eq!(checked_mul(5, 3, "test").unwrap(), 15);
        assert_eq!(checked_mul(0, u64::MAX, "test").unwrap(), 0);
        assert!(checked_mul(u64::MAX, 2, "test").is_err());
        assert!(checked_mul(u64::MAX / 2 + 1, 2, "test").is_err());
    }

    #[test]
    fn test_checked_div() {
        assert_eq!(checked_div(10, 3, "test").unwrap(), 3);
        assert_eq!(checked_div(0, 5, "test").unwrap(), 0);
        assert!(checked_div(5, 0, "test").is_err());
    }

    #[test]
    fn test_calculate_chunk_count() {
        // Normal cases
        assert_eq!(calculate_chunk_count(100, 32).unwrap(), 4);
        assert_eq!(calculate_chunk_count(96, 32).unwrap(), 3);
        assert_eq!(calculate_chunk_count(32, 32).unwrap(), 1);
        assert_eq!(calculate_chunk_count(0, 32).unwrap(), 0);

        // Edge cases
        assert_eq!(calculate_chunk_count(1, 1).unwrap(), 1);
        assert_eq!(calculate_chunk_count(u64::MAX, u64::MAX).unwrap(), 1);

        // Error cases
        assert!(calculate_chunk_count(100, 0).is_err());
    }

    #[test]
    fn test_calculate_chunk_offset() {
        assert_eq!(calculate_chunk_offset(0, 32).unwrap(), 0);
        assert_eq!(calculate_chunk_offset(1, 32).unwrap(), 32);
        assert_eq!(calculate_chunk_offset(10, 32).unwrap(), 320);

        // Overflow case
        assert!(calculate_chunk_offset(u64::MAX, 2).is_err());
    }

    #[test]
    fn test_calculate_chunk_size() {
        // 100 bytes, 32-byte chunks = 4 chunks (32, 32, 32, 4)
        assert_eq!(calculate_chunk_size(100, 32, 0, 4).unwrap(), 32);
        assert_eq!(calculate_chunk_size(100, 32, 1, 4).unwrap(), 32);
        assert_eq!(calculate_chunk_size(100, 32, 2, 4).unwrap(), 32);
        assert_eq!(calculate_chunk_size(100, 32, 3, 4).unwrap(), 4);

        // Exact fit
        assert_eq!(calculate_chunk_size(96, 32, 2, 3).unwrap(), 32);

        // Error: invalid index
        assert!(calculate_chunk_size(100, 32, 5, 4).is_err());
    }

    #[test]
    fn test_calculate_encrypted_size() {
        // 100 bytes, 32-byte chunks, 128-byte header, 16-byte tags
        // = 128 + 100 + (4 * 16) = 128 + 100 + 64 = 292
        assert_eq!(calculate_encrypted_size(100, 32, 128, 16).unwrap(), 292);

        // Empty file
        assert_eq!(calculate_encrypted_size(0, 32, 128, 16).unwrap(), 128);
    }

    #[test]
    fn test_overflow_on_large_values() {
        // These should all return errors, not panic
        assert!(checked_mul(u64::MAX, u64::MAX, "test").is_err());
        assert!(checked_add(u64::MAX, u64::MAX, "test").is_err());

        // Large but valid
        assert!(calculate_chunk_count(u64::MAX - 1, u64::MAX).is_ok());
    }

    #[test]
    fn test_boundary_values() {
        // Test at u64::MAX boundaries
        assert!(checked_add(u64::MAX, 0, "test").is_ok());
        assert!(checked_add(u64::MAX - 1, 1, "test").is_ok());
        assert!(checked_add(u64::MAX, 1, "test").is_err());

        // Test at half boundaries
        let half = u64::MAX / 2;
        assert!(checked_add(half, half, "test").is_ok());
        assert!(checked_add(half + 1, half + 1, "test").is_err());

        // Multiplication boundaries
        // Use u32::MAX which is the exact integer square root of u64::MAX
        // (u32::MAX + 1)^2 = 2^64 which overflows, but u32::MAX^2 fits
        let sqrt_max = u32::MAX as u64;
        assert!(checked_mul(sqrt_max, sqrt_max, "test").is_ok());
        // (sqrt_max + 1)^2 = 2^64 which overflows u64
        assert!(checked_mul(sqrt_max + 1, sqrt_max + 1, "test").is_err());
    }

    #[test]
    fn test_usize_conversions() {
        assert_eq!(usize_to_u64(100, "test").unwrap(), 100u64);
        assert_eq!(u64_to_usize(100, "test").unwrap(), 100usize);

        // Platform-dependent overflow test
        #[cfg(target_pointer_width = "32")]
        {
            assert!(u64_to_usize(u64::MAX, "test").is_err());
        }
    }
}

// ============================================================================
// Kani Formal Verification Proofs
// ============================================================================
// Run with: cargo kani --harness <harness_name>
// Or run all: cargo kani
// ============================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Prove checked_add never panics and correctly detects overflow
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_checked_add_no_panic() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();

        let result = checked_add(a, b, "kani_test");

        // If no overflow, result should equal a + b
        if let Ok(sum) = result {
            assert!(sum == a.wrapping_add(b));
            // Verify no actual overflow occurred
            assert!(a <= u64::MAX - b);
        }

        // If overflow would occur, must return error
        if a > u64::MAX - b {
            assert!(result.is_err());
        }
    }

    /// Prove checked_sub never panics and correctly detects underflow
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_checked_sub_no_panic() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();

        let result = checked_sub(a, b, "kani_test");

        // If no underflow, result should equal a - b
        if let Ok(diff) = result {
            assert!(diff == a.wrapping_sub(b));
            assert!(a >= b);
        }

        // If underflow would occur, must return error
        if a < b {
            assert!(result.is_err());
        }
    }

    /// Prove checked_mul never panics and correctly detects overflow
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_checked_mul_no_panic() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();

        let result = checked_mul(a, b, "kani_test");

        // If no overflow, result should equal a * b
        if let Ok(prod) = result {
            assert!(prod == a.wrapping_mul(b));
            // Verify no actual overflow: a * b <= MAX means b <= MAX/a (if a > 0)
            if a > 0 {
                assert!(b <= u64::MAX / a);
            }
        }

        // If overflow would occur, must return error
        if a > 0 && b > u64::MAX / a {
            assert!(result.is_err());
        }
    }

    /// Prove checked_div never panics and handles division by zero
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_checked_div_no_panic() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();

        let result = checked_div(a, b, "kani_test");

        // Division by zero must return error
        if b == 0 {
            assert!(result.is_err());
        } else {
            // Otherwise must succeed with correct quotient
            assert!(result.is_ok());
            assert!(result.unwrap() == a / b);
        }
    }

    /// Prove calculate_chunk_count never panics for valid inputs
    #[kani::proof]
    #[kani::unwind(3)]
    fn proof_chunk_count_no_panic() {
        let file_size: u64 = kani::any();
        let chunk_size: u64 = kani::any();

        // Assume chunk_size > 0 (invalid input is handled by error)
        kani::assume(chunk_size > 0);

        let result = calculate_chunk_count(file_size, chunk_size);

        // Must always succeed for valid inputs
        assert!(result.is_ok());

        let count = result.unwrap();

        // Empty file = 0 chunks
        if file_size == 0 {
            assert!(count == 0);
        } else {
            // Non-empty file = at least 1 chunk
            assert!(count >= 1);

            // Verify ceiling division property:
            // count * chunk_size >= file_size
            // (count - 1) * chunk_size < file_size
            if let Some(total) = count.checked_mul(chunk_size) {
                assert!(total >= file_size);
            }
        }
    }

    /// Prove chunk_size=0 always returns error
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_chunk_count_zero_chunk_size() {
        let file_size: u64 = kani::any();

        let result = calculate_chunk_count(file_size, 0);
        assert!(result.is_err());
    }

    /// Prove calculate_chunk_offset never panics when it succeeds
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_chunk_offset_no_panic() {
        let index: u64 = kani::any();
        let chunk_size: u64 = kani::any();

        let result = calculate_chunk_offset(index, chunk_size);

        // If it succeeds, verify correctness
        if let Ok(offset) = result {
            assert!(offset == index.wrapping_mul(chunk_size));
            // Verify no overflow occurred
            if chunk_size > 0 {
                assert!(index <= u64::MAX / chunk_size);
            }
        }
    }

    /// Prove u64_to_usize returns error for values that don't fit
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_u64_to_usize_bounds() {
        let value: u64 = kani::any();

        let result = u64_to_usize(value, "kani_test");

        // On 64-bit platforms, should always succeed
        #[cfg(target_pointer_width = "64")]
        {
            assert!(result.is_ok());
            assert!(result.unwrap() as u64 == value);
        }

        // On 32-bit platforms, should fail for large values
        #[cfg(target_pointer_width = "32")]
        {
            if value > u32::MAX as u64 {
                assert!(result.is_err());
            } else {
                assert!(result.is_ok());
            }
        }
    }

    /// Prove calculate_chunk_size returns correct size for last chunk
    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_chunk_size_last_chunk() {
        let file_size: u64 = kani::any();
        let chunk_size: u64 = kani::any();

        // Constrain to reasonable values to avoid timeout
        kani::assume(chunk_size > 0);
        kani::assume(chunk_size <= 1024 * 1024); // Max 1MB chunks
        kani::assume(file_size <= 10 * 1024 * 1024); // Max 10MB file

        if let Ok(total_chunks) = calculate_chunk_count(file_size, chunk_size) {
            if total_chunks > 0 {
                let last_index = total_chunks - 1;
                let result = calculate_chunk_size(file_size, chunk_size, last_index, total_chunks);

                if let Ok(last_size) = result {
                    // Last chunk size must be > 0 and <= chunk_size
                    assert!(last_size > 0);
                    assert!(last_size <= chunk_size);

                    // All chunks together should equal file_size
                    // (total_chunks - 1) * chunk_size + last_size == file_size
                    if let Some(preceding) = last_index.checked_mul(chunk_size) {
                        if let Some(total) = preceding.checked_add(last_size) {
                            assert!(total == file_size);
                        }
                    }
                }
            }
        }
    }

    /// Prove invalid chunk index always returns error
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_chunk_size_invalid_index() {
        let file_size: u64 = kani::any();
        let chunk_size: u64 = kani::any();
        let chunk_index: u64 = kani::any();
        let total_chunks: u64 = kani::any();

        // Assume invalid index
        kani::assume(chunk_index >= total_chunks);

        let result = calculate_chunk_size(file_size, chunk_size, chunk_index, total_chunks);
        assert!(result.is_err());
    }
}
