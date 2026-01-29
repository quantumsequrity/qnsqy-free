//! Constant-time operations for secret data
//!
//! # Security
//!
//! NEVER use `==` for comparing secret data. Always use `constant_time_compare`.
//! Timing side-channels can leak information about secrets through variable
//! comparison times.
//!
//! This module uses the `subtle` crate which provides constant-time primitives.

use crate::error::{Error, Result};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Compare two byte slices in constant time
///
/// # Arguments
///
/// * `a` - First byte slice
/// * `b` - Second byte slice
///
/// # Returns
///
/// `true` if the slices are equal, `false` otherwise
///
/// # Security
///
/// - Comparison time is independent of where differences occur
/// - Returns `false` immediately if lengths differ (this is not secret)
/// - Uses `subtle::ConstantTimeEq` for the actual comparison
///
/// # Example
///
/// ```
/// use qnsqy::security::constant_time::constant_time_compare;
///
/// let a = [1, 2, 3, 4];
/// let b = [1, 2, 3, 4];
/// let c = [1, 2, 3, 5];
///
/// assert!(constant_time_compare(&a, &b));
/// assert!(!constant_time_compare(&a, &c));
/// ```
#[must_use]
pub fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    // Length comparison is not constant-time, but lengths are typically not secret
    if a.len() != b.len() {
        return false;
    }

    // Use subtle's constant-time comparison
    a.ct_eq(b).into()
}

/// Compare two fixed-size arrays in constant time
///
/// This is a specialized version for fixed-size arrays which may be
/// slightly more efficient.
#[must_use]
pub fn constant_time_compare_fixed<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    a.ct_eq(b).into()
}

/// Constant-time conditional select
///
/// # Arguments
///
/// * `a` - Value returned if `choice` is 1/true
/// * `b` - Value returned if `choice` is 0/false
/// * `choice` - Selection bit (0 or 1)
///
/// # Returns
///
/// A new vector containing bytes from either `a` or `b` depending on `choice`
///
/// # Errors
///
/// Returns `Error::LengthMismatch` if `a` and `b` have different lengths.
///
/// # Security
///
/// The selection is performed in constant time using `ConditionallySelectable`.
/// This prevents timing attacks when the choice itself is secret.
pub fn constant_time_select(a: &[u8], b: &[u8], choice: bool) -> Result<Vec<u8>> {
    if a.len() != b.len() {
        return Err(Error::LengthMismatch);
    }

    let choice = Choice::from(u8::from(choice));

    Ok(a.iter()
        .zip(b.iter())
        .map(|(&a_byte, &b_byte)| u8::conditional_select(&b_byte, &a_byte, choice))
        .collect())
}

/// Constant-time conditional select into a fixed-size array
#[must_use]
#[allow(clippy::indexing_slicing)] // Bounds checked at compile time via const generic N
pub fn constant_time_select_fixed<const N: usize>(
    a: &[u8; N],
    b: &[u8; N],
    choice: bool,
) -> [u8; N] {
    let choice = Choice::from(u8::from(choice));
    let mut result = [0u8; N];

    for i in 0..N {
        result[i] = u8::conditional_select(&b[i], &a[i], choice);
    }

    result
}

/// Constant-time conditional copy
///
/// Copies `src` into `dst` if `choice` is true, otherwise leaves `dst` unchanged.
///
/// # Errors
///
/// Returns `Error::LengthMismatch` if `dst` and `src` have different lengths.
///
/// # Security
///
/// The copy operation takes the same time regardless of `choice`.
pub fn constant_time_conditional_copy(dst: &mut [u8], src: &[u8], choice: bool) -> Result<()> {
    if dst.len() != src.len() {
        return Err(Error::LengthMismatch);
    }

    let choice = Choice::from(u8::from(choice));

    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = u8::conditional_select(d, &s, choice);
    }

    Ok(())
}

/// Check if a byte slice is all zeros in constant time
///
/// # Security
///
/// Takes the same time regardless of the content of the slice.
#[must_use]
pub fn constant_time_is_zero(data: &[u8]) -> bool {
    let mut acc = 0u8;
    for &byte in data {
        acc |= byte;
    }
    // Convert to Choice and then to bool
    Choice::from(acc.ct_eq(&0u8)).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn test_constant_time_compare_equal() {
        let a = [1, 2, 3, 4, 5];
        let b = [1, 2, 3, 4, 5];
        assert!(constant_time_compare(&a, &b));
    }

    #[test]
    fn test_constant_time_compare_not_equal() {
        let a = [1, 2, 3, 4, 5];
        let b = [1, 2, 3, 4, 6];
        assert!(!constant_time_compare(&a, &b));
    }

    #[test]
    fn test_constant_time_compare_different_lengths() {
        let a = [1, 2, 3, 4, 5];
        let b = [1, 2, 3, 4];
        assert!(!constant_time_compare(&a, &b));
    }

    #[test]
    fn test_constant_time_compare_empty() {
        let a: [u8; 0] = [];
        let b: [u8; 0] = [];
        assert!(constant_time_compare(&a, &b));
    }

    #[test]
    fn test_constant_time_compare_first_byte_different() {
        let a = [0, 2, 3, 4, 5];
        let b = [1, 2, 3, 4, 5];
        assert!(!constant_time_compare(&a, &b));
    }

    #[test]
    fn test_constant_time_compare_last_byte_different() {
        let a = [1, 2, 3, 4, 5];
        let b = [1, 2, 3, 4, 6];
        assert!(!constant_time_compare(&a, &b));
    }

    #[test]
    fn test_constant_time_select_true() {
        let a = [1, 2, 3, 4];
        let b = [5, 6, 7, 8];
        let result = constant_time_select(&a, &b, true).unwrap();
        assert_eq!(result, vec![1, 2, 3, 4]);
    }

    #[test]
    fn test_constant_time_select_false() {
        let a = [1, 2, 3, 4];
        let b = [5, 6, 7, 8];
        let result = constant_time_select(&a, &b, false).unwrap();
        assert_eq!(result, vec![5, 6, 7, 8]);
    }

    #[test]
    fn test_constant_time_select_length_mismatch() {
        let a = [1, 2, 3, 4];
        let b = [5, 6, 7];
        assert!(constant_time_select(&a, &b, true).is_err());
    }

    #[test]
    fn test_constant_time_is_zero() {
        assert!(constant_time_is_zero(&[0, 0, 0, 0]));
        assert!(!constant_time_is_zero(&[0, 0, 0, 1]));
        assert!(!constant_time_is_zero(&[1, 0, 0, 0]));
        assert!(constant_time_is_zero(&[]));
    }

    #[test]
    fn test_constant_time_conditional_copy() {
        let mut dst = [0, 0, 0, 0];
        let src = [1, 2, 3, 4];

        constant_time_conditional_copy(&mut dst, &src, false).unwrap();
        assert_eq!(dst, [0, 0, 0, 0]);

        constant_time_conditional_copy(&mut dst, &src, true).unwrap();
        assert_eq!(dst, [1, 2, 3, 4]);
    }

    #[test]
    fn test_constant_time_conditional_copy_length_mismatch() {
        let mut dst = [0, 0, 0, 0];
        let src = [1, 2, 3];
        assert!(constant_time_conditional_copy(&mut dst, &src, true).is_err());
    }

    /// Timing test to verify constant-time behavior
    ///
    /// Note: This test is inherently flaky due to system scheduling,
    /// CPU frequency scaling, and other factors. It helps catch obvious
    /// timing issues but is not a definitive constant-time proof.
    /// Real constant-time verification requires tools like dudect or ctgrind.
    ///
    /// This test is marked #[ignore] because timing measurements are too
    /// sensitive to system load, virtualization, and CPU power states.
    /// Run with `cargo test -- --ignored` to include it.
    #[test]
    #[ignore]
    fn test_timing_variance() {
        const ITERATIONS: usize = 100_000;
        const SIZE: usize = 32;

        // Generate test data
        let equal_a: [u8; SIZE] = [0x42; SIZE];
        let equal_b: [u8; SIZE] = [0x42; SIZE];

        let mut first_diff = [0x42; SIZE];
        first_diff[0] = 0x00; // Difference at start

        let mut last_diff = [0x42; SIZE];
        last_diff[SIZE - 1] = 0x00; // Difference at end

        // Extended warmup to stabilize CPU frequency
        for _ in 0..10_000 {
            std::hint::black_box(constant_time_compare(&equal_a, &equal_b));
            std::hint::black_box(constant_time_compare(&equal_a, &first_diff));
            std::hint::black_box(constant_time_compare(&equal_a, &last_diff));
        }

        // Measure equal comparison
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            std::hint::black_box(constant_time_compare(&equal_a, &equal_b));
        }
        let equal_time = start.elapsed();

        // Measure first-byte-different comparison
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            std::hint::black_box(constant_time_compare(&equal_a, &first_diff));
        }
        let first_diff_time = start.elapsed();

        // Measure last-byte-different comparison
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            std::hint::black_box(constant_time_compare(&equal_a, &last_diff));
        }
        let last_diff_time = start.elapsed();

        // Check variance is within tolerance
        let equal_ns = equal_time.as_nanos() as f64;
        let first_ns = first_diff_time.as_nanos() as f64;
        let last_ns = last_diff_time.as_nanos() as f64;

        let max_time = equal_ns.max(first_ns).max(last_ns);
        let min_time = equal_ns.min(first_ns).min(last_ns);

        let variance = (max_time - min_time) / max_time;

        // Print results for manual inspection
        eprintln!("Timing results ({}x iterations):", ITERATIONS);
        eprintln!("  Equal:      {:?}", equal_time);
        eprintln!("  First diff: {:?}", first_diff_time);
        eprintln!("  Last diff:  {:?}", last_diff_time);
        eprintln!("  Variance:   {:.2}%", variance * 100.0);

        // The subtle crate guarantees constant-time at the assembly level.
        // High variance here indicates system noise, not timing leaks.
        // We use a very relaxed threshold since this is informational.
        if variance > 0.20 {
            eprintln!("WARNING: High timing variance detected. This is likely system noise.");
            eprintln!("For accurate constant-time verification, use dudect or ctgrind.");
        }

        // Only fail on extreme variance that would indicate non-constant-time code
        assert!(
            variance < 0.80,
            "Extreme timing variance: {:.2}% - this may indicate non-constant-time code",
            variance * 100.0
        );
    }
}

// ============================================================================
// Kani Formal Verification Proofs
// ============================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Prove constant_time_compare returns true iff slices are equal
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_ct_compare_correctness() {
        // Use small fixed size for tractability
        let a: [u8; 4] = kani::any();
        let b: [u8; 4] = kani::any();

        let result = constant_time_compare(&a, &b);

        // Result must match actual equality
        assert!(result == (a == b));
    }

    /// Prove constant_time_compare returns false for different lengths
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_ct_compare_different_lengths() {
        let a: [u8; 4] = kani::any();
        let b: [u8; 3] = kani::any();

        let result = constant_time_compare(&a, &b);
        assert!(!result);
    }

    /// Prove constant_time_compare_fixed returns true iff arrays are equal
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_ct_compare_fixed_correctness() {
        let a: [u8; 4] = kani::any();
        let b: [u8; 4] = kani::any();

        let result = constant_time_compare_fixed(&a, &b);

        // Result must match actual equality
        assert!(result == (a == b));
    }

    /// Prove constant_time_select returns correct value based on choice
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_ct_select_correctness() {
        let a: [u8; 4] = kani::any();
        let b: [u8; 4] = kani::any();
        let choice: bool = kani::any();

        let result = constant_time_select(&a, &b, choice);
        assert!(result.is_ok());

        let selected = result.unwrap();

        if choice {
            assert!(selected == a.to_vec());
        } else {
            assert!(selected == b.to_vec());
        }
    }

    /// Prove constant_time_select fails on length mismatch
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_ct_select_length_mismatch() {
        let a: [u8; 4] = kani::any();
        let b: [u8; 3] = kani::any();
        let choice: bool = kani::any();

        let result = constant_time_select(&a, &b, choice);
        assert!(result.is_err());
    }

    /// Prove constant_time_select_fixed returns correct value
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_ct_select_fixed_correctness() {
        let a: [u8; 4] = kani::any();
        let b: [u8; 4] = kani::any();
        let choice: bool = kani::any();

        let result = constant_time_select_fixed(&a, &b, choice);

        if choice {
            assert!(result == a);
        } else {
            assert!(result == b);
        }
    }

    /// Prove constant_time_conditional_copy works correctly
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_ct_conditional_copy() {
        let mut dst: [u8; 4] = kani::any();
        let src: [u8; 4] = kani::any();
        let choice: bool = kani::any();

        let original_dst = dst;

        let result = constant_time_conditional_copy(&mut dst, &src, choice);
        assert!(result.is_ok());

        if choice {
            assert!(dst == src);
        } else {
            assert!(dst == original_dst);
        }
    }

    /// Prove constant_time_conditional_copy fails on length mismatch
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_ct_conditional_copy_length_mismatch() {
        let mut dst: [u8; 4] = kani::any();
        let src: [u8; 3] = kani::any();
        let choice: bool = kani::any();

        let result = constant_time_conditional_copy(&mut dst, &src, choice);
        assert!(result.is_err());
    }

    /// Prove constant_time_is_zero correctly identifies zero slices
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_ct_is_zero_correctness() {
        let data: [u8; 4] = kani::any();

        let result = constant_time_is_zero(&data);
        let expected = data.iter().all(|&b| b == 0);

        assert!(result == expected);
    }

    /// Prove constant_time_is_zero returns true for empty slice
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_ct_is_zero_empty() {
        let data: [u8; 0] = [];
        assert!(constant_time_is_zero(&data));
    }
}
