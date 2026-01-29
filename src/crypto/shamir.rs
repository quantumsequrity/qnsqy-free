//! Shamir's Secret Sharing for M-of-N threshold encryption
//!
//! # Security
//!
//! - Uses GF(2^8) arithmetic for share generation
//! - Constant-time operations to prevent timing attacks
//! - Shares are cryptographically random and reveal nothing about the secret
//! - Any M shares can reconstruct the secret; M-1 shares reveal nothing
//!
//! # Example
//!
//! ```ignore
//! use qnsqy::crypto::shamir::{split_secret, reconstruct_secret};
//!
//! let secret = [0x42u8; 32];
//! let shares = split_secret(&secret, 3, 5)?; // 3-of-5 scheme
//!
//! // Any 3 shares can reconstruct
//! let reconstructed = reconstruct_secret(&[shares[0].clone(), shares[2].clone(), shares[4].clone()], 3)?;
//! assert_eq!(secret, reconstructed);
//! ```

use crate::error::{Error, Result};
use crate::security::secure_wipe;

/// Maximum number of shares (limited by GF(2^8))
pub const MAX_SHARES: u8 = 255;

/// Minimum threshold
pub const MIN_THRESHOLD: u8 = 2;

/// A share of a split secret
#[derive(Clone)]
pub struct Share {
    /// Share index (1-255, never 0)
    pub index: u8,
    /// Share data (same length as original secret)
    pub data: Vec<u8>,
}

impl Drop for Share {
    fn drop(&mut self) {
        secure_wipe(&mut self.data);
    }
}

impl Share {
    /// Serialize share to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(1 + 4 + self.data.len());
        bytes.push(self.index);
        bytes.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.data);
        bytes
    }

    /// Deserialize share from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 {
            return Err(Error::CorruptedHeader);
        }

        let index = bytes[0];
        if index == 0 {
            return Err(Error::CorruptedHeader);
        }

        let len_u32 =
            u32::from_le_bytes(bytes[1..5].try_into().map_err(|_| Error::CorruptedHeader)?);

        // SECURITY: Validate share data length to prevent DoS via memory exhaustion
        // Shamir shares typically contain secrets up to a few hundred bytes (keys, etc.)
        // Cap at 1MB to prevent malicious allocations
        if len_u32 > 1_000_000 {
            return Err(Error::CorruptedHeader);
        }
        let len = len_u32 as usize;

        // Use checked arithmetic to prevent overflow on 32-bit platforms
        let data_end = 5usize.checked_add(len).ok_or(Error::CorruptedHeader)?;
        if bytes.len() < data_end {
            return Err(Error::CorruptedHeader);
        }

        let data = bytes[5..data_end].to_vec();

        Ok(Self { index, data })
    }
}

// GF(2^8) operations using AES polynomial: x^8 + x^4 + x^3 + x + 1 (0x11B)
// SECURITY: All operations are constant-time to prevent timing attacks

/// Constant-time conditional select: returns a if bit is 1, otherwise 0
/// SECURITY: No branches, constant-time
#[inline(always)]
fn ct_select(a: u8, bit: u8) -> u8 {
    // bit is 0 or 1
    // Create mask: if bit=1 then 0xFF, if bit=0 then 0x00
    let mask = 0u8.wrapping_sub(bit);
    a & mask
}

/// Constant-time conditional XOR: XORs a into result if bit is 1
/// SECURITY: No branches, constant-time
#[inline(always)]
fn ct_xor_if(result: &mut u8, a: u8, bit: u8) {
    *result ^= ct_select(a, bit);
}

/// Multiply two elements in GF(2^8) - CONSTANT TIME version
/// SECURITY: Uses fixed iteration count and branchless conditional operations
#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    let mut result = 0u8;
    let mut a_val = a;

    // Always process all 8 bits (constant-time)
    for i in 0..8 {
        // Get bit i of b (constant time)
        let bit = ((b >> i) & 1) as u8;

        // If bit is 1, XOR a_val into result (constant time)
        ct_xor_if(&mut result, a_val, bit);

        // Double a_val in GF(2^8) (constant time)
        // high_bit is 0x80 or 0x00
        let high_bit = a_val & 0x80;
        a_val <<= 1;
        // Reduce by 0x1B if high_bit was set (constant time)
        // If high_bit=0x80, reduce_mask=0x1B; else 0x00
        let reduce_mask = ct_select(0x1B, (high_bit >> 7) as u8);
        a_val ^= reduce_mask;
    }

    result
}

/// Compute multiplicative inverse in GF(2^8) using Fermat's little theorem
/// a^(-1) = a^254 since a^255 = 1 for all non-zero a
/// SECURITY FIX (VULN-008): Fully constant-time, no early returns
/// 5-board adversarial audit (BA4-004, BC-C-001) found timing leak on zero check
///
/// Returns None for zero input (division by zero is undefined)
/// The None case is detected AFTER constant-time computation completes
#[inline]
fn gf_inv(a: u8) -> Option<u8> {
    // SECURITY FIX (VULN-008): Perform full computation BEFORE checking for zero
    // This ensures constant-time execution regardless of input value

    // Compute a^254 using square-and-multiply
    // 254 = 0b11111110 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    // SECURITY: Always perform all 8 iterations with constant-time operations
    let mut result = 1u8;
    let mut power = a;

    // Unrolled loop for constant-time execution
    // bit 0: 254 & 1 = 0, skip multiply (but still compute for constant time)
    let bit0 = (254 & 1) as u8;
    let mul0 = gf_mul(result, power);
    result = ct_select(mul0, bit0) | ct_select(result, 1 - bit0);
    power = gf_mul(power, power);

    // bit 1: (254 >> 1) & 1 = 1
    let bit1 = ((254 >> 1) & 1) as u8;
    let mul1 = gf_mul(result, power);
    result = ct_select(mul1, bit1) | ct_select(result, 1 - bit1);
    power = gf_mul(power, power);

    // bit 2: (254 >> 2) & 1 = 1
    let bit2 = ((254 >> 2) & 1) as u8;
    let mul2 = gf_mul(result, power);
    result = ct_select(mul2, bit2) | ct_select(result, 1 - bit2);
    power = gf_mul(power, power);

    // bit 3: (254 >> 3) & 1 = 1
    let bit3 = ((254 >> 3) & 1) as u8;
    let mul3 = gf_mul(result, power);
    result = ct_select(mul3, bit3) | ct_select(result, 1 - bit3);
    power = gf_mul(power, power);

    // bit 4: (254 >> 4) & 1 = 1
    let bit4 = ((254 >> 4) & 1) as u8;
    let mul4 = gf_mul(result, power);
    result = ct_select(mul4, bit4) | ct_select(result, 1 - bit4);
    power = gf_mul(power, power);

    // bit 5: (254 >> 5) & 1 = 1
    let bit5 = ((254 >> 5) & 1) as u8;
    let mul5 = gf_mul(result, power);
    result = ct_select(mul5, bit5) | ct_select(result, 1 - bit5);
    power = gf_mul(power, power);

    // bit 6: (254 >> 6) & 1 = 1
    let bit6 = ((254 >> 6) & 1) as u8;
    let mul6 = gf_mul(result, power);
    result = ct_select(mul6, bit6) | ct_select(result, 1 - bit6);
    power = gf_mul(power, power);

    // bit 7: (254 >> 7) & 1 = 1
    let bit7 = 1u8; // Constant: (254 >> 7) & 1 = 1
    let mul7 = gf_mul(result, power);
    result = ct_select(mul7, bit7) | ct_select(result, 1 - bit7);
    // No need to compute power further

    // SECURITY FIX (VULN-008): Check for zero AFTER computation completes
    // Use constant-time selection: if a==0, return None; else return Some(result)
    // Note: 0^254 = 0, so result will be 0 when a==0 anyway
    let a_is_zero = subtle::Choice::from((a == 0) as u8);
    if bool::from(a_is_zero) {
        None
    } else {
        Some(result)
    }
}

/// Divide two elements in GF(2^8)
/// SECURITY FIX (VULN-008): Fully constant-time, no early returns
/// 5-board adversarial audit (BA4-004, BC-C-001) found timing leak on zero check
///
/// Returns None if divisor is zero
#[inline]
fn gf_div(a: u8, b: u8) -> Option<u8> {
    // SECURITY FIX (VULN-008): Compute everything first, check zero at end
    // This ensures constant-time execution regardless of input values

    // Compute inverse of b (gf_inv is now constant-time)
    // Note: gf_inv(0) returns None, which we'll handle after computation
    let inv_b_opt = gf_inv(b);

    // If inv_b is None (b==0), use 0 for computation (result discarded anyway)
    let inv_b = inv_b_opt.unwrap_or(0);

    // Compute product - this happens regardless of whether b==0
    let product = gf_mul(a, inv_b);

    // Handle a==0 case with constant-time selection
    // If a==0, result should be 0; otherwise use product
    let a_is_zero = subtle::Choice::from((a == 0) as u8);
    let result = u8::conditional_select(&product, &0, a_is_zero);

    // SECURITY FIX (VULN-008): Only NOW check if b was zero
    // All computation has already been done in constant time
    if inv_b_opt.is_none() {
        None
    } else {
        Some(result)
    }
}

// Import subtle for constant-time operations
use subtle::ConditionallySelectable;

/// Split a secret into N shares with threshold M
///
/// # Arguments
///
/// * `secret` - The secret to split (any length)
/// * `threshold` - Minimum shares needed to reconstruct (M)
/// * `total_shares` - Total number of shares to generate (N)
///
/// # Returns
///
/// A vector of N shares, any M of which can reconstruct the secret
///
/// # Security
///
/// - Uses cryptographically secure random coefficients
/// - Shares reveal no information about the secret without threshold shares
pub fn split_secret(secret: &[u8], threshold: u8, total_shares: u8) -> Result<Vec<Share>> {
    if threshold < MIN_THRESHOLD {
        return Err(Error::CryptoInternal);
    }
    if total_shares < threshold {
        return Err(Error::CryptoInternal);
    }
    // Note: This check is technically always false since MAX_SHARES is u8::MAX,
    // but we keep it for clarity and in case the type changes
    #[allow(clippy::absurd_extreme_comparisons)]
    if total_shares > MAX_SHARES {
        return Err(Error::CryptoInternal);
    }
    if secret.is_empty() {
        return Err(Error::CryptoInternal);
    }

    let mut shares = Vec::with_capacity(total_shares as usize);

    // Initialize shares with proper indices
    for i in 1..=total_shares {
        shares.push(Share {
            index: i,
            data: vec![0u8; secret.len()],
        });
    }

    // For each byte of the secret
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        // Generate random coefficients for polynomial
        // a[0] = secret byte, a[1..threshold] = random
        let mut coefficients = vec![0u8; threshold as usize];
        coefficients[0] = secret_byte;

        // Generate random coefficients
        getrandom::getrandom(&mut coefficients[1..]).map_err(|_| Error::CryptoInternal)?;

        // Evaluate polynomial at each x value (1..=total_shares)
        for share in &mut shares {
            let x = share.index;
            let mut y = coefficients[0];

            // Horner's method for polynomial evaluation
            let mut x_power = x;
            for &coeff in &coefficients[1..] {
                y ^= gf_mul(coeff, x_power);
                x_power = gf_mul(x_power, x);
            }

            share.data[byte_idx] = y;
        }

        // SECURITY: Wipe coefficients containing secret data
        secure_wipe(&mut coefficients);
    }

    Ok(shares)
}

/// Reconstruct a secret from M shares using Lagrange interpolation
///
/// # Arguments
///
/// * `shares` - At least M shares from the original split
/// * `threshold` - The threshold M used when splitting
///
/// # Returns
///
/// The reconstructed secret
///
/// # Errors
///
/// Returns error if:
/// - Not enough shares provided
/// - Shares have inconsistent lengths
/// - Duplicate share indices
pub fn reconstruct_secret(shares: &[Share], threshold: u8) -> Result<Vec<u8>> {
    if shares.len() < threshold as usize {
        return Err(Error::CryptoInternal);
    }

    // Check all shares have same length
    let secret_len = shares[0].data.len();
    for share in shares {
        if share.data.len() != secret_len {
            return Err(Error::CryptoInternal);
        }
    }

    // Check for duplicate indices
    let mut seen_indices = [false; 256];
    for share in shares {
        if seen_indices[share.index as usize] {
            return Err(Error::CryptoInternal);
        }
        seen_indices[share.index as usize] = true;
    }

    // Use only threshold shares
    let shares = &shares[..threshold as usize];

    let mut secret = vec![0u8; secret_len];

    // For each byte position
    for byte_idx in 0..secret_len {
        let mut result = 0u8;

        // Lagrange interpolation at x=0
        for (i, share_i) in shares.iter().enumerate() {
            let xi = share_i.index;
            let yi = share_i.data[byte_idx];

            // Calculate Lagrange basis polynomial at x=0
            let mut numerator = 1u8;
            let mut denominator = 1u8;

            for (j, share_j) in shares.iter().enumerate() {
                if i != j {
                    let xj = share_j.index;
                    // numerator *= (0 - xj) = xj in GF(2^8) since -x = x
                    numerator = gf_mul(numerator, xj);
                    // denominator *= (xi - xj) = xi ^ xj in GF(2^8)
                    denominator = gf_mul(denominator, xi ^ xj);
                }
            }

            // Add yi * (numerator / denominator) to result
            let basis = gf_div(numerator, denominator).ok_or(Error::CryptoInternal)?;
            result ^= gf_mul(yi, basis);
        }

        secret[byte_idx] = result;
    }

    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gf_mul() {
        // Test multiplication
        assert_eq!(gf_mul(0, 5), 0);
        assert_eq!(gf_mul(5, 0), 0);
        assert_eq!(gf_mul(1, 1), 1);
        assert_eq!(gf_mul(2, 2), 4);
    }

    #[test]
    fn test_gf_div() {
        // Test division
        assert_eq!(gf_div(0, 5), Some(0));
        assert_eq!(gf_div(4, 2), Some(2));

        // Division by zero returns None
        assert_eq!(gf_div(5, 0), None);

        // a / b * b = a
        for a in 1..=255u8 {
            for b in 1..=255u8 {
                let result = gf_mul(gf_div(a, b).unwrap(), b);
                assert_eq!(result, a, "Failed for a={}, b={}", a, b);
            }
        }
    }

    #[test]
    fn test_split_reconstruct_2_of_3() {
        let secret = b"Hello, World!";
        let shares = split_secret(secret, 2, 3).unwrap();

        assert_eq!(shares.len(), 3);

        // Any 2 shares should work
        let reconstructed = reconstruct_secret(&[shares[0].clone(), shares[1].clone()], 2).unwrap();
        assert_eq!(reconstructed, secret);

        let reconstructed = reconstruct_secret(&[shares[0].clone(), shares[2].clone()], 2).unwrap();
        assert_eq!(reconstructed, secret);

        let reconstructed = reconstruct_secret(&[shares[1].clone(), shares[2].clone()], 2).unwrap();
        assert_eq!(reconstructed, secret);
    }

    #[test]
    fn test_split_reconstruct_3_of_5() {
        let secret = [0x42u8; 32];
        let shares = split_secret(&secret, 3, 5).unwrap();

        assert_eq!(shares.len(), 5);

        // Any 3 shares should work
        let reconstructed = reconstruct_secret(
            &[shares[0].clone(), shares[2].clone(), shares[4].clone()],
            3,
        )
        .unwrap();
        assert_eq!(reconstructed, secret);
    }

    #[test]
    fn test_share_serialization() {
        let share = Share {
            index: 5,
            data: vec![1, 2, 3, 4, 5],
        };

        let bytes = share.to_bytes();
        let restored = Share::from_bytes(&bytes).unwrap();

        assert_eq!(share.index, restored.index);
        assert_eq!(share.data, restored.data);
    }

    #[test]
    fn test_insufficient_shares() {
        let secret = b"Test";
        let shares = split_secret(secret, 3, 5).unwrap();

        // Only 2 shares should fail with threshold 3
        let result = reconstruct_secret(&[shares[0].clone(), shares[1].clone()], 3);
        assert!(result.is_err());
    }
}
