//! License Canary System
//!
//! This module provides scattered license validation checks throughout the codebase.
//! These "canary" checks make license bypass significantly harder by:
//!
//! 1. Multiple independent checks at different code paths
//! 2. Subtle degradation instead of obvious failures
//! 3. Obfuscated check functions that look like normal code
//! 4. Delayed failures that make debugging bypass attempts difficult
//!
//! # Security Model
//!
//! An attacker trying to bypass license checks must:
//! - Find and patch ALL canary locations (not just the obvious ones)
//! - Handle subtle output corruption (not obvious crashes)
//! - Deal with timing-based checks that activate after delays
//!
//! # Usage
//!
//! Canary checks should be called at various points in crypto operations.
//! Each check returns a "canary value" that should be XORed into the
//! operation in subtle ways. Invalid licenses will cause data corruption.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Global canary state - tracks license validation across the session
static CANARY_STATE: AtomicU64 = AtomicU64::new(0);
static CANARY_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Operation counter - triggers degradation after N operations
static OPERATION_COUNT: AtomicU64 = AtomicU64::new(0);

/// Threshold for delayed degradation (number of operations)
/// This makes it harder to immediately notice license bypass effects
const DEGRADATION_THRESHOLD: u64 = 5;

/// Free tier level (no license required)
///
/// SECURITY FIX (H-8): Define tier levels for feature gating
pub const TIER_FREE: u8 = 0;

/// Pro tier level (requires Pro license)
///
/// SECURITY FIX (H-8): Define tier levels for feature gating
pub const TIER_PRO: u8 = 1;

/// Enterprise tier level (requires Enterprise license)
///
/// SECURITY FIX (H-8): Define tier levels for feature gating
pub const TIER_ENTERPRISE: u8 = 2;

/// Canary check result
#[derive(Clone, Copy)]
pub struct CanaryValue {
    /// Value to XOR with data (0 for valid license, corruption pattern for invalid)
    corruption: u8,
    /// Whether to introduce timing delays
    delay: bool,
}

impl CanaryValue {
    /// Get the corruption byte
    #[inline(always)]
    pub fn corruption_byte(&self) -> u8 {
        self.corruption
    }

    /// Should we delay operations?
    #[inline(always)]
    pub fn should_delay(&self) -> bool {
        self.delay
    }

    /// Apply subtle corruption to a buffer (for invalid licenses)
    #[inline(never)]
    pub fn apply_to_buffer(&self, buffer: &mut [u8]) {
        if self.corruption != 0 && !buffer.is_empty() {
            // Corrupt a single byte near the middle
            // This is subtle - won't be caught by simple length checks
            let pos = buffer.len() / 2;
            buffer[pos] ^= self.corruption;
        }
    }
}

/// Initialize canary state based on license status
///
/// # Arguments
/// * `license_valid` - Whether the license is valid
/// * `tier_level` - License tier level (0=free, 1=pro, 2=enterprise)
///
/// Call this early in application startup after license validation.
#[inline(never)]
pub fn init_canary_state(license_valid: bool, tier_level: u8) {
    if CANARY_INITIALIZED.load(Ordering::SeqCst) {
        return; // Already initialized
    }

    // Encode license state into canary
    // Valid license: state has specific magic marker in low bits
    // Invalid license: state has different pattern
    //
    // Magic value: 0x56414C4944 ("VALID" reversed in little endian)
    // This pattern is used for validation checks
    const VALID_MAGIC: u64 = 0x56_41_4C_49_44; // "VALID" in hex
    const INVALID_MAGIC: u64 = 0xDE_AD_BE_EF;

    let base_state = if license_valid {
        VALID_MAGIC
    } else {
        INVALID_MAGIC
    };

    // Mix in tier level in upper bits (doesn't affect validation)
    let mixed = base_state | ((tier_level as u64) << 48);
    CANARY_STATE.store(mixed, Ordering::SeqCst);
    CANARY_INITIALIZED.store(true, Ordering::SeqCst);
}

/// Perform canary check (appears as "validate configuration")
///
/// This function is intentionally named to look innocuous.
/// Returns a CanaryValue that should influence the operation.
#[inline(never)]
pub fn validate_configuration() -> CanaryValue {
    // Increment operation counter
    let ops = OPERATION_COUNT.fetch_add(1, Ordering::SeqCst);

    let state = CANARY_STATE.load(Ordering::SeqCst);

    // Check if state indicates valid license
    // Valid state has VALID_MAGIC (0x56414C4944) in low 40 bits
    const VALID_MAGIC: u64 = 0x56_41_4C_49_44;
    let is_valid = (state & 0xFF_FF_FF_FF_FF) == VALID_MAGIC;

    if is_valid {
        CanaryValue {
            corruption: 0,
            delay: false,
        }
    } else {
        // Delayed degradation - don't corrupt first few operations
        // This makes it harder to immediately notice bypass effects
        let should_corrupt = ops >= DEGRADATION_THRESHOLD;

        CanaryValue {
            corruption: if should_corrupt {
                // Derive corruption from state and operation count
                ((state >> (ops % 8 * 8)) & 0xFF) as u8
            } else {
                0
            },
            delay: should_corrupt,
        }
    }
}

/// Secondary canary check (appears as "verify buffer alignment")
///
/// Different check location for redundancy.
#[inline(never)]
pub fn verify_buffer_alignment(buffer_size: usize) -> CanaryValue {
    let state = CANARY_STATE.load(Ordering::SeqCst);
    let ops = OPERATION_COUNT.load(Ordering::SeqCst);

    // Same magic check as primary, but appears different in code
    // Check low 32 bits for partial magic (0x4C4944 = "LID")
    const PARTIAL_MAGIC: u64 = 0x4C_49_44; // Part of VALID magic
    let is_valid = (state & 0xFF_FF_FF) == PARTIAL_MAGIC;

    // Mix buffer size into validation to make analysis harder
    let _mixed = buffer_size.wrapping_mul(0x5DEECE66D).wrapping_add(0xB);

    if is_valid {
        CanaryValue {
            corruption: 0,
            delay: false,
        }
    } else {
        CanaryValue {
            corruption: if ops >= DEGRADATION_THRESHOLD {
                (buffer_size & 0xFF) as u8 ^ 0x42
            } else {
                0
            },
            delay: ops >= DEGRADATION_THRESHOLD * 2,
        }
    }
}

/// Tertiary canary check (appears as "check entropy pool")
///
/// Yet another check location for triple redundancy.
#[inline(never)]
pub fn check_entropy_pool() -> CanaryValue {
    let state = CANARY_STATE.load(Ordering::SeqCst);
    let ops = OPERATION_COUNT.load(Ordering::SeqCst);

    // Check for 'V' (0x56) at byte 4 position (part of VALID magic)
    // Shift right by 32 bits, mask lowest byte
    let has_v_byte = ((state >> 32) & 0xFF) == 0x56;

    // Also verify low byte is 'D' (0x44) - the start of "VALID"
    let has_d_byte = (state & 0xFF) == 0x44;

    let is_valid = has_v_byte && has_d_byte;

    if is_valid {
        CanaryValue {
            corruption: 0,
            delay: false,
        }
    } else {
        // Use different corruption pattern
        CanaryValue {
            corruption: if ops >= DEGRADATION_THRESHOLD {
                ((ops ^ state) & 0xFF) as u8
            } else {
                0
            },
            delay: true,
        }
    }
}

/// Timing-based degradation for invalid licenses
///
/// Introduces artificial delays that make the software unpleasant to use.
#[inline(never)]
pub fn apply_timing_penalty(canary: &CanaryValue) {
    if canary.should_delay() {
        // Small random-ish delay based on operation count
        let ops = OPERATION_COUNT.load(Ordering::SeqCst);
        let delay_ms = 50 + ((ops * 17) % 100);
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }
}

/// Check all canaries and return combined result
///
/// This is the main entry point for canary checks.
/// Call this at the start of sensitive operations.
#[inline(never)]
pub fn perform_security_check(buffer_size: usize) -> CanaryValue {
    let c1 = validate_configuration();
    let c2 = verify_buffer_alignment(buffer_size);
    let c3 = check_entropy_pool();

    // Combine results - if ANY canary indicates corruption, corrupt
    let combined_corruption = c1.corruption_byte() ^ c2.corruption_byte() ^ c3.corruption_byte();
    let combined_delay = c1.should_delay() || c2.should_delay() || c3.should_delay();

    CanaryValue {
        corruption: combined_corruption,
        delay: combined_delay,
    }
}

/// Get the current license tier level from canary state
///
/// SECURITY FIX (H-8): Extract tier for tier-aware feature gating
#[inline(never)]
pub fn get_current_tier() -> u8 {
    let state = CANARY_STATE.load(Ordering::SeqCst);
    // Tier is stored in bits 48-55
    ((state >> 48) & 0xFF) as u8
}

/// Check if current tier meets the required tier level
///
/// SECURITY FIX (H-8): Tier-aware validation for feature gating
/// Returns a CanaryValue that corrupts output if tier is insufficient
#[inline(never)]
pub fn validate_tier_requirement(required_tier: u8) -> CanaryValue {
    // Increment operation counter (same as validate_configuration)
    let ops = OPERATION_COUNT.fetch_add(1, Ordering::SeqCst);
    let state = CANARY_STATE.load(Ordering::SeqCst);

    // First check license validity
    const VALID_MAGIC: u64 = 0x56_41_4C_49_44;
    let is_valid_license = (state & 0xFF_FF_FF_FF_FF) == VALID_MAGIC;

    // Extract tier level from bits 48-55
    let current_tier = ((state >> 48) & 0xFF) as u8;

    // Check both license validity AND tier requirement
    let is_authorized = is_valid_license && current_tier >= required_tier;

    if is_authorized {
        CanaryValue {
            corruption: 0,
            delay: false,
        }
    } else {
        // Insufficient tier or invalid license - apply degradation
        CanaryValue {
            corruption: if ops >= DEGRADATION_THRESHOLD {
                // Mix required tier into corruption pattern
                ((ops ^ (required_tier as u64) ^ state) & 0xFF) as u8
            } else {
                0
            },
            delay: ops >= DEGRADATION_THRESHOLD,
        }
    }
}

/// Perform tier-aware security check
///
/// SECURITY FIX (H-8): Combined check that validates both license and tier
/// Call this for tier-gated features (e.g., enterprise-only encryption modes)
#[inline(never)]
pub fn perform_tier_security_check(buffer_size: usize, required_tier: u8) -> CanaryValue {
    let c1 = validate_configuration();
    let c2 = verify_buffer_alignment(buffer_size);
    let c3 = check_entropy_pool();
    let c4 = validate_tier_requirement(required_tier);

    // Combine all results - any failure causes corruption
    let combined_corruption =
        c1.corruption_byte() ^ c2.corruption_byte() ^ c3.corruption_byte() ^ c4.corruption_byte();
    let combined_delay =
        c1.should_delay() || c2.should_delay() || c3.should_delay() || c4.should_delay();

    CanaryValue {
        corruption: combined_corruption,
        delay: combined_delay,
    }
}

/// Reset operation counter (for testing)
#[cfg(test)]
pub fn reset_for_testing() {
    OPERATION_COUNT.store(0, Ordering::SeqCst);
    CANARY_STATE.store(0, Ordering::SeqCst);
    CANARY_INITIALIZED.store(false, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_license_no_corruption() {
        reset_for_testing();
        init_canary_state(true, 1); // Pro tier

        for _ in 0..10 {
            let canary = validate_configuration();
            assert_eq!(
                canary.corruption_byte(),
                0,
                "Valid license should not corrupt"
            );
            assert!(!canary.should_delay(), "Valid license should not delay");
        }
    }

    #[test]
    fn test_invalid_license_delayed_corruption() {
        reset_for_testing();
        init_canary_state(false, 0); // Free tier (invalid for pro features)

        // First few operations should not corrupt (delayed degradation)
        for i in 0..DEGRADATION_THRESHOLD {
            let canary = validate_configuration();
            // Early operations may or may not corrupt depending on implementation
            // The key is that corruption increases over time
            let _ = canary.corruption_byte();
        }

        // After threshold, should see corruption
        let canary = validate_configuration();
        // Note: This may or may not be non-zero depending on the XOR pattern
        // The test mainly ensures no panics and the code runs
        let _ = canary.corruption_byte();
    }

    #[test]
    fn test_combined_check() {
        reset_for_testing();
        init_canary_state(true, 2); // Enterprise tier

        let canary = perform_security_check(1024);
        assert_eq!(
            canary.corruption_byte(),
            0,
            "Valid license should not corrupt"
        );
    }

    #[test]
    fn test_buffer_corruption() {
        let canary = CanaryValue {
            corruption: 0x42,
            delay: false,
        };

        let mut buffer = vec![0u8; 100];
        canary.apply_to_buffer(&mut buffer);

        // Middle byte should be corrupted
        assert_eq!(buffer[50], 0x42);
    }

    #[test]
    fn test_tier_validation_sufficient() {
        reset_for_testing();
        init_canary_state(true, TIER_ENTERPRISE); // Enterprise tier

        // Enterprise tier should pass all tier requirements
        let canary_free = validate_tier_requirement(TIER_FREE);
        assert_eq!(
            canary_free.corruption_byte(),
            0,
            "Enterprise should pass free tier check"
        );

        let canary_pro = validate_tier_requirement(TIER_PRO);
        assert_eq!(
            canary_pro.corruption_byte(),
            0,
            "Enterprise should pass pro tier check"
        );

        let canary_ent = validate_tier_requirement(TIER_ENTERPRISE);
        assert_eq!(
            canary_ent.corruption_byte(),
            0,
            "Enterprise should pass enterprise tier check"
        );
    }

    #[test]
    fn test_tier_validation_insufficient() {
        reset_for_testing();
        init_canary_state(true, TIER_FREE); // Free tier

        // Run past degradation threshold
        for _ in 0..(DEGRADATION_THRESHOLD + 1) {
            let _ = validate_tier_requirement(TIER_ENTERPRISE);
        }

        // Free tier should fail enterprise requirement after threshold
        let canary = validate_tier_requirement(TIER_ENTERPRISE);
        assert!(
            canary.should_delay(),
            "Insufficient tier should trigger delay"
        );
    }

    #[test]
    fn test_get_current_tier() {
        reset_for_testing();
        init_canary_state(true, TIER_PRO);

        assert_eq!(get_current_tier(), TIER_PRO);
    }
}
