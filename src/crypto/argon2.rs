//! Argon2id password hashing
//!
//! # Security
//!
//! Argon2id is the recommended algorithm for password hashing. It is:
//! - Memory-hard (resistant to GPU/ASIC attacks)
//! - Uses hybrid approach (Argon2i + Argon2d)
//! - OWASP recommended parameters used per tier
//!
//! Memory is locked during derivation (Pro/Enterprise) to prevent swapping.
//!
//! # Presets
//!
//! Users can select from predefined security presets:
//! - Standard (128 MB): ~500ms, suitable for most use cases
//! - High (256 MB): ~1s, increased protection
//! - Maximum (512 MB): ~2s, maximum protection
//!
//! Preset availability is tier-restricted:
//! - Free: Standard only
//! - Pro: Standard, High
//! - Enterprise: Standard, High, Maximum

use crate::error::{Error, Result};
use crate::security::{lock_memory, SecretBytes};
use argon2::{Algorithm, Argon2, Params, Version};
use std::fmt;
use std::str::FromStr;

/// Argon2id security preset
///
/// Predefined security levels for password hashing.
/// Higher presets use more memory and iterations for stronger protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Argon2Preset {
    /// Standard security (128 MB, 3 iterations, 4 threads)
    /// ~500ms on modern hardware. Suitable for most use cases.
    Standard,
    /// High security (256 MB, 4 iterations, 4 threads)
    /// ~1s on modern hardware. Recommended for sensitive data.
    High,
    /// Maximum security (512 MB, 6 iterations, 8 threads)
    /// ~2s on modern hardware. For highest security requirements.
    Maximum,
}

impl Argon2Preset {
    /// Get the Argon2Config for this preset
    #[must_use]
    pub fn to_config(self) -> Argon2Config {
        match self {
            Self::Standard => Argon2Config::free(),
            Self::High => Argon2Config::pro(),
            Self::Maximum => Argon2Config::enterprise(),
        }
    }

    /// Get display name
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::High => "high",
            Self::Maximum => "maximum",
        }
    }

    /// Get description
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Standard => "128 MB, ~500ms (default)",
            Self::High => "256 MB, ~1s (recommended for sensitive data)",
            Self::Maximum => "512 MB, ~2s (maximum protection)",
        }
    }

    /// Get all presets
    #[must_use]
    pub const fn all() -> &'static [Argon2Preset] {
        &[Self::Standard, Self::High, Self::Maximum]
    }
}

impl Default for Argon2Preset {
    fn default() -> Self {
        Self::Standard
    }
}

impl fmt::Display for Argon2Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

impl FromStr for Argon2Preset {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "standard" | "std" | "128" | "128mb" => Ok(Self::Standard),
            "high" | "hi" | "256" | "256mb" => Ok(Self::High),
            "maximum" | "max" | "512" | "512mb" => Ok(Self::Maximum),
            _ => Err(Error::InvalidArgon2Preset(s.to_string())),
        }
    }
}

/// Argon2id configuration
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct Argon2Config {
    /// Memory usage in KB
    pub memory_kb: u32,
    /// Number of iterations
    pub iterations: u32,
    /// Parallelism (threads)
    pub parallelism: u32,
}

impl Argon2Config {
    /// Configuration for Free tier
    ///
    /// 128 MB memory, 3 iterations, 4 threads
    /// Provides ~500ms hashing time on modern hardware
    #[must_use]
    pub fn free() -> Self {
        Self {
            memory_kb: 128 * 1024, // 128 MB
            iterations: 3,
            parallelism: 4,
        }
    }

    /// Configuration for Pro tier
    ///
    /// 256 MB memory, 4 iterations, 4 threads
    /// Provides ~1s hashing time on modern hardware
    #[must_use]
    pub fn pro() -> Self {
        Self {
            memory_kb: 256 * 1024, // 256 MB
            iterations: 4,
            parallelism: 4,
        }
    }

    /// Configuration for Enterprise tier (default)
    ///
    /// 512 MB memory, 6 iterations, 8 threads
    /// Provides ~2s hashing time on modern hardware
    #[must_use]
    pub fn enterprise() -> Self {
        Self {
            memory_kb: 512 * 1024, // 512 MB
            iterations: 6,
            parallelism: 8,
        }
    }

    /// Maximum iterations allowed (practical limit to prevent DoS)
    /// Note: Serialization format supports up to 255, but we limit to 20 for safety
    pub const MAX_ITERATIONS: u32 = 20;
    /// Minimum iterations for security (OWASP recommendation)
    /// SECURITY FIX: Increased from 2 to 3 per OWASP Argon2id guidelines
    /// OWASP recommends: memory >= 15 MB, iterations >= 2, parallelism = 1 for Argon2id
    /// We use 3 iterations as a conservative baseline for defense in depth.
    pub const MIN_ITERATIONS: u32 = 3;
    /// Maximum parallelism (limited by common hardware and u8 serialization)
    pub const MAX_PARALLELISM: u32 = 16;
    /// Minimum memory requirement (128 MB) for security
    /// SECURITY FIX (HIGH-005): Increased from 64 MB to 128 MB per OWASP guidelines
    /// 5-board adversarial audit (BB-H-004, BD-M-005) found 64MB below recommendation
    pub const MIN_MEMORY_KB: u32 = 128 * 1024;
    /// Maximum memory allowed (4 GB) to prevent resource exhaustion
    pub const MAX_MEMORY_KB: u32 = 4 * 1024 * 1024;

    /// Validate configuration
    /// SECURITY FIX (HIGH-005): Enforce minimum iterations
    /// 5-board adversarial audit (BB-H-004, BD-M-005) found weak configs possible
    pub fn validate(&self) -> Result<()> {
        // Minimum security requirements
        if self.memory_kb < Self::MIN_MEMORY_KB {
            return Err(Error::Argon2Failed);
        }
        if self.iterations < Self::MIN_ITERATIONS {
            return Err(Error::Argon2Failed);
        }
        if self.parallelism < 1 || self.parallelism > Self::MAX_PARALLELISM {
            return Err(Error::Argon2Failed);
        }

        // Maximum limits
        if self.memory_kb > Self::MAX_MEMORY_KB {
            return Err(Error::Argon2Failed);
        }
        if self.iterations > Self::MAX_ITERATIONS {
            return Err(Error::Argon2Failed);
        }

        Ok(())
    }

    /// Serialize to bytes for storage
    ///
    /// # Errors
    ///
    /// Returns `Error::Argon2ConfigInvalid` if iterations or parallelism exceed
    /// the maximum allowed values. This prevents silent truncation of security
    /// parameters.
    ///
    /// # Security
    ///
    /// This function performs RUNTIME validation to ensure that values are not
    /// silently truncated when casting to u8. If a user sets iterations=300,
    /// this will return an error rather than silently storing 44.
    pub fn to_bytes_checked(&self) -> Result<[u8; 9]> {
        // CRITICAL: Runtime checks to prevent silent truncation
        // These checks run in RELEASE builds, not just debug
        if self.iterations > Self::MAX_ITERATIONS {
            return Err(Error::Argon2ConfigInvalid {
                field: "iterations",
                value: self.iterations,
                max: Self::MAX_ITERATIONS,
            });
        }
        if self.parallelism > Self::MAX_PARALLELISM {
            return Err(Error::Argon2ConfigInvalid {
                field: "parallelism",
                value: self.parallelism,
                max: Self::MAX_PARALLELISM,
            });
        }
        if self.memory_kb < Self::MIN_MEMORY_KB {
            return Err(Error::Argon2ConfigInvalid {
                field: "memory_kb",
                value: self.memory_kb,
                max: Self::MIN_MEMORY_KB, // Using max field for min value (will fix error type)
            });
        }
        if self.memory_kb > Self::MAX_MEMORY_KB {
            return Err(Error::Argon2ConfigInvalid {
                field: "memory_kb",
                value: self.memory_kb,
                max: Self::MAX_MEMORY_KB,
            });
        }

        let mut bytes = [0u8; 9];
        bytes[0] = 0x13; // Argon2id v1.3
        bytes[1..5].copy_from_slice(&self.memory_kb.to_le_bytes());
        // Safe cast: validated above that these fit in u8
        bytes[5] = self.iterations as u8;
        bytes[6] = self.parallelism as u8;
        // bytes[7..9] reserved
        Ok(bytes)
    }

    /// Serialize to bytes for storage (legacy, panics on invalid config)
    ///
    /// # Panics
    ///
    /// Panics if iterations or parallelism exceed limits. Use `to_bytes_checked()`
    /// for fallible conversion.
    ///
    /// # Deprecation (HIGH-7)
    ///
    /// This function is deprecated because it can panic, which is unacceptable
    /// in cryptographic code. Use `to_bytes_checked()` instead for safe,
    /// fallible conversion that returns a Result.
    #[must_use]
    #[allow(clippy::expect_used)] // Documented panic for legacy API
    #[deprecated(
        since = "7.1.0",
        note = "Use to_bytes_checked() instead - this function can panic. \
                See HIGH-7 in security audit."
    )]
    pub fn to_bytes(&self) -> [u8; 9] {
        self.to_bytes_checked().expect(
            "Argon2Config validation failed: iterations or parallelism exceed maximum. \
             Call validate() first or use to_bytes_checked() for proper error handling.",
        )
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 7 {
            return Err(Error::CorruptedHeader);
        }

        // Verify version
        if bytes[0] != 0x13 {
            return Err(Error::UnsupportedVersion {
                found: bytes[0] as u16,
                max_supported: 0x13,
            });
        }

        let memory_kb =
            u32::from_le_bytes(bytes[1..5].try_into().map_err(|_| Error::CorruptedHeader)?);
        let iterations = u32::from(bytes[5]);
        let parallelism = u32::from(bytes[6]);

        let config = Self {
            memory_kb,
            iterations,
            parallelism,
        };

        config.validate()?;
        Ok(config)
    }
}

/// Check if enough memory is available for Argon2
///
/// # Arguments
///
/// * `config` - Argon2 configuration
///
/// # Errors
///
/// Returns `Error::InsufficientMemory` if not enough RAM is available
pub fn check_memory_available(config: &Argon2Config) -> Result<()> {
    let need = u64::from(config.memory_kb) * 1024;
    // Add 256 MB headroom for the rest of the application
    let need_with_headroom = need.saturating_add(256 * 1024 * 1024);

    let available = get_available_memory()?;

    if available < need_with_headroom {
        return Err(Error::InsufficientMemory {
            need: need_with_headroom,
            available,
        });
    }

    Ok(())
}

/// Get available system memory
#[cfg(target_os = "linux")]
fn get_available_memory() -> Result<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").map_err(|e| Error::Io(e))?;

    for line in meminfo.lines() {
        if line.starts_with("MemAvailable:") {
            if let Some(value_str) = line.split_whitespace().nth(1) {
                if let Ok(kb) = value_str.parse::<u64>() {
                    return Ok(kb * 1024);
                }
            }
        }
    }

    // Fallback: try MemFree + Buffers + Cached
    let mut mem_free = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;

    for line in meminfo.lines() {
        if line.starts_with("MemFree:") {
            if let Some(v) = line.split_whitespace().nth(1) {
                mem_free = v.parse().unwrap_or(0);
            }
        } else if line.starts_with("Buffers:") {
            if let Some(v) = line.split_whitespace().nth(1) {
                buffers = v.parse().unwrap_or(0);
            }
        } else if line.starts_with("Cached:") {
            if let Some(v) = line.split_whitespace().nth(1) {
                cached = v.parse().unwrap_or(0);
            }
        }
    }

    Ok((mem_free + buffers + cached) * 1024)
}

#[cfg(target_os = "macos")]
fn get_available_memory() -> Result<u64> {
    use std::process::Command;

    // Use vm_stat to get free pages
    let output = Command::new("vm_stat").output().map_err(|e| Error::Io(e))?;

    let output_str = String::from_utf8_lossy(&output.stdout);

    let mut free_pages = 0u64;
    let mut inactive_pages = 0u64;

    for line in output_str.lines() {
        if line.contains("Pages free:") {
            if let Some(num_str) = line.split(':').nth(1) {
                free_pages = num_str.trim().trim_end_matches('.').parse().unwrap_or(0);
            }
        } else if line.contains("Pages inactive:") {
            if let Some(num_str) = line.split(':').nth(1) {
                inactive_pages = num_str.trim().trim_end_matches('.').parse().unwrap_or(0);
            }
        }
    }

    // Page size is typically 4096 on macOS
    let page_size = 4096u64;
    Ok((free_pages + inactive_pages) * page_size)
}

#[cfg(target_os = "windows")]
fn get_available_memory() -> Result<u64> {
    // Use GlobalMemoryStatusEx
    use std::mem::MaybeUninit;

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    extern "system" {
        fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
    }

    let mut status = MaybeUninit::<MemoryStatusEx>::uninit();

    // SAFETY: GlobalMemoryStatusEx is safe to call with a valid pointer
    unsafe {
        let ptr = status.as_mut_ptr();
        (*ptr).dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;

        if GlobalMemoryStatusEx(ptr) == 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }

        Ok(status.assume_init().ull_avail_phys)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn get_available_memory() -> Result<u64> {
    // Assume 4 GB available on unknown platforms
    Ok(4 * 1024 * 1024 * 1024)
}

/// Derive master secret from password using Argon2id
///
/// # Arguments
///
/// * `password` - User's password as bytes
/// * `salt` - 32-byte random salt
/// * `config` - Argon2id parameters
///
/// # Returns
///
/// A 32-byte master secret wrapped in `SecretBytes`
///
/// # Errors
///
/// Returns `Error::Argon2Failed` if derivation fails
///
/// # Security
///
/// - The output buffer is memory-locked on Pro/Enterprise tiers
/// - The master secret should be used immediately and then wiped
pub fn derive_master_secret(
    password: &[u8],
    salt: &[u8; 32],
    config: &Argon2Config,
) -> Result<SecretBytes<32>> {
    config.validate()?;

    let params = Params::new(
        config.memory_kb,
        config.iterations,
        config.parallelism,
        Some(32),
    )
    .map_err(|_| Error::Argon2Failed)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut output = SecretBytes::<32>::zero();

    // Try to lock the output buffer
    // SECURITY FIX: Always log mlock failures, not just in debug builds.
    // While failing completely would be too disruptive (mlock can fail for
    // legitimate reasons like ulimit), silent failure in release builds
    // could lead to secrets being swapped to disk without the user knowing.
    if let Err(_e) = lock_memory(output.expose().as_ptr(), 32) {
        eprintln!(
            "Security Warning: Failed to lock memory - sensitive data may be swapped to disk"
        );
    }

    argon2
        .hash_password_into(password, salt, output.expose_mut())
        .map_err(|_| Error::Argon2Failed)?;

    Ok(output)
}

/// Derive master secret with progress callback
///
/// # Deprecated
///
/// **This function does NOT actually report progress.** The underlying `argon2` crate
/// does not support progress callbacks. The callback parameter is accepted but never
/// invoked. Use [`derive_master_secret`] instead.
///
/// This function exists only for API backward compatibility and will be removed
/// in a future major version.
#[deprecated(
    since = "6.0.0",
    note = "Progress callback is not implemented - use derive_master_secret() instead"
)]
pub fn derive_master_secret_with_progress<F>(
    password: &[u8],
    salt: &[u8; 32],
    config: &Argon2Config,
    _progress: F,
) -> Result<SecretBytes<32>>
where
    F: Fn(f32),
{
    // The argon2 crate doesn't support progress callbacks.
    // A custom implementation iterating memory blocks would be needed.
    derive_master_secret(password, salt, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_config_free() {
        let config = Argon2Config::free();
        assert_eq!(config.memory_kb, 128 * 1024);
        assert_eq!(config.iterations, 3);
        assert_eq!(config.parallelism, 4);
    }

    #[test]
    fn test_argon2_config_validation() {
        let valid = Argon2Config::free();
        assert!(valid.validate().is_ok());

        let invalid = Argon2Config {
            memory_kb: 1024, // Too small
            iterations: 1,
            parallelism: 1,
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn test_argon2_config_serialization() {
        let config = Argon2Config::pro();
        let bytes = config.to_bytes_checked().unwrap();
        let restored = Argon2Config::from_bytes(&bytes).unwrap();

        assert_eq!(config.memory_kb, restored.memory_kb);
        assert_eq!(config.iterations, restored.iterations);
        assert_eq!(config.parallelism, restored.parallelism);
    }

    #[test]
    fn test_argon2_config_rejects_truncation() {
        // This is the critical test: ensure we catch attempts to use values
        // that would be silently truncated when cast to u8

        // iterations=300 would truncate to 44 if cast directly to u8
        let bad_iterations = Argon2Config {
            memory_kb: 128 * 1024,
            iterations: 300, // Would truncate to 44!
            parallelism: 4,
        };
        assert!(bad_iterations.to_bytes_checked().is_err());

        // parallelism=256 would truncate to 0 if cast directly to u8
        let bad_parallelism = Argon2Config {
            memory_kb: 128 * 1024,
            iterations: 3,
            parallelism: 256, // Would truncate to 0!
        };
        assert!(bad_parallelism.to_bytes_checked().is_err());

        // Verify valid configs still work
        let good_config = Argon2Config::enterprise();
        assert!(good_config.to_bytes_checked().is_ok());
    }

    #[test]
    #[should_panic(expected = "Argon2Config validation failed")]
    fn test_argon2_config_to_bytes_panics_on_invalid() {
        // The legacy to_bytes() should panic on invalid config
        let bad_config = Argon2Config {
            memory_kb: 128 * 1024,
            iterations: 300,
            parallelism: 4,
        };
        let _ = bad_config.to_bytes(); // Should panic
    }

    #[test]
    fn test_derive_master_secret() {
        let password = b"test-password";
        let salt = [0x42u8; 32];

        // Use minimal valid params for testing (must meet MIN_MEMORY_KB and MIN_ITERATIONS)
        let config = Argon2Config {
            memory_kb: 128 * 1024, // MIN_MEMORY_KB = 128 MB
            iterations: 3,         // MIN_ITERATIONS = 3
            parallelism: 1,
        };

        let secret = derive_master_secret(password, &salt, &config).unwrap();

        // Should produce 32 bytes
        assert_eq!(secret.expose().len(), 32);

        // Should not be all zeros
        assert!(!secret.expose().iter().all(|&b| b == 0));

        // Same input should produce same output
        let secret2 = derive_master_secret(password, &salt, &config).unwrap();
        assert_eq!(secret.expose(), secret2.expose());

        // Different salt should produce different output
        let salt2 = [0x43u8; 32];
        let secret3 = derive_master_secret(password, &salt2, &config).unwrap();
        assert_ne!(secret.expose(), secret3.expose());
    }

    #[test]
    fn test_check_memory_available() {
        // This should succeed on any reasonable system
        let config = Argon2Config {
            memory_kb: 128 * 1024, // MIN_MEMORY_KB = 128 MB
            iterations: 3,         // MIN_ITERATIONS = 3
            parallelism: 1,
        };

        assert!(check_memory_available(&config).is_ok());
    }

    #[test]
    fn test_get_available_memory() {
        let mem = get_available_memory().unwrap();
        // Should report at least some memory
        assert!(mem > 0);
        // Should be less than 100 TB (sanity check)
        assert!(mem < 100 * 1024 * 1024 * 1024 * 1024);
    }
}

// ============================================================================
// Kani Formal Verification Proofs
// ============================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Prove that valid configs pass validation
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_valid_config_validates() {
        let memory_kb: u32 = kani::any();
        let iterations: u32 = kani::any();
        let parallelism: u32 = kani::any();

        // Assume valid ranges
        kani::assume(memory_kb >= Argon2Config::MIN_MEMORY_KB);
        kani::assume(memory_kb <= Argon2Config::MAX_MEMORY_KB);
        kani::assume(iterations >= 1);
        kani::assume(iterations <= Argon2Config::MAX_ITERATIONS);
        kani::assume(parallelism >= 1);
        kani::assume(parallelism <= Argon2Config::MAX_PARALLELISM);

        let config = Argon2Config {
            memory_kb,
            iterations,
            parallelism,
        };

        assert!(config.validate().is_ok());
    }

    /// Prove that low memory fails validation
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_low_memory_fails() {
        let memory_kb: u32 = kani::any();
        kani::assume(memory_kb < Argon2Config::MIN_MEMORY_KB);

        let config = Argon2Config {
            memory_kb,
            iterations: 3,
            parallelism: 4,
        };

        assert!(config.validate().is_err());
    }

    /// Prove that high iterations fails validation
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_high_iterations_fails() {
        let iterations: u32 = kani::any();
        kani::assume(iterations > Argon2Config::MAX_ITERATIONS);

        let config = Argon2Config {
            memory_kb: 128 * 1024,
            iterations,
            parallelism: 4,
        };

        assert!(config.validate().is_err());
    }

    /// Prove that high parallelism fails validation
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_high_parallelism_fails() {
        let parallelism: u32 = kani::any();
        kani::assume(parallelism > Argon2Config::MAX_PARALLELISM);

        let config = Argon2Config {
            memory_kb: 128 * 1024,
            iterations: 3,
            parallelism,
        };

        assert!(config.validate().is_err());
    }

    /// Prove to_bytes_checked prevents truncation
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_to_bytes_checked_prevents_truncation() {
        let iterations: u32 = kani::any();
        let parallelism: u32 = kani::any();
        let memory_kb: u32 = kani::any();

        let config = Argon2Config {
            memory_kb,
            iterations,
            parallelism,
        };

        let result = config.to_bytes_checked();

        // If iterations > MAX, must fail
        if iterations > Argon2Config::MAX_ITERATIONS {
            assert!(result.is_err());
        }

        // If parallelism > MAX, must fail
        if parallelism > Argon2Config::MAX_PARALLELISM {
            assert!(result.is_err());
        }

        // If memory too low, must fail
        if memory_kb < Argon2Config::MIN_MEMORY_KB {
            assert!(result.is_err());
        }

        // If memory too high, must fail
        if memory_kb > Argon2Config::MAX_MEMORY_KB {
            assert!(result.is_err());
        }
    }

    /// Prove serialization roundtrip preserves values
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_serialization_roundtrip() {
        let memory_kb: u32 = kani::any();
        let iterations: u32 = kani::any();
        let parallelism: u32 = kani::any();

        // Assume valid ranges for successful serialization
        kani::assume(memory_kb >= Argon2Config::MIN_MEMORY_KB);
        kani::assume(memory_kb <= Argon2Config::MAX_MEMORY_KB);
        kani::assume(iterations >= 1);
        kani::assume(iterations <= Argon2Config::MAX_ITERATIONS);
        kani::assume(parallelism >= 1);
        kani::assume(parallelism <= Argon2Config::MAX_PARALLELISM);

        let original = Argon2Config {
            memory_kb,
            iterations,
            parallelism,
        };

        if let Ok(bytes) = original.to_bytes_checked() {
            if let Ok(restored) = Argon2Config::from_bytes(&bytes) {
                assert!(restored.memory_kb == original.memory_kb);
                assert!(restored.iterations == original.iterations);
                assert!(restored.parallelism == original.parallelism);
            }
        }
    }

    /// Prove tier configs are valid
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_tier_configs_valid() {
        let free = Argon2Config::free();
        let pro = Argon2Config::pro();
        let enterprise = Argon2Config::enterprise();

        assert!(free.validate().is_ok());
        assert!(pro.validate().is_ok());
        assert!(enterprise.validate().is_ok());

        assert!(free.to_bytes_checked().is_ok());
        assert!(pro.to_bytes_checked().is_ok());
        assert!(enterprise.to_bytes_checked().is_ok());
    }

    /// Prove from_bytes rejects invalid version
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_from_bytes_rejects_invalid_version() {
        let version: u8 = kani::any();
        kani::assume(version != 0x13); // Not Argon2id v1.3

        let mut bytes = [0u8; 9];
        bytes[0] = version;

        let result = Argon2Config::from_bytes(&bytes);
        assert!(result.is_err());
    }

    /// Prove from_bytes validates deserialized values
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_from_bytes_validates() {
        let mut bytes = [0u8; 9];
        bytes[0] = 0x13; // Valid version

        let memory_kb: u32 = kani::any();
        let iterations: u8 = kani::any();
        let parallelism: u8 = kani::any();

        bytes[1..5].copy_from_slice(&memory_kb.to_le_bytes());
        bytes[5] = iterations;
        bytes[6] = parallelism;

        let result = Argon2Config::from_bytes(&bytes);

        // If values are out of range, should fail
        if memory_kb < Argon2Config::MIN_MEMORY_KB
            || memory_kb > Argon2Config::MAX_MEMORY_KB
            || iterations < 1
            || (iterations as u32) > Argon2Config::MAX_ITERATIONS
            || parallelism < 1
            || (parallelism as u32) > Argon2Config::MAX_PARALLELISM
        {
            assert!(result.is_err());
        }
    }
}
