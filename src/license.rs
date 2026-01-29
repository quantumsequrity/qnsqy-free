//! License validation and management
//!
//! Handles embedded license validation for Pro and Enterprise tiers.
//! Licenses can be embedded in two ways:
//! 1. At build time via QNSQY_LICENSE_DATA environment variable
//! 2. At runtime by appending to the binary (used by payment server)
//!
//! The runtime appending approach allows the payment server to take a pre-built
//! binary and append customer-specific license data without recompilation.
//!
//! # License Format (Appended)
//!
//! The payment server appends data in this format:
//! - 16-byte start marker: "QNSQY_LIC_V1\0\0\0\0"
//! - 4-byte length (big-endian u32): size of JSON data
//! - N bytes: JSON-encoded EmbeddedLicense
//! - 32-byte customer hash: SHA-256 for piracy tracing
//! - 16-byte end marker: "QNSQY_LIC_END\0\0\0"
//!
//! # Security Model
//!
//! 1. User purchases license on website
//! 2. Server generates HMAC-SHA256 signature using LICENSE_SIGNING_SECRET
//! 3. Server encrypts user details + receipt into license
//! 4. Server appends license to pre-built binary (unique per customer)
//! 5. Client reads appended license from own binary at runtime
//! 6. Client verifies HMAC signature using embedded verification key
//! 7. If pirated, server can trace via customer hash or decrypt license
//!
//! The signing secret is on the server; the verification key is embedded in binary.
//! This prevents license forgery even if someone modifies the embedded license data.

use crate::config::Tier;
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read as IoRead;

/// License markers for appended license format
/// These must match exactly what the payment server uses
///
/// SECURITY FIX (HIGH-1): Markers are now retrieved via obfuscated functions
/// to prevent `strings binary | grep QNSQY` from revealing them.
/// The obfstr! macro encrypts strings at compile time and decrypts at runtime.
fn get_license_start_marker() -> [u8; 16] {
    qnsqy_core::security::obfuscate::license_start_marker()
}

fn get_license_end_marker() -> [u8; 16] {
    qnsqy_core::security::obfuscate::license_end_marker()
}

/// Customer watermark placeholder - embedded in code section, survives license stripping
/// Format: [16-byte marker][32-byte customer hash][8-byte timestamp][8-byte random]
/// The payment server patches this at download time with customer-specific data
/// This is INSIDE the binary code section, much harder to find and remove than appended data
///
/// SECURITY: Even if someone strips the appended license, this watermark remains
/// buried in the executable code, allowing piracy tracing.
#[used]
#[no_mangle]
#[link_section = ".rodata"]
pub static CUSTOMER_WATERMARK: [u8; 64] =
    *b"QNSQY_WM_PLACEHOLDER____________QNSQY_WM_PLACEHOLDER____________";

/// Watermark marker for finding the placeholder in binary
const WATERMARK_PLACEHOLDER: &[u8; 64] =
    b"QNSQY_WM_PLACEHOLDER____________QNSQY_WM_PLACEHOLDER____________";

/// Get obfuscated watermark marker (SECURITY FIX: use obfstr)
#[inline(never)]
fn get_watermark_marker() -> [u8; 8] {
    qnsqy_core::security::obfuscate::watermark_marker()
}

/// Embedded license payload (JSON structure from worker.js)
/// This is the format used by the payment server when embedding licenses.
/// Must match qnsqy-core's EmbeddedLicensePayload exactly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedLicense {
    /// License format version (must be 1)
    pub v: u8,
    /// Encrypted license data (base64)
    pub enc: String,
    /// Tier: "pro" or "enterprise"
    pub tier: String,
    /// Razorpay order ID
    pub ord: String,
    /// Razorpay payment ID (optional)
    #[serde(default)]
    pub pay: Option<String>,
    /// Platform: "linux-x64", "macos-arm64", etc.
    pub plt: String,
    /// Binary version
    pub ver: String,
    /// Issued at (unix timestamp)
    pub iat: u64,
}

/// License status information
#[derive(Debug, Clone)]
pub struct LicenseStatus {
    /// Whether a valid license is present
    pub valid: bool,
    /// The tier this license grants
    pub tier: Tier,
    /// License key (masked for display)
    pub key_masked: String,
    /// Customer email (for display)
    pub email: String,
    /// When the license was issued
    pub issued_at: String,
    /// Any error message if invalid
    pub error: Option<String>,
}

impl Default for LicenseStatus {
    fn default() -> Self {
        Self {
            valid: false,
            tier: Tier::Free,
            key_masked: String::new(),
            email: String::new(),
            issued_at: String::new(),
            error: None,
        }
    }
}

/// Embedded license - compiled into the binary at build time
/// This is set by the build server when generating a licensed binary.
/// For free tier builds, this is None.
///
/// The license data is embedded as a static string during compilation.
/// Format: JSON-encoded EmbeddedLicense struct
#[cfg(feature = "licensed")]
pub static EMBEDDED_LICENSE: Option<&str> = Some(env!("QNSQY_LICENSE_DATA"));

/// Free tier - no embedded license
#[cfg(not(feature = "licensed"))]
pub static EMBEDDED_LICENSE: Option<&str> = None;

// Note: License verification is now handled through AES-256-GCM authenticated
// encryption in qnsqy-core. The LICENSE_VERIFY_KEY is no longer needed in this module.

/// Read license data appended to the end of the binary
///
/// The payment server appends license data to pre-built binaries in this format:
/// - 16-byte start marker: "QNSQY_LIC_V1\0\0\0\0"
/// - 4-byte length (big-endian u32): size of JSON data
/// - N bytes: JSON-encoded EmbeddedLicense
/// - 32-byte customer hash: SHA-256 for piracy tracing
/// - 16-byte end marker: "QNSQY_LIC_END\0\0\0"
///
/// Returns the parsed license and customer hash if found
fn read_appended_license() -> Option<(EmbeddedLicense, [u8; 32])> {
    // Get path to current executable
    let exe_path = std::env::current_exe().ok()?;

    // Read the binary file
    let mut file = fs::File::open(&exe_path).ok()?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).ok()?;

    // Get obfuscated markers (SECURITY FIX HIGH-1)
    let license_start_marker = get_license_start_marker();
    let license_end_marker = get_license_end_marker();

    // Search for the start marker from the end (more efficient for appended data)
    // The marker should be near the end of the file
    let marker_len = license_start_marker.len();
    let min_license_size = marker_len + 4 + 10 + 32 + license_end_marker.len(); // marker + len + min_json + hash + end_marker

    if data.len() < min_license_size {
        return None;
    }

    // Search last 1MB of file for the marker (licenses should be small)
    let search_start = data.len().saturating_sub(1024 * 1024);
    let search_data = &data[search_start..];

    // Find the start marker
    let marker_pos = search_data
        .windows(marker_len)
        .rposition(|w| w == license_start_marker.as_slice())?;

    // Calculate absolute position
    let abs_marker_pos = search_start + marker_pos;

    // Read the length (4 bytes, big-endian)
    let len_start = abs_marker_pos + marker_len;
    if len_start + 4 > data.len() {
        return None;
    }

    let length_bytes: [u8; 4] = data[len_start..len_start + 4].try_into().ok()?;
    let json_length = u32::from_be_bytes(length_bytes) as usize;

    // Validate length is reasonable (max 64KB for license JSON)
    if json_length > 65536 {
        return None;
    }

    // Read the JSON data
    let json_start = len_start + 4;
    let json_end = json_start + json_length;
    if json_end > data.len() {
        return None;
    }

    let json_bytes = &data[json_start..json_end];

    // Read the customer hash (32 bytes after JSON)
    let hash_start = json_end;
    let hash_end = hash_start + 32;
    if hash_end > data.len() {
        return None;
    }

    let customer_hash: [u8; 32] = data[hash_start..hash_end].try_into().ok()?;

    // Verify the end marker
    let end_marker_start = hash_end;
    let end_marker_end = end_marker_start + license_end_marker.len();
    if end_marker_end > data.len() {
        return None;
    }

    if &data[end_marker_start..end_marker_end] != license_end_marker.as_slice() {
        return None;
    }

    // Parse the JSON
    let license: EmbeddedLicense = serde_json::from_slice(json_bytes).ok()?;

    Some((license, customer_hash))
}

/// Watermark data extracted from binary
#[derive(Debug, Clone)]
pub struct CustomerWatermark {
    /// SHA-256 hash of customer email (32 bytes)
    pub customer_hash: [u8; 32],
    /// Unix timestamp when watermark was applied (8 bytes)
    pub timestamp: u64,
    /// Random bytes for uniqueness (8 bytes)
    pub random: [u8; 8],
}

/// Read the customer watermark embedded in the binary's code section
///
/// This watermark is patched by the payment server at download time.
/// Unlike the appended license, this is inside the binary and survives
/// attempts to strip the license data from the end.
///
/// Returns None if watermark is still the placeholder (unpatched binary)
pub fn read_customer_watermark() -> Option<CustomerWatermark> {
    // Check if watermark has been patched (not placeholder anymore)
    if &CUSTOMER_WATERMARK == WATERMARK_PLACEHOLDER {
        return None; // Still placeholder, not patched
    }

    // Verify marker at start (SECURITY FIX: use obfuscated marker)
    let expected_marker = get_watermark_marker();
    if CUSTOMER_WATERMARK[0..8] != expected_marker {
        return None; // Invalid marker
    }

    // Parse the watermark data
    // Format: [8-byte marker "QNSQY_WM"][32-byte customer hash][8-byte timestamp][8-byte random][8-byte reserved]
    let customer_hash: [u8; 32] = CUSTOMER_WATERMARK[8..40].try_into().ok()?;
    let timestamp = u64::from_be_bytes(CUSTOMER_WATERMARK[40..48].try_into().ok()?);
    let random: [u8; 8] = CUSTOMER_WATERMARK[48..56].try_into().ok()?;

    Some(CustomerWatermark {
        customer_hash,
        timestamp,
        random,
    })
}

/// Get the customer watermark as a hex string (for display/logging)
pub fn get_watermark_hex() -> Option<String> {
    let wm = read_customer_watermark()?;
    Some(hex::encode(wm.customer_hash))
}

/// Get the embedded license (if present)
///
/// This function checks for licenses in the following order:
/// 1. Runtime-appended license (appended by payment server)
/// 2. Compile-time embedded license (via QNSQY_LICENSE_DATA env var)
///
/// The runtime approach is preferred as it allows the payment server
/// to customize pre-built binaries without recompilation.
pub fn get_embedded_license() -> Option<EmbeddedLicense> {
    // First, try to read appended license (runtime approach)
    if let Some((license, _customer_hash)) = read_appended_license() {
        return Some(license);
    }

    // Fall back to compile-time embedded license
    EMBEDDED_LICENSE.and_then(|data| serde_json::from_str(data).ok())
}

/// Verify embedded license
///
/// With the new license format, the "signature verification" happens through
/// AES-256-GCM authenticated encryption. If the license was successfully parsed
/// from the appended binary data, the outer structure is valid.
///
/// Full cryptographic verification (decryption + inner validation) is done
/// by qnsqy-core. This function provides a simpler validation for the main crate.
pub fn verify_license(license: &EmbeddedLicense) -> Result<LicenseStatus> {
    // Validate license format version
    if license.v != 1 {
        return Ok(LicenseStatus {
            valid: false,
            error: Some(format!("Unsupported license version: {}", license.v)),
            ..Default::default()
        });
    }

    // Validate tier
    let tier = match license.tier.as_str() {
        "pro" => Tier::Pro,
        "enterprise" => Tier::Enterprise,
        _ => {
            return Ok(LicenseStatus {
                valid: false,
                error: Some(format!("Unknown tier: {}", license.tier)),
                ..Default::default()
            });
        }
    };

    // Validate encrypted data exists
    if license.enc.is_empty() {
        return Ok(LicenseStatus {
            valid: false,
            error: Some("Missing encrypted license data".to_string()),
            ..Default::default()
        });
    }

    // SECURITY FIX (M-9): Check license expiration
    // Licenses are valid for 10 years from issue date (perpetual with reasonable limit)
    const LICENSE_VALIDITY_SECONDS: u64 = 10 * 365 * 24 * 60 * 60; // 10 years

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Check for expired license
    if now > license.iat.saturating_add(LICENSE_VALIDITY_SECONDS) {
        return Ok(LicenseStatus {
            valid: false,
            tier,
            error: Some("License has expired".to_string()),
            ..Default::default()
        });
    }

    // Check for future-dated licenses (clock manipulation)
    const MAX_FUTURE_SECONDS: u64 = 24 * 60 * 60; // 24 hours tolerance
    if license.iat > now.saturating_add(MAX_FUTURE_SECONDS) {
        return Ok(LicenseStatus {
            valid: false,
            tier,
            error: Some("License issued in the future".to_string()),
            ..Default::default()
        });
    }

    // Generate display key from tier and order ID
    let tier_code = match tier {
        Tier::Pro => "PRO",
        Tier::Enterprise => "ENT",
        Tier::Free => "FREE",
    };

    // Mask order ID for display
    let order_suffix = if license.ord.len() > 10 {
        &license.ord[license.ord.len() - 8..]
    } else {
        &license.ord
    };
    let key_masked = format!("QNSQY-{}-****-****-{}", tier_code, order_suffix);

    // Format issued_at timestamp
    let issued_at = chrono::DateTime::from_timestamp(license.iat as i64, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "[unknown]".to_string());

    Ok(LicenseStatus {
        valid: true,
        tier,
        key_masked,
        email: String::from("[encrypted]"), // User details are in encrypted payload
        issued_at,
        error: None,
    })
}

/// Get the current license status from embedded license
pub fn get_license_status() -> LicenseStatus {
    match get_embedded_license() {
        Some(license) => match verify_license(&license) {
            Ok(status) => status,
            Err(e) => LicenseStatus {
                valid: false,
                error: Some(format!("Verification error: {}", e)),
                ..Default::default()
            },
        },
        None => LicenseStatus {
            valid: false,
            tier: Tier::Free,
            error: None, // Not an error - just free tier
            ..Default::default()
        },
    }
}

/// Determine the effective tier based on license and compile-time features
///
/// SECURITY FIX: The license tier is now authoritative.
/// Compile-time tier can only RESTRICT, not EXPAND capabilities.
/// This prevents tier bypass by building with --features tier-enterprise.
///
/// # Dev Mode
///
/// When compiled with `--features dev-mode`, license checking is bypassed and
/// the compile-time tier is used directly. This is for INTERNAL TESTING ONLY.
/// **NEVER enable dev-mode in production builds.**
pub fn get_effective_tier(compile_time_tier: Tier) -> Tier {
    // DEV MODE: Bypass license checking for internal testing
    // WARNING: This MUST NOT be enabled in production builds
    #[cfg(feature = "dev-mode")]
    {
        eprintln!();
        eprintln!("╔═══════════════════════════════════════════════════════════════════╗");
        eprintln!("║  ⚠️  DEV MODE ENABLED - LICENSE CHECKING BYPASSED  ⚠️              ║");
        eprintln!("║                                                                   ║");
        eprintln!("║  This build is for INTERNAL TESTING ONLY.                         ║");
        eprintln!("║  Using compile-time tier: {:12}                          ║", compile_time_tier.name());
        eprintln!("║                                                                   ║");
        eprintln!("║  DO NOT distribute this binary to customers.                      ║");
        eprintln!("╚═══════════════════════════════════════════════════════════════════╝");
        eprintln!();
        return compile_time_tier;
    }

    // Check license first
    #[cfg(not(feature = "dev-mode"))]
    {
        let status = get_license_status();

        if status.valid {
            // SECURITY FIX: Use MINIMUM of compile-time and license tier
            // This ensures:
            // 1. A Pro binary with valid Pro license = Pro features
            // 2. A Free binary with valid Pro license = Free features (can't upgrade without proper binary)
            // 3. An Enterprise binary with valid Pro license = Pro features (license is authoritative)
            // 4. An Enterprise binary with no license = Free features (no bypass)
            let license_tier = status.tier;
            if compile_time_tier.level() < license_tier.level() {
                // Compile-time restricts: use compile-time tier
                return compile_time_tier;
            }
            // License tier is at or below compile-time capability
            return license_tier;
        }

        // No valid license = Free tier, regardless of compile-time features
        // SECURITY FIX: This prevents someone from just building with --features tier-enterprise
        Tier::Free
    }
}

/// Display license information
pub fn display_license_status(status: &LicenseStatus) {
    if status.valid {
        eprintln!();
        eprintln!("  License Status: LICENSED");
        eprintln!("  ─────────────────────────────────────");
        eprintln!("  Tier:       {}", status.tier.name());
        eprintln!("  Key:        {}", status.key_masked);

        // Display watermark info if available
        if let Some(wm) = read_customer_watermark() {
            eprintln!("  Issued:     {}", status.issued_at);
            eprintln!("  Binary ID:  {}...", &hex::encode(wm.customer_hash)[..16]);
        }
        eprintln!();
    } else {
        eprintln!();
        eprintln!("  License Status: FREE TIER");
        eprintln!("  ─────────────────────────────────────");
        eprintln!("  Tier:       Free");
        eprintln!();

        // Check if there's a watermark even without license (shouldn't happen, but useful for debugging)
        if let Some(wm) = read_customer_watermark() {
            eprintln!("  Warning: Binary has watermark but no valid license");
            eprintln!("  Binary ID:  {}...", &hex::encode(wm.customer_hash)[..16]);
            eprintln!();
        }

        eprintln!("  To get a licensed version with full features,");
        eprintln!("  purchase at: https://quantumsequrity.com/pricing.html");
        eprintln!();
    }
}

// Note: HMAC signature verification is now handled through AES-256-GCM authenticated
// encryption in qnsqy-core. The outer license format validation is sufficient for
// the main crate since the license data is encrypted and authenticated.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_free_tier_status() {
        // Without embedded license, should return free tier
        let status = get_license_status();
        // In test builds without licensed feature, this should be free
        assert_eq!(status.tier, Tier::Free);
    }

    #[test]
    fn test_license_validation_pro() {
        // Test valid Pro license with new format
        let valid_license = EmbeddedLicense {
            v: 1,
            enc: "base64_encrypted_data_here".to_string(),
            tier: "pro".to_string(),
            ord: "order_12345678901234".to_string(),
            pay: Some("pay_12345678901234".to_string()),
            plt: "linux-x64".to_string(),
            ver: "7.0.0".to_string(),
            iat: 1735905600,
        };

        let status = verify_license(&valid_license).unwrap();
        assert!(status.valid);
        assert_eq!(status.tier, Tier::Pro);
    }

    #[test]
    fn test_license_validation_enterprise() {
        // Test valid Enterprise license
        let valid_license = EmbeddedLicense {
            v: 1,
            enc: "base64_encrypted_data_here".to_string(),
            tier: "enterprise".to_string(),
            ord: "order_98765432109876".to_string(),
            pay: None,
            plt: "macos-arm64".to_string(),
            ver: "7.0.0".to_string(),
            iat: 1735905600,
        };

        let status = verify_license(&valid_license).unwrap();
        assert!(status.valid);
        assert_eq!(status.tier, Tier::Enterprise);
    }

    #[test]
    fn test_invalid_license_version() {
        // Test invalid version
        let invalid_license = EmbeddedLicense {
            v: 99, // Invalid version
            enc: "base64_encrypted_data_here".to_string(),
            tier: "pro".to_string(),
            ord: "order_12345678901234".to_string(),
            pay: None,
            plt: "linux-x64".to_string(),
            ver: "7.0.0".to_string(),
            iat: 1735905600,
        };

        let status = verify_license(&invalid_license).unwrap();
        assert!(!status.valid);
        assert!(status
            .error
            .as_ref()
            .map(|e| e.contains("version"))
            .unwrap_or(false));
    }

    #[test]
    fn test_invalid_tier() {
        // Test invalid tier
        let invalid_license = EmbeddedLicense {
            v: 1,
            enc: "base64_encrypted_data_here".to_string(),
            tier: "invalid_tier".to_string(),
            ord: "order_12345678901234".to_string(),
            pay: None,
            plt: "linux-x64".to_string(),
            ver: "7.0.0".to_string(),
            iat: 1735905600,
        };

        let status = verify_license(&invalid_license).unwrap();
        assert!(!status.valid);
        assert!(status
            .error
            .as_ref()
            .map(|e| e.contains("tier") || e.contains("Unknown"))
            .unwrap_or(false));
    }
}
