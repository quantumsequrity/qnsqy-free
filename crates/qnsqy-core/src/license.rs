//! License verification for QNSQY
//!
//! This module reads and verifies the license embedded in the binary at build time.
//! Each customer gets a unique binary with their license data appended.
//!
//! # License Format (appended to binary)
//!
//! ```text
//! [Original Binary]
//! [Start Marker: "QNSQY_LIC_V1\0\0\0\0" - 16 bytes]
//! [License Length: 4 bytes, big-endian uint32]
//! [License JSON - variable length]
//! [Customer Hash: 32 bytes - SHA256 of email for tracing]
//! [End Marker: "QNSQY_LIC_END\0\0\0" - 16 bytes]
//! ```
//!
//! # Security Properties
//!
//! - License data is encrypted with AES-256-GCM
//! - Key is derived using HKDF-SHA256 from master encryption key
//! - License signature uses HMAC-SHA256 for authenticity
//! - Customer hash enables piracy tracing without exposing email
//! - Binary hash is unique per customer (different license = different hash)

use crate::config::Tier;
use crate::error::{Error, Result};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

// Import obfuscated markers from security module
use crate::security::obfuscate::{hkdf_info, license_end_marker, license_start_marker};

// SECURITY FIX (CRIT-001): Single shared OnceLock at module level
// Previously, init_license() and get_license_status() each had their own
// `static STATUS` declaration, making them DIFFERENT variables. This caused
// get_license_status() to always return None, breaking all paid tier features.
// 5-Board Adversarial Audit - January 5, 2026
static LICENSE_STATUS: OnceLock<LicenseStatus> = OnceLock::new();

/// Minimum expected license data size
const MIN_LICENSE_SIZE: usize = 16 + 4 + 1 + 32 + 16; // markers + length + min data + hash + end

/// Maximum license JSON size (prevent DoS)
const MAX_LICENSE_JSON_SIZE: u32 = 64 * 1024; // 64 KB should be more than enough

/// Embedded license payload (JSON structure from worker.js)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmbeddedLicensePayload {
    /// License format version
    v: u8,
    /// Encrypted license data (base64)
    enc: String,
    /// Tier: "pro" or "enterprise"
    tier: String,
    /// Razorpay order ID
    ord: String,
    /// Razorpay payment ID (optional)
    #[serde(default)]
    pay: Option<String>,
    /// Platform: "linux-x64", "macos-arm64", etc.
    plt: String,
    /// Binary version
    ver: String,
    /// Issued at (unix timestamp)
    iat: u64,
}

/// Decrypted license data (inner encrypted content)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DecryptedLicense {
    /// Tier code: "PRO" or "ENT"
    tier: String,
    /// Customer email
    email: String,
    /// Order ID
    #[serde(rename = "orderId")]
    order_id: String,
    /// Timestamp (base36)
    timestamp: String,
    /// Random hex string
    random: String,
    /// Version number
    version: u8,
}

/// Verified license information
#[derive(Debug, Clone)]
pub struct License {
    /// Product tier
    pub tier: Tier,
    /// License key (display format: QNSQY-PRO-****-****-****)
    pub display_key: String,
    /// Order ID (for support reference)
    pub order_id: String,
    /// Platform this binary was built for
    pub platform: String,
    /// Binary version
    pub version: String,
    /// Issue timestamp (unix seconds)
    pub issued_at: u64,
    /// Customer hash (for piracy tracing, not exposed to user)
    customer_hash: [u8; 32],
}

impl License {
    /// Get the tier
    #[must_use]
    pub const fn tier(&self) -> Tier {
        self.tier
    }

    /// Check if this is a Pro license
    #[must_use]
    pub const fn is_pro(&self) -> bool {
        matches!(self.tier, Tier::Pro)
    }

    /// Check if this is an Enterprise license
    #[must_use]
    pub const fn is_enterprise(&self) -> bool {
        matches!(self.tier, Tier::Enterprise)
    }

    /// Check if license tier allows a specific feature
    #[must_use]
    pub const fn allows_feature(&self, required_tier: Tier) -> bool {
        self.tier.level() >= required_tier.level()
    }

    /// Get display-safe license key (masked)
    #[must_use]
    pub fn display_key(&self) -> &str {
        &self.display_key
    }

    /// Get order ID for support reference
    #[must_use]
    pub fn order_id(&self) -> &str {
        &self.order_id
    }

    /// Get customer hash for piracy tracing (internal use only)
    ///
    /// This hash is the SHA-256 of the customer's email address.
    /// It can be used to identify which customer a pirated binary came from.
    #[must_use]
    pub fn customer_hash(&self) -> &[u8; 32] {
        &self.customer_hash
    }

    /// Get customer hash as hex string for display/logging
    #[must_use]
    pub fn customer_hash_hex(&self) -> String {
        hex::encode(self.customer_hash)
    }
}

/// License verification result
#[derive(Debug, Clone)]
pub enum LicenseStatus {
    /// Valid Pro license
    Pro(License),
    /// Valid Enterprise license
    Enterprise(License),
    /// No license found (Free tier)
    Free,
    /// License found but invalid/corrupted
    Invalid(String),
}

impl LicenseStatus {
    /// Get the effective tier
    #[must_use]
    pub const fn tier(&self) -> Tier {
        match self {
            Self::Pro(_) => Tier::Pro,
            Self::Enterprise(_) => Tier::Enterprise,
            Self::Free | Self::Invalid(_) => Tier::Free,
        }
    }

    /// Check if license is valid (Pro or Enterprise)
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Pro(_) | Self::Enterprise(_))
    }

    /// Get license if valid
    #[must_use]
    pub const fn license(&self) -> Option<&License> {
        match self {
            Self::Pro(l) | Self::Enterprise(l) => Some(l),
            Self::Free | Self::Invalid(_) => None,
        }
    }
}

/// Read embedded license from the current executable
///
/// # Returns
///
/// - `Ok(Some(data))` - License block found and extracted
/// - `Ok(None)` - No license embedded (Free tier binary)
/// - `Err(_)` - Error reading binary
fn read_embedded_license_block() -> Result<Option<Vec<u8>>> {
    // Get path to current executable
    let exe_path = std::env::current_exe().map_err(|e| Error::IoPath {
        path: PathBuf::from("<current_exe>"),
        source: e,
    })?;

    // Read the binary
    let binary = std::fs::read(&exe_path).map_err(|e| Error::IoPath {
        path: exe_path.clone(),
        source: e,
    })?;

    // Look for the license start marker from the end
    // License is appended, so search backwards for efficiency
    let binary_len = binary.len();

    if binary_len < MIN_LICENSE_SIZE {
        return Ok(None); // Too small to contain license
    }

    // Search for end marker first (it's at the very end)
    let search_start = binary_len.saturating_sub(1024 * 1024); // Search last 1MB max

    // Get obfuscated markers (decrypt at runtime)
    let end_marker = license_end_marker();
    let end_marker_pos = binary.get(search_start..).and_then(|slice| {
        // Find end marker
        slice
            .windows(16)
            .rposition(|w| w == end_marker)
            .map(|pos| search_start + pos)
    });

    let end_pos = match end_marker_pos {
        Some(pos) => pos,
        None => return Ok(None), // No end marker found
    };

    // Now search backwards for start marker
    let start_search_begin = end_pos.saturating_sub(MAX_LICENSE_JSON_SIZE as usize + 100);

    let start_marker = license_start_marker();
    let start_marker_pos = binary.get(start_search_begin..end_pos).and_then(|slice| {
        slice
            .windows(16)
            .rposition(|w| w == start_marker)
            .map(|pos| start_search_begin + pos)
    });

    let start_pos = match start_marker_pos {
        Some(pos) => pos,
        None => return Ok(None), // No start marker found
    };

    // Extract the license block (everything between markers, including markers)
    let license_block = binary
        .get(start_pos..end_pos + 16)
        .ok_or(Error::LicenseCorrupted)?
        .to_vec();

    Ok(Some(license_block))
}

/// Parse license block and extract components
///
/// Returns (license_json, customer_hash)
fn parse_license_block(block: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    // Verify minimum size
    if block.len() < MIN_LICENSE_SIZE {
        return Err(Error::LicenseCorrupted);
    }

    // Verify start marker (obfuscated - decrypted at runtime)
    let expected_start = license_start_marker();
    let start_marker = block.get(..16).ok_or(Error::LicenseCorrupted)?;
    if start_marker != expected_start {
        return Err(Error::LicenseCorrupted);
    }

    // Read license length (4 bytes, big-endian)
    let length_bytes = block.get(16..20).ok_or(Error::LicenseCorrupted)?;
    let license_len = u32::from_be_bytes([
        length_bytes[0],
        length_bytes[1],
        length_bytes[2],
        length_bytes[3],
    ]);

    // Validate length
    if license_len == 0 || license_len > MAX_LICENSE_JSON_SIZE {
        return Err(Error::LicenseCorrupted);
    }

    // Calculate expected positions
    let license_start = 20;
    let license_end = license_start + license_len as usize;
    let hash_start = license_end;
    let hash_end = hash_start + 32;
    let end_marker_start = hash_end;
    let end_marker_end = end_marker_start + 16;

    // Verify block size
    if block.len() < end_marker_end {
        return Err(Error::LicenseCorrupted);
    }

    // Verify end marker (obfuscated - decrypted at runtime)
    let expected_end = license_end_marker();
    let end_marker = block
        .get(end_marker_start..end_marker_end)
        .ok_or(Error::LicenseCorrupted)?;
    if end_marker != expected_end {
        return Err(Error::LicenseCorrupted);
    }

    // Extract license JSON
    let license_json = block
        .get(license_start..license_end)
        .ok_or(Error::LicenseCorrupted)?
        .to_vec();

    // Extract customer hash
    let hash_slice = block
        .get(hash_start..hash_end)
        .ok_or(Error::LicenseCorrupted)?;
    let mut customer_hash = [0u8; 32];
    customer_hash.copy_from_slice(hash_slice);

    Ok((license_json, customer_hash))
}

/// Derive AES-256 key from password using HKDF-SHA256
///
/// Must match the key derivation in worker.js
fn derive_encryption_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    // Combine password and salt as input key material
    let mut ikm = Vec::with_capacity(password.len() + salt.len());
    ikm.extend_from_slice(password);
    ikm.extend_from_slice(salt);

    // Use HKDF with SHA-256
    let hk = Hkdf::<Sha256>::new(None, &ikm);

    let mut key = Zeroizing::new([0u8; 32]);
    let info = hkdf_info();
    hk.expand(&info, key.as_mut())
        .map_err(|_| Error::HkdfFailed)?;

    // Zeroize the IKM
    ikm.iter_mut().for_each(|b| *b = 0);

    Ok(key)
}

/// Decrypt encrypted license data
///
/// Format: version (1) + salt (16) + iv (12) + ciphertext
fn decrypt_license_data(encrypted_b64: &str, encryption_key: &[u8]) -> Result<Vec<u8>> {
    // Decode base64
    let encrypted = BASE64
        .decode(encrypted_b64)
        .map_err(|_| Error::LicenseCorrupted)?;

    // Verify minimum length
    if encrypted.len() < 1 + 16 + 12 + 16 {
        // version + salt + iv + min ciphertext (tag)
        return Err(Error::LicenseCorrupted);
    }

    // Parse format
    let version = encrypted[0];
    if version != 1 {
        return Err(Error::LicenseVersionUnsupported(version));
    }

    let salt = encrypted.get(1..17).ok_or(Error::LicenseCorrupted)?;
    let iv = encrypted.get(17..29).ok_or(Error::LicenseCorrupted)?;
    let ciphertext = encrypted.get(29..).ok_or(Error::LicenseCorrupted)?;

    // Derive key using HKDF
    let key = derive_encryption_key(encryption_key, salt)?;

    // Decrypt with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(iv);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::LicenseDecryptionFailed)?;

    Ok(plaintext)
}

// Note: HMAC signature verification has been removed - it was dead code.
// Authentication is now provided by AES-256-GCM authenticated encryption.
// If decryption succeeds, the license data is authentic.

/// Verify customer hash matches email
fn verify_customer_hash(email: &str, expected_hash: &[u8; 32]) -> bool {
    let email_normalized = email.to_lowercase().trim().to_string();
    let computed_hash = Sha256::digest(email_normalized.as_bytes());

    // Constant-time comparison
    computed_hash.as_slice().ct_eq(expected_hash).into()
}

/// Verify and extract license from binary
///
/// # Arguments
///
/// * `encryption_key` - The LICENSE_ENCRYPTION_KEY (32+ bytes)
/// * `_signing_secret` - DEPRECATED: Kept for API compatibility, no longer used.
///   Authentication is now implicit via AES-256-GCM authenticated encryption.
///
/// # Returns
///
/// * `LicenseStatus::Pro(license)` - Valid Pro license
/// * `LicenseStatus::Enterprise(license)` - Valid Enterprise license
/// * `LicenseStatus::Free` - No license embedded
/// * `LicenseStatus::Invalid(reason)` - License found but invalid
///
/// # Security Note
///
/// SECURITY FIX (C-3): The signing_secret parameter is no longer used.
/// License authenticity is verified through AES-256-GCM's authenticated
/// encryption - if decryption succeeds, the data is authentic.
pub fn verify_license(encryption_key: &[u8], _signing_secret: &[u8]) -> LicenseStatus {
    // Validate key lengths
    // SECURITY FIX (C-3): Removed signing_secret validation - it's unused
    if encryption_key.len() < 32 {
        return LicenseStatus::Invalid("Encryption key too short".to_string());
    }

    // Read embedded license block
    // SECURITY FIX: Use generic error message for all license failures
    // to prevent attackers from learning specific failure reasons
    const GENERIC_LICENSE_ERROR: &str = "License verification failed";

    let block = match read_embedded_license_block() {
        Ok(Some(b)) => b,
        Ok(None) => return LicenseStatus::Free,
        Err(_) => return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string()),
    };

    // Parse the license block
    let (license_json, customer_hash) = match parse_license_block(&block) {
        Ok(data) => data,
        Err(_) => return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string()),
    };

    // Parse outer JSON
    let payload: EmbeddedLicensePayload = match serde_json::from_slice(&license_json) {
        Ok(p) => p,
        Err(_) => return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string()),
    };

    // Verify license format version
    if payload.v != 1 {
        return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string());
    }

    // Decrypt the inner license data
    let decrypted_bytes = match decrypt_license_data(&payload.enc, encryption_key) {
        Ok(d) => d,
        Err(_) => return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string()),
    };

    // Parse decrypted license
    let decrypted: DecryptedLicense = match serde_json::from_slice(&decrypted_bytes) {
        Ok(d) => d,
        Err(_) => return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string()),
    };

    // Note: Authentication is implicit through AES-256-GCM authenticated encryption.
    // If decryption succeeded above, the license data is authentic.
    // SECURITY FIX (C-3): signing_secret parameter removed (now prefixed with _ in signature)

    // Verify customer hash matches email
    if !verify_customer_hash(&decrypted.email, &customer_hash) {
        return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string());
    }

    // Verify tier in outer payload matches inner payload
    let expected_tier = match decrypted.tier.as_str() {
        "PRO" => "pro",
        "ENT" => "enterprise",
        _ => return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string()),
    };
    if payload.tier != expected_tier {
        return LicenseStatus::Invalid(GENERIC_LICENSE_ERROR.to_string());
    }

    // SECURITY FIX: Check license expiration
    // Licenses are valid for 10 years from issue date (perpetual with reasonable limit)
    const LICENSE_VALIDITY_SECONDS: u64 = 10 * 365 * 24 * 60 * 60; // 10 years
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if payload.iat == 0 {
        return LicenseStatus::Invalid("License has invalid issue date".to_string());
    }

    if now > payload.iat + LICENSE_VALIDITY_SECONDS {
        return LicenseStatus::Invalid("License has expired".to_string());
    }

    // Also check for future-dated licenses (clock manipulation)
    if payload.iat > now + 86400 {
        // Allow 1 day tolerance for timezone differences
        return LicenseStatus::Invalid("License issue date is in the future".to_string());
    }

    // Determine tier
    let tier = match payload.tier.as_str() {
        "pro" => Tier::Pro,
        "enterprise" => Tier::Enterprise,
        _ => return LicenseStatus::Invalid(format!("Unknown tier: {}", payload.tier)),
    };

    // Create masked display key
    let tier_code = match tier {
        Tier::Pro => "PRO",
        Tier::Enterprise => "ENT",
        Tier::Free => "FREE",
    };
    let display_key = format!("QNSQY-{}-****-****-****", tier_code);

    // Build license struct
    let license = License {
        tier,
        display_key,
        order_id: payload.ord.clone(),
        platform: payload.plt.clone(),
        version: payload.ver.clone(),
        issued_at: payload.iat,
        customer_hash,
    };

    match tier {
        Tier::Pro => LicenseStatus::Pro(license),
        Tier::Enterprise => LicenseStatus::Enterprise(license),
        Tier::Free => LicenseStatus::Free, // Shouldn't happen
    }
}

/// Initialize license verification
///
/// Call this once at application startup. The license status is cached.
///
/// # Arguments
///
/// * `encryption_key` - The LICENSE_ENCRYPTION_KEY
/// * `signing_secret` - The LICENSE_SIGNING_SECRET
///
/// # Returns
///
/// The verified license status
///
/// # Security Fix (CRIT-001)
///
/// This function now uses the module-level `LICENSE_STATUS` OnceLock.
/// Previously, this function and `get_license_status()` each had their own
/// local `static STATUS` declaration, causing `get_license_status()` to
/// always return `None` because it was checking a different (uninitialized)
/// OnceLock. This broke all Pro/Enterprise tier features.
pub fn init_license(encryption_key: &[u8], signing_secret: &[u8]) -> &'static LicenseStatus {
    // SECURITY FIX (CRIT-001): Use module-level LICENSE_STATUS
    LICENSE_STATUS.get_or_init(|| verify_license(encryption_key, signing_secret))
}

/// Get the current license status
///
/// Returns `None` if `init_license` hasn't been called yet.
///
/// # Security Fix (CRIT-001)
///
/// This function now uses the module-level `LICENSE_STATUS` OnceLock,
/// which is the SAME OnceLock that `init_license()` initializes.
pub fn get_license_status() -> Option<&'static LicenseStatus> {
    // SECURITY FIX (CRIT-001): Use module-level LICENSE_STATUS
    LICENSE_STATUS.get()
}

/// Get the effective tier for the current binary
///
/// This is a convenience function that returns the tier based on the license.
/// If no license is initialized, returns `Tier::Free`.
#[must_use]
pub fn get_effective_tier() -> Tier {
    get_license_status()
        .map(LicenseStatus::tier)
        .unwrap_or(Tier::Free)
}

/// Check if a feature requiring a specific tier is available
///
/// # Arguments
///
/// * `required_tier` - The minimum tier required for the feature
///
/// # Returns
///
/// `true` if the current license tier >= required tier
#[must_use]
pub fn feature_available(required_tier: Tier) -> bool {
    get_effective_tier().level() >= required_tier.level()
}

/// Require a specific tier or return an error
///
/// # Arguments
///
/// * `required_tier` - The minimum tier required
///
/// # Returns
///
/// `Ok(())` if tier requirement is met, `Err(FeatureNotAvailable)` otherwise
pub fn require_tier(required_tier: Tier) -> Result<()> {
    if feature_available(required_tier) {
        Ok(())
    } else {
        Err(Error::FeatureNotAvailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_license_markers() {
        let start = license_start_marker();
        let end = license_end_marker();
        assert_eq!(start.len(), 16);
        assert_eq!(end.len(), 16);
        assert!(start.starts_with(b"QNSQY_LIC_V1"));
        assert!(end.starts_with(b"QNSQY_LIC_END"));
    }

    #[test]
    fn test_tier_from_license() {
        let license = License {
            tier: Tier::Pro,
            display_key: "QNSQY-PRO-****-****-****".to_string(),
            order_id: "order_test".to_string(),
            platform: "linux-x64".to_string(),
            version: "1.0.0".to_string(),
            issued_at: 0,
            customer_hash: [0u8; 32],
        };

        assert!(license.is_pro());
        assert!(!license.is_enterprise());
        assert!(license.allows_feature(Tier::Free));
        assert!(license.allows_feature(Tier::Pro));
        assert!(!license.allows_feature(Tier::Enterprise));
    }

    #[test]
    fn test_license_status_tier() {
        assert_eq!(LicenseStatus::Free.tier(), Tier::Free);
        assert_eq!(
            LicenseStatus::Invalid("test".to_string()).tier(),
            Tier::Free
        );
    }

    #[test]
    fn test_parse_empty_block() {
        let result = parse_license_block(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_invalid_marker() {
        let mut block = vec![0u8; MIN_LICENSE_SIZE];
        let result = parse_license_block(&block);
        assert!(result.is_err());
    }

    #[test]
    fn test_customer_hash_verification() {
        let email = "test@example.com";
        let hash = Sha256::digest(email.as_bytes());
        let mut hash_arr = [0u8; 32];
        hash_arr.copy_from_slice(&hash);

        assert!(verify_customer_hash(email, &hash_arr));
        assert!(verify_customer_hash("TEST@EXAMPLE.COM", &hash_arr)); // Case insensitive
        assert!(!verify_customer_hash("other@example.com", &hash_arr));
    }
}
